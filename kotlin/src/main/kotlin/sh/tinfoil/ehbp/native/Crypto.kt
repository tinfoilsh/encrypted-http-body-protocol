package sh.tinfoil.ehbp.native

import org.bouncycastle.crypto.digests.SHA256Digest
import org.bouncycastle.crypto.macs.HMac
import org.bouncycastle.crypto.params.KeyParameter
import org.bouncycastle.math.ec.rfc7748.X25519
import dafny.Tuple2
import java.math.BigInteger
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

// crypto: one native call each, bytes in, bytes out. A failure is an empty
// result (or ok false for aeadOpen), which the core rejects by length.
// X25519 (raw output; the core refuses an all-zero one) and HMAC are BouncyCastle's: the JDK's X25519 needs
// Android 33 and its HMAC rejects the empty key HPKE extracts with; AES-GCM and randomness are the JDK's.

// One Cipher per mode and thread, re-initialised per call: Cipher.getInstance is
// a provider lookup that costs more than sealing a frame until the JIT has warmed up.
private val ciphers = ThreadLocal.withInitial { arrayOfNulls<Cipher>(Cipher.DECRYPT_MODE + 1) }

private fun gcm(mode: Int, key: ByteArray, nonce: ByteArray): Cipher {
    require(nonce.size == 12)
    val slot = ciphers.get()
    val cipher = slot[mode] ?: Cipher.getInstance("AES/GCM/NoPadding").also { slot[mode] = it }
    return cipher.also { it.init(mode, SecretKeySpec(key, "AES"), GCMParameterSpec(128, nonce)) }
}

private val random = SecureRandom()

internal fun x25519(scalar: ByteArray, point: ByteArray): ByteArray {
    val out = ByteArray(32)
    return try { out.takeIf { scalar.size == 32 && point.size == 32 && X25519.calculateAgreement(scalar, 0, point, 0, out, 0) } } catch (e: Exception) { null } ?: ByteArray(0)
}

internal fun hmacSha256(key: ByteArray, data: ByteArray): ByteArray {
    val mac = HMac(SHA256Digest()).also { it.init(KeyParameter(key)); it.update(data, 0, data.size) }
    return try { ByteArray(mac.macSize).also { mac.doFinal(it, 0) } } catch (e: Exception) { null } ?: ByteArray(0)
}

internal fun aeadSeal(key: ByteArray, nonce: ByteArray, plaintext: ByteArray): ByteArray {
    return try { gcm(Cipher.ENCRYPT_MODE, key, nonce).doFinal(plaintext) } catch (e: Exception) { null } ?: ByteArray(0)
}

internal fun aeadOpen(key: ByteArray, nonce: ByteArray, ciphertext: ByteArray): Pair<Boolean, ByteArray> {
    return try { true to gcm(Cipher.DECRYPT_MODE, key, nonce).doFinal(ciphertext) } catch (e: Exception) { false to ByteArray(0) }
}

internal fun randomBytes(length: Int): ByteArray {
    return try { ByteArray(length).also { random.nextBytes(it) } } catch (e: Exception) { null } ?: ByteArray(0)
}

/** The core's Crypto: each method converts at the runtime boundary and calls one binding. */
internal object Crypto : EHBPEvents.Crypto {
    override fun X25519(scalar: Bytes, point: Bytes): Bytes = seq(x25519(bytes(scalar), bytes(point)))
    override fun HmacSha256(key: Bytes, data: Bytes): Bytes = seq(hmacSha256(bytes(key), bytes(data)))
    override fun AeadSeal(key: Bytes, nonce: Bytes, plaintext: Bytes): Bytes = seq(aeadSeal(bytes(key), bytes(nonce), bytes(plaintext)))
    override fun AeadOpen(key: Bytes, nonce: Bytes, ciphertext: Bytes): Tuple2<Boolean, Bytes> = aeadOpen(bytes(key), bytes(nonce), bytes(ciphertext)).let { (ok, plaintext) -> Tuple2.create(ok, seq(plaintext)) }
    override fun RandomBytes(length: BigInteger): Bytes = seq(randomBytes(length.toInt()))
}
