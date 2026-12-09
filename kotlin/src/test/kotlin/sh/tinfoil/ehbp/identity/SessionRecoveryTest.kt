package sh.tinfoil.ehbp.identity

import okhttp3.Protocol
import okhttp3.Request
import okhttp3.Response
import okhttp3.ResponseBody
import okio.BufferedSource
import okio.buffer
import okio.source
import sh.tinfoil.ehbp.frame
import sh.tinfoil.ehbp.hex
import sh.tinfoil.ehbp.protocol.Code
import sh.tinfoil.ehbp.protocol.ProtocolError
import sh.tinfoil.ehbp.protocol.ResponseNonceHeader
import sh.tinfoil.ehbp.protocol.codeOf
import sh.tinfoil.ehbp.sealFrames
import sh.tinfoil.ehbp.toHex
import sh.tinfoil.ehbp.vector
import java.io.ByteArrayInputStream
import java.io.IOException
import java.io.InputStream
import java.io.SequenceInputStream
import java.nio.ByteBuffer
import java.security.SecureRandom
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.TimeoutException
import okio.Pipe
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.test.assertFalse

fun streamBody(stream: InputStream): ResponseBody = object : ResponseBody() {
    private val src = stream.source().buffer()
    override fun contentType() = null
    override fun contentLength() = -1L
    override fun source(): BufferedSource = src
}

fun response(body: InputStream, vararg headers: Pair<String, String>, status: Int = 200): Response =
    Response.Builder()
        .request(Request.Builder().url("http://test.invalid/").build())
        .protocol(Protocol.HTTP_1_1).code(status).message("")
        .apply { headers.forEach { (k, v) -> addHeader(k, v) } }
        .body(streamBody(body))
        .build()

class SessionRecoveryTest {
    private val v = vector("response-decryption.json")
    private val token = SessionRecoveryToken(hex(v["exportedSecret"]!!), hex(v["requestEnc"]!!))
    private val nonceHex = v["responseNonce"]!!

    @Test
    fun tokenJsonRoundTrip() {
        val t = vector("session-recovery-token.json")
        val tok = SessionRecoveryToken(hex(t["exportedSecret"]!!), hex(t["requestEnc"]!!))
        assertEquals("""{"exportedSecret":"${t["exportedSecret"]}","requestEnc":"${t["requestEnc"]}"}""", tok.toJson())
        val back = SessionRecoveryToken.fromJson(tok.toJson())
        assertContentEquals(tok.exportedSecret, back.exportedSecret)
        assertContentEquals(tok.requestEnc, back.requestEnc)
    }

    @Test
    fun tokenUnmarshalRejectsMalformedFields() {
        val good = "ab".repeat(32)
        val bad = listOf("null", "[]", "{}", "7", "not json",
            """{"exportedSecret": "$good"}""",
            """{"exportedSecret": 7, "requestEnc": "$good"}""",
            """{"exportedSecret": "${"zz".repeat(32)}", "requestEnc": "$good"}""",
            """{"exportedSecret": "${good}0", "requestEnc": "$good"}""",
            """{"exportedSecret": "${"ab".repeat(16)}", "requestEnc": "$good"}""",
            """{"exportedSecret": "$good", "requestEnc": "${"ab".repeat(31)}"}""",
            """{"exportedSecret": null, "requestEnc": "$good"}""",
            "[".repeat(50_000)) // nested arrays overflow kotlinx's parser: still INVALID_TOKEN, not an Error
        for (j in bad) assertEquals(Code.InvalidToken, assertFailsWith<ProtocolError> { SessionRecoveryToken.fromJson(j) }.code, j)
    }

    @Test
    fun responseDecryptionInteropVector() {
        val resp = decryptResponseWithToken(response(ByteArrayInputStream(hex(v["encryptedResponse"]!!)), ResponseNonceHeader to nonceHex), token)
        assertEquals(v["plaintext"], resp.body!!.bytes().toHex())
    }

    @Test
    fun decryptResponseWithTokenClearsStaleContentLength() {
        val resp = decryptResponseWithToken(response(ByteArrayInputStream(sealFrames(aead(), ByteArray(0))), ResponseNonceHeader to nonceHex, "Content-Length" to "42"), token)
        assertNull(resp.header("Content-Length"))
        assertEquals(-1L, resp.body!!.contentLength())
        assertEquals(-1, resp.body!!.byteStream().read())
    }

    @Test
    fun decryptResponseWithTokenErrors() {
        val body = { ByteArrayInputStream(ByteArray(0)) }
        assertEquals(Code.MissingResponseNonce, assertFailsWith<ProtocolError> { decryptResponseWithToken(response(body()), token) }.code)
        assertEquals(Code.InvalidResponseNonce, assertFailsWith<ProtocolError> { decryptResponseWithToken(response(body(), ResponseNonceHeader to ""), token) }.code)
        assertEquals(Code.InvalidResponseNonce, assertFailsWith<ProtocolError> { decryptResponseWithToken(response(body(), ResponseNonceHeader to "zz"), token) }.code)
        assertEquals(Code.InvalidResponseNonce, assertFailsWith<ProtocolError> { decryptResponseWithToken(response(body(), ResponseNonceHeader to "ab".repeat(16)), token) }.code)
        assertEquals(Code.DuplicateResponseNonce, assertFailsWith<ProtocolError> {
            decryptResponseWithToken(response(body(), ResponseNonceHeader to nonceHex, ResponseNonceHeader to nonceHex), token)
        }.code)
    }

    /** One read: the plaintext of the next frame (okio's readNBytes would read ahead into the following frame). */
    private fun readFrame(body: InputStream) = ByteArray(64).let { String(it, 0, body.read(it)) }

    private fun aead() = deriveResponseKeys(token.exportedSecret, token.requestEnc, hex(nonceHex)).newResponseAEAD()
    private fun decrypt(framed: ByteArray) = decryptResponseWithToken(response(ByteArrayInputStream(framed), ResponseNonceHeader to nonceHex), token).body!!.byteStream()

    @Test
    fun successRequiresAnAuthenticatedFrame() {
        for (status in listOf(101, 200)) {
            for (framed in listOf(ByteArray(0), ByteArray(8))) {
                val resp = response(ByteArrayInputStream(framed), ResponseNonceHeader to nonceHex, status = status)
                assertEquals(Code.FramingTruncated, assertFailsWith<ProtocolError> { decryptResponseWithToken(resp, token) }.code)
            }
        }
        for (status in listOf(204, 205)) {
            val resp = response(ByteArrayInputStream(sealFrames(aead(), ByteArray(0))), ResponseNonceHeader to nonceHex, status = status)
            assertEquals(Code.FramingTruncated, assertFailsWith<ProtocolError> { decryptResponseWithToken(resp, token) }.code)
        }
        val error = response(ByteArrayInputStream(ByteArray(0)), ResponseNonceHeader to nonceHex, status = 503)
        decryptResponseWithToken(error, token).use { assertEquals(-1, it.body!!.byteStream().read()) }
    }

    @Test
    fun multiChunkWithEmptyFramesAndSmallReads() {
        val framed = ByteArray(4) + sealFrames(aead(), "hello ".toByteArray(), "world".toByteArray()) + ByteArray(8)
        val body = decrypt(framed)
        val out = StringBuilder()
        val one = ByteArray(1)
        while (body.read(one) > 0) out.append(one[0].toInt().toChar())
        assertEquals("hello world", out.toString())
    }

    @Test
    fun rejectsTruncatedFraming() {
        val framed = sealFrames(aead(), "hello".toByteArray())
        for (cut in listOf(1, 2, 3, framed.size - 1)) {
            // A cut inside the first frame fails before the response is returned.
            assertEquals(Code.FramingTruncated, assertFailsWith<ProtocolError> { decrypt(framed.copyOf(cut)) }.code, "cut=$cut")
            // A cut inside a later frame fails at read time, and the failure is terminal.
            val second = sealFrames(aead().also { it.seq = 1u }, "world".toByteArray())
            val body = decrypt(framed + second.copyOf(cut))
            assertEquals("hello", readFrame(body))
            assertEquals(Code.FramingTruncated, assertFailsWith<ProtocolError> { body.read() }.code, "cut=$cut")
            assertEquals(Code.FramingTruncated, assertFailsWith<ProtocolError> { body.read() }.code, "terminal")
        }
    }

    @Test
    fun rejectsOversizedChunkBeforeReading() {
        assertEquals(Code.ChunkTooLarge, assertFailsWith<ProtocolError> { decrypt(ByteBuffer.allocate(4).putInt((64 shl 20) + 1).array()) }.code)
        // 0xFFFFFFFF: negative as a signed Int
        assertEquals(Code.ChunkTooLarge, assertFailsWith<ProtocolError> { decrypt(byteArrayOf(-1, -1, -1, -1)) }.code)
        assertEquals(Code.FramingTruncated, assertFailsWith<ProtocolError> { decrypt(ByteBuffer.allocate(4).putInt(64 shl 20).array() + ByteArray(16)) }.code)
        // After the first frame, an oversized length fails at read time.
        val later = decrypt(sealFrames(aead(), "ok".toByteArray()) + byteArrayOf(-1, -1, -1, -1))
        assertEquals("ok", readFrame(later))
        assertEquals(Code.ChunkTooLarge, assertFailsWith<ProtocolError> { later.read() }.code)
    }

    @Test
    fun deliversBeforeSourceEofAndFailsClosedAfter() {
        val a = aead()
        val first = frame(a.seal("prefix".toByteArray()))
        val tampered = frame(a.seal("rest".toByteArray())).also { it[it.size - 1] = (it[it.size - 1].toInt() xor 1).toByte() }
        val blocking = object : InputStream() {
            override fun read(): Int = throw IOException("source reset")
        }
        val body = decryptResponseWithToken(response(SequenceInputStream(ByteArrayInputStream(first), blocking), ResponseNonceHeader to nonceHex), token).body!!.byteStream()
        val buf = ByteArray(64)
        assertEquals("prefix", String(buf, 0, body.read(buf)))
        assertEquals(Code.FramingTruncated, assertFailsWith<ProtocolError> { body.read(buf) }.code)

        val body2 = decrypt(first + tampered)
        assertEquals("prefix", String(buf, 0, body2.read(buf)))
        assertEquals(Code.AEADDecryptFailed, codeOf(assertFailsWith<IOException> { body2.read(buf) }))
        assertEquals(Code.AEADDecryptFailed, codeOf(assertFailsWith<IOException> { body2.read(buf) }))
    }

    @Test
    fun replayAndReorderFail() {
        val a = aead()
        val f0 = frame(a.seal("zero".toByteArray()))
        val f1 = frame(a.seal("one".toByteArray()))
        val replayed = decrypt(f0 + f0)
        assertEquals(Code.AEADDecryptFailed, assertFailsWith<ProtocolError> { replayed.readBytes() }.code)
        assertEquals(Code.AEADDecryptFailed, assertFailsWith<ProtocolError> { decrypt(f1 + f0) }.code)
    }


    // First-frame gate (SPEC 5.3): no status, headers or body reach the caller
    // until a frame has authenticated.

    /** An InputStream that records whether it was closed. */
    private class Tracked(bytes: ByteArray) : ByteArrayInputStream(bytes) {
        var closed = false
        override fun close() { closed = true; super.close() }
    }

    private fun randomNonce() = ByteArray(32).also { SecureRandom().nextBytes(it) }.toHex()

    @Test
    fun forgedSuccessWithGarbageFrameFailsBeforeReturning() {
        val garbage = frame(ByteArray(32).also { SecureRandom().nextBytes(it) })
        val src = Tracked(garbage)
        val e = assertFailsWith<ProtocolError> {
            decryptResponseWithToken(response(src, ResponseNonceHeader to randomNonce()), token)
        }
        assertEquals(Code.AEADDecryptFailed, e.code)
        assertTrue(src.closed, "a first-frame failure closes the upstream body")
    }

    @Test
    fun forgedSuccessWithEmptyBodyFailsBeforeReturning() {
        val src = Tracked(ByteArray(0))
        val e = assertFailsWith<ProtocolError> {
            decryptResponseWithToken(response(src, ResponseNonceHeader to randomNonce()), token)
        }
        assertEquals(Code.FramingTruncated, e.code)
        assertTrue(src.closed, "a body without a frame is closed")
    }

    @Test
    fun noContentWithNonceStillFails() {
        val resp = response(ByteArrayInputStream(ByteArray(0)), ResponseNonceHeader to randomNonce(), status = 204)
        assertEquals(Code.FramingTruncated, assertFailsWith<ProtocolError> { decryptResponseWithToken(resp, token) }.code)
    }

    @Test
    fun sealedErrorWithEmptyBodySucceeds() {
        for (status in listOf(404, 503)) {
            val resp = decryptResponseWithToken(response(ByteArrayInputStream(ByteArray(0)), ResponseNonceHeader to nonceHex, status = status), token)
            resp.use {
                assertEquals(status, it.code)
                assertEquals(-1, it.body!!.byteStream().read())
            }
        }
    }

    @Test
    fun sealedErrorWhoseFrameFailsFailsBeforeReturning() {
        val cases = mapOf(
            Code.AEADDecryptFailed to frame(ByteArray(32)),
            Code.FramingTruncated to ByteArray(3),
            Code.ChunkTooLarge to byteArrayOf(-1, -1, -1, -1),
        )
        for ((code, framed) in cases) {
            val src = Tracked(framed)
            val e = assertFailsWith<ProtocolError> {
                decryptResponseWithToken(response(src, ResponseNonceHeader to nonceHex, status = 500), token)
            }
            assertEquals(code, e.code)
            assertTrue(src.closed)
        }
    }

    @Test
    fun firstFrameFailureClosesUpstreamForEveryCause() {
        val cases = mapOf(
            Code.AEADDecryptFailed to frame(ByteArray(17)),
            Code.FramingTruncated to sealFrames(aead(), "hello".toByteArray()).let { it.copyOf(it.size - 1) },
            Code.ChunkTooLarge to ByteBuffer.allocate(4).putInt((64 shl 20) + 1).array(),
        )
        for ((code, framed) in cases) {
            val src = Tracked(framed)
            assertEquals(code, assertFailsWith<ProtocolError> {
                decryptResponseWithToken(response(src, ResponseNonceHeader to nonceHex), token)
            }.code)
            assertTrue(src.closed, "$code")
        }
        // A read error before the first frame is FRAMING_TRUNCATED and closes the source too.
        var closed = false
        val failing = object : InputStream() {
            override fun read(): Int = throw IOException("connection reset")
            override fun close() { closed = true }
        }
        assertEquals(Code.FramingTruncated, assertFailsWith<ProtocolError> {
            decryptResponseWithToken(response(failing, ResponseNonceHeader to nonceHex), token)
        }.code)
        assertTrue(closed)
    }

    @Test
    fun emptyFirstFrameReleasesTheResponseWhileTheNextIsHeldBack() {
        val a = aead()
        val pipe = Pipe(1L shl 20)
        val sink = pipe.sink.buffer()
        val exec = Executors.newSingleThreadExecutor()
        try {
            sink.write(frame(a.seal(ByteArray(0)))).flush()
            // The source stays open: decryption must return on the first frame alone.
            val resp = exec.submit<Response> {
                decryptResponseWithToken(response(pipe.source.buffer().inputStream(), ResponseNonceHeader to nonceHex), token)
            }.get(5, TimeUnit.SECONDS)
            assertEquals(200, resp.code)
            val body = resp.body!!.byteStream()
            val buf = ByteArray(64)

            // Nothing more has arrived, so a read blocks.
            val pending = exec.submit<Int> { body.read(buf) }
            assertFailsWith<TimeoutException> { pending.get(200, TimeUnit.MILLISECONDS) }
            assertFalse(pending.isDone)

            // The next frame is delivered as soon as it arrives, before EOF (sequence 1 follows the gate's 0).
            sink.write(frame(a.seal("second".toByteArray()))).flush()
            assertEquals("second", String(buf, 0, pending.get(5, TimeUnit.SECONDS)))

            sink.write(frame(a.seal("third".toByteArray()))).flush()
            assertEquals("third", String(buf, 0, exec.submit<Int> { body.read(buf) }.get(5, TimeUnit.SECONDS)))

            sink.close()
            assertEquals(-1, exec.submit<Int> { body.read(buf) }.get(5, TimeUnit.SECONDS))
        } finally {
            exec.shutdownNow()
        }
    }

    @Test
    fun laterCorruptFrameFailsAtReadTime() {
        val a = aead()
        val good = sealFrames(a, "one".toByteArray(), "two".toByteArray())
        val bad = frame(a.seal("three".toByteArray())).also { it[it.size - 1] = (it[it.size - 1].toInt() xor 1).toByte() }
        val src = Tracked(good + bad)
        val body = decryptResponseWithToken(response(src, ResponseNonceHeader to nonceHex), token).body!!
        val stream = body.byteStream()
        assertEquals("one", readFrame(stream))
        assertEquals("two", readFrame(stream))
        assertEquals(Code.AEADDecryptFailed, assertFailsWith<ProtocolError> { stream.read() }.code)
        body.close()
        assertTrue(src.closed)
    }

    @Test
    fun sequenceOverflowSurfaces() {
        val stream = DerivedStreamingDecryptReader(ByteArrayInputStream(frame(ByteArray(16))), aead().also { it.seq = ULong.MAX_VALUE })
        assertEquals(Code.SequenceOverflow, assertFailsWith<ProtocolError> { stream.read() }.code)
    }
}
