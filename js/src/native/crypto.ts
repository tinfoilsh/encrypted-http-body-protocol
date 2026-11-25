// crypto: the five primitives of the JavaScript native glue (docs/ports.md
// section 1), bytes in and bytes out. WebCrypto is asynchronous, so there is
// no Crypto trait object here: pump.ts awaits each one in `perform`.
import { x25519 as curve } from '@noble/curves/ed25519.js';
import { EMPTY, core, num } from '../bundle.js';

// crypto: one native call each, bytes in, bytes out. A failure is an empty
// result (or ok false for aeadOpen), which the core rejects by length.
// X25519 is @noble/curves (raw output; the core refuses an all-zero one) because WebCrypto's X25519 is not
// universal; AES-GCM, HMAC-SHA256 and randomness are WebCrypto (crypto.subtle / getRandomValues).
// WebCrypto refuses an empty HMAC key; HMAC zero-pads keys to the block size, so 32 zero bytes is the same key.

const subtle = globalThis.crypto.subtle;
const buf = (b: Uint8Array): BufferSource => b as unknown as BufferSource;
const aesKey = (key: Uint8Array, nonce: Uint8Array, usage: KeyUsage): Promise<CryptoKey> => {
  if (nonce.length !== num(core.NonceLength)) throw new Error('nonce length'); // WebCrypto would accept any iv
  return subtle.importKey('raw', buf(key), 'AES-GCM', false, [usage]);
};

export function x25519(scalar: Uint8Array, point: Uint8Array): Uint8Array {
  try {
    return curve.getSharedSecret(scalar, point);
  } catch { return EMPTY; }
}

export async function hmacSha256(key: Uint8Array, data: Uint8Array): Promise<Uint8Array> {
  try {
    let k = await subtle.importKey('raw', buf(key.length ? key : new Uint8Array(32)), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
    return new Uint8Array(await subtle.sign('HMAC', k, buf(data)));
  } catch { return EMPTY; }
}

export async function aeadSeal(key: Uint8Array, nonce: Uint8Array, plaintext: Uint8Array): Promise<Uint8Array> {
  try {
    return new Uint8Array(await subtle.encrypt({ name: 'AES-GCM', iv: buf(nonce) }, await aesKey(key, nonce, 'encrypt'), buf(plaintext)));
  } catch { return EMPTY; }
}

export async function aeadOpen(key: Uint8Array, nonce: Uint8Array, ciphertext: Uint8Array): Promise<[boolean, Uint8Array]> {
  try {
    return [true, new Uint8Array(await subtle.decrypt({ name: 'AES-GCM', iv: buf(nonce) }, await aesKey(key, nonce, 'decrypt'), buf(ciphertext)))];
  } catch { return [false, EMPTY]; }
}

export function randomBytes(length: number): Uint8Array {
  try {
    return globalThis.crypto.getRandomValues(new Uint8Array(length));
  } catch { return EMPTY; }
}
