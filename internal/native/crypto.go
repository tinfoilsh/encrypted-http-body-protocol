// Package native is the Go native glue of the event-driven core
// (dafny/ehbp_events.dfy): three objects the core's actions drive, Crypto,
// Http and Session (one Dafny trait each, docs/ports.md section 1), and the
// pump of section 2 over the core's Perform with the runtime conversions.
// Nothing here decides anything.
package native

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"io"

	_dafny "github.com/tinfoilsh/encrypted-http-body-protocol/generated/go/dafny"
)

// crypto: one native call each, bytes in, bytes out. A failure is an empty
// result (or ok false for AeadOpen), which the core rejects by length.
// The stdlib: crypto/ecdh (its raw output; the core refuses an all-zero one), crypto/hmac,
// crypto/aes with crypto/cipher, crypto/rand.

// gcm is AES-256-GCM under key; the nonce must be the standard 12 bytes.
func gcm(key, nonce []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	g, err := cipher.NewGCM(block)
	if err == nil && len(nonce) != g.NonceSize() {
		return nil, errors.New("nonce length")
	}
	return g, err
}

// Rand is the source of the ephemeral KEM scalar; tests may replace it.
var Rand io.Reader = rand.Reader

func orNil(v []byte, err error) []byte {
	if err != nil {
		return nil
	}
	return v
}

func X25519(scalar []byte, point []byte) []byte {
	priv, errS := ecdh.X25519().NewPrivateKey(scalar)
	pub, errP := ecdh.X25519().NewPublicKey(point)
	if errS != nil || errP != nil {
		return nil
	}
	return orNil(priv.ECDH(pub))
}

func HmacSha256(key []byte, data []byte) []byte {
	m := hmac.New(sha256.New, key)
	m.Write(data)
	return m.Sum(nil)
}

func AeadSeal(key []byte, nonce []byte, plaintext []byte) []byte {
	g, err := gcm(key, nonce)
	if err != nil {
		return nil
	}
	return g.Seal(nil, nonce, plaintext, nil)
}

func AeadOpen(key []byte, nonce []byte, ciphertext []byte) (bool, []byte) {
	g, err := gcm(key, nonce)
	if err != nil {
		return false, nil
	}
	v, err := g.Open(nil, nonce, ciphertext, nil)
	return err == nil, v
}

func RandomBytes(length int) []byte {
	return orNil(io.ReadAll(io.LimitReader(Rand, int64(length))))
}

// Crypto is the core's Crypto trait: each method converts at the runtime
// boundary and calls one binding.
type Crypto struct{}

func (Crypto) String() string { return "Crypto" }
func (Crypto) X25519(scalar, point _dafny.Sequence) _dafny.Sequence {
	return Seq(X25519(Bytes(scalar), Bytes(point)))
}
func (Crypto) HmacSha256(key, data _dafny.Sequence) _dafny.Sequence {
	return Seq(HmacSha256(Bytes(key), Bytes(data)))
}
func (Crypto) AeadSeal(key, nonce, plaintext _dafny.Sequence) _dafny.Sequence {
	return Seq(AeadSeal(Bytes(key), Bytes(nonce), Bytes(plaintext)))
}
func (Crypto) AeadOpen(key, nonce, ciphertext _dafny.Sequence) (bool, _dafny.Sequence) {
	ok, plaintext := AeadOpen(Bytes(key), Bytes(nonce), Bytes(ciphertext))
	return ok, Seq(plaintext)
}
func (Crypto) RandomBytes(length _dafny.Int) _dafny.Sequence {
	return Seq(RandomBytes(length.Int()))
}
