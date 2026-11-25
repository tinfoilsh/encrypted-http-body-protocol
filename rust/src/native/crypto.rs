use aes_gcm::{
    aead::{Aead, KeyInit},
    Aes256Gcm, Nonce,
};
use dafny_runtime::{DynAny, Object, UpcastObject, UpcastObjectFn};
use ehbp_core::EHBPEvents as ev;
use ehbp_core::EHBP::Sequence;
use hmac::{Hmac, Mac};
use rand::{rngs::OsRng, TryRngCore};
use sha2::Sha256;

use super::pump::{bytes, seq};

// crypto: one native call each, bytes in, bytes out. A failure is an empty
// result (or ok false for aead_open), which the core rejects by length.
// x25519-dalek (its raw output; the core refuses an all-zero one), hmac with sha2, aes-gcm, rand's OsRng.

#[rustfmt::skip]
fn gcm(key: &[u8], nonce: &[u8]) -> Option<Aes256Gcm> {
    (nonce.len() == 12).then(|| Aes256Gcm::new_from_slice(key).ok()).flatten()
}

#[rustfmt::skip]
pub(crate) fn x25519(scalar: &[u8], point: &[u8]) -> Vec<u8> {
    let (scalar, point) = (<[u8; 32]>::try_from(scalar).ok(), <[u8; 32]>::try_from(point).ok());
    scalar.zip(point).map(|(s, p)| x25519_dalek::x25519(s, p).to_vec()).unwrap_or_default()
}

#[rustfmt::skip]
pub(crate) fn hmac_sha256(key: &[u8], data: &[u8]) -> Vec<u8> {
    <Hmac<Sha256> as Mac>::new_from_slice(key).ok().map(|mut mac| { mac.update(data); mac.finalize().into_bytes().to_vec() }).unwrap_or_default()
}

#[rustfmt::skip]
pub(crate) fn aead_seal(key: &[u8], nonce: &[u8], plaintext: &[u8]) -> Vec<u8> {
    gcm(key, nonce).and_then(|g| g.encrypt(Nonce::from_slice(nonce), plaintext).ok()).unwrap_or_default()
}

#[rustfmt::skip]
pub(crate) fn aead_open(key: &[u8], nonce: &[u8], ciphertext: &[u8]) -> (bool, Vec<u8>) {
    match gcm(key, nonce).and_then(|g| g.decrypt(Nonce::from_slice(nonce), ciphertext).ok()) { Some(v) => (true, v), None => (false, Vec::new()) }
}

#[rustfmt::skip]
pub(crate) fn random_bytes(length: usize) -> Vec<u8> {
    let mut out = vec![0; length];
    OsRng.try_fill_bytes(&mut out).ok().map(|()| out).unwrap_or_default()
}

/// The core's Crypto trait: each method converts at the runtime boundary and
/// calls one binding. `Crypto::object()` is the handle `PerformCrypto` takes.
pub(crate) struct Crypto;

#[rustfmt::skip]
impl Crypto {
    pub fn object() -> Object<dyn ev::Crypto> { UpcastObject::<dyn ev::Crypto>::upcast(Object::new(Crypto).as_ref()) }
}

#[rustfmt::skip]
impl ev::Crypto for Crypto {
    fn X25519(&self, scalar: &Sequence<u8>, point: &Sequence<u8>) -> Sequence<u8> { seq(&x25519(&bytes(scalar), &bytes(point))) }
    fn HmacSha256(&self, key: &Sequence<u8>, data: &Sequence<u8>) -> Sequence<u8> { seq(&hmac_sha256(&bytes(key), &bytes(data))) }
    fn AeadSeal(&self, key: &Sequence<u8>, nonce: &Sequence<u8>, plaintext: &Sequence<u8>) -> Sequence<u8> { seq(&aead_seal(&bytes(key), &bytes(nonce), &bytes(plaintext))) }
    fn AeadOpen(&self, key: &Sequence<u8>, nonce: &Sequence<u8>, ciphertext: &Sequence<u8>) -> (bool, Sequence<u8>) { let (ok, plaintext) = aead_open(&bytes(key), &bytes(nonce), &bytes(ciphertext)); (ok, seq(&plaintext)) }
    fn RandomBytes(&self, length: &ehbp_core::EHBP::nat) -> Sequence<u8> { seq(&random_bytes((*length).into())) }
}

impl UpcastObject<DynAny> for Crypto {
    UpcastObjectFn!(DynAny);
}
impl UpcastObject<dyn ev::Crypto> for Crypto {
    UpcastObjectFn!(dyn ev::Crypto);
}
