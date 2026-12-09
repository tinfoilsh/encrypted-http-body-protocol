use hpke::{
    aead::{AeadCtxS, AesGcm256},
    kdf::HkdfSha256,
    kem::{Kem, X25519HkdfSha256, XWing},
    setup_sender, Deserializable, OpModeS, Serializable,
};

use crate::{
    derive::frame_chunk,
    protocol::{
        AEAD_AES_256_GCM, EXPORT_LABEL, EXPORT_LENGTH, HPKE_REQUEST_INFO, KDF_HKDF_SHA256,
        KEM_MLKEM768_X25519, KEM_X25519_HKDF_SHA256, KEY_ID, MLKEM768_X25519_PUBLIC_KEY_LENGTH,
        REQUEST_ENC_LENGTH,
    },
    session::SessionRecoveryToken,
    Code, Error, Result,
};

type Aead = AesGcm256;
type Kdf = HkdfSha256;
#[cfg(test)]
type KemSuite = X25519HkdfSha256;

/// The server's KEM public key; the variant is the KEM (SPEC 3.2).
#[derive(Clone, Debug)]
#[allow(clippy::large_enum_variant)] // one identity per client, cloned rarely
enum PublicKey {
    X25519(<X25519HkdfSha256 as Kem>::PublicKey),
    Mlkem768X25519(<XWing as Kem>::PublicKey),
}

/// Supported KEMs, most preferred first (SPEC 3.2), with their Npk.
const SUPPORTED_KEMS: [(u16, usize); 2] = [
    (KEM_MLKEM768_X25519, MLKEM768_X25519_PUBLIC_KEY_LENGTH),
    (KEM_X25519_HKDF_SHA256, REQUEST_ENC_LENGTH),
];

fn kem_preference(kem_id: u16) -> usize {
    SUPPORTED_KEMS
        .iter()
        .position(|(id, _)| *id == kem_id)
        .unwrap_or(usize::MAX)
}

#[derive(Clone, Debug)]
pub struct ServerIdentity {
    key_id: u8,
    public_key: PublicKey,
}

impl ServerIdentity {
    /// Builds an identity from raw public key bytes; the KEM is MLKEM768-X25519
    /// for a 1216-byte key and DHKEM(X25519) for a 32-byte key.
    pub fn from_public_key_bytes(public_key: &[u8]) -> Result<Self> {
        let invalid = |err: hpke::HpkeError| {
            Error::Coded(
                Code::InvalidKeyConfig,
                format!("invalid public key: {err:?}"),
            )
        };
        let public_key = match public_key.len() {
            MLKEM768_X25519_PUBLIC_KEY_LENGTH => {
                PublicKey::Mlkem768X25519(Deserializable::from_bytes(public_key).map_err(invalid)?)
            }
            REQUEST_ENC_LENGTH => {
                PublicKey::X25519(Deserializable::from_bytes(public_key).map_err(invalid)?)
            }
            n => {
                return Err(Error::Coded(
                    Code::InvalidKeyConfig,
                    format!("public key must be {MLKEM768_X25519_PUBLIC_KEY_LENGTH} or {REQUEST_ENC_LENGTH} bytes, got {n}"),
                ))
            }
        };
        Ok(Self {
            key_id: KEY_ID,
            public_key,
        })
    }

    pub fn kem_id(&self) -> u16 {
        match self.public_key {
            PublicKey::X25519(_) => KEM_X25519_HKDF_SHA256,
            PublicKey::Mlkem768X25519(_) => KEM_MLKEM768_X25519,
        }
    }

    pub fn from_public_key_hex(public_key_hex: &str) -> Result<Self> {
        let public_key = hex::decode(public_key_hex).map_err(|err| {
            Error::Coded(
                Code::InvalidKeyConfig,
                format!("invalid public key hex: {err}"),
            )
        })?;
        Self::from_public_key_bytes(&public_key)
    }

    /// Parses the concatenated key_configs of a keys response and keeps the
    /// one with the most preferred supported KEM (SPEC 3.2). Parsing stops at
    /// a config whose KEM is unknown, since its public key length is unknown.
    pub fn unmarshal_public_config(data: &[u8]) -> Result<Self> {
        let mut offset = 0usize;
        let mut best: Option<Self> = None;
        loop {
            match Self::parse_config(data, &mut offset)? {
                Ok(identity) => {
                    if best.as_ref().is_none_or(|b| {
                        kem_preference(identity.kem_id()) < kem_preference(b.kem_id())
                    }) {
                        best = Some(identity);
                    }
                }
                Err(kem_id) => {
                    return best.ok_or_else(|| {
                        Error::Coded(
                            Code::UnsupportedSuite,
                            format!("unsupported KEM: 0x{kem_id:04x}"),
                        )
                    })
                }
            }
            if offset >= data.len() {
                return Ok(best.expect("at least one config parsed"));
            }
        }
    }

    /// Reads one key_config at `offset`; `Ok(Err(kem_id))` means the KEM is not supported.
    fn parse_config(data: &[u8], offset: &mut usize) -> Result<std::result::Result<Self, u16>> {
        let key_id = *data
            .get(*offset)
            .ok_or_else(|| Error::Coded(Code::InvalidKeyConfig, "missing key id".into()))?;
        *offset += 1;

        let kem_id = read_u16(data, offset, "KEM id")?;
        let Some((_, public_key_len)) = SUPPORTED_KEMS.iter().find(|(id, _)| *id == kem_id) else {
            return Ok(Err(kem_id));
        };

        let public_key_end = offset.checked_add(*public_key_len).ok_or_else(|| {
            Error::Coded(Code::InvalidKeyConfig, "public key offset overflow".into())
        })?;
        if public_key_end > data.len() {
            return Err(Error::Coded(
                Code::InvalidKeyConfig,
                "truncated public key".into(),
            ));
        }
        let public_key_bytes = &data[*offset..public_key_end];
        *offset = public_key_end;

        let suites_len = read_u16(data, offset, "cipher suites length")? as usize;
        if suites_len == 0 {
            return Err(Error::Coded(
                Code::InvalidKeyConfig,
                "no cipher suites found in config".into(),
            ));
        }
        if !suites_len.is_multiple_of(4) {
            return Err(Error::Coded(
                Code::InvalidKeyConfig,
                "cipher suites length must be a multiple of 4".into(),
            ));
        }
        let suites_end = offset.checked_add(suites_len).ok_or_else(|| {
            Error::Coded(
                Code::InvalidKeyConfig,
                "cipher suites offset overflow".into(),
            )
        })?;
        if suites_end > data.len() {
            return Err(Error::Coded(
                Code::InvalidKeyConfig,
                "truncated cipher suites".into(),
            ));
        }
        if suites_len != 4 {
            return Err(Error::Coded(
                Code::UnsupportedSuite,
                format!("expected exactly one cipher suite, got {}", suites_len / 4),
            ));
        }

        let kdf_id = read_u16(data, offset, "KDF id")?;
        let aead_id = read_u16(data, offset, "AEAD id")?;
        if kdf_id != KDF_HKDF_SHA256 || aead_id != AEAD_AES_256_GCM {
            return Err(Error::Coded(
                Code::UnsupportedSuite,
                format!("unsupported cipher suite: KDF=0x{kdf_id:04x}, AEAD=0x{aead_id:04x}"),
            ));
        }

        let mut identity = Self::from_public_key_bytes(public_key_bytes)?;
        identity.key_id = key_id;
        Ok(Ok(identity))
    }

    pub fn marshal_public_config(&self) -> Vec<u8> {
        let public_key = self.public_key_bytes();
        let mut out = Vec::with_capacity(1 + 2 + public_key.len() + 2 + 4);
        out.push(self.key_id);
        out.extend_from_slice(&self.kem_id().to_be_bytes());
        out.extend_from_slice(&public_key);
        out.extend_from_slice(&(4u16).to_be_bytes());
        out.extend_from_slice(&KDF_HKDF_SHA256.to_be_bytes());
        out.extend_from_slice(&AEAD_AES_256_GCM.to_be_bytes());
        out
    }

    pub fn public_key_bytes(&self) -> Vec<u8> {
        match &self.public_key {
            PublicKey::X25519(pk) => pk.to_bytes().to_vec(),
            PublicKey::Mlkem768X25519(pk) => pk.to_bytes().to_vec(),
        }
    }

    pub fn public_key_hex(&self) -> String {
        hex::encode(self.public_key_bytes())
    }

    pub(crate) fn encrypt_request_body(
        &self,
        plaintext: &[u8],
    ) -> Result<Option<EncryptedRequest>> {
        if plaintext.is_empty() {
            return Ok(None);
        }

        let mut encryptor = self.request_encryptor()?;
        let body = encryptor.encrypt_chunk(plaintext)?;

        Ok(Some(EncryptedRequest {
            encapsulated_key: encryptor.encapsulated_key,
            body,
            token: encryptor.token,
        }))
    }

    pub(crate) fn request_encryptor(&self) -> Result<RequestEncryptor> {
        match &self.public_key {
            PublicKey::X25519(pk) => {
                setup::<X25519HkdfSha256>(pk).map(|(enc, token, sender)| RequestEncryptor {
                    encapsulated_key: enc,
                    token,
                    sender: Sender::X25519(sender),
                })
            }
            PublicKey::Mlkem768X25519(pk) => {
                setup::<XWing>(pk).map(|(enc, token, sender)| RequestEncryptor {
                    encapsulated_key: enc,
                    token,
                    sender: Sender::Mlkem768X25519(sender),
                })
            }
        }
    }
}

type Setup<K> = (Vec<u8>, SessionRecoveryToken, AeadCtxS<Aead, Kdf, K>);

fn setup<K: Kem>(public_key: &K::PublicKey) -> Result<Setup<K>> {
    let (enc, sender) = setup_sender::<Aead, Kdf, K>(&OpModeS::Base, public_key, HPKE_REQUEST_INFO)
        .map_err(|err| {
            Error::Coded(
                Code::HpkeSetupFailed,
                format!("failed to set up sender: {err:?}"),
            )
        })?;

    let mut exported_secret = vec![0u8; EXPORT_LENGTH];
    sender
        .export(EXPORT_LABEL, &mut exported_secret)
        .map_err(|err| {
            Error::Coded(
                Code::HpkeSetupFailed,
                format!("failed to export response secret: {err:?}"),
            )
        })?;

    let request_enc = enc.to_bytes().to_vec();
    let token = SessionRecoveryToken::new(exported_secret, request_enc.clone())?;
    Ok((request_enc, token, sender))
}

enum Sender {
    X25519(AeadCtxS<Aead, Kdf, X25519HkdfSha256>),
    Mlkem768X25519(AeadCtxS<Aead, Kdf, XWing>),
}

impl Sender {
    fn seal(&mut self, plaintext: &[u8]) -> std::result::Result<Vec<u8>, hpke::HpkeError> {
        match self {
            Sender::X25519(s) => s.seal(plaintext, &[]),
            Sender::Mlkem768X25519(s) => s.seal(plaintext, &[]),
        }
    }
}

pub(crate) struct RequestEncryptor {
    pub encapsulated_key: Vec<u8>,
    pub token: SessionRecoveryToken,
    sender: Sender,
}

/// Plaintext bytes per request frame (SPEC 4.3). Bounded so a receiver can
/// authenticate and release one frame at a time with bounded memory.
pub const REQUEST_FRAME_SIZE: usize = 64 * 1024;

impl RequestEncryptor {
    /// Seals `plaintext` as one or more consecutive frames of at most
    /// `REQUEST_FRAME_SIZE` plaintext bytes each, reusing the sender context.
    pub fn encrypt_chunk(&mut self, plaintext: &[u8]) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        for piece in plaintext.chunks(REQUEST_FRAME_SIZE) {
            out.extend_from_slice(&self.encrypt_frame(piece)?);
        }
        Ok(out)
    }

    /// Seals one frame. `piece` must be at most `REQUEST_FRAME_SIZE` bytes;
    /// streaming callers slice their input so memory never exceeds one frame.
    pub fn encrypt_frame(&mut self, piece: &[u8]) -> Result<Vec<u8>> {
        debug_assert!(piece.len() <= REQUEST_FRAME_SIZE);
        let ciphertext = self.sender.seal(piece).map_err(|err| {
            Error::Coded(
                Code::HpkeSetupFailed,
                format!("failed to seal request body: {err:?}"),
            )
        })?;
        frame_chunk(&ciphertext)
    }
}

pub(crate) struct EncryptedRequest {
    pub encapsulated_key: Vec<u8>,
    pub body: Vec<u8>,
    pub token: SessionRecoveryToken,
}

fn read_u16(data: &[u8], offset: &mut usize, field: &str) -> Result<u16> {
    if data.len().saturating_sub(*offset) < 2 {
        return Err(Error::Coded(
            Code::InvalidKeyConfig,
            format!("missing {field}"),
        ));
    }
    let value = u16::from_be_bytes([data[*offset], data[*offset + 1]]);
    *offset += 2;
    Ok(value)
}

#[cfg(test)]
mod tests {
    use super::*;
    use hpke::{setup_receiver, OpModeR};

    #[test]
    fn rejects_config_with_more_than_one_suite() {
        let mut config = vec![0u8, 0x00, 0x20];
        config.extend_from_slice(&[7u8; 32]);
        config.extend_from_slice(&[0x00, 0x08, 0x00, 0x01, 0x00, 0x02, 0x00, 0x01, 0x00, 0x02]);
        let err = ServerIdentity::unmarshal_public_config(&config).unwrap_err();
        assert_eq!(err.code(), Some(Code::UnsupportedSuite));
    }

    fn x25519_identity(public_key: <KemSuite as Kem>::PublicKey) -> ServerIdentity {
        ServerIdentity {
            key_id: KEY_ID,
            public_key: PublicKey::X25519(public_key),
        }
    }

    #[test]
    fn encrypts_request_body_for_mlkem768_x25519_receiver() {
        let (private_key, public_key) = XWing::gen_keypair();
        let identity = ServerIdentity::from_public_key_bytes(&public_key.to_bytes()).unwrap();
        assert_eq!(identity.kem_id(), KEM_MLKEM768_X25519);

        let encrypted = identity.encrypt_request_body(b"hello pq").unwrap().unwrap();
        assert_eq!(encrypted.encapsulated_key.len(), 1120);

        let encapped_key =
            <XWing as Kem>::EncappedKey::from_bytes(&encrypted.encapsulated_key).unwrap();
        let mut receiver = setup_receiver::<Aead, Kdf, XWing>(
            &OpModeR::Base,
            &private_key,
            &encapped_key,
            HPKE_REQUEST_INFO,
        )
        .unwrap();
        let chunk_len = u32::from_be_bytes(encrypted.body[..4].try_into().unwrap()) as usize;
        let plaintext = receiver
            .open(&encrypted.body[4..4 + chunk_len], &[])
            .unwrap();
        assert_eq!(plaintext, b"hello pq");

        let mut exported_secret = vec![0u8; EXPORT_LENGTH];
        receiver.export(EXPORT_LABEL, &mut exported_secret).unwrap();
        assert_eq!(encrypted.token.exported_secret, exported_secret);
    }

    #[test]
    fn prefers_mlkem768_x25519_config_regardless_of_order() {
        let (_, x) = KemSuite::gen_keypair();
        let (_, pq) = XWing::gen_keypair();
        let x_cfg = x25519_identity(x).marshal_public_config();
        let pq_cfg = ServerIdentity::from_public_key_bytes(&pq.to_bytes())
            .unwrap()
            .marshal_public_config();
        for data in [
            [x_cfg.clone(), pq_cfg.clone()].concat(),
            [pq_cfg, x_cfg].concat(),
        ] {
            let id = ServerIdentity::unmarshal_public_config(&data).unwrap();
            assert_eq!(id.kem_id(), KEM_MLKEM768_X25519);
            assert_eq!(id.public_key_bytes(), pq.to_bytes().to_vec());
        }
    }

    #[test]
    fn encrypts_request_body_for_hpke_receiver() {
        let (private_key, public_key) = KemSuite::gen_keypair();
        let identity = x25519_identity(public_key);

        let encrypted = identity
            .encrypt_request_body(b"hello rust")
            .unwrap()
            .expect("non-empty bodies are encrypted");

        let encapped_key =
            <KemSuite as Kem>::EncappedKey::from_bytes(&encrypted.encapsulated_key).unwrap();
        let mut receiver = setup_receiver::<Aead, Kdf, KemSuite>(
            &OpModeR::Base,
            &private_key,
            &encapped_key,
            HPKE_REQUEST_INFO,
        )
        .unwrap();

        let chunk_len = u32::from_be_bytes([
            encrypted.body[0],
            encrypted.body[1],
            encrypted.body[2],
            encrypted.body[3],
        ]) as usize;
        let plaintext = receiver
            .open(&encrypted.body[4..4 + chunk_len], &[])
            .unwrap();

        let mut exported_secret = vec![0u8; EXPORT_LENGTH];
        receiver.export(EXPORT_LABEL, &mut exported_secret).unwrap();

        assert_eq!(plaintext, b"hello rust");
        assert_eq!(encrypted.token.exported_secret, exported_secret);
        assert_eq!(encrypted.token.request_enc, encrypted.encapsulated_key);
    }

    #[test]
    fn large_request_body_is_split_into_bounded_frames() {
        let (private_key, public_key) = KemSuite::gen_keypair();
        let identity = x25519_identity(public_key);
        let plaintext: Vec<u8> = (0..200 * 1024).map(|i| i as u8).collect();
        let encrypted = identity.encrypt_request_body(&plaintext).unwrap().unwrap();

        let encapped_key =
            <KemSuite as Kem>::EncappedKey::from_bytes(&encrypted.encapsulated_key).unwrap();
        let mut receiver = setup_receiver::<Aead, Kdf, KemSuite>(
            &OpModeR::Base,
            &private_key,
            &encapped_key,
            HPKE_REQUEST_INFO,
        )
        .unwrap();
        let mut offset = 0;
        let mut frames = 0;
        let mut opened = Vec::new();
        while offset < encrypted.body.len() {
            let len =
                u32::from_be_bytes(encrypted.body[offset..offset + 4].try_into().unwrap()) as usize;
            offset += 4;
            assert!(len <= REQUEST_FRAME_SIZE + 16, "frame exceeds the bound");
            opened.extend(
                receiver
                    .open(&encrypted.body[offset..offset + len], &[])
                    .unwrap(),
            );
            offset += len;
            frames += 1;
        }
        assert_eq!(frames, 200 * 1024 / REQUEST_FRAME_SIZE + 1); // 64+64+64+8 KiB
        assert_eq!(opened, plaintext);
    }

    #[test]
    fn empty_request_body_is_plaintext() {
        let (_, public_key) = KemSuite::gen_keypair();
        let identity = x25519_identity(public_key);

        assert!(identity.encrypt_request_body(b"").unwrap().is_none());
    }

    #[test]
    fn encrypts_multiple_request_chunks_in_one_context() {
        let (private_key, public_key) = KemSuite::gen_keypair();
        let identity = x25519_identity(public_key);
        let mut encryptor = identity.request_encryptor().unwrap();
        let first = encryptor.encrypt_chunk(b"hello ").unwrap();
        let second = encryptor.encrypt_chunk(b"stream").unwrap();

        let encapped_key =
            <KemSuite as Kem>::EncappedKey::from_bytes(&encryptor.encapsulated_key).unwrap();
        let mut receiver = setup_receiver::<Aead, Kdf, KemSuite>(
            &OpModeR::Base,
            &private_key,
            &encapped_key,
            HPKE_REQUEST_INFO,
        )
        .unwrap();

        let open = |receiver: &mut hpke::aead::AeadCtxR<Aead, Kdf, KemSuite>, frame: &[u8]| {
            let chunk_len = u32::from_be_bytes([frame[0], frame[1], frame[2], frame[3]]) as usize;
            receiver.open(&frame[4..4 + chunk_len], &[]).unwrap()
        };

        assert_eq!(open(&mut receiver, &first), b"hello ");
        assert_eq!(open(&mut receiver, &second), b"stream");
    }
}
