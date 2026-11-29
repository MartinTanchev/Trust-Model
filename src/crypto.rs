//! ML-DSA-65 keys, canonical signing encodings, and offline certificate verification.

use crate::model::{Capability, Certificate, CERT_VERSION};
use anyhow::{anyhow, bail, Context, Result};
use oqs::sig::{Algorithm, Sig};
use rand::RngCore;
use sha3::{Digest, Sha3_256};
use std::fmt;
use std::io::{Read, Write};
use std::path::Path;
use uuid::Uuid;

pub const ALGORITHM: Algorithm = Algorithm::MlDsa65;
pub const ALGORITHM_NAME: &str = "ML-DSA-65";

// FIPS 204 context strings. Each kind of signed message gets its own, so a
// signature made for one purpose can never be replayed as another.
pub const CTX_CERT: &[u8] = b"ai-ca/v1/certificate";
pub const CTX_REQUEST: &[u8] = b"ai-ca/v1/cert-request";
pub const CTX_HANDSHAKE: &[u8] = b"ai-ca/v1/handshake";
const CTX_KEY_CHECK: &[u8] = b"ai-ca/v1/key-check";

/// Allowed clock difference between bots, peers and the CA.
pub const CLOCK_SKEW_SECS: i64 = 120;

fn sig_impl() -> Result<Sig> {
    oqs::init();
    Sig::new(ALGORITHM).map_err(|e| anyhow!("failed to initialise {ALGORITHM_NAME}: {e:?}"))
}

// ============================================================================
// HASHING / RANDOMNESS / TIME
// ============================================================================

pub fn sha3_256(data: &[u8]) -> [u8; 32] {
    Sha3_256::digest(data).into()
}

/// Identifier of a public key: SHA3-256 of its bytes.
pub fn key_id(public_key: &[u8]) -> Vec<u8> {
    sha3_256(public_key).to_vec()
}

/// Stream a file through SHA3-256 (for model weights, which can be large).
pub fn hash_file(path: &Path) -> Result<[u8; 32]> {
    let mut file = std::fs::File::open(path).with_context(|| format!("failed to open {}", path.display()))?;
    let mut hasher = Sha3_256::new();
    let mut buf = vec![0u8; 1 << 16];
    loop {
        let n = file.read(&mut buf).context("failed to read model file")?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hasher.finalize().into())
}

pub fn random_bytes(n: usize) -> Vec<u8> {
    let mut v = vec![0u8; n];
    rand::rngs::OsRng.fill_bytes(&mut v);
    v
}

pub fn unix_now() -> i64 {
    chrono::Utc::now().timestamp()
}

// ============================================================================
// KEYS
// ============================================================================

/// An ML-DSA-65 keypair. Used both for the CA and for each bot.
pub struct KeyPair {
    public_key: Vec<u8>,
    secret_key: Vec<u8>,
}

impl fmt::Debug for KeyPair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KeyPair")
            .field("key_id", &hex::encode(self.key_id()))
            .finish_non_exhaustive()
    }
}

impl KeyPair {
    pub fn generate() -> Result<Self> {
        let sig = sig_impl()?;
        let (pk, sk) = sig
            .keypair()
            .map_err(|e| anyhow!("{ALGORITHM_NAME} key generation failed: {e:?}"))?;
        Ok(Self {
            public_key: pk.into_vec(),
            secret_key: sk.into_vec(),
        })
    }

    /// Build from raw bytes, checking lengths and that the two halves match.
    pub fn from_bytes(public_key: Vec<u8>, secret_key: Vec<u8>) -> Result<Self> {
        let sig = sig_impl()?;
        if sig.public_key_from_bytes(&public_key).is_none() {
            bail!("public key has the wrong length for {ALGORITHM_NAME}");
        }
        if sig.secret_key_from_bytes(&secret_key).is_none() {
            bail!("secret key has the wrong length for {ALGORITHM_NAME}");
        }
        let kp = Self { public_key, secret_key };
        let probe = kp.sign(CTX_KEY_CHECK, b"probe")?;
        if !verify(&kp.public_key, CTX_KEY_CHECK, b"probe", &probe)? {
            bail!("public and secret key do not belong together");
        }
        Ok(kp)
    }

    pub fn load(pub_path: &Path, sec_path: &Path) -> Result<Self> {
        let pk = read_hex_file(pub_path)?;
        let sk = read_hex_file(sec_path)?;
        Self::from_bytes(pk, sk)
    }

    /// Write both halves as hex. Refuses to overwrite existing files; the
    /// secret key file is created with mode 0600 on Unix.
    pub fn save_new(&self, pub_path: &Path, sec_path: &Path) -> Result<()> {
        write_new_file(pub_path, hex::encode(&self.public_key).as_bytes(), 0o644)?;
        write_new_file(sec_path, hex::encode(&self.secret_key).as_bytes(), 0o600)?;
        Ok(())
    }

    pub fn public_key(&self) -> &[u8] {
        &self.public_key
    }

    pub fn key_id(&self) -> Vec<u8> {
        key_id(&self.public_key)
    }

    pub fn sign(&self, ctx: &[u8], msg: &[u8]) -> Result<Vec<u8>> {
        let sig = sig_impl()?;
        let sk = sig
            .secret_key_from_bytes(&self.secret_key)
            .ok_or_else(|| anyhow!("invalid secret key"))?;
        let s = sig
            .sign_with_ctx_str(msg, ctx, sk)
            .map_err(|e| anyhow!("{ALGORITHM_NAME} signing failed: {e:?}"))?;
        Ok(s.into_vec())
    }
}

/// `Ok(false)` for a bad signature or malformed key/signature bytes;
/// `Err` only if liboqs itself cannot be initialised.
pub fn verify(public_key: &[u8], ctx: &[u8], msg: &[u8], signature: &[u8]) -> Result<bool> {
    let sig = sig_impl()?;
    let Some(pk) = sig.public_key_from_bytes(public_key) else {
        return Ok(false);
    };
    let Some(s) = sig.signature_from_bytes(signature) else {
        return Ok(false);
    };
    Ok(sig.verify_with_ctx_str(msg, s, ctx, pk).is_ok())
}

pub fn is_valid_public_key(public_key: &[u8]) -> bool {
    sig_impl()
        .map(|s| s.public_key_from_bytes(public_key).is_some())
        .unwrap_or(false)
}

pub fn read_hex_file(path: &Path) -> Result<Vec<u8>> {
    let text = std::fs::read_to_string(path).with_context(|| format!("failed to read {}", path.display()))?;
    hex::decode(text.trim()).with_context(|| format!("{} does not contain valid hex", path.display()))
}

pub fn write_new_file(path: &Path, data: &[u8], mode: u32) -> Result<()> {
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(mode);
    }
    #[cfg(not(unix))]
    let _ = mode;
    let mut f = opts
        .open(path)
        .with_context(|| format!("failed to create {} (refusing to overwrite)", path.display()))?;
    f.write_all(data)
        .with_context(|| format!("failed to write {}", path.display()))?;
    Ok(())
}

// ============================================================================
// CANONICAL ENCODING
// ============================================================================
//
// Signed bytes are a fixed binary layout, not JSON, so any implementation in
// any language can rebuild them exactly:
//   u8 / i64      big-endian, fixed width
//   bytes / str   u32 big-endian length, then the raw bytes (UTF-8 for str)
//   option<str>   0x00, or 0x01 followed by str
//   uuid          16 raw bytes
//   capabilities  u32 count, then each as str (its string form)

struct Enc(Vec<u8>);

impl Enc {
    fn new() -> Self {
        Enc(Vec::with_capacity(4096))
    }
    fn u8(&mut self, v: u8) -> &mut Self {
        self.0.push(v);
        self
    }
    fn i64(&mut self, v: i64) -> &mut Self {
        self.0.extend_from_slice(&v.to_be_bytes());
        self
    }
    fn bytes(&mut self, b: &[u8]) -> &mut Self {
        self.0.extend_from_slice(&(b.len() as u32).to_be_bytes());
        self.0.extend_from_slice(b);
        self
    }
    fn str(&mut self, s: &str) -> &mut Self {
        self.bytes(s.as_bytes())
    }
    fn opt_str(&mut self, s: Option<&str>) -> &mut Self {
        match s {
            None => self.u8(0),
            Some(s) => self.u8(1).str(s),
        }
    }
    fn uuid(&mut self, u: &Uuid) -> &mut Self {
        self.0.extend_from_slice(u.as_bytes());
        self
    }
    fn caps(&mut self, caps: &[Capability]) -> &mut Self {
        self.0.extend_from_slice(&(caps.len() as u32).to_be_bytes());
        for c in caps {
            self.str(&c.to_string());
        }
        self
    }
    fn finish(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.0)
    }
}

/// The "to be signed" bytes of a certificate: every field except the signature.
pub fn certificate_tbs(c: &Certificate) -> Vec<u8> {
    let mut e = Enc::new();
    e.u8(c.version)
        .uuid(&c.cert_id)
        .uuid(&c.agent_id)
        .uuid(&c.owner_id)
        .str(&c.agent_name)
        .bytes(&c.agent_public_key)
        .bytes(&c.model_hash)
        .opt_str(c.model_label.as_deref())
        .u8(c.trust_level.as_u8())
        .caps(&c.capabilities)
        .i64(c.not_before)
        .i64(c.not_after)
        .bytes(&c.issuer_key_id);
    e.finish()
}

/// Full certificate bytes (tbs plus signature), used in handshake transcripts.
pub fn certificate_bytes(c: &Certificate) -> Vec<u8> {
    let mut e = Enc::new();
    e.bytes(&certificate_tbs(c)).bytes(&c.signature);
    e.finish()
}

/// Bytes a bot signs to request a certificate. Includes the CA key id so a
/// request made for one CA cannot be replayed to another.
pub fn request_tbs(
    agent_id: &Uuid,
    timestamp: i64,
    nonce: &[u8],
    capabilities: &[Capability],
    issuer_key_id: &[u8],
) -> Vec<u8> {
    let mut e = Enc::new();
    e.uuid(agent_id)
        .i64(timestamp)
        .bytes(nonce)
        .caps(capabilities)
        .bytes(issuer_key_id);
    e.finish()
}

/// Length-prefixed SHA3-256 over several parts.
pub fn hash_parts(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Sha3_256::new();
    for p in parts {
        h.update((p.len() as u32).to_be_bytes());
        h.update(p);
    }
    h.finalize().into()
}

// ============================================================================
// CERTIFICATE SIGNING / VERIFICATION
// ============================================================================

/// Set `issuer_key_id` and `signature` on a fully populated certificate.
pub fn sign_certificate(ca: &KeyPair, cert: &mut Certificate) -> Result<()> {
    cert.issuer_key_id = ca.key_id();
    cert.signature = ca.sign(CTX_CERT, &certificate_tbs(cert))?;
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CertError {
    #[error("unsupported certificate version {0}")]
    UnsupportedVersion(u8),
    #[error("certificate was issued by a different CA")]
    WrongIssuer,
    #[error("certificate signature is invalid")]
    BadSignature,
    #[error("certificate is not valid yet")]
    NotYetValid,
    #[error("certificate has expired")]
    Expired,
    #[error("crypto error: {0}")]
    Crypto(String),
}

/// Offline check against a pinned CA public key. This is what a peer runs
/// before accepting a connection. It does not check revocation; for that,
/// ask the CA (`GET /certificates/:id/status`) or rely on short lifetimes.
pub fn verify_certificate(cert: &Certificate, ca_public_key: &[u8], now: i64) -> Result<(), CertError> {
    if cert.version != CERT_VERSION {
        return Err(CertError::UnsupportedVersion(cert.version));
    }
    // Always verify with the pinned key, never with anything the certificate supplies.
    if cert.issuer_key_id != key_id(ca_public_key) {
        return Err(CertError::WrongIssuer);
    }
    match verify(ca_public_key, CTX_CERT, &certificate_tbs(cert), &cert.signature) {
        Ok(true) => {}
        Ok(false) => return Err(CertError::BadSignature),
        Err(e) => return Err(CertError::Crypto(e.to_string())),
    }
    if now + CLOCK_SKEW_SECS < cert.not_before {
        return Err(CertError::NotYetValid);
    }
    if now >= cert.not_after {
        return Err(CertError::Expired);
    }
    Ok(())
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::model::TrustLevel;

    /// Issue a certificate without a database, for tests.
    pub(crate) fn test_cert(
        ca: &KeyPair,
        agent: &KeyPair,
        level: TrustLevel,
        caps: Vec<Capability>,
        now: i64,
    ) -> Certificate {
        let mut cert = Certificate {
            version: CERT_VERSION,
            cert_id: Uuid::new_v4(),
            agent_id: Uuid::new_v4(),
            owner_id: Uuid::new_v4(),
            agent_name: "test-bot".into(),
            agent_public_key: agent.public_key().to_vec(),
            model_hash: sha3_256(b"weights").to_vec(),
            model_label: Some("test-model".into()),
            trust_level: level,
            capabilities: crate::model::canonical_capabilities(&caps),
            not_before: now,
            not_after: now + level.validity_secs(),
            issuer_key_id: vec![],
            signature: vec![],
        };
        sign_certificate(ca, &mut cert).unwrap();
        cert
    }

    #[test]
    fn keypair_roundtrip_and_mismatch() {
        let a = KeyPair::generate().unwrap();
        let b = KeyPair::generate().unwrap();
        assert!(KeyPair::from_bytes(a.public_key.clone(), a.secret_key.clone()).is_ok());
        assert!(KeyPair::from_bytes(a.public_key.clone(), b.secret_key.clone()).is_err());
    }

    #[test]
    fn context_strings_separate_signatures() {
        let k = KeyPair::generate().unwrap();
        let s = k.sign(CTX_REQUEST, b"msg").unwrap();
        assert!(verify(k.public_key(), CTX_REQUEST, b"msg", &s).unwrap());
        assert!(!verify(k.public_key(), CTX_CERT, b"msg", &s).unwrap());
    }

    #[test]
    fn certificate_verifies_and_survives_json() {
        let ca = KeyPair::generate().unwrap();
        let bot = KeyPair::generate().unwrap();
        let now = unix_now();
        let cert = test_cert(&ca, &bot, TrustLevel::Registered, vec![Capability::ReadInventory], now);
        assert_eq!(verify_certificate(&cert, ca.public_key(), now), Ok(()));

        let json = serde_json::to_string(&cert).unwrap();
        let back: Certificate = serde_json::from_str(&json).unwrap();
        assert_eq!(verify_certificate(&back, ca.public_key(), now), Ok(()));
    }

    #[test]
    fn tampering_is_detected() {
        let ca = KeyPair::generate().unwrap();
        let bot = KeyPair::generate().unwrap();
        let now = unix_now();
        let mut cert = test_cert(&ca, &bot, TrustLevel::Registered, vec![], now);
        cert.capabilities.push(Capability::SpendMoney);
        assert_eq!(
            verify_certificate(&cert, ca.public_key(), now),
            Err(CertError::BadSignature)
        );
    }

    #[test]
    fn other_ca_and_expiry_are_rejected() {
        let ca = KeyPair::generate().unwrap();
        let rogue = KeyPair::generate().unwrap();
        let bot = KeyPair::generate().unwrap();
        let now = unix_now();
        let cert = test_cert(&rogue, &bot, TrustLevel::VerifiedOwner, vec![], now);
        assert_eq!(
            verify_certificate(&cert, ca.public_key(), now),
            Err(CertError::WrongIssuer)
        );

        let cert = test_cert(&ca, &bot, TrustLevel::Registered, vec![], now);
        let later = now + TrustLevel::Registered.validity_secs();
        assert_eq!(
            verify_certificate(&cert, ca.public_key(), later),
            Err(CertError::Expired)
        );
    }

    #[test]
    fn canonical_encoding_distinguishes_none_and_empty() {
        let ca = KeyPair::generate().unwrap();
        let bot = KeyPair::generate().unwrap();
        let now = unix_now();
        let mut a = test_cert(&ca, &bot, TrustLevel::Registered, vec![], now);
        let mut b = a.clone();
        a.model_label = None;
        b.model_label = Some(String::new());
        assert_ne!(certificate_tbs(&a), certificate_tbs(&b));
    }
}
