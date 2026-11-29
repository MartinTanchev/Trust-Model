//! Thin wrappers over audited RustCrypto primitives.
//!
//! - Signatures: ML-DSA-65 (FIPS 204), hedged (randomised) signing, and a
//!   distinct FIPS 204 context string for every kind of signed object.
//! - Key exchange: ML-KEM-768 (FIPS 203), ephemeral per connection.
//! - Hashing: SHA3-256; key derivation: SHAKE256 with length-prefixed inputs.
//! - Records: ChaCha20-Poly1305.

use crate::enc::{self, Reader, Writer};
use crate::error::{Error, Result};
use chacha20poly1305::aead::{Aead, Payload};
use chacha20poly1305::{ChaCha20Poly1305, KeyInit as _};
use ml_dsa::{EncodedVerifyingKey, ExpandedSigningKey, MlDsa65, B32};
use ml_kem::kem::{Decapsulate, Encapsulate, Kem};
use ml_kem::{KeyExport as _, MlKem768, TryKeyInit as _};
use sha3::{Digest, Sha3_256};
use shake::digest::{ExtendableOutput, Update, XofReader};
use shake::Shake256;
use std::fmt;
use std::path::Path;

pub const SIG_ALG: &str = "ML-DSA-65";
pub const KEM_ALG: &str = "ML-KEM-768";
pub const PUBLIC_KEY_LEN: usize = 1952;
pub const SIGNATURE_LEN: usize = 3309;
pub const KEM_EK_LEN: usize = 1184;
pub const KEM_CT_LEN: usize = 1088;

/// FIPS 204 context strings. A signature made for one purpose never verifies
/// as another.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ctx {
    Grant,
    Attestation,
    Checkpoint,
    Revocations,
    Handshake,
    #[cfg(test)]
    Test,
}

impl Ctx {
    fn bytes(self) -> &'static [u8] {
        match self {
            Ctx::Grant => b"tm/v1/grant",
            Ctx::Attestation => b"tm/v1/attestation",
            Ctx::Checkpoint => b"tm/v1/checkpoint",
            Ctx::Revocations => b"tm/v1/revocations",
            Ctx::Handshake => b"tm/v1/handshake",
            #[cfg(test)]
            Ctx::Test => b"tm/v1/test",
        }
    }
}

pub fn random<const N: usize>() -> Result<[u8; N]> {
    let mut b = [0u8; N];
    getrandom::fill(&mut b).map_err(|e| Error::crypto(format!("OS RNG failed: {e}")))?;
    Ok(b)
}

// ============================================================================
// HASHING / KDF
// ============================================================================

/// SHA3-256 over length-prefixed parts, with a domain label first.
pub fn hash(domain: &str, parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Sha3_256::new();
    for p in std::iter::once(domain.as_bytes()).chain(parts.iter().copied()) {
        Digest::update(&mut h, (p.len() as u32).to_be_bytes());
        Digest::update(&mut h, p);
    }
    h.finalize().into()
}

/// Raw SHA3-256 (Merkle tree nodes, file hashing).
pub fn sha3(data: &[u8]) -> [u8; 32] {
    Sha3_256::digest(data).into()
}

pub fn sha3_file(path: &Path) -> Result<[u8; 32]> {
    use std::io::Read;
    let mut f = std::fs::File::open(path)?;
    let mut h = Sha3_256::new();
    let mut buf = vec![0u8; 1 << 16];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        Digest::update(&mut h, &buf[..n]);
    }
    Ok(h.finalize().into())
}

/// SHAKE256-based KDF: `out = SHAKE256(lp("tm/v1/kdf") || lp(label) || lp(part)...)`.
pub fn kdf<const N: usize>(label: &str, parts: &[&[u8]]) -> [u8; N] {
    let mut x = Shake256::default();
    for p in [b"tm/v1/kdf".as_slice(), label.as_bytes()]
        .into_iter()
        .chain(parts.iter().copied())
    {
        x.update(&(p.len() as u32).to_be_bytes());
        x.update(p);
    }
    let mut out = [0u8; N];
    x.finalize_xof().read(&mut out);
    out
}

/// Constant-time equality.
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

// ============================================================================
// KEY IDS
// ============================================================================

/// Self-certifying identifier: SHA3-256 of the public key. A key id can only
/// ever name the key it was derived from, so nobody can re-point it.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct KeyId(pub [u8; 32]);

impl KeyId {
    pub fn of(public_key: &PublicKey) -> Self {
        Self(hash("tm/v1/key-id", &[&public_key.0]))
    }

    /// Short form for humans: first 12 characters after the prefix.
    pub fn short(&self) -> String {
        let s = self.to_string();
        s[..15].to_string()
    }

    pub fn parse(s: &str) -> Result<Self> {
        let body = s
            .trim()
            .strip_prefix("tm1")
            .ok_or_else(|| Error::decode("key id must start with tm1"))?;
        let bytes = enc::unbase32(body)?;
        Ok(Self(
            bytes.try_into().map_err(|_| Error::decode("key id has wrong length"))?,
        ))
    }
}

impl fmt::Display for KeyId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "tm1{}", enc::base32(&self.0))
    }
}

impl fmt::Debug for KeyId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "KeyId({})", self.short())
    }
}

// ============================================================================
// SIGNATURES
// ============================================================================

/// An ML-DSA-65 public key (validated encoding).
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct PublicKey(Vec<u8>);

impl PublicKey {
    pub fn from_bytes(b: &[u8]) -> Result<Self> {
        if b.len() != PUBLIC_KEY_LEN {
            return Err(Error::decode(format!(
                "{SIG_ALG} public key must be {PUBLIC_KEY_LEN} bytes"
            )));
        }
        Ok(Self(b.to_vec()))
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    pub fn id(&self) -> KeyId {
        KeyId::of(self)
    }

    /// True only for a valid signature over `msg` in context `ctx`.
    pub fn verify(&self, ctx: Ctx, msg: &[u8], sig: &[u8]) -> bool {
        let Ok(enc) = EncodedVerifyingKey::<MlDsa65>::try_from(&self.0[..]) else {
            return false;
        };
        let Ok(sig) = ml_dsa::Signature::<MlDsa65>::try_from(sig) else {
            return false;
        };
        ml_dsa::VerifyingKey::<MlDsa65>::decode(&enc).verify_with_context(msg, ctx.bytes(), &sig)
    }

    pub fn to_armor(&self) -> String {
        enc::armor("PUBLIC KEY", &self.0)
    }

    pub fn from_armor(text: &str) -> Result<Self> {
        Self::from_bytes(&enc::dearmor("PUBLIC KEY", text)?)
    }

    pub fn load(path: &Path) -> Result<Self> {
        let text =
            std::fs::read_to_string(path).map_err(|e| Error::decode(format!("cannot read {}: {e}", path.display())))?;
        Self::from_armor(&text)
    }
}

impl fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PublicKey({})", self.id().short())
    }
}

/// An ML-DSA-65 signing key, stored as its 32-byte FIPS 204 seed. The seed
/// and the expanded key are wiped on drop.
pub struct SigningKey {
    seed: [u8; 32],
    // Boxed: the expanded key is tens of KB and should not live on the stack.
    inner: Box<ExpandedSigningKey<MlDsa65>>,
    public: PublicKey,
}

impl Drop for SigningKey {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.seed);
    }
}

impl SigningKey {
    pub fn generate() -> Result<Self> {
        let mut seed = random::<32>()?;
        let k = Self::from_seed(&seed);
        zeroize::Zeroize::zeroize(&mut seed);
        Ok(k)
    }

    pub fn from_seed(seed: &[u8; 32]) -> Self {
        let inner = Box::new(ExpandedSigningKey::<MlDsa65>::from_seed(&B32::from(*seed)));
        let public = PublicKey(inner.verifying_key().encode().to_vec());
        Self {
            seed: *seed,
            inner,
            public,
        }
    }

    pub fn public(&self) -> &PublicKey {
        &self.public
    }

    pub fn id(&self) -> KeyId {
        self.public.id()
    }

    /// Hedged ML-DSA signing (fresh randomness mixed into each signature).
    pub fn sign(&self, ctx: Ctx, msg: &[u8]) -> Result<Vec<u8>> {
        let sig = self
            .inner
            .sign_randomized(msg, ctx.bytes(), &mut getrandom::SysRng)
            .map_err(|_| Error::crypto("ML-DSA signing failed"))?;
        Ok(sig.encode().to_vec())
    }

    /// Secret key file: armored `{version, alg, seed}`.
    pub fn to_armor(&self) -> String {
        let mut w = Writer::with_tag(b"tm/v1/secret-key");
        w.str(SIG_ALG).fixed(&self.seed);
        enc::armor("SECRET KEY", &w.finish())
    }

    pub fn from_armor(text: &str) -> Result<Self> {
        let raw = enc::dearmor("SECRET KEY", text)?;
        let mut r = Reader::expect_tag(&raw, b"tm/v1/secret-key")?;
        if r.str()? != SIG_ALG {
            return Err(Error::decode("unsupported secret key algorithm"));
        }
        let mut seed: [u8; 32] = r.fixed()?;
        r.finish()?;
        let k = Self::from_seed(&seed);
        zeroize::Zeroize::zeroize(&mut seed);
        Ok(k)
    }

    pub fn load(path: &Path) -> Result<Self> {
        let text =
            std::fs::read_to_string(path).map_err(|e| Error::decode(format!("cannot read {}: {e}", path.display())))?;
        Self::from_armor(&text)
    }

    /// Write `<prefix>.key` (mode 0600, never overwritten) and `<prefix>.pub`.
    pub fn save(&self, prefix: &Path) -> Result<()> {
        write_new(&with_ext(prefix, "key"), self.to_armor().as_bytes(), 0o600)?;
        write_new(&with_ext(prefix, "pub"), self.public.to_armor().as_bytes(), 0o644)?;
        Ok(())
    }
}

impl fmt::Debug for SigningKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SigningKey({})", self.id().short())
    }
}

pub fn with_ext(prefix: &Path, ext: &str) -> std::path::PathBuf {
    let mut s = prefix.as_os_str().to_owned();
    s.push(".");
    s.push(ext);
    s.into()
}

/// Create a file that must not exist yet.
pub fn write_new(path: &Path, data: &[u8], mode: u32) -> Result<()> {
    use std::io::Write;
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
        .map_err(|e| Error::decode(format!("cannot create {} (refusing to overwrite): {e}", path.display())))?;
    f.write_all(data)?;
    Ok(())
}

// ============================================================================
// KEM
// ============================================================================

/// Ephemeral ML-KEM-768 decapsulation key. Dropped (and zeroised by the
/// underlying crate) after one handshake, which gives forward secrecy.
pub struct KemSecret(<MlKem768 as Kem>::DecapsulationKey);

pub fn kem_generate() -> (KemSecret, Vec<u8>) {
    let (dk, ek) = MlKem768::generate_keypair();
    (KemSecret(dk), ek.to_bytes().to_vec())
}

/// Returns `(ciphertext, shared_secret)`.
pub fn kem_encapsulate(ek: &[u8]) -> Result<(Vec<u8>, [u8; 32])> {
    let ek = <MlKem768 as Kem>::EncapsulationKey::new_from_slice(ek)
        .map_err(|_| Error::crypto("invalid ML-KEM-768 encapsulation key"))?;
    let (ct, ss) = ek.encapsulate();
    Ok((ct.to_vec(), ss.into()))
}

impl KemSecret {
    pub fn decapsulate(&self, ct: &[u8]) -> Result<[u8; 32]> {
        let ss = self
            .0
            .decapsulate_slice(ct)
            .map_err(|_| Error::crypto("invalid ML-KEM-768 ciphertext"))?;
        Ok(ss.into())
    }
}

// ============================================================================
// AEAD
// ============================================================================

/// One direction of an encrypted record stream: ChaCha20-Poly1305 with a
/// 64-bit counter nonce. The counter never wraps (the stream errors first).
pub struct RecordKey {
    cipher: ChaCha20Poly1305,
    seq: u64,
}

impl RecordKey {
    pub fn new(key: [u8; 32]) -> Self {
        Self {
            cipher: ChaCha20Poly1305::new(&chacha20poly1305::Key::from(key)),
            seq: 0,
        }
    }

    fn nonce(seq: u64) -> chacha20poly1305::Nonce {
        let mut n = [0u8; 12];
        n[4..].copy_from_slice(&seq.to_be_bytes());
        chacha20poly1305::Nonce::from(n)
    }

    fn next(&mut self) -> Result<u64> {
        let s = self.seq;
        self.seq = s
            .checked_add(1)
            .filter(|&n| n < u64::MAX)
            .ok_or_else(|| Error::crypto("record counter exhausted"))?;
        Ok(s)
    }

    pub fn seal(&mut self, aad: &[u8], msg: &[u8]) -> Result<Vec<u8>> {
        let seq = self.next()?;
        let aad = [aad, &seq.to_be_bytes()].concat();
        self.cipher
            .encrypt(&Self::nonce(seq), Payload { msg, aad: &aad })
            .map_err(|_| Error::crypto("encryption failed"))
    }

    pub fn open(&mut self, aad: &[u8], ct: &[u8]) -> Result<Vec<u8>> {
        let seq = self.next()?;
        let aad = [aad, &seq.to_be_bytes()].concat();
        self.cipher
            .decrypt(&Self::nonce(seq), Payload { msg: ct, aad: &aad })
            .map_err(|_| Error::crypto("record authentication failed"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sign_verify_and_context_separation() {
        let k = SigningKey::generate().unwrap();
        let sig = k.sign(Ctx::Test, b"msg").unwrap();
        assert_eq!(sig.len(), SIGNATURE_LEN);
        assert!(k.public().verify(Ctx::Test, b"msg", &sig));
        assert!(!k.public().verify(Ctx::Grant, b"msg", &sig));
        assert!(!k.public().verify(Ctx::Test, b"msh", &sig));
        assert!(!k.public().verify(Ctx::Test, b"msg", &sig[1..]));
    }

    #[test]
    fn secret_key_armor_roundtrip() {
        let k = SigningKey::generate().unwrap();
        let k2 = SigningKey::from_armor(&k.to_armor()).unwrap();
        assert_eq!(k.public(), k2.public());
        let pk = PublicKey::from_armor(&k.public().to_armor()).unwrap();
        assert_eq!(&pk, k.public());
    }

    #[test]
    fn key_id_roundtrip() {
        let k = SigningKey::generate().unwrap();
        let id = k.id();
        assert_eq!(KeyId::parse(&id.to_string()).unwrap(), id);
        assert!(id.to_string().starts_with("tm1"));
    }

    #[test]
    fn kem_and_records() {
        let (dk, ek) = kem_generate();
        assert_eq!(ek.len(), KEM_EK_LEN);
        let (ct, ss1) = kem_encapsulate(&ek).unwrap();
        assert_eq!(ct.len(), KEM_CT_LEN);
        let ss2 = dk.decapsulate(&ct).unwrap();
        assert_eq!(ss1, ss2);

        let key: [u8; 32] = kdf("test", &[&ss1]);
        let (mut a, mut b) = (RecordKey::new(key), RecordKey::new(key));
        let c1 = a.seal(b"ad", b"one").unwrap();
        let c2 = a.seal(b"ad", b"two").unwrap();
        assert_eq!(b.open(b"ad", &c1).unwrap(), b"one");
        // Replaying c1 fails: the receiver's counter moved on.
        assert!(b.open(b"ad", &c1).is_err());
        let _ = c2;
    }
}
