//! Mutual authentication between two certified bots (or a bot and a service)
//! before they talk. This is the "needs a certificate to make network
//! connections" part: a peer running this refuses anyone without a valid
//! certificate from the pinned CA, with the right level and capabilities, who
//! can also prove they hold the certificate's key.
//!
//! Protocol (length-prefixed JSON frames, any byte stream):
//!   C -> S  ClientHello  { cert_c, nonce_c }
//!   S -> C  ServerHello  { cert_s, nonce_s, sig_s }   or Reject
//!   C -> S  ClientFinish { sig_c }
//!   S -> C  Accept                                    or Reject
//!
//!   transcript = H(cert_c, nonce_c, cert_s, nonce_s)
//!   sig_s = Sign(sk_s, ctx="ai-ca/v1/handshake", "server" || transcript)
//!   sig_c = Sign(sk_c, ctx="ai-ca/v1/handshake", "client" || transcript)
//!
//! Fresh nonces from both sides stop replay; the role labels stop reflection.
//!
//! Scope: this authenticates the peers. It does not encrypt or bind the rest
//! of the connection, so run it over TLS (or add a key exchange) before
//! trusting bytes that follow it on an untrusted network.

use crate::crypto::{self, KeyPair, CTX_HANDSHAKE};
use crate::model::{hex_bytes, Capability, Certificate, TrustLevel};
use anyhow::{anyhow, bail, Context, Result};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

const MAX_FRAME: usize = 64 * 1024;
const NONCE_LEN: usize = 32;

/// What a peer demands of the other side.
#[derive(Debug, Clone)]
pub struct PeerPolicy {
    pub ca_public_key: Vec<u8>,
    pub min_level: TrustLevel,
    pub required: Vec<Capability>,
}

impl PeerPolicy {
    pub fn new(ca_public_key: Vec<u8>) -> Self {
        Self {
            ca_public_key,
            min_level: TrustLevel::Registered,
            required: Vec::new(),
        }
    }

    pub fn check(&self, cert: &Certificate, now: i64) -> Result<()> {
        crypto::verify_certificate(cert, &self.ca_public_key, now).map_err(|e| anyhow!("certificate rejected: {e}"))?;
        if cert.trust_level < self.min_level {
            bail!("certificate is {}, need at least {}", cert.trust_level, self.min_level);
        }
        for cap in &self.required {
            if !cert.has_capability(cap) {
                bail!("certificate lacks required capability '{cap}'");
            }
        }
        Ok(())
    }
}

/// This bot's own certificate and key.
pub struct Identity {
    pub cert: Certificate,
    pub key: KeyPair,
}

impl Identity {
    pub fn new(cert: Certificate, key: KeyPair) -> Result<Self> {
        if cert.agent_public_key != key.public_key() {
            bail!("certificate was issued for a different key");
        }
        Ok(Self { cert, key })
    }
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum Msg {
    ClientHello {
        cert: Certificate,
        #[serde(with = "hex_bytes")]
        nonce: Vec<u8>,
    },
    ServerHello {
        cert: Certificate,
        #[serde(with = "hex_bytes")]
        nonce: Vec<u8>,
        #[serde(with = "hex_bytes")]
        signature: Vec<u8>,
    },
    ClientFinish {
        #[serde(with = "hex_bytes")]
        signature: Vec<u8>,
    },
    Accept,
    Reject {
        reason: String,
    },
}

pub async fn write_frame<W, T>(w: &mut W, msg: &T) -> Result<()>
where
    W: AsyncWrite + Unpin,
    T: Serialize,
{
    let data = serde_json::to_vec(msg)?;
    if data.len() > MAX_FRAME {
        bail!("frame too large ({} bytes)", data.len());
    }
    w.write_u32(data.len() as u32).await?;
    w.write_all(&data).await?;
    w.flush().await?;
    Ok(())
}

pub async fn read_frame<R, T>(r: &mut R) -> Result<T>
where
    R: AsyncRead + Unpin,
    T: DeserializeOwned,
{
    let len = r.read_u32().await.context("connection closed")? as usize;
    if len > MAX_FRAME {
        bail!("frame too large ({len} bytes)");
    }
    let mut buf = vec![0u8; len];
    r.read_exact(&mut buf).await.context("connection closed mid-frame")?;
    serde_json::from_slice(&buf).context("malformed frame")
}

fn transcript(cert_c: &Certificate, nonce_c: &[u8], cert_s: &Certificate, nonce_s: &[u8]) -> [u8; 32] {
    let c = crypto::certificate_bytes(cert_c);
    let s = crypto::certificate_bytes(cert_s);
    crypto::hash_parts(&[c.as_slice(), nonce_c, s.as_slice(), nonce_s])
}

fn role_message(role: &[u8], transcript: &[u8; 32]) -> Vec<u8> {
    [role, transcript.as_slice()].concat()
}

async fn reject<S>(stream: &mut S, reason: String) -> anyhow::Error
where
    S: AsyncWrite + Unpin,
{
    // Best effort: the peer may already be gone.
    let _ = write_frame(stream, &Msg::Reject { reason: reason.clone() }).await;
    anyhow!(reason)
}

/// Run as the connecting side. Returns the verified peer certificate.
pub async fn client_handshake<S>(stream: &mut S, me: &Identity, policy: &PeerPolicy) -> Result<Certificate>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let nonce_c = crypto::random_bytes(NONCE_LEN);
    write_frame(
        &mut *stream,
        &Msg::ClientHello {
            cert: me.cert.clone(),
            nonce: nonce_c.clone(),
        },
    )
    .await?;

    let (cert_s, nonce_s, sig_s) = match read_frame::<_, Msg>(&mut *stream).await? {
        Msg::ServerHello { cert, nonce, signature } => (cert, nonce, signature),
        Msg::Reject { reason } => bail!("server rejected us: {reason}"),
        _ => bail!("unexpected message from server"),
    };
    if nonce_s.len() != NONCE_LEN {
        return Err(reject(&mut *stream, "bad nonce length".into()).await);
    }
    if let Err(e) = policy.check(&cert_s, crypto::unix_now()) {
        return Err(reject(&mut *stream, format!("server {e}")).await);
    }

    let t = transcript(&me.cert, &nonce_c, &cert_s, &nonce_s);
    if !crypto::verify(
        &cert_s.agent_public_key,
        CTX_HANDSHAKE,
        &role_message(b"server", &t),
        &sig_s,
    )? {
        return Err(reject(
            &mut *stream,
            "server did not prove possession of its certificate key".into(),
        )
        .await);
    }

    let sig_c = me.key.sign(CTX_HANDSHAKE, &role_message(b"client", &t))?;
    write_frame(&mut *stream, &Msg::ClientFinish { signature: sig_c }).await?;

    match read_frame::<_, Msg>(&mut *stream).await? {
        Msg::Accept => Ok(cert_s),
        Msg::Reject { reason } => bail!("server rejected us: {reason}"),
        _ => bail!("unexpected message from server"),
    }
}

/// Run as the accepting side. Returns the verified peer certificate.
pub async fn server_handshake<S>(stream: &mut S, me: &Identity, policy: &PeerPolicy) -> Result<Certificate>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let (cert_c, nonce_c) = match read_frame::<_, Msg>(&mut *stream).await? {
        Msg::ClientHello { cert, nonce } => (cert, nonce),
        _ => return Err(reject(&mut *stream, "expected client_hello".into()).await),
    };
    if nonce_c.len() != NONCE_LEN {
        return Err(reject(&mut *stream, "bad nonce length".into()).await);
    }
    if let Err(e) = policy.check(&cert_c, crypto::unix_now()) {
        return Err(reject(&mut *stream, format!("client {e}")).await);
    }

    let nonce_s = crypto::random_bytes(NONCE_LEN);
    let t = transcript(&cert_c, &nonce_c, &me.cert, &nonce_s);
    let sig_s = me.key.sign(CTX_HANDSHAKE, &role_message(b"server", &t))?;
    write_frame(
        &mut *stream,
        &Msg::ServerHello {
            cert: me.cert.clone(),
            nonce: nonce_s,
            signature: sig_s,
        },
    )
    .await?;

    let sig_c = match read_frame::<_, Msg>(&mut *stream).await? {
        Msg::ClientFinish { signature } => signature,
        Msg::Reject { reason } => bail!("client rejected us: {reason}"),
        _ => return Err(reject(&mut *stream, "expected client_finish".into()).await),
    };
    if !crypto::verify(
        &cert_c.agent_public_key,
        CTX_HANDSHAKE,
        &role_message(b"client", &t),
        &sig_c,
    )? {
        return Err(reject(
            &mut *stream,
            "client did not prove possession of its certificate key".into(),
        )
        .await);
    }

    write_frame(&mut *stream, &Msg::Accept).await?;
    Ok(cert_c)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::tests::test_cert;

    struct Setup {
        ca: KeyPair,
        alice: Identity,
        bob: Identity,
    }

    fn setup(alice_caps: Vec<Capability>, bob_caps: Vec<Capability>) -> Setup {
        let ca = KeyPair::generate().unwrap();
        let now = crypto::unix_now();
        let ka = KeyPair::generate().unwrap();
        let kb = KeyPair::generate().unwrap();
        let cert_a = test_cert(&ca, &ka, TrustLevel::Registered, alice_caps, now);
        let cert_b = test_cert(&ca, &kb, TrustLevel::VerifiedOwner, bob_caps, now);
        Setup {
            alice: Identity::new(cert_a, ka).unwrap(),
            bob: Identity::new(cert_b, kb).unwrap(),
            ca,
        }
    }

    async fn run(
        client: &Identity,
        client_policy: &PeerPolicy,
        server: &Identity,
        server_policy: &PeerPolicy,
    ) -> (Result<Certificate>, Result<Certificate>) {
        let (mut c, mut s) = tokio::io::duplex(1 << 18);
        tokio::join!(
            client_handshake(&mut c, client, client_policy),
            server_handshake(&mut s, server, server_policy)
        )
    }

    #[tokio::test]
    async fn mutual_auth_succeeds() {
        let st = setup(vec![Capability::ReadInventory], vec![]);
        let policy = PeerPolicy::new(st.ca.public_key().to_vec());
        let (rc, rs) = run(&st.alice, &policy, &st.bob, &policy).await;
        assert_eq!(rc.unwrap().agent_id, st.bob.cert.agent_id);
        assert_eq!(rs.unwrap().agent_id, st.alice.cert.agent_id);
    }

    #[tokio::test]
    async fn missing_capability_is_refused() {
        let st = setup(vec![], vec![]);
        let open = PeerPolicy::new(st.ca.public_key().to_vec());
        let mut strict = open.clone();
        strict.required = vec![Capability::ReadInventory];
        let (rc, rs) = run(&st.alice, &open, &st.bob, &strict).await;
        assert!(rc.is_err());
        assert!(rs.unwrap_err().to_string().contains("read_inventory"));
    }

    #[tokio::test]
    async fn trust_level_is_enforced() {
        let st = setup(vec![], vec![]);
        let open = PeerPolicy::new(st.ca.public_key().to_vec());
        let mut strict = open.clone();
        strict.min_level = TrustLevel::VerifiedOwner;
        // Alice is Level 0, so Bob refuses her.
        let (rc, rs) = run(&st.alice, &open, &st.bob, &strict).await;
        assert!(rc.is_err() && rs.is_err());
    }

    #[tokio::test]
    async fn stolen_certificate_is_useless() {
        let st = setup(vec![], vec![]);
        let policy = PeerPolicy::new(st.ca.public_key().to_vec());
        // Mallory copies Alice's certificate but has her own key.
        let mallory = Identity {
            cert: st.alice.cert.clone(),
            key: KeyPair::generate().unwrap(),
        };
        let (rc, rs) = run(&mallory, &policy, &st.bob, &policy).await;
        assert!(rc.is_err());
        assert!(rs.unwrap_err().to_string().contains("possession"));
    }

    #[tokio::test]
    async fn certificate_from_another_ca_is_refused() {
        let st = setup(vec![], vec![]);
        let rogue = KeyPair::generate().unwrap();
        let key = KeyPair::generate().unwrap();
        let cert = test_cert(&rogue, &key, TrustLevel::VerifiedOwner, vec![], crypto::unix_now());
        let outsider = Identity::new(cert, key).unwrap();
        let policy = PeerPolicy::new(st.ca.public_key().to_vec());
        let (rc, rs) = run(&outsider, &policy, &st.bob, &policy).await;
        assert!(rc.is_err());
        assert!(rs.unwrap_err().to_string().contains("different CA"));
    }
}
