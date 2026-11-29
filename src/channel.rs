//! Mutually authenticated, encrypted, post-quantum channel between two
//! credential holders. A SIGMA-I style handshake over an ephemeral ML-KEM-768
//! key, with ML-DSA-65 signatures over the transcript, then ChaCha20-Poly1305
//! records.
//!
//! ```text
//!  C -> S  ClientHello   nonce_c, ek_c (fresh ML-KEM-768 key)
//!  S -> C  ServerHello   nonce_s, ct = Encaps(ek_c), AEAD_hs_s2c(cred_s, sig_s)
//!  C -> S  ClientAuth    AEAD_hs_c2s(cred_c, sig_c)
//!  S -> C  Verdict       AEAD_app_s2c(accept | reject + reason)
//!
//!  th1 = H(ClientHello, nonce_s, ct)            hs keys  = KDF("hs",  ss, th1)
//!  sig_s = Sign_s("server", th1, cred_s)        th2 = H(th1, ServerAuth)
//!  sig_c = Sign_c("client", th2, cred_c)        th3 = H(th2, ClientAuth)
//!                                               app keys = KDF("app", ss, th3)
//! ```
//!
//! Properties:
//! - Both sides prove possession of the key their credential names, bound to
//!   this session's transcript: a copied credential is useless.
//! - Forward secrecy: the ML-KEM key lives for one handshake.
//! - Credentials travel encrypted. The client authenticates the server before
//!   revealing its own credential, so its identity is hidden even from an
//!   active attacker; the server's is hidden from passive observers.
//! - Each side applies its own [`TrustPolicy`] to the other.

use crate::crypto::{self, Ctx, RecordKey, SigningKey};
use crate::enc::{Reader, Writer};
use crate::error::{Error, Result};
use crate::grant::{Credential, Verified};
use crate::policy::TrustPolicy;
use std::io::{Read, Write};

const MAX_HANDSHAKE_FRAME: usize = 256 * 1024;
pub const MAX_RECORD: usize = 1 << 20;

/// A key together with the credential that names it.
#[derive(Debug)]
pub struct Identity {
    pub key: SigningKey,
    pub cred: Credential,
}

impl Identity {
    pub fn new(key: SigningKey, cred: Credential) -> Result<Self> {
        match cred.leaf() {
            Some(g) if g.subject_key == *key.public() => Ok(Self { key, cred }),
            _ => Err(Error::invalid("credential was not issued to this key")),
        }
    }
}

pub fn write_frame<W: Write>(w: &mut W, data: &[u8]) -> Result<()> {
    if data.len() > MAX_RECORD + 64 {
        return Err(Error::protocol("frame too large"));
    }
    w.write_all(&(data.len() as u32).to_be_bytes())?;
    w.write_all(data)?;
    w.flush()?;
    Ok(())
}

pub fn read_frame<R: Read>(r: &mut R, max: usize) -> Result<Vec<u8>> {
    let mut len = [0u8; 4];
    r.read_exact(&mut len)?;
    let n = u32::from_be_bytes(len) as usize;
    if n > max {
        return Err(Error::protocol(format!("frame of {n} bytes exceeds limit")));
    }
    let mut buf = vec![0u8; n];
    r.read_exact(&mut buf)?;
    Ok(buf)
}

fn th(label: &str, parts: &[&[u8]]) -> [u8; 32] {
    crypto::hash(label, parts)
}

fn auth_message(role: &[u8], th: &[u8; 32], cred: &[u8]) -> Vec<u8> {
    let mut w = Writer::with_tag(b"tm/v1/handshake-sig");
    w.bytes(role).fixed(th).bytes(cred);
    w.finish()
}

fn encode_auth(tag: &[u8], cred: &[u8], sig: &[u8]) -> Vec<u8> {
    let mut w = Writer::with_tag(tag);
    w.bytes(cred).bytes(sig);
    w.finish()
}

fn decode_auth(tag: &[u8], b: &[u8]) -> Result<(Vec<u8>, Vec<u8>)> {
    let mut r = Reader::expect_tag(b, tag)?;
    let cred = r.bytes()?.to_vec();
    let sig = r.bytes()?.to_vec();
    r.finish()?;
    Ok((cred, sig))
}

fn split_keys(okm: &[u8; 96]) -> (RecordKey, RecordKey, [u8; 32]) {
    let k = |i: usize| -> [u8; 32] { okm[i * 32..(i + 1) * 32].try_into().unwrap() };
    (RecordKey::new(k(0)), RecordKey::new(k(1)), k(2))
}

const AAD_HS_S2C: &[u8] = b"tm/v1/hs/s2c";
const AAD_HS_C2S: &[u8] = b"tm/v1/hs/c2s";
const AAD_APP_S2C: &[u8] = b"tm/v1/app/s2c";
const AAD_APP_C2S: &[u8] = b"tm/v1/app/c2s";

/// An established channel.
pub struct Channel<S: Read + Write> {
    stream: S,
    send: RecordKey,
    recv: RecordKey,
    send_aad: &'static [u8],
    recv_aad: &'static [u8],
    /// Who is on the other end, and what their chain allows.
    pub peer: Verified,
    /// Channel-bound secret for applications (e.g. to bind tokens to this session).
    pub exporter: [u8; 32],
}

impl<S: Read + Write> std::fmt::Debug for Channel<S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Channel")
            .field("peer", &self.peer.subject)
            .finish_non_exhaustive()
    }
}

impl<S: Read + Write> Channel<S> {
    pub fn send(&mut self, data: &[u8]) -> Result<()> {
        if data.len() > MAX_RECORD {
            return Err(Error::protocol("record too large"));
        }
        let ct = self.send.seal(self.send_aad, data)?;
        write_frame(&mut self.stream, &ct)
    }

    pub fn recv(&mut self) -> Result<Vec<u8>> {
        let ct = read_frame(&mut self.stream, MAX_RECORD + 16)?;
        self.recv.open(self.recv_aad, &ct)
    }

    pub fn get_ref(&self) -> &S {
        &self.stream
    }
}

/// Client side: connect to a peer over `stream`.
pub fn connect<S: Read + Write>(mut stream: S, me: &Identity, policy: &TrustPolicy, now: i64) -> Result<Channel<S>> {
    let nonce_c: [u8; 32] = crypto::random()?;
    let (dk, ek) = crypto::kem_generate();
    let mut w = Writer::with_tag(b"tm/v1/client-hello");
    w.fixed(&nonce_c).bytes(&ek);
    let hello = w.finish();
    write_frame(&mut stream, &hello)?;

    let sh = read_frame(&mut stream, MAX_HANDSHAKE_FRAME)?;
    let mut r = Reader::expect_tag(&sh, b"tm/v1/server-hello")?;
    let nonce_s: [u8; 32] = r.fixed()?;
    let ct = r.bytes()?.to_vec();
    let sealed = r.bytes()?.to_vec();
    r.finish()?;

    let ss = dk.decapsulate(&ct)?;
    drop(dk);
    let th1 = th("tm/v1/th1", &[&hello, &nonce_s, &ct]);
    let hs: [u8; 64] = crypto::kdf("hs", &[&ss, &th1]);
    let mut hs_c2s = RecordKey::new(hs[..32].try_into().unwrap());
    let mut hs_s2c = RecordKey::new(hs[32..].try_into().unwrap());

    let server_auth = hs_s2c.open(AAD_HS_S2C, &sealed)?;
    let (cred_s_bytes, sig_s) = decode_auth(b"tm/v1/server-auth", &server_auth)?;
    let cred_s = Credential::decode(&cred_s_bytes)?;
    let peer = policy.admit(&cred_s, Some(&me.key.id()), now)?;
    if !peer
        .subject_key
        .verify(Ctx::Handshake, &auth_message(b"server", &th1, &cred_s_bytes), &sig_s)
    {
        return Err(Error::invalid(
            "server did not prove possession of its credential's key",
        ));
    }

    let th2 = th("tm/v1/th2", &[&th1, &server_auth]);
    let cred_c_bytes = me.cred.encode();
    let sig_c = me
        .key
        .sign(Ctx::Handshake, &auth_message(b"client", &th2, &cred_c_bytes))?;
    let client_auth = encode_auth(b"tm/v1/client-auth", &cred_c_bytes, &sig_c);
    write_frame(&mut stream, &hs_c2s.seal(AAD_HS_C2S, &client_auth)?)?;

    let th3 = th("tm/v1/th3", &[&th2, &client_auth]);
    let (send, mut recv, exporter) = split_keys(&crypto::kdf("app", &[&ss, &th3]));
    let verdict = recv.open(AAD_APP_S2C, &read_frame(&mut stream, MAX_HANDSHAKE_FRAME)?)?;
    match verdict.split_first() {
        Some((1, [])) => {}
        Some((0, reason)) => {
            return Err(Error::denied(format!(
                "server refused us: {}",
                String::from_utf8_lossy(reason)
            )));
        }
        _ => return Err(Error::protocol("bad verdict")),
    }
    Ok(Channel {
        stream,
        send,
        recv,
        send_aad: AAD_APP_C2S,
        recv_aad: AAD_APP_S2C,
        peer,
        exporter,
    })
}

/// Server side: accept a connection over `stream`.
pub fn accept<S: Read + Write>(mut stream: S, me: &Identity, policy: &TrustPolicy, now: i64) -> Result<Channel<S>> {
    let hello = read_frame(&mut stream, MAX_HANDSHAKE_FRAME)?;
    let mut r = Reader::expect_tag(&hello, b"tm/v1/client-hello")?;
    let _nonce_c: [u8; 32] = r.fixed()?;
    let ek = r.bytes()?.to_vec();
    r.finish()?;

    let nonce_s: [u8; 32] = crypto::random()?;
    let (ct, ss) = crypto::kem_encapsulate(&ek)?;
    let th1 = th("tm/v1/th1", &[&hello, &nonce_s, &ct]);
    let hs: [u8; 64] = crypto::kdf("hs", &[&ss, &th1]);
    let mut hs_c2s = RecordKey::new(hs[..32].try_into().unwrap());
    let mut hs_s2c = RecordKey::new(hs[32..].try_into().unwrap());

    let cred_s_bytes = me.cred.encode();
    let sig_s = me
        .key
        .sign(Ctx::Handshake, &auth_message(b"server", &th1, &cred_s_bytes))?;
    let server_auth = encode_auth(b"tm/v1/server-auth", &cred_s_bytes, &sig_s);
    let mut w = Writer::with_tag(b"tm/v1/server-hello");
    w.fixed(&nonce_s)
        .bytes(&ct)
        .bytes(&hs_s2c.seal(AAD_HS_S2C, &server_auth)?);
    write_frame(&mut stream, &w.finish())?;

    let th2 = th("tm/v1/th2", &[&th1, &server_auth]);
    let client_auth = hs_c2s.open(AAD_HS_C2S, &read_frame(&mut stream, MAX_HANDSHAKE_FRAME)?)?;
    let th3 = th("tm/v1/th3", &[&th2, &client_auth]);
    let (recv, mut send, exporter) = split_keys(&crypto::kdf("app", &[&ss, &th3]));

    let outcome = (|| {
        let (cred_c_bytes, sig_c) = decode_auth(b"tm/v1/client-auth", &client_auth)?;
        let cred_c = Credential::decode(&cred_c_bytes)?;
        let peer = policy.admit(&cred_c, Some(&me.key.id()), now)?;
        if !peer
            .subject_key
            .verify(Ctx::Handshake, &auth_message(b"client", &th2, &cred_c_bytes), &sig_c)
        {
            return Err(Error::invalid(
                "client did not prove possession of its credential's key",
            ));
        }
        Ok(peer)
    })();

    match outcome {
        Ok(peer) => {
            write_frame(&mut stream, &send.seal(AAD_APP_S2C, &[1])?)?;
            Ok(Channel {
                stream,
                send,
                recv,
                send_aad: AAD_APP_S2C,
                recv_aad: AAD_APP_C2S,
                peer,
                exporter,
            })
        }
        Err(e) => {
            let msg = [&[0u8][..], e.message().as_bytes()].concat();
            let _ = send.seal(AAD_APP_S2C, &msg).and_then(|f| write_frame(&mut stream, &f));
            Err(e)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::capability::CapSet;
    use crate::grant::level;
    use crate::grant::tests::{agent_spec, world, NOW};
    use std::os::unix::net::UnixStream;

    fn run(
        client: Identity,
        cp: TrustPolicy,
        server: Identity,
        sp: TrustPolicy,
    ) -> (Result<Channel<UnixStream>>, Result<Channel<UnixStream>>) {
        let (a, b) = UnixStream::pair().unwrap();
        let t = std::thread::spawn(move || accept(b, &server, &sp, NOW));
        let c = connect(a, &client, &cp, NOW);
        (c, t.join().unwrap())
    }

    fn bot(w: &crate::grant::tests::World, caps: &str) -> Identity {
        let k = SigningKey::generate().unwrap();
        let cred = w
            .owner_cred
            .extend(&w.owner, agent_spec(&k, caps, Some(100), 0), &w.anchors, NOW)
            .unwrap();
        Identity::new(k, cred).unwrap()
    }

    #[test]
    fn handshake_and_records() {
        let w = world(level::VERIFIED);
        let (alice, bob) = (bot(&w, "orders.read"), bot(&w, "orders.*"));
        let (alice_id, bob_id) = (alice.key.id(), bob.key.id());
        let p = TrustPolicy::new(w.anchors.clone());
        let (c, s) = run(alice, p.clone(), bob, p);
        let (mut c, mut s) = (c.unwrap(), s.unwrap());
        assert_eq!(c.peer.subject, bob_id);
        assert_eq!(s.peer.subject, alice_id);
        assert_eq!(c.exporter, s.exporter);
        c.send(b"ping").unwrap();
        assert_eq!(s.recv().unwrap(), b"ping");
        s.send(b"pong").unwrap();
        assert_eq!(c.recv().unwrap(), b"pong");
    }

    #[test]
    fn server_refuses_low_level_client() {
        let w = world(level::VERIFIED);
        let k = SigningKey::generate().unwrap();
        let anon = Identity::new(
            k,
            Credential::self_signed(&SigningKey::generate().unwrap(), "x", CapSet::default(), None, NOW, 60).unwrap(),
        );
        assert!(anon.is_err(), "identity must match key");

        let k = SigningKey::generate().unwrap();
        let cred = Credential::self_signed(&k, "anon", CapSet::default(), None, NOW, 60).unwrap();
        let anon = Identity::new(k, cred).unwrap();
        let mut strict = TrustPolicy::new(w.anchors.clone());
        strict.min_level = 1;
        let (c, s) = run(
            anon,
            TrustPolicy::new(w.anchors.clone()),
            bot(&w, "orders.read"),
            strict,
        );
        assert!(c.unwrap_err().to_string().contains("refused"));
        assert!(s.is_err());
    }

    #[test]
    fn stolen_credential_is_useless() {
        let w = world(level::VERIFIED);
        let victim = bot(&w, "orders.read");
        // Mallory has the victim's credential file but her own key.
        let mallory = Identity {
            key: SigningKey::generate().unwrap(),
            cred: victim.cred.clone(),
        };
        let p = TrustPolicy::new(w.anchors.clone());
        let (c, s) = run(mallory, p.clone(), bot(&w, "orders.read"), p);
        assert!(s.unwrap_err().to_string().contains("possession"));
        assert!(c.is_err());
    }

    #[test]
    fn client_rejects_untrusted_server_before_revealing_itself() {
        let w = world(level::VERIFIED);
        let other = world(level::VERIFIED);
        let p = TrustPolicy::new(w.anchors.clone());
        let (c, s) = run(
            bot(&w, "orders.read"),
            p.clone(),
            bot(&other, "orders.read"),
            TrustPolicy::new(other.anchors.clone()),
        );
        assert!(c.unwrap_err().to_string().contains("unknown authority"));
        // The server never received a client credential.
        assert!(matches!(s, Err(Error::Io(_))));
    }
}
