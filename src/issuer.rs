//! Online issuance: how a bot gets its credential.
//!
//! 1. The bot makes its own key (it never leaves the bot).
//! 2. The owner enrolls the bot's key id with what it may be given.
//! 3. The bot connects to the owner's issuer using a throwaway self-signed
//!    (Level 0) credential and asks for `tm.issue`. The issuer looks up the
//!    enrollment for the key that just proved possession in the handshake,
//!    signs an Agent grant, optionally logs it, and returns the full chain.
//!
//! Renewal is the same call, made whenever the short-lived credential nears
//! expiry. Un-enrolling a bot stops renewals; revoking stops it at once.
//!
//! Enrollment file (`<dir>/<key-id>.enroll`):
//!
//! ```text
//! agent       tm1...                  # key id of the bot
//! name        inventory-bot
//! caps        orders.read,orders.create
//! spend-limit 5000                    # optional
//! audience    tm1...,tm1...           # optional
//! max-depth   0                       # sub-agent delegations allowed
//! ttl         86400                   # seconds per credential
//! model       <64 hex>                # optional: required model hash
//! ```

use crate::app::{self, Request, Status};
use crate::capability::CapSet;
use crate::channel::{self, Identity};
use crate::crypto::{KeyId, PublicKey, SigningKey};
use crate::enc::{self, Reader, Writer};
use crate::error::{Error, Result};
use crate::grant::{self, Caveats, Credential, GrantKind, GrantSpec};
use crate::log::LogStore;
use crate::policy::TrustPolicy;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

pub const ISSUE_ACTION: &str = "tm.issue";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Enrollment {
    pub agent: KeyId,
    pub name: String,
    pub capabilities: CapSet,
    pub spend_limit: Option<u64>,
    pub audience: Option<Vec<KeyId>>,
    pub max_depth: u8,
    pub ttl: i64,
    pub model_hash: Option<[u8; 32]>,
}

impl Enrollment {
    pub fn to_text(&self) -> String {
        let mut s = format!(
            "agent       {}\nname        {}\ncaps        {}\n",
            self.agent,
            self.name,
            self.capabilities
                .iter()
                .map(|c| c.as_str())
                .collect::<Vec<_>>()
                .join(",")
        );
        if let Some(l) = self.spend_limit {
            s += &format!("spend-limit {l}\n");
        }
        if let Some(a) = &self.audience {
            s += &format!(
                "audience    {}\n",
                a.iter().map(|k| k.to_string()).collect::<Vec<_>>().join(",")
            );
        }
        s += &format!("max-depth   {}\nttl         {}\n", self.max_depth, self.ttl);
        if let Some(m) = &self.model_hash {
            s += &format!("model       {}\n", enc::hex(m));
        }
        s
    }

    pub fn parse(text: &str) -> Result<Self> {
        let (mut agent, mut name, mut caps) = (None, None, CapSet::default());
        let mut e = Enrollment {
            agent: KeyId([0; 32]),
            name: String::new(),
            capabilities: CapSet::default(),
            spend_limit: None,
            audience: None,
            max_depth: 0,
            ttl: 86_400,
            model_hash: None,
        };
        for raw in text.lines() {
            let line = raw.split('#').next().unwrap_or("").trim();
            if line.is_empty() {
                continue;
            }
            let (k, v) = line
                .split_once(char::is_whitespace)
                .map(|(k, v)| (k, v.trim()))
                .unwrap_or((line, ""));
            let bad = |m: &str| Error::decode(format!("enrollment: {m}: {raw}"));
            match k {
                "agent" => agent = Some(KeyId::parse(v)?),
                "name" => name = Some(v.to_string()),
                "caps" => caps = CapSet::parse_list(v)?,
                "spend-limit" => e.spend_limit = Some(v.parse().map_err(|_| bad("not a number"))?),
                "audience" => {
                    let mut ids = v
                        .split(',')
                        .map(|s| KeyId::parse(s.trim()))
                        .collect::<Result<Vec<_>>>()?;
                    ids.sort();
                    ids.dedup();
                    e.audience = Some(ids);
                }
                "max-depth" => e.max_depth = v.parse().map_err(|_| bad("not a number"))?,
                "ttl" => {
                    e.ttl = v
                        .parse()
                        .ok()
                        .filter(|&t| t > 0)
                        .ok_or_else(|| bad("ttl must be positive seconds"))?
                }
                "model" => e.model_hash = Some(enc::unhex_32(v)?),
                _ => return Err(bad("unknown key")),
            }
        }
        e.agent = agent.ok_or_else(|| Error::decode("enrollment: missing agent"))?;
        e.name = name.ok_or_else(|| Error::decode("enrollment: missing name"))?;
        e.capabilities = caps;
        Ok(e)
    }

    pub fn path_in(dir: &Path, agent: &KeyId) -> PathBuf {
        dir.join(format!("{agent}.enroll"))
    }

    pub fn save(&self, dir: &Path) -> Result<PathBuf> {
        std::fs::create_dir_all(dir)?;
        let p = Self::path_in(dir, &self.agent);
        std::fs::write(&p, self.to_text())?;
        Ok(p)
    }

    pub fn load(dir: &Path, agent: &KeyId) -> Result<Option<Self>> {
        match std::fs::read_to_string(Self::path_in(dir, agent)) {
            Ok(t) => {
                let e = Self::parse(&t)?;
                if e.agent != *agent {
                    return Err(Error::invalid("enrollment file names a different agent"));
                }
                Ok(Some(e))
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e.into()),
        }
    }
}

/// Body of a `tm.issue` request.
#[derive(Clone, Debug, Default)]
pub struct IssueRequest {
    /// Empty asks for everything the enrollment allows.
    pub capabilities: CapSet,
    pub model_hash: Option<[u8; 32]>,
}

impl IssueRequest {
    fn encode(&self) -> Vec<u8> {
        let mut w = Writer::with_tag(b"tm/v1/issue-request");
        self.capabilities.encode(&mut w);
        w.opt(self.model_hash.as_ref(), |w, h| {
            w.fixed(h);
        });
        w.finish()
    }

    fn decode(b: &[u8]) -> Result<Self> {
        let mut r = Reader::expect_tag(b, b"tm/v1/issue-request")?;
        let req = Self {
            capabilities: CapSet::decode(&mut r)?,
            model_hash: r.opt(|r| r.fixed())?,
        };
        r.finish()?;
        Ok(req)
    }
}

/// The owner's issuing service.
pub struct Issuer {
    pub identity: Identity,
    pub enroll_dir: PathBuf,
    /// Admission policy for incoming bots (normally the owner's anchors with min-level 0).
    pub policy: TrustPolicy,
    /// Optional: log every issued credential (needs the log's signing key).
    pub log: Option<(LogStore, SigningKey)>,
}

impl Issuer {
    /// Issue a credential to `bot_key` (which has just proved possession in
    /// the handshake) according to its enrollment.
    pub fn issue(&mut self, bot_key: &PublicKey, req: &IssueRequest, now: i64) -> Result<Credential> {
        let agent = &bot_key.id();
        let e = Enrollment::load(&self.enroll_dir, agent)?
            .ok_or_else(|| Error::denied(format!("{} is not enrolled", agent.short())))?;
        let caps = if req.capabilities.is_empty() {
            e.capabilities.clone()
        } else {
            req.capabilities.clone()
        };
        if !e.capabilities.covers_all(&caps) {
            return Err(Error::denied(format!(
                "requested {caps}, enrollment allows {}",
                e.capabilities
            )));
        }
        if let Some(m) = &e.model_hash {
            if req.model_hash.as_ref() != Some(m) {
                return Err(Error::denied("model hash does not match the enrolled model"));
            }
        }
        let parent = self
            .identity
            .cred
            .leaf()
            .ok_or_else(|| Error::invalid("issuer has an empty credential"))?;
        let mut caveats = Caveats {
            spend_limit: e.spend_limit,
            audience: None,
            max_depth: e.max_depth,
        };
        if let Some(a) = &e.audience {
            caveats = caveats.with_audience(a.clone());
        }
        let spec = GrantSpec {
            kind: GrantKind::Agent,
            subject_key: bot_key.clone(),
            subject_name: e.name.clone(),
            level: parent.level,
            capabilities: caps,
            caveats,
            model_hash: req.model_hash.or(e.model_hash),
            not_before: now,
            not_after: (now + e.ttl).min(parent.not_after),
        };
        let cred = self
            .identity
            .cred
            .extend(&self.identity.key, spec, &self.policy.anchors, now)?;
        match &mut self.log {
            Some((store, key)) => store.log_credential(&cred, key, now),
            None => Ok(cred),
        }
    }

    /// Serve one connection: handshake, then answer `tm.issue` requests.
    /// Returns the key ids that were issued credentials.
    pub fn handle<S: Read + Write>(&mut self, stream: S, now: i64) -> Result<Vec<KeyId>> {
        let mut chan = channel::accept(stream, &self.identity, &self.policy, now)?;
        let mut issued = Vec::new();
        app::serve_with(&mut chan, |peer, req| {
            if req.action != ISSUE_ACTION {
                return (
                    Status::Denied,
                    format!("this issuer only offers {ISSUE_ACTION}").into_bytes(),
                );
            }
            let result = IssueRequest::decode(&req.body).and_then(|r| self.issue(&peer.subject_key, &r, app::now()));
            match result {
                Ok(cred) => {
                    issued.push(peer.subject);
                    (Status::Ok, cred.encode())
                }
                Err(e @ Error::Denied(_)) => (Status::Denied, e.message().into_bytes()),
                Err(e) => (Status::Failed, e.message().into_bytes()),
            }
        })?;
        Ok(issued)
    }
}

/// Bot side: prove possession of `key` with a throwaway Level 0 credential
/// and ask the issuer for a real one. `policy` must trust the issuer's chain.
/// Returns the bot's new identity (same key, new credential).
pub fn request_credential<S: Read + Write>(
    stream: S,
    key: SigningKey,
    name: &str,
    req: &IssueRequest,
    policy: &TrustPolicy,
    now: i64,
) -> Result<Identity> {
    let temp = Credential::self_signed(&key, name, CapSet::default(), req.model_hash, now, 300)?;
    let me = Identity::new(key, temp)?;
    let mut chan = channel::connect(stream, &me, policy, now)?;
    let resp = chan.call(&Request::new(ISSUE_ACTION, None, &req.encode()))?;
    if resp.status != Status::Ok {
        return Err(Error::denied(format!("issuer said: {}", resp.text())));
    }
    let cred = Credential::decode(&resp.body)?;
    let v = grant::verify(&cred, &policy.anchors, now)?;
    if v.subject != me.key.id() {
        return Err(Error::invalid("issuer returned a credential for a different key"));
    }
    Identity::new(me.key, cred)
}
