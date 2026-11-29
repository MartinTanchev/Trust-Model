//! Grants, attestations, credentials, and offline chain verification.
//!
//! A **grant** is one signed link: an issuer key vouches for a subject key,
//! with a trust level, capabilities, caveats and a validity window.
//! A **credential** is what a bot carries: the chain of grants from a trust
//! anchor down to its own key, optional model attestations, and optional
//! transparency-log receipts.
//!
//! ```text
//!   authority ──Owner──▶ owner ──Agent──▶ bot ──Delegation──▶ sub-agent ──Delegation──▶ ...
//!   (anchor)     L1/L2                   (each link may only narrow)
//! ```
//!
//! A bot with no owner can still prove continuity of identity with a
//! self-signed (Level 0) credential. Peers decide what each level may do.

use crate::capability::CapSet;
use crate::crypto::{self, Ctx, KeyId, PublicKey, SigningKey};
use crate::enc::{self, Reader, Writer};
use crate::error::{Error, Result};
use crate::log::Receipt;
use std::fmt;
use std::path::Path;

pub const GRANT_VERSION: u8 = 1;
/// Longest accepted chain (anchor-issued link first, leaf last).
pub const MAX_CHAIN: usize = 8;
/// Accepted clock difference between peers, in seconds.
pub const CLOCK_SKEW: i64 = 120;

/// Trust levels. 0-2 are set by grants; 3 is earned by a model attestation.
pub mod level {
    /// Self-signed: proves only that the key holder is the same as before.
    pub const SELF_SIGNED: u8 = 0;
    /// Owner registered with an authority; identity not checked.
    pub const REGISTERED: u8 = 1;
    /// Owner identity verified by the authority.
    pub const VERIFIED: u8 = 2;
    /// Verified owner, and the bot's model hash is attested by a trusted auditor.
    pub const AUDITED: u8 = 3;

    pub fn name(l: u8) -> &'static str {
        match l {
            SELF_SIGNED => "L0 self-signed",
            REGISTERED => "L1 registered",
            VERIFIED => "L2 verified owner",
            AUDITED => "L3 audited model",
            _ => "unknown",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct GrantId(pub [u8; 32]);

impl fmt::Display for GrantId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&enc::hex(&self.0))
    }
}

impl fmt::Debug for GrantId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "GrantId({})", &enc::hex(&self.0)[..12])
    }
}

impl GrantId {
    pub fn parse(s: &str) -> Result<Self> {
        Ok(Self(enc::unhex_32(s)?))
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum GrantKind {
    /// Issuer is the subject itself (Level 0 only).
    SelfSigned,
    /// Authority -> owner.
    Owner,
    /// Owner -> bot.
    Agent,
    /// Bot -> sub-agent (and further down).
    Delegation,
}

impl GrantKind {
    fn to_u8(self) -> u8 {
        match self {
            Self::SelfSigned => 0,
            Self::Owner => 1,
            Self::Agent => 2,
            Self::Delegation => 3,
        }
    }
    fn from_u8(v: u8) -> Result<Self> {
        Ok(match v {
            0 => Self::SelfSigned,
            1 => Self::Owner,
            2 => Self::Agent,
            3 => Self::Delegation,
            _ => return Err(Error::decode("unknown grant kind")),
        })
    }
    /// The kind a grant issued by a holder of this kind must have.
    pub fn child(self) -> Option<Self> {
        match self {
            Self::SelfSigned => None,
            Self::Owner => Some(Self::Agent),
            Self::Agent | Self::Delegation => Some(Self::Delegation),
        }
    }
}

impl fmt::Display for GrantKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::SelfSigned => "self-signed",
            Self::Owner => "owner",
            Self::Agent => "agent",
            Self::Delegation => "delegation",
        })
    }
}

/// Restrictions that travel down the chain and may only tighten.
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct Caveats {
    /// Largest amount (in minor units) a single request may carry. `None` = no amounts allowed
    /// unless an ancestor set no limit either; peers can require a limit for money actions.
    pub spend_limit: Option<u64>,
    /// If set, the credential is only valid towards these peers.
    pub audience: Option<Vec<KeyId>>,
    /// How many more links may be issued below this subject.
    pub max_depth: u8,
}

impl Caveats {
    pub fn with_audience(mut self, mut ids: Vec<KeyId>) -> Self {
        ids.sort();
        ids.dedup();
        self.audience = Some(ids);
        self
    }

    fn encode(&self, w: &mut Writer) {
        w.opt(self.spend_limit, |w, v| {
            w.u64(v);
        });
        w.opt(self.audience.as_ref(), |w, a| {
            w.list(a, |w, id| {
                w.fixed(&id.0);
            });
        });
        w.u8(self.max_depth);
    }

    fn decode(r: &mut Reader) -> Result<Self> {
        let spend_limit = r.opt(|r| r.u64())?;
        let audience = r.opt(|r| r.list(256, |r| Ok(KeyId(r.fixed()?))))?;
        if let Some(a) = &audience {
            if a.windows(2).any(|p| p[0] >= p[1]) {
                return Err(Error::decode("audience not in canonical order"));
            }
        }
        Ok(Self {
            spend_limit,
            audience,
            max_depth: r.u8()?,
        })
    }

    /// Check that `self` (a child) is no looser than `parent`.
    fn check_narrows(&self, parent: &Caveats) -> Result<()> {
        if let Some(p) = parent.spend_limit {
            match self.spend_limit {
                Some(c) if c <= p => {}
                _ => return Err(Error::invalid(format!("spend limit widened (parent allows {p})"))),
            }
        }
        if let Some(pa) = &parent.audience {
            match &self.audience {
                Some(ca) if ca.iter().all(|id| pa.contains(id)) => {}
                _ => return Err(Error::invalid("audience widened")),
            }
        }
        if parent.max_depth == 0 {
            return Err(Error::invalid("issuer was not allowed to delegate (max depth 0)"));
        }
        if self.max_depth >= parent.max_depth {
            return Err(Error::invalid("max depth not reduced"));
        }
        Ok(())
    }
}

/// What to put in a new grant.
#[derive(Clone, Debug)]
pub struct GrantSpec {
    pub kind: GrantKind,
    pub subject_key: PublicKey,
    pub subject_name: String,
    pub level: u8,
    pub capabilities: CapSet,
    pub caveats: Caveats,
    pub model_hash: Option<[u8; 32]>,
    pub not_before: i64,
    pub not_after: i64,
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Grant {
    pub kind: GrantKind,
    pub serial: [u8; 16],
    pub issuer: KeyId,
    pub subject_key: PublicKey,
    pub subject_name: String,
    pub level: u8,
    pub capabilities: CapSet,
    pub caveats: Caveats,
    pub model_hash: Option<[u8; 32]>,
    pub not_before: i64,
    pub not_after: i64,
    pub signature: Vec<u8>,
}

fn check_name(name: &str) -> Result<()> {
    if name.is_empty() || name.len() > 64 || name.chars().any(|c| c.is_control()) {
        return Err(Error::decode("name must be 1-64 printable characters"));
    }
    Ok(())
}

impl Grant {
    /// Sign a new grant with `issuer`. Basic shape is checked here; whether
    /// the grant fits under the issuer's own credential is checked by
    /// [`verify`] (use [`Credential::extend`] to get both).
    pub fn sign(issuer: &SigningKey, spec: GrantSpec) -> Result<Self> {
        check_name(&spec.subject_name)?;
        if spec.not_after <= spec.not_before {
            return Err(Error::invalid("not_after must be after not_before"));
        }
        if spec.kind == GrantKind::SelfSigned && issuer.public() != &spec.subject_key {
            return Err(Error::invalid("a self-signed grant must be signed by its subject"));
        }
        let mut g = Grant {
            kind: spec.kind,
            serial: crypto::random()?,
            issuer: issuer.id(),
            subject_key: spec.subject_key,
            subject_name: spec.subject_name,
            level: spec.level,
            capabilities: spec.capabilities,
            caveats: spec.caveats,
            model_hash: spec.model_hash,
            not_before: spec.not_before,
            not_after: spec.not_after,
            signature: Vec::new(),
        };
        g.signature = issuer.sign(Ctx::Grant, &g.tbs())?;
        Ok(g)
    }

    /// The signed bytes: every field except the signature.
    pub fn tbs(&self) -> Vec<u8> {
        let mut w = Writer::with_tag(b"tm/v1/grant");
        w.u8(GRANT_VERSION)
            .u8(self.kind.to_u8())
            .fixed(&self.serial)
            .fixed(&self.issuer.0)
            .bytes(self.subject_key.as_bytes())
            .str(&self.subject_name)
            .u8(self.level);
        self.capabilities.encode(&mut w);
        self.caveats.encode(&mut w);
        w.opt(self.model_hash.as_ref(), |w, h| {
            w.fixed(h);
        });
        w.i64(self.not_before).i64(self.not_after);
        w.finish()
    }

    pub fn id(&self) -> GrantId {
        GrantId(crypto::hash("tm/v1/grant-id", &[&self.tbs()]))
    }

    pub fn subject(&self) -> KeyId {
        self.subject_key.id()
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.bytes(&self.tbs()).bytes(&self.signature);
        w.finish()
    }

    pub fn decode(r: &mut Reader) -> Result<Self> {
        let tbs = r.bytes()?;
        let signature = r.bytes()?.to_vec();
        let mut t = Reader::expect_tag(tbs, b"tm/v1/grant")?;
        if t.u8()? != GRANT_VERSION {
            return Err(Error::decode("unsupported grant version"));
        }
        let g = Grant {
            kind: GrantKind::from_u8(t.u8()?)?,
            serial: t.fixed()?,
            issuer: KeyId(t.fixed()?),
            subject_key: PublicKey::from_bytes(t.bytes()?)?,
            subject_name: t.str()?,
            level: t.u8()?,
            capabilities: CapSet::decode(&mut t)?,
            caveats: Caveats::decode(&mut t)?,
            model_hash: t.opt(|t| t.fixed())?,
            not_before: t.i64()?,
            not_after: t.i64()?,
            signature,
        };
        t.finish()?;
        Ok(g)
    }

    fn check_time(&self, now: i64) -> Result<()> {
        if now + CLOCK_SKEW < self.not_before {
            return Err(Error::invalid(format!(
                "grant for '{}' is not valid yet",
                self.subject_name
            )));
        }
        if now >= self.not_after {
            return Err(Error::invalid(format!("grant for '{}' has expired", self.subject_name)));
        }
        Ok(())
    }
}

// ============================================================================
// ATTESTATIONS
// ============================================================================

/// An auditor's signed statement about a model (by weights hash). A verified
/// owner's bot whose model hash carries a valid attestation reaches Level 3.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Attestation {
    pub auditor: KeyId,
    pub model_hash: [u8; 32],
    pub statement: String,
    pub not_before: i64,
    pub not_after: i64,
    pub signature: Vec<u8>,
}

impl Attestation {
    pub fn sign(
        auditor: &SigningKey,
        model_hash: [u8; 32],
        statement: &str,
        not_before: i64,
        not_after: i64,
    ) -> Result<Self> {
        if statement.is_empty() || statement.len() > 512 {
            return Err(Error::decode("statement must be 1-512 bytes"));
        }
        let mut a = Attestation {
            auditor: auditor.id(),
            model_hash,
            statement: statement.to_string(),
            not_before,
            not_after,
            signature: Vec::new(),
        };
        a.signature = auditor.sign(Ctx::Attestation, &a.tbs())?;
        Ok(a)
    }

    fn tbs(&self) -> Vec<u8> {
        let mut w = Writer::with_tag(b"tm/v1/attestation");
        w.fixed(&self.auditor.0)
            .fixed(&self.model_hash)
            .str(&self.statement)
            .i64(self.not_before)
            .i64(self.not_after);
        w.finish()
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.bytes(&self.tbs()).bytes(&self.signature);
        w.finish()
    }

    pub fn decode(r: &mut Reader) -> Result<Self> {
        let tbs = r.bytes()?;
        let signature = r.bytes()?.to_vec();
        let mut t = Reader::expect_tag(tbs, b"tm/v1/attestation")?;
        let a = Attestation {
            auditor: KeyId(t.fixed()?),
            model_hash: t.fixed()?,
            statement: t.str()?,
            not_before: t.i64()?,
            not_after: t.i64()?,
            signature,
        };
        t.finish()?;
        Ok(a)
    }

    /// Valid now, and signed by one of `auditors`?
    pub fn is_valid(&self, auditors: &[PublicKey], now: i64) -> bool {
        now + CLOCK_SKEW >= self.not_before
            && now < self.not_after
            && auditors
                .iter()
                .any(|k| k.id() == self.auditor && k.verify(Ctx::Attestation, &self.tbs(), &self.signature))
    }

    pub fn to_armor(&self) -> String {
        enc::armor("ATTESTATION", &self.encode())
    }

    pub fn from_armor(text: &str) -> Result<Self> {
        let raw = enc::dearmor("ATTESTATION", text)?;
        let mut r = Reader::new(&raw);
        let a = Self::decode(&mut r)?;
        r.finish()?;
        Ok(a)
    }
}

// ============================================================================
// CREDENTIALS
// ============================================================================

#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct Credential {
    /// Anchor-issued (or self-signed) link first, the holder's own grant last.
    pub grants: Vec<Grant>,
    pub attestations: Vec<Attestation>,
    pub receipts: Vec<Receipt>,
}

impl Credential {
    /// Level 0: a bot vouching for itself. Enough to ask an issuer for a real
    /// credential, or for peers that accept anonymous-but-stable identities.
    pub fn self_signed(
        key: &SigningKey,
        name: &str,
        capabilities: CapSet,
        model_hash: Option<[u8; 32]>,
        now: i64,
        ttl: i64,
    ) -> Result<Self> {
        let g = Grant::sign(
            key,
            GrantSpec {
                kind: GrantKind::SelfSigned,
                subject_key: key.public().clone(),
                subject_name: name.to_string(),
                level: level::SELF_SIGNED,
                capabilities,
                caveats: Caveats::default(),
                model_hash,
                not_before: now,
                not_after: now + ttl,
            },
        )?;
        Ok(Self {
            grants: vec![g],
            ..Default::default()
        })
    }

    /// Root credential for an owner, issued by an authority.
    pub fn issue_owner(authority: &SigningKey, spec: GrantSpec) -> Result<Self> {
        if spec.kind != GrantKind::Owner {
            return Err(Error::invalid("authority issues owner grants"));
        }
        if !(level::REGISTERED..=level::VERIFIED).contains(&spec.level) {
            return Err(Error::invalid("an owner grant must be level 1 or 2"));
        }
        if spec.model_hash.is_some() {
            return Err(Error::invalid("owner grants carry no model hash"));
        }
        Ok(Self {
            grants: vec![Grant::sign(authority, spec)?],
            ..Default::default()
        })
    }

    pub fn leaf(&self) -> Option<&Grant> {
        self.grants.last()
    }

    /// Issue a grant below this credential's holder (`key` must be the
    /// leaf's key) and return the child's credential. The result is verified
    /// against `anchors`, so an over-broad grant fails here, not at the peer.
    pub fn extend(&self, key: &SigningKey, mut spec: GrantSpec, anchors: &Anchors, now: i64) -> Result<Self> {
        let leaf = self.leaf().ok_or_else(|| Error::invalid("empty credential"))?;
        if leaf.subject_key != *key.public() {
            return Err(Error::invalid("signing key does not match this credential's holder"));
        }
        spec.kind = leaf
            .kind
            .child()
            .ok_or_else(|| Error::invalid("a self-signed credential cannot issue grants"))?;
        let mut child = Credential {
            grants: self.grants.clone(),
            attestations: Vec::new(),
            receipts: self.receipts.clone(),
        };
        child.grants.push(Grant::sign(key, spec)?);
        verify(&child, anchors, now)?;
        Ok(child)
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::with_tag(b"tm/v1/credential");
        w.list(&self.grants, |w, g| {
            w.bytes(&g.encode());
        });
        w.list(&self.attestations, |w, a| {
            w.bytes(&a.encode());
        });
        w.list(&self.receipts, |w, r| {
            w.bytes(&r.encode());
        });
        w.finish()
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let mut r = Reader::expect_tag(bytes, b"tm/v1/credential")?;
        fn one<T>(b: &[u8], f: impl FnOnce(&mut Reader) -> Result<T>) -> Result<T> {
            let mut r = Reader::new(b);
            let v = f(&mut r)?;
            r.finish()?;
            Ok(v)
        }
        let grants = r.list(MAX_CHAIN, |r| one(r.bytes()?, Grant::decode))?;
        let attestations = r.list(16, |r| one(r.bytes()?, Attestation::decode))?;
        let receipts = r.list(MAX_CHAIN * 2, |r| one(r.bytes()?, Receipt::decode))?;
        r.finish()?;
        Ok(Self {
            grants,
            attestations,
            receipts,
        })
    }

    pub fn to_armor(&self) -> String {
        enc::armor("CREDENTIAL", &self.encode())
    }

    pub fn from_armor(text: &str) -> Result<Self> {
        Self::decode(&enc::dearmor("CREDENTIAL", text)?)
    }

    pub fn load(path: &Path) -> Result<Self> {
        let text =
            std::fs::read_to_string(path).map_err(|e| Error::decode(format!("cannot read {}: {e}", path.display())))?;
        Self::from_armor(&text)
    }

    pub fn save(&self, path: &Path) -> Result<()> {
        std::fs::write(path, self.to_armor())?;
        Ok(())
    }
}

// ============================================================================
// VERIFICATION
// ============================================================================

/// Keys a relying party trusts.
#[derive(Clone, Debug, Default)]
pub struct Anchors {
    /// Roots that may issue owner grants.
    pub authorities: Vec<PublicKey>,
    /// Keys whose model attestations count towards Level 3.
    pub auditors: Vec<PublicKey>,
    /// Transparency logs whose checkpoints and receipts are accepted.
    pub logs: Vec<PublicKey>,
}

/// The outcome of verifying a credential: who the holder is and what the
/// chain lets them do.
#[derive(Clone, Debug)]
pub struct Verified {
    pub subject: KeyId,
    pub subject_key: PublicKey,
    pub name: String,
    pub kind: GrantKind,
    /// Effective trust level, including Level 3 from attestations.
    pub level: u8,
    pub capabilities: CapSet,
    pub caveats: Caveats,
    pub model_hash: Option<[u8; 32]>,
    pub grant_ids: Vec<GrantId>,
    /// Every grant in the chain has a valid transparency-log receipt.
    pub logged: bool,
    /// Earliest expiry in the chain.
    pub not_after: i64,
    pub authority: Option<KeyId>,
    pub owner: Option<KeyId>,
    pub owner_name: Option<String>,
    pub attested_by: Vec<KeyId>,
}

/// Verify a credential offline. Checks every signature, the shape of the
/// chain, that each link only narrows its parent, and validity times.
/// Revocation and local policy are applied separately (see `policy`).
pub fn verify(cred: &Credential, anchors: &Anchors, now: i64) -> Result<Verified> {
    let n = cred.grants.len();
    if n == 0 || n > MAX_CHAIN {
        return Err(Error::invalid(format!("credential must have 1-{MAX_CHAIN} grants")));
    }

    let root = &cred.grants[0];
    let mut authority = None;
    match root.kind {
        GrantKind::SelfSigned => {
            if n != 1 {
                return Err(Error::invalid("a self-signed grant cannot have children"));
            }
            if root.issuer != root.subject() || !root.subject_key.verify(Ctx::Grant, &root.tbs(), &root.signature) {
                return Err(Error::invalid("bad self-signature"));
            }
            if root.level != level::SELF_SIGNED {
                return Err(Error::invalid("self-signed grants are level 0"));
            }
        }
        GrantKind::Owner => {
            let anchor = anchors
                .authorities
                .iter()
                .find(|k| k.id() == root.issuer)
                .ok_or_else(|| Error::invalid(format!("issued by an unknown authority {}", root.issuer.short())))?;
            if !anchor.verify(Ctx::Grant, &root.tbs(), &root.signature) {
                return Err(Error::invalid("bad authority signature"));
            }
            if !(level::REGISTERED..=level::VERIFIED).contains(&root.level) || root.model_hash.is_some() {
                return Err(Error::invalid("malformed owner grant"));
            }
            authority = Some(root.issuer);
        }
        _ => return Err(Error::invalid("chain must start with an owner or self-signed grant")),
    }
    root.check_time(now)?;

    let mut model_hash = root.model_hash;
    let mut not_after = root.not_after;
    for i in 1..n {
        let (parent, g) = (&cred.grants[i - 1], &cred.grants[i]);
        let what = || format!("link {i} ('{}')", g.subject_name);
        if Some(g.kind) != parent.kind.child() {
            return Err(Error::invalid(format!(
                "{}: a {} cannot issue a {} grant",
                what(),
                parent.kind,
                g.kind
            )));
        }
        if g.issuer != parent.subject() || !parent.subject_key.verify(Ctx::Grant, &g.tbs(), &g.signature) {
            return Err(Error::invalid(format!(
                "{}: not signed by '{}'",
                what(),
                parent.subject_name
            )));
        }
        if g.level > parent.level {
            return Err(Error::invalid(format!("{}: trust level raised", what())));
        }
        if !parent.capabilities.covers_all(&g.capabilities) {
            return Err(Error::invalid(format!(
                "{}: capabilities {} exceed parent's {}",
                what(),
                g.capabilities,
                parent.capabilities
            )));
        }
        g.caveats
            .check_narrows(&parent.caveats)
            .map_err(|e| Error::invalid(format!("{}: {e}", what())))?;
        if g.not_after > parent.not_after {
            return Err(Error::invalid(format!("{}: outlives its parent", what())));
        }
        g.check_time(now)?;
        if g.model_hash.is_some() {
            model_hash = g.model_hash;
        }
        not_after = not_after.min(g.not_after);
    }

    let leaf = &cred.grants[n - 1];
    let mut lvl = leaf.level;
    let mut attested_by = Vec::new();
    if let Some(mh) = model_hash {
        for a in &cred.attestations {
            if a.model_hash == mh && a.is_valid(&anchors.auditors, now) && !attested_by.contains(&a.auditor) {
                attested_by.push(a.auditor);
            }
        }
    }
    if lvl == level::VERIFIED && !attested_by.is_empty() {
        lvl = level::AUDITED;
    }

    let logged = cred
        .grants
        .iter()
        .all(|g| cred.receipts.iter().any(|r| r.proves(g, &anchors.logs)));

    let (owner, owner_name) = match root.kind {
        GrantKind::Owner => (Some(root.subject()), Some(root.subject_name.clone())),
        _ => (None, None),
    };

    Ok(Verified {
        subject: leaf.subject(),
        subject_key: leaf.subject_key.clone(),
        name: leaf.subject_name.clone(),
        kind: leaf.kind,
        level: lvl,
        capabilities: leaf.capabilities.clone(),
        caveats: leaf.caveats.clone(),
        model_hash,
        grant_ids: cred.grants.iter().map(Grant::id).collect(),
        logged,
        not_after,
        authority,
        owner,
        owner_name,
        attested_by,
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub(crate) const NOW: i64 = 1_800_000_000;

    #[allow(dead_code)]
    pub(crate) struct World {
        pub authority: SigningKey,
        pub auditor: SigningKey,
        pub owner: SigningKey,
        pub owner_cred: Credential,
        pub anchors: Anchors,
    }

    pub(crate) fn world(owner_level: u8) -> World {
        let authority = SigningKey::generate().unwrap();
        let auditor = SigningKey::generate().unwrap();
        let owner = SigningKey::generate().unwrap();
        let owner_cred = Credential::issue_owner(
            &authority,
            GrantSpec {
                kind: GrantKind::Owner,
                subject_key: owner.public().clone(),
                subject_name: "acme".into(),
                level: owner_level,
                capabilities: CapSet::parse_list("orders.*,inventory.read,payments.*").unwrap(),
                caveats: Caveats {
                    spend_limit: Some(100_000),
                    audience: None,
                    max_depth: 3,
                },
                model_hash: None,
                not_before: NOW - 10,
                not_after: NOW + 86_400 * 365,
            },
        )
        .unwrap();
        let anchors = Anchors {
            authorities: vec![authority.public().clone()],
            auditors: vec![auditor.public().clone()],
            logs: vec![],
        };
        World {
            authority,
            auditor,
            owner,
            owner_cred,
            anchors,
        }
    }

    pub(crate) fn agent_spec(subject: &SigningKey, caps: &str, spend: Option<u64>, depth: u8) -> GrantSpec {
        GrantSpec {
            kind: GrantKind::Agent,
            subject_key: subject.public().clone(),
            subject_name: "bot".into(),
            level: level::VERIFIED,
            capabilities: CapSet::parse_list(caps).unwrap(),
            caveats: Caveats {
                spend_limit: spend,
                audience: None,
                max_depth: depth,
            },
            model_hash: Some([7u8; 32]),
            not_before: NOW - 10,
            not_after: NOW + 3600,
        }
    }

    #[test]
    fn owner_to_bot_chain_verifies() {
        let w = world(level::VERIFIED);
        let bot = SigningKey::generate().unwrap();
        let cred = w
            .owner_cred
            .extend(
                &w.owner,
                agent_spec(&bot, "orders.create", Some(5000), 1),
                &w.anchors,
                NOW,
            )
            .unwrap();
        let v = verify(&cred, &w.anchors, NOW).unwrap();
        assert_eq!(v.subject, bot.id());
        assert_eq!(v.level, level::VERIFIED);
        assert_eq!(v.owner, Some(w.owner.id()));
        assert!(v.capabilities.permits("orders.create"));
        assert!(!v.capabilities.permits("orders.cancel"));
        assert!(!v.logged);

        let back = Credential::from_armor(&cred.to_armor()).unwrap();
        assert_eq!(back, cred);
    }

    #[test]
    fn widening_is_rejected() {
        let w = world(level::VERIFIED);
        let bot = SigningKey::generate().unwrap();
        let err = |spec| {
            w.owner_cred
                .extend(&w.owner, spec, &w.anchors, NOW)
                .unwrap_err()
                .to_string()
        };
        assert!(err(agent_spec(&bot, "admin.*", Some(5), 1)).contains("exceed"));
        assert!(err(agent_spec(&bot, "orders.create", None, 1)).contains("spend limit"));
        assert!(err(agent_spec(&bot, "orders.create", Some(200_000), 1)).contains("spend limit"));
        assert!(err(agent_spec(&bot, "orders.create", Some(5), 3)).contains("max depth"));
        let mut s = agent_spec(&bot, "orders.create", Some(5), 1);
        s.not_after = NOW + 86_400 * 400;
        assert!(err(s).contains("outlives"));
        let mut s = agent_spec(&bot, "orders.create", Some(5), 1);
        s.level = level::AUDITED;
        assert!(err(s).contains("level"));
    }

    #[test]
    fn delegation_attenuates_and_depth_runs_out() {
        let w = world(level::VERIFIED);
        let bot = SigningKey::generate().unwrap();
        let sub = SigningKey::generate().unwrap();
        let subsub = SigningKey::generate().unwrap();
        let bot_cred = w
            .owner_cred
            .extend(&w.owner, agent_spec(&bot, "orders.*", Some(5000), 1), &w.anchors, NOW)
            .unwrap();

        let mut s = agent_spec(&sub, "orders.read", Some(100), 0);
        s.model_hash = None;
        let sub_cred = bot_cred.extend(&bot, s, &w.anchors, NOW).unwrap();
        let v = verify(&sub_cred, &w.anchors, NOW).unwrap();
        assert_eq!(v.kind, GrantKind::Delegation);
        assert_eq!(v.model_hash, Some([7u8; 32]), "model hash is inherited");
        assert_eq!(v.caveats.spend_limit, Some(100));

        let e = sub_cred
            .extend(&sub, agent_spec(&subsub, "orders.read", Some(1), 0), &w.anchors, NOW)
            .unwrap_err();
        assert!(e.to_string().contains("max depth 0"));
    }

    #[test]
    fn forged_and_spliced_chains_fail() {
        let w = world(level::REGISTERED);
        let bot = SigningKey::generate().unwrap();
        let cred = w
            .owner_cred
            .extend(&w.owner, agent_spec(&bot, "orders.read", Some(1), 0), &w.anchors, NOW);
        // agent_spec asks for L2 but the owner is L1.
        assert!(cred.unwrap_err().to_string().contains("level"));

        let mut s = agent_spec(&bot, "orders.read", Some(1), 0);
        s.level = level::REGISTERED;
        let mut cred = w.owner_cred.extend(&w.owner, s, &w.anchors, NOW).unwrap();
        // Tamper with the leaf after signing.
        cred.grants[1].capabilities = CapSet::parse_list("orders.*").unwrap();
        assert!(verify(&cred, &w.anchors, NOW).is_err());

        // A rogue authority cannot root a chain.
        let rogue = world(level::VERIFIED);
        assert!(verify(&rogue.owner_cred, &w.anchors, NOW)
            .unwrap_err()
            .to_string()
            .contains("unknown authority"));

        // Expiry.
        let w2 = world(level::VERIFIED);
        assert!(verify(&w2.owner_cred, &w2.anchors, NOW + 86_400 * 366).is_err());
    }

    #[test]
    fn attestation_raises_verified_bot_to_level3() {
        let w = world(level::VERIFIED);
        let bot = SigningKey::generate().unwrap();
        let mut cred = w
            .owner_cred
            .extend(
                &w.owner,
                agent_spec(&bot, "payments.spend", Some(50), 0),
                &w.anchors,
                NOW,
            )
            .unwrap();
        cred.attestations
            .push(Attestation::sign(&w.auditor, [7u8; 32], "passed eval suite v3", NOW - 5, NOW + 999).unwrap());
        assert_eq!(verify(&cred, &w.anchors, NOW).unwrap().level, level::AUDITED);

        // Attestation for a different model does nothing; nor does an untrusted auditor.
        let mut other = cred.clone();
        other.attestations = vec![Attestation::sign(&w.auditor, [8u8; 32], "other", NOW - 5, NOW + 999).unwrap()];
        assert_eq!(verify(&other, &w.anchors, NOW).unwrap().level, level::VERIFIED);
        let stranger = SigningKey::generate().unwrap();
        other.attestations = vec![Attestation::sign(&stranger, [7u8; 32], "trust me", NOW - 5, NOW + 999).unwrap()];
        assert_eq!(verify(&other, &w.anchors, NOW).unwrap().level, level::VERIFIED);
    }

    #[test]
    fn self_signed_is_level0_and_cannot_issue() {
        let k = SigningKey::generate().unwrap();
        let c = Credential::self_signed(&k, "drifter", CapSet::default(), None, NOW, 600).unwrap();
        let v = verify(&c, &Anchors::default(), NOW).unwrap();
        assert_eq!(v.level, 0);
        assert_eq!(v.subject, k.id());
        let other = SigningKey::generate().unwrap();
        assert!(c
            .extend(&k, agent_spec(&other, "", None, 0), &Anchors::default(), NOW)
            .is_err());
    }
}
