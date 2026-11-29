//! The relying party's side of trust: who to believe, and what each trust
//! level is allowed to do *here*.
//!
//! The issuer's chain says what a bot may do at most. The policy of the
//! service it talks to decides what it may actually do there. A policy file
//! looks like this (paths are relative to the file):
//!
//! ```text
//! # trust anchors
//! authority    keys/authority.pub
//! auditor      keys/auditor.pub
//! log          keys/log.pub
//! revocations  revoked.tmr  max-age 86400   # fail closed if missing or stale
//!
//! # admission
//! min-level       1        # refuse anything below L1
//! require-logged  2        # chains at L2+ must carry log receipts
//!
//! # actions: most specific rule wins; anything unmatched is denied
//! allow inventory.read  0
//! allow orders.*        2
//! allow payments.*      3
//! ```

use crate::capability::Capability;
use crate::crypto::{KeyId, PublicKey};
use crate::error::{Error, Result};
use crate::grant::{self, level, Anchors, Credential, Verified, CLOCK_SKEW};
use crate::log::RevocationList;
use std::path::Path;

#[derive(Clone, Debug, Default)]
pub struct TrustPolicy {
    pub anchors: Anchors,
    pub min_level: u8,
    /// Chains at or above this level must be fully logged.
    pub require_logged_from: Option<u8>,
    /// `(pattern, minimum level)`.
    pub rules: Vec<(Capability, u8)>,
    pub revocations: Option<RevocationList>,
    /// When set, a revocation list is required and must be at most this old.
    pub revocations_max_age: Option<i64>,
}

impl TrustPolicy {
    pub fn new(anchors: Anchors) -> Self {
        Self {
            anchors,
            ..Default::default()
        }
    }

    pub fn allow(mut self, pattern: &str, min_level: u8) -> Result<Self> {
        self.rules.push((Capability::parse(pattern)?, min_level));
        Ok(self)
    }

    pub fn load(path: &Path) -> Result<Self> {
        let text = std::fs::read_to_string(path)
            .map_err(|e| Error::decode(format!("cannot read policy {}: {e}", path.display())))?;
        Self::parse(&text, path.parent().unwrap_or(Path::new(".")))
    }

    pub fn parse(text: &str, base: &Path) -> Result<Self> {
        let mut p = Self::default();
        for (no, raw) in text.lines().enumerate() {
            let line = raw.split('#').next().unwrap_or("").trim();
            if line.is_empty() {
                continue;
            }
            let f: Vec<&str> = line.split_whitespace().collect();
            let err = |m: &str| Error::decode(format!("policy line {}: {m}: {raw}", no + 1));
            let lvl = |s: &str| -> Result<u8> {
                s.parse::<u8>()
                    .ok()
                    .filter(|&l| l <= level::AUDITED)
                    .ok_or_else(|| err("level must be 0-3"))
            };
            let key = |s: &str| PublicKey::load(&base.join(s)).map_err(|e| err(&e.to_string()));
            match f.as_slice() {
                ["authority", k] => p.anchors.authorities.push(key(k)?),
                ["auditor", k] => p.anchors.auditors.push(key(k)?),
                ["log", k] => p.anchors.logs.push(key(k)?),
                ["revocations", file, rest @ ..] => {
                    let path = base.join(file);
                    let text = std::fs::read_to_string(&path)
                        .map_err(|e| err(&format!("cannot read {}: {e}", path.display())))?;
                    p.revocations = Some(RevocationList::from_armor(&text).map_err(|e| err(&e.to_string()))?);
                    p.revocations_max_age = match rest {
                        [] => Some(7 * 86_400),
                        ["max-age", s] => Some(s.parse().map_err(|_| err("max-age is seconds"))?),
                        _ => return Err(err("expected: revocations <file> [max-age <seconds>]")),
                    };
                }
                ["min-level", l] => p.min_level = lvl(l)?,
                ["require-logged", l] => p.require_logged_from = Some(lvl(l)?),
                ["allow", cap, l] => p
                    .rules
                    .push((Capability::parse(cap).map_err(|e| err(&e.to_string()))?, lvl(l)?)),
                _ => return Err(err("unknown directive")),
            }
        }
        if let Some(rl) = &p.revocations {
            if !rl.verify(&p.anchors.logs) {
                return Err(Error::invalid("revocation list is not signed by a trusted log"));
            }
        }
        Ok(p)
    }

    /// Verify a peer's credential and decide whether to talk to it at all.
    /// `me` is our own key id, for audience-restricted credentials.
    pub fn admit(&self, cred: &Credential, me: Option<&KeyId>, now: i64) -> Result<Verified> {
        let v = grant::verify(cred, &self.anchors, now)?;
        if v.level < self.min_level {
            return Err(Error::denied(format!(
                "'{}' is {}, this peer requires at least {}",
                v.name,
                level::name(v.level),
                level::name(self.min_level)
            )));
        }
        if let Some(from) = self.require_logged_from {
            if v.level >= from && !v.logged {
                return Err(Error::denied(format!(
                    "'{}' has grants missing from the transparency log",
                    v.name
                )));
            }
        }
        if let Some(aud) = &v.caveats.audience {
            if !me.is_some_and(|m| aud.contains(m)) {
                return Err(Error::denied(format!(
                    "'{}' may not be used towards this peer (audience)",
                    v.name
                )));
            }
        }
        if let Some(max_age) = self.revocations_max_age {
            let rl = self
                .revocations
                .as_ref()
                .ok_or_else(|| Error::denied("no revocation list loaded"))?;
            if now - rl.issued_at > max_age {
                return Err(Error::denied("revocation list is stale; refresh it"));
            }
            if rl.issued_at > now + CLOCK_SKEW {
                return Err(Error::denied("revocation list is from the future"));
            }
        }
        if let Some(rl) = &self.revocations {
            if let Some(id) = v.grant_ids.iter().find(|id| rl.contains(id)) {
                return Err(Error::denied(format!(
                    "'{}': grant {} in its chain is revoked",
                    v.name,
                    &id.to_string()[..12]
                )));
            }
        }
        Ok(v)
    }

    /// Minimum level for an action: the most specific matching rule.
    pub fn required_level(&self, action: &Capability) -> Option<u8> {
        self.rules
            .iter()
            .filter(|(pat, _)| pat.covers(action))
            .max_by_key(|(pat, _)| pat.specificity())
            .map(|(_, l)| *l)
    }

    /// May this (already admitted) peer perform `action` with `amount` now?
    pub fn authorize(&self, peer: &Verified, action: &str, amount: Option<u64>, now: i64) -> Result<()> {
        if now >= peer.not_after {
            return Err(Error::denied("peer credential expired during the session"));
        }
        let cap = Capability::parse(action).map_err(|_| Error::denied(format!("'{action}' is not a valid action")))?;
        if cap.is_pattern() {
            return Err(Error::denied("actions must be concrete, not patterns"));
        }
        if !peer.capabilities.covers(&cap) {
            return Err(Error::denied(format!(
                "'{}' holds no capability for {action}",
                peer.name
            )));
        }
        let need = self
            .required_level(&cap)
            .ok_or_else(|| Error::denied(format!("this peer does not offer {action}")))?;
        if peer.level < need {
            return Err(Error::denied(format!(
                "{action} needs {} here; '{}' is {}",
                level::name(need),
                peer.name,
                level::name(peer.level)
            )));
        }
        if let Some(a) = amount {
            match peer.caveats.spend_limit {
                Some(limit) if a <= limit => {}
                Some(limit) => {
                    return Err(Error::denied(format!(
                        "amount {a} exceeds the chain's spend limit {limit}"
                    )))
                }
                None => return Err(Error::denied("amounts need an explicit spend limit in the chain")),
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::SigningKey;
    use crate::grant::tests::{agent_spec, world, NOW};
    use crate::grant::Attestation;
    use crate::log::LogStore;

    #[test]
    fn levels_gate_actions() {
        let w = world(level::VERIFIED);
        let bot = SigningKey::generate().unwrap();
        let cred = w
            .owner_cred
            .extend(
                &w.owner,
                agent_spec(&bot, "orders.*,payments.spend", Some(500), 0),
                &w.anchors,
                NOW,
            )
            .unwrap();
        let p = TrustPolicy::new(w.anchors.clone())
            .allow("orders.*", 2)
            .unwrap()
            .allow("orders.refund", 3)
            .unwrap()
            .allow("payments.*", 3)
            .unwrap();
        let v = p.admit(&cred, None, NOW).unwrap();
        assert!(p.authorize(&v, "orders.create", None, NOW).is_ok());
        assert!(p
            .authorize(&v, "orders.refund", None, NOW)
            .unwrap_err()
            .to_string()
            .contains("L3"));
        assert!(p.authorize(&v, "payments.spend", Some(10), NOW).is_err());
        assert!(p.authorize(&v, "inventory.read", None, NOW).is_err());

        let mut audited = cred.clone();
        audited
            .attestations
            .push(Attestation::sign(&w.auditor, [7; 32], "eval ok", NOW - 1, NOW + 99).unwrap());
        let v = p.admit(&audited, None, NOW).unwrap();
        assert!(p.authorize(&v, "payments.spend", Some(500), NOW).is_ok());
        assert!(p
            .authorize(&v, "payments.spend", Some(501), NOW)
            .unwrap_err()
            .to_string()
            .contains("spend limit"));
        assert!(p
            .authorize(&v, "orders.create", None, NOW + 7200)
            .unwrap_err()
            .to_string()
            .contains("expired"));
    }

    #[test]
    fn admission_checks() {
        let mut w = world(level::VERIFIED);
        let log_key = SigningKey::generate().unwrap();
        w.anchors.logs.push(log_key.public().clone());
        let bot = SigningKey::generate().unwrap();
        let me = SigningKey::generate().unwrap();
        let mut spec = agent_spec(&bot, "orders.read", Some(5), 0);
        spec.caveats = spec.caveats.with_audience(vec![me.id()]);
        let cred = w.owner_cred.extend(&w.owner, spec, &w.anchors, NOW).unwrap();

        let mut p = TrustPolicy::new(w.anchors.clone());
        assert!(p.admit(&cred, Some(&me.id()), NOW).is_ok());
        assert!(p.admit(&cred, None, NOW).unwrap_err().to_string().contains("audience"));

        p.require_logged_from = Some(2);
        assert!(p
            .admit(&cred, Some(&me.id()), NOW)
            .unwrap_err()
            .to_string()
            .contains("transparency log"));

        let dir = std::env::temp_dir().join(format!(
            "tm-pol-{}",
            crate::enc::hex(&crate::crypto::random::<8>().unwrap())
        ));
        let mut store = LogStore::open(&dir).unwrap();
        let logged = store.log_credential(&cred, &log_key, NOW).unwrap();
        assert!(p.admit(&logged, Some(&me.id()), NOW).is_ok());

        // Revoking the owner grant kills the bot below it.
        store.revoke(cred.grants[0].id(), "owner compromised", NOW).unwrap();
        p.revocations = Some(store.revocation_list(&log_key, NOW).unwrap());
        p.revocations_max_age = Some(3600);
        assert!(p
            .admit(&logged, Some(&me.id()), NOW)
            .unwrap_err()
            .to_string()
            .contains("revoked"));
        // Stale lists fail closed.
        p.revocations = Some(
            LogStore::open(&dir)
                .unwrap()
                .revocation_list(&log_key, NOW - 7200)
                .unwrap(),
        );
        assert!(p
            .admit(&logged, Some(&me.id()), NOW)
            .unwrap_err()
            .to_string()
            .contains("stale"));
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn policy_file_parses() {
        let dir = std::env::temp_dir().join(format!(
            "tm-polf-{}",
            crate::enc::hex(&crate::crypto::random::<8>().unwrap())
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let k = SigningKey::generate().unwrap();
        std::fs::write(dir.join("a.pub"), k.public().to_armor()).unwrap();
        let text =
            "authority a.pub\nmin-level 1   # comment\nrequire-logged 2\nallow orders.* 2\nallow orders.read 1\n";
        let p = TrustPolicy::parse(text, &dir).unwrap();
        assert_eq!(p.anchors.authorities.len(), 1);
        assert_eq!(p.min_level, 1);
        assert_eq!(p.required_level(&Capability::parse("orders.read").unwrap()), Some(1));
        assert_eq!(p.required_level(&Capability::parse("orders.cancel").unwrap()), Some(2));
        assert_eq!(p.required_level(&Capability::parse("x.y").unwrap()), None);
        assert!(TrustPolicy::parse("allow orders.* 9", &dir).is_err());
        assert!(TrustPolicy::parse("frobnicate", &dir).is_err());
        std::fs::remove_dir_all(&dir).ok();
    }
}
