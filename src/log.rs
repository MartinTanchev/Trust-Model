//! Transparency log for grants, revocations and attestations.
//!
//! An append-only Merkle tree in the RFC 9162 (Certificate Transparency 2.0)
//! shape, with SHA3-256, signed checkpoints, inclusion receipts that travel
//! inside credentials, consistency proofs so monitors can detect a log that
//! rewrote history, and signed revocation snapshots bound to a tree head.
//!
//! Why: if an owner key leaks, an attacker can mint bots. If peers demand
//! receipts, every such bot is publicly visible in the log, where the owner
//! (or a monitor) will see it and revoke it.

use crate::crypto::{self, Ctx, KeyId, PublicKey, SigningKey};
use crate::enc::{self, Reader, Writer};
use crate::error::{Error, Result};
use crate::grant::{Attestation, Credential, Grant, GrantId};
use std::io::Write as _;
use std::path::{Path, PathBuf};

pub type Hash = [u8; 32];

// ============================================================================
// MERKLE TREE (RFC 9162 section 2.1)
// ============================================================================

pub fn leaf_hash(entry: &[u8]) -> Hash {
    crypto::sha3(&[&[0u8][..], entry].concat())
}

fn node_hash(l: &Hash, r: &Hash) -> Hash {
    crypto::sha3(&[&[1u8][..], l, r].concat())
}

/// Largest power of two strictly smaller than `n` (n >= 2).
fn split(n: usize) -> usize {
    let mut k = 1;
    while k << 1 < n {
        k <<= 1;
    }
    k
}

/// Merkle tree head over leaf hashes.
pub fn root(leaves: &[Hash]) -> Hash {
    match leaves.len() {
        0 => crypto::sha3(&[]),
        1 => leaves[0],
        n => {
            let k = split(n);
            node_hash(&root(&leaves[..k]), &root(&leaves[k..]))
        }
    }
}

/// Audit path for leaf `m` in the tree of `leaves`.
pub fn inclusion_proof(leaves: &[Hash], m: usize) -> Vec<Hash> {
    let n = leaves.len();
    if n <= 1 {
        return Vec::new();
    }
    let k = split(n);
    if m < k {
        let mut p = inclusion_proof(&leaves[..k], m);
        p.push(root(&leaves[k..]));
        p
    } else {
        let mut p = inclusion_proof(&leaves[k..], m - k);
        p.push(root(&leaves[..k]));
        p
    }
}

pub fn verify_inclusion(index: u64, size: u64, leaf: &Hash, proof: &[Hash], root: &Hash) -> bool {
    if index >= size {
        return false;
    }
    let (mut fnn, mut sn) = (index, size - 1);
    let mut r = *leaf;
    for p in proof {
        if sn == 0 {
            return false;
        }
        if fnn & 1 == 1 || fnn == sn {
            r = node_hash(p, &r);
            while fnn & 1 == 0 && fnn != 0 {
                fnn >>= 1;
                sn >>= 1;
            }
        } else {
            r = node_hash(&r, p);
        }
        fnn >>= 1;
        sn >>= 1;
    }
    sn == 0 && r == *root
}

/// Proof that the first `m` leaves form a prefix of `leaves`.
pub fn consistency_proof(leaves: &[Hash], m: usize) -> Vec<Hash> {
    fn sub(m: usize, d: &[Hash], complete: bool) -> Vec<Hash> {
        let n = d.len();
        if m == n {
            return if complete { Vec::new() } else { vec![root(d)] };
        }
        let k = split(n);
        if m <= k {
            let mut p = sub(m, &d[..k], complete);
            p.push(root(&d[k..]));
            p
        } else {
            let mut p = sub(m - k, &d[k..], false);
            p.push(root(&d[..k]));
            p
        }
    }
    if m == 0 || m >= leaves.len() {
        return Vec::new();
    }
    sub(m, leaves, true)
}

pub fn verify_consistency(m: u64, n: u64, old_root: &Hash, new_root: &Hash, proof: &[Hash]) -> bool {
    if m == 0 || m > n {
        return false;
    }
    if m == n {
        return proof.is_empty() && old_root == new_root;
    }
    if proof.is_empty() {
        return false;
    }
    let mut path: Vec<Hash> = Vec::with_capacity(proof.len() + 1);
    if m.is_power_of_two() {
        path.push(*old_root);
    }
    path.extend_from_slice(proof);
    let (mut fnn, mut sn) = (m - 1, n - 1);
    while fnn & 1 == 1 {
        fnn >>= 1;
        sn >>= 1;
    }
    let (mut fr, mut sr) = (path[0], path[0]);
    for c in &path[1..] {
        if sn == 0 {
            return false;
        }
        if fnn & 1 == 1 || fnn == sn {
            fr = node_hash(c, &fr);
            sr = node_hash(c, &sr);
            while fnn & 1 == 0 && fnn != 0 {
                fnn >>= 1;
                sn >>= 1;
            }
        } else {
            sr = node_hash(&sr, c);
        }
        fnn >>= 1;
        sn >>= 1;
    }
    fr == *old_root && sr == *new_root && sn == 0
}

// ============================================================================
// ENTRIES, CHECKPOINTS, RECEIPTS
// ============================================================================

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LogEntry {
    Grant(Grant),
    Revocation { grant_id: GrantId, reason: String, at: i64 },
    Attestation(Attestation),
}

impl LogEntry {
    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::with_tag(b"tm/v1/log-entry");
        match self {
            LogEntry::Grant(g) => {
                w.u8(0).bytes(&g.encode());
            }
            LogEntry::Revocation { grant_id, reason, at } => {
                w.u8(1).fixed(&grant_id.0).str(reason).i64(*at);
            }
            LogEntry::Attestation(a) => {
                w.u8(2).bytes(&a.encode());
            }
        }
        w.finish()
    }

    pub fn decode(b: &[u8]) -> Result<Self> {
        let mut r = Reader::expect_tag(b, b"tm/v1/log-entry")?;
        let inner = |b: &[u8], f: fn(&mut Reader) -> Result<LogEntry>| -> Result<LogEntry> {
            let mut r = Reader::new(b);
            let v = f(&mut r)?;
            r.finish()?;
            Ok(v)
        };
        let e = match r.u8()? {
            0 => inner(r.bytes()?, |r| Grant::decode(r).map(LogEntry::Grant))?,
            1 => LogEntry::Revocation {
                grant_id: GrantId(r.fixed()?),
                reason: r.str()?,
                at: r.i64()?,
            },
            2 => inner(r.bytes()?, |r| Attestation::decode(r).map(LogEntry::Attestation))?,
            _ => return Err(Error::decode("unknown log entry kind")),
        };
        r.finish()?;
        Ok(e)
    }
}

/// A signed tree head.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Checkpoint {
    pub log_id: KeyId,
    pub size: u64,
    pub root: Hash,
    pub timestamp: i64,
    pub signature: Vec<u8>,
}

impl Checkpoint {
    fn tbs(&self) -> Vec<u8> {
        let mut w = Writer::with_tag(b"tm/v1/checkpoint");
        w.fixed(&self.log_id.0)
            .u64(self.size)
            .fixed(&self.root)
            .i64(self.timestamp);
        w.finish()
    }

    pub fn sign(key: &SigningKey, size: u64, root: Hash, timestamp: i64) -> Result<Self> {
        let mut c = Checkpoint {
            log_id: key.id(),
            size,
            root,
            timestamp,
            signature: Vec::new(),
        };
        c.signature = key.sign(Ctx::Checkpoint, &c.tbs())?;
        Ok(c)
    }

    pub fn verify(&self, logs: &[PublicKey]) -> bool {
        logs.iter()
            .any(|k| k.id() == self.log_id && k.verify(Ctx::Checkpoint, &self.tbs(), &self.signature))
    }

    pub fn encode(&self, w: &mut Writer) {
        w.bytes(&self.tbs()).bytes(&self.signature);
    }

    pub fn decode(r: &mut Reader) -> Result<Self> {
        let tbs = r.bytes()?;
        let signature = r.bytes()?.to_vec();
        let mut t = Reader::expect_tag(tbs, b"tm/v1/checkpoint")?;
        let c = Checkpoint {
            log_id: KeyId(t.fixed()?),
            size: t.u64()?,
            root: t.fixed()?,
            timestamp: t.i64()?,
            signature,
        };
        t.finish()?;
        Ok(c)
    }

    pub fn to_armor(&self) -> String {
        let mut w = Writer::new();
        self.encode(&mut w);
        enc::armor("CHECKPOINT", &w.finish())
    }

    pub fn from_armor(text: &str) -> Result<Self> {
        let raw = enc::dearmor("CHECKPOINT", text)?;
        let mut r = Reader::new(&raw);
        let c = Self::decode(&mut r)?;
        r.finish()?;
        Ok(c)
    }
}

/// Proof that a grant is in the log at a signed checkpoint.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Receipt {
    pub leaf_index: u64,
    pub proof: Vec<Hash>,
    pub checkpoint: Checkpoint,
}

impl Receipt {
    /// Does this receipt prove that `grant` was logged by one of `logs`?
    pub fn proves(&self, grant: &Grant, logs: &[PublicKey]) -> bool {
        let leaf = leaf_hash(&LogEntry::Grant(grant.clone()).encode());
        self.checkpoint.verify(logs)
            && verify_inclusion(
                self.leaf_index,
                self.checkpoint.size,
                &leaf,
                &self.proof,
                &self.checkpoint.root,
            )
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.u64(self.leaf_index).list(&self.proof, |w, h| {
            w.fixed(h);
        });
        self.checkpoint.encode(&mut w);
        w.finish()
    }

    pub fn decode(r: &mut Reader) -> Result<Self> {
        Ok(Receipt {
            leaf_index: r.u64()?,
            proof: r.list(64, |r| r.fixed())?,
            checkpoint: Checkpoint::decode(r)?,
        })
    }
}

/// Signed set of revoked grants, bound to a tree head so monitors can check
/// it against the log contents.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RevocationList {
    pub log_id: KeyId,
    pub size: u64,
    pub root: Hash,
    pub issued_at: i64,
    pub revoked: Vec<GrantId>,
    pub signature: Vec<u8>,
}

impl RevocationList {
    fn tbs(&self) -> Vec<u8> {
        let mut w = Writer::with_tag(b"tm/v1/revocations");
        w.fixed(&self.log_id.0)
            .u64(self.size)
            .fixed(&self.root)
            .i64(self.issued_at)
            .list(&self.revoked, |w, g| {
                w.fixed(&g.0);
            });
        w.finish()
    }

    pub fn verify(&self, logs: &[PublicKey]) -> bool {
        self.revoked.windows(2).all(|p| p[0] < p[1])
            && logs
                .iter()
                .any(|k| k.id() == self.log_id && k.verify(Ctx::Revocations, &self.tbs(), &self.signature))
    }

    pub fn contains(&self, id: &GrantId) -> bool {
        self.revoked.binary_search(id).is_ok()
    }

    pub fn to_armor(&self) -> String {
        let mut w = Writer::new();
        w.bytes(&self.tbs()).bytes(&self.signature);
        enc::armor("REVOCATIONS", &w.finish())
    }

    pub fn from_armor(text: &str) -> Result<Self> {
        let raw = enc::dearmor("REVOCATIONS", text)?;
        let mut r = Reader::new(&raw);
        let tbs = r.bytes()?;
        let signature = r.bytes()?.to_vec();
        r.finish()?;
        let mut t = Reader::expect_tag(tbs, b"tm/v1/revocations")?;
        let l = RevocationList {
            log_id: KeyId(t.fixed()?),
            size: t.u64()?,
            root: t.fixed()?,
            issued_at: t.i64()?,
            revoked: t.list(1 << 20, |t| Ok(GrantId(t.fixed()?)))?,
            signature,
        };
        t.finish()?;
        Ok(l)
    }
}

// ============================================================================
// FILE-BACKED LOG
// ============================================================================

/// The log as a directory with one append-only file of length-prefixed
/// entries. Publish the directory (or serve its checkpoints) so anyone can
/// replay and audit it. Several processes may write: every write takes an
/// exclusive lock on `<dir>/.lock` and reloads the file first.
pub struct LogStore {
    dir: PathBuf,
    path: PathBuf,
    entries: Vec<LogEntry>,
    leaves: Vec<Hash>,
}

impl LogStore {
    pub fn open(dir: &Path) -> Result<Self> {
        std::fs::create_dir_all(dir)?;
        let mut s = Self {
            dir: dir.to_path_buf(),
            path: dir.join("entries.tmlog"),
            entries: Vec::new(),
            leaves: Vec::new(),
        };
        s.reload()?;
        Ok(s)
    }

    fn reload(&mut self) -> Result<()> {
        let data = match std::fs::read(&self.path) {
            Ok(d) => d,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
            Err(e) => return Err(e.into()),
        };
        let mut r = Reader::new(&data);
        let (mut entries, mut leaves) = (Vec::new(), Vec::new());
        let mut remaining = data.len();
        while remaining > 0 {
            let b = r.bytes()?;
            remaining -= 4 + b.len();
            entries.push(LogEntry::decode(b)?);
            leaves.push(leaf_hash(b));
        }
        if leaves.len() < self.leaves.len() || leaves[..self.leaves.len()] != self.leaves[..] {
            return Err(Error::invalid(
                "log file was rewritten: it no longer extends what this process saw",
            ));
        }
        self.entries = entries;
        self.leaves = leaves;
        Ok(())
    }

    /// Exclusive lock, released when the returned file is dropped.
    fn lock(&mut self) -> Result<std::fs::File> {
        let f = std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(self.dir.join(".lock"))?;
        f.lock()?;
        self.reload()?;
        Ok(f)
    }

    fn append_locked(&mut self, entry: LogEntry) -> Result<u64> {
        let b = entry.encode();
        let mut w = Writer::new();
        w.bytes(&b);
        let mut f = std::fs::OpenOptions::new().create(true).append(true).open(&self.path)?;
        f.write_all(w.as_slice())?;
        f.sync_all()?;
        self.leaves.push(leaf_hash(&b));
        self.entries.push(entry);
        Ok(self.size() - 1)
    }

    pub fn size(&self) -> u64 {
        self.leaves.len() as u64
    }

    pub fn root(&self) -> Hash {
        root(&self.leaves)
    }

    pub fn entries(&self) -> &[LogEntry] {
        &self.entries
    }

    pub fn append(&mut self, entry: LogEntry) -> Result<u64> {
        let _lock = self.lock()?;
        self.append_locked(entry)
    }

    pub fn checkpoint(&self, key: &SigningKey, now: i64) -> Result<Checkpoint> {
        Checkpoint::sign(key, self.size(), self.root(), now)
    }

    pub fn find_grant(&self, id: &GrantId) -> Option<u64> {
        self.entries
            .iter()
            .position(|e| matches!(e, LogEntry::Grant(g) if g.id() == *id))
            .map(|i| i as u64)
    }

    /// Append any grants of `cred` not yet logged, then replace its receipts
    /// with fresh ones against a new checkpoint.
    pub fn log_credential(&mut self, cred: &Credential, key: &SigningKey, now: i64) -> Result<Credential> {
        let _lock = self.lock()?;
        let mut indices = Vec::new();
        for g in &cred.grants {
            let idx = match self.find_grant(&g.id()) {
                Some(i) => i,
                None => self.append_locked(LogEntry::Grant(g.clone()))?,
            };
            indices.push(idx);
        }
        let cp = self.checkpoint(key, now)?;
        let mut out = cred.clone();
        out.receipts = indices
            .into_iter()
            .map(|i| Receipt {
                leaf_index: i,
                proof: inclusion_proof(&self.leaves, i as usize),
                checkpoint: cp.clone(),
            })
            .collect();
        Ok(out)
    }

    pub fn revoke(&mut self, grant_id: GrantId, reason: &str, now: i64) -> Result<u64> {
        let _lock = self.lock()?;
        if self.revoked().contains(&grant_id) {
            return Err(Error::invalid("grant is already revoked"));
        }
        self.append_locked(LogEntry::Revocation {
            grant_id,
            reason: reason.to_string(),
            at: now,
        })
    }

    pub fn revoked(&self) -> Vec<GrantId> {
        let mut v: Vec<GrantId> = self
            .entries
            .iter()
            .filter_map(|e| match e {
                LogEntry::Revocation { grant_id, .. } => Some(*grant_id),
                _ => None,
            })
            .collect();
        v.sort();
        v.dedup();
        v
    }

    pub fn revocation_list(&self, key: &SigningKey, now: i64) -> Result<RevocationList> {
        let mut l = RevocationList {
            log_id: key.id(),
            size: self.size(),
            root: self.root(),
            issued_at: now,
            revoked: self.revoked(),
            signature: Vec::new(),
        };
        l.signature = key.sign(Ctx::Revocations, &l.tbs())?;
        Ok(l)
    }

    pub fn consistency_proof(&self, old_size: u64) -> Vec<Hash> {
        consistency_proof(&self.leaves, old_size as usize)
    }

    pub fn root_at(&self, size: u64) -> Option<Hash> {
        (size as usize <= self.leaves.len()).then(|| root(&self.leaves[..size as usize]))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::grant::tests::{agent_spec, world, NOW};
    use crate::grant::{level, verify};

    fn leaves(n: usize) -> Vec<Hash> {
        (0..n).map(|i| leaf_hash(&(i as u64).to_be_bytes())).collect()
    }

    #[test]
    fn inclusion_proofs_for_all_sizes() {
        for n in 1..=33 {
            let l = leaves(n);
            let r = root(&l);
            for i in 0..n {
                let p = inclusion_proof(&l, i);
                assert!(verify_inclusion(i as u64, n as u64, &l[i], &p, &r), "n={n} i={i}");
                if n > 1 {
                    assert!(!verify_inclusion(i as u64, n as u64, &l[(i + 1) % n], &p, &r));
                }
            }
        }
    }

    #[test]
    fn consistency_proofs_for_all_sizes() {
        for n in 1..=33usize {
            let l = leaves(n);
            for m in 1..=n {
                let p = consistency_proof(&l, m);
                let (old, new) = (root(&l[..m]), root(&l));
                assert!(verify_consistency(m as u64, n as u64, &old, &new, &p), "m={m} n={n}");
                if m < n {
                    // A forked history must not pass.
                    let mut forked = l.clone();
                    forked[m - 1] = leaf_hash(b"rewritten");
                    assert!(
                        !verify_consistency(m as u64, n as u64, &old, &root(&forked), &p),
                        "m={m} n={n}"
                    );
                }
            }
        }
    }

    #[test]
    fn known_answer_matches_rfc_structure() {
        // root of 3 leaves = H(1 || H(1 || l0 || l1) || l2)
        let l = leaves(3);
        assert_eq!(root(&l), node_hash(&node_hash(&l[0], &l[1]), &l[2]));
    }

    #[test]
    fn store_receipts_and_revocations() {
        let dir = std::env::temp_dir().join(format!("tm-log-test-{}", enc::hex(&crypto::random::<8>().unwrap())));
        let log_key = SigningKey::generate().unwrap();
        let mut w = world(level::VERIFIED);
        w.anchors.logs = vec![log_key.public().clone()];
        let bot = SigningKey::generate().unwrap();
        let cred = w
            .owner_cred
            .extend(&w.owner, agent_spec(&bot, "orders.read", Some(1), 0), &w.anchors, NOW)
            .unwrap();

        let mut store = LogStore::open(&dir).unwrap();
        let logged = store.log_credential(&cred, &log_key, NOW).unwrap();
        assert!(verify(&logged, &w.anchors, NOW).unwrap().logged);

        // Receipts survive a round trip through the credential file format.
        assert!(
            verify(&Credential::from_armor(&logged.to_armor()).unwrap(), &w.anchors, NOW)
                .unwrap()
                .logged
        );

        let old_size = store.size();
        let old_root = store.root();
        let leaf_id = cred.grants[1].id();
        store.revoke(leaf_id, "key leaked", NOW).unwrap();
        assert!(store.revoke(leaf_id, "again", NOW).is_err());

        // A second writer on the same directory sees and extends the first's entries.
        let mut other = LogStore::open(&dir).unwrap();
        let extra = other.log_credential(&cred, &log_key, NOW).unwrap();
        assert!(verify(&extra, &w.anchors, NOW).unwrap().logged);
        store
            .append(LogEntry::Revocation {
                grant_id: GrantId([9; 32]),
                reason: "x".into(),
                at: NOW,
            })
            .unwrap();
        assert_eq!(store.size(), other.size() + 1, "store reloaded before appending");

        // Reopen from disk: same tree.
        let store2 = LogStore::open(&dir).unwrap();
        assert_eq!(store2.root(), store.root());
        let p = store2.consistency_proof(old_size);
        assert!(verify_consistency(
            old_size,
            store2.size(),
            &old_root,
            &store2.root(),
            &p
        ));

        let rl = store2.revocation_list(&log_key, NOW).unwrap();
        let rl = RevocationList::from_armor(&rl.to_armor()).unwrap();
        assert!(rl.verify(&w.anchors.logs));
        assert!(rl.contains(&leaf_id));
        assert!(!rl.contains(&cred.grants[0].id()));
        std::fs::remove_dir_all(&dir).ok();
    }
}
