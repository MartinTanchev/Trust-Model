//! `tm`: command-line front end for Trust-Model.

use std::collections::HashMap;
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;
use trust_model::app::{self, Request, Status};
use trust_model::capability::CapSet;
use trust_model::channel::{self, Identity};
use trust_model::crypto::{self, KeyId, PublicKey, SigningKey};
use trust_model::enc;
use trust_model::error::{Error, Result};
use trust_model::grant::{self, level, Anchors, Attestation, Caveats, Credential, GrantId, GrantKind, GrantSpec};
use trust_model::issuer::{self, Enrollment, IssueRequest, Issuer};
use trust_model::log::{self as tlog, Checkpoint, LogEntry, LogStore};
use trust_model::policy::TrustPolicy;

// `println!` panics when stdout is closed early (e.g. `tm inspect | head -1`).
// A CLI should just stop writing instead, so all output goes through these.
macro_rules! out {
    ($($t:tt)*) => {{
        use std::io::Write as _;
        let _ = writeln!(std::io::stdout(), $($t)*);
    }};
}
macro_rules! out_raw {
    ($($t:tt)*) => {{
        use std::io::Write as _;
        let _ = write!(std::io::stdout(), $($t)*);
    }};
}
macro_rules! err {
    ($($t:tt)*) => {{
        use std::io::Write as _;
        let _ = writeln!(std::io::stderr(), $($t)*);
    }};
}

const USAGE: &str = "\
tm: post-quantum trust for AI agents

KEYS
  tm keygen <name>                       write <name>.key (secret, 0600) and <name>.pub
  tm id <file.pub|file.key>              print a key id
  tm hash <file>                         SHA3-256 of a file (e.g. model weights)

AUTHORITY / OWNER / AUDITOR
  tm owner-grant --authority A.key --owner O.pub --name NAME --level 1|2 --caps LIST
                 [--spend N] [--depth N] [--days N] --out owner.cred
  tm grant       --key ISSUER.key --cred ISSUER.cred --policy P --to SUBJECT.pub --name NAME
                 --caps LIST [--spend N] [--audience ID,..] [--depth N] [--hours N]
                 [--model HEX | --model-file F] --out X.cred
  tm attest      --auditor AU.key (--model HEX | --model-file F) --statement TEXT [--days N] --out X.att
  tm attach      --cred X.cred --att X.att

ONLINE ISSUANCE
  tm enroll      --dir DIR --agent (ID | B.pub) --name NAME --caps LIST [--spend N]
                 [--audience ID,..] [--depth N] [--ttl SECS] [--model HEX]
  tm issuer      --listen ADDR --key O.key --cred O.cred --enroll DIR --policy P
                 [--log DIR --log-key L.key]
  tm request     --issuer ADDR --key B.key --name NAME --policy P [--caps LIST]
                 [--model HEX | --model-file F] --out B.cred

TRANSPARENCY LOG
  tm log append       --dir DIR --log-key L.key --cred X.cred     (adds receipts in place)
  tm log revoke       --dir DIR --grant ID --reason TEXT
  tm log revocations  --dir DIR --log-key L.key --out R.tmr
  tm log checkpoint   --dir DIR --log-key L.key --out X.cp
  tm log consistency  --dir DIR --checkpoint OLD.cp --log-pub L.pub
  tm log show         --dir DIR

USE
  tm inspect     --cred X.cred [--policy P]
  tm serve       --listen ADDR --key K.key --cred K.cred --policy P
  tm call        --connect ADDR --key K.key --cred K.cred --policy P --action A [--amount N] [--body TEXT]
";

struct Args {
    pos: Vec<String>,
    flags: HashMap<String, String>,
}

impl Args {
    fn parse(raw: Vec<String>) -> Result<Self> {
        let (mut pos, mut flags) = (Vec::new(), HashMap::new());
        let mut it = raw.into_iter();
        while let Some(a) = it.next() {
            if let Some(name) = a.strip_prefix("--") {
                let v = it
                    .next()
                    .ok_or_else(|| Error::decode(format!("--{name} needs a value")))?;
                if flags.insert(name.to_string(), v).is_some() {
                    return Err(Error::decode(format!("--{name} given twice")));
                }
            } else {
                pos.push(a);
            }
        }
        Ok(Self { pos, flags })
    }
    fn get(&self, k: &str) -> Option<&str> {
        self.flags.get(k).map(String::as_str)
    }
    fn req(&self, k: &str) -> Result<&str> {
        self.get(k).ok_or_else(|| Error::decode(format!("missing --{k}")))
    }
    fn path(&self, k: &str) -> Result<PathBuf> {
        self.req(k).map(PathBuf::from)
    }
    fn num<T: std::str::FromStr>(&self, k: &str) -> Result<Option<T>> {
        self.get(k)
            .map(|v| v.parse().map_err(|_| Error::decode(format!("--{k} must be a number"))))
            .transpose()
    }
    fn caps(&self, k: &str) -> Result<CapSet> {
        CapSet::parse_list(self.get(k).unwrap_or(""))
    }
    fn audience(&self) -> Result<Option<Vec<KeyId>>> {
        self.get("audience")
            .map(|s| s.split(',').map(|x| KeyId::parse(x.trim())).collect::<Result<Vec<_>>>())
            .transpose()
    }
    fn model(&self) -> Result<Option<[u8; 32]>> {
        match (self.get("model"), self.get("model-file")) {
            (Some(_), Some(_)) => Err(Error::decode("use --model or --model-file, not both")),
            (Some(h), None) => Ok(Some(enc::unhex_32(h)?)),
            (None, Some(f)) => Ok(Some(crypto::sha3_file(Path::new(f))?)),
            (None, None) => Ok(None),
        }
    }
}

fn key_id_of_file(p: &Path) -> Result<KeyId> {
    let text = std::fs::read_to_string(p).map_err(|e| Error::decode(format!("cannot read {}: {e}", p.display())))?;
    if text.contains("BEGIN TM SECRET KEY") {
        Ok(SigningKey::from_armor(&text)?.id())
    } else {
        Ok(PublicKey::from_armor(&text)?.id())
    }
}

fn identity(a: &Args) -> Result<Identity> {
    Identity::new(SigningKey::load(&a.path("key")?)?, Credential::load(&a.path("cred")?)?)
}

fn fmt_time(t: i64) -> String {
    let now = app::now();
    let d = t - now;
    let rel = match d.abs() {
        s if s < 2 => return "now".into(),
        s if s < 120 => format!("{s}s"),
        s if s < 7200 => format!("{}m", s / 60),
        s if s < 172_800 => format!("{}h", s / 3600),
        s => format!("{}d", s / 86_400),
    };
    if d >= 0 {
        format!("in {rel}")
    } else {
        format!("{rel} ago")
    }
}

fn print_credential(c: &Credential) {
    for (i, g) in c.grants.iter().enumerate() {
        out!(
            "  [{i}] {:<11} '{}'  {}",
            g.kind.to_string(),
            g.subject_name,
            g.subject()
        );
        out!("        issuer {}   {}", g.issuer.short(), level::name(g.level));
        out!("        caps   {}", g.capabilities);
        let mut cav = format!("max-depth {}", g.caveats.max_depth);
        if let Some(l) = g.caveats.spend_limit {
            cav += &format!(", spend-limit {l}");
        }
        if let Some(a) = &g.caveats.audience {
            cav += &format!(
                ", audience {}",
                a.iter().map(|k| k.short()).collect::<Vec<_>>().join(",")
            );
        }
        out!("        limits {cav}");
        if let Some(m) = &g.model_hash {
            out!("        model  {}", enc::hex(m));
        }
        out!("        valid  {} .. {}", fmt_time(g.not_before), fmt_time(g.not_after));
        out!("        id     {}", g.id());
    }
    for a in &c.attestations {
        out!(
            "  attestation by {}: \"{}\" (model {}, expires {})",
            a.auditor.short(),
            a.statement,
            &enc::hex(&a.model_hash)[..16],
            fmt_time(a.not_after)
        );
    }
    for r in &c.receipts {
        out!(
            "  receipt: leaf {} in log {} at size {}",
            r.leaf_index,
            r.checkpoint.log_id.short(),
            r.checkpoint.size
        );
    }
}

fn run(raw: Vec<String>) -> Result<ExitCode> {
    let a = Args::parse(raw)?;
    let cmd: Vec<&str> = a.pos.iter().map(String::as_str).collect();
    let now = app::now();
    match cmd.as_slice() {
        [] | ["help"] => out_raw!("{USAGE}"),

        ["keygen", name] => {
            let k = SigningKey::generate()?;
            k.save(Path::new(name))?;
            out!("{}", k.id());
            err!("wrote {name}.key (secret) and {name}.pub");
        }
        ["id", file] => out!("{}", key_id_of_file(Path::new(file))?),
        ["hash", file] => out!("{}", enc::hex(&crypto::sha3_file(Path::new(file))?)),

        ["owner-grant"] => {
            let authority = SigningKey::load(&a.path("authority")?)?;
            let owner = PublicKey::load(&a.path("owner")?)?;
            let lvl: u8 = a.num("level")?.ok_or_else(|| Error::decode("missing --level"))?;
            let cred = Credential::issue_owner(
                &authority,
                GrantSpec {
                    kind: GrantKind::Owner,
                    subject_key: owner,
                    subject_name: a.req("name")?.to_string(),
                    level: lvl,
                    capabilities: a.caps("caps")?,
                    caveats: Caveats {
                        spend_limit: a.num("spend")?,
                        audience: None,
                        max_depth: a.num("depth")?.unwrap_or(2),
                    },
                    model_hash: None,
                    not_before: now - 60,
                    not_after: now + a.num::<i64>("days")?.unwrap_or(365) * 86_400,
                },
            )?;
            cred.save(&a.path("out")?)?;
            print_credential(&cred);
        }

        ["grant"] => {
            let key = SigningKey::load(&a.path("key")?)?;
            let parent = Credential::load(&a.path("cred")?)?;
            let policy = TrustPolicy::load(&a.path("policy")?)?;
            let pv = grant::verify(&parent, &policy.anchors, now)?;
            let mut caveats = Caveats {
                spend_limit: a.num("spend")?,
                audience: None,
                max_depth: a.num("depth")?.unwrap_or(0),
            };
            if let Some(ids) = a.audience()? {
                caveats = caveats.with_audience(ids);
            }
            let hours: i64 = a.num("hours")?.unwrap_or(24);
            let spec = GrantSpec {
                kind: GrantKind::Agent,
                subject_key: PublicKey::load(&a.path("to")?)?,
                subject_name: a.req("name")?.to_string(),
                level: pv.level.min(level::VERIFIED),
                capabilities: a.caps("caps")?,
                caveats,
                model_hash: a.model()?,
                not_before: now,
                not_after: (now + hours * 3600).min(pv.not_after),
            };
            let cred = parent.extend(&key, spec, &policy.anchors, now)?;
            cred.save(&a.path("out")?)?;
            print_credential(&cred);
        }

        ["attest"] => {
            let auditor = SigningKey::load(&a.path("auditor")?)?;
            let model = a
                .model()?
                .ok_or_else(|| Error::decode("missing --model or --model-file"))?;
            let days: i64 = a.num("days")?.unwrap_or(90);
            let att = Attestation::sign(&auditor, model, a.req("statement")?, now - 60, now + days * 86_400)?;
            std::fs::write(a.path("out")?, att.to_armor())?;
            out!("attested model {} by {}", enc::hex(&model), auditor.id().short());
        }

        ["attach"] => {
            let path = a.path("cred")?;
            let mut cred = Credential::load(&path)?;
            let att = Attestation::from_armor(&std::fs::read_to_string(a.path("att")?)?)?;
            if !cred.attestations.contains(&att) {
                cred.attestations.push(att);
            }
            cred.save(&path)?;
            out!("attached ({} attestation(s))", cred.attestations.len());
        }

        ["enroll"] => {
            let agent_arg = a.req("agent")?;
            let agent = if agent_arg.starts_with("tm1") {
                KeyId::parse(agent_arg)?
            } else {
                key_id_of_file(Path::new(agent_arg))?
            };
            let e = Enrollment {
                agent,
                name: a.req("name")?.to_string(),
                capabilities: a.caps("caps")?,
                spend_limit: a.num("spend")?,
                audience: a.audience()?.map(|mut v| {
                    v.sort();
                    v.dedup();
                    v
                }),
                max_depth: a.num("depth")?.unwrap_or(0),
                ttl: a.num("ttl")?.unwrap_or(86_400),
                model_hash: a.model()?,
            };
            let p = e.save(&a.path("dir")?)?;
            out!("enrolled {} -> {}", e.agent.short(), p.display());
        }

        ["issuer"] => {
            let log = match (a.get("log"), a.get("log-key")) {
                (Some(d), Some(k)) => Some((LogStore::open(Path::new(d))?, SigningKey::load(Path::new(k))?)),
                (None, None) => None,
                _ => return Err(Error::decode("--log and --log-key go together")),
            };
            let mut iss = Issuer {
                identity: identity(&a)?,
                enroll_dir: a.path("enroll")?,
                policy: TrustPolicy::load(&a.path("policy")?)?,
                log,
            };
            let l = TcpListener::bind(a.req("listen")?)?;
            err!(
                "issuer {} listening on {}",
                iss.identity.key.id().short(),
                l.local_addr()?
            );
            for s in l.incoming() {
                let s = s?;
                s.set_read_timeout(Some(Duration::from_secs(30)))?;
                let peer = s.peer_addr().map(|p| p.to_string()).unwrap_or_default();
                match iss.handle(s, app::now()) {
                    Ok(ids) if ids.is_empty() => err!("{peer}: no credential issued"),
                    Ok(ids) => ids
                        .iter()
                        .for_each(|id| err!("{peer}: issued credential to {}", id.short())),
                    Err(e) => err!("{peer}: {e}"),
                }
            }
        }

        ["request"] => {
            let key = SigningKey::load(&a.path("key")?)?;
            let policy = TrustPolicy::load(&a.path("policy")?)?;
            let req = IssueRequest {
                capabilities: a.caps("caps")?,
                model_hash: a.model()?,
            };
            let s = TcpStream::connect(a.req("issuer")?)?;
            s.set_read_timeout(Some(Duration::from_secs(30)))?;
            let me = issuer::request_credential(s, key, a.req("name")?, &req, &policy, now)?;
            me.cred.save(&a.path("out")?)?;
            print_credential(&me.cred);
        }

        ["log", "append"] => {
            let mut store = LogStore::open(&a.path("dir")?)?;
            let key = SigningKey::load(&a.path("log-key")?)?;
            let path = a.path("cred")?;
            let cred = store.log_credential(&Credential::load(&path)?, &key, now)?;
            cred.save(&path)?;
            out!("logged; tree size {}, root {}", store.size(), enc::hex(&store.root()));
        }
        ["log", "revoke"] => {
            let mut store = LogStore::open(&a.path("dir")?)?;
            let id = GrantId::parse(a.req("grant")?)?;
            if store.find_grant(&id).is_none() {
                err!("note: grant {id} is not in this log; revoking anyway");
            }
            let i = store.revoke(id, a.req("reason")?, now)?;
            out!("revocation logged at index {i}; publish a fresh revocation list");
        }
        ["log", "revocations"] => {
            let store = LogStore::open(&a.path("dir")?)?;
            let rl = store.revocation_list(&SigningKey::load(&a.path("log-key")?)?, now)?;
            std::fs::write(a.path("out")?, rl.to_armor())?;
            out!("{} revoked grant(s), tree size {}", rl.revoked.len(), rl.size);
        }
        ["log", "checkpoint"] => {
            let store = LogStore::open(&a.path("dir")?)?;
            let cp = store.checkpoint(&SigningKey::load(&a.path("log-key")?)?, now)?;
            std::fs::write(a.path("out")?, cp.to_armor())?;
            out!("size {} root {}", cp.size, enc::hex(&cp.root));
        }
        ["log", "consistency"] => {
            let store = LogStore::open(&a.path("dir")?)?;
            let old = Checkpoint::from_armor(&std::fs::read_to_string(a.path("checkpoint")?)?)?;
            let log_pub = PublicKey::load(&a.path("log-pub")?)?;
            if !old.verify(std::slice::from_ref(&log_pub)) {
                return Err(Error::invalid("old checkpoint is not signed by this log key"));
            }
            let proof = store.consistency_proof(old.size);
            if tlog::verify_consistency(old.size, store.size(), &old.root, &store.root(), &proof) {
                out!(
                    "consistent: size {} -> {} ({} proof hashes)",
                    old.size,
                    store.size(),
                    proof.len()
                );
            } else {
                out!("INCONSISTENT: the log no longer extends the old checkpoint");
                return Ok(ExitCode::from(3));
            }
        }
        ["log", "show"] => {
            let store = LogStore::open(&a.path("dir")?)?;
            for (i, e) in store.entries().iter().enumerate() {
                match e {
                    LogEntry::Grant(g) => out!("{i:>5}  grant       {} '{}' {}", g.kind, g.subject_name, g.id()),
                    LogEntry::Revocation { grant_id, reason, at } => {
                        out!("{i:>5}  revocation  {grant_id} \"{reason}\" ({})", fmt_time(*at))
                    }
                    LogEntry::Attestation(at) => out!(
                        "{i:>5}  attestation {} \"{}\"",
                        &enc::hex(&at.model_hash)[..16],
                        at.statement
                    ),
                }
            }
            out!("size {} root {}", store.size(), enc::hex(&store.root()));
        }

        ["inspect"] => {
            let cred = Credential::load(&a.path("cred")?)?;
            print_credential(&cred);
            let (policy, label) = match a.get("policy") {
                Some(p) => (TrustPolicy::load(Path::new(p))?, "policy"),
                None => (TrustPolicy::new(Anchors::default()), "self-check (no policy given)"),
            };
            match policy.admit(&cred, None, now) {
                Ok(v) => {
                    out!("\n{label}: ACCEPTED");
                    out!("  holder   '{}' {}", v.name, v.subject);
                    out!("  level    {}", level::name(v.level));
                    out!("  caps     {}", v.capabilities);
                    out!("  logged   {}", if v.logged { "yes" } else { "no" });
                    if let Some(o) = &v.owner_name {
                        out!("  owner    '{o}'");
                    }
                    out!("  expires  {}", fmt_time(v.not_after));
                }
                Err(e) => {
                    out!("\n{label}: REJECTED: {e}");
                    return Ok(ExitCode::from(2));
                }
            }
        }

        ["serve"] => {
            let me = Arc::new(identity(&a)?);
            let policy = Arc::new(TrustPolicy::load(&a.path("policy")?)?);
            let l = TcpListener::bind(a.req("listen")?)?;
            err!(
                "'{}' serving on {}",
                me.cred.leaf().map(|g| g.subject_name.as_str()).unwrap_or("?"),
                l.local_addr()?
            );
            for s in l.incoming() {
                let s = s?;
                let (me, policy) = (me.clone(), policy.clone());
                std::thread::spawn(move || {
                    let _ = s.set_read_timeout(Some(Duration::from_secs(60)));
                    let addr = s.peer_addr().map(|p| p.to_string()).unwrap_or_default();
                    match channel::accept(s, &me, &policy, app::now()) {
                        Ok(mut chan) => {
                            err!(
                                "{addr}: '{}' {} ({})",
                                chan.peer.name,
                                chan.peer.subject.short(),
                                level::name(chan.peer.level)
                            );
                            let r = app::serve(&mut chan, &policy, |peer, req| {
                                err!(
                                    "  {} -> {} {}",
                                    peer.name,
                                    req.action,
                                    req.amount.map(|x| x.to_string()).unwrap_or_default()
                                );
                                Ok(format!("done: {}", req.action).into_bytes())
                            });
                            if let Err(e) = r {
                                err!("{addr}: {e}");
                            }
                        }
                        Err(e) => err!("{addr}: refused: {e}"),
                    }
                });
            }
        }

        ["call"] => {
            let me = identity(&a)?;
            let policy = TrustPolicy::load(&a.path("policy")?)?;
            let s = TcpStream::connect(a.req("connect")?)?;
            s.set_read_timeout(Some(Duration::from_secs(30)))?;
            let mut chan = channel::connect(s, &me, &policy, now)?;
            err!("connected to '{}' ({})", chan.peer.name, level::name(chan.peer.level));
            let resp = chan.call(&Request::new(
                a.req("action")?,
                a.num("amount")?,
                a.get("body").unwrap_or("").as_bytes(),
            ))?;
            match resp.status {
                Status::Ok => out!("OK: {}", resp.text()),
                Status::Denied => {
                    out!("DENIED: {}", resp.text());
                    return Ok(ExitCode::from(2));
                }
                Status::Failed => {
                    out!("FAILED: {}", resp.text());
                    return Ok(ExitCode::from(1));
                }
            }
        }

        _ => {
            return Err(Error::decode(format!(
                "unknown command '{}'; try `tm help`",
                cmd.join(" ")
            )))
        }
    }
    Ok(ExitCode::SUCCESS)
}

fn main() -> ExitCode {
    match run(std::env::args().skip(1).collect()) {
        Ok(c) => c,
        Err(e) => {
            err!("tm: {e}");
            ExitCode::FAILURE
        }
    }
}
