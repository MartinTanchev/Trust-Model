//! The whole story over real TCP: authority, owner, an issuer daemon, a bot
//! that requests its own credential, a model audit, a shop that enforces
//! levels per action, a sub-agent, the transparency log, and revocation.

use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::thread;
use trust_model::app::{self, Request, Status};
use trust_model::capability::CapSet;
use trust_model::channel::{self, Identity};
use trust_model::crypto::SigningKey;
use trust_model::grant::{level, Anchors, Attestation, Caveats, Credential, GrantKind, GrantSpec};
use trust_model::issuer::{self, Enrollment, IssueRequest, Issuer};
use trust_model::log::LogStore;
use trust_model::policy::TrustPolicy;

fn tmpdir(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("tm-e2e-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// A service that authorises every request with `policy` and echoes the action.
fn spawn_shop(identity: Identity, policy: TrustPolicy) -> String {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap().to_string();
    thread::spawn(move || {
        for s in l.incoming() {
            let Ok(s) = s else { continue };
            if let Ok(mut chan) = channel::accept(s, &identity, &policy, app::now()) {
                let _ = app::serve(&mut chan, &policy, |peer, req| {
                    Ok(format!("{} did {} {:?}", peer.name, req.action, req.amount).into_bytes())
                });
            }
        }
    });
    addr
}

fn call(addr: &str, me: &Identity, policy: &TrustPolicy, action: &str, amount: Option<u64>) -> Result<Status, String> {
    let s = TcpStream::connect(addr).unwrap();
    let mut chan = channel::connect(s, me, policy, app::now()).map_err(|e| e.to_string())?;
    let r = chan
        .call(&Request::new(action, amount, b""))
        .map_err(|e| e.to_string())?;
    Ok(r.status)
}

#[test]
fn full_lifecycle() {
    let now = app::now();
    let authority = SigningKey::generate().unwrap();
    let auditor = SigningKey::generate().unwrap();
    let log_key = SigningKey::generate().unwrap();
    let owner = SigningKey::generate().unwrap();
    let anchors = Anchors {
        authorities: vec![authority.public().clone()],
        auditors: vec![auditor.public().clone()],
        logs: vec![log_key.public().clone()],
    };

    // Authority verifies the owner (Level 2).
    let owner_cred = Credential::issue_owner(
        &authority,
        GrantSpec {
            kind: GrantKind::Owner,
            subject_key: owner.public().clone(),
            subject_name: "acme-robotics".into(),
            level: level::VERIFIED,
            capabilities: CapSet::parse_list("orders.*,payments.*,inventory.*").unwrap(),
            caveats: Caveats {
                spend_limit: Some(100_000),
                audience: None,
                max_depth: 2,
            },
            model_hash: None,
            not_before: now - 60,
            not_after: now + 365 * 86_400,
        },
    )
    .unwrap();

    // The issuer daemon, with an enrollment for one bot.
    let enroll_dir = tmpdir("enroll");
    let bot_key = SigningKey::generate().unwrap();
    let model = [0x42u8; 32];
    Enrollment {
        agent: bot_key.id(),
        name: "buyer-bot".into(),
        capabilities: CapSet::parse_list("orders.create,orders.read,payments.spend").unwrap(),
        spend_limit: Some(5_000),
        audience: None,
        max_depth: 1,
        ttl: 3600,
        model_hash: Some(model),
    }
    .save(&enroll_dir)
    .unwrap();

    let issuer_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let issuer_addr = issuer_listener.local_addr().unwrap().to_string();
    let mut issuer = Issuer {
        identity: Identity::new(SigningKey::from_armor(&owner.to_armor()).unwrap(), owner_cred.clone()).unwrap(),
        enroll_dir: enroll_dir.clone(),
        policy: TrustPolicy::new(anchors.clone()),
        log: Some((
            LogStore::open(&tmpdir("log")).unwrap(),
            SigningKey::from_armor(&log_key.to_armor()).unwrap(),
        )),
    };
    let issuer_thread = thread::spawn(move || {
        let mut results = Vec::new();
        for s in issuer_listener.incoming().take(2) {
            results.push(issuer.handle(s.unwrap(), app::now()).map_err(|e| e.to_string()));
        }
        (results, issuer)
    });

    // The bot's own policy: trust the authority (to authenticate the issuer and peers).
    let bot_policy = TrustPolicy::new(anchors.clone());

    // 1. The bot requests its credential.
    let req = IssueRequest {
        capabilities: CapSet::default(),
        model_hash: Some(model),
    };
    let mut bot = issuer::request_credential(
        TcpStream::connect(&issuer_addr).unwrap(),
        bot_key,
        "buyer-bot",
        &req,
        &bot_policy,
        now,
    )
    .unwrap();

    // 2. An impostor with an unenrolled key is refused.
    let err = issuer::request_credential(
        TcpStream::connect(&issuer_addr).unwrap(),
        SigningKey::generate().unwrap(),
        "impostor",
        &req,
        &bot_policy,
        now,
    )
    .unwrap_err();
    assert!(err.to_string().contains("not enrolled"), "{err}");

    let (results, issuer) = issuer_thread.join().unwrap();
    assert_eq!(results.len(), 2);
    let issuer_log = issuer.log.unwrap().0;

    let v = trust_model::grant::verify(&bot.cred, &anchors, now).unwrap();
    assert_eq!(v.level, level::VERIFIED);
    assert!(v.logged, "issuer logged the whole chain, owner grant included");

    // The shop's policy. It requires logging and a fresh revocation list.
    let shop_policy = |rl_log: &LogStore| {
        let mut p = TrustPolicy::new(anchors.clone())
            .allow("orders.read", 1)
            .unwrap()
            .allow("orders.*", 2)
            .unwrap()
            .allow("payments.*", 3)
            .unwrap();
        p.min_level = 1;
        p.require_logged_from = Some(2);
        p.revocations = Some(rl_log.revocation_list(&log_key, app::now()).unwrap());
        p.revocations_max_age = Some(600);
        p
    };
    let mut issuer_log = issuer_log;
    let new_shop = |name: &str, log: &mut LogStore| -> Identity {
        let key = SigningKey::generate().unwrap();
        let cred = owner_cred
            .extend(&owner, shop_spec(&key, name, now), &anchors, now)
            .unwrap();
        Identity::new(key, log.log_credential(&cred, &log_key, now).unwrap()).unwrap()
    };
    let shop_id = new_shop("shop", &mut issuer_log);
    let shop = spawn_shop(shop_id, shop_policy(&issuer_log));

    // 3. Level 2 is enough for orders, not for payments.
    assert_eq!(call(&shop, &bot, &bot_policy, "orders.create", None), Ok(Status::Ok));
    assert_eq!(
        call(&shop, &bot, &bot_policy, "payments.spend", Some(100)),
        Ok(Status::Denied)
    );

    // 4. An auditor attests the bot's model: Level 3 unlocks payments, within the spend limit.
    bot.cred.attestations.push(
        Attestation::sign(
            &auditor,
            model,
            "passed agent-safety eval v3",
            now - 60,
            now + 30 * 86_400,
        )
        .unwrap(),
    );
    assert_eq!(
        call(&shop, &bot, &bot_policy, "payments.spend", Some(4_999)),
        Ok(Status::Ok)
    );
    assert_eq!(
        call(&shop, &bot, &bot_policy, "payments.spend", Some(5_001)),
        Ok(Status::Denied)
    );
    assert_eq!(
        call(&shop, &bot, &bot_policy, "inventory.read", None),
        Ok(Status::Denied)
    );

    // 5. The bot spins up a sub-agent with less power. Unlogged, the shop refuses it.
    let sub_key = SigningKey::generate().unwrap();
    let sub_cred = bot
        .cred
        .extend(
            &bot.key,
            GrantSpec {
                kind: GrantKind::Delegation,
                subject_key: sub_key.public().clone(),
                subject_name: "buyer-bot/reader".into(),
                level: level::VERIFIED,
                capabilities: CapSet::parse_list("orders.read").unwrap(),
                caveats: Caveats {
                    spend_limit: Some(0),
                    audience: None,
                    max_depth: 0,
                },
                model_hash: None,
                not_before: now,
                not_after: now + 600,
            },
            &anchors,
            now,
        )
        .unwrap();
    let sub = Identity::new(SigningKey::from_armor(&sub_key.to_armor()).unwrap(), sub_cred.clone()).unwrap();
    let e = call(&shop, &sub, &bot_policy, "orders.read", None).unwrap_err();
    assert!(e.contains("transparency log"), "{e}");

    let sub = Identity::new(sub_key, issuer_log.log_credential(&sub_cred, &log_key, now).unwrap()).unwrap();

    // Only the holder's key can extend a credential.
    let stranger = SigningKey::generate().unwrap();
    let e = owner_cred
        .extend(&stranger, shop_spec(&stranger, "fake", now), &anchors, now)
        .unwrap_err();
    assert!(e.to_string().contains("does not match"), "{e}");

    assert_eq!(call(&shop, &sub, &bot_policy, "orders.read", None), Ok(Status::Ok));
    assert_eq!(
        call(&shop, &sub, &bot_policy, "orders.create", None),
        Ok(Status::Denied)
    );

    // 6. Revoke the bot's grant in the log. A shop with the new list refuses the
    //    bot *and* its sub-agent.
    let bot_grant = bot.cred.grants[1].id();
    issuer_log.revoke(bot_grant, "decommissioned", now).unwrap();
    let shop3_id = new_shop("shop3", &mut issuer_log);
    let shop3 = spawn_shop(shop3_id, shop_policy(&issuer_log));
    let e = call(&shop3, &bot, &bot_policy, "orders.create", None).unwrap_err();
    assert!(e.contains("revoked"), "{e}");
    let e = call(&shop3, &sub, &bot_policy, "orders.read", None).unwrap_err();
    assert!(e.contains("revoked"), "{e}");
}

fn shop_spec(key: &SigningKey, name: &str, now: i64) -> GrantSpec {
    GrantSpec {
        kind: GrantKind::Agent,
        subject_key: key.public().clone(),
        subject_name: name.into(),
        level: level::VERIFIED,
        capabilities: CapSet::parse_list("inventory.*").unwrap(),
        caveats: Caveats {
            spend_limit: Some(0),
            audience: None,
            max_depth: 0,
        },
        model_hash: None,
        not_before: now,
        not_after: now + 86_400,
    }
}
