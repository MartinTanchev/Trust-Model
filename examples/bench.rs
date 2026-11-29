//! Rough timings and sizes. `cargo run --release --example bench`
use std::os::unix::net::UnixStream;
use std::time::Instant;
use trust_model::capability::CapSet;
use trust_model::channel::{self, Identity};
use trust_model::crypto::{Ctx, SigningKey};
use trust_model::grant::{self, level, Anchors, Caveats, Credential, GrantKind, GrantSpec};
use trust_model::policy::TrustPolicy;

fn time<T>(label: &str, n: u32, mut f: impl FnMut() -> T) {
    let t = Instant::now();
    for _ in 0..n {
        std::hint::black_box(f());
    }
    println!("{label:<34} {:>9.1} µs", t.elapsed().as_secs_f64() * 1e6 / n as f64);
}

fn spec(k: &SigningKey, kind: GrantKind, depth: u8, now: i64) -> GrantSpec {
    GrantSpec {
        kind,
        subject_key: k.public().clone(),
        subject_name: "x".into(),
        level: level::VERIFIED,
        capabilities: CapSet::parse_list("orders.*").unwrap(),
        caveats: Caveats {
            spend_limit: Some(1000),
            audience: None,
            max_depth: depth,
        },
        model_hash: Some([1; 32]),
        not_before: now - 10,
        not_after: now + 3600,
    }
}

fn main() {
    let now = trust_model::app::now();
    let (auth, owner, bot, sub) = (
        SigningKey::generate().unwrap(),
        SigningKey::generate().unwrap(),
        SigningKey::generate().unwrap(),
        SigningKey::generate().unwrap(),
    );
    let anchors = Anchors {
        authorities: vec![auth.public().clone()],
        ..Default::default()
    };
    let mut s = spec(&owner, GrantKind::Owner, 3, now);
    s.model_hash = None;
    let oc = Credential::issue_owner(&auth, s).unwrap();
    let bc = oc
        .extend(&owner, spec(&bot, GrantKind::Agent, 2, now), &anchors, now)
        .unwrap();
    let sc = bc
        .extend(&bot, spec(&sub, GrantKind::Delegation, 1, now), &anchors, now)
        .unwrap();

    time("ML-DSA-65 keygen", 200, || SigningKey::generate().unwrap());
    time("ML-DSA-65 sign (hedged)", 200, || {
        bot.sign(Ctx::Handshake, b"m").unwrap()
    });
    let sig = bot.sign(Ctx::Handshake, b"m").unwrap();
    time("ML-DSA-65 verify", 500, || {
        bot.public().verify(Ctx::Handshake, b"m", &sig)
    });
    time("verify 3-link credential", 200, || {
        grant::verify(&sc, &anchors, now).unwrap()
    });
    let p = TrustPolicy::new(anchors.clone());
    let (si, ci) = (
        Identity::new(SigningKey::from_armor(&bot.to_armor()).unwrap(), bc.clone()).unwrap(),
        Identity::new(SigningKey::from_armor(&sub.to_armor()).unwrap(), sc.clone()).unwrap(),
    );
    time("full handshake (both sides)", 100, || {
        let (a, b) = UnixStream::pair().unwrap();
        std::thread::scope(|t| {
            let h = t.spawn(|| channel::accept(b, &si, &p, now).unwrap());
            channel::connect(a, &ci, &p, now).unwrap();
            h.join().unwrap();
        })
    });
    println!(
        "\npublic key {} B, signature {} B",
        bot.public().as_bytes().len(),
        sig.len()
    );
    println!(
        "credential: 2 links {} B, 3 links {} B (binary)",
        bc.encode().len(),
        sc.encode().len()
    );
}
