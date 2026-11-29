# Trust-Model

**Post-quantum trust for AI agents.** A bot can't open a connection to a
service that runs Trust-Model without a credential. What the credential
lets it do depends on its trust level, and the service's own policy decides
what each level may do there.

- **Offline-verifiable delegation chains.** Authority → owner → bot →
  sub-agent. Each link can only *narrow* what the previous one allowed. No CA
  server or database sits in the verification path.
- **Self-certifying identities.** A bot's id is the hash of its own
  ML-DSA-65 public key. Nobody can re-point it.
- **Trust levels L0–L3**, with L3 earned by an auditor's attestation of the
  bot's model weights.
- **Transparency log.** An RFC 9162-style Merkle log with signed checkpoints,
  inclusion receipts carried inside credentials, consistency proofs and signed
  revocation lists. A leaked owner key cannot mint bots quietly.
- **Encrypted, mutually authenticated channel.** Ephemeral ML-KEM-768 plus
  ML-DSA-65 transcript signatures, then ChaCha20-Poly1305. Every request is
  authorised against the caller's chain before your handler runs.
- **Bots request their own credentials** over that same channel, using a
  throwaway self-signed identity.

Built on audited RustCrypto primitives (`ml-dsa`, `ml-kem`,
`chacha20poly1305`, `sha3`). No async runtime, no serde, no database,
`#![forbid(unsafe_code)]`.

## Trust levels

| Level | Meaning | How you get it |
|---|---|---|
| L0 | Self-signed: same key as before, nothing more | Any bot, any time |
| L1 | Owner is registered with an authority | Authority issues an owner grant at level 1 |
| L2 | Owner's identity is verified | Authority issues an owner grant at level 2 |
| L3 | L2, and the bot's model hash is attested by a trusted auditor | `tm attest` + `tm attach` |

Levels never go up along a chain. Which level an action needs is decided by
the **relying party**, not the issuer:

```text
# shop.policy
authority      authority.pub
auditor        auditor.pub
log            log.pub
revocations    revoked.tmr max-age 600     # fail closed when missing or stale
min-level      1
require-logged 2                           # L2+ chains must carry log receipts
allow orders.read   1                      # most specific rule wins,
allow orders.*      2                      # unmatched actions are denied
allow payments.*    3
```

## What a link can narrow

Every grant carries:

- **capabilities**: dotted names, with an optional trailing `.*`
- **spend limit**: the largest amount one request may carry
- **audience**: the peers this credential may be presented to
- **max depth**: how many further delegations are allowed
- **model hash**, and a **validity window**

A child must be covered by its parent on every axis. It also can't outlive
the parent, and its max depth must be strictly lower. `tm grant` refuses to
create a link that would fail verification.

## Quick start

```sh
cargo build --release
examples/demo.sh          # the whole story below, in separate processes over TCP
cargo test                # unit tests + an end-to-end TCP test
cargo run --release --example bench
```

What `demo.sh` shows (actual output, trimmed; ids differ per run):

```text
== The bot requests its own credential (it connects with a self-signed L0 identity)
  [1] agent       'buyer-bot'  tm15ejndli44mrnjz3q3h6nf3lnmiqcb7t2tt4js3qtbxqgnxlpovia
        caps   orders.create,orders.read,payments.spend
        limits max-depth 1, spend-limit 5000
== An unenrolled key is refused
  tm: denied: issuer said: tm1d2egifv23rm3 is not enrolled
== Bot (L2): orders yes, payments no
  OK: done: orders.create
  DENIED: payments.spend needs L3 audited model here; 'buyer-bot' is L2 verified owner
== An auditor attests the bot's model: Level 3
  OK: done: payments.spend
  DENIED: amount 5001 exceeds the chain's spend limit 5000
  DENIED: 'buyer-bot' holds no capability for inventory.read
== The bot spins up a read-only sub-agent (must be logged to be accepted)
  tm: denied: server refused us: 'buyer-bot/reader' has grants missing from the transparency log
  OK: done: orders.read
  DENIED: 'buyer-bot/reader' holds no capability for orders.create
== Revoke the bot. The shop reloads its policy; bot and sub-agent are both refused
  tm: denied: server refused us: 'buyer-bot': grant 0456e3d565c1 in its chain is revoked
  tm: denied: server refused us: 'buyer-bot/reader': grant 0456e3d565c1 in its chain is revoked
```

## The flow

```sh
tm keygen authority; tm keygen owner; tm keygen bot; tm keygen log; tm keygen auditor

# Authority vouches for the owner (L2), and the grant is logged
tm owner-grant --authority authority.key --owner owner.pub --name acme --level 2 \
   --caps 'orders.*,payments.*' --spend 100000 --depth 2 --out owner.cred
tm log append --dir log --log-key log.key --cred owner.cred

# Owner enrolls the bot and runs an issuer
tm enroll --dir enroll --agent bot.pub --name buyer-bot --caps orders.create,payments.spend \
   --spend 5000 --ttl 3600 --model-file weights.bin
tm issuer --listen 0.0.0.0:7401 --key owner.key --cred owner.cred --enroll enroll \
   --policy issuer.policy --log log --log-key log.key

# The bot asks for its credential (renew the same way before it expires)
tm request --issuer owner-host:7401 --key bot.key --name buyer-bot --policy bot.policy \
   --model-file weights.bin --out bot.cred

# Optional: model audit -> L3
tm attest --auditor auditor.key --model-file weights.bin --statement "passed eval v3" --out bot.att
tm attach --cred bot.cred --att bot.att

# Use it
tm call --connect shop:7402 --key bot.key --cred bot.cred --policy bot.policy \
   --action payments.spend --amount 4999
```

As a library, a service is about ten lines:

```rust
let mut chan = channel::accept(tcp, &my_identity, &policy, app::now())?;
app::serve(&mut chan, &policy, |peer, req| {
    // only reached if peer's chain covers req.action, its level meets the
    // policy, and req.amount is within the chain's spend limit
    Ok(handle(peer, req))
})?;
```

## Protocol

Handshake (SIGMA-I over a KEM):

```text
C -> S  ClientHello   nonce_c, ek_c                   (fresh ML-KEM-768 key)
S -> C  ServerHello   nonce_s, ct, AEAD_hs(cred_s, sig_s)
C -> S  ClientAuth    AEAD_hs(cred_c, sig_c)
S -> C  Verdict       AEAD_app(accept | reject: reason)

th1 = H(ClientHello, nonce_s, ct)       hs  = SHAKE256-KDF("hs",  ss, th1)
sig_s = ML-DSA(sk_s, "server", th1, cred_s)    th2 = H(th1, ServerAuth)
sig_c = ML-DSA(sk_c, "client", th2, cred_c)    th3 = H(th2, ClientAuth)
                                        app = SHAKE256-KDF("app", ss, th3) -> c2s, s2c, exporter
```

- Both sides prove possession of the key their credential names, bound to
  this session. A copied credential file is worthless.
- Forward secrecy: the ML-KEM key lives for a single handshake.
- Credentials travel encrypted. The client checks the server before sending
  its own credential, so the client's identity is hidden even from an active
  attacker. The server's identity is hidden from passive observers only.
- Every ML-DSA signature uses a FIPS 204 context string for its purpose
  (`tm/v1/grant`, `tm/v1/handshake`, `tm/v1/checkpoint`, ...), so a
  signature made for one purpose never verifies as another.
- Records: ChaCha20-Poly1305 with a per-direction 64-bit counter nonce.
  Replays and reordering fail authentication.

Encoding: every signed or hashed object uses one canonical binary layout
(`enc.rs`: big-endian integers, u32 length prefixes, canonical ordering
enforced on decode). Files are PEM-style armor (`-----BEGIN TM CREDENTIAL-----`).

Log: `leaf = SHA3-256(0x00 || entry)`, `node = SHA3-256(0x01 || l || r)`,
with the RFC 9162 tree shape and proof algorithms. Tests cover every tree
size from 1 to 33, including rejection of forked histories. Several
processes can share a log directory: every write takes a file lock and
reloads, and refuses to continue if the file no longer extends what it saw.

## Numbers

Release build, measured with `examples/bench.rs` on a Linux cloud VM:

| Operation | Time |
|---|---|
| ML-DSA-65 sign (hedged) | 0.70 ms |
| ML-DSA-65 verify | 0.16 ms |
| Verify a 3-link credential | 0.52 ms |
| Full handshake, both sides | 3.3 ms |

Public key 1,952 B, signature 3,309 B. A credential is roughly 5.4 KB per
link (binary), most of it the public key and signature.

## Layout

```text
src/
  enc.rs         canonical encoding, hex/base64/base32, armor
  crypto.rs      ML-DSA-65, ML-KEM-768, ChaCha20-Poly1305, SHA3/SHAKE KDF, key ids
  capability.rs  capability patterns and set coverage
  grant.rs       grants, attestations, credentials, chain verification, levels
  log.rs         Merkle log, receipts, checkpoints, revocation lists, file store
  policy.rs      relying-party policy: admission + per-action authorisation
  channel.rs     handshake and encrypted records
  app.rs         request/response with authorisation
  issuer.rs      enrollment and online issuance
  bin/tm.rs      CLI
tests/e2e.rs     full lifecycle over TCP
examples/        demo.sh, bench.rs
```

## Limits (honest)

- **The protocol is new and unaudited.** The primitives are audited, but how
  they're combined is not. A Tamarin model of the handshake and the chain
  rules is the obvious next step.
- **An attestation is about a hash, not a running process.** L3 proves an
  auditor vouched for some weights. It doesn't prove the bot is running
  them; that needs TEE remote attestation bound into the handshake.
- **Spend limits apply per request, not in total.** A total budget needs
  state at the relying party.
- **Revocation is pull-based.** Peers load signed lists and fail closed when
  they're stale. There's no push or OCSP-style lookup.
- **The log has no witnesses.** A split view (one history shown to some
  peers, another to others) is only caught by comparing checkpoints
  (`tm log consistency`). There's no gossip or cosigning yet.
- **No key rotation.** Rotating means re-enrolling under a new key. KERI-style
  pre-rotation would fit well here.
- **Clocks matter.** Validity checks allow 120 s of skew.
- **Secret key files are not encrypted at rest** (mode 0600 only).
- **Pure post-quantum, no classical hybrid.** Adding X25519 (X-Wing) is a
  contained change in `crypto.rs` and `channel.rs`.

## History

v0.x was an HTTP CA backed by Postgres. Certificates didn't bind the bot's
key and requests weren't authenticated. v1 replaces it with this design.
