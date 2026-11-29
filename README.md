# AI-CA

A certificate authority for AI agents. A bot needs a CA-signed certificate
before other bots or services will accept its connections. What the
certificate allows depends on the bot's trust level.

All signatures are post-quantum: ML-DSA-65 (FIPS 204) via liboqs, with a separate
FIPS 204 context string for each kind of signature.

## How it works

1. **Owner** creates an account and gets an API key (shown once, stored as a hash).
2. **Bot** generates its own ML-DSA-65 keypair. The secret key never leaves the bot.
3. **Owner** registers the bot: its public key, the SHA3-256 of its model
   weights, and the capabilities it may ever have (the *grant*).
4. **Bot** requests a certificate by signing `(agent_id, timestamp, nonce,
   capabilities, CA key id)` with its own key. No bearer token: possession of
   the registered key is the authentication. Replays are rejected (nonce +
   timestamp window).
5. **CA** sets the trust level from the owner's verification status, checks
   the requested capabilities against both the grant and the level table, and
   issues a certificate binding the bot's public key. A new certificate
   supersedes the old one.
6. **Peers** verify the certificate offline against the pinned CA key, check
   level and capabilities, and run a challenge-response handshake so a copied
   certificate is useless without the bot's key.

## Trust levels

| Level | Meaning | Certificate lifetime |
|---|---|---|
| 0 `registered` | Owner has an account, identity not checked | 24 h |
| 1 `verified_owner` | A CA operator verified the owner (`/admin/owners/:id/verify`) | 7 days |

Capabilities per level (edit `policy::required_level` to change):

| Capability | Minimum level |
|---|---|
| `read_inventory` | 0 |
| `order_products`, `control_equipment`, `custom:<name>` | 1 |
| `spend_money`, `sign_contracts`, `trade_stocks` | reserved (not issued yet) |

A capability ends up in a certificate only if the owner granted it **and**
the bot's level allows it. A request asking for anything else is refused
outright, not silently trimmed. An empty request gives an identity-only
certificate.

## Run the CA

Needs Rust, PostgreSQL 13+, and cmake + a C compiler (liboqs is built from source).

```sh
cp .env.example .env          # set DATABASE_URL, ADMIN_TOKEN
cargo build --release
./target/release/ai-ca-server init     # once: creates ca_pub.key / ca_sec.key (0600)
./target/release/ai-ca-server          # runs migrations, serves on BIND_ADDR
```

The server refuses to start if the CA key is missing, rather than silently
creating a new root. Back up `ca_sec.key` offline. Put a TLS reverse proxy in
front; the server binds to localhost by default.

With pm2: `pm2 start ecosystem.config.js` (reads secrets from `.env`).

## Walkthrough (CLI)

```sh
CLI=./target/release/ai-ca-cli
export AI_CA_URL=http://127.0.0.1:8181

# Pin the CA key (compare the key id with the operator out of band)
$CLI fetch-ca --out ca.pub

# Owner
$CLI register-owner --email you@example.com --name "You"
export AI_CA_API_KEY=aica_...

# Bot keys, generated where the bot runs
$CLI keygen --out bot1

# Register the bot
$CLI register-agent --name bot1 --public-key bot1.pub \
     --model-file ./weights.safetensors --model-label my-model-v1 \
     --allow read_inventory,order_products

# Bot asks for a certificate
$CLI request-cert --agent-id <agent_id> --key bot1 --ca ca.pub \
     --caps read_inventory --out cert.json
# --caps order_products is refused until the owner is Level 1:
$CLI verify-owner --admin-token $ADMIN_TOKEN --owner-id <owner_id> --reference kyc-123

# Two certified bots talking
$CLI listen  --cert server.json --key bot2 --ca ca.pub --require read_inventory
$CLI connect --addr 127.0.0.1:9000 --cert cert.json --key bot1 --ca ca.pub --online-check

# Owner controls
$CLI suspend --agent-id <agent_id>        # revokes current certs, blocks new ones
$CLI revoke  --cert-id <cert_id> --reason "key leaked"
$CLI status  --cert-id <cert_id>
$CLI inspect --cert cert.json --ca ca.pub # offline verification
```

## API

| Method | Path | Auth |
|---|---|---|
| GET | `/ca` | none |
| POST | `/owners` | none |
| GET | `/owners/me` | owner |
| POST | `/admin/owners/:id/verify` | admin |
| POST / GET | `/agents` | owner |
| GET | `/agents/:id` | owner |
| PUT | `/agents/:id/capabilities` | owner (revokes current certs) |
| POST | `/agents/:id/suspend`, `/agents/:id/activate` | owner |
| POST | `/certificates` | bot signature |
| GET | `/certificates/:id`, `/certificates/:id/status` | none |
| POST | `/certificates/:id/revoke` | owner |

Errors are `{"error": "..."}`. Internal errors are logged, never returned.

## Formats

Signed bytes use a fixed binary layout (see `crypto.rs`), not JSON, so a
verifier in another language can rebuild them exactly: big-endian integers,
u32 length-prefixed byte strings, capabilities sorted by their string form.

Handshake (`handshake.rs`), over length-prefixed JSON frames:

```
C -> S  client_hello  {cert_c, nonce_c}
S -> C  server_hello  {cert_s, nonce_s, sig_s}       or reject
C -> S  client_finish {sig_c}
S -> C  accept                                       or reject

T     = SHA3-256(cert_c, nonce_c, cert_s, nonce_s)
sig_s = ML-DSA.Sign(sk_s, "server" || T, ctx = "ai-ca/v1/handshake")
sig_c = ML-DSA.Sign(sk_c, "client" || T, ctx = "ai-ca/v1/handshake")
```

## Limits (by design, for now)

- **The model hash is the owner's claim.** The CA never sees the weights.
  Real model attestation (TEE quotes, signed builds) would be a higher level.
- **The handshake authenticates; it does not encrypt.** It is not bound to
  the channel, so run it inside TLS or add a key exchange (e.g. ML-KEM into
  the transcript) before trusting later bytes on an untrusted network.
- **Revocation is online only.** Peers either call `/certificates/:id/status`
  or rely on short lifetimes. No signed CRL yet.
- **Level 1 verification is manual.** The operator records a reference to
  evidence checked elsewhere.
- **Owner registration is open.** Add rate limiting / email confirmation at
  the proxy before exposing it publicly.
- **CA secret key is a file.** Move it to an HSM / KMS for production.
- **Owner email stays in the database, not in certificates.** Certificates
  carry `owner_id` only.

## Tests

```sh
cargo test
```

Unit tests cover capability parsing, the level policy, signing and
tampering, wrong-CA and expiry rejection, and the handshake (success,
missing capability, level too low, stolen certificate, foreign CA). They
need no database.
