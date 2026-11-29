//! ai-ca-cli: owner, operator and bot tooling for AI-CA.
//!
//! Key files: `--key bot` means `bot.pub` + `bot.key` (hex, made by `keygen`).

use ai_ca::{
    crypto::{self, KeyPair, ALGORITHM_NAME, CTX_REQUEST},
    handshake::{client_handshake, read_frame, server_handshake, write_frame, Identity, PeerPolicy},
    model::{
        canonical_capabilities, parse_capability_list, CaInfo, CertRequest, CertStatus, CertStatusKind, Certificate,
        TrustLevel,
    },
};
use anyhow::{bail, Context, Result};
use clap::{Args, Parser, Subcommand};
use serde::de::DeserializeOwned;
use serde_json::{json, Value};
use std::{
    ffi::OsString,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};
use tokio::net::{TcpListener, TcpStream};
use uuid::Uuid;

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Parser)]
#[command(name = "ai-ca-cli", about = "AI Certificate Authority CLI", version)]
struct Cli {
    /// Base URL of the AI-CA server
    #[arg(long, global = true, env = "AI_CA_URL", default_value = "http://127.0.0.1:8080")]
    server: String,

    /// Owner API key (aica_...)
    #[arg(long, global = true, env = "AI_CA_API_KEY", hide_env_values = true)]
    api_key: Option<String>,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Generate an ML-DSA-65 keypair for a bot: <out>.pub and <out>.key
    Keygen {
        #[arg(long)]
        out: PathBuf,
    },
    /// Save the CA public key to a file, to pin it in bots and peers
    FetchCa {
        #[arg(long, default_value = "ca.pub")]
        out: PathBuf,
    },
    /// Create an owner account (prints the API key once)
    RegisterOwner {
        #[arg(long)]
        email: String,
        #[arg(long)]
        name: String,
    },
    /// Show the owner behind --api-key
    Me,
    /// Operator: mark an owner's identity as verified (enables Level 1)
    VerifyOwner {
        #[arg(long, env = "AI_CA_ADMIN_TOKEN", hide_env_values = true)]
        admin_token: String,
        #[arg(long)]
        owner_id: Uuid,
        /// Reference to the evidence (KYC case id, OAuth subject, ...)
        #[arg(long)]
        reference: String,
    },
    /// Register a bot under your account
    RegisterAgent {
        #[arg(long)]
        name: String,
        #[arg(long)]
        description: Option<String>,
        /// The bot's public key file (from `keygen`, e.g. bot.pub)
        #[arg(long)]
        public_key: PathBuf,
        /// Model weights file (hashed locally with SHA3-256)
        #[arg(long, conflicts_with = "model_hash")]
        model_file: Option<PathBuf>,
        /// Pre-computed SHA3-256 hex of the model weights
        #[arg(long)]
        model_hash: Option<String>,
        #[arg(long)]
        model_label: Option<String>,
        /// Capabilities this bot may ever be certified for, comma-separated
        #[arg(long, value_delimiter = ',')]
        allow: Vec<String>,
    },
    /// List your bots
    ListAgents,
    /// Replace a bot's granted capabilities (revokes its current certificate)
    SetCapabilities {
        #[arg(long)]
        agent_id: Uuid,
        #[arg(long, value_delimiter = ',')]
        allow: Vec<String>,
    },
    /// Suspend a bot: no new certificates, current ones revoked
    Suspend {
        #[arg(long)]
        agent_id: Uuid,
    },
    /// Re-activate a suspended bot
    Activate {
        #[arg(long)]
        agent_id: Uuid,
    },
    /// Bot side: request a certificate, signed with the bot's own key
    RequestCert {
        #[arg(long)]
        agent_id: Uuid,
        /// Key prefix (bot -> bot.pub + bot.key)
        #[arg(long)]
        key: PathBuf,
        /// Capabilities to request, comma-separated (empty = identity only)
        #[arg(long, value_delimiter = ',')]
        caps: Vec<String>,
        /// Pinned CA public key file; if omitted it is fetched from the server
        #[arg(long)]
        ca: Option<PathBuf>,
        #[arg(long, default_value = "cert.json")]
        out: PathBuf,
    },
    /// Revoke one of your certificates
    Revoke {
        #[arg(long)]
        cert_id: Uuid,
        #[arg(long)]
        reason: Option<String>,
    },
    /// Ask the CA whether a certificate is still valid
    Status {
        #[arg(long)]
        cert_id: Uuid,
    },
    /// Verify a certificate file offline against a pinned CA key
    Inspect {
        #[arg(long)]
        cert: PathBuf,
        #[arg(long)]
        ca: PathBuf,
    },
    /// Hash a model weights file (SHA3-256)
    HashModel { file: PathBuf },
    /// Demo: accept connections only from bots with a valid certificate
    Listen {
        #[arg(long, default_value = "127.0.0.1:9000")]
        bind: String,
        #[command(flatten)]
        peer: PeerArgs,
    },
    /// Demo: connect to a listening bot and authenticate both ways
    Connect {
        #[arg(long)]
        addr: String,
        #[command(flatten)]
        peer: PeerArgs,
    },
}

#[derive(Args, Clone)]
struct PeerArgs {
    /// Our certificate (from request-cert)
    #[arg(long, default_value = "cert.json")]
    cert: PathBuf,
    /// Our key prefix
    #[arg(long)]
    key: PathBuf,
    /// Pinned CA public key file
    #[arg(long)]
    ca: PathBuf,
    /// Capabilities the peer must have, comma-separated
    #[arg(long, value_delimiter = ',')]
    require: Vec<String>,
    /// Minimum peer trust level (0 or 1)
    #[arg(long, default_value = "0")]
    min_level: String,
    /// Also ask the CA whether the peer's certificate was revoked
    #[arg(long)]
    online_check: bool,
}

// ============================================================================
// HTTP
// ============================================================================

#[derive(Clone)]
struct Api {
    http: reqwest::Client,
    base: String,
    api_key: Option<String>,
}

impl Api {
    fn url(&self, path: &str) -> String {
        format!("{}{}", self.base, path)
    }

    fn key(&self) -> Result<&str> {
        self.api_key
            .as_deref()
            .context("this command needs an owner API key: pass --api-key or set AI_CA_API_KEY")
    }

    async fn check(resp: reqwest::Response) -> Result<reqwest::Response> {
        let status = resp.status();
        if status.is_success() {
            return Ok(resp);
        }
        let body: Value = resp.json().await.unwrap_or(Value::Null);
        let msg = body.get("error").and_then(Value::as_str).unwrap_or("no details");
        bail!("server returned {status}: {msg}")
    }

    async fn json<T: DeserializeOwned>(rb: reqwest::RequestBuilder) -> Result<T> {
        let resp = rb.send().await.context("request to AI-CA failed")?;
        Ok(Self::check(resp).await?.json().await?)
    }

    async fn empty(rb: reqwest::RequestBuilder) -> Result<()> {
        let resp = rb.send().await.context("request to AI-CA failed")?;
        Self::check(resp).await?;
        Ok(())
    }

    async fn get<T: DeserializeOwned>(&self, path: &str) -> Result<T> {
        Self::json(self.http.get(self.url(path))).await
    }

    async fn ca(&self) -> Result<CaInfo> {
        let info: CaInfo = self.get("/ca").await?;
        if crypto::key_id(&info.public_key) != info.key_id {
            bail!("CA returned a key id that does not match its public key");
        }
        Ok(info)
    }

    async fn cert_status(&self, cert_id: Uuid) -> Result<CertStatus> {
        self.get(&format!("/certificates/{cert_id}/status")).await
    }
}

// ============================================================================
// HELPERS
// ============================================================================

fn with_ext(prefix: &Path, ext: &str) -> PathBuf {
    let mut s: OsString = prefix.as_os_str().to_owned();
    s.push(".");
    s.push(ext);
    PathBuf::from(s)
}

fn load_key(prefix: &Path) -> Result<KeyPair> {
    KeyPair::load(&with_ext(prefix, "pub"), &with_ext(prefix, "key"))
        .with_context(|| format!("failed to load key '{}' (.pub/.key)", prefix.display()))
}

fn load_cert(path: &Path) -> Result<Certificate> {
    let text = std::fs::read_to_string(path).with_context(|| format!("failed to read {}", path.display()))?;
    serde_json::from_str(&text).with_context(|| format!("{} is not a certificate", path.display()))
}

fn caps_arg(items: &[String]) -> Result<Vec<String>> {
    let caps = parse_capability_list(items).map_err(anyhow::Error::msg)?;
    Ok(canonical_capabilities(&caps).iter().map(|c| c.to_string()).collect())
}

fn fmt_time(ts: i64) -> String {
    chrono::DateTime::<chrono::Utc>::from_timestamp(ts, 0)
        .map(|d| d.to_rfc3339())
        .unwrap_or_else(|| ts.to_string())
}

fn print_cert(cert: &Certificate) {
    let caps: Vec<String> = cert.capabilities.iter().map(|c| c.to_string()).collect();
    println!("  cert_id      : {}", cert.cert_id);
    println!("  agent        : {} ({})", cert.agent_name, cert.agent_id);
    println!("  owner_id     : {}", cert.owner_id);
    println!("  trust_level  : {}", cert.trust_level);
    println!(
        "  capabilities : {}",
        if caps.is_empty() {
            "(none)".to_string()
        } else {
            caps.join(", ")
        }
    );
    println!(
        "  model        : {} {}",
        hex::encode(&cert.model_hash),
        cert.model_label.as_deref().unwrap_or("")
    );
    println!(
        "  valid        : {} .. {}",
        fmt_time(cert.not_before),
        fmt_time(cert.not_after)
    );
    println!("  issuer       : {}", hex::encode(&cert.issuer_key_id));
}

fn peer_setup(p: &PeerArgs) -> Result<(Identity, PeerPolicy)> {
    let key = load_key(&p.key)?;
    let cert = load_cert(&p.cert)?;
    let ca_pk = crypto::read_hex_file(&p.ca)?;
    crypto::verify_certificate(&cert, &ca_pk, crypto::unix_now()).with_context(|| {
        format!(
            "our own certificate {} is not valid; run request-cert",
            p.cert.display()
        )
    })?;
    let me = Identity::new(cert, key)?;

    let mut policy = PeerPolicy::new(ca_pk);
    policy.min_level = p.min_level.parse::<TrustLevel>().map_err(anyhow::Error::msg)?;
    policy.required = parse_capability_list(&p.require).map_err(anyhow::Error::msg)?;
    Ok((me, policy))
}

async fn online_ok(api: &Api, cert: &Certificate) -> Result<()> {
    let st = api.cert_status(cert.cert_id).await?;
    if st.status != CertStatusKind::Valid {
        bail!(
            "CA reports peer certificate as {:?}{}",
            st.status,
            st.revocation_reason.map(|r| format!(" ({r})")).unwrap_or_default()
        );
    }
    Ok(())
}

// ============================================================================
// MAIN
// ============================================================================

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    let api = Api {
        http: reqwest::Client::new(),
        base: cli.server.trim_end_matches('/').to_string(),
        api_key: cli.api_key.clone(),
    };

    match cli.command {
        Commands::Keygen { out } => {
            let kp = KeyPair::generate()?;
            let (p, s) = (with_ext(&out, "pub"), with_ext(&out, "key"));
            kp.save_new(&p, &s)?;
            println!("Generated {ALGORITHM_NAME} keypair");
            println!("  public : {}", p.display());
            println!("  secret : {} (stays with the bot; never upload it)", s.display());
            println!("  key id : {}", hex::encode(kp.key_id()));
        }

        Commands::FetchCa { out } => {
            let info = api.ca().await?;
            crypto::write_new_file(&out, hex::encode(&info.public_key).as_bytes(), 0o644)?;
            println!("Saved {} CA key to {}", info.algorithm, out.display());
            println!("  key id : {}", hex::encode(&info.key_id));
            println!("Compare the key id with the CA operator out of band before trusting it.");
        }

        Commands::RegisterOwner { email, name } => {
            let resp: Value = Api::json(
                api.http
                    .post(api.url("/owners"))
                    .json(&json!({ "email": email, "display_name": name })),
            )
            .await?;
            println!("Owner registered:");
            println!("  owner_id : {}", resp["owner_id"].as_str().unwrap_or("?"));
            println!("  email    : {}", resp["email"].as_str().unwrap_or("?"));
            println!("  api_key  : {}", resp["api_key"].as_str().unwrap_or("?"));
            println!();
            println!("Store the api_key securely; it will not be shown again.");
        }

        Commands::Me => {
            let me: Value = Api::json(api.http.get(api.url("/owners/me")).bearer_auth(api.key()?)).await?;
            println!("{}", serde_json::to_string_pretty(&me)?);
        }

        Commands::VerifyOwner {
            admin_token,
            owner_id,
            reference,
        } => {
            Api::empty(
                api.http
                    .post(api.url(&format!("/admin/owners/{owner_id}/verify")))
                    .bearer_auth(admin_token)
                    .json(&json!({ "verification_ref": reference })),
            )
            .await?;
            println!("Owner {owner_id} verified. Their bots get Level 1 on their next certificate request.");
        }

        Commands::RegisterAgent {
            name,
            description,
            public_key,
            model_file,
            model_hash,
            model_label,
            allow,
        } => {
            let pk = crypto::read_hex_file(&public_key)?;
            if !crypto::is_valid_public_key(&pk) {
                bail!("{} is not an {ALGORITHM_NAME} public key", public_key.display());
            }
            let hash = match (model_file, model_hash) {
                (Some(path), _) => {
                    println!("Hashing {} ...", path.display());
                    hex::encode(crypto::hash_file(&path)?)
                }
                (None, Some(h)) => h.trim().to_lowercase(),
                (None, None) => bail!("provide --model-file or --model-hash"),
            };
            let resp: Value = Api::json(api.http.post(api.url("/agents")).bearer_auth(api.key()?).json(&json!({
                "name": name,
                "description": description,
                "public_key": hex::encode(&pk),
                "model_hash": hash,
                "model_label": model_label,
                "allowed_capabilities": caps_arg(&allow)?,
            })))
            .await?;
            println!("Agent registered:");
            println!("  agent_id   : {}", resp["agent_id"].as_str().unwrap_or("?"));
            println!("  name       : {}", resp["name"].as_str().unwrap_or("?"));
            println!("  model_hash : {}", resp["model_hash"].as_str().unwrap_or("?"));
            println!("  allowed    : {}", resp["allowed_capabilities"]);
            println!();
            println!("Next, on the bot: ai-ca-cli request-cert --agent-id <agent_id> --key <prefix>");
        }

        Commands::ListAgents => {
            let agents: Vec<Value> = Api::json(api.http.get(api.url("/agents")).bearer_auth(api.key()?)).await?;
            if agents.is_empty() {
                println!("No agents registered.");
            }
            for a in agents {
                println!(
                    "{}  {:<24} {:<10} allowed={}",
                    a["agent_id"].as_str().unwrap_or("?"),
                    a["name"].as_str().unwrap_or("?"),
                    a["status"].as_str().unwrap_or("?"),
                    a["allowed_capabilities"]
                );
            }
        }

        Commands::SetCapabilities { agent_id, allow } => {
            let resp: Value = Api::json(
                api.http
                    .put(api.url(&format!("/agents/{agent_id}/capabilities")))
                    .bearer_auth(api.key()?)
                    .json(&json!({ "allowed_capabilities": caps_arg(&allow)? })),
            )
            .await?;
            println!(
                "Allowed capabilities now {}; current certificates were revoked.",
                resp["allowed_capabilities"]
            );
        }

        Commands::Suspend { agent_id } => {
            Api::empty(
                api.http
                    .post(api.url(&format!("/agents/{agent_id}/suspend")))
                    .bearer_auth(api.key()?),
            )
            .await?;
            println!("Agent {agent_id} suspended; its certificates were revoked.");
        }

        Commands::Activate { agent_id } => {
            Api::empty(
                api.http
                    .post(api.url(&format!("/agents/{agent_id}/activate")))
                    .bearer_auth(api.key()?),
            )
            .await?;
            println!("Agent {agent_id} active again. It must request a new certificate.");
        }

        Commands::RequestCert {
            agent_id,
            key,
            caps,
            ca,
            out,
        } => {
            let kp = load_key(&key)?;
            let ca_pk = match ca {
                Some(path) => crypto::read_hex_file(&path)?,
                None => {
                    let info = api.ca().await?;
                    eprintln!(
                        "warning: CA key not pinned (use --ca). Trusting key id {} from the server.",
                        hex::encode(&info.key_id)
                    );
                    info.public_key
                }
            };
            let capabilities = canonical_capabilities(&parse_capability_list(&caps).map_err(anyhow::Error::msg)?);
            let timestamp = crypto::unix_now();
            let nonce = crypto::random_bytes(32);
            let tbs = crypto::request_tbs(&agent_id, timestamp, &nonce, &capabilities, &crypto::key_id(&ca_pk));
            let signature = kp.sign(CTX_REQUEST, &tbs)?;
            let req = CertRequest {
                agent_id,
                timestamp,
                nonce,
                capabilities,
                signature,
            };

            let cert: Certificate = Api::json(api.http.post(api.url("/certificates")).json(&req)).await?;

            // Don't trust the response blindly: it must verify under the
            // pinned CA key and carry our own public key.
            crypto::verify_certificate(&cert, &ca_pk, crypto::unix_now())
                .context("CA returned a certificate that does not verify")?;
            if cert.agent_public_key != kp.public_key() {
                bail!("CA returned a certificate for a different key");
            }
            std::fs::write(&out, serde_json::to_string_pretty(&cert)?)
                .with_context(|| format!("failed to write {}", out.display()))?;
            println!("Certificate saved to {}", out.display());
            print_cert(&cert);
        }

        Commands::Revoke { cert_id, reason } => {
            Api::empty(
                api.http
                    .post(api.url(&format!("/certificates/{cert_id}/revoke")))
                    .bearer_auth(api.key()?)
                    .json(&json!({ "reason": reason })),
            )
            .await?;
            println!("Certificate {cert_id} revoked.");
        }

        Commands::Status { cert_id } => {
            let st = api.cert_status(cert_id).await?;
            println!("{}", serde_json::to_string_pretty(&st)?);
        }

        Commands::Inspect { cert, ca } => {
            let c = load_cert(&cert)?;
            let ca_pk = crypto::read_hex_file(&ca)?;
            match crypto::verify_certificate(&c, &ca_pk, crypto::unix_now()) {
                Ok(()) => println!("Certificate is VALID (offline check; revocation not checked)"),
                Err(e) => println!("Certificate is INVALID: {e}"),
            }
            print_cert(&c);
        }

        Commands::HashModel { file } => {
            println!("{}", hex::encode(crypto::hash_file(&file)?));
        }

        Commands::Listen { bind, peer } => {
            let (me, policy) = peer_setup(&peer)?;
            let (me, policy) = (Arc::new(me), Arc::new(policy));
            let listener = TcpListener::bind(&bind)
                .await
                .with_context(|| format!("failed to bind {bind}"))?;
            println!(
                "{} listening on {bind}; peers need a valid certificate",
                me.cert.agent_name
            );
            loop {
                let (mut sock, addr) = listener.accept().await?;
                let (me, policy, api, online) = (me.clone(), policy.clone(), api.clone(), peer.online_check);
                tokio::spawn(async move {
                    let result = async {
                        let peer_cert =
                            tokio::time::timeout(HANDSHAKE_TIMEOUT, server_handshake(&mut sock, &me, &policy))
                                .await
                                .context("handshake timed out")??;
                        if online {
                            online_ok(&api, &peer_cert).await?;
                        }
                        Ok::<Certificate, anyhow::Error>(peer_cert)
                    }
                    .await;
                    match result {
                        Ok(peer_cert) => {
                            println!(
                                "{addr}: accepted {} ({}), {}",
                                peer_cert.agent_name, peer_cert.agent_id, peer_cert.trust_level
                            );
                            let greeting = format!("hello {}, you are authenticated", peer_cert.agent_name);
                            let _ = write_frame(&mut sock, &greeting).await;
                        }
                        Err(e) => eprintln!("{addr}: rejected: {e:#}"),
                    }
                });
            }
        }

        Commands::Connect { addr, peer } => {
            let (me, policy) = peer_setup(&peer)?;
            let mut sock = TcpStream::connect(&addr)
                .await
                .with_context(|| format!("failed to connect to {addr}"))?;
            let peer_cert = tokio::time::timeout(HANDSHAKE_TIMEOUT, client_handshake(&mut sock, &me, &policy))
                .await
                .context("handshake timed out")??;
            if peer.online_check {
                online_ok(&api, &peer_cert).await?;
            }
            println!(
                "Connected to {} ({}), {}",
                peer_cert.agent_name, peer_cert.agent_id, peer_cert.trust_level
            );
            let greeting: String = tokio::time::timeout(HANDSHAKE_TIMEOUT, read_frame::<_, String>(&mut sock))
                .await
                .context("no greeting from peer")??;
            println!("peer says: {greeting}");
        }
    }

    Ok(())
}
