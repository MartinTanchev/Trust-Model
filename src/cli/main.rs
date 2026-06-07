use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use serde_json::Value;
use uuid::Uuid;

#[derive(Parser)]
#[command(name = "ai-ca", about = "AI Certificate Authority CLI", version)]
struct Cli {
    /// Base URL of the AI-CA server
    #[arg(long, env = "AI_CA_URL", default_value = "http://localhost:8080")]
    server: String,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Register a new owner / developer account
    RegisterOwner {
        #[arg(long)]
        email: String,
        #[arg(long)]
        name: String,
    },

    /// Register a new AI agent
    RegisterAgent {
        #[arg(long)]
        owner_id: Uuid,
        #[arg(long)]
        name: String,
        #[arg(long)]
        description: Option<String>,
        /// Path to model weights file (will be hashed locally)
        #[arg(long)]
        model_file: Option<std::path::PathBuf>,
        /// Pre-computed SHA3-256 hex hash of the model
        #[arg(long)]
        model_hash: Option<String>,
        #[arg(long)]
        model_label: Option<String>,
    },

    /// Issue a Level 0 (Registered) certificate for an agent
    IssueCert {
        #[arg(long)]
        agent_id: Uuid,
        /// Comma-separated capabilities: read_inventory,order_products,...
        #[arg(long, value_delimiter = ',', default_value = "")]
        capabilities: Vec<String>,
        #[arg(long, default_value = "0")]
        level: u8,
    },

    /// Verify a certificate by ID
    Verify {
        #[arg(long)]
        cert_id: Uuid,
    },

    /// Fetch the active certificate for an agent
    GetCert {
        #[arg(long)]
        agent_id: Uuid,
    },

    /// Hash a model weights file (SHA3-256)
    HashModel {
        file: std::path::PathBuf,
    },
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    let client = reqwest::Client::new();
    let base = cli.server.trim_end_matches('/');

    match cli.command {
        Commands::RegisterOwner { email, name } => {
            let resp: Value = client
                .post(format!("{base}/owners"))
                .json(&serde_json::json!({ "email": email, "display_name": name }))
                .send()
                .await?
                .error_for_status()?
                .json()
                .await?;

            println!("Owner registered:");
            println!("  owner_id : {}", resp["owner_id"].as_str().unwrap_or("?"));
            println!("  email    : {}", resp["email"].as_str().unwrap_or("?"));
            println!("  api_key  : {}", resp["api_key"].as_str().unwrap_or("?"));
            println!();
            println!("Store your api_key securely -- it will not be shown again.");
        }

        Commands::RegisterAgent {
            owner_id,
            name,
            description,
            model_file,
            model_hash,
            model_label,
        } => {
            let hash = if let Some(path) = model_file {
                println!("Hashing model file: {}", path.display());
                hash_file(&path).await?
            } else if let Some(h) = model_hash {
                h
            } else {
                anyhow::bail!("Provide either --model-file or --model-hash");
            };

            println!("Model hash: {hash}");

            let resp: Value = client
                .post(format!("{base}/agents"))
                .json(&serde_json::json!({
                    "owner_id": owner_id,
                    "name": name,
                    "description": description,
                    "model_hash": hash,
                    "model_label": model_label,
                }))
                .send()
                .await?
                .error_for_status()?
                .json()
                .await?;

            println!("Agent registered:");
            println!("  agent_id   : {}", resp["agent_id"].as_str().unwrap_or("?"));
            println!("  name       : {}", resp["name"].as_str().unwrap_or("?"));
            println!("  model_hash : {}", resp["model_hash"].as_str().unwrap_or("?"));
        }

        Commands::IssueCert { agent_id, capabilities, level } => {
            let caps: Vec<serde_json::Value> = capabilities
                .iter()
                .filter(|s| !s.is_empty())
                .map(|s| serde_json::json!(s))
                .collect();

            let endpoint = match level {
                0 => format!("{base}/certificates/level0"),
                1 => format!("{base}/certificates/level1"),
                _ => anyhow::bail!("Only levels 0 and 1 are supported"),
            };

            let resp: Value = client
                .post(endpoint)
                .json(&serde_json::json!({
                    "agent_id": agent_id,
                    "capabilities": caps,
                }))
                .send()
                .await?
                .error_for_status()?
                .json()
                .await?;

            println!("Certificate issued:");
            println!("  cert_id     : {}", resp["cert_id"].as_str().unwrap_or("?"));
            println!("  trust_level : {:?}", resp["trust_level"]);
            println!("  issued_at   : {}", resp["issued_at"].as_str().unwrap_or("?"));
            println!("  expires_at  : {}", resp["expires_at"].as_str().unwrap_or("?"));
        }

        Commands::Verify { cert_id } => {
            let resp: Value = client
                .get(format!("{base}/certificates/{cert_id}/verify"))
                .send()
                .await?
                .error_for_status()?
                .json()
                .await?;

            let valid = resp["valid"].as_bool().unwrap_or(false);
            let status = resp["status"].as_str().unwrap_or("unknown");

            if valid {
                println!("Certificate is VALID");
                if let Some(cert) = resp.get("certificate") {
                    println!("  agent_id    : {}", cert["agent_id"].as_str().unwrap_or("?"));
                    println!("  agent_name  : {}", cert["agent_name"].as_str().unwrap_or("?"));
                    println!("  owner       : {}", cert["owner_identity"].as_str().unwrap_or("?"));
                    println!("  trust_level : {:?}", cert["trust_level"]);
                    println!("  model_hash  : {}", cert["model_hash"].as_str().unwrap_or("?"));
                    println!("  expires_at  : {}", cert["expires_at"].as_str().unwrap_or("?"));
                }
            } else {
                println!("Certificate is INVALID: {status}");
                if let Some(reason) = resp["reason"].as_str() {
                    println!("  reason: {reason}");
                }
            }
        }

        Commands::GetCert { agent_id } => {
            let resp: Value = client
                .get(format!("{base}/agents/{agent_id}/certificate"))
                .send()
                .await?
                .error_for_status()?
                .json()
                .await?;

            println!("{}", serde_json::to_string_pretty(&resp)?);
        }

        Commands::HashModel { file } => {
            let hash = hash_file(&file).await?;
            println!("{hash}");
        }
    }

    Ok(())
}

async fn hash_file(path: &std::path::Path) -> Result<String> {
    use sha3::{Digest, Sha3_256};
    use tokio::io::AsyncReadExt;

    let mut file = tokio::fs::File::open(path)
        .await
        .with_context(|| format!("Failed to open {}", path.display()))?;

    let mut hasher = Sha3_256::new();
    let mut buf = vec![0u8; 65536];

    loop {
        let n = file.read(&mut buf).await.context("Read error")?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }

    Ok(hex::encode(hasher.finalize()))
}
