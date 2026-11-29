use ai_ca::{
    api::{router, AppState},
    crypto::{self, KeyPair, ALGORITHM_NAME},
};
use anyhow::{bail, Context, Result};
use clap::{Parser, Subcommand};
use sqlx::postgres::PgPoolOptions;
use std::{
    path::{Path, PathBuf},
    sync::Arc,
};
use tracing_subscriber::{layer::SubscriberExt, util::SubscriberInitExt};

#[derive(Parser)]
#[command(name = "ai-ca-server", version, about = "AI agent certificate authority")]
struct Args {
    /// CA public key file (hex)
    #[arg(long, env = "CA_PUB_KEY_PATH", default_value = "ca_pub.key")]
    ca_pub: PathBuf,
    /// CA secret key file (hex, keep at mode 0600)
    #[arg(long, env = "CA_SEC_KEY_PATH", default_value = "ca_sec.key")]
    ca_sec: PathBuf,

    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Subcommand)]
enum Command {
    /// Create the CA keypair. Run once; refuses to overwrite existing keys.
    Init,
    /// Run the API server (default)
    Serve,
}

#[tokio::main]
async fn main() -> Result<()> {
    dotenvy::dotenv().ok();
    let args = Args::parse();

    tracing_subscriber::registry()
        .with(tracing_subscriber::EnvFilter::new(
            std::env::var("RUST_LOG").unwrap_or_else(|_| "ai_ca=info,tower_http=info".to_string()),
        ))
        .with(tracing_subscriber::fmt::layer())
        .init();

    match args.command.unwrap_or(Command::Serve) {
        Command::Init => init(&args.ca_pub, &args.ca_sec),
        Command::Serve => serve(&args.ca_pub, &args.ca_sec).await,
    }
}

fn init(pub_path: &Path, sec_path: &Path) -> Result<()> {
    let kp = KeyPair::generate()?;
    kp.save_new(pub_path, sec_path)?;
    println!("Created {ALGORITHM_NAME} CA keypair");
    println!("  public key : {}", pub_path.display());
    println!("  secret key : {} (mode 0600, back it up offline)", sec_path.display());
    println!("  key id     : {}", hex::encode(kp.key_id()));
    Ok(())
}

async fn serve(pub_path: &Path, sec_path: &Path) -> Result<()> {
    // Never generate a CA key implicitly: a missing file must not silently
    // become a new root that invalidates every certificate in the field.
    if !pub_path.exists() || !sec_path.exists() {
        bail!(
            "CA key not found at {} / {}. Run `ai-ca-server init` once to create it.",
            pub_path.display(),
            sec_path.display()
        );
    }
    let ca = KeyPair::load(pub_path, sec_path).context("failed to load CA keypair")?;

    let admin_token_hash = match std::env::var("ADMIN_TOKEN") {
        Ok(t) if t.len() >= 32 => Some(crypto::sha3_256(t.as_bytes())),
        Ok(t) if !t.is_empty() => bail!("ADMIN_TOKEN must be at least 32 characters"),
        _ => {
            tracing::warn!("ADMIN_TOKEN not set: owner verification (Level 1) is disabled");
            None
        }
    };

    let database_url = std::env::var("DATABASE_URL").context("DATABASE_URL not set")?;
    let pool = PgPoolOptions::new()
        .max_connections(10)
        .connect(&database_url)
        .await
        .context("failed to connect to PostgreSQL")?;
    sqlx::migrate!("./migrations")
        .run(&pool)
        .await
        .context("failed to run migrations")?;

    let bind_addr = std::env::var("BIND_ADDR").unwrap_or_else(|_| "127.0.0.1:8080".to_string());
    let listener = tokio::net::TcpListener::bind(&bind_addr)
        .await
        .with_context(|| format!("failed to bind {bind_addr}"))?;

    tracing::info!(
        key_id = %hex::encode(ca.key_id()),
        algorithm = ALGORITHM_NAME,
        "AI-CA listening on {bind_addr}"
    );

    let state = Arc::new(AppState {
        pool,
        ca,
        admin_token_hash,
    });
    axum::serve(listener, router(state))
        .with_graceful_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
        })
        .await
        .context("server error")?;
    Ok(())
}
