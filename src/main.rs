use ai_ca::{
    AppState, handle_register_owner, handle_verify_owner,
    handle_register_agent, handle_issue_level0, handle_issue_level1,
    handle_verify_certificate, handle_get_agent_certificate, CaKeypair,
};
use anyhow::{Context, Result};
use axum::routing::{get, post};
use axum::Router;
use sqlx::PgPool;
use std::{path::PathBuf, sync::Arc};
use tower_http::{cors::CorsLayer, trace::TraceLayer};
use tracing_subscriber::{layer::SubscriberExt, util::SubscriberInitExt};

#[tokio::main]
async fn main() -> Result<()> {
    dotenvy::dotenv().ok();

    tracing_subscriber::registry()
        .with(tracing_subscriber::EnvFilter::new(
            std::env::var("RUST_LOG").unwrap_or_else(|_| "ai_ca=debug,tower_http=info".to_string()),
        ))
        .with(tracing_subscriber::fmt::layer())
        .init();

    let database_url = std::env::var("DATABASE_URL")
        .context("DATABASE_URL not set")?;

    let pool = PgPool::connect(&database_url).await
        .context("Failed to connect to PostgreSQL")?;

    sqlx::migrate!("./migrations").run(&pool).await
        .context("Failed to run migrations")?;

    let pub_path = PathBuf::from(std::env::var("CA_PUB_KEY_PATH").unwrap_or_else(|_| "ca_pub.key".to_string()));
    let sec_path = PathBuf::from(std::env::var("CA_SEC_KEY_PATH").unwrap_or_else(|_| "ca_sec.key".to_string()));

    let keypair = if pub_path.exists() && sec_path.exists() {
        tracing::info!("Loading existing CA keypair");
        CaKeypair::load(&pub_path, &sec_path).await.context("Failed to load CA keypair")?
    } else {
        tracing::warn!("Generating new CA keypair -- store these keys securely!");
        let kp = CaKeypair::generate().context("Failed to generate CA keypair")?;
        kp.save(&pub_path, &sec_path).await.context("Failed to save CA keypair")?;
        kp
    };

    let state = Arc::new(AppState { pool, keypair });

    let app = Router::new()
        .route("/owners",                           post(handle_register_owner))
        .route("/owners/verify",                    post(handle_verify_owner))
        .route("/agents",                           post(handle_register_agent))
        .route("/agents/:agent_id/certificate",     get(handle_get_agent_certificate))
        .route("/certificates/level0",              post(handle_issue_level0))
        .route("/certificates/level1",              post(handle_issue_level1))
        .route("/certificates/:cert_id/verify",     get(handle_verify_certificate))
        .layer(TraceLayer::new_for_http())
        .layer(CorsLayer::permissive())
        .with_state(state);

    let bind_addr = std::env::var("BIND_ADDR").unwrap_or_else(|_| "0.0.0.0:8080".to_string());
    let listener = tokio::net::TcpListener::bind(&bind_addr).await
        .with_context(|| format!("Failed to bind to {bind_addr}"))?;

    tracing::info!("AI-CA listening on {bind_addr}");
    axum::serve(listener, app).await.context("Server error")?;
    Ok(())
}
