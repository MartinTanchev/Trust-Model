// ============================================================================
// MODELS
// ============================================================================

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, sqlx::Type)]
#[sqlx(type_name = "trust_level", rename_all = "snake_case")]
pub enum TrustLevel {
    /// Level 0: Agent exists, model uploaded, hash generated
    Registered = 0,
    /// Level 1: Owner identity verified
    VerifiedOwner = 1,
}

impl std::fmt::Display for TrustLevel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            TrustLevel::Registered => write!(f, "Level 0 - Registered"),
            TrustLevel::VerifiedOwner => write!(f, "Level 1 - Verified Owner"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Capability {
    ReadInventory,
    OrderProducts,
    SpendMoney,
    SignContracts,
    TradeStocks,
    ControlEquipment,
    Custom(String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AiCertificate {
    pub cert_id: Uuid,
    pub agent_id: Uuid,
    pub agent_name: String,
    pub owner_identity: String,
    pub model_hash: String,
    pub model_label: Option<String>,
    pub trust_level: TrustLevel,
    pub capabilities: Vec<Capability>,
    pub issued_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub revoked: bool,
    pub revocation_reason: Option<String>,
    /// ML-DSA signature over the certificate payload (hex-encoded)
    pub signature: String,
    /// CA public key at time of issuance (hex-encoded)
    pub ca_public_key: String,
}

/// The signable payload -- everything except the signature fields.
#[derive(Debug, Serialize, Deserialize)]
pub struct CertificatePayload {
    pub cert_id: Uuid,
    pub agent_id: Uuid,
    pub agent_name: String,
    pub owner_identity: String,
    pub model_hash: String,
    pub model_label: Option<String>,
    pub trust_level: TrustLevel,
    pub capabilities: Vec<Capability>,
    pub issued_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
}

impl AiCertificate {
    pub fn payload(&self) -> CertificatePayload {
        CertificatePayload {
            cert_id: self.cert_id,
            agent_id: self.agent_id,
            agent_name: self.agent_name.clone(),
            owner_identity: self.owner_identity.clone(),
            model_hash: self.model_hash.clone(),
            model_label: self.model_label.clone(),
            trust_level: self.trust_level,
            capabilities: self.capabilities.clone(),
            issued_at: self.issued_at,
            expires_at: self.expires_at,
        }
    }

    pub fn is_valid(&self) -> bool {
        !self.revoked && self.expires_at > Utc::now()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Agent {
    pub agent_id: Uuid,
    pub owner_id: Uuid,
    pub name: String,
    pub description: Option<String>,
    pub model_hash: String,
    pub model_label: Option<String>,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Owner {
    pub owner_id: Uuid,
    pub email: String,
    pub display_name: String,
    pub identity_verified: bool,
    pub created_at: DateTime<Utc>,
}

// ============================================================================
// CRYPTO
// ============================================================================

use anyhow::{Context, Result};
use oqs::sig::{Algorithm, Sig};
use sha3::{Digest, Sha3_256};
use std::path::Path;
use tokio::fs;

pub struct CaKeypair {
    pub public_key: Vec<u8>,
    secret_key: Vec<u8>,
}

// oqs::Error doesn't impl std::error::Error; use map_err for Result returns.
// oqs key/sig parsing functions return Option; use ok_or_else for those.
impl CaKeypair {
    pub fn generate() -> Result<Self> {
        let sig = Sig::new(Algorithm::Dilithium3)
            .map_err(|e| anyhow::anyhow!("Failed to initialise ML-DSA: {:?}", e))?;
        let (public_key, secret_key) = sig.keypair()
            .map_err(|e| anyhow::anyhow!("Failed to generate ML-DSA keypair: {:?}", e))?;
        Ok(Self {
            public_key: public_key.into_vec(),
            secret_key: secret_key.into_vec(),
        })
    }

    pub async fn load(pub_path: &Path, sec_path: &Path) -> Result<Self> {
        let pub_hex = fs::read_to_string(pub_path).await
            .context("Failed to read CA public key file")?;
        let sec_hex = fs::read_to_string(sec_path).await
            .context("Failed to read CA secret key file")?;
        Ok(Self {
            public_key: hex::decode(pub_hex.trim())
                .context("Invalid hex in CA public key file")?,
            secret_key: hex::decode(sec_hex.trim())
                .context("Invalid hex in CA secret key file")?,
        })
    }

    pub async fn save(&self, pub_path: &Path, sec_path: &Path) -> Result<()> {
        fs::write(pub_path, hex::encode(&self.public_key)).await
            .context("Failed to write CA public key")?;
        fs::write(sec_path, hex::encode(&self.secret_key)).await
            .context("Failed to write CA secret key")?;
        Ok(())
    }

    pub fn sign_payload(&self, payload: &CertificatePayload) -> Result<String> {
        let sig = Sig::new(Algorithm::Dilithium3)
            .map_err(|e| anyhow::anyhow!("Failed to initialise ML-DSA: {:?}", e))?;
        let message = serde_json::to_vec(payload).context("Failed to serialise payload")?;
        let secret_key = sig.secret_key_from_bytes(&self.secret_key)
            .ok_or_else(|| anyhow::anyhow!("Failed to deserialise CA secret key"))?;
        let signature = sig.sign(&message, &secret_key)
            .map_err(|e| anyhow::anyhow!("ML-DSA signing failed: {:?}", e))?;
        Ok(hex::encode(signature.into_vec()))
    }

    pub fn verify_certificate(&self, cert: &AiCertificate) -> Result<bool> {
        let sig = Sig::new(Algorithm::Dilithium3)
            .map_err(|e| anyhow::anyhow!("Failed to initialise ML-DSA: {:?}", e))?;
        let message = serde_json::to_vec(&cert.payload()).context("Failed to serialise payload")?;
        let sig_bytes = hex::decode(&cert.signature)
            .context("Invalid hex in certificate signature")?;
        let ca_pub_bytes = hex::decode(&cert.ca_public_key)
            .context("Invalid hex in certificate CA public key")?;
        let public_key = sig.public_key_from_bytes(&ca_pub_bytes)
            .ok_or_else(|| anyhow::anyhow!("Failed to deserialise CA public key"))?;
        let signature = sig.signature_from_bytes(&sig_bytes)
            .ok_or_else(|| anyhow::anyhow!("Failed to deserialise ML-DSA signature"))?;
        Ok(sig.verify(&message, &signature, &public_key).is_ok())
    }
}

pub fn hash_model_bytes(data: &[u8]) -> String {
    let mut hasher = Sha3_256::new();
    hasher.update(data);
    hex::encode(hasher.finalize())
}

pub async fn hash_model_file(path: &Path) -> Result<String> {
    use tokio::io::AsyncReadExt;
    let mut file = fs::File::open(path).await.context("Failed to open model file")?;
    let mut hasher = Sha3_256::new();
    let mut buf = vec![0u8; 65536];
    loop {
        let n = file.read(&mut buf).await.context("Failed to read model file")?;
        if n == 0 { break; }
        hasher.update(&buf[..n]);
    }
    Ok(hex::encode(hasher.finalize()))
}

pub fn generate_api_key() -> String {
    use rand::RngCore;
    let mut bytes = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut bytes);
    format!("aica_{}", hex::encode(bytes))
}

// ============================================================================
// DATABASE
// ============================================================================

use sqlx::PgPool;

pub async fn db_create_owner(
    pool: &PgPool,
    email: &str,
    display_name: &str,
    api_key_hash: &str,
) -> Result<Owner> {
    let row = sqlx::query!(
        r#"INSERT INTO owners (email, display_name, api_key_hash)
           VALUES ($1, $2, $3)
           RETURNING owner_id, email, display_name, identity_verified, created_at"#,
        email, display_name, api_key_hash,
    )
    .fetch_one(pool).await.context("Failed to insert owner")?;

    Ok(Owner {
        owner_id: row.owner_id,
        email: row.email,
        display_name: row.display_name,
        identity_verified: row.identity_verified,
        created_at: row.created_at,
    })
}

pub async fn db_fetch_owner(pool: &PgPool, owner_id: Uuid) -> Result<Option<Owner>> {
    let row = sqlx::query!(
        r#"SELECT owner_id, email, display_name, identity_verified, created_at
           FROM owners WHERE owner_id = $1"#,
        owner_id,
    )
    .fetch_optional(pool).await.context("Failed to fetch owner")?;

    Ok(row.map(|r| Owner {
        owner_id: r.owner_id,
        email: r.email,
        display_name: r.display_name,
        identity_verified: r.identity_verified,
        created_at: r.created_at,
    }))
}

pub async fn db_verify_owner(pool: &PgPool, owner_id: Uuid, verification_ref: &str) -> Result<()> {
    sqlx::query!(
        r#"UPDATE owners SET identity_verified = TRUE, verification_ref = $2 WHERE owner_id = $1"#,
        owner_id, verification_ref,
    )
    .execute(pool).await.context("Failed to verify owner")?;
    Ok(())
}

pub async fn db_register_agent(
    pool: &PgPool,
    owner_id: Uuid,
    name: &str,
    description: Option<&str>,
    model_hash: &str,
    model_label: Option<&str>,
) -> Result<Agent> {
    let row = sqlx::query!(
        r#"INSERT INTO agents (owner_id, name, description, model_hash, model_label)
           VALUES ($1, $2, $3, $4, $5)
           RETURNING agent_id, owner_id, name, description, model_hash, model_label, created_at"#,
        owner_id, name, description, model_hash, model_label,
    )
    .fetch_one(pool).await.context("Failed to register agent")?;

    Ok(Agent {
        agent_id: row.agent_id,
        owner_id: row.owner_id,
        name: row.name,
        description: row.description,
        model_hash: row.model_hash,
        model_label: row.model_label,
        created_at: row.created_at,
    })
}

pub async fn db_fetch_agent(pool: &PgPool, agent_id: Uuid) -> Result<Option<Agent>> {
    let row = sqlx::query!(
        r#"SELECT agent_id, owner_id, name, description, model_hash, model_label, created_at
           FROM agents WHERE agent_id = $1"#,
        agent_id,
    )
    .fetch_optional(pool).await.context("Failed to fetch agent")?;

    Ok(row.map(|r| Agent {
        agent_id: r.agent_id,
        owner_id: r.owner_id,
        name: r.name,
        description: r.description,
        model_hash: r.model_hash,
        model_label: r.model_label,
        created_at: r.created_at,
    }))
}

pub async fn db_insert_certificate(pool: &PgPool, cert: &AiCertificate) -> Result<()> {
    let caps_json = serde_json::to_value(&cert.capabilities)
        .context("Failed to serialise capabilities")?;
    let trust_level_str = match cert.trust_level {
        TrustLevel::Registered => "registered",
        TrustLevel::VerifiedOwner => "verified_owner",
    };
    sqlx::query!(
        r#"INSERT INTO certificates (
               cert_id, agent_id, owner_identity, model_hash, model_label,
               trust_level, capabilities, issued_at, expires_at,
               revoked, revocation_reason, signature, ca_public_key
           ) VALUES ($1,$2,$3,$4,$5,$6::trust_level,$7,$8,$9,$10,$11,$12,$13)"#,
        cert.cert_id, cert.agent_id, cert.owner_identity, cert.model_hash, cert.model_label,
        trust_level_str as _, caps_json, cert.issued_at, cert.expires_at,
        cert.revoked, cert.revocation_reason, cert.signature, cert.ca_public_key,
    )
    .execute(pool).await.context("Failed to insert certificate")?;
    Ok(())
}

fn row_to_cert(
    cert_id: Uuid,
    agent_id: Uuid,
    owner_identity: String,
    model_hash: String,
    model_label: Option<String>,
    trust_level_str: String,
    capabilities: serde_json::Value,
    issued_at: DateTime<Utc>,
    expires_at: DateTime<Utc>,
    revoked: bool,
    revocation_reason: Option<String>,
    signature: String,
    ca_public_key: String,
    agent_name: String,
) -> Result<AiCertificate> {
    let trust_level = match trust_level_str.as_str() {
        "verified_owner" => TrustLevel::VerifiedOwner,
        _ => TrustLevel::Registered,
    };
    let caps: Vec<Capability> = serde_json::from_value(capabilities)
        .context("Failed to deserialise capabilities")?;
    Ok(AiCertificate {
        cert_id, agent_id, agent_name, owner_identity, model_hash, model_label,
        trust_level, capabilities: caps, issued_at, expires_at,
        revoked, revocation_reason, signature, ca_public_key,
    })
}

pub async fn db_fetch_certificate(pool: &PgPool, cert_id: Uuid) -> Result<Option<AiCertificate>> {
    let row = sqlx::query!(
        r#"SELECT c.cert_id, c.agent_id, c.owner_identity, c.model_hash, c.model_label,
                  c.trust_level as "trust_level: String", c.capabilities,
                  c.issued_at, c.expires_at, c.revoked, c.revocation_reason,
                  c.signature, c.ca_public_key, a.name as agent_name
           FROM certificates c JOIN agents a USING (agent_id)
           WHERE c.cert_id = $1"#,
        cert_id,
    )
    .fetch_optional(pool).await.context("Failed to fetch certificate")?;

    row.map(|r| row_to_cert(
        r.cert_id, r.agent_id, r.owner_identity, r.model_hash, r.model_label,
        r.trust_level, r.capabilities, r.issued_at, r.expires_at,
        r.revoked, r.revocation_reason, r.signature, r.ca_public_key, r.agent_name,
    )).transpose()
}

pub async fn db_fetch_active_certificate(pool: &PgPool, agent_id: Uuid) -> Result<Option<AiCertificate>> {
    let row = sqlx::query!(
        r#"SELECT c.cert_id, c.agent_id, c.owner_identity, c.model_hash, c.model_label,
                  c.trust_level as "trust_level: String", c.capabilities,
                  c.issued_at, c.expires_at, c.revoked, c.revocation_reason,
                  c.signature, c.ca_public_key, a.name as agent_name
           FROM certificates c JOIN agents a USING (agent_id)
           WHERE c.agent_id = $1 AND c.revoked = FALSE AND c.expires_at > NOW()
           ORDER BY c.issued_at DESC LIMIT 1"#,
        agent_id,
    )
    .fetch_optional(pool).await.context("Failed to fetch active certificate")?;

    row.map(|r| row_to_cert(
        r.cert_id, r.agent_id, r.owner_identity, r.model_hash, r.model_label,
        r.trust_level, r.capabilities, r.issued_at, r.expires_at,
        r.revoked, r.revocation_reason, r.signature, r.ca_public_key, r.agent_name,
    )).transpose()
}

pub async fn db_revoke_certificate(pool: &PgPool, cert_id: Uuid, reason: &str) -> Result<bool> {
    let result = sqlx::query!(
        r#"UPDATE certificates SET revoked = TRUE, revocation_reason = $2
           WHERE cert_id = $1 AND revoked = FALSE"#,
        cert_id, reason,
    )
    .execute(pool).await.context("Failed to revoke certificate")?;
    Ok(result.rows_affected() > 0)
}

pub async fn db_audit(
    pool: &PgPool,
    action: &str,
    actor_id: Option<Uuid>,
    target_id: Option<Uuid>,
    detail: Option<serde_json::Value>,
) -> Result<()> {
    sqlx::query!(
        r#"INSERT INTO audit_log (action, actor_id, target_id, detail) VALUES ($1,$2,$3,$4)"#,
        action, actor_id, target_id, detail,
    )
    .execute(pool).await.context("Failed to write audit log")?;
    Ok(())
}

// ============================================================================
// ISSUANCE
// ============================================================================

use anyhow::bail;
use chrono::Duration;

const LEVEL0_VALIDITY_DAYS: i64 = 365;
const LEVEL1_VALIDITY_DAYS: i64 = 730;

/// Truncate to microsecond precision to match PostgreSQL TIMESTAMPTZ roundtrip.
/// chrono::Utc::now() has nanoseconds; Postgres stores only microseconds.
/// If we sign with nanoseconds but verify after a DB roundtrip, the payload differs.
fn trunc_micros(dt: DateTime<Utc>) -> DateTime<Utc> {
    DateTime::from_timestamp_micros(dt.timestamp_micros()).unwrap_or(dt)
}

pub enum CertificateVerification {
    Valid(AiCertificate),
    Revoked { reason: String },
    Expired,
    InvalidSignature,
    NotFound,
}

pub async fn issue_level0(
    pool: &PgPool,
    keypair: &CaKeypair,
    agent_id: Uuid,
    capabilities: Vec<Capability>,
) -> Result<AiCertificate> {
    let agent = db_fetch_agent(pool, agent_id).await?
        .with_context(|| format!("Agent {agent_id} not found"))?;
    let owner = db_fetch_owner(pool, agent.owner_id).await?
        .with_context(|| format!("Owner {} not found", agent.owner_id))?;

    let now = trunc_micros(Utc::now());
    let cert_id = Uuid::new_v4();
    let payload = CertificatePayload {
        cert_id,
        agent_id,
        agent_name: agent.name.clone(),
        owner_identity: owner.email.clone(),
        model_hash: agent.model_hash.clone(),
        model_label: agent.model_label.clone(),
        trust_level: TrustLevel::Registered,
        capabilities: capabilities.clone(),
        issued_at: now,
        expires_at: trunc_micros(now + Duration::days(LEVEL0_VALIDITY_DAYS)),
    };

    let signature = keypair.sign_payload(&payload)?;
    let cert = AiCertificate {
        cert_id: payload.cert_id,
        agent_id: payload.agent_id,
        agent_name: payload.agent_name,
        owner_identity: payload.owner_identity,
        model_hash: payload.model_hash,
        model_label: payload.model_label,
        trust_level: payload.trust_level,
        capabilities: payload.capabilities,
        issued_at: payload.issued_at,
        expires_at: payload.expires_at,
        revoked: false,
        revocation_reason: None,
        signature,
        ca_public_key: hex::encode(&keypair.public_key),
    };

    db_insert_certificate(pool, &cert).await?;
    db_audit(pool, "certificate.issued.level0", Some(owner.owner_id), Some(cert_id),
        Some(serde_json::json!({ "agent_id": agent_id, "model_hash": cert.model_hash }))).await?;

    Ok(cert)
}

pub async fn issue_level1(
    pool: &PgPool,
    keypair: &CaKeypair,
    agent_id: Uuid,
    capabilities: Vec<Capability>,
) -> Result<AiCertificate> {
    let agent = db_fetch_agent(pool, agent_id).await?
        .with_context(|| format!("Agent {agent_id} not found"))?;
    let owner = db_fetch_owner(pool, agent.owner_id).await?
        .with_context(|| format!("Owner {} not found", agent.owner_id))?;

    if !owner.identity_verified {
        bail!(
            "Owner {} has not completed identity verification. \
             Complete verification before requesting a Level 1 certificate.",
            owner.email
        );
    }

    if let Some(existing) = db_fetch_active_certificate(pool, agent_id).await? {
        db_revoke_certificate(pool, existing.cert_id, "superseded by level1 upgrade").await?;
    }

    let now = trunc_micros(Utc::now());
    let cert_id = Uuid::new_v4();
    let payload = CertificatePayload {
        cert_id,
        agent_id,
        agent_name: agent.name.clone(),
        owner_identity: owner.email.clone(),
        model_hash: agent.model_hash.clone(),
        model_label: agent.model_label.clone(),
        trust_level: TrustLevel::VerifiedOwner,
        capabilities: capabilities.clone(),
        issued_at: now,
        expires_at: trunc_micros(now + Duration::days(LEVEL1_VALIDITY_DAYS)),
    };

    let signature = keypair.sign_payload(&payload)?;
    let cert = AiCertificate {
        cert_id: payload.cert_id,
        agent_id: payload.agent_id,
        agent_name: payload.agent_name,
        owner_identity: payload.owner_identity,
        model_hash: payload.model_hash,
        model_label: payload.model_label,
        trust_level: payload.trust_level,
        capabilities: payload.capabilities,
        issued_at: payload.issued_at,
        expires_at: payload.expires_at,
        revoked: false,
        revocation_reason: None,
        signature,
        ca_public_key: hex::encode(&keypair.public_key),
    };

    db_insert_certificate(pool, &cert).await?;
    db_audit(pool, "certificate.issued.level1", Some(owner.owner_id), Some(cert_id),
        Some(serde_json::json!({ "agent_id": agent_id, "model_hash": cert.model_hash }))).await?;

    Ok(cert)
}

pub async fn verify_certificate(
    pool: &PgPool,
    keypair: &CaKeypair,
    cert_id: Uuid,
) -> Result<CertificateVerification> {
    let cert = match db_fetch_certificate(pool, cert_id).await? {
        Some(c) => c,
        None => return Ok(CertificateVerification::NotFound),
    };
    if cert.revoked {
        return Ok(CertificateVerification::Revoked {
            reason: cert.revocation_reason.unwrap_or_default(),
        });
    }
    if cert.expires_at <= Utc::now() {
        return Ok(CertificateVerification::Expired);
    }
    if !keypair.verify_certificate(&cert)? {
        return Ok(CertificateVerification::InvalidSignature);
    }
    Ok(CertificateVerification::Valid(cert))
}

// ============================================================================
// API HANDLERS
// ============================================================================

use axum::{
    extract::{Path as AxumPath, State},
    http::StatusCode,
    response::Json,
};
use std::sync::Arc;

pub struct AppState {
    pub pool: PgPool,
    pub keypair: CaKeypair,
}

// Request / response types

#[derive(Deserialize)]
pub struct RegisterOwnerRequest {
    pub email: String,
    pub display_name: String,
}

#[derive(Serialize)]
pub struct RegisterOwnerResponse {
    pub owner_id: Uuid,
    pub email: String,
    pub api_key: String,
}

#[derive(Deserialize)]
pub struct RegisterAgentRequest {
    pub owner_id: Uuid,
    pub name: String,
    pub description: Option<String>,
    pub model_hash: String,
    pub model_label: Option<String>,
}

#[derive(Serialize)]
pub struct RegisterAgentResponse {
    pub agent_id: Uuid,
    pub name: String,
    pub model_hash: String,
}

#[derive(Deserialize)]
pub struct IssueCertificateRequest {
    pub agent_id: Uuid,
    pub capabilities: Vec<Capability>,
}

#[derive(Deserialize)]
pub struct VerifyOwnerRequest {
    pub owner_id: Uuid,
    pub verification_ref: String,
}

#[derive(Serialize)]
pub struct VerifyResponse {
    pub valid: bool,
    pub status: String,
    pub certificate: Option<AiCertificate>,
    pub reason: Option<String>,
}

fn internal_err(e: anyhow::Error) -> (StatusCode, String) {
    (StatusCode::INTERNAL_SERVER_ERROR, e.to_string())
}

fn bad_request(e: anyhow::Error) -> (StatusCode, String) {
    (StatusCode::BAD_REQUEST, e.to_string())
}

pub async fn handle_register_owner(
    State(state): State<Arc<AppState>>,
    Json(req): Json<RegisterOwnerRequest>,
) -> Result<Json<RegisterOwnerResponse>, (StatusCode, String)> {
    let raw_key = generate_api_key();
    let hash = argon2_hash(&raw_key).map_err(internal_err)?;
    let owner = db_create_owner(&state.pool, &req.email, &req.display_name, &hash)
        .await.map_err(bad_request)?;
    Ok(Json(RegisterOwnerResponse {
        owner_id: owner.owner_id,
        email: owner.email,
        api_key: raw_key,
    }))
}

pub async fn handle_verify_owner(
    State(state): State<Arc<AppState>>,
    Json(req): Json<VerifyOwnerRequest>,
) -> Result<StatusCode, (StatusCode, String)> {
    db_verify_owner(&state.pool, req.owner_id, &req.verification_ref)
        .await.map_err(internal_err)?;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn handle_register_agent(
    State(state): State<Arc<AppState>>,
    Json(req): Json<RegisterAgentRequest>,
) -> Result<Json<RegisterAgentResponse>, (StatusCode, String)> {
    if req.model_hash.len() != 64 || hex::decode(&req.model_hash).is_err() {
        return Err((StatusCode::BAD_REQUEST,
            "model_hash must be a 64-character hex-encoded SHA3-256 digest".to_string()));
    }
    let agent = db_register_agent(
        &state.pool, req.owner_id, &req.name, req.description.as_deref(),
        &req.model_hash, req.model_label.as_deref(),
    ).await.map_err(bad_request)?;
    Ok(Json(RegisterAgentResponse {
        agent_id: agent.agent_id,
        name: agent.name,
        model_hash: agent.model_hash,
    }))
}

pub async fn handle_issue_level0(
    State(state): State<Arc<AppState>>,
    Json(req): Json<IssueCertificateRequest>,
) -> Result<Json<AiCertificate>, (StatusCode, String)> {
    let cert = issue_level0(&state.pool, &state.keypair, req.agent_id, req.capabilities)
        .await.map_err(bad_request)?;
    Ok(Json(cert))
}

pub async fn handle_issue_level1(
    State(state): State<Arc<AppState>>,
    Json(req): Json<IssueCertificateRequest>,
) -> Result<Json<AiCertificate>, (StatusCode, String)> {
    let cert = issue_level1(&state.pool, &state.keypair, req.agent_id, req.capabilities)
        .await.map_err(bad_request)?;
    Ok(Json(cert))
}

pub async fn handle_verify_certificate(
    State(state): State<Arc<AppState>>,
    AxumPath(cert_id): AxumPath<Uuid>,
) -> Json<VerifyResponse> {
    match verify_certificate(&state.pool, &state.keypair, cert_id).await {
        Ok(CertificateVerification::Valid(cert)) => Json(VerifyResponse {
            valid: true, status: "valid".to_string(), certificate: Some(cert), reason: None,
        }),
        Ok(CertificateVerification::Revoked { reason }) => Json(VerifyResponse {
            valid: false, status: "revoked".to_string(), certificate: None, reason: Some(reason),
        }),
        Ok(CertificateVerification::Expired) => Json(VerifyResponse {
            valid: false, status: "expired".to_string(), certificate: None, reason: None,
        }),
        Ok(CertificateVerification::InvalidSignature) => Json(VerifyResponse {
            valid: false, status: "invalid_signature".to_string(), certificate: None, reason: None,
        }),
        Ok(CertificateVerification::NotFound) => Json(VerifyResponse {
            valid: false, status: "not_found".to_string(), certificate: None, reason: None,
        }),
        Err(e) => Json(VerifyResponse {
            valid: false, status: "error".to_string(), certificate: None, reason: Some(e.to_string()),
        }),
    }
}

pub async fn handle_get_agent_certificate(
    State(state): State<Arc<AppState>>,
    AxumPath(agent_id): AxumPath<Uuid>,
) -> Result<Json<AiCertificate>, (StatusCode, String)> {
    let cert = db_fetch_active_certificate(&state.pool, agent_id)
        .await.map_err(internal_err)?
        .ok_or_else(|| (StatusCode::NOT_FOUND, "No active certificate found".to_string()))?;
    Ok(Json(cert))
}

fn argon2_hash(password: &str) -> Result<String> {
    use argon2::{
        password_hash::{rand_core::OsRng, PasswordHasher, SaltString},
        Argon2,
    };
    let salt = SaltString::generate(&mut OsRng);
    let hash = Argon2::default()
        .hash_password(password.as_bytes(), &salt)
        .map_err(|e| anyhow::anyhow!("Argon2 error: {e}"))?
        .to_string();
    Ok(hash)
}

// ============================================================================
// TESTS
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn model_hash_is_deterministic() {
        let h1 = hash_model_bytes(b"fake model weights");
        let h2 = hash_model_bytes(b"fake model weights");
        assert_eq!(h1, h2);
        assert_eq!(h1.len(), 64);
    }

    #[test]
    fn api_key_format() {
        let key = generate_api_key();
        assert!(key.starts_with("aica_"));
        assert_eq!(key.len(), 5 + 64);
    }

    #[test]
    fn sign_and_verify() {
        let keypair = CaKeypair::generate().expect("keygen failed");
        let payload = CertificatePayload {
            cert_id: Uuid::new_v4(),
            agent_id: Uuid::new_v4(),
            agent_name: "test-agent".to_string(),
            owner_identity: "owner@example.com".to_string(),
            model_hash: hash_model_bytes(b"test weights"),
            model_label: Some("test-model-v1".to_string()),
            trust_level: TrustLevel::Registered,
            capabilities: vec![Capability::ReadInventory],
            issued_at: Utc::now(),
            expires_at: Utc::now() + Duration::days(365),
        };
        let signature = keypair.sign_payload(&payload).expect("signing failed");
        let cert = AiCertificate {
            cert_id: payload.cert_id,
            agent_id: payload.agent_id,
            agent_name: payload.agent_name.clone(),
            owner_identity: payload.owner_identity.clone(),
            model_hash: payload.model_hash.clone(),
            model_label: payload.model_label.clone(),
            trust_level: payload.trust_level,
            capabilities: payload.capabilities.clone(),
            issued_at: payload.issued_at,
            expires_at: payload.expires_at,
            revoked: false,
            revocation_reason: None,
            signature,
            ca_public_key: hex::encode(&keypair.public_key),
        };
        assert!(keypair.verify_certificate(&cert).expect("verify failed"));
    }
}
