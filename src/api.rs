//! HTTP API.
//!
//! Public:
//!   GET  /ca                              CA public key (pin this in bots and peers)
//!   POST /owners                          create owner account, returns API key once
//!   POST /certificates                    bot requests a certificate (signed with its own key)
//!   GET  /certificates/:id                fetch a certificate
//!   GET  /certificates/:id/status         online revocation / expiry check
//! Owner (Bearer API key):
//!   GET  /owners/me
//!   POST /agents                          register a bot: public key, model hash, granted capabilities
//!   GET  /agents
//!   GET  /agents/:id
//!   PUT  /agents/:id/capabilities         change the grant (revokes the bot's current certificates)
//!   POST /agents/:id/suspend              block issuance and revoke current certificates
//!   POST /agents/:id/activate
//!   POST /certificates/:id/revoke
//! Admin (Bearer ADMIN_TOKEN):
//!   POST /admin/owners/:id/verify         mark owner identity as verified (Level 1)

use crate::{
    auth::{generate_api_key, hash_api_key, AdminAuth, OwnerAuth},
    crypto::{self, KeyPair, ALGORITHM_NAME, CLOCK_SKEW_SECS, CTX_REQUEST},
    db::{self, AgentRow},
    error::ApiError,
    model::{
        hex_bytes, CaInfo, Capability, CertRequest, CertStatus, CertStatusKind, Certificate, TrustLevel, CERT_VERSION,
    },
    policy,
};
use axum::{
    extract::{Path, State},
    http::StatusCode,
    routing::{get, post, put},
    Json, Router,
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::sync::Arc;
use tower_http::trace::TraceLayer;
use uuid::Uuid;

pub struct AppState {
    pub pool: sqlx::PgPool,
    pub ca: KeyPair,
    /// SHA3-256 of ADMIN_TOKEN; `None` disables the admin API.
    pub admin_token_hash: Option<[u8; 32]>,
}

pub fn router(state: Arc<AppState>) -> Router {
    Router::new()
        .route("/ca", get(get_ca))
        .route("/owners", post(register_owner))
        .route("/owners/me", get(get_me))
        .route("/admin/owners/:owner_id/verify", post(admin_verify_owner))
        .route("/agents", post(register_agent).get(list_agents))
        .route("/agents/:agent_id", get(get_agent))
        .route("/agents/:agent_id/capabilities", put(set_capabilities))
        .route("/agents/:agent_id/suspend", post(suspend_agent))
        .route("/agents/:agent_id/activate", post(activate_agent))
        .route("/certificates", post(request_certificate))
        .route("/certificates/:cert_id", get(get_certificate))
        .route("/certificates/:cert_id/status", get(certificate_status))
        .route("/certificates/:cert_id/revoke", post(revoke_certificate))
        .layer(TraceLayer::new_for_http())
        .with_state(state)
}

type ApiResult<T> = Result<T, ApiError>;

// ============================================================================
// VALIDATION
// ============================================================================

fn check_len(field: &str, value: &str, min: usize, max: usize) -> ApiResult<()> {
    let n = value.chars().count();
    if n < min || n > max {
        return Err(ApiError::bad_request(format!("{field} must be {min}-{max} characters")));
    }
    Ok(())
}

fn check_agent_name(name: &str) -> ApiResult<()> {
    check_len("name", name, 1, 64)?;
    if !name
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
    {
        return Err(ApiError::bad_request(
            "name may only contain A-Z, a-z, 0-9, '_', '-', '.'",
        ));
    }
    Ok(())
}

fn check_opt(field: &str, value: &Option<String>, max: usize) -> ApiResult<()> {
    match value {
        Some(v) => check_len(field, v, 0, max),
        None => Ok(()),
    }
}

// ============================================================================
// VIEWS
// ============================================================================

#[derive(Serialize)]
pub struct OwnerView {
    pub owner_id: Uuid,
    pub email: String,
    pub display_name: String,
    pub identity_verified: bool,
    pub trust_level: TrustLevel,
    pub created_at: DateTime<Utc>,
}

impl From<db::OwnerRow> for OwnerView {
    fn from(o: db::OwnerRow) -> Self {
        Self {
            trust_level: o.trust_level(),
            owner_id: o.owner_id,
            email: o.email,
            display_name: o.display_name,
            identity_verified: o.identity_verified,
            created_at: o.created_at,
        }
    }
}

#[derive(Serialize)]
pub struct AgentView {
    pub agent_id: Uuid,
    pub owner_id: Uuid,
    pub name: String,
    pub description: Option<String>,
    #[serde(with = "hex_bytes")]
    pub public_key: Vec<u8>,
    #[serde(with = "hex_bytes")]
    pub model_hash: Vec<u8>,
    pub model_label: Option<String>,
    pub allowed_capabilities: Vec<Capability>,
    pub status: String,
    pub created_at: DateTime<Utc>,
}

impl From<AgentRow> for AgentView {
    fn from(a: AgentRow) -> Self {
        Self {
            allowed_capabilities: a.allowed(),
            agent_id: a.agent_id,
            owner_id: a.owner_id,
            name: a.name,
            description: a.description,
            public_key: a.public_key,
            model_hash: a.model_hash,
            model_label: a.model_label,
            status: a.status,
            created_at: a.created_at,
        }
    }
}

// ============================================================================
// CA
// ============================================================================

async fn get_ca(State(st): State<Arc<AppState>>) -> Json<CaInfo> {
    Json(CaInfo {
        algorithm: ALGORITHM_NAME.to_string(),
        public_key: st.ca.public_key().to_vec(),
        key_id: st.ca.key_id(),
    })
}

// ============================================================================
// OWNERS
// ============================================================================

#[derive(Deserialize)]
pub struct RegisterOwnerRequest {
    pub email: String,
    pub display_name: String,
}

#[derive(Serialize)]
pub struct RegisterOwnerResponse {
    pub owner_id: Uuid,
    pub email: String,
    /// Shown once. Only its hash is stored.
    pub api_key: String,
}

async fn register_owner(
    State(st): State<Arc<AppState>>,
    Json(req): Json<RegisterOwnerRequest>,
) -> ApiResult<(StatusCode, Json<RegisterOwnerResponse>)> {
    let email = req.email.trim().to_lowercase();
    check_len("email", &email, 3, 254)?;
    if !email.contains('@') || email.chars().any(char::is_whitespace) {
        return Err(ApiError::bad_request("email is not valid"));
    }
    let display_name = req.display_name.trim();
    check_len("display_name", display_name, 1, 100)?;

    let api_key = generate_api_key();
    let owner = db::create_owner(&st.pool, &email, display_name, &hash_api_key(&api_key))
        .await
        .map_err(|e| match ApiError::from(e) {
            ApiError::Conflict(_) => ApiError::Conflict("email already registered".into()),
            other => other,
        })?;
    db::audit(
        &st.pool,
        "owner.registered",
        Some(owner.owner_id),
        Some(owner.owner_id),
        json!({}),
    )
    .await?;

    Ok((
        StatusCode::CREATED,
        Json(RegisterOwnerResponse {
            owner_id: owner.owner_id,
            email: owner.email,
            api_key,
        }),
    ))
}

async fn get_me(OwnerAuth(owner): OwnerAuth) -> Json<OwnerView> {
    Json(owner.into())
}

#[derive(Deserialize)]
pub struct VerifyOwnerRequest {
    /// Reference to the evidence (KYC case id, OAuth subject, ...).
    pub verification_ref: String,
}

async fn admin_verify_owner(
    State(st): State<Arc<AppState>>,
    _admin: AdminAuth,
    Path(owner_id): Path<Uuid>,
    Json(req): Json<VerifyOwnerRequest>,
) -> ApiResult<StatusCode> {
    check_len("verification_ref", req.verification_ref.trim(), 1, 200)?;
    if !db::verify_owner(&st.pool, owner_id, req.verification_ref.trim()).await? {
        return Err(ApiError::not_found("owner not found"));
    }
    db::audit(
        &st.pool,
        "owner.verified",
        None,
        Some(owner_id),
        json!({ "verification_ref": req.verification_ref.trim() }),
    )
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

// ============================================================================
// AGENTS
// ============================================================================

#[derive(Deserialize)]
pub struct RegisterAgentRequest {
    pub name: String,
    pub description: Option<String>,
    /// The bot's ML-DSA-65 public key (hex). The secret key never leaves the bot.
    #[serde(with = "hex_bytes")]
    pub public_key: Vec<u8>,
    /// SHA3-256 of the model weights (hex).
    #[serde(with = "hex_bytes")]
    pub model_hash: Vec<u8>,
    pub model_label: Option<String>,
    /// Ceiling on what this bot may ever be certified for.
    #[serde(default)]
    pub allowed_capabilities: Vec<Capability>,
}

async fn register_agent(
    State(st): State<Arc<AppState>>,
    OwnerAuth(owner): OwnerAuth,
    Json(req): Json<RegisterAgentRequest>,
) -> ApiResult<(StatusCode, Json<AgentView>)> {
    check_agent_name(&req.name)?;
    check_opt("description", &req.description, 1000)?;
    check_opt("model_label", &req.model_label, 100)?;
    if req.model_hash.len() != 32 {
        return Err(ApiError::bad_request(
            "model_hash must be a 32-byte SHA3-256 digest (64 hex chars)",
        ));
    }
    if !crypto::is_valid_public_key(&req.public_key) {
        return Err(ApiError::bad_request(format!(
            "public_key is not a valid {ALGORITHM_NAME} public key"
        )));
    }
    let allowed = policy::validate_grant(&req.allowed_capabilities)?;

    let agent = db::create_agent(
        &st.pool,
        owner.owner_id,
        &req.name,
        req.description.as_deref(),
        &req.public_key,
        &req.model_hash,
        req.model_label.as_deref(),
        db::caps_to_strings(&allowed),
    )
    .await
    .map_err(|e| match ApiError::from(e) {
        ApiError::Conflict(_) => {
            ApiError::Conflict("an agent with this name or public key is already registered".into())
        }
        other => other,
    })?;

    db::audit(
        &st.pool,
        "agent.registered",
        Some(owner.owner_id),
        Some(agent.agent_id),
        json!({ "model_hash": hex::encode(&agent.model_hash), "allowed": agent.allowed_capabilities }),
    )
    .await?;

    Ok((StatusCode::CREATED, Json(agent.into())))
}

async fn list_agents(State(st): State<Arc<AppState>>, OwnerAuth(owner): OwnerAuth) -> ApiResult<Json<Vec<AgentView>>> {
    let agents = db::list_agents(&st.pool, owner.owner_id).await?;
    Ok(Json(agents.into_iter().map(AgentView::from).collect()))
}

async fn get_agent(
    State(st): State<Arc<AppState>>,
    OwnerAuth(owner): OwnerAuth,
    Path(agent_id): Path<Uuid>,
) -> ApiResult<Json<AgentView>> {
    let agent = db::agent_for_owner(&st.pool, agent_id, owner.owner_id)
        .await?
        .ok_or_else(|| ApiError::not_found("agent not found"))?;
    Ok(Json(agent.into()))
}

#[derive(Deserialize)]
pub struct SetCapabilitiesRequest {
    pub allowed_capabilities: Vec<Capability>,
}

async fn set_capabilities(
    State(st): State<Arc<AppState>>,
    OwnerAuth(owner): OwnerAuth,
    Path(agent_id): Path<Uuid>,
    Json(req): Json<SetCapabilitiesRequest>,
) -> ApiResult<Json<AgentView>> {
    let allowed = policy::validate_grant(&req.allowed_capabilities)?;
    let mut tx = st.pool.begin().await?;
    let agent = db::set_agent_capabilities(&mut *tx, agent_id, owner.owner_id, db::caps_to_strings(&allowed))
        .await?
        .ok_or_else(|| ApiError::not_found("agent not found"))?;
    let revoked = db::revoke_agent_certificates(&mut *tx, agent_id, "capabilities changed", crypto::unix_now()).await?;
    db::audit(
        &mut *tx,
        "agent.capabilities_changed",
        Some(owner.owner_id),
        Some(agent_id),
        json!({ "allowed": agent.allowed_capabilities, "revoked_certificates": revoked }),
    )
    .await?;
    tx.commit().await?;
    Ok(Json(agent.into()))
}

async fn change_status(st: &AppState, owner_id: Uuid, agent_id: Uuid, status: &str) -> ApiResult<StatusCode> {
    let mut tx = st.pool.begin().await?;
    if !db::set_agent_status(&mut *tx, agent_id, owner_id, status).await? {
        return Err(ApiError::not_found("agent not found"));
    }
    let revoked = if status == "suspended" {
        db::revoke_agent_certificates(&mut *tx, agent_id, "agent suspended", crypto::unix_now()).await?
    } else {
        0
    };
    db::audit(
        &mut *tx,
        &format!("agent.{status}"),
        Some(owner_id),
        Some(agent_id),
        json!({ "revoked_certificates": revoked }),
    )
    .await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn suspend_agent(
    State(st): State<Arc<AppState>>,
    OwnerAuth(owner): OwnerAuth,
    Path(agent_id): Path<Uuid>,
) -> ApiResult<StatusCode> {
    change_status(&st, owner.owner_id, agent_id, "suspended").await
}

async fn activate_agent(
    State(st): State<Arc<AppState>>,
    OwnerAuth(owner): OwnerAuth,
    Path(agent_id): Path<Uuid>,
) -> ApiResult<StatusCode> {
    change_status(&st, owner.owner_id, agent_id, "active").await
}

// ============================================================================
// CERTIFICATES
// ============================================================================

/// The bot asks for a certificate. No bearer token: the request is signed with
/// the bot's own key, which must match the public key its owner registered.
/// Trust level comes from the owner's verification status, never from the request.
async fn request_certificate(
    State(st): State<Arc<AppState>>,
    Json(req): Json<CertRequest>,
) -> ApiResult<(StatusCode, Json<Certificate>)> {
    let now = crypto::unix_now();
    if (now - req.timestamp).abs() > CLOCK_SKEW_SECS {
        return Err(ApiError::unauthorized(
            "request timestamp is outside the allowed window; check the bot's clock",
        ));
    }
    if req.nonce.len() != 32 {
        return Err(ApiError::bad_request("nonce must be 32 bytes"));
    }

    db::purge_expired_nonces(&st.pool).await?;
    let mut tx = st.pool.begin().await?;

    let agent = db::lock_agent(&mut *tx, req.agent_id)
        .await?
        .ok_or_else(|| ApiError::not_found("unknown agent"))?;

    let tbs = crypto::request_tbs(
        &req.agent_id,
        req.timestamp,
        &req.nonce,
        &req.capabilities,
        &st.ca.key_id(),
    );
    if !crypto::verify(&agent.public_key, CTX_REQUEST, &tbs, &req.signature)? {
        return Err(ApiError::unauthorized(
            "request signature does not match the agent's registered key",
        ));
    }
    if !agent.is_active() {
        return Err(ApiError::forbidden("agent is suspended"));
    }

    // Nonces only need remembering while their timestamp is still acceptable.
    let nonce_expiry = Utc::now() + chrono::Duration::seconds(2 * CLOCK_SKEW_SECS + 60);
    if !db::consume_nonce(&mut *tx, &req.nonce, nonce_expiry).await? {
        return Err(ApiError::unauthorized("replayed request"));
    }

    let owner = db::owner_by_id(&mut *tx, agent.owner_id)
        .await?
        .ok_or_else(|| anyhow::anyhow!("owner {} of agent {} missing", agent.owner_id, agent.agent_id))?;
    let level = owner.trust_level();
    let capabilities = policy::authorize(level, &agent.allowed(), &req.capabilities)?;

    let mut cert = Certificate {
        version: CERT_VERSION,
        cert_id: Uuid::new_v4(),
        agent_id: agent.agent_id,
        owner_id: agent.owner_id,
        agent_name: agent.name.clone(),
        agent_public_key: agent.public_key.clone(),
        model_hash: agent.model_hash.clone(),
        model_label: agent.model_label.clone(),
        trust_level: level,
        capabilities,
        not_before: now,
        not_after: now + level.validity_secs(),
        issuer_key_id: Vec::new(),
        signature: Vec::new(),
    };
    crypto::sign_certificate(&st.ca, &mut cert)?;

    // One live certificate per bot: a new one supersedes the old.
    let superseded = db::revoke_agent_certificates(&mut *tx, agent.agent_id, "superseded", now).await?;
    db::insert_certificate(&mut *tx, &cert).await?;
    db::audit(
        &mut *tx,
        "certificate.issued",
        Some(agent.owner_id),
        Some(cert.cert_id),
        json!({
            "agent_id": agent.agent_id,
            "trust_level": level,
            "capabilities": db::caps_to_strings(&cert.capabilities),
            "not_after": cert.not_after,
            "superseded": superseded,
        }),
    )
    .await?;
    tx.commit().await?;

    tracing::info!(cert_id = %cert.cert_id, agent_id = %agent.agent_id, ?level, "certificate issued");
    Ok((StatusCode::CREATED, Json(cert)))
}

async fn get_certificate(State(st): State<Arc<AppState>>, Path(cert_id): Path<Uuid>) -> ApiResult<Json<Certificate>> {
    let row = db::fetch_certificate(&st.pool, cert_id)
        .await?
        .ok_or_else(|| ApiError::not_found("certificate not found"))?;
    Ok(Json(row.to_certificate()?))
}

async fn certificate_status(State(st): State<Arc<AppState>>, Path(cert_id): Path<Uuid>) -> ApiResult<Json<CertStatus>> {
    let Some(row) = db::fetch_certificate(&st.pool, cert_id).await? else {
        return Ok(Json(CertStatus {
            cert_id,
            status: CertStatusKind::NotFound,
            revocation_reason: None,
            not_after: None,
        }));
    };
    let status = if row.revoked_at.is_some() {
        CertStatusKind::Revoked
    } else if crypto::unix_now() >= row.not_after {
        CertStatusKind::Expired
    } else {
        CertStatusKind::Valid
    };
    Ok(Json(CertStatus {
        cert_id,
        status,
        revocation_reason: row.revocation_reason,
        not_after: Some(row.not_after),
    }))
}

#[derive(Deserialize, Default)]
pub struct RevokeRequest {
    pub reason: Option<String>,
}

async fn revoke_certificate(
    State(st): State<Arc<AppState>>,
    OwnerAuth(owner): OwnerAuth,
    Path(cert_id): Path<Uuid>,
    body: Option<Json<RevokeRequest>>,
) -> ApiResult<StatusCode> {
    let reason = body
        .and_then(|Json(r)| r.reason)
        .map(|r| r.trim().to_string())
        .filter(|r| !r.is_empty())
        .unwrap_or_else(|| "revoked by owner".to_string());
    check_len("reason", &reason, 1, 200)?;

    // Not found and "belongs to someone else" look the same to the caller.
    let row = db::fetch_certificate(&st.pool, cert_id)
        .await?
        .filter(|r| r.owner_id == owner.owner_id)
        .ok_or_else(|| ApiError::not_found("certificate not found"))?;
    if !db::revoke_certificate(&st.pool, row.cert_id, &reason).await? {
        return Err(ApiError::Conflict("certificate is already revoked".into()));
    }
    db::audit(
        &st.pool,
        "certificate.revoked",
        Some(owner.owner_id),
        Some(cert_id),
        json!({ "reason": reason }),
    )
    .await?;
    Ok(StatusCode::NO_CONTENT)
}
