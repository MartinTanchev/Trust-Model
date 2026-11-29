//! PostgreSQL access. Runtime-checked queries (`sqlx::query`, not `query!`),
//! so the crate compiles without a live database.

use crate::model::{Capability, Certificate, TrustLevel};
use chrono::{DateTime, Utc};
use sqlx::{Executor, Postgres};
use uuid::Uuid;

// ============================================================================
// ROWS
// ============================================================================

#[derive(Debug, Clone, sqlx::FromRow)]
pub struct OwnerRow {
    pub owner_id: Uuid,
    pub email: String,
    pub display_name: String,
    pub identity_verified: bool,
    pub created_at: DateTime<Utc>,
}

impl OwnerRow {
    pub fn trust_level(&self) -> TrustLevel {
        if self.identity_verified {
            TrustLevel::VerifiedOwner
        } else {
            TrustLevel::Registered
        }
    }
}

#[derive(Debug, Clone, sqlx::FromRow)]
pub struct AgentRow {
    pub agent_id: Uuid,
    pub owner_id: Uuid,
    pub name: String,
    pub description: Option<String>,
    pub public_key: Vec<u8>,
    pub model_hash: Vec<u8>,
    pub model_label: Option<String>,
    pub allowed_capabilities: Vec<String>,
    pub status: String,
    pub created_at: DateTime<Utc>,
}

impl AgentRow {
    pub fn allowed(&self) -> Vec<Capability> {
        // Stored values were validated on the way in; skip anything that no
        // longer parses (e.g. a capability removed in a later version).
        self.allowed_capabilities
            .iter()
            .filter_map(|s| s.parse().ok())
            .collect()
    }

    pub fn is_active(&self) -> bool {
        self.status == "active"
    }
}

#[derive(Debug, Clone, sqlx::FromRow)]
pub struct CertRow {
    pub version: i16,
    pub cert_id: Uuid,
    pub agent_id: Uuid,
    pub owner_id: Uuid,
    pub agent_name: String,
    pub agent_public_key: Vec<u8>,
    pub model_hash: Vec<u8>,
    pub model_label: Option<String>,
    pub trust_level: i16,
    pub capabilities: Vec<String>,
    pub not_before: i64,
    pub not_after: i64,
    pub issuer_key_id: Vec<u8>,
    pub signature: Vec<u8>,
    pub revoked_at: Option<DateTime<Utc>>,
    pub revocation_reason: Option<String>,
}

impl CertRow {
    pub fn to_certificate(&self) -> anyhow::Result<Certificate> {
        let level = u8::try_from(self.trust_level)
            .ok()
            .and_then(TrustLevel::from_u8)
            .ok_or_else(|| anyhow::anyhow!("bad trust_level {} in database", self.trust_level))?;
        let capabilities = self
            .capabilities
            .iter()
            .map(|s| s.parse::<Capability>().map_err(anyhow::Error::msg))
            .collect::<anyhow::Result<Vec<_>>>()?;
        Ok(Certificate {
            version: u8::try_from(self.version)?,
            cert_id: self.cert_id,
            agent_id: self.agent_id,
            owner_id: self.owner_id,
            agent_name: self.agent_name.clone(),
            agent_public_key: self.agent_public_key.clone(),
            model_hash: self.model_hash.clone(),
            model_label: self.model_label.clone(),
            trust_level: level,
            capabilities,
            not_before: self.not_before,
            not_after: self.not_after,
            issuer_key_id: self.issuer_key_id.clone(),
            signature: self.signature.clone(),
        })
    }
}

pub fn caps_to_strings(caps: &[Capability]) -> Vec<String> {
    caps.iter().map(|c| c.to_string()).collect()
}

// ============================================================================
// OWNERS
// ============================================================================

pub async fn create_owner<'e, E>(ex: E, email: &str, display_name: &str, api_key_hash: &[u8]) -> sqlx::Result<OwnerRow>
where
    E: Executor<'e, Database = Postgres>,
{
    sqlx::query_as::<_, OwnerRow>(
        "INSERT INTO owners (email, display_name, api_key_hash) VALUES ($1, $2, $3)
         RETURNING owner_id, email, display_name, identity_verified, created_at",
    )
    .bind(email)
    .bind(display_name)
    .bind(api_key_hash)
    .fetch_one(ex)
    .await
}

pub async fn owner_by_key_hash<'e, E>(ex: E, api_key_hash: &[u8]) -> sqlx::Result<Option<OwnerRow>>
where
    E: Executor<'e, Database = Postgres>,
{
    sqlx::query_as::<_, OwnerRow>(
        "SELECT owner_id, email, display_name, identity_verified, created_at
         FROM owners WHERE api_key_hash = $1",
    )
    .bind(api_key_hash)
    .fetch_optional(ex)
    .await
}

pub async fn owner_by_id<'e, E>(ex: E, owner_id: Uuid) -> sqlx::Result<Option<OwnerRow>>
where
    E: Executor<'e, Database = Postgres>,
{
    sqlx::query_as::<_, OwnerRow>(
        "SELECT owner_id, email, display_name, identity_verified, created_at
         FROM owners WHERE owner_id = $1",
    )
    .bind(owner_id)
    .fetch_optional(ex)
    .await
}

/// Returns false if the owner does not exist.
pub async fn verify_owner<'e, E>(ex: E, owner_id: Uuid, verification_ref: &str) -> sqlx::Result<bool>
where
    E: Executor<'e, Database = Postgres>,
{
    let r = sqlx::query(
        "UPDATE owners SET identity_verified = TRUE, verification_ref = $2, verified_at = NOW()
         WHERE owner_id = $1",
    )
    .bind(owner_id)
    .bind(verification_ref)
    .execute(ex)
    .await?;
    Ok(r.rows_affected() > 0)
}

// ============================================================================
// AGENTS
// ============================================================================

#[allow(clippy::too_many_arguments)]
pub async fn create_agent<'e, E>(
    ex: E,
    owner_id: Uuid,
    name: &str,
    description: Option<&str>,
    public_key: &[u8],
    model_hash: &[u8],
    model_label: Option<&str>,
    allowed: Vec<String>,
) -> sqlx::Result<AgentRow>
where
    E: Executor<'e, Database = Postgres>,
{
    sqlx::query_as::<_, AgentRow>(
        "INSERT INTO agents (owner_id, name, description, public_key, model_hash, model_label, allowed_capabilities)
         VALUES ($1, $2, $3, $4, $5, $6, $7)
         RETURNING agent_id, owner_id, name, description, public_key, model_hash, model_label,
                   allowed_capabilities, status, created_at",
    )
    .bind(owner_id)
    .bind(name)
    .bind(description)
    .bind(public_key)
    .bind(model_hash)
    .bind(model_label)
    .bind(allowed)
    .fetch_one(ex)
    .await
}

pub async fn list_agents<'e, E>(ex: E, owner_id: Uuid) -> sqlx::Result<Vec<AgentRow>>
where
    E: Executor<'e, Database = Postgres>,
{
    sqlx::query_as::<_, AgentRow>(
        "SELECT agent_id, owner_id, name, description, public_key, model_hash, model_label,
                allowed_capabilities, status, created_at
         FROM agents WHERE owner_id = $1 ORDER BY created_at",
    )
    .bind(owner_id)
    .fetch_all(ex)
    .await
}

/// The agent, only if it belongs to `owner_id`.
pub async fn agent_for_owner<'e, E>(ex: E, agent_id: Uuid, owner_id: Uuid) -> sqlx::Result<Option<AgentRow>>
where
    E: Executor<'e, Database = Postgres>,
{
    sqlx::query_as::<_, AgentRow>(
        "SELECT agent_id, owner_id, name, description, public_key, model_hash, model_label,
                allowed_capabilities, status, created_at
         FROM agents WHERE agent_id = $1 AND owner_id = $2",
    )
    .bind(agent_id)
    .bind(owner_id)
    .fetch_optional(ex)
    .await
}

/// Lock the agent row for the rest of the transaction. Serialises concurrent
/// certificate requests and status changes for the same agent.
pub async fn lock_agent<'e, E>(ex: E, agent_id: Uuid) -> sqlx::Result<Option<AgentRow>>
where
    E: Executor<'e, Database = Postgres>,
{
    sqlx::query_as::<_, AgentRow>(
        "SELECT agent_id, owner_id, name, description, public_key, model_hash, model_label,
                allowed_capabilities, status, created_at
         FROM agents WHERE agent_id = $1 FOR UPDATE",
    )
    .bind(agent_id)
    .fetch_optional(ex)
    .await
}

pub async fn set_agent_status<'e, E>(ex: E, agent_id: Uuid, owner_id: Uuid, status: &str) -> sqlx::Result<bool>
where
    E: Executor<'e, Database = Postgres>,
{
    let r = sqlx::query("UPDATE agents SET status = $3 WHERE agent_id = $1 AND owner_id = $2")
        .bind(agent_id)
        .bind(owner_id)
        .bind(status)
        .execute(ex)
        .await?;
    Ok(r.rows_affected() > 0)
}

pub async fn set_agent_capabilities<'e, E>(
    ex: E,
    agent_id: Uuid,
    owner_id: Uuid,
    allowed: Vec<String>,
) -> sqlx::Result<Option<AgentRow>>
where
    E: Executor<'e, Database = Postgres>,
{
    sqlx::query_as::<_, AgentRow>(
        "UPDATE agents SET allowed_capabilities = $3 WHERE agent_id = $1 AND owner_id = $2
         RETURNING agent_id, owner_id, name, description, public_key, model_hash, model_label,
                   allowed_capabilities, status, created_at",
    )
    .bind(agent_id)
    .bind(owner_id)
    .bind(allowed)
    .fetch_optional(ex)
    .await
}

// ============================================================================
// REQUEST NONCES (replay protection for certificate requests)
// ============================================================================

/// Returns false if the nonce was already used.
pub async fn consume_nonce<'e, E>(ex: E, nonce: &[u8], expires_at: DateTime<Utc>) -> sqlx::Result<bool>
where
    E: Executor<'e, Database = Postgres>,
{
    let r =
        sqlx::query("INSERT INTO request_nonces (nonce, expires_at) VALUES ($1, $2) ON CONFLICT (nonce) DO NOTHING")
            .bind(nonce)
            .bind(expires_at)
            .execute(ex)
            .await?;
    Ok(r.rows_affected() == 1)
}

pub async fn purge_expired_nonces<'e, E>(ex: E) -> sqlx::Result<()>
where
    E: Executor<'e, Database = Postgres>,
{
    sqlx::query("DELETE FROM request_nonces WHERE expires_at < NOW()")
        .execute(ex)
        .await?;
    Ok(())
}

// ============================================================================
// CERTIFICATES
// ============================================================================

pub async fn insert_certificate<'e, E>(ex: E, c: &Certificate) -> sqlx::Result<()>
where
    E: Executor<'e, Database = Postgres>,
{
    sqlx::query(
        "INSERT INTO certificates (
             version, cert_id, agent_id, owner_id, agent_name, agent_public_key, model_hash,
             model_label, trust_level, capabilities, not_before, not_after, issuer_key_id, signature
         ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)",
    )
    .bind(i16::from(c.version))
    .bind(c.cert_id)
    .bind(c.agent_id)
    .bind(c.owner_id)
    .bind(&c.agent_name)
    .bind(&c.agent_public_key)
    .bind(&c.model_hash)
    .bind(&c.model_label)
    .bind(i16::from(c.trust_level.as_u8()))
    .bind(caps_to_strings(&c.capabilities))
    .bind(c.not_before)
    .bind(c.not_after)
    .bind(&c.issuer_key_id)
    .bind(&c.signature)
    .execute(ex)
    .await?;
    Ok(())
}

pub async fn fetch_certificate<'e, E>(ex: E, cert_id: Uuid) -> sqlx::Result<Option<CertRow>>
where
    E: Executor<'e, Database = Postgres>,
{
    sqlx::query_as::<_, CertRow>(
        "SELECT version, cert_id, agent_id, owner_id, agent_name, agent_public_key, model_hash,
                model_label, trust_level, capabilities, not_before, not_after, issuer_key_id,
                signature, revoked_at, revocation_reason
         FROM certificates WHERE cert_id = $1",
    )
    .bind(cert_id)
    .fetch_optional(ex)
    .await
}

/// Revoke every unrevoked, unexpired certificate of an agent. Returns how many.
pub async fn revoke_agent_certificates<'e, E>(ex: E, agent_id: Uuid, reason: &str, now: i64) -> sqlx::Result<u64>
where
    E: Executor<'e, Database = Postgres>,
{
    let r = sqlx::query(
        "UPDATE certificates SET revoked_at = NOW(), revocation_reason = $2
         WHERE agent_id = $1 AND revoked_at IS NULL AND not_after > $3",
    )
    .bind(agent_id)
    .bind(reason)
    .bind(now)
    .execute(ex)
    .await?;
    Ok(r.rows_affected())
}

/// Returns false if already revoked (or not found).
pub async fn revoke_certificate<'e, E>(ex: E, cert_id: Uuid, reason: &str) -> sqlx::Result<bool>
where
    E: Executor<'e, Database = Postgres>,
{
    let r = sqlx::query(
        "UPDATE certificates SET revoked_at = NOW(), revocation_reason = $2
         WHERE cert_id = $1 AND revoked_at IS NULL",
    )
    .bind(cert_id)
    .bind(reason)
    .execute(ex)
    .await?;
    Ok(r.rows_affected() > 0)
}

// ============================================================================
// AUDIT
// ============================================================================

pub async fn audit<'e, E>(
    ex: E,
    action: &str,
    actor_id: Option<Uuid>,
    target_id: Option<Uuid>,
    detail: serde_json::Value,
) -> sqlx::Result<()>
where
    E: Executor<'e, Database = Postgres>,
{
    sqlx::query("INSERT INTO audit_log (action, actor_id, target_id, detail) VALUES ($1, $2, $3, $4)")
        .bind(action)
        .bind(actor_id)
        .bind(target_id)
        .bind(detail)
        .execute(ex)
        .await?;
    Ok(())
}
