//! Request authentication.
//!
//! - Owners: `Authorization: Bearer aica_<64 hex>`. Keys are 256-bit random,
//!   so they are stored as SHA3-256 and looked up by hash (a password KDF adds
//!   nothing for high-entropy secrets and would make lookup impossible).
//! - Admin (identity verification): `Authorization: Bearer <ADMIN_TOKEN>`.
//! - Bots never use bearer tokens: they authenticate certificate requests by
//!   signing them with their own key (see `api::request_certificate`).

use crate::{api::AppState, crypto, db, error::ApiError};
use axum::{
    async_trait,
    extract::FromRequestParts,
    http::{header::AUTHORIZATION, request::Parts},
};
use std::sync::Arc;

pub const API_KEY_PREFIX: &str = "aica_";

pub fn generate_api_key() -> String {
    format!("{API_KEY_PREFIX}{}", hex::encode(crypto::random_bytes(32)))
}

pub fn hash_api_key(key: &str) -> [u8; 32] {
    crypto::sha3_256(key.as_bytes())
}

fn bearer(parts: &Parts) -> Option<String> {
    let value = parts.headers.get(AUTHORIZATION)?.to_str().ok()?;
    value.strip_prefix("Bearer ").map(|s| s.trim().to_string())
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// Extractor: the authenticated owner.
pub struct OwnerAuth(pub db::OwnerRow);

#[async_trait]
impl FromRequestParts<Arc<AppState>> for OwnerAuth {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &Arc<AppState>) -> Result<Self, Self::Rejection> {
        let key = bearer(parts).ok_or_else(|| ApiError::unauthorized("missing bearer API key"))?;
        if !key.starts_with(API_KEY_PREFIX) {
            return Err(ApiError::unauthorized("invalid API key"));
        }
        let owner = db::owner_by_key_hash(&state.pool, &hash_api_key(&key))
            .await?
            .ok_or_else(|| ApiError::unauthorized("invalid API key"))?;
        Ok(OwnerAuth(owner))
    }
}

/// Extractor: the CA operator. Disabled unless ADMIN_TOKEN is set.
pub struct AdminAuth;

#[async_trait]
impl FromRequestParts<Arc<AppState>> for AdminAuth {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &Arc<AppState>) -> Result<Self, Self::Rejection> {
        let expected = state
            .admin_token_hash
            .as_ref()
            .ok_or_else(|| ApiError::forbidden("admin API is disabled (ADMIN_TOKEN not set)"))?;
        let token = bearer(parts).ok_or_else(|| ApiError::unauthorized("missing admin token"))?;
        if !ct_eq(&crypto::sha3_256(token.as_bytes()), expected) {
            return Err(ApiError::unauthorized("invalid admin token"));
        }
        Ok(AdminAuth)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn api_key_format() {
        let key = generate_api_key();
        assert!(key.starts_with(API_KEY_PREFIX));
        assert_eq!(key.len(), API_KEY_PREFIX.len() + 64);
    }

    #[test]
    fn constant_time_compare() {
        assert!(ct_eq(b"abc", b"abc"));
        assert!(!ct_eq(b"abc", b"abd"));
        assert!(!ct_eq(b"abc", b"ab"));
    }
}
