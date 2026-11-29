//! Core data types shared by the server, the CLI and relying parties.

use serde::{Deserialize, Serialize};
use std::fmt;
use std::str::FromStr;
use uuid::Uuid;

/// Wire/signing format version of [`Certificate`].
pub const CERT_VERSION: u8 = 1;

// ============================================================================
// TRUST LEVELS
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TrustLevel {
    /// Level 0: the owner has an account; nobody has checked who they are.
    Registered = 0,
    /// Level 1: a CA operator has verified the owner's identity.
    VerifiedOwner = 1,
}

impl TrustLevel {
    pub fn as_u8(self) -> u8 {
        self as u8
    }

    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::Registered),
            1 => Some(Self::VerifiedOwner),
            _ => None,
        }
    }

    /// Certificate lifetime in seconds. Deliberately short: bots renew on
    /// their own, so a leaked or revoked certificate dies quickly even when a
    /// peer never checks revocation status.
    pub fn validity_secs(self) -> i64 {
        match self {
            Self::Registered => 24 * 3600,
            Self::VerifiedOwner => 7 * 24 * 3600,
        }
    }
}

impl fmt::Display for TrustLevel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Registered => write!(f, "Level 0 (registered)"),
            Self::VerifiedOwner => write!(f, "Level 1 (verified owner)"),
        }
    }
}

impl FromStr for TrustLevel {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "0" | "registered" => Ok(Self::Registered),
            "1" | "verified_owner" => Ok(Self::VerifiedOwner),
            other => Err(format!("unknown trust level '{other}' (use 0 or 1)")),
        }
    }
}

// ============================================================================
// CAPABILITIES
// ============================================================================

/// What a certificate allows its bot to do. On the wire a capability is a
/// plain string: one of the fixed names, or `custom:<name>`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub enum Capability {
    ReadInventory,
    OrderProducts,
    ControlEquipment,
    SpendMoney,
    SignContracts,
    TradeStocks,
    Custom(String),
}

impl fmt::Display for Capability {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ReadInventory => write!(f, "read_inventory"),
            Self::OrderProducts => write!(f, "order_products"),
            Self::ControlEquipment => write!(f, "control_equipment"),
            Self::SpendMoney => write!(f, "spend_money"),
            Self::SignContracts => write!(f, "sign_contracts"),
            Self::TradeStocks => write!(f, "trade_stocks"),
            Self::Custom(name) => write!(f, "custom:{name}"),
        }
    }
}

impl FromStr for Capability {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let s = s.trim();
        match s {
            "read_inventory" => Ok(Self::ReadInventory),
            "order_products" => Ok(Self::OrderProducts),
            "control_equipment" => Ok(Self::ControlEquipment),
            "spend_money" => Ok(Self::SpendMoney),
            "sign_contracts" => Ok(Self::SignContracts),
            "trade_stocks" => Ok(Self::TradeStocks),
            other => match other.strip_prefix("custom:") {
                Some(name) if is_valid_custom_name(name) => Ok(Self::Custom(name.to_string())),
                Some(name) => Err(format!(
                    "invalid custom capability name '{name}' (1-64 chars of a-z, 0-9, '_', '-', '.')"
                )),
                None => Err(format!("unknown capability '{other}'")),
            },
        }
    }
}

impl TryFrom<String> for Capability {
    type Error = String;

    fn try_from(s: String) -> Result<Self, Self::Error> {
        s.parse()
    }
}

impl From<Capability> for String {
    fn from(c: Capability) -> String {
        c.to_string()
    }
}

fn is_valid_custom_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'-' | b'.'))
}

/// Sorted by string form, duplicates removed. Certificates always carry
/// capabilities in this order so the signed bytes are deterministic.
pub fn canonical_capabilities(caps: &[Capability]) -> Vec<Capability> {
    let mut v = caps.to_vec();
    v.sort_by_key(|c| c.to_string());
    v.dedup();
    v
}

/// Parse a list like `["read_inventory", "custom:ping"]`, skipping empty items.
pub fn parse_capability_list(items: &[String]) -> Result<Vec<Capability>, String> {
    items
        .iter()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .map(str::parse)
        .collect()
}

// ============================================================================
// CERTIFICATES AND REQUESTS
// ============================================================================

/// Serde helper: byte fields travel as lowercase hex strings.
pub mod hex_bytes {
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<T: AsRef<[u8]>, S: Serializer>(bytes: &T, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&hex::encode(bytes.as_ref()))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
        let s = String::deserialize(d)?;
        hex::decode(s.trim()).map_err(serde::de::Error::custom)
    }
}

/// A certificate binds a bot's public key to its owner, model and capabilities.
/// Every field except `signature` is covered by the CA signature; see
/// `crypto::certificate_tbs` for the exact byte layout.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Certificate {
    pub version: u8,
    pub cert_id: Uuid,
    pub agent_id: Uuid,
    pub owner_id: Uuid,
    pub agent_name: String,
    /// The bot's ML-DSA-65 public key. A peer only trusts whoever proves
    /// possession of the matching secret key.
    #[serde(with = "hex_bytes")]
    pub agent_public_key: Vec<u8>,
    /// SHA3-256 of the model weights, as declared by the owner (not checked by the CA).
    #[serde(with = "hex_bytes")]
    pub model_hash: Vec<u8>,
    pub model_label: Option<String>,
    pub trust_level: TrustLevel,
    pub capabilities: Vec<Capability>,
    /// Unix seconds.
    pub not_before: i64,
    /// Unix seconds.
    pub not_after: i64,
    /// SHA3-256 of the issuing CA's public key.
    #[serde(with = "hex_bytes")]
    pub issuer_key_id: Vec<u8>,
    #[serde(with = "hex_bytes")]
    pub signature: Vec<u8>,
}

impl Certificate {
    pub fn has_capability(&self, cap: &Capability) -> bool {
        self.capabilities.contains(cap)
    }
}

/// Sent by the bot itself, signed with its own key: "I hold the key you have
/// on file for this agent; issue me a certificate with these capabilities".
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CertRequest {
    pub agent_id: Uuid,
    /// Unix seconds; must be within the CA's clock-skew window.
    pub timestamp: i64,
    /// 32 random bytes; the CA rejects any nonce it has seen before.
    #[serde(with = "hex_bytes")]
    pub nonce: Vec<u8>,
    pub capabilities: Vec<Capability>,
    #[serde(with = "hex_bytes")]
    pub signature: Vec<u8>,
}

/// Public information about the CA, served at `GET /ca`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CaInfo {
    pub algorithm: String,
    #[serde(with = "hex_bytes")]
    pub public_key: Vec<u8>,
    #[serde(with = "hex_bytes")]
    pub key_id: Vec<u8>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CertStatusKind {
    Valid,
    Revoked,
    Expired,
    NotFound,
}

/// Online status check, served at `GET /certificates/:id/status`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CertStatus {
    pub cert_id: Uuid,
    pub status: CertStatusKind,
    pub revocation_reason: Option<String>,
    pub not_after: Option<i64>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn capability_string_roundtrip() {
        for s in ["read_inventory", "order_products", "spend_money", "custom:ping.v2"] {
            let c: Capability = s.parse().unwrap();
            assert_eq!(c.to_string(), s);
        }
    }

    #[test]
    fn rejects_bad_capabilities() {
        assert!("fly_planes".parse::<Capability>().is_err());
        assert!("custom:".parse::<Capability>().is_err());
        assert!("custom:Has Space".parse::<Capability>().is_err());
    }

    #[test]
    fn capabilities_serialize_as_strings() {
        let caps = vec![Capability::ReadInventory, Capability::Custom("ping".into())];
        let json = serde_json::to_string(&caps).unwrap();
        assert_eq!(json, r#"["read_inventory","custom:ping"]"#);
        let back: Vec<Capability> = serde_json::from_str(&json).unwrap();
        assert_eq!(back, caps);
    }

    #[test]
    fn canonical_order_is_sorted_and_deduped() {
        let caps = vec![
            Capability::OrderProducts,
            Capability::Custom("a".into()),
            Capability::OrderProducts,
            Capability::ControlEquipment,
        ];
        let c = canonical_capabilities(&caps);
        let names: Vec<String> = c.iter().map(|c| c.to_string()).collect();
        assert_eq!(names, ["control_equipment", "custom:a", "order_products"]);
    }
}
