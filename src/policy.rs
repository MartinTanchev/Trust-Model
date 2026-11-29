//! Which capabilities a bot may get, given its owner's grant and its trust level.
//!
//! Two gates, both must pass:
//!   1. The owner granted the capability to this agent at registration.
//!   2. The agent's trust level is high enough for that capability.
//!
//! Edit `required_level` to change the level table.

use crate::model::{canonical_capabilities, Capability, TrustLevel};

/// Minimum trust level before the CA will put `cap` into a certificate.
/// `None` means reserved: no level this CA issues today can get it.
pub fn required_level(cap: &Capability) -> Option<TrustLevel> {
    match cap {
        Capability::ReadInventory => Some(TrustLevel::Registered),
        Capability::OrderProducts | Capability::ControlEquipment | Capability::Custom(_) => {
            Some(TrustLevel::VerifiedOwner)
        }
        // Moving real money or making legal commitments needs more than a
        // verified owner (e.g. a Level 2 with spending limits / audits).
        Capability::SpendMoney | Capability::SignContracts | Capability::TradeStocks => None,
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PolicyError {
    #[error("capability '{0}' was not granted to this agent by its owner")]
    NotGranted(String),
    #[error("capability '{cap}' needs {needed}, but this agent is at {have}")]
    LevelTooLow {
        cap: String,
        needed: TrustLevel,
        have: TrustLevel,
    },
    #[error("capability '{0}' is reserved for a trust level this CA does not issue yet")]
    Reserved(String),
}

/// Validate what an owner grants an agent. Reserved capabilities are refused
/// up front so the owner finds out at registration, not at issuance.
/// Level is not checked here: an owner may grant a capability before they
/// are verified; it simply will not be issued until they are.
pub fn validate_grant(granted: &[Capability]) -> Result<Vec<Capability>, PolicyError> {
    let granted = canonical_capabilities(granted);
    for cap in &granted {
        if required_level(cap).is_none() {
            return Err(PolicyError::Reserved(cap.to_string()));
        }
    }
    Ok(granted)
}

/// Decide the capabilities for a certificate. Rejects the whole request if
/// any capability fails, rather than silently dropping it. An empty request
/// is allowed and yields an identity-only certificate.
pub fn authorize(
    level: TrustLevel,
    granted: &[Capability],
    requested: &[Capability],
) -> Result<Vec<Capability>, PolicyError> {
    let requested = canonical_capabilities(requested);
    for cap in &requested {
        if !granted.contains(cap) {
            return Err(PolicyError::NotGranted(cap.to_string()));
        }
        match required_level(cap) {
            None => return Err(PolicyError::Reserved(cap.to_string())),
            Some(needed) if level < needed => {
                return Err(PolicyError::LevelTooLow {
                    cap: cap.to_string(),
                    needed,
                    have: level,
                })
            }
            Some(_) => {}
        }
    }
    Ok(requested)
}

#[cfg(test)]
mod tests {
    use super::*;
    use Capability::*;

    #[test]
    fn level0_gets_only_low_risk() {
        let granted = vec![ReadInventory, OrderProducts];
        assert_eq!(
            authorize(TrustLevel::Registered, &granted, &[ReadInventory]),
            Ok(vec![ReadInventory])
        );
        assert!(matches!(
            authorize(TrustLevel::Registered, &granted, &[OrderProducts]),
            Err(PolicyError::LevelTooLow { .. })
        ));
        assert_eq!(
            authorize(TrustLevel::VerifiedOwner, &granted, &[OrderProducts, ReadInventory]),
            Ok(vec![OrderProducts, ReadInventory])
        );
    }

    #[test]
    fn owner_grant_is_a_ceiling() {
        assert_eq!(
            authorize(TrustLevel::VerifiedOwner, &[ReadInventory], &[ControlEquipment]),
            Err(PolicyError::NotGranted("control_equipment".into()))
        );
    }

    #[test]
    fn reserved_capabilities_cannot_be_granted() {
        assert_eq!(
            validate_grant(&[SpendMoney]),
            Err(PolicyError::Reserved("spend_money".into()))
        );
    }

    #[test]
    fn empty_request_is_identity_only() {
        assert_eq!(authorize(TrustLevel::Registered, &[], &[]), Ok(vec![]));
    }
}
