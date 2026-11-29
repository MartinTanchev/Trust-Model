//! # Trust-Model
//!
//! Post-quantum trust for AI agents.
//!
//! A bot holds its own ML-DSA-65 key. Its **credential** is a chain of
//! signed grants from a trust anchor down to that key: authority → owner →
//! bot → sub-agent, each link only able to narrow what the previous one
//! allowed. Anyone can verify a credential offline.
//!
//! - [`grant`]: grants, credentials, model attestations, chain verification, trust levels
//! - [`policy`]: what a relying party trusts and what each level may do there
//! - [`channel`]: mutually authenticated ML-KEM-768 + ML-DSA-65 handshake, encrypted records
//! - [`app`]: request/response with per-request authorisation
//! - [`issuer`]: how a bot requests its credential from its owner
//! - [`log`]: transparency log with inclusion/consistency proofs and revocation lists
//! - [`capability`], [`crypto`], [`enc`]: building blocks

#![forbid(unsafe_code)]

pub mod app;
pub mod capability;
pub mod channel;
pub mod crypto;
pub mod enc;
pub mod error;
pub mod grant;
pub mod issuer;
pub mod log;
pub mod policy;
