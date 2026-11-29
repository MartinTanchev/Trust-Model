//! AI-CA: a certificate authority for AI agents.
//!
//! An owner registers a bot together with the bot's own ML-DSA-65 public key
//! and the capabilities it may ever have. The bot then asks the CA for a
//! short-lived certificate by signing the request with its secret key. The
//! certificate's trust level comes from the owner's verification status, and
//! its capabilities must pass both the owner's grant and the level policy.
//! Peers verify the certificate offline against the pinned CA key and run a
//! challenge-response handshake, so a copied certificate is useless without
//! the bot's key.
//!
//! Modules:
//! - `model`     certificates, requests, trust levels, capabilities
//! - `crypto`    keys, canonical signing encodings, offline verification
//! - `policy`    capability rules per trust level
//! - `handshake` mutual authentication between certified peers
//! - `api`, `auth`, `db`, `error`  the CA server

pub mod api;
pub mod auth;
pub mod crypto;
pub mod db;
pub mod error;
pub mod handshake;
pub mod model;
pub mod policy;
