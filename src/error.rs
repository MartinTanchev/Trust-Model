//! Crate-wide error type.

use std::fmt;

#[derive(Debug)]
pub enum Error {
    /// Malformed bytes or text.
    Decode(String),
    /// A cryptographic operation failed (bad key, RNG failure, AEAD tag mismatch).
    Crypto(String),
    /// A credential, grant, proof or signature did not verify.
    Invalid(String),
    /// The credential verified, but the local trust policy refuses it.
    Denied(String),
    /// The peer broke the protocol or closed the connection.
    Protocol(String),
    Io(std::io::Error),
}

pub type Result<T> = std::result::Result<T, Error>;

impl Error {
    pub fn decode(msg: impl Into<String>) -> Self {
        Self::Decode(msg.into())
    }
    pub fn crypto(msg: impl Into<String>) -> Self {
        Self::Crypto(msg.into())
    }
    pub fn invalid(msg: impl Into<String>) -> Self {
        Self::Invalid(msg.into())
    }
    pub fn denied(msg: impl Into<String>) -> Self {
        Self::Denied(msg.into())
    }
    pub fn protocol(msg: impl Into<String>) -> Self {
        Self::Protocol(msg.into())
    }

    /// The message without its category prefix (for sending to a peer).
    pub fn message(&self) -> String {
        match self {
            Self::Decode(m) | Self::Crypto(m) | Self::Invalid(m) | Self::Denied(m) | Self::Protocol(m) => m.clone(),
            Self::Io(e) => e.to_string(),
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Decode(m) => write!(f, "decode error: {m}"),
            Self::Crypto(m) => write!(f, "crypto error: {m}"),
            Self::Invalid(m) => write!(f, "invalid: {m}"),
            Self::Denied(m) => write!(f, "denied: {m}"),
            Self::Protocol(m) => write!(f, "protocol error: {m}"),
            Self::Io(e) => write!(f, "i/o error: {e}"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(e) => Some(e),
            _ => None,
        }
    }
}

impl From<std::io::Error> for Error {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}
