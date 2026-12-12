#![forbid(unsafe_code)]
//! Shared building blocks for Hermes Crypto Lock.
//!
//! This crate owns the wire contract (`wire`), the cryptographic protocol
//! (`crypto`), token hashing (`token`), identifiers (`ids`) and the encrypted
//! vault container (`vault`). Both binaries depend on it so that a single set of
//! test vectors covers server and client.

pub mod base64url;
pub mod crypto;
pub mod ids;
pub mod payload;
pub mod timestamp;
pub mod token;
pub mod vault;
pub mod wire;

/// RFC 3339 timestamp with second precision, UTC, `Z` suffix.
pub fn format_timestamp(ts: chrono::DateTime<chrono::Utc>) -> String {
    ts.to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
}
