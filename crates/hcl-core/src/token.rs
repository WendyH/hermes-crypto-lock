//! Domain-separated BLAKE3-256 token hashing and token generation.
//!
//! Both `auth_token` and `lease_token` carry 256 bits of CSPRNG entropy, so a
//! fast hash compared in constant time is the right tool: it resists offline
//! guessing as well as a slow KDF would, without giving an attacker a CPU/RAM
//! amplification primitive on the status/poll path.

use getrandom::SysRng;
use rand_core::{Rng, UnwrapErr};
use subtle::ConstantTimeEq;

use crate::base64url;

pub const AUTH_TOKEN_PREFIX: &str = "hcl_v1_";
pub const LEASE_TOKEN_PREFIX: &str = "hcl_lease_";
pub const AUTH_TOKEN_DOMAIN: &[u8] = b"hcl/v1/auth-token\0";
pub const LEASE_TOKEN_DOMAIN: &[u8] = b"hcl/v1/lease-token\0";

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum TokenError {
    #[error("invalid token hash: expected blake3$<64 hex>")]
    InvalidHash,
}

/// A stored `blake3$<hex>` digest.
#[derive(Clone, PartialEq, Eq)]
pub struct TokenHash([u8; 32]);

impl TokenHash {
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub fn parse(value: &str) -> Result<Self, TokenError> {
        let hex = value
            .strip_prefix("blake3$")
            .ok_or(TokenError::InvalidHash)?;
        if hex.len() != 64 {
            return Err(TokenError::InvalidHash);
        }
        let mut out = [0u8; 32];
        for (i, chunk) in hex.as_bytes().chunks_exact(2).enumerate() {
            let hi = decode_nibble(chunk[0]).ok_or(TokenError::InvalidHash)?;
            let lo = decode_nibble(chunk[1]).ok_or(TokenError::InvalidHash)?;
            out[i] = (hi << 4) | lo;
        }
        Ok(Self(out))
    }

    pub fn format(&self) -> String {
        let mut out = String::with_capacity(7 + 64);
        out.push_str("blake3$");
        for byte in self.0 {
            out.push(char::from_digit((byte >> 4) as u32, 16).unwrap());
            out.push(char::from_digit((byte & 0x0f) as u32, 16).unwrap());
        }
        out
    }

    /// Constant-time comparison against a candidate digest.
    pub fn matches(&self, candidate: &[u8; 32]) -> bool {
        self.0.ct_eq(candidate).into()
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl std::fmt::Debug for TokenHash {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("TokenHash(<redacted>)")
    }
}

fn decode_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        _ => None,
    }
}

pub fn hash_with_domain(domain: &[u8], token: &str) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(domain);
    hasher.update(token.as_bytes());
    *hasher.finalize().as_bytes()
}

pub fn hash_auth_token(token: &str) -> [u8; 32] {
    hash_with_domain(AUTH_TOKEN_DOMAIN, token)
}

pub fn hash_lease_token(token: &str) -> [u8; 32] {
    hash_with_domain(LEASE_TOKEN_DOMAIN, token)
}

fn random_token(prefix: &str) -> String {
    let mut bytes = [0u8; 32];
    UnwrapErr(SysRng).fill_bytes(&mut bytes);
    let mut out = String::with_capacity(prefix.len() + 43);
    out.push_str(prefix);
    out.push_str(&base64url::encode(&bytes));
    out
}

pub fn generate_auth_token() -> String {
    random_token(AUTH_TOKEN_PREFIX)
}

pub fn generate_lease_token() -> String {
    random_token(LEASE_TOKEN_PREFIX)
}

/// Constant-time equality for raw digests.
pub fn ct_eq(a: &[u8; 32], b: &[u8; 32]) -> bool {
    a.ct_eq(b).into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generated_tokens_have_protocol_shape() {
        let auth = generate_auth_token();
        assert!(auth.starts_with(AUTH_TOKEN_PREFIX));
        assert_eq!(auth.len(), AUTH_TOKEN_PREFIX.len() + 43);
        assert!(auth[AUTH_TOKEN_PREFIX.len()..]
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_'));

        let lease = generate_lease_token();
        assert!(lease.starts_with(LEASE_TOKEN_PREFIX));
        assert_eq!(lease.len(), LEASE_TOKEN_PREFIX.len() + 43);
    }

    #[test]
    fn hash_round_trips_through_config_format() {
        let token = generate_auth_token();
        let digest = hash_auth_token(&token);
        let parsed = TokenHash::parse(&TokenHash(digest).format()).unwrap();
        assert!(parsed.matches(&digest));
        assert!(!parsed.matches(&hash_auth_token("other")));
    }

    #[test]
    fn rejects_bad_hashes() {
        assert!(TokenHash::parse("blake3$00").is_err());
        assert!(TokenHash::parse("sha256$").is_err());
        assert!(TokenHash::parse(&format!("blake3${}", "z".repeat(64))).is_err());
        assert!(TokenHash::parse(&format!("blake3${}", "A".repeat(64))).is_err());
    }

    #[test]
    fn domains_are_separated() {
        assert_ne!(hash_auth_token("same"), hash_lease_token("same"));
    }
}
