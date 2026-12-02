//! Identifiers used on the wire and in the stores.

use std::fmt;
use std::str::FromStr;

use getrandom::SysRng;
use rand_core::{Rng, UnwrapErr};
use serde::de::Error as _;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::base64url::{self, Base64Error};

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum IdError {
    #[error("invalid client_id: must match ^[a-z0-9][a-z0-9._-]{{2,63}}$")]
    InvalidClientId,
    #[error("invalid session_id: {0}")]
    InvalidSessionId(Base64Error),
    #[error("invalid approval_ref: {0}")]
    InvalidApprovalRef(Base64Error),
}

/// Tenant identifier. It is part of both the vault KDF info and the session AAD.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ClientId(String);

impl ClientId {
    pub fn parse(value: impl Into<String>) -> Result<Self, IdError> {
        let value = value.into();
        let bytes = value.as_bytes();
        let valid_len = (3..=64).contains(&bytes.len());
        let valid_first = bytes
            .first()
            .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit());
        let valid_rest = bytes[1..].iter().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-')
        });
        if valid_len && valid_first && valid_rest {
            Ok(Self(value))
        } else {
            Err(IdError::InvalidClientId)
        }
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn into_string(self) -> String {
        self.0
    }
}

impl fmt::Display for ClientId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl fmt::Debug for ClientId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("ClientId").field(&self.0).finish()
    }
}

impl FromStr for ClientId {
    type Err = IdError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl Serialize for ClientId {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for ClientId {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Self::parse(raw).map_err(D::Error::custom)
    }
}

macro_rules! byte_id {
    ($name:ident, $len:literal, $error:ident) => {
        #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub struct $name([u8; $len]);

        impl $name {
            pub fn generate() -> Self {
                let mut bytes = [0u8; $len];
                UnwrapErr(SysRng).fill_bytes(&mut bytes);
                Self(bytes)
            }

            pub fn from_bytes(bytes: [u8; $len]) -> Self {
                Self(bytes)
            }

            pub fn as_bytes(&self) -> &[u8; $len] {
                &self.0
            }

            pub fn encode(&self) -> String {
                base64url::encode(&self.0)
            }

            pub fn decode(value: &str) -> Result<Self, IdError> {
                base64url::decode_array::<$len>(value)
                    .map(Self)
                    .map_err(IdError::$error)
            }

            /// First 8 characters of the encoded form: enough for log correlation.
            pub fn log_prefix(&self) -> String {
                self.encode().chars().take(8).collect()
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(&self.encode())
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.debug_tuple(stringify!($name))
                    .field(&self.log_prefix())
                    .finish()
            }
        }

        impl FromStr for $name {
            type Err = IdError;

            fn from_str(s: &str) -> Result<Self, Self::Err> {
                Self::decode(s)
            }
        }

        impl Serialize for $name {
            fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                serializer.serialize_str(&self.encode())
            }
        }

        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                let raw = String::deserialize(deserializer)?;
                Self::decode(&raw).map_err(D::Error::custom)
            }
        }
    };
}

byte_id!(SessionId, 16, InvalidSessionId);
byte_id!(ApprovalRef, 16, InvalidApprovalRef);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn client_id_validation() {
        assert!(ClientId::parse("hermes-win-prod-01").is_ok());
        assert!(ClientId::parse("abc").is_ok());
        assert!(ClientId::parse("ab").is_err());
        assert!(ClientId::parse("Abc").is_err());
        assert!(ClientId::parse("-abc").is_err());
        assert!(ClientId::parse("a".repeat(65)).is_err());
        assert!(ClientId::parse("abc/def").is_err());
    }

    #[test]
    fn session_id_is_22_chars() {
        let id = SessionId::generate();
        assert_eq!(id.encode().len(), 22);
        assert_eq!(SessionId::decode(&id.encode()).unwrap(), id);
        assert!(SessionId::decode("short").is_err());
        assert!(SessionId::decode(&format!("{}=", id.encode())).is_err());
    }
}
