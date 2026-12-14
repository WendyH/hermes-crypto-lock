//! Wire types for the `/api/v1/session/*`, `/api/v1/health` and `/proxy` surfaces.
//!
//! The shapes mirror the OpenAPI 3.1 contract in `specs/api-contract.md`. No
//! type here derives `Debug` when it can carry an `auth_token`, a `lease_token`
//! or ciphertext-bearing plaintext.

use chrono::{DateTime, Utc};
use secrecy::SecretString;
use serde::{Deserialize, Serialize};

use crate::ids::{ClientId, SessionId};

pub const AEAD_AES_256_GCM: &str = "AES-256-GCM";
pub const KDF_HKDF_SHA256: &str = "HKDF-SHA256";
pub const APPROVAL_TELEGRAM: &str = "telegram";
pub const ENVELOPE_VERSION: u8 = 1;

/// Language of the approval messages a human reads in Telegram.
///
/// English by default: the public repository, the release notes and the docs are
/// English, so a Russian card in a chat is the odd one out. A deployment whose
/// operators read Russian sets `language = "ru"` once on the server.
#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum MessageLanguage {
    #[default]
    En,
    Ru,
}

impl MessageLanguage {
    pub fn tag(self) -> &'static str {
        match self {
            Self::En => "en",
            Self::Ru => "ru",
        }
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Platform {
    Windows,
    Macos,
    Linux,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionInitRequest {
    pub client_id: ClientId,
    #[serde(default)]
    pub auth_token: Option<SecretString>,
    /// base64url (no padding) of a 32-byte X25519 public key.
    pub client_public_key: String,
    #[serde(default)]
    pub client_version: Option<String>,
    #[serde(default)]
    pub platform: Option<Platform>,
    #[serde(default)]
    pub hostname: Option<String>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KdfParams {
    pub alg: String,
    /// base64url (no padding) of the 32-byte per-session salt.
    pub salt: String,
}

#[derive(Serialize, Deserialize)]
pub struct SessionInitResponse {
    pub session_id: SessionId,
    pub server_public_key: String,
    pub kdf: KdfParams,
    pub aead: String,
    #[serde(with = "crate::timestamp::rfc3339_secs")]
    pub expires_at: DateTime<Utc>,
    pub poll_interval_ms: u64,
    pub approval_channel: String,
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum SessionStatusResponse {
    Pending {
        session_id: SessionId,
        #[serde(with = "crate::timestamp::rfc3339_secs")]
        expires_at: DateTime<Utc>,
        poll_after_ms: u64,
    },
    Approved {
        session_id: SessionId,
        #[serde(with = "crate::timestamp::rfc3339_secs")]
        expires_at: DateTime<Utc>,
        payload: EncryptedEnvelope,
    },
    Denied {
        session_id: SessionId,
        #[serde(with = "crate::timestamp::rfc3339_secs")]
        decided_at: DateTime<Utc>,
    },
    Expired {
        session_id: SessionId,
        /// Why the window closed without a decision. Present when the approval
        /// request never reached anybody: `telegram rejected the bot token`,
        /// `telegram send timed out`. A plain timeout (the card was delivered
        /// and nobody pressed) leaves this empty — the two need different
        /// reactions from the operator.
        #[serde(skip_serializing_if = "Option::is_none")]
        delivery_error: Option<String>,
    },
    Cancelled {
        session_id: SessionId,
    },
}

/// Response of `GET /api/v1/lease/status`. Carries no secrets and no tenant
/// identifiers: the broker only needs to know whether the lease still works.
#[derive(Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum LeaseStatusResponse {
    Active {
        #[serde(with = "crate::timestamp::rfc3339_secs")]
        expires_at: DateTime<Utc>,
    },
    /// A human (or a config reload) stopped this lease before its expiry. It
    /// is a decision, not a timeout: the broker must not re-arm on chat
    /// activity.
    Revoked,
    ExpiredOrRevoked,
}

/// Response of `POST /api/v1/lease/renew`. A refusal is a normal `200` with
/// `renewed: false` and a reason, because every reason ends the same way on
/// the client: fall back to the approval card.
#[derive(Debug, Serialize, Deserialize)]
pub struct LeaseRenewResponse {
    pub v: u8,
    pub renewed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(with = "crate::timestamp::rfc3339_secs_opt")]
    pub expires_at: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(with = "crate::timestamp::rfc3339_secs_opt")]
    pub chain_expires_at: Option<DateTime<Utc>>,
    /// `policy` (server keeps every lease human), `chain_exhausted`,
    /// `expired`, `window_too_large`, `revoked`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

impl SessionStatusResponse {
    pub fn session_id(&self) -> &SessionId {
        match self {
            Self::Pending { session_id, .. }
            | Self::Approved { session_id, .. }
            | Self::Denied { session_id, .. }
            | Self::Expired { session_id, .. }
            | Self::Cancelled { session_id } => session_id,
        }
    }

    pub fn state_name(&self) -> &'static str {
        match self {
            Self::Pending { .. } => "pending",
            Self::Approved { .. } => "approved",
            Self::Denied { .. } => "denied",
            Self::Expired { .. } => "expired",
            Self::Cancelled { .. } => "cancelled",
        }
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EncryptedEnvelope {
    pub v: u8,
    pub alg: String,
    /// base64url (no padding), 12 bytes.
    pub nonce: String,
    /// base64url (no padding) of the recomputed transcript.
    pub aad: String,
    /// base64url (no padding), ciphertext || 16-byte GCM tag.
    pub ciphertext: String,
}

impl std::fmt::Debug for EncryptedEnvelope {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EncryptedEnvelope")
            .field("v", &self.v)
            .field("alg", &self.alg)
            .field("nonce_len", &self.nonce.len())
            .field("aad_len", &self.aad.len())
            .field("ciphertext_len", &self.ciphertext.len())
            .finish()
    }
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCode {
    InvalidRequest,
    InvalidCredentials,
    LeaseExpiredOrRevoked,
    LeaseIpMismatch,
    RouteNotAllowed,
    ClientDisabled,
    SessionNotFound,
    SessionAlreadyPending,
    SessionClosed,
    InvalidPublicKey,
    InvalidEnrollment,
    EnrollmentExpired,
    EnrollmentDenied,
    EnrollmentUsed,
    RateLimited,
    ApprovalChannelUnavailable,
    UpstreamUnavailable,
    /// The request's `model` is not in the client's catalog.
    ModelNotInCatalog,
    InternalError,
}

impl ErrorCode {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::InvalidRequest => "invalid_request",
            Self::InvalidCredentials => "invalid_credentials",
            Self::LeaseExpiredOrRevoked => "lease_expired_or_revoked",
            Self::LeaseIpMismatch => "lease_ip_mismatch",
            Self::RouteNotAllowed => "route_not_allowed",
            Self::ClientDisabled => "client_disabled",
            Self::SessionNotFound => "session_not_found",
            Self::SessionAlreadyPending => "session_already_pending",
            Self::SessionClosed => "session_closed",
            Self::InvalidPublicKey => "invalid_public_key",
            Self::InvalidEnrollment => "invalid_enrollment",
            Self::EnrollmentExpired => "enrollment_expired",
            Self::EnrollmentDenied => "enrollment_denied",
            Self::EnrollmentUsed => "enrollment_used",
            Self::RateLimited => "rate_limited",
            Self::ApprovalChannelUnavailable => "approval_channel_unavailable",
            Self::UpstreamUnavailable => "upstream_unavailable",
            Self::ModelNotInCatalog => "model_not_in_catalog",
            Self::InternalError => "internal_error",
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ErrorEnvelope {
    pub error: ErrorBody,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ErrorBody {
    pub code: ErrorCode,
    pub message: String,
    pub request_id: String,
}

impl ErrorEnvelope {
    pub fn new(code: ErrorCode, message: impl Into<String>, request_id: impl Into<String>) -> Self {
        Self {
            error: ErrorBody {
                code,
                message: message.into(),
                request_id: request_id.into(),
            },
        }
    }
}

pub use crate::payload::{ClientOutput, SessionPayload};

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    #[test]
    fn status_discriminator_is_state() {
        let session_id = SessionId::from_bytes([1; 16]);
        let body = SessionStatusResponse::Expired {
            session_id,
            delivery_error: None,
        };
        let json = serde_json::to_string(&body).unwrap();
        assert_eq!(
            json,
            format!(r#"{{"state":"expired","session_id":"{session_id}"}}"#)
        );
    }

    #[test]
    fn error_codes_serialize_to_contract_strings() {
        let err = ErrorEnvelope::new(ErrorCode::LeaseExpiredOrRevoked, "lease gone", "req-1");
        let json = serde_json::to_string(&err).unwrap();
        assert!(json.contains(r#""code":"lease_expired_or_revoked""#));
    }

    #[test]
    fn lease_status_round_trips_through_the_contract_shape() {
        let expired: LeaseStatusResponse =
            serde_json::from_str(r#"{"state":"expired_or_revoked"}"#).unwrap();
        assert!(matches!(expired, LeaseStatusResponse::ExpiredOrRevoked));

        let active: LeaseStatusResponse =
            serde_json::from_str(r#"{"state":"active","expires_at":"2026-02-11T20:01:03Z"}"#)
                .unwrap();
        let LeaseStatusResponse::Active { expires_at } = active else {
            panic!("expected an active lease");
        };
        assert_eq!(expires_at.to_rfc3339(), "2026-02-11T20:01:03+00:00");
    }

    #[test]
    fn client_output_has_stable_shape() {
        let output = ClientOutput {
            lease_expires_at: None,
            proxies: BTreeMap::new(),
            secrets: [
                ("B".to_string(), "2".to_string()),
                ("A".to_string(), "1".to_string()),
            ]
            .into_iter()
            .collect(),
        };
        let json = serde_json::to_string(&output).unwrap();
        assert_eq!(
            json,
            r#"{"lease_expires_at":null,"proxies":{},"secrets":{"A":"1","B":"2"}}"#
        );
        let _ = ClientId::parse("abc");
    }
}

#[cfg(test)]
mod delivery_error_tests {
    use super::*;

    /// A request that never reached Telegram must be distinguishable from one
    /// that arrived and went unanswered. They look identical on the wire unless
    /// the reason is carried, and the operator's next step differs.
    #[test]
    fn an_expired_session_can_explain_that_nothing_was_delivered() {
        let expired = SessionStatusResponse::Expired {
            session_id: SessionId::generate(),
            delivery_error: Some("telegram rejected the bot token".to_string()),
        };
        let json = serde_json::to_string(&expired).expect("serialize");
        assert!(json.contains("delivery_error"), "{json}");
        assert!(json.contains("telegram rejected the bot token"), "{json}");
    }

    #[test]
    fn a_plain_timeout_carries_no_delivery_error() {
        let expired = SessionStatusResponse::Expired {
            session_id: SessionId::generate(),
            delivery_error: None,
        };
        let json = serde_json::to_string(&expired).expect("serialize");
        assert!(!json.contains("delivery_error"), "{json}");
        // and an older server that never sends the field still parses
        let parsed: SessionStatusResponse = serde_json::from_str(&json).expect("parse");
        assert!(matches!(
            parsed,
            SessionStatusResponse::Expired {
                delivery_error: None,
                ..
            }
        ));
    }
}
