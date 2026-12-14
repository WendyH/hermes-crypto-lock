//! Device login: an admin pre-creates a pending client, the device asks for it,
//! a human approves in Telegram, and the server releases the token once.
//!
//! This reuses the session approval transport: an enrollment request is an
//! [`ApprovalRequest`] with zero direct/proxy grants, and this module answers the
//! gateway's [`DecisionSink`] callbacks for its own `ApprovalRef`s before the
//! session store does.

use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use approval::{ApprovalRequest, CallbackAuthorization, DecisionOutcome};
use axum::extract::{ConnectInfo, Path as AxumPath, State};
use axum::http::StatusCode;
use axum::Json;
use chrono::{DateTime, Utc};
use dashmap::DashMap;
use hcl_core::ids::{ApprovalRef, ClientId, SessionId};
use hcl_core::vault::decrypt_vault;
use hcl_core::wire::ErrorCode;
use serde::{Deserialize, Serialize};
use tracing::{info, warn};

use crate::error::{ApiError, RequestContext};
use crate::state::AppState;

const LOGIN_TTL_SECONDS: i64 = 600;
const POLL_AFTER_MS: u64 = 2000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LoginState {
    Pending,
    Approved,
    Denied,
    Cancelled,
    Used,
    Expired,
}

pub struct LoginRecord {
    pub client_id: ClientId,
    pub label: String,
    pub chat_id: i64,
    pub thread_id: Option<i32>,
    pub approver_ids: Vec<i64>,
    pub approval_ref: ApprovalRef,
    pub state: LoginState,
    pub peer_ip: IpAddr,
    pub expires_at: DateTime<Utc>,
    pub vault_path: PathBuf,
    pub meta_path: PathBuf,
    pub token: Option<String>,
}

#[derive(Default)]
pub struct LoginStore {
    records: DashMap<String, Arc<Mutex<LoginRecord>>>,
}

impl LoginStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&self, id: String, record: LoginRecord) {
        self.records.insert(id, Arc::new(Mutex::new(record)));
    }

    pub fn get(&self, id: &str) -> Option<Arc<Mutex<LoginRecord>>> {
        self.records.get(id).map(|entry| entry.clone())
    }

    pub fn remove(&self, id: &str) {
        self.records.remove(id);
    }

    pub fn cancel(&self, id: &str) {
        if let Some(record) = self.get(id) {
            let mut record = lock(&record);
            if record.state == LoginState::Pending {
                record.state = LoginState::Cancelled;
            }
        }
    }

    /// Number of live (pending, unexpired) logins started from one address.
    pub fn pending_for_ip(&self, ip: IpAddr) -> usize {
        let now = Utc::now();
        self.records
            .iter()
            .filter(|entry| {
                let record = lock(entry.value());
                record.peer_ip == ip
                    && record.state == LoginState::Pending
                    && now < record.expires_at
            })
            .count()
    }

    /// Called by the Telegram gateway before it authorizes a callback.
    pub fn authorization(&self, approval_ref: &ApprovalRef) -> Option<CallbackAuthorization> {
        let record = self.find(approval_ref)?;
        let record = lock(&record);
        if record.state != LoginState::Pending || Utc::now() >= record.expires_at {
            return None;
        }
        Some(CallbackAuthorization {
            client_id: record.client_id.clone(),
            chat_id: record.chat_id,
            message_thread_id: record.thread_id,
            approver_ids: record.approver_ids.clone(),
        })
    }

    pub fn approve(&self, approval_ref: &ApprovalRef, approver: i64) -> Option<DecisionOutcome> {
        let record = self.find(approval_ref)?;
        let mut record = lock(&record);
        Some(match record.state {
            LoginState::Pending if Utc::now() < record.expires_at => {
                record.state = LoginState::Approved;
                info!(client = %record.client_id, approver, "device login approved");
                DecisionOutcome::Approved { approver }
            }
            LoginState::Pending => {
                record.state = LoginState::Expired;
                DecisionOutcome::Expired
            }
            LoginState::Denied => DecisionOutcome::AlreadyHandled,
            _ => DecisionOutcome::AlreadyHandled,
        })
    }

    pub fn deny(&self, approval_ref: &ApprovalRef, approver: i64) -> Option<DecisionOutcome> {
        let record = self.find(approval_ref)?;
        let mut record = lock(&record);
        Some(match record.state {
            LoginState::Pending if Utc::now() < record.expires_at => {
                record.state = LoginState::Denied;
                info!(client = %record.client_id, approver, "device login denied");
                DecisionOutcome::Denied { approver }
            }
            LoginState::Pending => {
                record.state = LoginState::Expired;
                DecisionOutcome::Expired
            }
            _ => DecisionOutcome::AlreadyHandled,
        })
    }

    fn find(&self, approval_ref: &ApprovalRef) -> Option<Arc<Mutex<LoginRecord>>> {
        self.records
            .iter()
            .find(|entry| lock(entry.value()).approval_ref == *approval_ref)
            .map(|entry| entry.value().clone())
    }
}

fn lock(record: &Arc<Mutex<LoginRecord>>) -> std::sync::MutexGuard<'_, LoginRecord> {
    match record.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    }
}

// ---------------------------------------------------------------------------
// Endpoints
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
pub struct StartRequest {
    pub client_id: String,
    #[serde(default)]
    pub hostname: Option<String>,
    #[serde(default)]
    pub platform: Option<String>,
}

#[derive(Serialize)]
pub struct StartResponse {
    pub enrollment_id: String,
    pub expires_at: DateTime<Utc>,
    pub poll_after_ms: u64,
}

#[derive(Serialize)]
pub struct PollResponse {
    pub status: &'static str,
    pub client_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub token: Option<String>,
    pub expires_at: DateTime<Utc>,
}

pub async fn start(
    State(state): State<Arc<AppState>>,
    ctx: RequestContext,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    Json(request): Json<StartRequest>,
) -> Result<Json<StartResponse>, ApiError> {
    let client_id = ClientId::parse(request.client_id.clone())
        .map_err(|_| invalid(&ctx, "invalid client_id"))?;
    if let Err(retry) = state.limiters.enroll_per_ip.check(&peer.ip().to_string()) {
        return Err(ApiError::rate_limited(&ctx, retry));
    }
    if state.logins.pending_for_ip(peer.ip()) >= 3 {
        return Err(ApiError::rate_limited(&ctx, 60));
    }
    let registry = state.registry.load();
    let profile = registry
        .get(&client_id)
        .ok_or_else(|| invalid(&ctx, "client is not configured"))?
        .clone();
    drop(registry);
    if !profile.config.enabled {
        return Err(invalid(&ctx, "client is disabled"));
    }
    let Some((meta_path, vault_path)) = find_pending(&state, &client_id) else {
        return Err(invalid(
            &ctx,
            "no pending enrollment for this client; run `hcl server client add <label> --pending`",
        ));
    };

    let id = SessionId::generate().encode();
    let approval_ref = ApprovalRef::generate();
    let now = Utc::now();
    let expires_at = now + chrono::Duration::seconds(LOGIN_TTL_SECONDS);
    let record = LoginRecord {
        client_id: client_id.clone(),
        label: profile
            .config
            .description
            .clone()
            .unwrap_or_else(|| client_id.as_str().to_string()),
        chat_id: profile.config.telegram.chat_id(),
        thread_id: profile.config.telegram.thread_id(),
        approver_ids: profile.config.approver_ids.clone(),
        approval_ref,
        state: LoginState::Pending,
        peer_ip: peer.ip(),
        expires_at,
        vault_path,
        meta_path,
        token: None,
    };
    state.logins.insert(id.clone(), record);

    let approval = state
        .approval()
        .ok_or_else(|| unavailable(&ctx, "approval channel is not configured"))?;
    let approval_request = ApprovalRequest {
        client_id: client_id.clone(),
        session_id: SessionId::generate(),
        approval_ref,
        hostname: request
            .hostname
            .clone()
            .or_else(|| Some(client_id.as_str().to_string())),
        platform: request.platform.clone(),
        peer_ip: peer.ip(),
        direct_secret_count: 0,
        proxy_route_count: profile.config.proxy_routes.len() as u16,
        lease_ttl_seconds: profile.config.lease_ttl_seconds,
        // Device login is one approval for one login, not a lease chain.
        renewal_continuous: false,
        chain_ttl_seconds: 0,
        requested_at: now.into(),
        expires_at: expires_at.into(),
    };
    if let Err(err) = approval.request(approval_request).await {
        state.logins.remove(&id);
        warn!(error = %err, "cannot send the device-login approval");
        return Err(unavailable(&ctx, "cannot reach Telegram; try again"));
    }

    Ok(Json(StartResponse {
        enrollment_id: id,
        expires_at,
        poll_after_ms: POLL_AFTER_MS,
    }))
}

pub async fn poll(
    State(state): State<Arc<AppState>>,
    ctx: RequestContext,
    AxumPath(id): AxumPath<String>,
) -> Result<Json<PollResponse>, ApiError> {
    let Some(record) = state.logins.get(&id) else {
        return Err(expired(&ctx, "unknown enrollment"));
    };
    let mut record = lock(&record);
    if record.state == LoginState::Pending && Utc::now() >= record.expires_at {
        record.state = LoginState::Expired;
    }
    match record.state {
        LoginState::Pending => Ok(Json(PollResponse {
            status: "pending",
            client_id: record.client_id.as_str().to_string(),
            token: None,
            expires_at: record.expires_at,
        })),
        LoginState::Denied => Err(ApiError::new(
            &ctx,
            StatusCode::FORBIDDEN,
            ErrorCode::EnrollmentDenied,
            "device login was denied",
        )),
        LoginState::Approved => {
            let token = release(&state, &mut record).map_err(|_| ApiError::internal(&ctx))?;
            record.state = LoginState::Used;
            let response = PollResponse {
                status: "approved",
                client_id: record.client_id.as_str().to_string(),
                token: Some(token),
                expires_at: record.expires_at,
            };
            Ok(Json(response))
        }
        LoginState::Used => Err(ApiError::new(
            &ctx,
            StatusCode::GONE,
            ErrorCode::EnrollmentUsed,
            "this enrollment was already used",
        )),
        LoginState::Cancelled | LoginState::Expired => Err(expired(&ctx, "enrollment expired")),
    }
}

pub async fn cancel(
    State(state): State<Arc<AppState>>,
    _ctx: RequestContext,
    AxumPath(id): AxumPath<String>,
) -> StatusCode {
    state.logins.cancel(&id);
    StatusCode::NO_CONTENT
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn release(state: &AppState, record: &mut LoginRecord) -> Result<String, ()> {
    if let Some(token) = record.token.take() {
        return Ok(token);
    }
    let claimed = record
        .vault_path
        .with_extension(format!("used-{}", SessionId::generate().encode()));
    std::fs::rename(&record.vault_path, &claimed).map_err(|_| ())?;
    let bytes = std::fs::read(&claimed).map_err(|_| ())?;
    let plaintext = decrypt_vault(state.master_key(), &record.client_id, &bytes).map_err(|_| ())?;
    let token = plaintext.1.direct_secrets.get("token").cloned().ok_or(())?;
    let _ = std::fs::remove_file(&claimed);
    let _ = std::fs::remove_file(&record.meta_path);
    Ok(token)
}

fn find_pending(state: &AppState, client_id: &ClientId) -> Option<(PathBuf, PathBuf)> {
    let entries = std::fs::read_dir(&state.enroll_dir).ok()?;
    for entry in entries.flatten() {
        let path = entry.path();
        if path.extension().and_then(|ext| ext.to_str()) != Some("json") {
            continue;
        }
        let Ok(bytes) = std::fs::read(&path) else {
            continue;
        };
        let Ok(meta) = serde_json::from_slice::<PendingMeta>(&bytes) else {
            continue;
        };
        if meta.client_id != client_id.as_str() || meta.expires_at < Utc::now() {
            continue;
        }
        let vault = path.with_extension("vault");
        if vault.is_file() {
            return Some((path, vault));
        }
    }
    None
}

#[derive(Deserialize)]
struct PendingMeta {
    client_id: String,
    expires_at: DateTime<Utc>,
}

fn invalid(ctx: &RequestContext, message: &str) -> ApiError {
    ApiError::new(
        ctx,
        StatusCode::NOT_FOUND,
        ErrorCode::InvalidEnrollment,
        message,
    )
}

fn expired(ctx: &RequestContext, message: &str) -> ApiError {
    ApiError::new(ctx, StatusCode::GONE, ErrorCode::EnrollmentExpired, message)
}

fn unavailable(ctx: &RequestContext, message: &str) -> ApiError {
    ApiError::new(
        ctx,
        StatusCode::SERVICE_UNAVAILABLE,
        ErrorCode::ApprovalChannelUnavailable,
        message,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(approval_ref: ApprovalRef) -> LoginRecord {
        LoginRecord {
            client_id: ClientId::parse("test-client").unwrap(),
            label: "test".to_string(),
            chat_id: 1,
            thread_id: None,
            approver_ids: vec![1],
            approval_ref,
            state: LoginState::Pending,
            peer_ip: "127.0.0.1".parse().unwrap(),
            expires_at: Utc::now() + chrono::Duration::minutes(5),
            vault_path: PathBuf::from("/nonexistent.vault"),
            meta_path: PathBuf::from("/nonexistent.json"),
            token: None,
        }
    }

    #[test]
    fn deny_is_sticky_and_revokes_authorization() {
        let store = LoginStore::new();
        let approval_ref = ApprovalRef::generate();
        store.insert("login".to_string(), record(approval_ref));
        assert!(store.authorization(&approval_ref).is_some());
        assert_eq!(
            store.deny(&approval_ref, 7),
            Some(DecisionOutcome::Denied { approver: 7 })
        );
        assert!(store.authorization(&approval_ref).is_none());
        assert_eq!(
            store.approve(&approval_ref, 7),
            Some(DecisionOutcome::AlreadyHandled)
        );
    }
}
