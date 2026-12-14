//! Session API: `init`, `status`, `ack`, `cancel`, `health`.
//!
//! Envelope construction is serialized by a per-session async gate so two
//! concurrent polls cannot decrypt the vault twice or allocate two leases.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use approval::{ApprovalHandle, ApprovalRequest, WithdrawReason};
use axum::extract::rejection::{JsonRejection, PathRejection};
use axum::extract::{ConnectInfo, FromRequestParts, Path, Query, Request, State};
use axum::http::request::Parts;
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use chrono::{Duration as ChronoDuration, Utc};
use getrandom::SysRng;
use hcl_core::crypto::{diffie_hellman_static, static_keypair, CryptoError};
use hcl_core::ids::SessionId;
use hcl_core::token::hash_lease_token;
use hcl_core::wire::{
    KdfParams, LeaseRenewResponse, LeaseStatusResponse, SessionInitRequest, SessionInitResponse,
    SessionStatusResponse, AEAD_AES_256_GCM, APPROVAL_TELEGRAM, KDF_HKDF_SHA256,
};
use rand_core::{Rng, UnwrapErr};
use secrecy::{ExposeSecret, SecretString};
use tokio::sync::Mutex as AsyncMutex;
use tower::limit::ConcurrencyLimitLayer;
use tower_http::limit::RequestBodyLimitLayer;
use tower_http::timeout::TimeoutLayer;
use tower_http::trace::TraceLayer;
use tracing::{error, info, warn};

use crate::envelope::{self, EnvelopeError, EnvelopeInput};
use crate::error::{ApiError, RequestContext};
use crate::lease::LeaseCheck;
use crate::registry::ProfileEntry;
use crate::session::{SessionRecord, SessionState};
use crate::state::AppState;
use crate::vault;

const POLL_INTERVAL_MS: u64 = 1000;
const POLL_AFTER_MS: u64 = 1000;
const APPROVAL_TIMEOUT: Duration = Duration::from_secs(5);
const APPROVAL_RETRY_AFTER: u64 = 5;

pub fn router(state: Arc<AppState>) -> Router {
    Router::new()
        .route("/api/v1/session/init", post(init_session))
        .route("/api/v1/session/status/{session_id}", get(get_status))
        .route("/api/v1/session/{session_id}/ack", post(ack_session))
        .route("/api/v1/session/{session_id}", delete(cancel_session))
        .route("/api/v1/lease/status", get(lease_status))
        .route("/api/v1/lease/renew", post(renew_lease))
        .route("/api/v1/models", get(catalog_models))
        .route("/v2/enroll/join", post(crate::enroll::redeem))
        .route("/v2/enroll/start", post(crate::login::start))
        .route(
            "/v2/enroll/{id}",
            get(crate::login::poll).delete(crate::login::cancel),
        )
        .route("/api/v1/health", get(health))
        .layer(TimeoutLayer::with_status_code(
            StatusCode::REQUEST_TIMEOUT,
            Duration::from_secs(15),
        ))
        .layer(RequestBodyLimitLayer::new(8 * 1024))
        .layer(ConcurrencyLimitLayer::new(64))
        .layer(TraceLayer::new_for_http())
        .layer(middleware::from_fn(request_context))
        .with_state(state)
}

async fn health() -> impl IntoResponse {
    (StatusCode::OK, Json(serde_json::json!({ "status": "ok" })))
}

/// Lease liveness for the on-host broker: no secrets, no client identifiers.
/// The broker polls this so a Telegram revoke takes effect within one poll
/// interval instead of at lease expiry.
async fn lease_status(
    State(state): State<Arc<AppState>>,
    ClientIp(peer_ip): ClientIp,
    ctx: RequestContext,
    headers: HeaderMap,
) -> Result<Json<LeaseStatusResponse>, ApiError> {
    let token = crate::proxy::lease_token(&headers).ok_or_else(|| ApiError::lease_expired(&ctx))?;
    let token_hash = hash_lease_token(&token);
    state
        .limiters
        .proxy_per_lease
        .check(&hcl_core::base64url::encode(&token_hash))
        .map_err(|retry| ApiError::rate_limited(&ctx, retry))?;
    let lease = state
        .leases
        .get(&token_hash)
        .ok_or_else(|| ApiError::lease_expired(&ctx))?;
    // A revoke is a decision, an expiry is a timeout, and an unknown token is
    // a server restart: the broker treats the first as sticky, the other two
    // as re-armable. Keep all three distinguishable.
    if lease.is_revoked() {
        return Ok(Json(LeaseStatusResponse::Revoked));
    }
    match lease.check(Utc::now(), peer_ip) {
        LeaseCheck::Active => Ok(Json(LeaseStatusResponse::Active {
            expires_at: lease.expires_at(),
        })),
        LeaseCheck::ExpiredOrRevoked => Ok(Json(LeaseStatusResponse::ExpiredOrRevoked)),
        LeaseCheck::IpMismatch => Err(ApiError::lease_ip_mismatch(&ctx)),
    }
}

/// Continuous renewal: extend a live lease in place, without an envelope and
/// without a Telegram decision. The lease token and proxy secrets stay the
/// same; only `expires_at` moves. All refusals are `200 renewed:false` so the
/// client can fall back to the ordinary approval card.
#[derive(serde::Deserialize)]
struct RenewQuery {
    /// How much life the client needs out of the extension. Parsed leniently:
    /// a typo must not answer a plain-text 400 where the client expects JSON.
    #[serde(default)]
    min_remaining: Option<String>,
}

async fn renew_lease(
    State(state): State<Arc<AppState>>,
    ClientIp(peer_ip): ClientIp,
    ctx: RequestContext,
    headers: HeaderMap,
    Query(query): Query<RenewQuery>,
) -> Result<Json<LeaseRenewResponse>, ApiError> {
    let refused = |reason: &str| LeaseRenewResponse {
        v: 1,
        renewed: false,
        expires_at: None,
        chain_expires_at: None,
        reason: Some(reason.to_string()),
    };
    let token = crate::proxy::lease_token(&headers).ok_or_else(|| ApiError::lease_expired(&ctx))?;
    let token_hash = hash_lease_token(&token);
    state
        .limiters
        .proxy_per_lease
        .check(&hcl_core::base64url::encode(&token_hash))
        .map_err(|retry| ApiError::rate_limited(&ctx, retry))?;
    let lease = state
        .leases
        .get(&token_hash)
        .ok_or_else(|| ApiError::lease_expired(&ctx))?;
    let now = Utc::now();
    if lease.is_revoked() {
        return Ok(Json(refused("revoked")));
    }
    match lease.check(now, peer_ip) {
        LeaseCheck::IpMismatch => return Err(ApiError::lease_ip_mismatch(&ctx)),
        LeaseCheck::ExpiredOrRevoked => {
            return Ok(Json(refused("expired")));
        }
        LeaseCheck::Active => {}
    }
    let entry = state
        .registry
        .load()
        .entries()
        .find(|entry| entry.config.client_id == lease.client_id)
        .cloned()
        .ok_or_else(|| ApiError::lease_expired(&ctx))?;
    let profile = &entry.config;
    if profile.renewal != hcl_config::RenewalMode::Continuous || profile.chain_ttl_seconds == 0 {
        return Ok(Json(refused("policy")));
    }
    let chain_end = lease.chain_expires_at(profile.chain_ttl_seconds);
    let need = query
        .min_remaining
        .as_deref()
        .and_then(|raw| raw.trim().parse::<u64>().ok())
        .unwrap_or(600)
        .min(86_400) as i64;
    // An extension shorter than the client's own renewal window would land the
    // next request after the lease is already dead. Refuse instead of granting
    // a renewal that cannot be used.
    if need > i64::from(profile.lease_ttl_seconds) {
        // Not `policy`: the client asked for a window longer than any lease the
        // server can grant, and "policy" reads as "this stand keeps leases
        // human". The client treats both as "ask a human".
        return Ok(Json(refused("window_too_large")));
    }
    if chain_end.signed_duration_since(now).num_seconds() < need {
        return Ok(Json(refused("chain_exhausted")));
    }
    let target =
        (now + ChronoDuration::seconds(i64::from(profile.lease_ttl_seconds))).min(chain_end);
    let expires_at = lease.extend(target);
    if lease.notice_due(now, profile.renewal_notice_seconds) {
        if let Some(channel) = state.approval() {
            lease.mark_notice(now);
            let notice = approval::RenewalNotice {
                client_id: lease.client_id.clone(),
                expires_at: expires_at.into(),
                chain_expires_at: chain_end.into(),
            };
            tokio::spawn(async move {
                if let Err(err) = channel.renewed(notice).await {
                    warn!(?err, "telegram renewal notice failed");
                }
            });
        }
    }
    info!(
        client_id = %lease.client_id,
        %expires_at,
        %chain_end,
        "lease renewed without approval"
    );
    Ok(Json(LeaseRenewResponse {
        v: 1,
        renewed: true,
        expires_at: Some(expires_at),
        chain_expires_at: Some(chain_end),
        reason: None,
    }))
}

/// The client's model catalog, for a host that projects it into its own
/// configuration. Metadata only; the lease is the same one the proxy uses, so
/// revoking access in Telegram removes the catalog with it.
///
/// No secret material and no secret-derived identifiers are rendered: the
/// answer describes what may be selected, not how it is reached.
async fn catalog_models(
    State(state): State<Arc<AppState>>,
    ClientIp(peer_ip): ClientIp,
    ctx: RequestContext,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, ApiError> {
    let token = crate::proxy::lease_token(&headers).ok_or_else(|| ApiError::lease_expired(&ctx))?;
    let token_hash = hash_lease_token(&token);
    state
        .limiters
        .proxy_per_lease
        .check(&hcl_core::base64url::encode(&token_hash))
        .map_err(|retry| ApiError::rate_limited(&ctx, retry))?;
    let lease = state
        .leases
        .get(&token_hash)
        .ok_or_else(|| ApiError::lease_expired(&ctx))?;
    match lease.check(Utc::now(), peer_ip) {
        LeaseCheck::Active => {}
        LeaseCheck::ExpiredOrRevoked => return Err(ApiError::lease_expired(&ctx)),
        LeaseCheck::IpMismatch => return Err(ApiError::lease_ip_mismatch(&ctx)),
    }
    let entry =
        state.registry.load().get(&lease.client_id).ok_or_else(|| {
            ApiError::client_disabled(&ctx, "client profile is no longer configured")
        })?;
    if !entry.config.enabled {
        return Err(ApiError::client_disabled(
            &ctx,
            "client profile is disabled",
        ));
    }
    state.metrics.catalog_served();
    Ok(Json(crate::catalog::document(
        &entry,
        &state.public_base_url(),
    )))
}

async fn request_context(mut request: Request, next: Next) -> Response {
    let request_id = request
        .headers()
        .get("x-request-id")
        .and_then(|value| value.to_str().ok())
        .filter(|value| valid_request_id(value))
        .map(str::to_string)
        .unwrap_or_else(|| SessionId::generate().encode());
    request
        .extensions_mut()
        .insert(RequestContext::new(request_id.clone()));
    let mut response = next.run(request).await;
    if let Ok(value) = HeaderValue::from_str(&request_id) {
        response.headers_mut().insert("x-request-id", value);
    }
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

fn valid_request_id(value: &str) -> bool {
    (8..=64).contains(&value.len())
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

pub struct ClientIp(pub IpAddr);

impl FromRequestParts<Arc<AppState>> for ClientIp {
    type Rejection = StatusCode;

    async fn from_request_parts(
        parts: &mut Parts,
        _state: &Arc<AppState>,
    ) -> Result<Self, Self::Rejection> {
        parts
            .extensions
            .get::<ConnectInfo<SocketAddr>>()
            .map(|info| ClientIp(info.0.ip()))
            .ok_or(StatusCode::INTERNAL_SERVER_ERROR)
    }
}

impl FromRequestParts<Arc<AppState>> for RequestContext {
    type Rejection = StatusCode;

    async fn from_request_parts(
        parts: &mut Parts,
        _state: &Arc<AppState>,
    ) -> Result<Self, Self::Rejection> {
        Ok(parts
            .extensions
            .get::<RequestContext>()
            .cloned()
            .unwrap_or_else(|| RequestContext::new(SessionId::generate().encode())))
    }
}

struct AuthedClient {
    entry: Arc<ProfileEntry>,
}

impl FromRequestParts<Arc<AppState>> for AuthedClient {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &Arc<AppState>,
    ) -> Result<Self, Self::Rejection> {
        let ctx = extract_context(parts);
        let token = bearer_token(&parts.headers)
            .map_err(|_| ApiError::invalid_request(&ctx, "malformed Authorization header"))?
            .ok_or_else(|| ApiError::invalid_credentials(&ctx))?;
        let entry = state
            .authenticate(token.expose_secret())
            .ok_or_else(|| ApiError::invalid_credentials(&ctx))?;
        Ok(Self { entry })
    }
}

fn extract_context(parts: &Parts) -> RequestContext {
    parts
        .extensions
        .get::<RequestContext>()
        .cloned()
        .unwrap_or_else(|| RequestContext::new(SessionId::generate().encode()))
}

fn bearer_token(headers: &HeaderMap) -> Result<Option<SecretString>, ()> {
    let Some(value) = headers.get(header::AUTHORIZATION) else {
        return Ok(None);
    };
    let value = value.to_str().map_err(|_| ())?;
    let (scheme, token) = value.split_once(' ').ok_or(())?;
    if !scheme.eq_ignore_ascii_case("bearer") || token.is_empty() || token.contains(' ') {
        return Err(());
    }
    Ok(Some(SecretString::from(token.to_string())))
}

async fn init_session(
    State(state): State<Arc<AppState>>,
    ClientIp(peer_ip): ClientIp,
    ctx: RequestContext,
    headers: HeaderMap,
    body: Result<Json<SessionInitRequest>, JsonRejection>,
) -> Result<Response, ApiError> {
    let Json(body) = body.map_err(|rejection| {
        ApiError::invalid_request(
            &ctx,
            format!("invalid request body: {}", rejection.body_text()),
        )
    })?;

    let header_token = bearer_token(&headers)
        .map_err(|_| ApiError::invalid_request(&ctx, "malformed Authorization header"))?;
    let body_token = body.auth_token.clone();
    if let (Some(from_header), Some(from_body)) = (&header_token, &body_token) {
        if from_header.expose_secret() != from_body.expose_secret() {
            return Err(ApiError::invalid_request(
                &ctx,
                "auth_token in body differs from the Authorization header",
            ));
        }
    }
    let token = header_token
        .or(body_token)
        .ok_or_else(|| ApiError::invalid_credentials(&ctx))?;

    let entry = state
        .authenticate(token.expose_secret())
        .ok_or_else(|| ApiError::invalid_credentials(&ctx))?;
    if entry.config.client_id != body.client_id {
        return Err(ApiError::invalid_credentials(&ctx));
    }
    let profile = &entry.config;
    if !profile.enabled {
        return Err(ApiError::client_disabled(
            &ctx,
            "client profile is disabled",
        ));
    }
    if !profile.allowed_cidrs.is_empty()
        && !profile
            .allowed_cidrs
            .iter()
            .any(|net| net.contains(&peer_ip))
    {
        return Err(ApiError::client_disabled(
            &ctx,
            "peer address is not allowed for this client",
        ));
    }

    state
        .limiters
        .init_per_client
        .check(profile.client_id.as_str())
        .map_err(|retry| ApiError::rate_limited(&ctx, retry))?;
    state
        .limiters
        .init_per_ip
        .check(&peer_ip.to_string())
        .map_err(|retry| ApiError::rate_limited(&ctx, retry))?;

    let pk_c = hcl_core::base64url::decode_array::<32>(&body.client_public_key)
        .map_err(|_| ApiError::invalid_public_key(&ctx))?;

    // A new request supersedes an older pending handshake **when the profile is
    // at its limit**: the approval window is 15 minutes by default, and leaving
    // the previous card alive would make `max_pending_sessions` reject every
    // retry until it expired — the same "no card, no answer" state the longer
    // window is meant to remove. With room to spare the old card stays valid.
    let superseded =
        if state.sessions.pending_count(&profile.client_id) >= profile.max_pending_sessions {
            state.sessions.cancel_pending_for(&profile.client_id)
        } else {
            Vec::new()
        };
    if !superseded.is_empty() {
        let channel = state.approval();
        for approval_ref in &superseded {
            if let Some(channel) = channel.as_ref() {
                let handle = approval::ApprovalHandle {
                    approval_ref: *approval_ref,
                };
                // Never let a slow Telegram hold the new `init`: the card edit is
                // cosmetic, the approval itself is not.
                match tokio::time::timeout(
                    APPROVAL_TIMEOUT,
                    channel.withdraw(&handle, approval::WithdrawReason::SessionCancelled),
                )
                .await
                {
                    Ok(Ok(())) => {}
                    Ok(Err(err)) => {
                        warn!(?err, "could not withdraw the superseded approval card")
                    }
                    Err(_) => warn!("withdrawing the superseded approval card timed out"),
                }
            }
            state.metrics.session_terminal("cancelled");
        }
    }

    if !state
        .sessions
        .reserve_pending(&profile.client_id, profile.max_pending_sessions)
    {
        return Err(ApiError::session_already_pending(&ctx));
    }

    let vault_path = profile.vault_file_path.clone();
    let header_reader = tokio::task::spawn_blocking(move || vault::header(&vault_path)).await;
    let vault_header = match header_reader {
        Ok(Ok(header)) => header,
        Ok(Err(err)) => {
            state.sessions.release_pending(&profile.client_id);
            error!(?err, client_id = %profile.client_id, "vault header read failed");
            return Err(ApiError::internal(&ctx));
        }
        Err(err) => {
            state.sessions.release_pending(&profile.client_id);
            error!(?err, client_id = %profile.client_id, "vault header task failed");
            return Err(ApiError::internal(&ctx));
        }
    };

    let (sk_s, pk_s) = static_keypair();
    if let Err(err) = diffie_hellman_static(&sk_s, &pk_c) {
        state.sessions.release_pending(&profile.client_id);
        if matches!(err, CryptoError::NonContributoryKey) {
            return Err(ApiError::invalid_public_key(&ctx));
        }
        error!(?err, client_id = %profile.client_id, "session key agreement failed");
        return Err(ApiError::internal(&ctx));
    }

    let now = Utc::now();
    let expires_at = now + ChronoDuration::seconds(profile.session_ttl_seconds as i64);
    let mut kdf_salt = [0u8; 32];
    UnwrapErr(SysRng).fill_bytes(&mut kdf_salt);
    let session_id = SessionId::generate();
    let approval_ref = hcl_core::ids::ApprovalRef::generate();
    let record = SessionRecord {
        id: session_id,
        client_id: profile.client_id.clone(),
        state: SessionState::Pending,
        pk_c,
        sk_s: Some(sk_s),
        pk_s,
        kdf_salt,
        approval_ref,
        peer_ip,
        hostname: body.hostname.clone(),
        platform: body.platform.map(|p| format!("{p:?}").to_lowercase()),
        created_at: now,
        expires_at,
        vault_direct_count: vault_header.direct_count,
        vault_proxy_count: vault_header.proxy_count,
        vault_generation: vault_header.generation,
        lease_ttl_seconds: profile.lease_ttl_seconds,
        bind_lease_to_ip: profile.bind_lease_to_peer_ip,
        delivery_error: None,
        reminded_at: None,
        reminder_retry_at: None,
        lease: None,
        build_gate: Arc::new(AsyncMutex::new(())),
    };
    let session = state.sessions.insert(record);
    state.metrics.session_created();

    let Some(channel) = state.approval() else {
        cancel_pending(&state, &session);
        state.metrics.telegram_send_error("unavailable");
        return Err(ApiError::approval_unavailable(&ctx, APPROVAL_RETRY_AFTER));
    };

    let request = ApprovalRequest {
        client_id: profile.client_id.clone(),
        session_id,
        approval_ref,
        hostname: body.hostname,
        platform: body.platform.map(|p| format!("{p:?}").to_lowercase()),
        peer_ip,
        direct_secret_count: vault_header.direct_count,
        proxy_route_count: vault_header.proxy_count,
        lease_ttl_seconds: profile.lease_ttl_seconds,
        renewal_continuous: profile.renewal == hcl_config::RenewalMode::Continuous
            && profile.chain_ttl_seconds > 0,
        chain_ttl_seconds: profile.chain_ttl_seconds.min(u64::from(u32::MAX)) as u32,
        requested_at: now.into(),
        expires_at: expires_at.into(),
    };
    let outcome = tokio::time::timeout(APPROVAL_TIMEOUT, channel.request(request)).await;
    match outcome {
        Ok(Ok(handle)) => {
            if handle.approval_ref != approval_ref {
                warn!(
                    expected = %approval_ref,
                    actual = %handle.approval_ref,
                    "approval channel returned an unexpected handle"
                );
            }
        }
        Ok(Err(err)) => {
            state.metrics.telegram_send_error(channel_error_kind(&err));
            warn!(?err, client_id = %profile.client_id, "approval request failed");
            // Remember *why* nothing reached the approver: a delivery failure and
            // a human who never pressed are not the same event, and the client
            // reports the difference in `hcl status`.
            record_delivery_error(&session, format!("telegram rejected the request: {err}"));
            cancel_pending(&state, &session);
            return Err(ApiError::approval_unavailable(&ctx, APPROVAL_RETRY_AFTER));
        }
        Err(_) => {
            state.metrics.telegram_send_error("unavailable");
            warn!(client_id = %profile.client_id, "approval request timed out");
            record_delivery_error(&session, "telegram send timed out".to_string());
            cancel_pending(&state, &session);
            return Err(ApiError::approval_unavailable(&ctx, APPROVAL_RETRY_AFTER));
        }
    }

    info!(
        client_id = %profile.client_id,
        session_id = %session_id.log_prefix(),
        peer_ip = %peer_ip,
        direct = vault_header.direct_count,
        proxy = vault_header.proxy_count,
        "session created"
    );

    let response = SessionInitResponse {
        session_id,
        server_public_key: hcl_core::base64url::encode(&pk_s),
        kdf: KdfParams {
            alg: KDF_HKDF_SHA256.to_string(),
            salt: hcl_core::base64url::encode(&kdf_salt),
        },
        aead: AEAD_AES_256_GCM.to_string(),
        expires_at,
        poll_interval_ms: POLL_INTERVAL_MS,
        approval_channel: APPROVAL_TELEGRAM.to_string(),
    };
    Ok((StatusCode::ACCEPTED, Json(response)).into_response())
}

async fn get_status(
    State(state): State<Arc<AppState>>,
    ctx: RequestContext,
    auth: AuthedClient,
    path: Result<Path<SessionId>, PathRejection>,
) -> Result<Response, ApiError> {
    let Path(session_id) = path.map_err(|_| {
        ApiError::invalid_request(&ctx, "session_id must be 22 base64url characters")
    })?;
    state
        .limiters
        .status_per_client
        .check(auth.entry.config.client_id.as_str())
        .map_err(|retry| ApiError::rate_limited(&ctx, retry))?;

    let session = state
        .sessions
        .get(&session_id)
        .ok_or_else(|| ApiError::session_not_found(&ctx))?;
    let gate = {
        let mut record = lock(&session);
        if record.client_id != auth.entry.config.client_id {
            return Err(ApiError::session_not_found(&ctx));
        }
        expire_if_due(&state, &mut record, Utc::now());
        record.build_gate.clone()
    };
    let _gate = gate.lock().await;

    let (snapshot, decided_at, cached, delivery_error) = {
        let mut record = lock(&session);
        expire_if_due(&state, &mut record, Utc::now());
        let snapshot = record.state.clone();
        let decided_at = record.state.sealed_at();
        let cached = match &record.state {
            SessionState::Approved { envelope, .. } => envelope.clone(),
            _ => None,
        };
        let delivery_error = record.delivery_error.clone();
        (snapshot, decided_at, cached, delivery_error)
    };

    match snapshot {
        SessionState::Pending => Ok((
            StatusCode::OK,
            Json(SessionStatusResponse::Pending {
                session_id,
                expires_at: lock(&session).expires_at,
                poll_after_ms: POLL_AFTER_MS,
            }),
        )
            .into_response()),
        SessionState::Approved { .. } => {
            if let Some(envelope) = cached {
                let expires_at = lock(&session).expires_at;
                return Ok(approved_response(session_id, expires_at, envelope));
            }
            build_and_respond(state, ctx, auth.entry, session_id, session).await
        }
        SessionState::Denied { .. } => Ok((
            StatusCode::OK,
            Json(SessionStatusResponse::Denied {
                session_id,
                decided_at: decided_at.expect("denied carries decided_at"),
            }),
        )
            .into_response()),
        SessionState::Expired => Ok((
            StatusCode::OK,
            Json(SessionStatusResponse::Expired {
                session_id,
                delivery_error: delivery_error.clone(),
            }),
        )
            .into_response()),
        SessionState::Cancelled => Ok((
            StatusCode::OK,
            Json(SessionStatusResponse::Cancelled { session_id }),
        )
            .into_response()),
        SessionState::Consumed => Err(ApiError::session_closed(&ctx)),
    }
}

async fn build_and_respond(
    state: Arc<AppState>,
    ctx: RequestContext,
    entry: Arc<ProfileEntry>,
    session_id: SessionId,
    session: Arc<std::sync::Mutex<SessionRecord>>,
) -> Result<Response, ApiError> {
    let (input, approval_ref) = {
        let mut record = lock(&session);
        expire_if_due(&state, &mut record, Utc::now());
        if !matches!(record.state, SessionState::Approved { envelope: None, .. }) {
            let snapshot = record.state.clone();
            let expires_at = record.expires_at;
            let decided_at = record.state.sealed_at();
            let delivery_error = record.delivery_error.clone();
            drop(record);
            return match snapshot {
                SessionState::Approved {
                    envelope: Some(envelope),
                    ..
                } => Ok(approved_response(session_id, expires_at, envelope)),
                SessionState::Consumed => Err(ApiError::session_closed(&ctx)),
                SessionState::Pending => Ok((
                    StatusCode::OK,
                    Json(SessionStatusResponse::Pending {
                        session_id,
                        expires_at,
                        poll_after_ms: POLL_AFTER_MS,
                    }),
                )
                    .into_response()),
                SessionState::Denied { .. } => Ok((
                    StatusCode::OK,
                    Json(SessionStatusResponse::Denied {
                        session_id,
                        decided_at: decided_at.expect("denied carries decided_at"),
                    }),
                )
                    .into_response()),
                SessionState::Expired => Ok((
                    StatusCode::OK,
                    Json(SessionStatusResponse::Expired {
                        session_id,
                        delivery_error: delivery_error.clone(),
                    }),
                )
                    .into_response()),
                SessionState::Cancelled => Ok((
                    StatusCode::OK,
                    Json(SessionStatusResponse::Cancelled { session_id }),
                )
                    .into_response()),
                SessionState::Approved { envelope: None, .. } => Err(ApiError::internal(&ctx)),
            };
        }
        let Some(sk_s) = record.sk_s.take() else {
            error!(session_id = %session_id.log_prefix(), "approved session is missing its secret key");
            return Err(ApiError::internal(&ctx));
        };
        let approval_ref = record.approval_ref;
        let input = EnvelopeInput::from_record(
            &record,
            sk_s,
            entry.config.vault_file_path.clone(),
            *state.master_key(),
            entry.config.proxy_routes.clone(),
            state.public_base_url(),
        );
        (input, approval_ref)
    };

    let built = tokio::task::spawn_blocking(move || envelope::build(input)).await;
    let output = match built {
        Ok(Ok(output)) => output,
        Ok(Err(err)) => {
            let mut record = lock(&session);
            // Nothing was inserted into the lease store on failure; the next
            // poll may retry (a faulting vault keeps failing until expiry).
            record.sk_s = None;
            drop(record);
            match &err {
                EnvelopeError::Vault(_) | EnvelopeError::VaultChanged { .. } => {
                    error!(
                        session_id = %session_id.log_prefix(),
                        client_id = %entry.config.client_id,
                        ?err,
                        "vault decryption failed during approval"
                    );
                    state.metrics.vault_decrypt_error();
                }
                _ => error!(
                    session_id = %session_id.log_prefix(),
                    client_id = %entry.config.client_id,
                    ?err,
                    "envelope construction failed"
                ),
            }
            return Err(ApiError::internal(&ctx));
        }
        Err(err) => {
            error!(?err, session_id = %session_id.log_prefix(), "envelope task failed");
            return Err(ApiError::internal(&ctx));
        }
    };

    if let Some(lease) = output.lease.clone() {
        state.leases.insert(lease);
    }

    let mut record = lock(&session);
    let approved_now = matches!(record.state, SessionState::Approved { envelope: None, .. })
        && Utc::now() < record.expires_at;
    if approved_now {
        let decided_at = record.state.sealed_at().unwrap_or_else(Utc::now);
        record.state = SessionState::Approved {
            decided_at,
            envelope: Some(output.envelope.clone()),
        };
        record.lease = output.lease;
        let expires_at = record.expires_at;
        drop(record);
        Ok(approved_response(session_id, expires_at, output.envelope))
    } else {
        if output.lease.is_some() {
            state.leases.revoke_by_approval_ref(&approval_ref);
        }
        expire_if_due(&state, &mut record, Utc::now());
        let snapshot = record.state.clone();
        let delivery_error = record.delivery_error.clone();
        drop(record);
        match snapshot {
            SessionState::Expired => Ok((
                StatusCode::OK,
                Json(SessionStatusResponse::Expired {
                    session_id,
                    delivery_error: delivery_error.clone(),
                }),
            )
                .into_response()),
            SessionState::Cancelled => Ok((
                StatusCode::OK,
                Json(SessionStatusResponse::Cancelled { session_id }),
            )
                .into_response()),
            SessionState::Consumed => Err(ApiError::session_closed(&ctx)),
            _ => Err(ApiError::internal(&ctx)),
        }
    }
}

async fn ack_session(
    State(state): State<Arc<AppState>>,
    ctx: RequestContext,
    auth: AuthedClient,
    path: Result<Path<SessionId>, PathRejection>,
) -> Result<Response, ApiError> {
    let Path(session_id) = path.map_err(|_| {
        ApiError::invalid_request(&ctx, "session_id must be 22 base64url characters")
    })?;
    let session = state
        .sessions
        .get(&session_id)
        .ok_or_else(|| ApiError::session_not_found(&ctx))?;
    let mut record = lock(&session);
    if record.client_id != auth.entry.config.client_id {
        return Err(ApiError::session_not_found(&ctx));
    }
    match record.state {
        SessionState::Approved { .. } => {
            state.sessions.mark_consumed(&mut record);
            state.metrics.session_terminal("consumed");
            drop(record);
            Ok(StatusCode::NO_CONTENT.into_response())
        }
        SessionState::Consumed => Ok(StatusCode::NO_CONTENT.into_response()),
        _ => Err(ApiError::invalid_request(
            &ctx,
            "session is not in the approved state",
        )),
    }
}

async fn cancel_session(
    State(state): State<Arc<AppState>>,
    ctx: RequestContext,
    auth: AuthedClient,
    path: Result<Path<SessionId>, PathRejection>,
) -> Result<Response, ApiError> {
    let Path(session_id) = path.map_err(|_| {
        ApiError::invalid_request(&ctx, "session_id must be 22 base64url characters")
    })?;
    let session = state
        .sessions
        .get(&session_id)
        .ok_or_else(|| ApiError::session_not_found(&ctx))?;
    let (cancelled, approval_ref) = {
        let mut record = lock(&session);
        if record.client_id != auth.entry.config.client_id {
            return Err(ApiError::session_not_found(&ctx));
        }
        match record.state {
            SessionState::Pending | SessionState::Approved { .. } => {
                let approval_ref = record.approval_ref;
                record.state = SessionState::Cancelled;
                record.wipe_payload();
                state.sessions.release_pending(&record.client_id);
                (true, Some(approval_ref))
            }
            _ => (false, None),
        }
    };
    if cancelled {
        state.metrics.session_terminal("cancelled");
        if let (Some(channel), Some(approval_ref)) = (state.approval(), approval_ref) {
            let handle = ApprovalHandle { approval_ref };
            if let Err(err) = channel
                .withdraw(&handle, WithdrawReason::SessionCancelled)
                .await
            {
                warn!(?err, "telegram withdraw on client cancel failed");
            }
        }
    }
    Ok(StatusCode::NO_CONTENT.into_response())
}

fn approved_response(
    session_id: SessionId,
    expires_at: chrono::DateTime<Utc>,
    payload: hcl_core::wire::EncryptedEnvelope,
) -> Response {
    (
        StatusCode::OK,
        Json(SessionStatusResponse::Approved {
            session_id,
            expires_at,
            payload,
        }),
    )
        .into_response()
}

fn expire_if_due(state: &AppState, record: &mut SessionRecord, now: chrono::DateTime<Utc>) {
    if record.state.is_terminal() || now < record.expires_at {
        return;
    }
    record.state = SessionState::Expired;
    record.wipe_payload();
    state.sessions.release_pending(&record.client_id);
    state.metrics.session_terminal("expired");
}

/// Attach the reason a request never reached the approver. It survives the
/// cancel so a later `status` can say "not delivered" instead of "unanswered".
fn record_delivery_error(session: &Arc<std::sync::Mutex<SessionRecord>>, reason: String) {
    lock(session).delivery_error = Some(reason);
}

fn cancel_pending(state: &AppState, session: &Arc<std::sync::Mutex<SessionRecord>>) {
    let mut record = lock(session);
    if matches!(record.state, SessionState::Pending) {
        record.state = SessionState::Cancelled;
        record.wipe_payload();
        state.sessions.release_pending(&record.client_id);
        state.metrics.session_terminal("cancelled");
    }
}

fn lock(record: &Arc<std::sync::Mutex<SessionRecord>>) -> std::sync::MutexGuard<'_, SessionRecord> {
    match record.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    }
}

fn channel_error_kind(err: &approval::ChannelError) -> &'static str {
    use approval::ChannelError::*;
    match err {
        Unavailable | UnknownRequest => "unavailable",
        RateLimited(_) => "rate_limited",
        RecipientMissing | Unauthorized => "recipient_missing",
    }
}
