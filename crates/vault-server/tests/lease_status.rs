//! `GET /api/v1/lease/status`: the broker's liveness probe.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::AtomicBool;
use std::sync::Arc;

use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{header, Request, StatusCode};
use chrono::{Duration, Utc};
use hcl_config::{
    ClientProfile, LimitsConfig, ServerConfig, TelegramRouting, TlsConfig, TlsVersion,
    UpstreamRoute,
};
use hcl_core::ids::{ApprovalRef, ClientId};
use hcl_core::token::{
    generate_auth_token, generate_lease_token, hash_auth_token, hash_lease_token, TokenHash,
};
use secrecy::SecretString;
use tempfile::TempDir;
use tower::ServiceExt;
use url::Url;

use vault_server::lease::LeaseRecord;
use vault_server::state::AppState;

const MASTER_KEY: [u8; 32] = [5u8; 32];
const PEER: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 41_000);
const OTHER: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2)), 41_001);

struct Harness {
    _dir: TempDir,
    state: Arc<AppState>,
    router: axum::Router,
    client_id: ClientId,
}

fn harness() -> Harness {
    harness_with(hcl_config::RenewalMode::OnActivity)
}

fn harness_with(renewal: hcl_config::RenewalMode) -> Harness {
    let dir = TempDir::new().unwrap();
    let client_id = ClientId::parse("hermes-status-test").unwrap();
    let token = generate_auth_token();
    let profile = ClientProfile {
        renewal,
        chain_ttl_seconds: 604_800,
        renewal_notice_seconds: 86_400,
        approval_reminder_seconds: 600,
        client_id: client_id.clone(),
        description: None,
        auth_token_hash: TokenHash::from_bytes(hash_auth_token(&token)).format(),
        vault_file_path: dir.path().join("vault.hcl"),
        telegram: TelegramRouting::Shared {
            chat_id: -1,
            message_thread_id: None,
        },
        approver_ids: vec![1],
        allowed_cidrs: Vec::new(),
        max_pending_sessions: 1,
        session_ttl_seconds: 60,
        lease_ttl_seconds: 600,
        bind_lease_to_peer_ip: true,
        proxy_routes: BTreeMap::from([(
            "openai".to_string(),
            UpstreamRoute {
                upstream_url: Url::parse("https://api.openai.com").unwrap(),
                secret_key: "OPENAI_API_KEY".to_string(),
                inject_header: "authorization".to_string(),
                inject_format: "Bearer {secret}".to_string(),
                path_prefix: "/v1/".to_string(),
                allowed_methods: vec!["POST".to_string()],
                models_source: Default::default(),
            },
        )]),
        model_catalog: None,
        enabled: true,
    };
    let config = ServerConfig {
        message_language: hcl_core::wire::MessageLanguage::En,
        version: 1,
        public_base_url: Url::parse("https://vault.example.com").unwrap(),
        bind: "127.0.0.1:0".parse().unwrap(),
        metrics_bind: None,
        tls: TlsConfig {
            cert_path: PathBuf::from("c"),
            key_path: PathBuf::from("k"),
            min_protocol: TlsVersion::Tls13,
        },
        telegram_shared_bot_token: None,
        limits: LimitsConfig::default(),
        session_header_fallback: true,
        clients: vec![profile],
    };
    let state = AppState::new(
        config,
        MASTER_KEY,
        reqwest::Client::new(),
        dir.path().join("server.yaml"),
    )
    .unwrap();
    let router = vault_server::router(state.clone());
    Harness {
        _dir: dir,
        state,
        router,
        client_id,
    }
}

fn lease(harness: &Harness, token: &str, peer_ip: IpAddr, revoked: bool) -> Arc<LeaseRecord> {
    lease_with_chain(harness, token, peer_ip, revoked, Utc::now())
}

fn lease_with_chain(
    harness: &Harness,
    token: &str,
    peer_ip: IpAddr,
    revoked: bool,
    chain_started_at: chrono::DateTime<Utc>,
) -> Arc<LeaseRecord> {
    Arc::new(LeaseRecord {
        client_id: harness.client_id.clone(),
        approval_ref: ApprovalRef::generate(),
        peer_ip,
        bind_to_ip: true,
        expires_at: std::sync::Mutex::new(Utc::now() + Duration::minutes(10)),
        chain_started_at,
        last_notice_at: std::sync::atomic::AtomicI64::new(0),
        expiry_notified: std::sync::atomic::AtomicBool::new(false),
        revoked: AtomicBool::new(revoked),
        proxy_secrets: BTreeMap::from([(
            "OPENAI_API_KEY".to_string(),
            SecretString::from("sk-test".to_string()),
        )]),
        token_hash: hash_lease_token(token),
    })
}

async fn call(
    harness: &Harness,
    peer: SocketAddr,
    authorization: Option<&str>,
) -> (StatusCode, serde_json::Value) {
    let mut builder = Request::builder().method("GET").uri("/api/v1/lease/status");
    if let Some(value) = authorization {
        builder = builder.header(header::AUTHORIZATION, value);
    }
    let mut request = builder.body(Body::empty()).unwrap();
    request.extensions_mut().insert(ConnectInfo(peer));
    let response = harness.router.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let body = axum::body::to_bytes(response.into_body(), 64 * 1024)
        .await
        .unwrap();
    let json = serde_json::from_slice(&body).unwrap_or(serde_json::Value::Null);
    (status, json)
}

#[tokio::test]
async fn an_active_lease_reports_its_expiry() {
    let harness = harness();
    let token = generate_lease_token();
    let record = lease(&harness, &token, PEER.ip(), false);
    let expires_at = record.expires_at();
    harness.state.leases.insert(record);

    let (status, body) = call(&harness, PEER, Some(&format!("Bearer {token}"))).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["state"], "active");
    assert_eq!(
        body["expires_at"],
        expires_at.to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
    );
    assert!(
        !body.to_string().contains("sk-test"),
        "status must not leak secrets"
    );
}

#[tokio::test]
async fn the_lease_header_is_accepted_too() {
    let harness = harness();
    let token = generate_lease_token();
    harness
        .state
        .leases
        .insert(lease(&harness, &token, PEER.ip(), false));

    let mut request = Request::builder()
        .method("GET")
        .uri("/api/v1/lease/status")
        .header("x-hcl-lease-token", &token)
        .body(Body::empty())
        .unwrap();
    request.extensions_mut().insert(ConnectInfo(PEER));
    let response = harness.router.clone().oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
}

#[tokio::test]
async fn a_revoked_lease_reports_revoked_not_expired() {
    let harness = harness();
    let token = generate_lease_token();
    let record = lease(&harness, &token, PEER.ip(), false);
    record.revoke();
    harness.state.leases.insert(record);

    let (status, body) = call(&harness, PEER, Some(&format!("Bearer {token}"))).await;
    // A revoke is a human decision, an expiry is a timeout: the broker only
    // zeroizes its bootstrap secret for `revoked`.
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["state"], "revoked");
}

#[tokio::test]
async fn an_expired_lease_stays_a_tombstone_not_an_unknown_token() {
    let harness = harness_with(hcl_config::RenewalMode::Continuous);
    let token = generate_lease_token();
    // Expired a moment ago: the sweeper keeps the record so the broker can
    // still tell "expired" from "revoked" / "unknown".
    let record = lease(&harness, &token, PEER.ip(), false);
    *record.expires_at.lock().unwrap() = Utc::now() - Duration::seconds(1);
    harness.state.leases.insert(record.clone());

    let (status, body) = call(&harness, PEER, Some(&format!("Bearer {token}"))).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["state"], "expired_or_revoked");

    // And a renewal says "expired", so the client opens a card instead of
    // treating it as a revoke.
    let (status, body) = renew(&harness, PEER, Some(format!("Bearer {token}")), 600).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["renewed"], false);
    assert_eq!(body["reason"], "expired");
}

#[tokio::test]
async fn a_chain_shorter_than_a_lease_is_refused() {
    let harness = harness_with(hcl_config::RenewalMode::Continuous);
    let token = generate_lease_token();
    harness
        .state
        .leases
        .insert(lease(&harness, &token, PEER.ip(), false));

    // The default lease_ttl is 600 s in the fixture; asking for a day cannot
    // produce a renewal that outlives the next request.
    let (status, body) = renew(&harness, PEER, Some(format!("Bearer {token}")), 86_400).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["renewed"], false);
    assert_eq!(body["reason"], "window_too_large");
}

#[tokio::test]
async fn a_lease_used_from_another_address_is_rejected() {
    let harness = harness();
    let token = generate_lease_token();
    harness
        .state
        .leases
        .insert(lease(&harness, &token, PEER.ip(), false));

    let (status, body) = call(&harness, OTHER, Some(&format!("Bearer {token}"))).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(body["error"]["code"], "lease_ip_mismatch");
}

#[tokio::test]
async fn an_unknown_token_is_401_without_tenant_details() {
    let harness = harness();
    let (status, body) = call(
        &harness,
        PEER,
        Some(&format!("Bearer {}", generate_lease_token())),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(body["error"]["code"], "lease_expired_or_revoked");

    let (status, _) = call(&harness, PEER, None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

async fn renew(
    harness: &Harness,
    peer: SocketAddr,
    authorization: Option<String>,
    min_remaining: u64,
) -> (StatusCode, serde_json::Value) {
    let mut builder = Request::builder()
        .method("POST")
        .uri(format!("/api/v1/lease/renew?min_remaining={min_remaining}"));
    if let Some(value) = authorization {
        builder = builder.header(header::AUTHORIZATION, value);
    }
    let mut request = builder.body(Body::empty()).unwrap();
    request.extensions_mut().insert(ConnectInfo(peer));
    let response = harness.router.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let body = axum::body::to_bytes(response.into_body(), 64 * 1024)
        .await
        .unwrap();
    let json = serde_json::from_slice(&body).unwrap_or(serde_json::Value::Null);
    (status, json)
}

#[tokio::test]
async fn a_continuous_lease_is_extended_without_a_session() {
    let harness = harness_with(hcl_config::RenewalMode::Continuous);
    let token = generate_lease_token();
    let record = lease(&harness, &token, PEER.ip(), false);
    let before = record.expires_at();
    harness.state.leases.insert(record.clone());

    let (status, body) = renew(&harness, PEER, Some(format!("Bearer {token}")), 600).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["renewed"], true);
    assert!(record.expires_at() > before, "expiry must move forward");
    assert!(body["chain_expires_at"].is_string());
    // The token and the proxy secrets are untouched: same record, same hash.
    assert_eq!(record.token_hash, hash_lease_token(&token));
}

#[tokio::test]
async fn an_on_activity_stand_refuses_silent_renewal() {
    let harness = harness();
    let token = generate_lease_token();
    harness
        .state
        .leases
        .insert(lease(&harness, &token, PEER.ip(), false));

    let (status, body) = renew(&harness, PEER, Some(format!("Bearer {token}")), 600).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["renewed"], false);
    assert_eq!(body["reason"], "policy");
}

#[tokio::test]
async fn a_chain_that_cannot_outlive_the_window_is_not_renewed() {
    let harness = harness_with(hcl_config::RenewalMode::Continuous);
    let token = generate_lease_token();
    // A chain that already ran out: no extension that would die immediately.
    let record = lease_with_chain(
        &harness,
        &token,
        PEER.ip(),
        false,
        Utc::now() - Duration::days(8),
    );
    harness.state.leases.insert(record);

    let (status, body) = renew(&harness, PEER, Some(format!("Bearer {token}")), 600).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["renewed"], false);
    assert_eq!(body["reason"], "chain_exhausted");
}

#[tokio::test]
async fn a_revoked_lease_cannot_be_renewed() {
    let harness = harness_with(hcl_config::RenewalMode::Continuous);
    let token = generate_lease_token();
    let record = lease(&harness, &token, PEER.ip(), false);
    record.revoke();
    harness.state.leases.insert(record);

    let (status, body) = renew(&harness, PEER, Some(format!("Bearer {token}")), 600).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["renewed"], false);
    assert_eq!(body["reason"], "revoked");
}
