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
    let dir = TempDir::new().unwrap();
    let client_id = ClientId::parse("hermes-status-test").unwrap();
    let token = generate_auth_token();
    let profile = ClientProfile {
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
    Arc::new(LeaseRecord {
        client_id: harness.client_id.clone(),
        approval_ref: ApprovalRef::generate(),
        peer_ip,
        bind_to_ip: true,
        expires_at: Utc::now() + Duration::minutes(10),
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
    let expires_at = record.expires_at;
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
async fn a_revoked_lease_reports_expired_or_revoked() {
    let harness = harness();
    let token = generate_lease_token();
    let record = lease(&harness, &token, PEER.ip(), false);
    record.revoke();
    harness.state.leases.insert(record);

    let (status, body) = call(&harness, PEER, Some(&format!("Bearer {token}"))).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["state"], "expired_or_revoked");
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
