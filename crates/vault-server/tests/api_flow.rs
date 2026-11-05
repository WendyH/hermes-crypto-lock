//! End-to-end API flow on a real `axum` router: init, approve, status, ack.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

use approval::{ApprovalChannel, DecisionSink, FakeChannel};
use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{header, Request, StatusCode};
use axum::Router;
use hcl_config::{
    ClientProfile, LimitsConfig, ServerConfig, TelegramRouting, TlsConfig, TlsVersion,
    UpstreamRoute,
};
use hcl_core::crypto::{build_session_aad, decrypt_envelope, derive_session_key};
use hcl_core::ids::ClientId;
use hcl_core::payload::SessionPayload;
use hcl_core::token::{generate_auth_token, hash_auth_token, hash_lease_token, TokenHash};
use hcl_core::vault::{fresh_nonce, fresh_salt, seal_vault, write_atomic};
use hcl_core::wire::{SessionInitResponse, SessionStatusResponse};
use secrecy::ExposeSecret;
use tempfile::TempDir;
use tower::ServiceExt;
use url::Url;
use x25519_dalek::{PublicKey, StaticSecret};

use vault_server::api;
use vault_server::state::{build_upstream_client, AppState};

const PEER: SocketAddr = SocketAddr::new(
    std::net::IpAddr::V4(std::net::Ipv4Addr::new(203, 0, 113, 9)),
    5555,
);
const MASTER_KEY: [u8; 32] = [9u8; 32];

struct Fixture {
    _dir: TempDir,
    state: Arc<AppState>,
    channel: Arc<FakeChannel>,
    router: Router,
    token: String,
    client_id: ClientId,
}

fn fixture() -> Fixture {
    let dir = TempDir::new().unwrap();
    let client_id = ClientId::parse("hermes-win-prod-01").unwrap();
    let vault_path = dir.path().join("vault.hcl");
    let direct = BTreeMap::from([("ANTHROPIC_API_KEY".to_string(), "sk-ant-direct".to_string())]);
    let proxy = BTreeMap::from([("OPENAI_API_KEY".to_string(), "sk-openai-proxy".to_string())]);
    write_atomic(
        &vault_path,
        &seal_vault(
            &MASTER_KEY,
            &client_id,
            direct,
            proxy,
            1,
            fresh_salt(),
            fresh_nonce(),
            chrono::Utc::now(),
        )
        .unwrap(),
    )
    .unwrap();

    let token = generate_auth_token();
    let auth_hash = TokenHash::from_bytes(hash_auth_token(&token)).format();
    let route = UpstreamRoute {
        upstream_url: Url::parse("https://api.openai.com").unwrap(),
        secret_key: "OPENAI_API_KEY".to_string(),
        inject_header: "authorization".to_string(),
        inject_format: "Bearer {secret}".to_string(),
        path_prefix: "/v1/".to_string(),
        allowed_methods: vec!["POST".to_string(), "GET".to_string()],
    };
    let profile = ClientProfile {
        client_id: client_id.clone(),
        description: Some("test".to_string()),
        auth_token_hash: auth_hash,
        vault_file_path: vault_path,
        telegram: TelegramRouting::Shared {
            chat_id: -100123,
            message_thread_id: Some(7),
        },
        approver_ids: vec![42],
        allowed_cidrs: Vec::new(),
        max_pending_sessions: 1,
        session_ttl_seconds: 120,
        lease_ttl_seconds: 28_800,
        bind_lease_to_peer_ip: true,
        proxy_routes: BTreeMap::from([("openai".to_string(), route)]),
        enabled: true,
    };
    let config = ServerConfig {
        version: 1,
        public_base_url: Url::parse("https://vault.example.com:8443").unwrap(),
        bind: "127.0.0.1:8443".parse().unwrap(),
        metrics_bind: Some("127.0.0.1:9090".parse().unwrap()),
        tls: TlsConfig {
            cert_path: PathBuf::from("cert.pem"),
            key_path: PathBuf::from("key.pem"),
            min_protocol: TlsVersion::Tls13,
        },
        telegram_shared_bot_token: None,
        limits: LimitsConfig::default(),
        clients: vec![profile],
    };
    let state = AppState::new(
        config,
        MASTER_KEY,
        build_upstream_client().unwrap(),
        dir.path().join("server.yaml"),
    )
    .unwrap();
    let channel = Arc::new(FakeChannel::default());
    state
        .set_approval(channel.clone() as Arc<dyn ApprovalChannel>)
        .unwrap();
    Fixture {
        router: api::router(state.clone()),
        state,
        channel,
        token,
        client_id,
        _dir: dir,
    }
}

async fn call(fixture: &Fixture, request: Request<Body>) -> (StatusCode, serde_json::Value) {
    let mut request = request;
    request.extensions_mut().insert(ConnectInfo(PEER));
    let response = fixture.router.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let json = if bytes.is_empty() {
        serde_json::Value::Null
    } else {
        serde_json::from_slice(&bytes).unwrap()
    };
    (status, json)
}

fn init_request(fixture: &Fixture, pk_c: &[u8; 32], token: &str) -> Request<Body> {
    Request::builder()
        .method("POST")
        .uri("/api/v1/session/init")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            serde_json::json!({
                "client_id": fixture.client_id.as_str(),
                "auth_token": token,
                "client_public_key": hcl_core::base64url::encode(pk_c),
                "platform": "windows",
                "hostname": "WIN-DC01"
            })
            .to_string(),
        ))
        .unwrap()
}

fn status_request(fixture: &Fixture, session_id: &str) -> Request<Body> {
    Request::builder()
        .method("GET")
        .uri(format!("/api/v1/session/status/{session_id}"))
        .header(header::AUTHORIZATION, format!("Bearer {}", fixture.token))
        .body(Body::empty())
        .unwrap()
}

fn client_key() -> (StaticSecret, [u8; 32]) {
    let secret = StaticSecret::random_from_rng(rand_core::OsRng);
    let public = PublicKey::from(&secret);
    (secret, public.to_bytes())
}

async fn create_pending(fixture: &Fixture) -> (String, SessionInitResponse, StaticSecret) {
    let (sk_c, pk_c) = client_key();
    let (status, body) = call(fixture, init_request(fixture, &pk_c, &fixture.token)).await;
    assert_eq!(status, StatusCode::ACCEPTED, "init response: {body}");
    let init: SessionInitResponse = serde_json::from_value(body).unwrap();
    (init.session_id.encode(), init, sk_c)
}

#[tokio::test]
async fn full_flow_issues_and_consumes_the_envelope() {
    let fixture = fixture();
    let (session_id, init, sk_c) = create_pending(&fixture).await;
    let request = fixture.channel.requests().pop().expect("approval request");
    let outcome = fixture
        .state
        .approve(request.approval_ref, 42)
        .await
        .unwrap();
    assert_eq!(
        outcome,
        approval::DecisionOutcome::Approved { approver: 42 }
    );

    let (status, body) = call(&fixture, status_request(&fixture, &session_id)).await;
    assert_eq!(status, StatusCode::OK, "status response: {body}");
    let approved: SessionStatusResponse = serde_json::from_value(body).unwrap();
    let (expires_at, envelope) = match approved {
        SessionStatusResponse::Approved {
            expires_at,
            payload,
            ..
        } => (expires_at, payload),
        other => panic!("unexpected state: {}", other.state_name()),
    };
    assert!(expires_at > chrono::Utc::now());

    let pk_s = hcl_core::base64url::decode_array::<32>(&init.server_public_key).unwrap();
    let salt = hcl_core::base64url::decode_array::<32>(&init.kdf.salt).unwrap();
    let pk_c = PublicKey::from(&sk_c).to_bytes();
    let shared = sk_c.diffie_hellman(&PublicKey::from(pk_s));
    let kek = derive_session_key(shared.as_bytes(), &salt, &fixture.client_id).unwrap();
    let session_bytes = hcl_core::ids::SessionId::decode(&session_id).unwrap();
    let aad = build_session_aad(&fixture.client_id, &session_bytes, &pk_c, &pk_s, &salt);
    let plaintext = decrypt_envelope(&kek, &envelope, &aad).unwrap();
    let payload: SessionPayload = serde_json::from_slice(&plaintext).unwrap();
    assert_eq!(payload.secrets["ANTHROPIC_API_KEY"], "sk-ant-direct");
    assert!(!payload.proxies.is_empty());
    let lease = &payload.proxies["openai"];
    assert_eq!(
        lease.base_url,
        "https://vault.example.com:8443/proxy/openai"
    );

    let stored = fixture
        .state
        .leases
        .get(&hash_lease_token(&lease.lease_token))
        .expect("lease is active");
    assert_eq!(
        stored.proxy_secrets["OPENAI_API_KEY"].expose_secret(),
        "sk-openai-proxy"
    );
    assert!(stored.bind_to_ip);

    let ack = Request::builder()
        .method("POST")
        .uri(format!("/api/v1/session/{session_id}/ack"))
        .header(header::AUTHORIZATION, format!("Bearer {}", fixture.token))
        .body(Body::empty())
        .unwrap();
    let (status, _) = call(&fixture, ack).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (status, body) = call(&fixture, status_request(&fixture, &session_id)).await;
    assert_eq!(status, StatusCode::GONE);
    assert_eq!(body["error"]["code"], "session_closed");
    assert_eq!(fixture.state.sessions.pending_count(&fixture.client_id), 0);
}

#[tokio::test]
async fn denial_is_visible_and_leaks_nothing() {
    let fixture = fixture();
    let (session_id, _init, _sk_c) = create_pending(&fixture).await;
    let request = fixture.channel.requests().pop().unwrap();
    let outcome = fixture.state.deny(request.approval_ref, 42).await.unwrap();
    assert_eq!(outcome, approval::DecisionOutcome::Denied { approver: 42 });
    let (status, body) = call(&fixture, status_request(&fixture, &session_id)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["state"], "denied");
    assert!(body.get("payload").is_none());
}

#[tokio::test]
async fn client_cancel_is_idempotent() {
    let fixture = fixture();
    let (session_id, _init, _sk_c) = create_pending(&fixture).await;
    let cancel = || {
        Request::builder()
            .method("DELETE")
            .uri(format!("/api/v1/session/{session_id}"))
            .header(header::AUTHORIZATION, format!("Bearer {}", fixture.token))
            .body(Body::empty())
            .unwrap()
    };
    assert_eq!(call(&fixture, cancel()).await.0, StatusCode::NO_CONTENT);
    assert_eq!(call(&fixture, cancel()).await.0, StatusCode::NO_CONTENT);
    let (_, body) = call(&fixture, status_request(&fixture, &session_id)).await;
    assert_eq!(body["state"], "cancelled");
}

#[tokio::test]
async fn unknown_token_is_indistinguishable_from_unknown_client() {
    let fixture = fixture();
    let (_sk_c, pk_c) = client_key();
    let (status, body) = call(
        &fixture,
        init_request(
            &fixture,
            &pk_c,
            "hcl_v1_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        ),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(body["error"]["code"], "invalid_credentials");
}

#[tokio::test]
async fn low_order_public_key_is_rejected() {
    let fixture = fixture();
    let (status, body) = call(&fixture, init_request(&fixture, &[0u8; 32], &fixture.token)).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(body["error"]["code"], "invalid_public_key");
    assert_eq!(fixture.state.sessions.pending_count(&fixture.client_id), 0);
}
