//! End-to-end API flow on a real `axum` router: init, approve, status, ack.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::AtomicBool;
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
use hcl_core::ids::{ApprovalRef, ClientId};
use hcl_core::payload::SessionPayload;
use hcl_core::token::{generate_auth_token, hash_auth_token, hash_lease_token, TokenHash};
use hcl_core::vault::{fresh_nonce, fresh_salt, seal_vault, write_atomic};
use hcl_core::wire::{SessionInitResponse, SessionStatusResponse};
use secrecy::{ExposeSecret, SecretString};
use sha2::{Digest, Sha256};
use tempfile::TempDir;
use tower::ServiceExt;
use url::Url;
use x25519_dalek::{PublicKey, StaticSecret};

use vault_server::api;
use vault_server::lease::LeaseRecord;
use vault_server::session::SessionState;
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
    vault_path: PathBuf,
}

fn fixture() -> Fixture {
    let channel = Arc::new(FakeChannel::default());
    fixture_with_approval(channel.clone() as Arc<dyn ApprovalChannel>, channel)
}

/// `recorded` is the channel the tests drive (and read requests from); `approval`
/// is what the server actually talks to, so a test can install a failing channel
/// while keeping the recorder. When they differ, `Fixture::channel` stays empty on
/// purpose: a test that reads it is testing the wrong channel and should fail
/// loudly instead of silently seeing no requests.
fn fixture_with_approval(
    approval: Arc<dyn ApprovalChannel>,
    recorded: Arc<FakeChannel>,
) -> Fixture {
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
        models_source: Default::default(),
    };
    let profile = ClientProfile {
        renewal: hcl_config::RenewalMode::OnActivity,
        chain_ttl_seconds: 604_800,
        renewal_notice_seconds: 86_400,
        approval_reminder_seconds: 600,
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
        model_catalog: None,
        enabled: true,
    };
    let config = ServerConfig {
        version: 1,
        message_language: hcl_core::wire::MessageLanguage::En,
        public_base_url: Url::parse("https://vault.example.com:8443").unwrap(),
        bind: "127.0.0.1:8443".parse().unwrap(),
        metrics_bind: Some("127.0.0.1:9090".parse().unwrap()),
        tls: TlsConfig {
            cert_path: PathBuf::from("cert.pem"),
            key_path: PathBuf::from("key.pem"),
            min_protocol: TlsVersion::Tls13,
        },
        telegram_shared_bot_token: Some(SecretString::from("123:shared".to_string())),
        limits: LimitsConfig::default(),
        session_header_fallback: true,
        clients: vec![profile],
    };
    let state = AppState::new(
        config,
        MASTER_KEY,
        build_upstream_client().unwrap(),
        dir.path().join("server.yaml"),
    )
    .unwrap();
    state.set_approval(approval).unwrap();
    Fixture {
        router: api::router(state.clone()),
        state,
        channel: recorded,
        token,
        client_id,
        vault_path: dir.path().join("vault.hcl"),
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
    let secret = StaticSecret::random_from_rng(&mut rand_core::UnwrapErr(getrandom::SysRng));
    let public = PublicKey::from(&secret);
    (secret, public.to_bytes())
}

/// With a 15-minute approval window, a stale card must not lock the client out
/// of asking again: a new request cancels the old pending session and withdraws
/// its card, instead of being refused with `session_already_pending`.
#[tokio::test]
async fn a_new_request_supersedes_the_pending_one() {
    let fixture = fixture();
    let (_first_id, first, _sk) = create_pending(&fixture).await;
    let (_second_id, second, _sk2) = create_pending(&fixture).await;

    assert_ne!(first.session_id.encode(), second.session_id.encode());
    assert_eq!(fixture.state.sessions.pending_count(&fixture.client_id), 1);
    assert_eq!(fixture.channel.requests().len(), 2);

    let old = fixture.state.sessions.get(&first.session_id).unwrap();
    let guard = old.lock().unwrap();
    assert!(
        matches!(&guard.state, SessionState::Cancelled),
        "the superseded session must be cancelled, got {:?}",
        guard.state
    );
}

async fn create_pending(fixture: &Fixture) -> (String, SessionInitResponse, StaticSecret) {
    let (sk_c, pk_c) = client_key();
    let (status, body) = call(fixture, init_request(fixture, &pk_c, &fixture.token)).await;
    assert_eq!(status, StatusCode::ACCEPTED, "init response: {body}");
    let init: SessionInitResponse = serde_json::from_value(body).unwrap();
    (init.session_id.encode(), init, sk_c)
}

fn open_payload(
    fixture: &Fixture,
    sk_c: &StaticSecret,
    init: &SessionInitResponse,
    envelope: &hcl_core::wire::EncryptedEnvelope,
) -> SessionPayload {
    let pk_s = hcl_core::base64url::decode_array::<32>(&init.server_public_key).unwrap();
    let salt = hcl_core::base64url::decode_array::<32>(&init.kdf.salt).unwrap();
    let pk_c = PublicKey::from(sk_c).to_bytes();
    let shared = sk_c.diffie_hellman(&PublicKey::from(pk_s));
    let kek = derive_session_key(shared.as_bytes(), &salt, &fixture.client_id).unwrap();
    let aad = build_session_aad(&fixture.client_id, &init.session_id, &pk_c, &pk_s, &salt);
    let plaintext = decrypt_envelope(&kek, envelope, &aad).unwrap();
    serde_json::from_slice(&plaintext).unwrap()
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
        "https://vault.example.com:8443/proxy/openai/v1"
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
async fn repeat_status_returns_the_same_envelope_before_ack() {
    let fixture = fixture();
    let (session_id, _init, _sk_c) = create_pending(&fixture).await;
    let request = fixture.channel.requests().pop().unwrap();
    fixture
        .state
        .approve(request.approval_ref, 42)
        .await
        .unwrap();

    let (first_status, first) = call(&fixture, status_request(&fixture, &session_id)).await;
    let (second_status, second) = call(&fixture, status_request(&fixture, &session_id)).await;
    assert_eq!(first_status, StatusCode::OK);
    assert_eq!(second_status, StatusCode::OK);
    assert_eq!(first["state"], "approved");
    assert_eq!(
        first["payload"], second["payload"],
        "a repeated status must reuse the cached envelope"
    );

    let ack = Request::builder()
        .method("POST")
        .uri(format!("/api/v1/session/{session_id}/ack"))
        .header(header::AUTHORIZATION, format!("Bearer {}", fixture.token))
        .body(Body::empty())
        .unwrap();
    assert_eq!(call(&fixture, ack).await.0, StatusCode::NO_CONTENT);
    let (status, body) = call(&fixture, status_request(&fixture, &session_id)).await;
    assert_eq!(status, StatusCode::GONE);
    assert_eq!(body["error"]["code"], "session_closed");
}

#[tokio::test]
async fn parallel_status_is_idempotent() {
    let fixture = fixture();
    let (session_id, _init, _sk_c) = create_pending(&fixture).await;
    let request = fixture.channel.requests().pop().unwrap();
    fixture
        .state
        .approve(request.approval_ref, 42)
        .await
        .unwrap();

    let (left, right) = tokio::join!(
        call(&fixture, status_request(&fixture, &session_id)),
        call(&fixture, status_request(&fixture, &session_id))
    );
    assert_eq!(left.0, StatusCode::OK);
    assert_eq!(right.0, StatusCode::OK);
    assert_eq!(
        left.1["payload"], right.1["payload"],
        "two concurrent polls must see one envelope"
    );

    let ack = Request::builder()
        .method("POST")
        .uri(format!("/api/v1/session/{session_id}/ack"))
        .header(header::AUTHORIZATION, format!("Bearer {}", fixture.token))
        .body(Body::empty())
        .unwrap();
    assert_eq!(call(&fixture, ack).await.0, StatusCode::NO_CONTENT);
    let (status, _) = call(&fixture, status_request(&fixture, &session_id)).await;
    assert_eq!(status, StatusCode::GONE);
}

#[tokio::test]
async fn reload_disables_profile_and_revokes_leases() {
    let fixture = fixture();
    let token = hcl_core::token::generate_lease_token();
    let lease = Arc::new(LeaseRecord {
        client_id: fixture.client_id.clone(),
        approval_ref: ApprovalRef::generate(),
        peer_ip: IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9)),
        bind_to_ip: true,
        expires_at: std::sync::Mutex::new(chrono::Utc::now() + chrono::Duration::minutes(10)),
        chain_started_at: chrono::Utc::now(),
        last_notice_at: std::sync::atomic::AtomicI64::new(0),
        expiry_notified: std::sync::atomic::AtomicBool::new(false),
        revoked: AtomicBool::new(false),
        proxy_secrets: BTreeMap::from([(
            "OPENAI_API_KEY".to_string(),
            SecretString::from("sk-openai-proxy".to_string()),
        )]),
        token_hash: hash_lease_token(&token),
    });
    fixture.state.leases.insert(lease.clone());

    let mut config = (*fixture.state.config.load_full()).clone();
    config.clients[0].enabled = false;
    let outcome = fixture.state.reload(config).expect("reload applies");

    assert_eq!(outcome.revoked_leases, 1);
    assert!(lease.is_revoked(), "the live lease must be revoked at once");
    let stored = fixture
        .state
        .leases
        .get(&hash_lease_token(&token))
        .expect("the revoked lease stays until its expiry sweep");
    assert!(stored.is_revoked());
}

#[derive(Clone, Default)]
struct CapturedLogs(Arc<std::sync::Mutex<Vec<u8>>>);

impl CapturedLogs {
    fn snapshot(&self) -> String {
        String::from_utf8(self.0.lock().unwrap().clone()).unwrap_or_default()
    }
}

impl std::io::Write for CapturedLogs {
    fn write(&mut self, buffer: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buffer);
        Ok(buffer.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for CapturedLogs {
    type Writer = CapturedLogs;

    fn make_writer(&'a self) -> Self::Writer {
        self.clone()
    }
}

#[tokio::test]
async fn logs_never_contain_secret_values() {
    let fixture = fixture();
    let logs = CapturedLogs::default();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(logs.clone())
        .with_max_level(tracing::Level::TRACE)
        .with_ansi(false)
        .finish();
    let guard = tracing::subscriber::set_default(subscriber);
    tracing::info!("capture probe");

    let (session_id, init, sk_c) = create_pending(&fixture).await;
    let request = fixture.channel.requests().pop().unwrap();
    fixture
        .state
        .approve(request.approval_ref, 42)
        .await
        .unwrap();
    let (status, body) = call(&fixture, status_request(&fixture, &session_id)).await;
    assert_eq!(status, StatusCode::OK);
    let approved: SessionStatusResponse = serde_json::from_value(body).unwrap();
    let envelope = match approved {
        SessionStatusResponse::Approved { payload, .. } => payload,
        other => panic!("unexpected state: {}", other.state_name()),
    };
    let payload = open_payload(&fixture, &sk_c, &init, &envelope);
    let lease_token = payload.proxies["openai"].lease_token.clone();

    let ack = Request::builder()
        .method("POST")
        .uri(format!("/api/v1/session/{session_id}/ack"))
        .header(header::AUTHORIZATION, format!("Bearer {}", fixture.token))
        .body(Body::empty())
        .unwrap();
    assert_eq!(call(&fixture, ack).await.0, StatusCode::NO_CONTENT);
    drop(guard);

    let text = logs.snapshot();
    assert!(
        text.contains("capture probe"),
        "the capture must be active: {text}"
    );
    for secret in [
        fixture.token.clone(),
        "sk-ant-direct".to_string(),
        "sk-openai-proxy".to_string(),
        lease_token,
    ] {
        assert!(
            !text.contains(&secret),
            "logs must never contain `{secret}`"
        );
    }
}

#[tokio::test]
async fn pending_session_does_not_touch_the_vault() {
    let fixture = fixture();
    let (session_id, _init, _sk_c) = create_pending(&fixture).await;

    let request = fixture.channel.requests().pop().unwrap();
    assert_eq!(request.direct_secret_count, 1);
    assert_eq!(request.proxy_route_count, 1);
    // The approval request type carries identifiers and counts only — there is
    // no field that could hold a secret value.
    assert_eq!(request.client_id, fixture.client_id);

    // Removing the container must not affect a pending session: the vault is
    // decrypted only when the owner approves.
    std::fs::remove_file(&fixture.vault_path).unwrap();
    let (status, body) = call(&fixture, status_request(&fixture, &session_id)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["state"], "pending");
    assert!(body.get("payload").is_none());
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

/// A Telegram outage must degrade, not corrupt: the client is told to retry and
/// the reserved `pending` slot is handed back, so one unreachable chat cannot
/// keep the tenant at `max_pending_sessions` until the TTL sweeper runs.
#[tokio::test]
async fn a_failing_approval_channel_degrades_to_503_and_releases_the_slot() {
    struct BrokenChannel;

    #[async_trait::async_trait]
    impl approval::ApprovalChannel for BrokenChannel {
        async fn request(
            &self,
            _request: approval::ApprovalRequest,
        ) -> Result<approval::ApprovalHandle, approval::ChannelError> {
            Err(approval::ChannelError::RecipientMissing)
        }

        async fn withdraw(
            &self,
            _handle: &approval::ApprovalHandle,
            _reason: approval::WithdrawReason,
        ) -> Result<(), approval::ChannelError> {
            Ok(())
        }

        async fn update(
            &self,
            _handle: &approval::ApprovalHandle,
            _outcome: approval::Outcome,
        ) -> Result<(), approval::ChannelError> {
            Ok(())
        }
    }

    let fixture = fixture_with_approval(Arc::new(BrokenChannel), Arc::new(FakeChannel::default()));
    let (_sk_c, pk_c) = client_key();
    let request = init_request(&fixture, &pk_c, &fixture.token);
    let mut request = request;
    request.extensions_mut().insert(ConnectInfo(PEER));
    let response = fixture.router.clone().oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert!(
        response.headers().contains_key(header::RETRY_AFTER),
        "a degraded approval channel must tell the client when to retry"
    );
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(body["error"]["code"], "approval_channel_unavailable");

    // The slot is free again and no session is left waiting for a human.
    assert_eq!(fixture.state.sessions.pending_count(&fixture.client_id), 0);
    let (_sk_c, pk_c) = client_key();
    let (status, _) = call(&fixture, init_request(&fixture, &pk_c, &fixture.token)).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
}

#[tokio::test]
async fn enrollment_secret_is_single_use() {
    let fixture = fixture();
    let secret = "A".repeat(43);
    let key = hcl_core::base64url::encode(&Sha256::digest(secret.as_bytes()));
    let dir = fixture.state.config_path.parent().unwrap().join("enroll");
    std::fs::create_dir_all(&dir).unwrap();
    let token = "hcl_v1_enroll_test";
    let sealed = seal_vault(
        &MASTER_KEY,
        &fixture.client_id,
        BTreeMap::from([("token".to_string(), token.to_string())]),
        BTreeMap::new(),
        1,
        fresh_salt(),
        fresh_nonce(),
        chrono::Utc::now(),
    )
    .unwrap();
    write_atomic(&dir.join(format!("{key}.vault")), &sealed).unwrap();
    let meta = serde_json::json!({
        "client_id": fixture.client_id.as_str(),
        "label": "test client",
        "expires_at": chrono::Utc::now() + chrono::Duration::minutes(5),
    });
    std::fs::write(
        dir.join(format!("{key}.json")),
        serde_json::to_vec(&meta).unwrap(),
    )
    .unwrap();

    let request = |secret: &str| {
        Request::builder()
            .method("POST")
            .uri("/v2/enroll/join")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                serde_json::json!({ "secret": secret }).to_string(),
            ))
            .unwrap()
    };

    let (status, body) = call(&fixture, request(&secret)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["token"], token);
    assert_eq!(body["client_id"], fixture.client_id.as_str());

    let (status, body) = call(&fixture, request(&secret)).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(body["error"]["code"], "invalid_enrollment");
}

#[tokio::test]
async fn device_login_releases_the_token_after_approval_once() {
    let fixture = fixture();
    let secret = "B".repeat(43);
    let key = hcl_core::base64url::encode(&Sha256::digest(secret.as_bytes()));
    let dir = fixture.state.config_path.parent().unwrap().join("enroll");
    std::fs::create_dir_all(&dir).unwrap();
    let token = "hcl_v1_login_test";
    let sealed = seal_vault(
        &MASTER_KEY,
        &fixture.client_id,
        BTreeMap::from([("token".to_string(), token.to_string())]),
        BTreeMap::new(),
        1,
        fresh_salt(),
        fresh_nonce(),
        chrono::Utc::now(),
    )
    .unwrap();
    write_atomic(&dir.join(format!("{key}.vault")), &sealed).unwrap();
    let meta = serde_json::json!({
        "client_id": fixture.client_id.as_str(),
        "label": "fixture",
        "expires_at": chrono::Utc::now() + chrono::Duration::minutes(5),
    });
    std::fs::write(
        dir.join(format!("{key}.json")),
        serde_json::to_vec(&meta).unwrap(),
    )
    .unwrap();

    let request = Request::builder()
        .method("POST")
        .uri("/v2/enroll/start")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            serde_json::json!({
                "client_id": fixture.client_id.as_str(),
                "hostname": "test-host",
                "platform": "linux",
            })
            .to_string(),
        ))
        .unwrap();
    let (status, body) = call(&fixture, request).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let enrollment_id = body["enrollment_id"].as_str().unwrap().to_string();

    let approval = fixture.channel.requests().pop().expect("approval request");
    let authorization = fixture
        .state
        .authorization(approval.approval_ref)
        .await
        .expect("the login callback must be authorized");
    assert_eq!(authorization.client_id, fixture.client_id);
    let outcome = fixture
        .state
        .approve(approval.approval_ref, 111111111)
        .await
        .unwrap();
    assert_eq!(
        outcome,
        approval::DecisionOutcome::Approved {
            approver: 111111111
        }
    );

    let request = Request::builder()
        .method("GET")
        .uri(format!("/v2/enroll/{enrollment_id}"))
        .body(Body::empty())
        .unwrap();
    let (status, body) = call(&fixture, request).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["status"], "approved");
    assert_eq!(body["token"], token);

    let request = Request::builder()
        .method("GET")
        .uri(format!("/v2/enroll/{enrollment_id}"))
        .body(Body::empty())
        .unwrap();
    let (status, body) = call(&fixture, request).await;
    assert_eq!(status, StatusCode::GONE, "{body}");
    assert_eq!(body["error"]["code"], "enrollment_used");
}

#[tokio::test]
async fn device_login_limits_pending_requests_per_ip() {
    let fixture = fixture();
    let secret = "C".repeat(43);
    let key = hcl_core::base64url::encode(&Sha256::digest(secret.as_bytes()));
    let dir = fixture.state.config_path.parent().unwrap().join("enroll");
    std::fs::create_dir_all(&dir).unwrap();
    let sealed = seal_vault(
        &MASTER_KEY,
        &fixture.client_id,
        BTreeMap::from([("token".to_string(), "hcl_v1_limit".to_string())]),
        BTreeMap::new(),
        1,
        fresh_salt(),
        fresh_nonce(),
        chrono::Utc::now(),
    )
    .unwrap();
    write_atomic(&dir.join(format!("{key}.vault")), &sealed).unwrap();
    let meta = serde_json::json!({
        "client_id": fixture.client_id.as_str(),
        "label": "fixture",
        "expires_at": chrono::Utc::now() + chrono::Duration::minutes(5),
    });
    std::fs::write(
        dir.join(format!("{key}.json")),
        serde_json::to_vec(&meta).unwrap(),
    )
    .unwrap();

    for _ in 0..3 {
        let request = Request::builder()
            .method("POST")
            .uri("/v2/enroll/start")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                serde_json::json!({"client_id": fixture.client_id.as_str()}).to_string(),
            ))
            .unwrap();
        let (status, body) = call(&fixture, request).await;
        assert_eq!(status, StatusCode::OK, "{body}");
    }

    let request = Request::builder()
        .method("POST")
        .uri("/v2/enroll/start")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            serde_json::json!({"client_id": fixture.client_id.as_str()}).to_string(),
        ))
        .unwrap();
    let (status, body) = call(&fixture, request).await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS, "{body}");
    assert_eq!(body["error"]["code"], "rate_limited");
}
