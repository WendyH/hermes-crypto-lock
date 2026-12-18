//! Proxy flow against a local upstream: path/method checks, secret injection,
//! streaming, and revocation.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use axum::body::{Body, Bytes};
use axum::extract::ConnectInfo;
use axum::http::{header, Request, StatusCode};
use axum::response::Response;
use axum::routing::{get, post};
use axum::{Json, Router};
use chrono::Utc;
use futures_util::{stream, StreamExt};
use hcl_config::{
    CatalogModel, ClientProfile, LimitsConfig, ModelCapabilities, ModelCatalog, ServerConfig,
    TelegramRouting, TlsConfig, TlsVersion, UpstreamRoute,
};
use hcl_core::ids::{ApprovalRef, ClientId};
use hcl_core::token::{
    generate_auth_token, generate_lease_token, hash_auth_token, hash_lease_token, TokenHash,
};
use http_body_util::BodyExt;
use secrecy::SecretString;
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tower::ServiceExt;
use url::Url;

use vault_server::lease::LeaseRecord;
use vault_server::state::AppState;

const MASTER_KEY: [u8; 32] = [3u8; 32];
const PEER: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 40_000);

struct Harness {
    _dir: TempDir,
    state: Arc<AppState>,
    router: Router,
    client_id: ClientId,
}

async fn upstream() -> SocketAddr {
    let app = Router::new()
        .route(
            "/v1/echo",
            post(|request: Request<Body>| async move {
                let (parts, body) = request.into_parts();
                let body = axum::body::to_bytes(body, 1024 * 1024).await.unwrap();
                let auth = parts
                    .headers
                    .get(header::AUTHORIZATION)
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("<missing>")
                    .to_string();
                let lease_header = parts.headers.contains_key("x-hcl-lease-token");
                let session = parts
                    .headers
                    .get("x-opencode-session")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("<missing>")
                    .to_string();
                Json(serde_json::json!({
                    "method": parts.method.as_str(),
                    "uri": parts.uri.to_string(),
                    "authorization": auth,
                    "lease_header": lease_header,
                    "session": session,
                    "body": String::from_utf8_lossy(&body),
                }))
            }),
        )
        .route(
            "/v1/stream",
            get(|| async {
                let chunks: Vec<Result<Bytes, std::io::Error>> = (0..10)
                    .map(|i| Ok(Bytes::from(format!("data: {i}\n\n"))))
                    .collect();
                let stream = stream::iter(chunks).then(|chunk| async move {
                    tokio::time::sleep(Duration::from_millis(80)).await;
                    chunk
                });
                Response::builder()
                    .header(header::CONTENT_TYPE, "text/event-stream")
                    .body(Body::from_stream(stream))
                    .unwrap()
            }),
        );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    addr
}

async fn harness() -> Harness {
    harness_with_options(true).await
}

async fn harness_with_options(session_header_fallback: bool) -> Harness {
    harness_with(upstream().await, session_header_fallback, None).await
}

async fn harness_with(
    upstream_addr: SocketAddr,
    session_header_fallback: bool,
    model_catalog: Option<ModelCatalog>,
) -> Harness {
    let dir = TempDir::new().unwrap();
    let client_id = ClientId::parse("hermes-proxy-test").unwrap();
    let token = generate_auth_token();
    let profile = ClientProfile {
        renewal: hcl_config::RenewalMode::OnActivity,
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
                upstream_url: Url::parse(&format!("http://{upstream_addr}")).unwrap(),
                secret_key: "OPENAI_API_KEY".to_string(),
                inject_header: "authorization".to_string(),
                inject_format: "Bearer {secret}".to_string(),
                path_prefix: "/v1/".to_string(),
                allowed_methods: vec!["GET".to_string(), "POST".to_string()],
                models_source: Default::default(),
            },
        )]),
        model_catalog,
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
        session_header_fallback,
        clients: vec![profile],
    };
    // The production client is https-only; the local mock upstream speaks http.
    let upstream_client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    let state = AppState::new(
        config,
        MASTER_KEY,
        upstream_client,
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

fn lease(harness: &Harness, token: &str, peer_ip: IpAddr, secret: &str) -> Arc<LeaseRecord> {
    Arc::new(LeaseRecord {
        client_id: harness.client_id.clone(),
        approval_ref: ApprovalRef::generate(),
        peer_ip,
        bind_to_ip: true,
        expires_at: std::sync::Mutex::new(Utc::now() + chrono::Duration::minutes(10)),
        chain_started_at: chrono::Utc::now(),
        last_notice_at: std::sync::atomic::AtomicI64::new(0),
        expiry_notified: std::sync::atomic::AtomicBool::new(false),
        revoked: AtomicBool::new(false),
        proxy_secrets: BTreeMap::from([(
            "OPENAI_API_KEY".to_string(),
            SecretString::from(secret.to_string()),
        )]),
        token_hash: hash_lease_token(token),
    })
}

async fn call(
    harness: &Harness,
    request: Request<Body>,
) -> (StatusCode, axum::http::HeaderMap, Bytes) {
    let mut request = request;
    request.extensions_mut().insert(ConnectInfo(PEER));
    let response = harness.router.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let headers = response.headers().clone();
    let body = axum::body::to_bytes(response.into_body(), 4 * 1024 * 1024)
        .await
        .unwrap();
    (status, headers, body)
}

#[tokio::test]
async fn injects_the_secret_and_preserves_path_and_query() {
    let harness = harness().await;
    let token = generate_lease_token();
    harness
        .state
        .leases
        .insert(lease(&harness, &token, PEER.ip(), "sk-openai-proxy"));

    let request = Request::builder()
        .method("POST")
        .uri("/proxy/openai/v1/echo?model=gpt-4o")
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(r#"{"input":"hi"}"#))
        .unwrap();
    let (status, _headers, body) = call(&harness, request).await;
    assert_eq!(
        status,
        StatusCode::OK,
        "body: {}",
        String::from_utf8_lossy(&body)
    );
    let echoed: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(echoed["method"], "POST");
    assert_eq!(echoed["uri"], "/v1/echo?model=gpt-4o");
    assert_eq!(echoed["authorization"], "Bearer sk-openai-proxy");
    assert_eq!(echoed["lease_header"], false);
    assert_eq!(echoed["body"], r#"{"input":"hi"}"#);
}

#[tokio::test]
async fn fills_a_missing_opencode_session_before_the_upstream() {
    let harness = harness().await;
    let token = generate_lease_token();
    harness
        .state
        .leases
        .insert(lease(&harness, &token, PEER.ip(), "s"));

    let request = Request::builder()
        .method("POST")
        .uri("/proxy/openai/v1/echo")
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .body(Body::empty())
        .unwrap();
    let (status, _headers, body) = call(&harness, request).await;
    assert_eq!(
        status,
        StatusCode::OK,
        "body: {}",
        String::from_utf8_lossy(&body)
    );
    let echoed: serde_json::Value = serde_json::from_slice(&body).unwrap();
    let session = echoed["session"].as_str().unwrap();
    assert_ne!(session, "<missing>", "server must add the header");
    assert_eq!(session.len(), 36);
}

#[tokio::test]
async fn preserves_the_client_opencode_session_verbatim() {
    let harness = harness().await;
    let token = generate_lease_token();
    harness
        .state
        .leases
        .insert(lease(&harness, &token, PEER.ip(), "s"));

    // Mixed case proves the presence check is case-insensitive; the value must
    // reach the upstream unchanged.
    let request = Request::builder()
        .method("POST")
        .uri("/proxy/openai/v1/echo")
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .header("X-OpenCode-Session", "client-session-42")
        .body(Body::empty())
        .unwrap();
    let (status, _headers, body) = call(&harness, request).await;
    assert_eq!(status, StatusCode::OK);
    let echoed: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(echoed["session"], "client-session-42");
}

#[tokio::test]
async fn generated_opencode_session_is_stable_within_a_lease() {
    let harness = harness().await;
    let token = generate_lease_token();
    harness
        .state
        .leases
        .insert(lease(&harness, &token, PEER.ip(), "s"));

    let first = call(
        &harness,
        Request::builder()
            .method("POST")
            .uri("/proxy/openai/v1/echo")
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    let second = call(
        &harness,
        Request::builder()
            .method("POST")
            .uri("/proxy/openai/v1/echo")
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .body(Body::empty())
            .unwrap(),
    )
    .await;

    assert_eq!(first.0, StatusCode::OK);
    assert_eq!(second.0, StatusCode::OK);
    let first: serde_json::Value = serde_json::from_slice(&first.2).unwrap();
    let second: serde_json::Value = serde_json::from_slice(&second.2).unwrap();
    assert_eq!(first["session"], second["session"]);
}

#[tokio::test]
async fn session_header_fallback_can_be_disabled() {
    let harness = harness_with_options(false).await;
    let token = generate_lease_token();
    harness
        .state
        .leases
        .insert(lease(&harness, &token, PEER.ip(), "s"));

    let request = Request::builder()
        .method("POST")
        .uri("/proxy/openai/v1/echo")
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .body(Body::empty())
        .unwrap();
    let (status, _headers, body) = call(&harness, request).await;
    assert_eq!(status, StatusCode::OK);
    let echoed: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(
        echoed["session"], "<missing>",
        "the opt-out must not synthesize headers"
    );
}

#[tokio::test]
async fn rejects_wrong_ip_expired_lease_and_bad_paths() {
    let harness = harness().await;
    let token = generate_lease_token();
    harness.state.leases.insert(lease(
        &harness,
        &token,
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        "s",
    ));

    let with_token = |uri: &str| {
        Request::builder()
            .method("POST")
            .uri(uri)
            .header("x-hcl-lease-token", &token)
            .body(Body::empty())
            .unwrap()
    };
    let (status, _, body) = call(&harness, with_token("/proxy/openai/v1/echo")).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&body).unwrap()["error"]["code"],
        "lease_ip_mismatch"
    );

    // Correct IP but the route's prefix does not match.
    let fresh = lease(&harness, &token, PEER.ip(), "s");
    harness.state.leases.insert(fresh);
    let (status, _, body) = call(&harness, with_token("/proxy/openai/v2/echo")).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&body).unwrap()["error"]["code"],
        "route_not_allowed"
    );

    let (status, _, _) = call(&harness, with_token("/proxy/openai/v1/../secret")).await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    let (status, _, body) = call(
        &harness,
        Request::builder()
            .method("GET")
            .uri("/proxy/openai/v1/echo")
            .header(header::AUTHORIZATION, "Bearer hcl_lease_unknown")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&body).unwrap()["error"]["code"],
        "lease_expired_or_revoked"
    );
}

#[tokio::test]
async fn revoked_lease_resets_an_open_stream() {
    let harness = harness().await;
    let token = generate_lease_token();
    let lease = lease(&harness, &token, PEER.ip(), "s");
    harness.state.leases.insert(lease.clone());

    let request = Request::builder()
        .method("GET")
        .uri("/proxy/openai/v1/stream")
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .body(Body::empty())
        .unwrap();
    let mut request = request;
    request.extensions_mut().insert(ConnectInfo(PEER));
    let response = harness.router.clone().oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response.headers()[header::CONTENT_TYPE],
        "text/event-stream"
    );

    let revoke_lease = lease.clone();
    let (revoked_tx, revoked_rx) = tokio::sync::oneshot::channel();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(250)).await;
        revoke_lease.revoke();
        let _ = revoked_tx.send(std::time::Instant::now());
    });

    let mut body = response.into_body();
    let mut received = Vec::new();
    let closed_at = loop {
        match tokio::time::timeout(Duration::from_secs(3), body.frame()).await {
            Ok(Some(Ok(frame))) => {
                if let Some(data) = frame.data_ref() {
                    received.extend_from_slice(data);
                }
            }
            Ok(Some(Err(_)) | None) => break std::time::Instant::now(),
            Err(_) => panic!("stream did not close after revocation"),
        }
    };
    let revoked_at = revoked_rx.await.unwrap();
    let visible = closed_at.duration_since(revoked_at);
    assert!(
        visible < Duration::from_secs(1),
        "revocation must close the stream within one second, took {visible:?}"
    );
    let text = String::from_utf8_lossy(&received).to_string();
    assert!(
        text.contains("data: 0"),
        "first chunk should arrive: {text}"
    );
    assert!(!text.contains("data: 9"), "stream must stop early: {text}");
}

#[tokio::test]
async fn unknown_route_is_rejected() {
    let harness = harness().await;
    let token = generate_lease_token();
    harness
        .state
        .leases
        .insert(lease(&harness, &token, PEER.ip(), "s"));
    let (status, _, body) = call(
        &harness,
        Request::builder()
            .method("POST")
            .uri("/proxy/unknown/v1/echo")
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&body).unwrap()["error"]["code"],
        "route_not_allowed"
    );
}

fn catalog_with_limit(max_inspect_bytes: u64) -> ModelCatalog {
    ModelCatalog {
        label: Some("Retry".to_string()),
        default_model: Some("gpt-6-sol".to_string()),
        reject_unknown_models: true,
        max_inspect_bytes,
        models: vec![CatalogModel {
            id: "gpt-6-sol".to_string(),
            route: "openai".to_string(),
            upstream_model: None,
            display_name: None,
            api_mode: None,
            context_length: 128_000,
            max_output_tokens: None,
            capabilities: ModelCapabilities::default(),
            thinking: None,
        }],
    }
}

/// Raw HTTP/1 upstream that drops the first `reset_attempts` connections and
/// then answers every request with `{"ok":true}`.
async fn flaky_upstream(reset_attempts: usize) -> (SocketAddr, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let attempts = Arc::new(AtomicUsize::new(0));
    let counter = attempts.clone();
    tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                break;
            };
            let n = counter.fetch_add(1, Ordering::SeqCst);
            if n < reset_attempts {
                drop(socket);
                continue;
            }
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let mut seen = Vec::new();
                loop {
                    match socket.read(&mut buf).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => {
                            seen.extend_from_slice(&buf[..n]);
                            if seen.windows(4).any(|w| w == b"\r\n\r\n") {
                                break;
                            }
                        }
                    }
                }
                let body = br#"{"ok":true}"#;
                let head = format!(
                    "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
                    body.len()
                );
                let _ = socket.write_all(head.as_bytes()).await;
                let _ = socket.write_all(body).await;
                let _ = socket.shutdown().await;
            });
        }
    });
    (addr, attempts)
}

#[tokio::test]
async fn retries_a_replayable_body_once_after_a_connection_failure() {
    let (addr, attempts) = flaky_upstream(1).await;
    let harness = harness_with(addr, true, Some(catalog_with_limit(64 * 1024))).await;
    let token = generate_lease_token();
    harness
        .state
        .leases
        .insert(lease(&harness, &token, PEER.ip(), "s"));

    let request = Request::builder()
        .method("POST")
        .uri("/proxy/openai/v1/echo")
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            r#"{"model":"gpt-6-sol","messages":[{"role":"user","content":"hi"}]}"#,
        ))
        .unwrap();
    let (status, _, body) = call(&harness, request).await;
    assert_eq!(
        status,
        StatusCode::OK,
        "body: {}",
        String::from_utf8_lossy(&body)
    );
    assert_eq!(
        attempts.load(Ordering::SeqCst),
        2,
        "one dropped connection plus one successful retry"
    );
}

#[tokio::test]
async fn gives_up_after_one_retry() {
    let (addr, attempts) = flaky_upstream(2).await;
    let harness = harness_with(addr, true, Some(catalog_with_limit(64 * 1024))).await;
    let token = generate_lease_token();
    harness
        .state
        .leases
        .insert(lease(&harness, &token, PEER.ip(), "s"));

    let request = Request::builder()
        .method("POST")
        .uri("/proxy/openai/v1/echo")
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(r#"{"model":"gpt-6-sol","messages":[]}"#))
        .unwrap();
    let (status, _, body) = call(&harness, request).await;
    assert_eq!(status, StatusCode::BAD_GATEWAY);
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&body).unwrap()["error"]["code"],
        "upstream_unavailable"
    );
    assert_eq!(attempts.load(Ordering::SeqCst), 2, "at most one retry");
}

#[tokio::test]
async fn does_not_replay_a_streamed_body() {
    let (addr, attempts) = flaky_upstream(1).await;
    // A body above max_inspect_bytes is forwarded as a stream and cannot be replayed.
    let harness = harness_with(addr, true, Some(catalog_with_limit(8))).await;
    let token = generate_lease_token();
    harness
        .state
        .leases
        .insert(lease(&harness, &token, PEER.ip(), "s"));

    let request = Request::builder()
        .method("POST")
        .uri("/proxy/openai/v1/echo")
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(r#"{"model":"gpt-6-sol","messages":[]}"#))
        .unwrap();
    let (status, _, _body) = call(&harness, request).await;
    assert_eq!(status, StatusCode::BAD_GATEWAY);
    assert_eq!(
        attempts.load(Ordering::SeqCst),
        1,
        "streamed body tried once"
    );
}
