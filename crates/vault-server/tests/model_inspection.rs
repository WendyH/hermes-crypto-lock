//! Phase 3: `model` validation on the proxy path.
//!
//! A route the catalog governs (`reject_unknown_models: true`) rejects a body
//! that names an unknown model, maps `model` to `upstream_model` when the
//! catalog asks for another id, and fails open on a body it cannot judge. A
//! route the catalog does not govern behaves exactly as before.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::AtomicBool;
use std::sync::Arc;
use std::time::Duration;

use axum::body::{Body, Bytes};
use axum::extract::ConnectInfo;
use axum::http::{header, Request, StatusCode};
use axum::response::Response;
use axum::routing::post;
use axum::Router;
use chrono::Utc;
use futures_util::{stream, StreamExt};
use hcl_config::{
    CatalogModel, ClientProfile, LimitsConfig, ModelApiMode, ModelCapabilities, ModelCatalog,
    ModelsSource, ServerConfig, TelegramRouting, ThinkingSpec, TlsConfig, TlsVersion,
    UpstreamRoute,
};
use hcl_core::ids::{ApprovalRef, ClientId};
use hcl_core::token::{generate_lease_token, hash_lease_token};
use secrecy::SecretString;
use serde_json::{json, Value};
use tempfile::TempDir;
use tokio::net::TcpListener;
use tower::ServiceExt;
use url::Url;

use vault_server::lease::LeaseRecord;
use vault_server::state::AppState;

const MASTER_KEY: [u8; 32] = [31u8; 32];
const PEER: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 45_000);
const SECRET: &str = "sk-inspection-secret";
/// Small enough to keep the oversized case cheap, big enough for these bodies.
const INSPECT_BYTES: u64 = 4096;

/// Upstream that echoes the request body back verbatim, plus an SSE endpoint.
async fn upstream() -> SocketAddr {
    let app = Router::new()
        .route(
            "/v1/echo",
            post(|request: Request<Body>| async move {
                let (parts, body) = request.into_parts();
                let body = axum::body::to_bytes(body, 8 * 1024 * 1024).await.unwrap();
                let auth = parts
                    .headers
                    .get(header::AUTHORIZATION)
                    .and_then(|value| value.to_str().ok())
                    .unwrap_or("<missing>")
                    .to_string();
                // Echo the exact bytes and the injected credential separately.
                Response::builder()
                    .header(header::CONTENT_TYPE, "application/json")
                    .header("x-upstream-auth", auth)
                    .body(Body::from(body))
                    .unwrap()
            }),
        )
        .route(
            "/v1/stream",
            post(|_request: Request<Body>| async move {
                let chunks: Vec<Result<Bytes, std::io::Error>> = (0..10)
                    .map(|index| Ok(Bytes::from(format!("data: {index}\n\n"))))
                    .collect();
                let stream = stream::iter(chunks).then(|chunk| async move {
                    tokio::time::sleep(Duration::from_millis(20)).await;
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

fn route(upstream: SocketAddr) -> UpstreamRoute {
    UpstreamRoute {
        upstream_url: Url::parse(&format!("http://{upstream}")).unwrap(),
        secret_key: "OPENAI_API_KEY".to_string(),
        inject_header: "authorization".to_string(),
        inject_format: "Bearer {secret}".to_string(),
        path_prefix: "/v1/".to_string(),
        allowed_methods: vec!["GET".to_string(), "POST".to_string()],
        models_source: ModelsSource::Upstream,
    }
}

fn model(id: &str, upstream_model: Option<&str>) -> CatalogModel {
    CatalogModel {
        id: id.to_string(),
        route: "openai".to_string(),
        upstream_model: upstream_model.map(str::to_string),
        display_name: None,
        api_mode: Some(ModelApiMode::ChatCompletions),
        context_length: 128_000,
        max_output_tokens: None,
        capabilities: ModelCapabilities::default(),
        thinking: Some(ThinkingSpec {
            supported: vec!["low".to_string(), "medium".to_string(), "high".to_string()],
            default: Some("medium".to_string()),
            wire: hcl_config::ThinkingWire::ReasoningEffort,
        }),
    }
}

fn catalog(reject: bool) -> ModelCatalog {
    ModelCatalog {
        label: Some("HCL".to_string()),
        default_model: Some("gpt-6-sol".to_string()),
        reject_unknown_models: reject,
        max_inspect_bytes: INSPECT_BYTES,
        models: vec![
            model("gpt-6-sol", None),
            model("claude-opus-4.6", Some("claude-opus-4-6")),
        ],
    }
}

fn profile(
    client_id: ClientId,
    dir: &TempDir,
    vault_name: &str,
    upstream: SocketAddr,
    catalog: Option<ModelCatalog>,
) -> ClientProfile {
    ClientProfile {
        client_id,
        description: None,
        auth_token_hash: format!("blake3${}", "0".repeat(64)),
        vault_file_path: dir.path().join(vault_name),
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
        proxy_routes: BTreeMap::from([("openai".to_string(), route(upstream))]),
        model_catalog: catalog,
        enabled: true,
    }
}

struct Harness {
    _dir: TempDir,
    state: Arc<AppState>,
    router: Router,
    /// `reject_unknown_models: true`.
    strict: ClientId,
    /// `reject_unknown_models: false`.
    lenient: ClientId,
    /// No catalog at all, i.e. a pre-catalog (v1) profile in a v2 file.
    blind: ClientId,
}

async fn harness() -> Harness {
    let upstream = upstream().await;
    let dir = TempDir::new().unwrap();
    let strict = ClientId::parse("hermes-inspect-strict").unwrap();
    let lenient = ClientId::parse("hermes-inspect-lenient").unwrap();
    let blind = ClientId::parse("hermes-inspect-blind").unwrap();
    let config = ServerConfig {
        version: 2,
        public_base_url: Url::parse("https://vault.example.com:8443").unwrap(),
        bind: "127.0.0.1:0".parse().unwrap(),
        metrics_bind: None,
        tls: TlsConfig {
            cert_path: PathBuf::from("c"),
            key_path: PathBuf::from("k"),
            min_protocol: TlsVersion::Tls13,
        },
        telegram_shared_bot_token: Some(SecretString::from("123:ABC".to_string())),
        limits: LimitsConfig::default(),
        clients: vec![
            profile(
                strict.clone(),
                &dir,
                "strict.vault",
                upstream,
                Some(catalog(true)),
            ),
            profile(
                lenient.clone(),
                &dir,
                "lenient.vault",
                upstream,
                Some(catalog(false)),
            ),
            profile(blind.clone(), &dir, "blind.vault", upstream, None),
        ],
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
        strict,
        lenient,
        blind,
    }
}

fn issue(harness: &Harness, client_id: &ClientId) -> String {
    let token = generate_lease_token();
    harness.state.leases.insert(Arc::new(LeaseRecord {
        client_id: client_id.clone(),
        approval_ref: ApprovalRef::generate(),
        peer_ip: PEER.ip(),
        bind_to_ip: true,
        expires_at: Utc::now() + chrono::Duration::minutes(10),
        revoked: AtomicBool::new(false),
        proxy_secrets: BTreeMap::from([(
            "OPENAI_API_KEY".to_string(),
            SecretString::from(SECRET.to_string()),
        )]),
        token_hash: hash_lease_token(&token),
    }));
    token
}

fn post_json(token: &str, path: &str, body: String) -> Request<Body> {
    Request::builder()
        .method("POST")
        .uri(format!("/proxy/openai{path}"))
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(body))
        .unwrap()
}

async fn call(harness: &Harness, request: Request<Body>) -> (StatusCode, Vec<u8>) {
    let mut request = request;
    request.extensions_mut().insert(ConnectInfo(PEER));
    let response = harness.router.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let body = axum::body::to_bytes(response.into_body(), 16 * 1024 * 1024)
        .await
        .unwrap()
        .to_vec();
    (status, body)
}

#[tokio::test]
async fn model_in_catalog_passes() {
    let harness = harness().await;
    let token = issue(&harness, &harness.strict);
    // Formatting, key order and unknown fields are the client's business.
    let body = "{ \"messages\" : [ {\"role\":\"user\",\"content\":\"hi\"} ],\n  \"model\":\"gpt-6-sol\",  \"meta\":{\"a\":1} }\n";
    let (status, echoed) = call(&harness, post_json(&token, "/v1/echo", body.to_string())).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        echoed,
        body.as_bytes(),
        "the upstream must see the request body byte for byte"
    );
}

#[tokio::test]
async fn model_not_in_catalog_rejects() {
    let harness = harness().await;
    let token = issue(&harness, &harness.strict);
    let (status, body) = call(
        &harness,
        post_json(
            &token,
            "/v1/echo",
            r#"{"model":"gpt-9-imaginary","messages":[]}"#.to_string(),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let error: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(error["error"]["code"], "model_not_in_catalog");
    // The message names the model, never a secret.
    assert!(error["error"]["message"]
        .as_str()
        .unwrap()
        .contains("gpt-9-imaginary"));
    assert!(!String::from_utf8_lossy(&body).contains(SECRET));
}

#[tokio::test]
async fn oversized_body_fails_open() {
    let harness = harness().await;
    let token = issue(&harness, &harness.strict);
    // Valid JSON with an unknown model, but larger than the budget: the proxy
    // must not judge what it did not fully read.
    let padding = "x".repeat(INSPECT_BYTES as usize + 1024);
    let body = format!(r#"{{"model":"gpt-9-imaginary","messages":["{padding}"]}}"#);
    let (status, echoed) = call(&harness, post_json(&token, "/v1/echo", body.clone())).await;
    assert_eq!(status, StatusCode::OK, "oversized bodies are fail-open");
    assert_eq!(echoed, body.as_bytes());
    let metrics = harness.state.metrics.render();
    assert!(
        metrics.contains("hcl_catalog_validation_skipped_total{reason=\"oversized\"} 1"),
        "{metrics}"
    );
    assert!(metrics.contains("hcl_model_not_in_catalog_total 0"));
}

#[tokio::test]
async fn upstream_model_rewrite() {
    let harness = harness().await;
    let token = issue(&harness, &harness.strict);
    // The catalog id is stable for the human; the upstream spells it differently.
    let body = r#"{"messages":[{"role":"user","content":"hi"}],"model":"claude-opus-4.6","temperature":0}"#;
    let (status, echoed) = call(&harness, post_json(&token, "/v1/echo", body.to_string())).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        String::from_utf8(echoed).unwrap(),
        r#"{"messages":[{"role":"user","content":"hi"}],"model":"claude-opus-4-6","temperature":0}"#,
        "only the model bytes change"
    );
    let metrics = harness.state.metrics.render();
    assert!(metrics.contains("hcl_model_rewritten_total 1"), "{metrics}");
    assert!(metrics.contains("hcl_model_not_in_catalog_total 0"));
}

#[tokio::test]
async fn blind_route_unchanged() {
    let harness = harness().await;
    // `reject_unknown_models: false` and a profile without a catalog must both
    // keep today's blind behaviour: the same unknown model reaches the upstream.
    let body = r#"{"model":"gpt-9-imaginary","messages":[]}"#;
    for client in [&harness.lenient, &harness.blind] {
        let token = issue(&harness, client);
        let (status, echoed) =
            call(&harness, post_json(&token, "/v1/echo", body.to_string())).await;
        assert_eq!(status, StatusCode::OK, "no new 4xx on a blind route");
        assert_eq!(echoed, body.as_bytes());
    }
    // Not even a skipped-inspection counter moves: nothing was attempted.
    let metrics = harness.state.metrics.render();
    assert!(
        metrics.contains("hcl_model_not_in_catalog_total 0"),
        "{metrics}"
    );
    assert!(
        metrics.contains("hcl_catalog_validation_skipped_total{reason=\"method\"} 0"),
        "{metrics}"
    );
}

#[tokio::test]
async fn sse_stream_passes_through() {
    let harness = harness().await;
    let token = issue(&harness, &harness.strict);
    // A governed route with a valid model: the request is inspected, and the
    // streamed answer must still arrive complete.
    let request = post_json(
        &token,
        "/v1/stream",
        r#"{"model":"gpt-6-sol","stream":true,"messages":[]}"#.to_string(),
    );
    let mut request = request;
    request.extensions_mut().insert(ConnectInfo(PEER));
    let response = harness.router.clone().oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response.headers()[header::CONTENT_TYPE],
        "text/event-stream"
    );
    let body = axum::body::to_bytes(response.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let text = String::from_utf8_lossy(&body).to_string();
    for index in 0..10 {
        assert!(
            text.contains(&format!("data: {index}")),
            "chunk {index} is missing from the stream: {text}"
        );
    }
    assert!(
        text.ends_with("data: 9\n\n"),
        "the stream ends with its last chunk"
    );
}

#[tokio::test]
async fn metrics_are_exposed_on_the_metrics_endpoint() {
    let harness = harness().await;
    let token = issue(&harness, &harness.strict);
    // One rejection and one pass, so the counters are non-trivial.
    let _ = call(
        &harness,
        post_json(&token, "/v1/echo", r#"{"model":"nope"}"#.to_string()),
    )
    .await;
    let _ = call(
        &harness,
        post_json(&token, "/v1/echo", r#"{"model":"gpt-6-sol"}"#.to_string()),
    )
    .await;

    // Serve the real /metrics listener on a loopback port and read it over HTTP.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let app = vault_server::metrics::router(harness.state.clone());
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    let body = reqwest::Client::new()
        .get(format!("http://{addr}/metrics"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(body.contains("hcl_model_not_in_catalog_total 1"), "{body}");
    assert!(body.contains("hcl_model_rewritten_total 0"), "{body}");
    assert!(
        body.contains("hcl_catalog_validation_skipped_total{reason=\"content_type\"}"),
        "{body}"
    );
    assert!(body.contains("hcl_model_catalog_served_total"), "{body}");
}

#[tokio::test]
async fn a_non_json_body_is_forwarded_uninspected() {
    let harness = harness().await;
    let token = issue(&harness, &harness.strict);
    let body = "--boundary\r\nContent-Disposition: form-data\r\n\r\n{\"model\":\"nope\"}\r\n--boundary--\r\n";
    let request = Request::builder()
        .method("POST")
        .uri("/proxy/openai/v1/echo")
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .header(
            header::CONTENT_TYPE,
            "multipart/form-data; boundary=boundary",
        )
        .body(Body::from(body))
        .unwrap();
    let (status, echoed) = call(&harness, request).await;
    assert_eq!(status, StatusCode::OK, "multipart is fail-open");
    assert_eq!(echoed, body.as_bytes());
    let metrics = harness.state.metrics.render();
    assert!(
        metrics.contains("hcl_catalog_validation_skipped_total{reason=\"content_type\"} 1"),
        "{metrics}"
    );
}

#[tokio::test]
async fn a_body_without_a_model_field_is_forwarded() {
    let harness = harness().await;
    let token = issue(&harness, &harness.strict);
    let body = json!({"messages": [], "temperature": 0}).to_string();
    let (status, echoed) = call(&harness, post_json(&token, "/v1/echo", body.clone())).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(echoed, body.as_bytes());
    let metrics = harness.state.metrics.render();
    assert!(
        metrics.contains("hcl_catalog_validation_skipped_total{reason=\"no_model\"} 1"),
        "{metrics}"
    );
}
