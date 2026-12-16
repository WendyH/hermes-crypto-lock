//! Model catalog surfaces: `GET /api/v1/models` (lease-authenticated metadata),
//! the locally answered `<path_prefix>models` on a `catalog|merge` route, and
//! the optional `model` check on the proxy path.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::AtomicBool;
use std::sync::Arc;

use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{header, Request, StatusCode};
use axum::response::Response;
use axum::routing::{any, get};
use axum::{Json, Router};
use chrono::Utc;
use hcl_config::{
    CatalogModel, ClientProfile, LimitsConfig, ModelApiMode, ModelCapabilities, ModelCatalog,
    ModelsSource, ServerConfig, TelegramRouting, ThinkingSpec, ThinkingWire, TlsConfig, TlsVersion,
    UpstreamRoute,
};
use hcl_core::ids::{ApprovalRef, ClientId};
use hcl_core::token::{
    generate_auth_token, generate_lease_token, hash_auth_token, hash_lease_token,
};
use hcl_core::wire::ErrorCode;
use secrecy::SecretString;
use serde_json::Value;
use tempfile::TempDir;
use tokio::net::TcpListener;
use tower::ServiceExt;
use url::Url;

use vault_server::lease::LeaseRecord;
use vault_server::state::AppState;

const MASTER_KEY: [u8; 32] = [9u8; 32];
const PEER: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 41_000);

struct Harness {
    _dir: TempDir,
    state: Arc<AppState>,
    router: Router,
    client_id: ClientId,
    /// Requests the mock upstream actually received.
    upstream_hits: Arc<std::sync::atomic::AtomicU64>,
}

fn model(id: &str, route: &str) -> CatalogModel {
    CatalogModel {
        id: id.to_string(),
        route: route.to_string(),
        upstream_model: None,
        display_name: None,
        api_mode: None,
        context_length: 128_000,
        max_output_tokens: None,
        capabilities: ModelCapabilities::default(),
        thinking: None,
    }
}

fn catalog() -> ModelCatalog {
    ModelCatalog {
        label: Some("Work".to_string()),
        default_model: Some("gpt-6-sol".to_string()),
        reject_unknown_models: true,
        max_inspect_bytes: 64 * 1024,
        models: vec![
            CatalogModel {
                id: "claude-opus-4.6".to_string(),
                route: "anthropic".to_string(),
                upstream_model: Some("claude-opus-4-6".to_string()),
                display_name: Some("Claude Opus 4.6".to_string()),
                api_mode: Some(ModelApiMode::ChatCompletions),
                context_length: 200_000,
                max_output_tokens: Some(32_000),
                capabilities: ModelCapabilities {
                    vision: true,
                    tools: true,
                    reasoning: None,
                },
                thinking: Some(ThinkingSpec {
                    supported: vec!["none".to_string(), "medium".to_string()],
                    default: Some("medium".to_string()),
                    wire: ThinkingWire::ExtraBodyReasoning,
                }),
            },
            model("gpt-6-sol", "openai"),
        ],
    }
}

/// Echoes the request back so the test can see the bytes that reached upstream.
async fn upstream(upstream_hits: Arc<std::sync::atomic::AtomicU64>) -> SocketAddr {
    let echo_hits = upstream_hits.clone();
    let app = Router::new()
        .route(
            "/v1/echo",
            any(move |request: Request<Body>| {
                let hits = echo_hits.clone();
                async move {
                    hits.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    let (parts, body) = request.into_parts();
                    let body = axum::body::to_bytes(body, 1024 * 1024).await.unwrap();
                    Json(serde_json::json!({
                        "method": parts.method.as_str(),
                        "uri": parts.uri.to_string(),
                        "body": String::from_utf8_lossy(&body),
                    }))
                }
            }),
        )
        .route(
            "/v1/models",
            get(move || {
                let hits = upstream_hits.clone();
                async move {
                    hits.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    Json(serde_json::json!({
                    "object": "list",
                        "data": [
                            {"id": "gpt-6-sol"},
                            {"id": "gpt-6-extra"},
                        ],
                    }))
                }
            }),
        );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    addr
}

fn route(upstream_addr: SocketAddr, models_source: ModelsSource) -> UpstreamRoute {
    UpstreamRoute {
        upstream_url: Url::parse(&format!("http://{upstream_addr}/")).unwrap(),
        secret_key: "OPENAI_API_KEY".to_string(),
        inject_header: "authorization".to_string(),
        inject_format: "Bearer {secret}".to_string(),
        path_prefix: "/v1/".to_string(),
        allowed_methods: vec!["GET".to_string(), "POST".to_string()],
        models_source,
    }
}

async fn harness(models_source: ModelsSource) -> Harness {
    harness_with(Some(catalog()), models_source).await
}

async fn harness_with(catalog: Option<ModelCatalog>, models_source: ModelsSource) -> Harness {
    let upstream_hits = Arc::new(std::sync::atomic::AtomicU64::new(0));
    let upstream_addr = upstream(upstream_hits.clone()).await;
    let dir = TempDir::new().unwrap();
    let client_id = ClientId::parse("hermes-catalog-test").unwrap();
    let token = generate_auth_token();
    let profile = ClientProfile {
        renewal: hcl_config::RenewalMode::OnActivity,
        chain_ttl_seconds: 604_800,
        renewal_notice_seconds: 86_400,
        approval_reminder_seconds: 600,
        client_id: client_id.clone(),
        description: None,
        auth_token_hash: hcl_core::token::TokenHash::from_bytes(hash_auth_token(&token)).format(),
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
        proxy_routes: BTreeMap::from([
            ("openai".to_string(), route(upstream_addr, models_source)),
            (
                "anthropic".to_string(),
                UpstreamRoute {
                    upstream_url: Url::parse(&format!("http://{upstream_addr}/")).unwrap(),
                    secret_key: "ANTHROPIC_API_KEY".to_string(),
                    inject_header: "x-api-key".to_string(),
                    inject_format: "{secret}".to_string(),
                    path_prefix: "/v1/".to_string(),
                    allowed_methods: vec!["GET".to_string(), "POST".to_string()],
                    models_source: ModelsSource::Catalog,
                },
            ),
        ]),
        model_catalog: catalog,
        enabled: true,
    };
    let config = ServerConfig {
        message_language: hcl_core::wire::MessageLanguage::En,
        version: 2,
        public_base_url: Url::parse("https://vault.example.com:8443").unwrap(),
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
        upstream_hits,
    }
}

fn lease(harness: &Harness, token: &str, peer_ip: IpAddr) -> Arc<LeaseRecord> {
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
        proxy_secrets: BTreeMap::from([
            (
                "OPENAI_API_KEY".to_string(),
                SecretString::from("sk-openai".to_string()),
            ),
            (
                "ANTHROPIC_API_KEY".to_string(),
                SecretString::from("sk-anthropic".to_string()),
            ),
        ]),
        token_hash: hash_lease_token(token),
    })
}

async fn call(harness: &Harness, request: Request<Body>) -> (StatusCode, Response) {
    let mut request = request;
    request.extensions_mut().insert(ConnectInfo(PEER));
    let response = harness.router.clone().oneshot(request).await.unwrap();
    (response.status(), response)
}

async fn body_of(response: Response) -> (axum::http::HeaderMap, Value) {
    let headers = response.headers().clone();
    let body = axum::body::to_bytes(response.into_body(), 4 * 1024 * 1024)
        .await
        .unwrap();
    (headers, serde_json::from_slice(&body).unwrap())
}

fn models_request(token: &str) -> Request<Body> {
    Request::builder()
        .method("GET")
        .uri("/api/v1/models")
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .body(Body::empty())
        .unwrap()
}

#[tokio::test]
async fn api_models_requires_a_live_lease() {
    let harness = harness(ModelsSource::Catalog).await;
    let (status, response) = call(&harness, models_request("hcl_lease_unknown")).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (_, body) = body_of(response).await;
    assert_eq!(body["error"]["code"], "lease_expired_or_revoked");

    // A lease bound elsewhere is refused even with the right token.
    let token = generate_lease_token();
    harness.state.leases.insert(lease(
        &harness,
        &token,
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
    ));
    let (status, response) = call(&harness, models_request(&token)).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (_, body) = body_of(response).await;
    assert_eq!(body["error"]["code"], "lease_ip_mismatch");
}

#[tokio::test]
async fn api_models_renders_the_catalog_document() {
    let harness = harness(ModelsSource::Catalog).await;
    let token = generate_lease_token();
    harness
        .state
        .leases
        .insert(lease(&harness, &token, PEER.ip()));

    let (status, response) = call(&harness, models_request(&token)).await;
    assert_eq!(status, StatusCode::OK);
    let (headers, document) = body_of(response).await;
    assert_eq!(headers[header::CACHE_CONTROL], "no-store");

    assert_eq!(document["version"], 1);
    assert_eq!(document["label"], "Work");
    assert_eq!(document["default_model"], "gpt-6-sol");
    assert_eq!(document["reject_unknown_models"], true);

    let routes = document["routes"].as_array().unwrap();
    assert_eq!(routes.len(), 2);
    let openai = routes
        .iter()
        .find(|route| route["name"] == "openai")
        .unwrap();
    assert_eq!(
        openai["base_url"],
        "https://vault.example.com:8443/proxy/openai/v1"
    );
    assert_eq!(openai["path_prefix"], "/v1/");
    assert_eq!(openai["models_source"], "catalog");

    let models = document["models"].as_array().unwrap();
    assert_eq!(models.len(), 2);
    let claude = models
        .iter()
        .find(|model| model["id"] == "claude-opus-4.6")
        .unwrap();
    assert_eq!(claude["route"], "anthropic");
    assert_eq!(claude["upstream_model"], "claude-opus-4-6");
    assert_eq!(claude["display_name"], "Claude Opus 4.6");
    assert_eq!(claude["api_mode"], "chat_completions");
    assert_eq!(claude["context_length"], 200_000);
    assert_eq!(claude["max_output_tokens"], 32_000);
    assert_eq!(claude["capabilities"]["vision"], true);
    assert_eq!(claude["capabilities"]["tools"], true);
    assert_eq!(claude["capabilities"]["reasoning"], true);
    assert_eq!(claude["thinking"]["default"], "medium");
    assert_eq!(claude["thinking"]["wire"], "extra_body.reasoning");

    // Metadata only: no secret value (and no secret key name) is rendered.
    let rendered = document.to_string();
    assert!(!rendered.contains("sk-openai"), "{rendered}");
    assert!(!rendered.contains("sk-anthropic"), "{rendered}");
    assert!(!rendered.contains("OPENAI_API_KEY"), "{rendered}");
}

#[tokio::test]
async fn api_models_is_served_for_a_lease_without_a_catalog() {
    // A client that has not declared a catalog still gets a valid answer: the
    // host must be able to tell "no models yet" from "no answer".
    let harness = harness_with(None, ModelsSource::Upstream).await;
    let token = generate_lease_token();
    harness
        .state
        .leases
        .insert(lease(&harness, &token, PEER.ip()));

    let (status, response) = call(&harness, models_request(&token)).await;
    assert_eq!(status, StatusCode::OK);
    let (_, document) = body_of(response).await;
    assert_eq!(document["label"], "HCL");
    assert_eq!(document["default_model"], Value::Null);
    assert_eq!(document["reject_unknown_models"], false);
    assert_eq!(document["models"].as_array().unwrap().len(), 0);
    assert_eq!(document["routes"].as_array().unwrap().len(), 2);
}

#[tokio::test]
async fn a_catalog_route_answers_models_locally() {
    let harness = harness(ModelsSource::Catalog).await;
    let token = generate_lease_token();
    harness
        .state
        .leases
        .insert(lease(&harness, &token, PEER.ip()));

    let request = Request::builder()
        .method("GET")
        .uri("/proxy/anthropic/v1/models")
        .header("x-hcl-lease-token", &token)
        .body(Body::empty())
        .unwrap();
    let (status, response) = call(&harness, request).await;
    assert_eq!(status, StatusCode::OK);
    let (headers, body) = body_of(response).await;
    assert_eq!(headers[header::CACHE_CONTROL], "no-store");
    assert_eq!(body["object"], "list");
    let data = body["data"].as_array().unwrap();
    assert_eq!(data.len(), 1, "{body}");
    assert_eq!(data[0]["id"], "claude-opus-4.6");
    assert_eq!(data[0]["owned_by"], "hcl");
    assert_eq!(data[0]["context_length"], 200_000);
    assert_eq!(
        harness
            .upstream_hits
            .load(std::sync::atomic::Ordering::Relaxed),
        0,
        "a catalog route must not call the upstream"
    );
}

#[tokio::test]
async fn a_merge_route_appends_upstream_ids() {
    let harness = harness(ModelsSource::Merge).await;
    let token = generate_lease_token();
    harness
        .state
        .leases
        .insert(lease(&harness, &token, PEER.ip()));

    let request = Request::builder()
        .method("GET")
        .uri("/proxy/openai/v1/models")
        .header("x-hcl-lease-token", &token)
        .body(Body::empty())
        .unwrap();
    let (status, response) = call(&harness, request).await;
    assert_eq!(status, StatusCode::OK);
    let (_, body) = body_of(response).await;
    let ids: Vec<&str> = body["data"]
        .as_array()
        .unwrap()
        .iter()
        .map(|row| row["id"].as_str().unwrap())
        .collect();
    assert_eq!(ids, vec!["gpt-6-sol", "gpt-6-extra"]);
    assert_eq!(
        harness
            .upstream_hits
            .load(std::sync::atomic::Ordering::Relaxed),
        1,
        "merge asks the upstream exactly once"
    );
}

#[tokio::test]
async fn an_upstream_route_keeps_passing_models_through() {
    let harness = harness(ModelsSource::Upstream).await;
    let token = generate_lease_token();
    harness
        .state
        .leases
        .insert(lease(&harness, &token, PEER.ip()));

    let request = Request::builder()
        .method("GET")
        .uri("/proxy/openai/v1/models")
        .header("x-hcl-lease-token", &token)
        .body(Body::empty())
        .unwrap();
    let (status, response) = call(&harness, request).await;
    assert_eq!(status, StatusCode::OK);
    let (_, body) = body_of(response).await;
    // The upstream document, untouched: no `owned_by: hcl` rows.
    let data = body["data"].as_array().unwrap();
    assert_eq!(data.len(), 2);
    assert!(data.iter().all(|row| row.get("owned_by").is_none()));
    assert_eq!(
        harness
            .upstream_hits
            .load(std::sync::atomic::Ordering::Relaxed),
        1
    );
}

#[tokio::test]
async fn a_documented_client_path_reaches_the_upstream() {
    let harness = harness(ModelsSource::Catalog).await;
    let token = generate_lease_token();
    harness
        .state
        .leases
        .insert(lease(&harness, &token, PEER.ip()));

    // The regression 1.2.4 fixed: `/v1/chat/completions` must match `/v1/`.
    let request = Request::builder()
        .method("POST")
        .uri("/proxy/openai/v1/echo")
        .header("x-hcl-lease-token", &token)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(r#"{"model":"gpt-6-sol","input":"hi"}"#))
        .unwrap();
    let (status, response) = call(&harness, request).await;
    assert_eq!(status, StatusCode::OK, "the documented path must proxy");
    let (_, body) = body_of(response).await;
    assert_eq!(body["uri"], "/v1/echo");
}

#[tokio::test]
async fn an_unknown_model_is_rejected_and_a_mapped_one_is_rewritten() {
    let harness = harness(ModelsSource::Catalog).await;
    let token = generate_lease_token();
    harness
        .state
        .leases
        .insert(lease(&harness, &token, PEER.ip()));

    let unknown = Request::builder()
        .method("POST")
        .uri("/proxy/anthropic/v1/echo")
        .header("x-hcl-lease-token", &token)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(r#"{"model":"not-in-the-catalog","input":"hi"}"#))
        .unwrap();
    let (status, response) = call(&harness, unknown).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (_, body) = body_of(response).await;
    assert_eq!(body["error"]["code"], ErrorCode::ModelNotInCatalog.as_str());
    assert_eq!(
        harness
            .upstream_hits
            .load(std::sync::atomic::Ordering::Relaxed),
        0,
        "a rejected request never reaches the upstream"
    );

    let mapped = Request::builder()
        .method("POST")
        .uri("/proxy/anthropic/v1/echo")
        .header("x-hcl-lease-token", &token)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            r#"{"model":"claude-opus-4.6","input":"hi","temperature":0.2}"#,
        ))
        .unwrap();
    let (status, response) = call(&harness, mapped).await;
    assert_eq!(status, StatusCode::OK);
    let (_, body) = body_of(response).await;
    let forwarded: Value = serde_json::from_str(body["body"].as_str().unwrap()).unwrap();
    assert_eq!(forwarded["model"], "claude-opus-4-6");
    assert_eq!(forwarded["input"], "hi");
    assert_eq!(forwarded["temperature"], 0.2);
}

#[tokio::test]
async fn inspection_fails_open_on_a_body_without_a_model_field() {
    let harness = harness(ModelsSource::Catalog).await;
    let token = generate_lease_token();
    harness
        .state
        .leases
        .insert(lease(&harness, &token, PEER.ip()));

    let request = Request::builder()
        .method("POST")
        .uri("/proxy/anthropic/v1/echo")
        .header("x-hcl-lease-token", &token)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(r#"{"input":"no model here"}"#))
        .unwrap();
    let (status, response) = call(&harness, request).await;
    assert_eq!(status, StatusCode::OK, "fail-open, never a refusal");
    let (_, body) = body_of(response).await;
    assert_eq!(body["body"], r#"{"input":"no model here"}"#);
}

#[tokio::test]
async fn a_large_json_body_is_forwarded_unchecked() {
    let harness = harness(ModelsSource::Catalog).await;
    let token = generate_lease_token();
    harness
        .state
        .leases
        .insert(lease(&harness, &token, PEER.ip()));

    // Over `max_inspect_bytes` (64 KiB) and naming an unknown model: the proxy
    // must not read it, must not reject it, must forward it untouched.
    let padding = "x".repeat(70 * 1024);
    let body = format!(r#"{{"model":"not-in-the-catalog","input":"{padding}"}}"#);
    let request = Request::builder()
        .method("POST")
        .uri("/proxy/anthropic/v1/echo")
        .header("x-hcl-lease-token", &token)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(body.clone()))
        .unwrap();
    let (status, response) = call(&harness, request).await;
    assert_eq!(status, StatusCode::OK, "oversized bodies are fail-open");
    let (_, echoed) = body_of(response).await;
    assert_eq!(echoed["body"].as_str().unwrap().len(), body.len());
}

#[tokio::test]
async fn duplicate_model_ids_across_routes_are_distinguishable_and_route_separately() {
    let mut catalog = catalog();
    catalog.default_model = None;
    let mut duplicate = model("gpt-6-sol", "anthropic");
    duplicate.upstream_model = Some("gpt-6-sol-anthropic".to_string());
    catalog.models.push(duplicate);
    let harness = harness_with(Some(catalog), ModelsSource::Merge).await;
    let token = generate_lease_token();
    harness
        .state
        .leases
        .insert(lease(&harness, &token, PEER.ip()));

    // The catalog document exposes provider-qualified ids for the collision,
    // while the unambiguous model stays bare.
    let request = Request::builder()
        .method("GET")
        .uri("/api/v1/models")
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .body(Body::empty())
        .unwrap();
    let (status, response) = call(&harness, request).await;
    assert_eq!(status, StatusCode::OK);
    let (_, document) = body_of(response).await;
    let models = document["models"].as_array().unwrap();
    let openai = models
        .iter()
        .find(|row| row["id"] == "openai/gpt-6-sol")
        .unwrap();
    assert_eq!(openai["route"], "openai");
    assert_eq!(openai["model_id"], "gpt-6-sol");
    let anthropic = models
        .iter()
        .find(|row| row["id"] == "anthropic/gpt-6-sol")
        .unwrap();
    assert_eq!(anthropic["route"], "anthropic");
    assert_eq!(anthropic["model_id"], "gpt-6-sol");
    assert!(models.iter().any(|row| row["id"] == "claude-opus-4.6"));

    // Each qualified choice reaches its own route and is rewritten to that
    // route's upstream id.
    let mapped = Request::builder()
        .method("POST")
        .uri("/proxy/openai/v1/echo")
        .header("x-hcl-lease-token", &token)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(r#"{"model":"openai/gpt-6-sol","input":"hi"}"#))
        .unwrap();
    let (status, response) = call(&harness, mapped).await;
    assert_eq!(status, StatusCode::OK);
    let (_, body) = body_of(response).await;
    let forwarded: Value = serde_json::from_str(body["body"].as_str().unwrap()).unwrap();
    assert_eq!(forwarded["model"], "gpt-6-sol");

    let mapped = Request::builder()
        .method("POST")
        .uri("/proxy/anthropic/v1/echo")
        .header("x-hcl-lease-token", &token)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            r#"{"model":"anthropic/gpt-6-sol","input":"hi"}"#,
        ))
        .unwrap();
    let (status, response) = call(&harness, mapped).await;
    assert_eq!(status, StatusCode::OK);
    let (_, body) = body_of(response).await;
    let forwarded: Value = serde_json::from_str(body["body"].as_str().unwrap()).unwrap();
    assert_eq!(forwarded["model"], "gpt-6-sol-anthropic");

    // Existing clients that send the bare id still map on the chosen route.
    let mapped = Request::builder()
        .method("POST")
        .uri("/proxy/anthropic/v1/echo")
        .header("x-hcl-lease-token", &token)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(r#"{"model":"gpt-6-sol","input":"hi"}"#))
        .unwrap();
    let (status, response) = call(&harness, mapped).await;
    assert_eq!(status, StatusCode::OK);
    let (_, body) = body_of(response).await;
    let forwarded: Value = serde_json::from_str(body["body"].as_str().unwrap()).unwrap();
    assert_eq!(forwarded["model"], "gpt-6-sol-anthropic");

    // A qualified id for the wrong route is refused, never silently routed.
    let wrong = Request::builder()
        .method("POST")
        .uri("/proxy/openai/v1/echo")
        .header("x-hcl-lease-token", &token)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            r#"{"model":"anthropic/gpt-6-sol","input":"hi"}"#,
        ))
        .unwrap();
    let (status, response) = call(&harness, wrong).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (_, body) = body_of(response).await;
    assert_eq!(body["error"]["code"], ErrorCode::ModelNotInCatalog.as_str());
}
