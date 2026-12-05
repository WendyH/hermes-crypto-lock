//! Model catalog surfaces: `GET /api/v1/models` (lease-guarded metadata) and
//! the local `GET <path_prefix>models` answer that Hermes' model picker probes.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::AtomicBool;
use std::sync::Arc;

use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{header, HeaderMap, Request, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use chrono::{Duration, Utc};
use hcl_config::{
    CatalogModel, ClientProfile, LimitsConfig, ModelApiMode, ModelCapabilities, ModelCatalog,
    ModelsSource, ServerConfig, TelegramRouting, ThinkingSpec, ThinkingWire, TlsConfig, TlsVersion,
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

const MASTER_KEY: [u8; 32] = [9u8; 32];
const PEER: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 44_000);
const OTHER_PEER: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2)), 44_001);
const SECRET: &str = "sk-catalog-secret-value";

/// Captures `tracing` output so a test can prove what the server logged.
///
/// The subscriber is global and installed by `harness()` before any request: a
/// callsite's interest is cached by `tracing` the first time it is evaluated, so
/// a thread-local subscriber installed later would see nothing.
#[derive(Clone, Default)]
struct LogSink(Arc<std::sync::Mutex<Vec<u8>>>);

impl LogSink {
    fn len(&self) -> usize {
        self.0.lock().unwrap().len()
    }

    fn since(&self, mark: usize) -> String {
        let buffer = self.0.lock().unwrap();
        String::from_utf8_lossy(&buffer[mark.min(buffer.len())..]).to_string()
    }
}

impl std::io::Write for LogSink {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for LogSink {
    type Writer = LogSink;

    fn make_writer(&'a self) -> Self::Writer {
        self.clone()
    }
}

fn log_sink() -> LogSink {
    static LOGS: std::sync::OnceLock<LogSink> = std::sync::OnceLock::new();
    LOGS.get_or_init(|| {
        let sink = LogSink::default();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(sink.clone())
            .with_ansi(false)
            .with_max_level(tracing::Level::INFO)
            .finish();
        let _ = tracing::subscriber::set_global_default(subscriber);
        sink
    })
    .clone()
}

struct Harness {
    _dir: TempDir,
    state: Arc<AppState>,
    router: Router,
    client_a: ClientId,
    client_b: ClientId,
    client_c: ClientId,
}

/// Upstream that only answers `/v1/models` when the injected secret matches, so
/// a passing `merge` test proves the secret reached it and a catalog-only answer
/// proves the upstream was never needed.
async fn upstream() -> SocketAddr {
    let app = Router::new()
        .route(
            "/v1/models",
            get(|headers: HeaderMap| async move {
                let authorized = headers
                    .get(header::AUTHORIZATION)
                    .and_then(|value| value.to_str().ok())
                    == Some(format!("Bearer {SECRET}").as_str());
                if authorized {
                    (
                        StatusCode::OK,
                        Json(json!({
                            "object": "list",
                            "data": [{"id": "upstream-only", "object": "model"}],
                        })),
                    )
                        .into_response()
                } else {
                    (
                        StatusCode::UNAUTHORIZED,
                        Json(json!({"error": {"code": "unauthorized"}})),
                    )
                        .into_response()
                }
            }),
        )
        .route(
            "/v1/echo",
            post(|request: Request<Body>| async move {
                let (parts, body) = request.into_parts();
                let body = axum::body::to_bytes(body, 1024 * 1024).await.unwrap();
                let auth = parts
                    .headers
                    .get(header::AUTHORIZATION)
                    .and_then(|value| value.to_str().ok())
                    .unwrap_or("<missing>")
                    .to_string();
                Response::new(Body::from(
                    json!({
                        "uri": parts.uri.to_string(),
                        "authorization": auth,
                        "body": String::from_utf8_lossy(&body),
                    })
                    .to_string(),
                ))
            }),
        );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    addr
}

fn route(upstream: SocketAddr, models_source: ModelsSource) -> UpstreamRoute {
    UpstreamRoute {
        upstream_url: Url::parse(&format!("http://{upstream}")).unwrap(),
        secret_key: "OPENAI_API_KEY".to_string(),
        inject_header: "authorization".to_string(),
        inject_format: "Bearer {secret}".to_string(),
        path_prefix: "/v1/".to_string(),
        allowed_methods: vec!["GET".to_string(), "POST".to_string()],
        models_source,
    }
}

fn model(id: &str, route: &str, context_length: u64) -> CatalogModel {
    CatalogModel {
        id: id.to_string(),
        route: route.to_string(),
        upstream_model: None,
        display_name: None,
        api_mode: Some(ModelApiMode::ChatCompletions),
        context_length,
        max_output_tokens: None,
        capabilities: ModelCapabilities::default(),
        thinking: None,
    }
}

fn catalog_a() -> ModelCatalog {
    let mut opus = model("claude-opus-4.6", "anthropic", 200_000);
    opus.upstream_model = Some("claude-opus-4-6".to_string());
    opus.display_name = Some("Claude Opus 4.6".to_string());
    opus.max_output_tokens = Some(32_000);
    opus.capabilities.vision = true;
    opus.thinking = Some(ThinkingSpec {
        supported: ["none", "low", "medium", "high", "xhigh", "max"]
            .iter()
            .map(|level| (*level).to_string())
            .collect(),
        default: Some("medium".to_string()),
        wire: ThinkingWire::ExtraBodyReasoning,
    });
    ModelCatalog {
        label: Some("HCL".to_string()),
        default_model: Some("claude-opus-4.6".to_string()),
        reject_unknown_models: true,
        max_inspect_bytes: 64 * 1024,
        models: vec![
            opus,
            model("gpt-6-sol", "openai", 272_000),
            model("gpt-6-mini", "openai", 128_000),
        ],
    }
}

fn catalog_b() -> ModelCatalog {
    ModelCatalog {
        label: None,
        default_model: None,
        reject_unknown_models: true,
        max_inspect_bytes: 64 * 1024,
        models: vec![model("tenant-b-model", "openai", 64_000)],
    }
}

fn profile(
    client_id: ClientId,
    dir: &TempDir,
    vault_name: &str,
    routes: BTreeMap<String, UpstreamRoute>,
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
        proxy_routes: routes,
        model_catalog: catalog,
        enabled: true,
    }
}

async fn harness() -> Harness {
    let _ = log_sink();
    let upstream = upstream().await;
    let dir = TempDir::new().unwrap();
    let client_a = ClientId::parse("hermes-catalog-a").unwrap();
    let client_b = ClientId::parse("hermes-catalog-b").unwrap();
    let client_c = ClientId::parse("hermes-catalog-c").unwrap();
    let routes_a = BTreeMap::from([
        (
            "anthropic".to_string(),
            route(upstream, ModelsSource::Catalog),
        ),
        (
            "openai".to_string(),
            route(upstream, ModelsSource::Upstream),
        ),
    ]);
    let routes_b = BTreeMap::from([("openai".to_string(), route(upstream, ModelsSource::Merge))]);
    // A pre-catalog deployment: v1-shaped profile inside a v2 file.
    let routes_c = BTreeMap::from([(
        "openai".to_string(),
        route(upstream, ModelsSource::Upstream),
    )]);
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
                client_a.clone(),
                &dir,
                "a.vault",
                routes_a,
                Some(catalog_a()),
            ),
            profile(
                client_b.clone(),
                &dir,
                "b.vault",
                routes_b,
                Some(catalog_b()),
            ),
            profile(client_c.clone(), &dir, "c.vault", routes_c, None),
        ],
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
        client_a,
        client_b,
        client_c,
    }
}

fn lease(
    client_id: &ClientId,
    token: &str,
    peer_ip: IpAddr,
    revoked: bool,
    secret: &str,
) -> Arc<LeaseRecord> {
    Arc::new(LeaseRecord {
        client_id: client_id.clone(),
        approval_ref: ApprovalRef::generate(),
        peer_ip,
        bind_to_ip: true,
        expires_at: Utc::now() + Duration::minutes(10),
        revoked: AtomicBool::new(revoked),
        proxy_secrets: BTreeMap::from([(
            "OPENAI_API_KEY".to_string(),
            SecretString::from(secret.to_string()),
        )]),
        token_hash: hash_lease_token(token),
    })
}

fn issue(harness: &Harness, client_id: &ClientId, secret: &str) -> String {
    let token = generate_lease_token();
    harness
        .state
        .leases
        .insert(lease(client_id, &token, PEER.ip(), false, secret));
    token
}

async fn call(
    harness: &Harness,
    peer: SocketAddr,
    request: Request<Body>,
) -> (StatusCode, HeaderMap, Vec<u8>) {
    let mut request = request;
    request.extensions_mut().insert(ConnectInfo(peer));
    let response = harness.router.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let headers = response.headers().clone();
    let body = axum::body::to_bytes(response.into_body(), 4 * 1024 * 1024)
        .await
        .unwrap()
        .to_vec();
    (status, headers, body)
}

fn models_request(token: Option<&str>) -> Request<Body> {
    let builder = Request::builder().method("GET").uri("/api/v1/models");
    match token {
        Some(token) => builder
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .body(Body::empty())
            .unwrap(),
        None => builder.body(Body::empty()).unwrap(),
    }
}

#[tokio::test]
async fn catalog_models_endpoint_requires_lease() {
    let harness = harness().await;

    let (status, _, body) = call(&harness, PEER, models_request(None)).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(
        serde_json::from_slice::<Value>(&body).unwrap()["error"]["code"],
        "lease_expired_or_revoked"
    );

    let (status, _, body) = call(
        &harness,
        PEER,
        models_request(Some("hcl_lease_unknown_token")),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(
        serde_json::from_slice::<Value>(&body).unwrap()["error"]["code"],
        "lease_expired_or_revoked"
    );

    // A revoked lease is as good as an unknown one on the catalog surface.
    let revoked = generate_lease_token();
    harness
        .state
        .leases
        .insert(lease(&harness.client_a, &revoked, PEER.ip(), true, SECRET));
    let (status, _, _) = call(&harness, PEER, models_request(Some(&revoked))).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // An active lease used from another address is refused, never served.
    let token = issue(&harness, &harness.client_a, SECRET);
    let (status, _, body) = call(&harness, OTHER_PEER, models_request(Some(&token))).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(
        serde_json::from_slice::<Value>(&body).unwrap()["error"]["code"],
        "lease_ip_mismatch"
    );
}

#[tokio::test]
async fn catalog_models_endpoint_returns_the_client_catalog() {
    let harness = harness().await;
    let token = issue(&harness, &harness.client_a, SECRET);

    let (status, headers, body) = call(&harness, PEER, models_request(Some(&token))).await;
    assert_eq!(
        status,
        StatusCode::OK,
        "body: {}",
        String::from_utf8_lossy(&body)
    );
    assert_eq!(headers[header::CACHE_CONTROL], "no-store");

    let document: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(document["version"], 1);
    assert_eq!(document["label"], "HCL");
    assert_eq!(document["default_model"], "claude-opus-4.6");
    assert_eq!(document["reject_unknown_models"], true);

    let models = document["models"].as_array().unwrap();
    assert_eq!(models.len(), 3);
    let opus = models
        .iter()
        .find(|model| model["id"] == "claude-opus-4.6")
        .expect("catalog lists the opus model");
    assert_eq!(opus["route"], "anthropic");
    assert_eq!(opus["upstream_model"], "claude-opus-4-6");
    assert_eq!(opus["display_name"], "Claude Opus 4.6");
    assert_eq!(opus["api_mode"], "chat_completions");
    assert_eq!(opus["context_length"], 200_000);
    assert_eq!(opus["max_output_tokens"], 32_000);
    assert_eq!(opus["capabilities"]["vision"], true);
    assert_eq!(opus["capabilities"]["reasoning"], true);
    assert_eq!(opus["thinking"]["default"], "medium");
    assert_eq!(opus["thinking"]["wire"], "extra_body.reasoning");
    let mini = models
        .iter()
        .find(|model| model["id"] == "gpt-6-mini")
        .unwrap();
    assert_eq!(mini["capabilities"]["reasoning"], false);
    assert!(mini.get("thinking").is_none());

    let routes = document["routes"].as_array().unwrap();
    let anthropic = routes
        .iter()
        .find(|route| route["name"] == "anthropic")
        .expect("routes describe every proxy route");
    assert_eq!(anthropic["models_source"], "catalog");
    assert_eq!(anthropic["path_prefix"], "/v1/");
    assert_eq!(
        anthropic["base_url"],
        "https://vault.example.com:8443/proxy/anthropic/v1"
    );
    let openai = routes
        .iter()
        .find(|route| route["name"] == "openai")
        .unwrap();
    assert_eq!(openai["models_source"], "upstream");

    // Nothing secret: the catalog describes what may be chosen, not how it is reached.
    let raw = String::from_utf8_lossy(&body);
    assert!(
        !raw.contains(SECRET),
        "the vault secret leaked into the catalog"
    );
    assert!(
        !raw.contains(&token),
        "the lease token leaked into the catalog"
    );
}

#[tokio::test]
async fn catalog_models_endpoint_isolates_tenants() {
    let harness = harness().await;
    let token_a = issue(&harness, &harness.client_a, SECRET);
    let token_b = issue(&harness, &harness.client_b, SECRET);

    let (_, _, body_a) = call(&harness, PEER, models_request(Some(&token_a))).await;
    let (_, _, body_b) = call(&harness, PEER, models_request(Some(&token_b))).await;
    let document_a: Value = serde_json::from_slice(&body_a).unwrap();
    let document_b: Value = serde_json::from_slice(&body_b).unwrap();

    let ids = |document: &Value| -> Vec<String> {
        document["models"]
            .as_array()
            .unwrap()
            .iter()
            .map(|model| model["id"].as_str().unwrap().to_string())
            .collect()
    };
    assert!(ids(&document_a).contains(&"claude-opus-4.6".to_string()));
    assert!(!ids(&document_a).contains(&"tenant-b-model".to_string()));
    assert_eq!(ids(&document_b), vec!["tenant-b-model".to_string()]);
    assert_eq!(
        document_b["label"], "HCL",
        "the label has a documented default"
    );
}

#[tokio::test]
async fn catalog_models_path_is_served_locally() {
    let harness = harness().await;
    let token = issue(&harness, &harness.client_a, SECRET);

    let (status, headers, body) = call(
        &harness,
        PEER,
        Request::builder()
            .method("GET")
            .uri("/proxy/anthropic/v1/models")
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "body: {}",
        String::from_utf8_lossy(&body)
    );
    assert_eq!(headers[header::CACHE_CONTROL], "no-store");
    let list: Value = serde_json::from_slice(&body).unwrap();
    let ids: Vec<&str> = list["data"]
        .as_array()
        .unwrap()
        .iter()
        .map(|model| model["id"].as_str().unwrap())
        .collect();
    // Only the route's own models, and never the upstream's.
    assert_eq!(ids, vec!["claude-opus-4.6"]);
    assert_eq!(list["data"][0]["object"], "model");
    assert_eq!(list["data"][0]["owned_by"], "hcl");
    assert_eq!(list["data"][0]["context_length"], 200_000);
    assert_eq!(list["data"][0]["display_name"], "Claude Opus 4.6");
    assert!(!String::from_utf8_lossy(&body).contains(SECRET));
}

#[tokio::test]
async fn upstream_models_source_still_proxies() {
    let harness = harness().await;
    let token = issue(&harness, &harness.client_a, SECRET);

    // Route `openai` keeps the default `models_source: upstream`, so the catalog
    // is not consulted and the answer is the upstream's own list.
    let (status, _, body) = call(
        &harness,
        PEER,
        Request::builder()
            .method("GET")
            .uri("/proxy/openai/v1/models")
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "body: {}",
        String::from_utf8_lossy(&body)
    );
    let list: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(list["data"][0]["id"], "upstream-only");
    assert_eq!(list["data"].as_array().unwrap().len(), 1);
}

#[tokio::test]
async fn merge_models_source_combines_catalog_and_upstream() {
    let harness = harness().await;
    let token = issue(&harness, &harness.client_b, SECRET);

    let (status, _, body) = call(
        &harness,
        PEER,
        Request::builder()
            .method("GET")
            .uri("/proxy/openai/v1/models")
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "body: {}",
        String::from_utf8_lossy(&body)
    );
    let list: Value = serde_json::from_slice(&body).unwrap();
    let rows: Vec<(&str, &str)> = list["data"]
        .as_array()
        .unwrap()
        .iter()
        .map(|row| {
            (
                row["id"].as_str().unwrap(),
                row["owned_by"].as_str().unwrap(),
            )
        })
        .collect();
    // Catalog first (it is the tenant's contract), then the upstream's extras.
    // The upstream returning 200 also proves the secret was injected for it.
    assert_eq!(
        rows,
        vec![("tenant-b-model", "hcl"), ("upstream-only", "upstream")]
    );
}

#[tokio::test]
async fn merge_degrades_to_the_catalog_when_the_upstream_fails() {
    let harness = harness().await;
    // The lease carries a secret the mock upstream rejects, so `/v1/models`
    // answers 401: discovery must still work from the catalog.
    let token = issue(&harness, &harness.client_b, "sk-not-the-upstream-key");

    let (status, _, body) = call(
        &harness,
        PEER,
        Request::builder()
            .method("GET")
            .uri("/proxy/openai/v1/models")
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let list: Value = serde_json::from_slice(&body).unwrap();
    let ids: Vec<&str> = list["data"]
        .as_array()
        .unwrap()
        .iter()
        .map(|row| row["id"].as_str().unwrap())
        .collect();
    assert_eq!(ids, vec!["tenant-b-model"]);
}

#[tokio::test]
async fn proxied_calls_are_unchanged_next_to_the_catalog() {
    let harness = harness().await;
    let token = issue(&harness, &harness.client_a, SECRET);

    let (status, _, body) = call(
        &harness,
        PEER,
        Request::builder()
            .method("POST")
            .uri("/proxy/anthropic/v1/echo?model=claude-opus-4.6")
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(r#"{"messages":[]}"#))
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let echoed: Value = serde_json::from_slice(&body).unwrap();
    // A catalog route still proxies everything that is not its `/models` probe.
    assert_eq!(echoed["uri"], "/v1/echo?model=claude-opus-4.6");
    assert_eq!(echoed["authorization"], format!("Bearer {SECRET}"));
    assert_eq!(echoed["body"], r#"{"messages":[]}"#);
}

#[tokio::test]
async fn catalog_answers_and_logs_carry_no_secret_material() {
    let harness = harness().await;
    let token = issue(&harness, &harness.client_a, SECRET);
    let logs = log_sink();
    let mark = logs.len();

    let (_, _, document) = call(&harness, PEER, models_request(Some(&token))).await;
    let (_, _, list) = call(
        &harness,
        PEER,
        Request::builder()
            .method("GET")
            .uri("/proxy/anthropic/v1/models")
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .body(Body::empty())
            .unwrap(),
    )
    .await;

    let text = logs.since(mark);
    // The catalog line is logged (so the surface is observable) with metadata only.
    assert!(
        text.contains("model catalog served locally"),
        "expected a catalog log line, got: {text}"
    );
    for surface in [&document, &list] {
        let body = String::from_utf8_lossy(surface);
        assert!(!body.contains(SECRET), "a response leaked the vault secret");
        assert!(!body.contains(&token), "a response leaked the lease token");
    }
    assert!(!text.contains(SECRET), "a log line leaked the vault secret");
    assert!(!text.contains(&token), "a log line leaked the lease token");
}

#[tokio::test]
async fn catalog_models_endpoint_without_a_catalog_is_empty_but_valid() {
    let harness = harness().await;
    let token = issue(&harness, &harness.client_c, SECRET);

    let (status, _, body) = call(&harness, PEER, models_request(Some(&token))).await;
    assert_eq!(status, StatusCode::OK);
    let document: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(document["version"], 1);
    assert_eq!(document["label"], "HCL");
    assert_eq!(document["default_model"], Value::Null);
    assert_eq!(document["reject_unknown_models"], false);
    assert_eq!(document["models"].as_array().unwrap().len(), 0);
    // The route list is still useful: it says where a catalog would apply.
    let routes = document["routes"].as_array().unwrap();
    assert_eq!(routes.len(), 1);
    assert_eq!(routes[0]["name"], "openai");
    assert_eq!(routes[0]["models_source"], "upstream");
}
