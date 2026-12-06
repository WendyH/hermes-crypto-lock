//! Phase 2 end to end: the broker answers `GET /catalog`, and that catalog is
//! projected into a Hermes `config.yaml` — over a real TLS server, a real lease
//! and the real IPC socket.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::AtomicBool;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use axum::Router;
use axum_server::tls_rustls::RustlsConfig;
use axum_server::Handle;
use chrono::{Duration as ChronoDuration, Utc};
use hcl_config::{
    BrokerConfig, CatalogModel, ClientConfig, ClientProfile, ClientTlsConfig, LimitsConfig,
    LogConfig, ModelApiMode, ModelCapabilities, ModelCatalog, ModelsSource, ServerConfig, SpkiPin,
    TelegramRouting, ThinkingSpec, ThinkingWire, TlsConfig, TlsVersion, UpstreamRoute,
};
use hcl_core::ids::{ApprovalRef, ClientId};
use hcl_core::payload::{ClientOutput, ProxyLease};
use hcl_core::token::{
    generate_auth_token, generate_lease_token, hash_auth_token, hash_lease_token, TokenHash,
};
use hcl_core::vault::{fresh_nonce, fresh_salt, seal_vault, write_atomic};
use rcgen::{generate_simple_self_signed, CertifiedKey};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use secrecy::SecretString;
use tempfile::TempDir;
use tokio::sync::{watch, Mutex};
use url::Url;

use vault_client::api::{ApiClient, ClientError};
use vault_client::broker::{BrokerPolicy, BrokerState, SessionSource};
use vault_client::hermes_config;
use vault_client::ipc;
use vault_server::lease::LeaseRecord;
use vault_server::state::{build_upstream_client, AppState};

const MASTER_KEY: [u8; 32] = [23u8; 32];
static SOCKET_COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// A POSIX socket or a Windows named pipe, like the production transport.
fn socket_path(dir: &TempDir) -> PathBuf {
    if cfg!(windows) {
        let id = SOCKET_COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        PathBuf::from(format!(r"\\.\pipe\hcl-catalog-{}-{id}", std::process::id()))
    } else {
        dir.path().join("broker.sock")
    }
}
const CLIENT_ID: &str = "hermes-catalog-client";

fn catalog() -> ModelCatalog {
    let mut opus = CatalogModel {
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
        thinking: None,
    };
    opus.thinking = Some(ThinkingSpec {
        supported: ["none", "low", "medium", "high", "xhigh", "max"]
            .iter()
            .map(|level| (*level).to_string())
            .collect(),
        default: Some("high".to_string()),
        wire: ThinkingWire::ExtraBodyReasoning,
    });
    let mini = CatalogModel {
        id: "gpt-6-mini".to_string(),
        route: "openai".to_string(),
        upstream_model: None,
        display_name: None,
        api_mode: Some(ModelApiMode::ChatCompletions),
        context_length: 128_000,
        max_output_tokens: None,
        capabilities: ModelCapabilities::default(),
        thinking: None,
    };
    ModelCatalog {
        label: Some("HCL".to_string()),
        default_model: Some("claude-opus-4.6".to_string()),
        reject_unknown_models: true,
        max_inspect_bytes: 64 * 1024,
        models: vec![opus, mini],
    }
}

struct Fixture {
    dir: TempDir,
    state: Arc<AppState>,
    client: ClientConfig,
}

fn fixture() -> Fixture {
    let dir = TempDir::new().unwrap();
    let client_id = ClientId::parse(CLIENT_ID).unwrap();
    let vault_path = dir.path().join("vault.hcl");
    write_atomic(
        &vault_path,
        &seal_vault(
            &MASTER_KEY,
            &client_id,
            BTreeMap::new(),
            BTreeMap::from([
                ("ANTHROPIC_API_KEY".to_string(), "sk-ant-proxy".to_string()),
                ("OPENAI_API_KEY".to_string(), "sk-openai-proxy".to_string()),
            ]),
            1,
            fresh_salt(),
            fresh_nonce(),
            Utc::now(),
        )
        .unwrap(),
    )
    .unwrap();
    let profile = ClientProfile {
        client_id: client_id.clone(),
        description: Some("catalog".to_string()),
        auth_token_hash: TokenHash::from_bytes(hash_auth_token(&generate_auth_token())).format(),
        vault_file_path: vault_path,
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
            (
                "anthropic".to_string(),
                UpstreamRoute {
                    upstream_url: Url::parse("https://api.anthropic.com").unwrap(),
                    secret_key: "ANTHROPIC_API_KEY".to_string(),
                    inject_header: "x-api-key".to_string(),
                    inject_format: "{secret}".to_string(),
                    path_prefix: "/v1/".to_string(),
                    allowed_methods: vec!["GET".to_string(), "POST".to_string()],
                    models_source: ModelsSource::Catalog,
                },
            ),
            (
                "openai".to_string(),
                UpstreamRoute {
                    upstream_url: Url::parse("https://api.openai.com").unwrap(),
                    secret_key: "OPENAI_API_KEY".to_string(),
                    inject_header: "Authorization".to_string(),
                    inject_format: "Bearer {secret}".to_string(),
                    path_prefix: "/v1/".to_string(),
                    allowed_methods: vec!["GET".to_string(), "POST".to_string()],
                    models_source: ModelsSource::Upstream,
                },
            ),
        ]),
        model_catalog: Some(catalog()),
        enabled: true,
    };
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
        clients: vec![profile],
    };
    let state = AppState::new(
        config,
        MASTER_KEY,
        build_upstream_client().unwrap(),
        dir.path().join("server.yaml"),
    )
    .unwrap();
    let client = ClientConfig {
        server_url: Url::parse("https://127.0.0.1:1").unwrap(),
        client_id,
        auth_token: SecretString::from(generate_auth_token()),
        tls: ClientTlsConfig {
            verify_platform_roots: false,
            pin_sha256: Vec::new(),
            ca_file: None,
        },
        timeout_ms: 15_000,
        poll_interval_ms: 250,
        broker: Some(BrokerConfig {
            socket: socket_path(&dir),
            renew_before_seconds: 600,
            auto_renew: false,
            lease_check_seconds: 10,
            rearm_on_activity: true,
        }),
        log: LogConfig::default(),
    };
    Fixture { dir, state, client }
}

/// Serves the real API over TLS on a loopback port and returns the address.
async fn start_server(
    state: Arc<AppState>,
) -> (SocketAddr, CertificateDer<'static>, Handle<SocketAddr>) {
    let CertifiedKey { cert, key_pair } =
        generate_simple_self_signed(vec!["127.0.0.1".to_string()]).unwrap();
    let cert_der = cert.der().clone();
    let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_pair.serialize_der()));
    let server_tls = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(vec![cert_der.clone()], key_der)
    .unwrap();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    drop(listener);
    let router = Router::new().merge(vault_server::api::router(state));
    let handle = Handle::new();
    let shutdown = handle.clone();
    tokio::spawn(async move {
        axum_server::bind_rustls(addr, RustlsConfig::from_config(Arc::new(server_tls)))
            .handle(shutdown)
            .serve(router.into_make_service_with_connect_info::<SocketAddr>())
            .await
            .unwrap();
    });
    (addr, cert_der, handle)
}

fn write_ca(dir: &TempDir, cert: &CertificateDer<'_>) -> PathBuf {
    use base64::Engine as _;
    let path = dir.path().join("ca.pem");
    std::fs::write(
        &path,
        format!(
            "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
            base64::engine::general_purpose::STANDARD.encode(cert.as_ref())
        ),
    )
    .unwrap();
    path
}

struct Stub {
    output: Mutex<Option<ClientOutput>>,
}

#[async_trait]
impl SessionSource for Stub {
    async fn acquire(&self) -> Result<ClientOutput, ClientError> {
        self.output
            .lock()
            .await
            .take()
            .ok_or_else(|| ClientError::Internal("no payload left".into()))
    }
}

struct Broker {
    socket: PathBuf,
    /// Holding the sender keeps the serve loop alive.
    _shutdown: watch::Sender<bool>,
}

/// Starts a broker holding one lease whose token the *server* also knows.
async fn start_broker(client: &ClientConfig, token: &str) -> Broker {
    let tls = vault_client::tls::build(&client.tls).unwrap();
    let api = Arc::new(ApiClient::new(client, tls).unwrap());
    let output = ClientOutput {
        lease_expires_at: Some(Utc::now() + ChronoDuration::minutes(10)),
        proxies: BTreeMap::from([(
            "anthropic".to_string(),
            ProxyLease {
                base_url: "https://vault.example.com:8443/proxy/anthropic/v1".to_string(),
                lease_token: token.to_string(),
            },
        )]),
        secrets: BTreeMap::new(),
    };
    let source = Box::new(Stub {
        output: Mutex::new(Some(output)),
    });
    let state = Arc::new(BrokerState::new(
        source,
        Some(api),
        BrokerPolicy {
            renew_before: Duration::from_secs(600),
            auto_renew: false,
            lease_check: Duration::from_secs(10),
            rearm_on_activity: true,
        },
    ));
    state.start().await.unwrap();
    let socket = client.broker.as_ref().unwrap().socket.clone();
    let mut listener = ipc::Listener::bind(&socket).await.unwrap();
    let (shutdown, receiver) = watch::channel(false);
    tokio::spawn(async move {
        let _ = state.serve(&mut listener, receiver).await;
    });
    Broker {
        socket,
        _shutdown: shutdown,
    }
}

fn insert_lease(fixture: &Fixture, token: &str) {
    fixture.state.leases.insert(Arc::new(LeaseRecord {
        client_id: ClientId::parse(CLIENT_ID).unwrap(),
        approval_ref: ApprovalRef::generate(),
        peer_ip: "127.0.0.1".parse().unwrap(),
        bind_to_ip: true,
        expires_at: Utc::now() + ChronoDuration::minutes(10),
        revoked: AtomicBool::new(false),
        proxy_secrets: BTreeMap::from([
            (
                "ANTHROPIC_API_KEY".to_string(),
                SecretString::from("sk-ant-proxy".to_string()),
            ),
            (
                "OPENAI_API_KEY".to_string(),
                SecretString::from("sk-openai-proxy".to_string()),
            ),
        ]),
        token_hash: hash_lease_token(token),
    }));
}

async fn harness() -> (Fixture, Broker, String) {
    let mut fixture = fixture();
    let (addr, cert_der, handle) = start_server(fixture.state.clone()).await;
    let ca = write_ca(&fixture.dir, &cert_der);
    fixture.client.server_url = Url::parse(&format!("https://127.0.0.1:{}", addr.port())).unwrap();
    fixture.client.tls = ClientTlsConfig {
        verify_platform_roots: false,
        pin_sha256: vec![SpkiPin::from_bytes(
            vault_client::tls::spki_pin(&cert_der).unwrap(),
        )],
        ca_file: Some(ca),
    };
    let token = generate_lease_token();
    insert_lease(&fixture, &token);
    let broker = start_broker(&fixture.client, &token).await;
    // Keep the TLS server alive for the whole test.
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_secs(60)).await;
        handle.shutdown();
    });
    (fixture, broker, token)
}

async fn ipc_json(socket: &Path, line: &str) -> serde_json::Value {
    let raw = ipc::request(
        socket,
        line,
        Duration::from_secs(2),
        Duration::from_secs(30),
    )
    .await
    .unwrap();
    serde_json::from_slice(&raw).unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_broker_answers_get_catalog_with_the_servers_document() {
    let (fixture, broker, token) = harness().await;

    let response = ipc_json(&broker.socket, "GET /catalog?v=1").await;
    assert_eq!(response["v"], 1);
    let document = &response["catalog"];
    assert_eq!(document["version"], 1);
    assert_eq!(document["label"], "HCL");
    assert_eq!(document["default_model"], "claude-opus-4.6");
    let ids: Vec<&str> = document["models"]
        .as_array()
        .unwrap()
        .iter()
        .map(|model| model["id"].as_str().unwrap())
        .collect();
    assert_eq!(ids, vec!["claude-opus-4.6", "gpt-6-mini"]);
    // Metadata only: neither the lease token nor a vault secret crosses the IPC.
    let raw = response.to_string();
    assert!(!raw.contains(&token));
    assert!(!raw.contains("sk-ant-proxy"));
    assert!(!raw.contains("sk-openai-proxy"));
    // The rest of the IPC contract still answers (nothing regressed).
    let health = ipc_json(&broker.socket, "GET /health?v=1").await;
    assert_eq!(health["ok"], true);
    let secret = ipc_json(&broker.socket, "GET /secrets?v=1").await;
    assert_eq!(secret["v"], 1);
    let _ = fixture;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_generator_projects_the_catalog_through_the_broker() {
    let (fixture, broker, _token) = harness().await;
    let response = ipc_json(&broker.socket, "GET /catalog?v=1").await;
    let document = &response["catalog"];

    let target = fixture.dir.path().join("config.yaml");
    std::fs::write(
        &target,
        "version: 12\nui:\n  theme: dark\nproviders:\n  mine:\n    base_url: https://example.com/v1\n    key_env: MINE\n",
    )
    .unwrap();
    let options = hermes_config::Options {
        target: target.clone(),
        vault_config: fixture.dir.path().join("vault.yaml"),
        binary: "/usr/local/bin/vault-client".to_string(),
        ca_file: None,
        pin_thinking: false,
        dry_run: false,
    };
    let plan = hermes_config::apply(document, &options).unwrap();
    assert!(plan.changed);
    assert_eq!(plan.providers, vec!["hcl-anthropic", "hcl-openai"]);
    let written = std::fs::read_to_string(&target).unwrap();
    // The human's blocks survived; ours are there with the documented key_cmd.
    assert!(written.contains("theme: dark"));
    assert!(written.contains("key_env: MINE"));
    assert!(written.contains("hcl-anthropic"));
    assert!(written.contains("--token --route anthropic"));
    assert!(written.contains("context_length: 200000"));
    assert!(written.contains("reasoning_levels:"));
    assert!(written.contains("reasoning_wire: extra_body.reasoning"));
    // No secret material ever lands in a config file.
    assert!(!written.contains("sk-ant-proxy"));
    assert!(!written.contains("sk-openai-proxy"));
    // Idempotent through the real path too.
    let again = hermes_config::apply(document, &options).unwrap();
    assert!(!again.changed, "{}", again.diff);
    assert_eq!(std::fs::read_to_string(&target).unwrap(), written);
}

#[test]
fn the_new_flags_are_wired_and_dry_run_never_touches_a_file() {
    let dir = TempDir::new().unwrap();
    // `--dry-run` without `--write-hermes-config` is a usage error (exit 2).
    let output = Command::new(env!("CARGO_BIN_EXE_vault-client"))
        .arg("--dry-run")
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));

    // With a config but no broker, the mode is reached and reports a network
    // problem (exit 4) with an empty stdout — the same contract as `--token`.
    let socket = socket_path(&dir);
    let config = dir.path().join("vault.yaml");
    std::fs::write(
        &config,
        format!(
            r#"
server_url: "https://vault.example.com:8443"
client_id: "{CLIENT_ID}"
auth_token: "hcl_v1_test"
tls:
  pin_sha256: ["AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"]
broker:
  socket: '{socket}'
log:
  level: "warn"
"#,
            socket = socket.display()
        ),
    )
    .unwrap();
    let target = dir.path().join("config.yaml");
    let output = Command::new(env!("CARGO_BIN_EXE_vault-client"))
        .args(["--config", &config.display().to_string()])
        .args(["--write-hermes-config", "--dry-run"])
        .args(["--hermes-config", &target.display().to_string()])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(4), "{output:?}");
    assert!(
        output.stdout.is_empty(),
        "stdout must stay empty on failure"
    );
    assert!(!target.exists(), "nothing may be written");
}
