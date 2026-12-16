//! Full delivery through the real binary: approval, stdout, and a best-effort
//! `ack` that fails after the payload was already printed.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use approval::{ApprovalChannel, DecisionSink, FakeChannel};
use axum::body::Body;
use axum::Router;
use axum_server::tls_rustls::RustlsConfig;
use axum_server::Handle;
use hcl_config::{
    ClientProfile, LimitsConfig, ServerConfig, TelegramRouting, TlsConfig, TlsVersion,
    UpstreamRoute,
};
use hcl_core::ids::ClientId;
use hcl_core::token::{generate_auth_token, hash_auth_token, TokenHash};
use hcl_core::vault::{fresh_nonce, fresh_salt, seal_vault, write_atomic};
use rcgen::{generate_simple_self_signed, CertifiedKey};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use secrecy::SecretString;
use tempfile::TempDir;
use url::Url;

use vault_server::api;
use vault_server::state::{build_upstream_client, AppState};

const MASTER_KEY: [u8; 32] = [17u8; 32];

struct Fixture {
    _dir: TempDir,
    state: Arc<AppState>,
    channel: Arc<FakeChannel>,
    token: String,
}

fn fixture() -> Fixture {
    let dir = TempDir::new().unwrap();
    let client_id = ClientId::parse("hermes-win-prod-01").unwrap();
    let vault_path = dir.path().join("vault.hcl");
    write_atomic(
        &vault_path,
        &seal_vault(
            &MASTER_KEY,
            &client_id,
            BTreeMap::from([("ANTHROPIC_API_KEY".to_string(), "sk-ant-direct".to_string())]),
            BTreeMap::from([("OPENAI_API_KEY".to_string(), "sk-openai-proxy".to_string())]),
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
    let profile = ClientProfile {
        renewal: hcl_config::RenewalMode::OnActivity,
        chain_ttl_seconds: 604_800,
        renewal_notice_seconds: 86_400,
        approval_reminder_seconds: 600,
        client_id,
        description: Some("delivery".to_string()),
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
        version: 1,
        message_language: hcl_core::wire::MessageLanguage::En,
        public_base_url: Url::parse("https://vault.example.com:8443").unwrap(),
        bind: "127.0.0.1:8443".parse().unwrap(),
        metrics_bind: None,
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
    let channel = Arc::new(FakeChannel::default());
    state
        .set_approval(channel.clone() as Arc<dyn ApprovalChannel>)
        .unwrap();
    Fixture {
        state,
        channel,
        token,
        _dir: dir,
    }
}

async fn start_server(
    state: Arc<AppState>,
    ack_failed: Arc<AtomicBool>,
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

    let ack_router = ack_failed.clone();
    let router = Router::new()
        .merge(api::router(state))
        .layer(axum::middleware::from_fn(
            move |request: axum::extract::Request, next: axum::middleware::Next| {
                let ack_failed = ack_router.clone();
                async move {
                    if request.uri().path().ends_with("/ack") {
                        ack_failed.store(true, Ordering::SeqCst);
                        return axum::response::Response::builder()
                            .status(500)
                            .body(Body::from("ack endpoint is down"))
                            .unwrap();
                    }
                    next.run(request).await
                }
            },
        ));

    let handle = Handle::new();
    let shutdown = handle.clone();
    let service = router.into_make_service_with_connect_info::<SocketAddr>();
    tokio::spawn(async move {
        axum_server::bind_rustls(addr, RustlsConfig::from_config(Arc::new(server_tls)))
            .handle(shutdown)
            .serve(service)
            .await
            .unwrap();
    });
    (addr, cert_der, handle)
}

fn write_client_config(
    dir: &TempDir,
    addr: SocketAddr,
    token: &str,
    pin: &str,
    ca_file: &Path,
) -> PathBuf {
    let path = dir.path().join("vault.yaml");
    let log = dir.path().join("client.log");
    let body = format!(
        r#"
server_url: "https://127.0.0.1:{port}"
client_id: "hermes-win-prod-01"
auth_token: "{token}"
tls:
  verify_platform_roots: false
  pin_sha256: ["{pin}"]
  ca_file: '{ca_file}'
timeout_ms: 15000
poll_interval_ms: 250
log:
  level: "trace"
  file: '{log}'
"#,
        port = addr.port(),
        token = token,
        pin = pin,
        ca_file = ca_file.display(),
        log = log.display()
    );
    std::fs::write(&path, body).unwrap();
    path
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ack_failure_does_not_change_the_exit_code_and_logs_stay_clean() {
    let fixture = fixture();
    let ack_failed = Arc::new(AtomicBool::new(false));
    let (addr, cert_der, shutdown) = start_server(fixture.state.clone(), ack_failed.clone()).await;

    use base64::Engine as _;

    let pin = hcl_core::base64url::encode(&vault_client::tls::spki_pin(&cert_der).unwrap());
    let dir = TempDir::new().unwrap();
    let ca_file = dir.path().join("ca.pem");
    std::fs::write(
        &ca_file,
        format!(
            "-----BEGIN CERTIFICATE-----
{}
-----END CERTIFICATE-----
",
            base64::engine::general_purpose::STANDARD.encode(cert_der.as_ref())
        ),
    )
    .unwrap();
    let config = write_client_config(&dir, addr, &fixture.token, &pin, &ca_file);

    let channel = fixture.channel.clone();
    let state = fixture.state.clone();
    let approved_at = Arc::new(std::sync::Mutex::new(None::<std::time::Instant>));
    let approved_at_task = approved_at.clone();
    let approver = tokio::spawn(async move {
        for _ in 0..400 {
            if let Some(request) = channel.requests().into_iter().next() {
                state
                    .approve(request.approval_ref, 42)
                    .await
                    .expect("approval is accepted");
                *approved_at_task.lock().unwrap() = Some(std::time::Instant::now());
                return true;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        false
    });

    let config_arg = config.clone();
    let output = tokio::task::spawn_blocking(move || {
        Command::new(env!("CARGO_BIN_EXE_vault-client"))
            .arg("--config")
            .arg(config_arg)
            .env_remove("HCL_CLIENT_CONFIG")
            .env_remove("RUST_LOG")
            .output()
            .unwrap()
    })
    .await
    .unwrap();

    assert!(
        approver.await.unwrap(),
        "the client never requested approval; stderr: {}; stdout: {}",
        String::from_utf8_lossy(&output.stderr),
        String::from_utf8_lossy(&output.stdout)
    );
    assert!(
        ack_failed.load(Ordering::SeqCst),
        "the client must still send its best-effort ack"
    );
    assert_eq!(
        output.status.code(),
        Some(0),
        "a failed ack must not fail the delivery: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let stdout = String::from_utf8(output.stdout).unwrap();
    assert_eq!(stdout.lines().count(), 1, "exactly one JSON line: {stdout}");
    let delivered: serde_json::Value = serde_json::from_str(stdout.trim_end()).unwrap();
    assert_eq!(delivered["secrets"]["ANTHROPIC_API_KEY"], "sk-ant-direct");
    let lease_token = delivered["proxies"]["openai"]["lease_token"]
        .as_str()
        .expect("a proxy lease is delivered")
        .to_string();

    let log_text = std::fs::read_to_string(dir.path().join("client.log")).unwrap_or_default();
    assert!(
        log_text.contains("requesting a session"),
        "the trace-level log must capture the flow: {log_text}"
    );
    let stderr = String::from_utf8(output.stderr).unwrap();
    for secret in [
        fixture.token.as_str(),
        "sk-ant-direct",
        "sk-openai-proxy",
        lease_token.as_str(),
    ] {
        assert!(!log_text.contains(secret), "the log file leaked `{secret}`");
        assert!(!stderr.contains(secret), "stderr leaked `{secret}`");
    }

    shutdown.graceful_shutdown(Some(Duration::from_millis(200)));
}

#[test]
fn network_failure_keeps_stdout_empty() {
    let dir = TempDir::new().unwrap();
    let log = dir.path().join("client.log");
    let config = dir.path().join("vault.yaml");
    let body = format!(
        r#"
server_url: "https://127.0.0.1:1"
client_id: "hermes-win-prod-01"
auth_token: "hcl_v1_test"
tls:
  verify_platform_roots: false
  pin_sha256: ["AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"]
timeout_ms: 15000
poll_interval_ms: 250
log:
  level: "error"
  file: '{log}'
"#,
        log = log.display()
    );
    std::fs::write(&config, body).unwrap();

    let output = Command::new(env!("CARGO_BIN_EXE_vault-client"))
        .arg("--config")
        .arg(&config)
        .env_remove("HCL_CLIENT_CONFIG")
        .env_remove("RUST_LOG")
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(4));
    assert!(
        output.stdout.is_empty(),
        "stdout must stay empty on failure"
    );
    assert!(!output.stderr.is_empty());
}
