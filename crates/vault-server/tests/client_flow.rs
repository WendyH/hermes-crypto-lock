//! Full client-server handshake over pinned TLS: init, human approval, status,
//! envelope open, ack.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

use approval::{ApprovalChannel, DecisionSink, FakeChannel};
use axum::Router;
use axum_server::tls_rustls::RustlsConfig;
use axum_server::Handle;
use hcl_config::{
    ClientConfig, ClientProfile, ClientTlsConfig, LimitsConfig, LogConfig, ServerConfig, SpkiPin,
    TelegramRouting, TlsConfig, TlsVersion, UpstreamRoute,
};
use hcl_core::ids::ClientId;
use hcl_core::token::{generate_auth_token, hash_auth_token, TokenHash};
use hcl_core::vault::{fresh_nonce, fresh_salt, seal_vault, write_atomic};
use hcl_core::wire::SessionStatusResponse;
use rcgen::{generate_simple_self_signed, CertifiedKey};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use secrecy::SecretString;
use tempfile::TempDir;
use tokio::sync::watch;
use url::Url;

use vault_client::api::ApiClient;
use vault_client::cli::ExitCode;
use vault_client::{crypto, tls};
use vault_server::api;
use vault_server::state::{build_upstream_client, AppState};

const MASTER_KEY: [u8; 32] = [11u8; 32];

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
        description: Some("e2e".to_string()),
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
        message_language: hcl_core::wire::MessageLanguage::En,
        version: 1,
        public_base_url: Url::parse("https://vault.example.com:8443").unwrap(),
        bind: "127.0.0.1:8443".parse().unwrap(),
        metrics_bind: None,
        tls: TlsConfig {
            cert_path: PathBuf::from("cert.pem"),
            key_path: PathBuf::from("key.pem"),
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

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn delivers_a_secret_after_telegram_approval() {
    let fixture = fixture();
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
    let addr: SocketAddr = listener.local_addr().unwrap();
    drop(listener);
    let handle = Handle::new();
    let shutdown = handle.clone();
    let service = Router::new()
        .merge(api::router(fixture.state.clone()))
        .into_make_service_with_connect_info::<SocketAddr>();
    let server = axum_server::bind_rustls(addr, RustlsConfig::from_config(Arc::new(server_tls)))
        .handle(handle)
        .serve(service);
    let server_task = tokio::spawn(server);

    let pin = tls::spki_pin(&cert_der).unwrap();
    let client_config = ClientConfig {
        server_url: Url::parse(&format!("https://127.0.0.1:{}", addr.port())).unwrap(),
        client_id: ClientId::parse("hermes-win-prod-01").unwrap(),
        auth_token: SecretString::from(fixture.token.clone()),
        tls: ClientTlsConfig {
            verify_platform_roots: false,
            pin_sha256: vec![SpkiPin::from_bytes(pin)],
            ca_file: None,
        },
        timeout_ms: 15_000,
        poll_interval_ms: 50,
        broker: None,
        log: LogConfig::default(),
    };
    let rustls_config = tls::build_with_extra_roots(
        &client_config.tls,
        &[CertificateDer::from(cert_der.to_vec())],
    )
    .unwrap();
    let api = ApiClient::new(&client_config, rustls_config).unwrap();
    let keypair = crypto::ClientKeypair::generate();
    let (_stop_tx, mut stop) = watch::channel(false);

    let init = api
        .init(keypair.public_base64url(), &mut stop)
        .await
        .expect("init");
    let request = fixture
        .channel
        .requests()
        .into_iter()
        .next()
        .expect("approval request");
    assert_eq!(request.client_id, client_config.client_id);
    assert_eq!(
        DecisionSink::approve(&*fixture.state, request.approval_ref, 42)
            .await
            .unwrap(),
        approval::DecisionOutcome::Approved { approver: 42 }
    );

    let envelope = loop {
        match api
            .status(&init.session_id.encode(), &mut stop)
            .await
            .unwrap()
        {
            SessionStatusResponse::Pending { .. } => {
                tokio::time::sleep(std::time::Duration::from_millis(25)).await;
            }
            SessionStatusResponse::Approved { payload, .. } => break payload,
            _ => panic!("unexpected status"),
        }
    };
    let opened =
        crypto::open(&keypair, &client_config.client_id, &init, &envelope).expect("envelope opens");
    assert_eq!(
        opened
            .payload
            .secrets
            .get("ANTHROPIC_API_KEY")
            .map(String::as_str),
        Some("sk-ant-direct")
    );
    assert!(opened.payload.proxies.contains_key("openai"));

    api.ack(&init.session_id.encode()).await.unwrap();
    let err = api
        .status(&init.session_id.encode(), &mut stop)
        .await
        .err()
        .expect("status is gone after ack");
    assert_eq!(err.exit_code(), ExitCode::SessionClosed);

    shutdown.graceful_shutdown(Some(std::time::Duration::from_millis(200)));
    let _ = server_task.await;
}
