//! Broker IPC contract: token, secrets, health, renew, revocation, concurrency
//! and the `--token` stdout contract.

use std::collections::{BTreeMap, VecDeque};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use chrono::{Duration as ChronoDuration, Utc};
use hcl_core::payload::{ClientOutput, ProxyLease};
use tempfile::TempDir;
use tokio::sync::watch;

use vault_client::api::ClientError;
use vault_client::broker::{BrokerPolicy, BrokerState, SessionSource};
use vault_client::ipc;

static COUNTER: AtomicU64 = AtomicU64::new(0);

fn policy() -> BrokerPolicy {
    BrokerPolicy {
        renew_before: Duration::from_secs(600),
        auto_renew: false,
        lease_check: Duration::from_secs(10),
        rearm_on_activity: true,
        platform_secrets: Vec::new(),
        platform_cache: None,
    }
}

fn socket_path(dir: &TempDir) -> PathBuf {
    if cfg!(windows) {
        let id = COUNTER.fetch_add(1, Ordering::Relaxed);
        PathBuf::from(format!(r"\\.\pipe\hcl-test-{}-{id}", std::process::id()))
    } else {
        dir.path().join("broker.sock")
    }
}

fn payload(proxy_token: &str, secret: &str, expires_in: ChronoDuration) -> ClientOutput {
    ClientOutput {
        lease_expires_at: Some(Utc::now() + expires_in),
        proxies: BTreeMap::from([(
            "openai".to_string(),
            ProxyLease {
                base_url: "https://vault.example.com:8443/proxy/openai/v1".to_string(),
                lease_token: proxy_token.to_string(),
            },
        )]),
        secrets: BTreeMap::from([("LOCAL_DB_PASS".to_string(), secret.to_string())]),
    }
}

struct StubSource {
    queue: Mutex<VecDeque<ClientOutput>>,
}

impl StubSource {
    fn new(outputs: Vec<ClientOutput>) -> Self {
        Self {
            queue: Mutex::new(outputs.into()),
        }
    }
}

#[async_trait]
impl SessionSource for StubSource {
    async fn acquire(&self) -> Result<ClientOutput, ClientError> {
        self.queue
            .lock()
            .unwrap()
            .pop_front()
            .ok_or_else(|| ClientError::Internal("no scripted payload left".into()))
    }
}

/// First payload, then records the exact number of approval attempts without
/// answering any of them.
struct CountingSource {
    calls: Arc<AtomicU64>,
    first: Mutex<Option<ClientOutput>>,
    answer: ClientError,
}

#[async_trait]
impl SessionSource for CountingSource {
    async fn acquire(&self) -> Result<ClientOutput, ClientError> {
        let attempt = self.calls.fetch_add(1, Ordering::SeqCst);
        if attempt == 0 {
            if let Some(first) = self.first.lock().unwrap().take() {
                return Ok(first);
            }
        }
        Err(match &self.answer {
            ClientError::Denied => ClientError::Denied,
            ClientError::Unanswered => ClientError::Unanswered,
            other => ClientError::Internal(other.to_string()),
        })
    }
}

/// First payload, then a second approval that blocks until the test releases
/// it, so the pending phase can be observed.
struct BlockingSource {
    first: Mutex<Option<ClientOutput>>,
    second: Mutex<Option<ClientOutput>>,
    gate: Arc<tokio::sync::Notify>,
}

#[async_trait]
impl SessionSource for BlockingSource {
    async fn acquire(&self) -> Result<ClientOutput, ClientError> {
        if let Some(first) = self.first.lock().unwrap().take() {
            return Ok(first);
        }
        self.gate.notified().await;
        self.second
            .lock()
            .unwrap()
            .take()
            .ok_or_else(|| ClientError::Internal("second payload was already used".into()))
    }
}

struct Harness {
    _dir: TempDir,
    state: Arc<BrokerState>,
    socket: PathBuf,
    shutdown: watch::Sender<bool>,
    server: tokio::task::JoinHandle<()>,
}

impl Drop for Harness {
    fn drop(&mut self) {
        let _ = self.shutdown.send(true);
        self.server.abort();
    }
}

async fn harness(outputs: Vec<ClientOutput>) -> Harness {
    harness_with(Box::new(StubSource::new(outputs))).await
}

async fn harness_with(source: Box<dyn SessionSource>) -> Harness {
    harness_with_policy(source, policy()).await
}

async fn harness_with_policy(source: Box<dyn SessionSource>, policy: BrokerPolicy) -> Harness {
    let dir = TempDir::new().unwrap();
    let socket = socket_path(&dir);
    let state = Arc::new(BrokerState::new(source, None, policy));
    state.start().await.unwrap();
    let mut listener = ipc::Listener::bind(&socket).await.unwrap();
    let (shutdown, receiver) = watch::channel(false);
    let server = {
        let state = state.clone();
        tokio::spawn(async move {
            let _ = state.serve(&mut listener, receiver).await;
        })
    };
    Harness {
        _dir: dir,
        state,
        socket,
        shutdown,
        server,
    }
}

async fn request(harness: &Harness, line: &str) -> serde_json::Value {
    let raw = ipc::request(
        &harness.socket,
        line,
        Duration::from_secs(1),
        Duration::from_secs(5),
    )
    .await
    .unwrap();
    let text = std::str::from_utf8(&raw).unwrap();
    assert_eq!(
        text.lines().count(),
        1,
        "one JSON line per response: {text}"
    );
    serde_json::from_str(text).unwrap()
}

/// Without a live lease there is nothing to send to the server, so the broker
/// must refuse before it opens a connection.
#[tokio::test]
async fn the_catalog_needs_a_live_lease_and_a_proxy_route() {
    let expired = harness(vec![payload(
        "hcl_lease_expired",
        "s3cret",
        ChronoDuration::seconds(-1),
    )])
    .await;
    let answer = request(&expired, "GET /catalog?v=1").await;
    assert_eq!(answer["ok"], false);
    assert!(is_lease_code(&answer["error"]["code"]));

    // A direct-only lease has no route the server could answer for.
    let direct = harness(vec![ClientOutput {
        lease_expires_at: None,
        proxies: BTreeMap::new(),
        secrets: BTreeMap::from([("LOCAL_DB_PASS".to_string(), "s3cret".to_string())]),
    }])
    .await;
    let answer = request(&direct, "GET /catalog?v=1").await;
    assert_eq!(answer["ok"], false);
    assert_eq!(answer["error"]["code"], "route_not_allowed");
}

#[tokio::test]
async fn token_is_served_from_memory_and_scoped_to_the_route() {
    let harness = harness(vec![payload(
        "hcl_lease_test",
        "s3cret",
        ChronoDuration::minutes(10),
    )])
    .await;

    let token = request(&harness, "GET /token?route=openai&v=1").await;
    assert_eq!(token["v"], 1);
    assert_eq!(token["access_token"], "hcl_lease_test");
    let expires_in = token["expires_in"].as_u64().unwrap();
    assert!((540..=600).contains(&expires_in), "{expires_in}");
    assert!(
        !token.to_string().contains("s3cret"),
        "the real secret must never be handed out"
    );

    let other = request(&harness, "GET /token?route=anthropic&v=1").await;
    assert_eq!(other["error"]["code"], "route_not_allowed");
    assert!(!other.to_string().contains("s3cret"));
}

#[tokio::test]
async fn secrets_are_handed_out_exactly_once() {
    let harness = harness(vec![payload(
        "hcl_lease_test",
        "s3cret",
        ChronoDuration::minutes(10),
    )])
    .await;

    let first = request(&harness, "GET /secrets?v=1").await;
    assert_eq!(first["secrets"]["LOCAL_DB_PASS"], "s3cret");

    let second = request(&harness, "GET /secrets?v=1").await;
    assert_eq!(second["secrets"], serde_json::json!({}));
}

#[tokio::test]
async fn platform_secrets_stay_readable_for_the_whole_lease() {
    let mut custom = policy();
    custom.platform_secrets = vec!["TELEGRAM_BOT_TOKEN".to_string()];
    let output = ClientOutput {
        lease_expires_at: None,
        proxies: BTreeMap::new(),
        secrets: BTreeMap::from([
            ("LOCAL_DB_PASS".to_string(), "s3cret".to_string()),
            (
                "TELEGRAM_BOT_TOKEN".to_string(),
                "123:bot-token".to_string(),
            ),
        ]),
    };
    let harness = harness_with_policy(Box::new(StubSource::new(vec![output])), custom).await;

    for _ in 0..3 {
        let answer = request(&harness, "GET /platform-secret?name=TELEGRAM_BOT_TOKEN&v=1").await;
        assert_eq!(answer["v"], 1);
        assert_eq!(answer["name"], "TELEGRAM_BOT_TOKEN");
        assert_eq!(answer["value"], "123:bot-token");
    }

    // The startup credential is not part of the one-shot set any more.
    let secrets = request(&harness, "GET /secrets?v=1").await;
    assert_eq!(secrets["secrets"]["LOCAL_DB_PASS"], "s3cret");
    assert!(secrets["secrets"].get("TELEGRAM_BOT_TOKEN").is_none());
    let again = request(&harness, "GET /secrets?v=1").await;
    assert_eq!(again["secrets"], serde_json::json!({}));

    // Only names the profile lists are readable this way.
    let other = request(&harness, "GET /platform-secret?name=LOCAL_DB_PASS&v=1").await;
    assert_eq!(other["error"]["code"], "platform_secret_not_allowed");
    assert!(!other.to_string().contains("s3cret"));

    // Listed but absent from this lease: a distinct code, not a silent empty
    // value — the caller must know the difference between "not allowed" and
    // "the server did not send it".
    let mut custom = policy();
    custom.platform_secrets = vec!["MISSING_NAME".to_string()];
    let harness = harness_with_policy(
        Box::new(StubSource::new(vec![ClientOutput {
            lease_expires_at: None,
            proxies: BTreeMap::new(),
            secrets: BTreeMap::from([("LOCAL_DB_PASS".to_string(), "s3cret".to_string())]),
        }])),
        custom,
    )
    .await;
    let missing = request(&harness, "GET /platform-secret?name=MISSING_NAME&v=1").await;
    assert_eq!(missing["error"]["code"], "platform_secret_unavailable");
}

#[tokio::test]
async fn platform_secrets_outlive_the_lease_but_not_a_revoke() {
    let mut custom = policy();
    custom.platform_secrets = vec!["TELEGRAM_BOT_TOKEN".to_string()];
    // The lease is already over: the bootstrap credential must still be served,
    // otherwise the bot token is gone exactly when it is needed to approve the
    // next lease.
    let expired = ClientOutput {
        lease_expires_at: Some(Utc::now() - ChronoDuration::seconds(1)),
        proxies: BTreeMap::from([(
            "openai".to_string(),
            ProxyLease {
                base_url: "https://vault.example.com:8443/proxy/openai/v1".to_string(),
                lease_token: "hcl_lease_test".to_string(),
            },
        )]),
        secrets: BTreeMap::from([(
            "TELEGRAM_BOT_TOKEN".to_string(),
            "123:bot-token".to_string(),
        )]),
    };
    let harness =
        harness_with_policy(Box::new(StubSource::new(vec![expired])), custom.clone()).await;
    assert_eq!(
        request(&harness, "GET /platform-secret?name=TELEGRAM_BOT_TOKEN&v=1").await["value"],
        "123:bot-token"
    );
    // One-shot secrets stay lease-bound: only the bootstrap class ignores time.
    let secrets = request(&harness, "GET /secrets?v=1").await;
    assert_eq!(secrets["ok"], false);

    // An expiry (or a server restart, reported as an unknown token) must not
    // be treated as a revoke: that was the incident where the bot token died
    // together with the lease.
    harness
        .state
        .mark_unavailable("the lease expired", false)
        .await;
    assert_eq!(
        request(&harness, "GET /platform-secret?name=TELEGRAM_BOT_TOKEN&v=1").await["value"],
        "123:bot-token"
    );

    // An explicit revoke is a human decision and still kills the value.
    let live = ClientOutput {
        lease_expires_at: Some(Utc::now() + ChronoDuration::minutes(10)),
        proxies: BTreeMap::new(),
        secrets: BTreeMap::from([(
            "TELEGRAM_BOT_TOKEN".to_string(),
            "123:bot-token".to_string(),
        )]),
    };
    let harness = harness_with_policy(Box::new(StubSource::new(vec![live])), custom).await;
    assert_eq!(
        request(&harness, "GET /platform-secret?name=TELEGRAM_BOT_TOKEN&v=1").await["value"],
        "123:bot-token"
    );
    harness
        .state
        .mark_unavailable("revoked in the test", true)
        .await;
    let answer = request(&harness, "GET /platform-secret?name=TELEGRAM_BOT_TOKEN&v=1").await;
    assert_eq!(answer["ok"], false);
    assert!(is_lease_code(&answer["error"]["code"]));
}

#[tokio::test]
async fn health_reports_routes_and_expiry_but_no_values() {
    let harness = harness(vec![payload(
        "hcl_lease_test",
        "s3cret",
        ChronoDuration::minutes(10),
    )])
    .await;

    let health = request(&harness, "GET /health?v=1").await;
    assert_eq!(health["v"], 1);
    assert_eq!(health["ok"], true);
    assert_eq!(health["revoked"], false);
    assert_eq!(health["routes"], serde_json::json!(["openai"]));
    assert!(health["lease_expires_at"].is_string());
    assert!(!health.to_string().contains("hcl_lease_test"));
    assert!(!health.to_string().contains("s3cret"));
}

#[tokio::test]
async fn an_expired_lease_stops_issuing_tokens() {
    let harness = harness(vec![payload(
        "hcl_lease_test",
        "s3cret",
        ChronoDuration::minutes(-1),
    )])
    .await;

    let token = request(&harness, "GET /token?route=openai&v=1").await;
    assert!(is_lease_code(&token["error"]["code"]));
    let health = request(&harness, "GET /health?v=1").await;
    assert_eq!(health["ok"], false);
}

#[tokio::test]
async fn a_revoked_lease_stops_issuing_tokens() {
    let harness = harness(vec![payload(
        "hcl_lease_test",
        "s3cret",
        ChronoDuration::minutes(10),
    )])
    .await;

    harness
        .state
        .mark_unavailable("revoked in the test", true)
        .await;
    let token = request(&harness, "GET /token?route=openai&v=1").await;
    assert!(is_lease_code(&token["error"]["code"]));
    let health = request(&harness, "GET /health?v=1").await;
    assert_eq!(health["revoked"], true);
    assert_eq!(health["ok"], false);
    assert_eq!(health["state"], "denied");
}

#[tokio::test]
async fn an_unanswered_startup_keeps_the_broker_alive() {
    let calls = Arc::new(AtomicU64::new(0));
    let harness = harness_with(Box::new(CountingSource {
        calls: calls.clone(),
        first: Mutex::new(None),
        answer: ClientError::Unanswered,
    }))
    .await;

    assert_eq!(
        calls.load(Ordering::SeqCst),
        1,
        "startup asked exactly once"
    );
    let health = request(&harness, "GET /health?v=1").await;
    assert_eq!(health["ok"], false);
    assert_eq!(health["state"], "unanswered");

    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(calls.load(Ordering::SeqCst), 1, "startup must not retry");
}

#[tokio::test]
async fn an_early_revoke_is_sticky_even_on_chat_activity() {
    let harness = harness(vec![
        payload("hcl_lease_first", "old", ChronoDuration::minutes(10)),
        payload("hcl_lease_second", "new", ChronoDuration::minutes(60)),
    ])
    .await;

    // Revoked while the lease timestamp is still in the future: this is a human
    // decision, not an unanswered request.
    harness
        .state
        .mark_unavailable("revoked in the test", true)
        .await;
    assert_eq!(
        request(&harness, "POST /activity?v=1").await["state"],
        "denied"
    );
    assert!(is_lease_code(
        &request(&harness, "GET /token?route=openai&v=1").await["error"]["code"]
    ));

    // A manual renewal is the only way out.
    let renewed = request(&harness, "POST /renew?v=1").await;
    assert_eq!(renewed["ok"], true);
    assert_eq!(
        request(&harness, "GET /token?route=openai&v=1").await["access_token"],
        "hcl_lease_second"
    );
}

#[tokio::test]
async fn an_expired_lease_asks_again_only_after_a_new_chat_message() {
    let harness = harness(vec![
        payload("hcl_lease_first", "old", ChronoDuration::seconds(-1)),
        payload("hcl_lease_second", "new", ChronoDuration::minutes(60)),
    ])
    .await;

    // The lease is already past its timestamp: the first token request records
    // an unanswered approval but must not call Telegram on its own.
    assert!(is_lease_code(
        &request(&harness, "GET /token?route=openai&v=1").await["error"]["code"]
    ));
    assert_eq!(
        request(&harness, "GET /health?v=1").await["state"],
        "unanswered"
    );

    assert_eq!(
        request(&harness, "POST /activity?v=1").await["state"],
        "requested"
    );

    let mut healthy = false;
    for _ in 0..50 {
        let health = request(&harness, "GET /health?v=1").await;
        if health["ok"] == true && health["revoked"] == false {
            healthy = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(healthy, "chat activity must start exactly one approval");
    assert_eq!(
        request(&harness, "GET /token?route=openai&v=1").await["access_token"],
        "hcl_lease_second"
    );
}

#[tokio::test]
async fn an_unanswered_request_never_retries_on_its_own() {
    let calls = Arc::new(AtomicU64::new(0));
    let harness = harness_with(Box::new(CountingSource {
        calls: calls.clone(),
        first: Mutex::new(Some(payload(
            "hcl_lease_first",
            "old",
            ChronoDuration::seconds(-1),
        ))),
        answer: ClientError::Unanswered,
    }))
    .await;

    assert!(is_lease_code(
        &request(&harness, "GET /token?route=openai&v=1").await["error"]["code"]
    ));
    assert_eq!(
        request(&harness, "POST /activity?v=1").await["state"],
        "requested"
    );

    // One approval attempt, then silence: the old behaviour retried every
    // minute. Nothing may schedule another attempt.
    for _ in 0..20 {
        tokio::time::sleep(Duration::from_millis(100)).await;
        if calls.load(Ordering::SeqCst) >= 2 {
            break;
        }
    }
    for _ in 0..20 {
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(calls.load(Ordering::SeqCst), 2, "no background retry");
    }
    let health = request(&harness, "GET /health?v=1").await;
    assert_eq!(health["ok"], false);
    assert_eq!(health["state"], "unanswered");

    // A genuinely new message is a new decision and may ask once more.
    assert_eq!(
        request(&harness, "POST /activity?v=1").await["state"],
        "requested"
    );
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(calls.load(Ordering::SeqCst), 3);
}

#[tokio::test]
async fn activity_while_an_approval_is_pending_does_not_open_a_second_session() {
    let gate = Arc::new(tokio::sync::Notify::new());
    let harness = harness_with(Box::new(BlockingSource {
        first: Mutex::new(Some(payload(
            "hcl_lease_first",
            "old",
            ChronoDuration::seconds(-1),
        ))),
        second: Mutex::new(Some(payload(
            "hcl_lease_second",
            "new",
            ChronoDuration::minutes(60),
        ))),
        gate: gate.clone(),
    }))
    .await;
    assert!(is_lease_code(
        &request(&harness, "GET /token?route=openai&v=1").await["error"]["code"]
    ));
    assert_eq!(
        request(&harness, "POST /activity?v=1").await["state"],
        "requested"
    );
    assert_eq!(
        request(&harness, "POST /activity?v=1").await["state"],
        "pending"
    );

    gate.notify_one();
    let mut healthy = false;
    for _ in 0..50 {
        if request(&harness, "GET /health?v=1").await["ok"] == true {
            healthy = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(healthy);
    assert_eq!(
        request(&harness, "GET /token?route=openai&v=1").await["access_token"],
        "hcl_lease_second"
    );
}

#[tokio::test]
async fn renew_swaps_the_lease_without_restarting_clients() {
    let harness = harness(vec![
        payload("hcl_lease_first", "old", ChronoDuration::minutes(10)),
        payload("hcl_lease_second", "new", ChronoDuration::minutes(60)),
    ])
    .await;
    assert_eq!(
        request(&harness, "GET /token?route=openai&v=1").await["access_token"],
        "hcl_lease_first"
    );

    let renewed = request(&harness, "POST /renew?v=1").await;
    assert_eq!(renewed["ok"], true);
    assert!(renewed["lease_expires_at"].is_string());

    assert_eq!(
        request(&harness, "GET /token?route=openai&v=1").await["access_token"],
        "hcl_lease_second"
    );
    let secrets = request(&harness, "GET /secrets?v=1").await;
    assert_eq!(secrets["secrets"]["LOCAL_DB_PASS"], "new");
}

#[tokio::test]
async fn a_version_mismatch_is_an_explicit_error() {
    let harness = harness(vec![payload(
        "hcl_lease_test",
        "s3cret",
        ChronoDuration::minutes(10),
    )])
    .await;

    let response = request(&harness, "GET /secrets?v=2").await;
    assert_eq!(response["error"]["code"], "ipc_version_mismatch");
}

#[tokio::test]
async fn concurrent_key_cmds_share_one_lease() {
    let harness = Arc::new(
        harness(vec![payload(
            "hcl_lease_test",
            "s3cret",
            ChronoDuration::minutes(10),
        )])
        .await,
    );

    let mut tasks = Vec::new();
    for _ in 0..16 {
        let socket = harness.socket.clone();
        tasks.push(tokio::spawn(async move {
            ipc::request(
                &socket,
                "GET /token?route=openai&v=1",
                Duration::from_secs(1),
                Duration::from_secs(5),
            )
            .await
            .unwrap()
        }));
    }
    for task in tasks {
        let raw = task.await.unwrap();
        let text = std::str::from_utf8(&raw).unwrap();
        let parsed: serde_json::Value = serde_json::from_str(text).unwrap();
        assert_eq!(parsed["access_token"], "hcl_lease_test");
    }
}

#[tokio::test]
async fn a_missing_broker_is_reported_as_an_io_error() {
    let dir = TempDir::new().unwrap();
    let socket = socket_path(&dir);
    let error = ipc::request(
        &socket,
        "GET /token?route=openai&v=1",
        Duration::from_millis(200),
        Duration::from_millis(200),
    )
    .await
    .unwrap_err();
    assert!(
        matches!(
            error.kind(),
            std::io::ErrorKind::NotFound | std::io::ErrorKind::TimedOut
        ),
        "{error}"
    );
}

fn client_config(dir: &Path, socket: &Path) -> PathBuf {
    let path = dir.join("vault.yaml");
    let log = dir.join("client.log");
    let body = format!(
        r#"
server_url: "https://vault.example.com:8443"
client_id: "hermes-test"
auth_token: "hcl_v1_test"
tls:
  verify_platform_roots: false
  pin_sha256: ["AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"]
broker:
  socket: '{socket}'
log:
  level: "error"
  file: '{log}'
"#,
        socket = socket.display(),
        log = log.display()
    );
    std::fs::write(&path, body).unwrap();
    path
}

fn run_client(args: &[&str]) -> std::process::Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_vault-client"));
    command.args(args);
    command.env_remove("HCL_CLIENT_CONFIG");
    command.env_remove("RUST_LOG");
    command.output().unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_activity_mode_prints_only_the_broker_state() {
    let harness = harness(vec![payload(
        "hcl_lease_test",
        "s3cret",
        ChronoDuration::minutes(10),
    )])
    .await;
    let dir = TempDir::new().unwrap();
    let config = client_config(dir.path(), &harness.socket);

    let output = run_client(&["--config", config.to_str().unwrap(), "--activity"]);
    assert_eq!(output.status.code(), Some(0), "{:?}", output);
    let text = String::from_utf8(output.stdout).unwrap();
    assert_eq!(text.lines().count(), 1, "{text}");
    let parsed: serde_json::Value = serde_json::from_str(text.trim_end()).unwrap();
    assert_eq!(parsed["state"], "active");
    assert!(!text.contains("hcl_lease_test"));
    assert!(!text.contains("s3cret"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_renew_mode_asks_once_and_reports_silence_as_timeout() {
    let calls = Arc::new(AtomicU64::new(0));
    let harness = harness_with(Box::new(CountingSource {
        calls: calls.clone(),
        first: Mutex::new(None),
        answer: ClientError::Unanswered,
    }))
    .await;
    let dir = TempDir::new().unwrap();
    let config = client_config(dir.path(), &harness.socket);

    let output = run_client(&["--config", config.to_str().unwrap(), "--renew"]);
    assert_eq!(output.status.code(), Some(7), "{:?}", output);
    assert_eq!(
        calls.load(Ordering::SeqCst),
        2,
        "startup and one manual renew"
    );
    let text = String::from_utf8(output.stdout).unwrap();
    assert!(!text.contains("hcl_lease_"), "{text}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_token_mode_prints_only_the_key_cmd_object() {
    let harness = harness(vec![payload(
        "hcl_lease_test",
        "s3cret",
        ChronoDuration::minutes(10),
    )])
    .await;
    let dir = TempDir::new().unwrap();
    let config = client_config(dir.path(), &harness.socket);

    let output = run_client(&[
        "--config",
        config.to_str().unwrap(),
        "--token",
        "--route",
        "openai",
    ]);
    assert_eq!(output.status.code(), Some(0), "{:?}", output);
    let text = String::from_utf8(output.stdout).unwrap();
    assert_eq!(text.lines().count(), 1, "{text}");
    assert!(text.ends_with('\n'));
    let parsed: serde_json::Value = serde_json::from_str(text.trim_end()).unwrap();
    assert_eq!(parsed["access_token"], "hcl_lease_test");
    assert!(parsed["expires_in"].as_u64().unwrap() > 0);
    assert_eq!(parsed.as_object().unwrap().len(), 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_token_mode_exits_five_when_the_lease_is_gone() {
    let harness = harness(vec![payload(
        "hcl_lease_test",
        "s3cret",
        ChronoDuration::minutes(10),
    )])
    .await;
    harness
        .state
        .mark_unavailable("revoked in the test", true)
        .await;
    let dir = TempDir::new().unwrap();
    let config = client_config(dir.path(), &harness.socket);

    let output = run_client(&[
        "--config",
        config.to_str().unwrap(),
        "--token",
        "--route",
        "openai",
    ]);
    assert_eq!(output.status.code(), Some(5));
    assert!(
        output.stdout.is_empty(),
        "failing key_cmd must print nothing"
    );
    assert!(!output.stderr.is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_token_mode_exits_four_without_a_broker() {
    let dir = TempDir::new().unwrap();
    let socket = socket_path(&dir);
    let config = client_config(dir.path(), &socket);

    let output = run_client(&[
        "--config",
        config.to_str().unwrap(),
        "--token",
        "--route",
        "openai",
    ]);
    assert_eq!(output.status.code(), Some(4));
    assert!(output.stdout.is_empty());
    assert!(!output.stderr.is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_secrets_mode_prints_one_object_and_drains_the_broker() {
    let harness = harness(vec![payload(
        "hcl_lease_test",
        "s3cret",
        ChronoDuration::minutes(10),
    )])
    .await;
    let dir = TempDir::new().unwrap();
    let config = client_config(dir.path(), &harness.socket);

    let output = run_client(&["--config", config.to_str().unwrap(), "--secrets"]);
    assert_eq!(output.status.code(), Some(0));
    let text = String::from_utf8(output.stdout).unwrap();
    assert_eq!(text, "{\"LOCAL_DB_PASS\":\"s3cret\"}\n");

    let second = run_client(&["--config", config.to_str().unwrap(), "--secrets"]);
    assert_eq!(second.status.code(), Some(0));
    assert_eq!(String::from_utf8(second.stdout).unwrap(), "{}\n");
}

/// Interpreter that can actually run a script, resolved to an absolute path.
///
/// Probing by name is not enough on Windows: the Microsoft Store installs
/// `python3.exe` as an *app-execution alias*. Running it through a shell works,
/// but `CreateProcess` on that path fails intermittently with
/// `ERROR_ACCESS_DENIED` (1920) — the alias resolves at spawn time and the reparse
/// point is not always ready. Resolve the name to a real file first and skip the
/// `WindowsApps` stubs, then prefer the newest major version.
fn python() -> Option<std::path::PathBuf> {
    const PROBE: &str = "import sys; print(sys.version_info[0])";
    let mut usable: Vec<(std::path::PathBuf, u32)> = ["python3", "python", "py"]
        .into_iter()
        .flat_map(resolve_candidates)
        .filter_map(|path| {
            let output = Command::new(&path).arg("-c").arg(PROBE).output().ok()?;
            if !output.status.success() {
                return None;
            }
            let major = String::from_utf8_lossy(&output.stdout)
                .trim()
                .parse()
                .ok()?;
            Some((path, major))
        })
        .collect();
    usable.sort_by_key(|(_, major)| std::cmp::Reverse(*major));
    usable.into_iter().map(|(path, _)| path).next()
}

/// Every real executable behind a bare name, skipping Windows Store aliases.
fn resolve_candidates(name: &'static str) -> Vec<std::path::PathBuf> {
    #[cfg(windows)]
    {
        let Ok(output) = Command::new("where").arg(name).output() else {
            return Vec::new();
        };
        String::from_utf8_lossy(&output.stdout)
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty())
            .filter(|line| !line.to_lowercase().contains("windowsapps"))
            .map(std::path::PathBuf::from)
            .collect()
    }
    #[cfg(not(windows))]
    {
        Command::new("sh")
            .arg("-c")
            .arg(format!("command -v {name}"))
            .output()
            .ok()
            .map(|output| {
                String::from_utf8_lossy(&output.stdout)
                    .lines()
                    .map(str::trim)
                    .filter(|line| !line.is_empty())
                    .map(std::path::PathBuf::from)
                    .collect()
            })
            .unwrap_or_default()
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_hermes_plugin_reads_direct_secrets_over_the_same_ipc() {
    let Some(python) = python() else {
        eprintln!("no usable python interpreter; skipping the plugin check");
        return;
    };
    let harness = harness(vec![payload(
        "hcl_lease_test",
        "s3cret",
        ChronoDuration::minutes(10),
    )])
    .await;
    let script =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../integrations/hermes/secrets_hcl.py");

    let output = Command::new(&python)
        .arg(script)
        .arg("--socket")
        .arg(&harness.socket)
        .output()
        .unwrap();
    assert_eq!(
        output.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let text = String::from_utf8(output.stdout).unwrap();
    let parsed: serde_json::Value = serde_json::from_str(text.trim_end()).unwrap();
    assert_eq!(parsed["secrets"]["LOCAL_DB_PASS"], "s3cret");
    assert_eq!(parsed["v"], 1);
}

#[tokio::test]
async fn direct_only_leases_hand_out_secrets_once_without_an_expiry() {
    let harness = harness(vec![ClientOutput {
        lease_expires_at: None,
        proxies: BTreeMap::new(),
        secrets: BTreeMap::from([("LOCAL_DB_PASS".to_string(), "s3cret".to_string())]),
    }])
    .await;

    let first = request(&harness, "GET /secrets?v=1").await;
    assert_eq!(first["secrets"]["LOCAL_DB_PASS"], "s3cret");

    let second = request(&harness, "GET /secrets?v=1").await;
    assert_eq!(second["secrets"].as_object().unwrap().len(), 0);
}

#[tokio::test]
async fn a_revoked_broker_stops_handing_out_direct_secrets() {
    let harness = harness(vec![payload(
        "hcl_lease_test",
        "s3cret",
        ChronoDuration::minutes(10),
    )])
    .await;
    harness
        .state
        .mark_unavailable("revoked in the test", true)
        .await;

    let response = request(&harness, "GET /secrets?v=1").await;
    assert!(is_lease_code(&response["error"]["code"]));
    assert!(!response.to_string().contains("s3cret"));
}

#[tokio::test]
async fn an_oversized_secret_set_is_an_explicit_error_not_a_truncated_answer() {
    // `MAX_LINE` is 256 KiB (raised for `GET /catalog`), so the set must be
    // larger than that to exercise the refusal rather than the transport.
    let huge = "x".repeat(300 * 1024);
    let harness = harness(vec![payload(
        "hcl_lease_test",
        &huge,
        ChronoDuration::minutes(10),
    )])
    .await;

    let response = request(&harness, "GET /secrets?v=1").await;
    assert_eq!(response["error"]["code"], "internal");
    assert!(!response.to_string().contains("xxxx"));
}

/// The broker reports "expired" and "revoked" separately now; either is a lease
/// that cannot be used, which is what these assertions care about.
fn is_lease_code(value: &serde_json::Value) -> bool {
    matches!(
        value.as_str(),
        Some("lease_expired") | Some("lease_revoked") | Some("lease_expired_or_revoked")
    )
}

/// `auto_renew` is the difference between a host that renews itself and one
/// that dies silently when the lease runs out. With it on, the broker opens the
/// approval request *before* expiry (renew_before); with it off the request is
/// never made — which is what left the live stand dead for hours with no card in
/// Telegram.
#[tokio::test]
async fn auto_renew_asks_before_expiry_and_off_means_never() {
    // A lease that expires in 2 s, renew_before 60 s: the window is already open.
    let calls = Arc::new(AtomicU64::new(0));
    let source = CountingSource {
        calls: calls.clone(),
        first: Mutex::new(Some(payload(
            "hcl_lease_short",
            "s3cret",
            ChronoDuration::seconds(2),
        ))),
        answer: ClientError::Unanswered,
    };
    let dir = TempDir::new().unwrap();
    let socket = socket_path(&dir);
    let mut auto = policy();
    auto.auto_renew = true;
    auto.renew_before = Duration::from_secs(60);
    let state = Arc::new(BrokerState::new(Box::new(source), None, auto));
    state.start().await.unwrap();
    let mut listener = ipc::Listener::bind(&socket).await.unwrap();
    let (shutdown, receiver) = watch::channel(false);
    let server = {
        let state = state.clone();
        tokio::spawn(async move {
            let _ = state.serve(&mut listener, receiver).await;
        })
    };

    // Startup consumed one payload; the renewal loop must ask on its own.
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    while calls.load(Ordering::SeqCst) < 2 {
        assert!(
            std::time::Instant::now() < deadline,
            "auto_renew never asked for a renewal (calls={})",
            calls.load(Ordering::SeqCst)
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let _ = shutdown.send(true);
    server.abort();

    // The same setup with auto_renew off must stay quiet.
    let calls = Arc::new(AtomicU64::new(0));
    let source = CountingSource {
        calls: calls.clone(),
        first: Mutex::new(Some(payload(
            "hcl_lease_short",
            "s3cret",
            ChronoDuration::seconds(2),
        ))),
        answer: ClientError::Unanswered,
    };
    // Keep the temp dir alive: on POSIX the socket lives inside it and binding
    // fails with ENOENT if the directory is already gone.
    let manual_dir = TempDir::new().unwrap();
    let socket = socket_path(&manual_dir);
    let mut manual = policy();
    manual.auto_renew = false;
    manual.renew_before = Duration::from_secs(60);
    let state = Arc::new(BrokerState::new(Box::new(source), None, manual));
    state.start().await.unwrap();
    let mut listener = ipc::Listener::bind(&socket).await.unwrap();
    let (shutdown, receiver) = watch::channel(false);
    let server = {
        let state = state.clone();
        tokio::spawn(async move {
            let _ = state.serve(&mut listener, receiver).await;
        })
    };
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert_eq!(
        calls.load(Ordering::SeqCst),
        1,
        "auto_renew is off: only the startup request may have happened"
    );
    let _ = shutdown.send(true);
    server.abort();
}
