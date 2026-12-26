//! `hcl write-hermes-config` end to end: the catalog arrives over the broker's
//! local IPC (a stub here), and the Hermes `config.yaml` it writes must carry a
//! fully quoted `key_cmd` and `ssl_ca_cert`.
//!
//! These assertions cover the two 1.2.x regressions that cost hours: an
//! unquoted `C:\Program Files\...` in `key_cmd` never starts under Hermes'
//! `subprocess.run(shell=True)`, and a missing `ssl_ca_cert` fails every turn
//! as "Provider temporarily unavailable".

use std::path::{Path, PathBuf};
use std::process::Command;

use serde_yaml::Value;

fn hcl() -> &'static str {
    env!("CARGO_BIN_EXE_hcl")
}

/// The socket the CLI derives from the client id, exactly like
/// `hcl_config::v2::default_socket`.
///
/// `$XDG_RUNTIME_DIR` is set for the child on POSIX so the test never touches
/// the real runtime dir; the client id is unique per test, which also keeps
/// Windows named pipes apart.
fn broker_socket(runtime_dir: &Path, client_id: &str) -> PathBuf {
    if cfg!(windows) {
        PathBuf::from(format!(r"\\.\pipe\hcl-{client_id}"))
    } else {
        runtime_dir.join("hcl").join(format!("{client_id}.sock"))
    }
}

fn document() -> serde_json::Value {
    serde_json::json!({
        "version": 1,
        "label": "HCL",
        "default_model": "gpt-6-sol",
        "routes": [
            {"name": "openai", "base_url": "https://vault.example.com:9443/proxy/openai/v1",
             "path_prefix": "/v1/"}
        ],
        "models": [
            {"id": "gpt-6-sol", "route": "openai", "display_name": "GPT-6 Sol",
             "api_mode": "chat_completions", "context_length": 272000,
             "max_output_tokens": 64000,
             "capabilities": {"vision": true, "tools": true, "reasoning": true},
             "thinking": {"supported": ["none", "low", "medium", "high"],
                          "default": "medium", "wire": "reasoning_effort"}}
        ]
    })
}

/// Serves exactly one `GET /catalog` request and answers with the document,
/// over the real transport (a `0600` Unix socket or a Windows named pipe).
///
/// The returned receiver fires once the socket is bound; `fixture` waits on it
/// before spawning the CLI, so a loaded CI runner cannot race connect against
/// bind (`broker is unavailable: No such file or directory`).
fn serve_one_catalog(
    socket: PathBuf,
) -> (std::thread::JoinHandle<()>, std::sync::mpsc::Receiver<()>) {
    let (ready_tx, ready_rx) = std::sync::mpsc::channel();
    let handle = std::thread::spawn(move || {
        let response = serde_json::json!({"v": 1, "catalog": document()}).to_string();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime");
        runtime.block_on(async move {
            #[cfg(windows)]
            let mut server = {
                use tokio::net::windows::named_pipe::ServerOptions;
                let server = ServerOptions::new()
                    .first_pipe_instance(true)
                    .create(&socket)
                    .expect("named pipe");
                ready_tx.send(()).expect("ready receiver");
                server.connect().await.expect("connect");
                server
            };
            #[cfg(unix)]
            let mut server = {
                let listener = tokio::net::UnixListener::bind(&socket).expect("bind socket");
                ready_tx.send(()).expect("ready receiver");
                listener.accept().await.expect("accept").0
            };
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            let mut buffer = [0u8; 1024];
            let read = server.read(&mut buffer).await.expect("read");
            let request = String::from_utf8_lossy(&buffer[..read]).to_string();
            assert!(
                request.contains("GET /catalog?v=1"),
                "the CLI must ask for the catalog, got {request:?}"
            );
            server.write_all(response.as_bytes()).await.expect("write");
            server.flush().await.expect("flush");
        });
    });
    (handle, ready_rx)
}

struct Fixture {
    dir: tempfile::TempDir,
    config: PathBuf,
    target: PathBuf,
    _server: std::thread::JoinHandle<()>,
}

/// Writes a `client.toml` + `ca.pem` pair and starts the one-shot broker.
fn fixture(client_id: &str) -> Fixture {
    let dir = tempfile::tempdir().expect("tempdir");
    let socket = broker_socket(dir.path(), client_id);
    if !cfg!(windows) {
        let parent = socket.parent().expect("socket parent");
        std::fs::create_dir_all(parent).expect("runtime dir");
    }
    let config = dir.path().join("client.toml");
    std::fs::write(
        &config,
        format!(
            r#"server = "https://vault.example.com:9443"
token = "hcl_v1_test"
pin = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
client_id = "{client_id}"
"#
        ),
    )
    .expect("client.toml");
    std::fs::write(
        dir.path().join("ca.pem"),
        "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n",
    )
    .expect("ca.pem");
    let target = dir.path().join("config.yaml");
    std::fs::write(&target, USER_CONFIG).expect("hermes config");
    let (server, ready) = serve_one_catalog(socket);
    ready
        .recv_timeout(std::time::Duration::from_secs(5))
        .expect("broker socket bound");
    Fixture {
        dir,
        config,
        target,
        _server: server,
    }
}

impl Fixture {
    fn command(&self, extra: &[&str]) -> Command {
        let mut command = Command::new(hcl());
        command.args([
            "--config",
            &self.config.display().to_string(),
            "write-hermes-config",
            "--hermes-config",
            &self.target.display().to_string(),
        ]);
        command.args(extra);
        if !cfg!(windows) {
            command.env("XDG_RUNTIME_DIR", self.dir.path());
        }
        // `$HERMES_HOME` must never leak in from the developer's shell: the
        // default-path behaviour is tested explicitly below.
        command.env("HERMES_HOME", "");
        command
    }
}

const USER_CONFIG: &str = r#"# hand-written
version: 12
ui:
  theme: dark
providers:
  mine:
    base_url: https://example.com/v1
    key_env: MINE
"#;

fn parse(path: &Path) -> Value {
    serde_yaml::from_str(&std::fs::read_to_string(path).expect("read config")).expect("yaml")
}

fn at<'a>(root: &'a Value, path: &[&str]) -> Option<&'a Value> {
    let mut current = root;
    for part in path {
        current = current
            .as_mapping()?
            .get(Value::String((*part).to_string()))?;
    }
    Some(current)
}

#[test]
fn write_hermes_config_quotes_key_cmd_and_sets_ssl_ca_cert() {
    let fixture = fixture("hermes-write-one");
    let output = fixture.command(&[]).output().expect("run hcl");
    assert!(
        output.status.success(),
        "hcl failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    // The machine-readable summary goes to stdout, one JSON object.
    let summary: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("JSON summary on stdout");
    assert_eq!(summary["ok"], true);
    assert_eq!(summary["written"], true);
    assert_eq!(summary["changed"], true);
    assert_eq!(summary["providers"][0], "hcl");

    let root = parse(&fixture.target);
    let key_cmd = at(&root, &["providers", "hcl", "key_cmd"])
        .expect("provider hcl")
        .as_str()
        .expect("key_cmd is a string");
    assert!(
        key_cmd.starts_with('"') && key_cmd.ends_with('"'),
        "both the binary and the config path must be quoted: {key_cmd}"
    );
    assert!(
        key_cmd.contains("\" token --provider openai --ensure --config \""),
        "the quoted binary must be followed by the route, --ensure and the quoted config: {key_cmd}"
    );
    // The config path is absolute, so Hermes can run it from any cwd.
    assert!(
        key_cmd.contains(fixture.config.display().to_string().as_str()),
        "key_cmd must carry the client config: {key_cmd}"
    );
    // The private CA reaches Hermes, or every turn fails in the handshake.
    assert_eq!(
        at(&root, &["providers", "hcl", "ssl_ca_cert"])
            .expect("ssl_ca_cert")
            .as_str(),
        Some(
            fixture
                .dir
                .path()
                .join("ca.pem")
                .display()
                .to_string()
                .as_str()
        )
    );
    // Unknown user keys survive untouched.
    assert_eq!(at(&root, &["ui", "theme"]).unwrap().as_str(), Some("dark"));
    assert_eq!(
        at(&root, &["providers", "mine", "key_env"])
            .unwrap()
            .as_str(),
        Some("MINE")
    );
    // The catalog default is selected on a file that had no choice yet.
    assert_eq!(
        at(&root, &["model", "provider"]).unwrap().as_str(),
        Some("hcl")
    );
    assert_eq!(
        at(&root, &["model", "default"]).unwrap().as_str(),
        Some("gpt-6-sol")
    );
}

#[test]
fn write_hermes_config_dry_run_leaves_the_file_alone() {
    let fixture = fixture("hermes-write-dry");
    let before = std::fs::read(&fixture.target).expect("read");
    let output = fixture.command(&["--dry-run"]).output().expect("run hcl");
    assert!(
        output.status.success(),
        "hcl failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let summary: serde_json::Value = serde_json::from_slice(&output.stdout).expect("summary");
    assert_eq!(summary["changed"], true);
    assert_eq!(summary["written"], false);
    assert_eq!(std::fs::read(&fixture.target).expect("read"), before);
}

#[test]
fn write_hermes_config_pins_thinking_on_request() {
    let fixture = fixture("hermes-write-pin");
    let output = fixture
        .command(&["--pin-thinking"])
        .output()
        .expect("run hcl");
    assert!(
        output.status.success(),
        "hcl failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let root = parse(&fixture.target);
    // Opt-in only: the global level is seeded, and the per-model override
    // comes from the catalog default.
    assert_eq!(
        at(&root, &["agent", "reasoning_effort"]).unwrap().as_str(),
        Some("medium")
    );
    assert_eq!(
        at(&root, &["agent", "reasoning_overrides", "gpt-6-sol"])
            .unwrap()
            .as_str(),
        Some("medium")
    );
}

#[test]
fn write_hermes_config_keeps_crlf() {
    // A Windows config must not flip line endings on every run.
    let fixture = fixture("hermes-write-crlf");
    let crlf = USER_CONFIG.replace('\n', "\r\n");
    std::fs::write(&fixture.target, &crlf).expect("write CRLF config");

    let output = fixture.command(&[]).output().expect("run hcl");
    assert!(
        output.status.success(),
        "hcl failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let written = std::fs::read_to_string(&fixture.target).expect("read");
    assert!(written.contains("\r\n"), "CRLF must survive the merge");
    assert!(
        !written.replace("\r\n", "").contains('\n'),
        "no bare LF may be left behind"
    );
}

#[test]
fn write_hermes_config_defaults_to_hermes_home() {
    // `$HERMES_HOME/config.yaml` is the documented default; nothing is passed
    // with `--hermes-config` here.
    let fixture = fixture("hermes-write-home");
    let hermes_home = fixture.dir.path().join("hermes-home");
    std::fs::create_dir_all(&hermes_home).expect("hermes home");
    std::fs::write(hermes_home.join("config.yaml"), USER_CONFIG).expect("config");

    let mut command = Command::new(hcl());
    command.args([
        "--config",
        &fixture.config.display().to_string(),
        "write-hermes-config",
    ]);
    command.env("HERMES_HOME", &hermes_home);
    if !cfg!(windows) {
        command.env("XDG_RUNTIME_DIR", fixture.dir.path());
    }
    let output = command.output().expect("run hcl");
    assert!(
        output.status.success(),
        "hcl failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let summary: serde_json::Value = serde_json::from_slice(&output.stdout).expect("summary");
    assert_eq!(
        summary["target"],
        hermes_home.join("config.yaml").display().to_string()
    );
    assert!(at(
        &parse(&hermes_home.join("config.yaml")),
        &["providers", "hcl"]
    )
    .is_some());
}

#[test]
fn write_hermes_config_is_reachable_without_a_broker() {
    // No broker: the command must fail with a message and write nothing, not
    // panic or print a half config.
    let dir = tempfile::tempdir().expect("tempdir");
    let config = dir.path().join("client.toml");
    std::fs::write(
        &config,
        r#"server = "https://vault.example.com:9443"
token = "hcl_v1_test"
pin = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
client_id = "hermes-no-broker"
"#,
    )
    .expect("client.toml");
    let target = dir.path().join("config.yaml");
    let mut command = Command::new(hcl());
    command.args([
        "--config",
        &config.display().to_string(),
        "write-hermes-config",
        "--hermes-config",
        &target.display().to_string(),
    ]);
    if !cfg!(windows) {
        command.env("XDG_RUNTIME_DIR", dir.path());
    }
    let output = command.output().expect("run hcl");
    assert!(!output.status.success());
    assert!(output.stdout.is_empty(), "no summary on failure");
    assert!(!target.exists(), "nothing may be written");
}

/// The generated `key_cmd` must name arguments this binary accepts.
///
/// Twice the generator and the CLI disagreed (1.2's `--token --route` spelling
/// survived into 2.0, where `token` is a subcommand and `--route` became
/// `--provider`), and Hermes answered every turn with "key_cmd exited 2" while
/// the writer itself reported success. This parses the written command the way
/// Hermes does — as words — and feeds them to `hcl` directly, so a stale flag
/// fails here instead of inside the agent.
#[test]
fn the_written_key_cmd_is_accepted_by_this_binary() {
    let fixture = fixture("hermes-keycmd");
    let output = fixture.command(&[]).output().expect("run hcl");
    assert!(
        output.status.success(),
        "hcl failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let root = parse(&fixture.target);
    let key_cmd = at(&root, &["providers", "hcl", "key_cmd"])
        .expect("provider hcl")
        .as_str()
        .expect("key_cmd is a string")
        .to_string();

    // Hermes runs the string through `shell=True`, so quoted paths are one word.
    let words = shell_words(&key_cmd);
    assert!(
        words.len() >= 2,
        "key_cmd must be a binary plus arguments: {key_cmd}"
    );
    let args: Vec<String> = words[1..].to_vec();
    let out = Command::new(hcl())
        .args(&args)
        .output()
        .expect("run hcl with the generated arguments");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        !stderr.contains("unexpected argument") && !stderr.contains("unrecognized subcommand"),
        "the generated key_cmd is rejected by hcl: {stderr}
  key_cmd: {key_cmd}"
    );
}

/// Splits a `key_cmd` the way a POSIX-ish shell does for the shape we emit:
/// double-quoted words keep spaces, unquoted words split on whitespace.
fn shell_words(line: &str) -> Vec<String> {
    let mut words = Vec::new();
    let mut current = String::new();
    let mut quoted = false;
    let mut started = false;
    for ch in line.chars() {
        match ch {
            '"' => {
                quoted = !quoted;
                started = true;
            }
            c if c.is_whitespace() && !quoted => {
                if started {
                    words.push(std::mem::take(&mut current));
                    started = false;
                }
            }
            c => {
                current.push(c);
                started = true;
            }
        }
    }
    if started {
        words.push(current);
    }
    words
}
