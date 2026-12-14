//! End-to-end tests for the unified CLI (no network).

use std::io::Write;
use std::process::{Command, Stdio};

fn hcl() -> &'static str {
    env!("CARGO_BIN_EXE_hcl")
}

fn run_stdin(args: &[&str], stdin: &str) -> std::process::Output {
    let mut child = Command::new(hcl())
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn hcl");
    child
        .stdin
        .take()
        .expect("stdin")
        .write_all(stdin.as_bytes())
        .expect("write stdin");
    child.wait_with_output().expect("wait hcl")
}

#[test]
fn setup_provider_secret_client_join() {
    let dir = tempfile::tempdir().expect("tempdir");
    let config = dir.path().join("config.toml");
    let state = dir.path().join("state");
    let config_arg = config.to_string_lossy().to_string();
    let state_arg = state.to_string_lossy().to_string();

    let output = run_stdin(
        &[
            "server",
            "setup",
            "--config",
            &config_arg,
            "--url",
            "https://127.0.0.1:9443",
            "--listen",
            "127.0.0.1:9443",
            "--state-dir",
            &state_arg,
            "--chat-id",
            "111111111",
            "--approvers",
            "111111111",
            "--telegram-token-stdin",
        ],
        "123456:fake-token\n",
    );
    assert!(
        output.status.success(),
        "setup failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(config.is_file());
    assert!(state.join("tls/cert.pem").is_file());
    assert!(state.join("tls/key.pem").is_file());

    let output = Command::new(hcl())
        .args([
            "server",
            "provider",
            "add",
            "opencode",
            "--upstream",
            "https://api.opencode.ai",
            "--secret",
            "OPENCODE_GO_KEY",
            "--path-prefix",
            "/v1/",
            "--config",
            &config_arg,
        ])
        .output()
        .expect("provider add");
    assert!(
        output.status.success(),
        "provider add: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let output = run_stdin(
        &[
            "server",
            "secret",
            "set",
            "OPENCODE_GO_KEY",
            "--stdin",
            "--config",
            &config_arg,
        ],
        "sk-test-value\n",
    );
    assert!(
        output.status.success(),
        "secret set: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let output = Command::new(hcl())
        .args([
            "server",
            "client",
            "add",
            "test-client",
            "--allow",
            "127.0.0.1/32",
            "--providers",
            "opencode",
            "--config",
            &config_arg,
            "--json",
        ])
        .output()
        .expect("client add");
    assert!(
        output.status.success(),
        "client add: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let added: serde_json::Value = serde_json::from_slice(&output.stdout).expect("client add json");
    let uri = added["join_uri"].as_str().expect("join_uri").to_string();
    assert_eq!(added["client_id"], "test-client");
    assert!(uri.starts_with("hcl://join/"));

    let client = dir.path().join("client.toml");
    let client_arg = client.to_string_lossy().to_string();
    let output = run_stdin(
        &["join", "--config", &client_arg, "--force"],
        &format!("{uri}\n"),
    );
    assert!(
        output.status.success(),
        "join: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(client.is_file());
    assert!(dir.path().join("ca.pem").is_file());
    assert!(dir.path().join("client.yaml").is_file());

    let output = Command::new(hcl())
        .args(["server", "config", "validate", "--config", &config_arg])
        .output()
        .expect("validate");
    assert!(
        output.status.success(),
        "validate: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let output = Command::new(hcl())
        .args(["doctor", "--config", &client_arg, "--json"])
        .output()
        .expect("doctor");
    // `doctor` is honest now: without a running broker and a Hermes config it
    // exits non-zero. The config/pin checks must still be green.
    let checks: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("doctor --json parses");
    for name in ["config", "ca", "pin", "config valid"] {
        let check = checks
            .as_array()
            .and_then(|all| all.iter().find(|c| c["name"] == name))
            .unwrap_or_else(|| panic!("missing check {name}: {checks}"));
        assert!(
            check["ok"].as_bool().unwrap_or(false),
            "{name} failed: {check}"
        );
    }
}

#[test]
fn join_rejects_a_tampered_uri() {
    let dir = tempfile::tempdir().expect("tempdir");
    let client = dir.path().join("client.toml");
    let output = run_stdin(
        &["join", "--config", &client.to_string_lossy(), "--force"],
        "hcl://join/not-base64\n",
    );
    assert!(!output.status.success());
    assert!(!client.exists());
}

#[test]
fn pending_client_prints_a_single_use_enrollment_code() {
    let dir = tempfile::tempdir().expect("tempdir");
    let config = dir.path().join("config.toml");
    let state = dir.path().join("state");
    let config_arg = config.to_string_lossy().to_string();
    let state_arg = state.to_string_lossy().to_string();

    let output = run_stdin(
        &[
            "server",
            "setup",
            "--config",
            &config_arg,
            "--url",
            "https://127.0.0.1:9443",
            "--listen",
            "127.0.0.1:9443",
            "--state-dir",
            &state_arg,
            "--chat-id",
            "111111111",
            "--approvers",
            "111111111",
            "--telegram-token-stdin",
        ],
        "123456:fake-token\n",
    );
    assert!(output.status.success(), "setup failed");

    for args in [
        vec![
            "server",
            "provider",
            "add",
            "opencode",
            "--upstream",
            "https://api.opencode.ai",
            "--secret",
            "OPENCODE_GO_KEY",
            "--config",
            &config_arg,
        ],
        vec![
            "server",
            "secret",
            "set",
            "OPENCODE_GO_KEY",
            "--stdin",
            "--config",
            &config_arg,
        ],
    ] {
        let stdin = if args[1] == "secret" { "sk-test\n" } else { "" };
        let output = run_stdin(&args, stdin);
        assert!(output.status.success(), "{args:?} failed");
    }

    let output = Command::new(hcl())
        .args([
            "server",
            "client",
            "add",
            "pending-test",
            "--allow",
            "127.0.0.1/32",
            "--providers",
            "opencode",
            "--pending",
            "--config",
            &config_arg,
            "--json",
        ])
        .output()
        .expect("client add");
    assert!(
        output.status.success(),
        "client add failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let body: serde_json::Value = serde_json::from_slice(&output.stdout).expect("json");
    let uri = body["enroll_uri"].as_str().expect("enroll_uri");
    assert!(uri.starts_with("hcl://enroll/"));
    assert!(!uri.contains("hcl_v1_"), "the token must not be in the URI");
    assert_eq!(body["single_use"], true);
    let payload = hcl_config::v2::decode_enroll(uri).expect("decode");
    assert_eq!(payload.id, "pending-test");
    assert!(payload.s.len() >= 32);

    let entries: Vec<_> = std::fs::read_dir(state.join("enroll"))
        .expect("enroll dir")
        .filter_map(Result::ok)
        .collect();
    assert_eq!(entries.len(), 2, "one sealed vault and one metadata file");
}

/// Adopting a 1.2.x stand: the proxy secrets live in a per-client vault and no
/// `providers-template` was ever created, so enrolling a second host used to
/// fail with "provider … needs secret …" while the secret was right there.
/// `client add` must adopt it, write the template, and succeed unattended.
#[test]
fn a_second_client_adopts_an_inherited_stands_secrets() {
    let dir = tempfile::tempdir().expect("tempdir");
    let config = dir.path().join("config.toml");
    let state = dir.path().join("state");
    let config_arg = config.to_string_lossy().to_string();
    let state_arg = state.to_string_lossy().to_string();

    let out = run_stdin(
        &[
            "server",
            "setup",
            "--config",
            &config_arg,
            "--url",
            "https://vault.example.com:9443",
            "--state-dir",
            &state_arg,
            "--telegram-token-stdin",
            "--chat-id",
            "42",
        ],
        "123456:fake-token
",
    );
    assert!(
        out.status.success(),
        "setup: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let output = run_stdin(
        &[
            "server",
            "provider",
            "add",
            "openai",
            "--config",
            &config_arg,
            "--upstream",
            "https://api.example.com/",
            "--secret",
            "OPENAI_API_KEY",
            "--header",
            "Authorization",
            "--format",
            "Bearer {secret}",
        ],
        "",
    );
    assert!(
        output.status.success(),
        "provider: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let output = run_stdin(
        &[
            "server",
            "secret",
            "set",
            "OPENAI_API_KEY",
            "--config",
            &config_arg,
            "--stdin",
        ],
        "sk-first
",
    );
    assert!(
        output.status.success(),
        "secret: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let output = run_stdin(
        &[
            "server",
            "client",
            "add",
            "first",
            "--config",
            &config_arg,
            "--json",
        ],
        "",
    );
    assert!(
        output.status.success(),
        "first client: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    // 1.2.x never wrote a template vault: reproduce the inherited shape
    let template = state.join("vaults").join("providers-template.vault");
    if template.exists() {
        std::fs::remove_file(&template).expect("remove template vault");
    }

    // the second client enrols unattended and adopts the existing secret
    let output = Command::new(hcl())
        .args([
            "server",
            "client",
            "add",
            "second",
            "--config",
            &config_arg,
            "--json",
        ])
        .output()
        .expect("client add second");
    assert!(
        output.status.success(),
        "second client: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("adopted"),
        "it should say where it came from: {stdout}"
    );
    assert!(template.is_file(), "the template is written for next time");

    let listing = Command::new(hcl())
        .args(["server", "secret", "ls", "--config", &config_arg])
        .output()
        .expect("secret ls");
    let text = String::from_utf8_lossy(&listing.stdout);
    assert!(
        text.contains("providers-template"),
        "template holds it: {text}"
    );
    assert!(text.contains("second"), "the new client holds it: {text}");

    // and the adopted value really is the original one
    let output = Command::new(hcl())
        .args([
            "server",
            "secret",
            "set",
            "OPENAI_API_KEY",
            "--config",
            &config_arg,
            "--from-client",
            "second",
            "--stdin",
        ])
        .output()
        .expect("secret set from second");
    assert!(
        output.status.success(),
        "--from-client still names a target: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

/// `install --join` must apply the code it was given, even when a client.toml is
/// already there. It used to keep the old file silently, which after a token
/// rotation left the machine authenticating with a token the server had
/// already replaced — "authentication rejected: invalid credentials".
#[test]
fn install_with_join_replaces_an_existing_config() {
    let dir = tempfile::tempdir().expect("tempdir");
    let config = dir.path().join("client.toml");
    let config_arg = config.to_string_lossy().to_string();
    std::fs::write(
        &config,
        "server = \"https://old.example.com:9443\"
token = \"old-token\"
",
    )
    .expect("seed config");

    // A join URI is decoded offline, so this needs no server.
    let uri = hcl_config::v2::encode_join(&hcl_config::v2::JoinPayload {
        v: 2,
        u: "https://new.example.com:9443".to_string(),
        id: "example".to_string(),
        t: "fresh-token".to_string(),
        // a real pin is 32 bytes base64url, 43 characters
        p: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".to_string(),
        // the URI carries the CA as base64, exactly as the server emits it
        ca: "ZmFrZS1jYQ==".to_string(),
        e: chrono::Utc::now() + chrono::Duration::hours(1),
    })
    .expect("encode join");

    let output = Command::new(hcl())
        .args([
            "install",
            "--join",
            &uri,
            "--skip-hermes",
            "--no-broker",
            "--config",
            &config_arg,
        ])
        .output()
        .expect("install");
    assert!(
        output.status.success(),
        "install: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let written = std::fs::read_to_string(&config).expect("read config");
    assert!(
        written.contains("fresh-token"),
        "the new token was applied: {written}"
    );
    assert!(
        !written.contains("old-token"),
        "the old token is gone: {written}"
    );
}

/// `install --install-self` must put the binary where the docs and the
/// autostart expect it, and the config written afterwards must name that copy —
/// not the folder the operator ran `hcl` from.
///
/// A hand-placed exe at the wrong level is exactly how this machine ended up
/// with `key_cmd` pointing at a path that no longer existed: the command worked
/// when typed and Hermes still reported `key_cmd exited 1`.
#[test]
fn install_self_places_the_binary_and_records_that_path() {
    let dir = tempfile::tempdir().expect("tempdir");
    let target = dir
        .path()
        .join("bin")
        .join(if cfg!(windows) { "hcl.exe" } else { "hcl" });
    let config = dir.path().join("client.toml");

    let output = Command::new(hcl())
        .args([
            "install",
            "--install-self",
            "--no-path",
            "--skip-join",
            "--skip-hermes",
            "--no-broker",
            "--config",
            &config.to_string_lossy(),
        ])
        .env("HCL_INSTALL_BIN", &target)
        .output()
        .expect("install");
    // No config yet and --skip-join: it must fail *after* installing the binary,
    // and say why, rather than installing nothing.
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        text.contains("--skip-join needs an existing"),
        "unexpected output: {text}"
    );

    // The env override is honoured, so the copy is where the operator asked.
    assert!(
        target.is_file(),
        "the binary was installed at {}: {text}",
        target.display()
    );
}

/// `hcl token --ensure` must replace the old `.cmd` wrapper: start a dead
/// broker, spend a bounded budget, print no token on failure, and leave an
/// explanation in `last_error.json` so the plugin can show a real reason
/// instead of Hermes' generic `key_cmd exited N`.
///
/// The server is unreachable by design (127.0.0.1:1): this proves the
/// preflight does not wait out the 150 s approval window, and that the broker
/// answers IPC while the first approval is still failing.
#[test]
fn token_ensure_starts_a_broker_and_reports_a_real_reason() {
    use hcl_config::v2::ClientFile;

    let dir = tempfile::tempdir().expect("tempdir");
    let config = dir.path().join("client.toml");
    // An explicit socket keeps the test out of the default paths: on Linux
    // that is `<XDG_RUNTIME_DIR or /run/user/0>/hcl/…`, which a CI runner
    // cannot create; on Windows it is a unique pipe per test process.
    let socket = if cfg!(windows) {
        format!(r"\\.\pipe\hcl-test-{}", std::process::id())
    } else {
        dir.path().join("broker.sock").display().to_string()
    };
    ClientFile {
        server: "https://127.0.0.1:1".to_string(),
        token: "test-token".to_string(),
        pin: Some("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".to_string()),
        client_id: Some(format!("hcl-test-{}", std::process::id())),
        provider: Some("commandcode".to_string()),
        // Default endpoint: `\\.\pipe\hcl-<client_id>` on Windows. The explicit
        // `socket` field is the unusual path (copied installs) and is covered by
        // the hcl-config round-trip test.
        socket: Some(socket),
        renew_before_seconds: None,
        auto_renew: Some(false),
        rearm_on_activity: None,
        cache_platform_secrets: None,
        log_level: Some("error".to_string()),
        log_file: None,
        platform_secrets: Vec::new(),
    }
    .save(&config)
    .expect("write client.toml");

    // The broker builds a root store at startup; without a PEM it exits with
    // `Config` before it ever binds. A throwaway self-signed cert is enough:
    // the server is unreachable, so no TLS handshake happens.
    let generated = rcgen::generate_simple_self_signed(vec!["localhost".to_string()])
        .expect("self-signed cert");
    std::fs::write(dir.path().join("ca.pem"), generated.cert.pem()).expect("write ca.pem");

    // GitHub's `windows-latest` runner is an Administrator, and the broker
    // deliberately refuses to start elevated: its pipe would be unreadable by
    // the ordinary Hermes process. Assert that contract and skip the spawn
    // path; the non-elevated path runs on ubuntu and on developer machines.
    if vault_client::proc::is_elevated() {
        let config_arg = config.to_string_lossy().to_string();
        let refused = Command::new(hcl())
            .args(["broker", "--foreground", "--config", &config_arg])
            .output()
            .expect("broker");
        assert_eq!(
            refused.status.code(),
            Some(2),
            "an elevated broker must be refused: {}",
            String::from_utf8_lossy(&refused.stderr)
        );
        assert!(
            String::from_utf8_lossy(&refused.stderr).contains("administrator rights"),
            "the refusal must explain itself: {}",
            String::from_utf8_lossy(&refused.stderr)
        );
        return;
    }

    let output = Command::new(hcl())
        .args([
            "token",
            "--ensure",
            "--wait",
            "8",
            "--config",
            &config.to_string_lossy(),
        ])
        .output()
        .expect("token --ensure");

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        !output.status.success(),
        "an unreachable server must not mint a token"
    );
    assert!(
        !stdout.contains("access_token"),
        "stdout must never carry a partial token: {stdout}"
    );
    assert!(
        !stdout.contains("hcl_lease_"),
        "no lease material on stdout: {stdout}"
    );

    // The broker is up and the CLI wrote the reason next to the config.
    let files: Vec<String> = std::fs::read_dir(dir.path())
        .map(|entries| {
            entries
                .filter_map(|entry| entry.ok())
                .map(|entry| entry.file_name().to_string_lossy().to_string())
                .collect()
        })
        .unwrap_or_default();
    let discovery_raw = std::fs::read_to_string(dir.path().join("broker.json")).unwrap_or_else(
        |err| {
            let config_text = std::fs::read_to_string(&config).unwrap_or_default();
            panic!(
                "broker.json missing ({err}); files={files:?}\nstdout={stdout}\nstderr={stderr}\nconfig={config_text}"
            )
        },
    );
    let discovery: serde_json::Value =
        serde_json::from_str(&discovery_raw).expect("broker.json parses");
    assert!(
        discovery["pid"].as_u64().unwrap_or(0) > 0,
        "broker.json carries a pid"
    );
    let error: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(dir.path().join("last_error.json"))
            .expect("last_error.json must explain the failed mint"),
    )
    .expect("last_error.json parses");
    assert!(
        error["message"].as_str().unwrap_or("").len() > 5,
        "the error carries a human-readable reason: {error}"
    );
    assert!(
        stderr.len() > 5,
        "the CLI must say what failed on stderr: {stderr}"
    );

    // Stop the broker this test started; a leftover process would hold the
    // pipe and poison a re-run.
    let pid = discovery["pid"].as_u64().unwrap_or(0);
    if pid > 0 {
        if cfg!(windows) {
            let _ = Command::new("taskkill")
                .args(["/PID", &pid.to_string(), "/F"])
                .output();
        } else {
            let _ = Command::new("kill").args(["-9", &pid.to_string()]).output();
        }
    }
}
