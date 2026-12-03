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
        .args(["doctor", "--config", &client_arg])
        .output()
        .expect("doctor");
    assert!(
        output.status.success(),
        "client doctor: {}",
        String::from_utf8_lossy(&output.stderr)
    );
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
