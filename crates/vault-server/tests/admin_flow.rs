//! Administrative CLI end-to-end: `vault create --stdin` never leaves plaintext
//! behind, and `check` returns 0/2 for a valid/broken vault.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use base64::Engine as _;
use hcl_core::ids::ClientId;
use hcl_core::token::{hash_auth_token, TokenHash};
use hcl_core::vault::decrypt_vault;
use tempfile::TempDir;

const MASTER_KEY: [u8; 32] = [21u8; 32];
const CLIENT_ID: &str = "hermes-win-prod-01";

struct Fixture {
    dir: TempDir,
    config: PathBuf,
    vault: PathBuf,
}

fn fixture() -> Fixture {
    let dir = TempDir::new().unwrap();
    let vault = dir.path().join("hermes-win-prod-01.vault");
    let config = dir.path().join("server.yaml");
    let auth_hash = TokenHash::from_bytes(hash_auth_token("hcl_v1_test")).format();
    let body = format!(
        r#"
version: 1
public_base_url: "https://vault.example.com:8443"
bind: "127.0.0.1:8443"
tls:
  cert_path: '{dir}/cert.pem'
  key_path: '{dir}/key.pem'
  min_protocol: "tls13"
telegram_shared_bot_token: "123456:shared"
clients:
  - client_id: "{client}"
    auth_token_hash: "{auth_hash}"
    vault_file_path: '{vault}'
    telegram:
      mode: shared
      chat_id: -100123
    approver_ids: [42]
    max_pending_sessions: 1
    session_ttl_seconds: 120
    lease_ttl_seconds: 28800
    bind_lease_to_peer_ip: true
    proxy_routes:
      openai:
        upstream_url: "https://api.openai.com"
        secret_key: "OPENAI_API_KEY"
        inject_header: "Authorization"
        inject_format: "Bearer {{secret}}"
        path_prefix: "/v1/"
        allowed_methods: ["GET", "POST"]
    enabled: true
"#,
        dir = dir.path().display(),
        vault = vault.display(),
        client = CLIENT_ID,
    );
    std::fs::write(&config, body).unwrap();
    Fixture { dir, config, vault }
}

fn run(fixture: &Fixture, args: &[&str], stdin: Option<&str>) -> std::process::Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_hcl-server"));
    command
        .arg("--config")
        .arg(&fixture.config)
        .args(args)
        .env("HERMES_MASTER_KEY", master_key())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = command.spawn().unwrap();
    if let Some(body) = stdin {
        child
            .stdin
            .as_mut()
            .unwrap()
            .write_all(body.as_bytes())
            .unwrap();
    }
    drop(child.stdin.take());
    child.wait_with_output().unwrap()
}

fn master_key() -> String {
    base64::engine::general_purpose::STANDARD.encode(MASTER_KEY)
}

fn create_vault(fixture: &Fixture) -> std::process::Output {
    run(
        fixture,
        &["vault", "create", "--client", CLIENT_ID, "--stdin"],
        Some(
            r#"{"direct_secrets":{"LOCAL_DB_PASS":"local-db-password"},"proxy_secrets":{"OPENAI_API_KEY":"sk-openai-secret"}}"#,
        ),
    )
}

fn every_file(dir: &Path) -> Vec<PathBuf> {
    let mut files = Vec::new();
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_file() {
            files.push(path);
        }
    }
    files
}

#[test]
fn vault_create_from_stdin_leaves_no_plaintext() {
    let fixture = fixture();
    let output = create_vault(&fixture);
    assert_eq!(
        output.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let bytes = std::fs::read(&fixture.vault).expect("the vault container is written");
    let client_id = ClientId::parse(CLIENT_ID).unwrap();
    let (header, body) = decrypt_vault(&MASTER_KEY, &client_id, &bytes).expect("vault decrypts");
    assert_eq!(header.generation, 1);
    assert_eq!(body.direct_secrets["LOCAL_DB_PASS"], "local-db-password");
    assert_eq!(body.proxy_secrets["OPENAI_API_KEY"], "sk-openai-secret");

    for path in every_file(fixture.dir.path()) {
        let name = path.file_name().unwrap().to_string_lossy().to_lowercase();
        assert!(
            !name.ends_with(".json") && !name.ends_with(".tmp"),
            "`{}` must not exist: plaintext is never written to disk",
            path.display()
        );
        let content = std::fs::read(&path).unwrap();
        for marker in [
            b"local-db-password".as_slice(),
            b"sk-openai-secret".as_slice(),
        ] {
            assert!(
                !content.windows(marker.len()).any(|window| window == marker),
                "`{}` contains plaintext secrets",
                path.display()
            );
        }
    }
}

#[test]
fn check_exits_zero_on_a_valid_config_and_two_on_a_broken_vault() {
    let fixture = fixture();
    assert_eq!(create_vault(&fixture).status.code(), Some(0));

    let valid = run(&fixture, &["check"], None);
    assert_eq!(
        valid.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&valid.stderr)
    );
    let stdout = String::from_utf8(valid.stdout).unwrap();
    assert!(
        stdout.contains("\"status\":\"ok\""),
        "unexpected check output: {stdout}"
    );

    std::fs::write(&fixture.vault, b"not a vault container").unwrap();
    let broken = run(&fixture, &["check"], None);
    assert_eq!(broken.status.code(), Some(2));
    assert!(broken.stdout.is_empty());
    assert!(!broken.stderr.is_empty());
}
