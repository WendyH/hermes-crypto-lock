//! Shared helpers for the `hcl` command.

use std::io::{self, BufRead, Write};
use std::path::{Path, PathBuf};
use std::process::Command;

use base64::Engine;
use hcl_core::base64url;
use rcgen::{
    CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa, KeyPair,
    KeyUsagePurpose,
};
use sha2::{Digest, Sha256};

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("{0}")]
    Msg(String),
    #[error(transparent)]
    Io(#[from] io::Error),
    #[error(transparent)]
    Json(#[from] serde_json::Error),
    #[error(transparent)]
    Yaml(#[from] serde_yaml::Error),
    #[error(transparent)]
    Toml(#[from] toml::de::Error),
    #[error(transparent)]
    TomlSer(#[from] toml::ser::Error),
    #[error(transparent)]
    Config(#[from] hcl_config::ConfigError),
    #[error(transparent)]
    Vault(#[from] hcl_core::vault::VaultError),
    #[error(transparent)]
    Rcgen(#[from] rcgen::Error),
    #[error(transparent)]
    Base64(#[from] base64::DecodeError),
    #[error(transparent)]
    Url(#[from] url::ParseError),
}

pub type Result<T> = std::result::Result<T, Error>;

pub fn msg(message: impl Into<String>) -> Error {
    Error::Msg(message.into())
}

// ---------------------------------------------------------------------------
// Paths
// ---------------------------------------------------------------------------

pub fn server_config_path(explicit: Option<&Path>) -> PathBuf {
    explicit.map(Path::to_path_buf).unwrap_or_else(|| {
        if cfg!(windows) {
            std::env::var_os("ProgramData")
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"))
                .join("HCL")
                .join("config.toml")
        } else {
            PathBuf::from("/etc/hcl/config.toml")
        }
    })
}

pub fn client_config_path(explicit: Option<&Path>) -> PathBuf {
    explicit.map(Path::to_path_buf).unwrap_or_else(|| {
        if cfg!(windows) {
            std::env::var_os("LOCALAPPDATA")
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from("."))
                .join("HCL")
                .join("client.toml")
        } else {
            std::env::var_os("XDG_CONFIG_HOME")
                .map(PathBuf::from)
                .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config")))
                .unwrap_or_else(|| PathBuf::from("."))
                .join("hcl")
                .join("client.toml")
        }
    })
}

pub fn default_state_dir() -> PathBuf {
    if cfg!(windows) {
        std::env::var_os("ProgramData")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"))
            .join("HCL")
            .join("state")
    } else {
        PathBuf::from("/var/lib/hcl")
    }
}

pub fn master_key_path(server_config: &Path) -> PathBuf {
    server_config
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .join("master.key")
}

pub fn read_master_key(server_config: &Path) -> Result<[u8; 32]> {
    let path = master_key_path(server_config);
    let raw = match std::fs::read_to_string(&path) {
        Ok(raw) => raw,
        Err(err) if err.kind() == io::ErrorKind::NotFound => std::env::var("HERMES_MASTER_KEY")
            .map_err(|_| {
                msg(format!(
                    "master key not found at {} and HERMES_MASTER_KEY is unset",
                    path.display()
                ))
            })?,
        Err(err) => return Err(err.into()),
    };
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(raw.trim())
        .map_err(|e| msg(format!("master key is not valid base64: {e}")))?;
    if bytes.len() != 32 {
        return Err(msg(format!(
            "master key must be 32 bytes, got {}",
            bytes.len()
        )));
    }
    let mut key = [0u8; 32];
    key.copy_from_slice(&bytes);
    Ok(key)
}

pub fn write_secret(path: &Path, bytes: &[u8]) -> Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, bytes)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600))?;
    }
    std::fs::rename(&tmp, path)?;
    Ok(())
}

pub fn write_yaml_secret<T: serde::Serialize>(path: &Path, value: &T) -> Result<()> {
    let text = serde_yaml::to_string(value)?;
    write_secret(path, text.as_bytes())
}

// ---------------------------------------------------------------------------
// Input
// ---------------------------------------------------------------------------

pub fn read_secret(prompt: &str, stdin: bool) -> Result<String> {
    let value = if stdin {
        let mut line = String::new();
        io::stdin().lock().read_line(&mut line)?;
        line
    } else {
        rpassword::prompt_password(format!("{prompt}: "))?
    };
    let value = value.trim().to_string();
    if value.is_empty() {
        return Err(msg("empty value"));
    }
    Ok(value)
}

pub fn read_line(prompt: &str) -> Result<String> {
    print!("{prompt}: ");
    io::stdout().flush()?;
    let mut line = String::new();
    io::stdin().lock().read_line(&mut line)?;
    Ok(line.trim().to_string())
}

pub fn confirm(prompt: &str) -> Result<bool> {
    let answer = read_line(&format!("{prompt} [y/N]"))?;
    Ok(matches!(answer.as_str(), "y" | "Y" | "yes" | "YES"))
}

pub fn confirm_or_yes(prompt: &str, yes: bool) -> Result<()> {
    if yes || confirm(prompt)? {
        Ok(())
    } else {
        Err(msg("cancelled"))
    }
}

// ---------------------------------------------------------------------------
// Binaries
// ---------------------------------------------------------------------------

pub fn find_bin(env: &str, name: &str) -> Result<PathBuf> {
    if let Some(value) = std::env::var_os(env) {
        let path = PathBuf::from(value);
        if path.is_file() {
            return Ok(path);
        }
        return Err(msg(format!(
            "{env} points to {}, which is not a file",
            path.display()
        )));
    }
    let exe = if cfg!(windows) {
        format!("{name}.exe")
    } else {
        name.to_string()
    };
    if let Ok(current) = std::env::current_exe() {
        if let Some(dir) = current.parent() {
            let sibling = dir.join(&exe);
            if sibling.is_file() {
                return Ok(sibling);
            }
        }
    }
    if let Some(paths) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&paths) {
            let candidate = dir.join(&exe);
            if candidate.is_file() {
                return Ok(candidate);
            }
        }
    }
    Err(msg(format!(
        "cannot find {exe}; install it next to hcl or set {env}"
    )))
}

pub fn run_inherit(bin: &Path, args: &[String], envs: &[(String, String)]) -> Result<i32> {
    let mut command = Command::new(bin);
    command.args(args);
    for (key, value) in envs {
        command.env(key, value);
    }
    let status = command.status()?;
    Ok(status.code().unwrap_or(1))
}

// ---------------------------------------------------------------------------
// Certificates
// ---------------------------------------------------------------------------

pub fn pin_from_public_key(der: &[u8]) -> String {
    let digest = Sha256::digest(der);
    base64url::encode(&digest)
}

pub struct CertMaterial {
    pub cert_pem: String,
    pub key_pem: String,
    pub pin: String,
}

pub fn generate_cert(
    host: &str,
    days: u32,
    existing_key: Option<&KeyPair>,
) -> Result<CertMaterial> {
    let mut params = CertificateParams::new(vec![host.to_string()])?;
    let now = chrono::Utc::now();
    let not_before = now - chrono::Duration::minutes(5);
    let not_after = now + chrono::Duration::days(i64::from(days));
    params.not_before = rcgen::date_time_ymd(
        chrono::Datelike::year(&not_before),
        chrono::Datelike::month(&not_before) as u8,
        chrono::Datelike::day(&not_before) as u8,
    );
    params.not_after = rcgen::date_time_ymd(
        chrono::Datelike::year(&not_after),
        chrono::Datelike::month(&not_after) as u8,
        chrono::Datelike::day(&not_after) as u8,
    );
    params.is_ca = IsCa::NoCa;
    let mut name = DistinguishedName::new();
    name.push(DnType::CommonName, host);
    params.distinguished_name = name;
    params.key_usages = vec![
        KeyUsagePurpose::DigitalSignature,
        KeyUsagePurpose::KeyEncipherment,
        KeyUsagePurpose::KeyCertSign,
    ];
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];

    let generated;
    let key = match existing_key {
        Some(key) => key,
        None => {
            generated = KeyPair::generate()?;
            &generated
        }
    };
    let cert = params.self_signed(key)?;
    Ok(CertMaterial {
        cert_pem: cert.pem(),
        key_pem: key.serialize_pem(),
        pin: pin_from_public_key(&key.public_key_der()),
    })
}

pub fn key_from_pem(pem: &str) -> Result<KeyPair> {
    Ok(KeyPair::from_pem(pem)?)
}

pub fn cert_expiry(path: &Path) -> Option<String> {
    let output = Command::new("openssl")
        .args(["x509", "-noout", "-enddate", "-in"])
        .arg(path)
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&output.stdout);
    text.trim().strip_prefix("notAfter=").map(str::to_string)
}

pub fn host_from_url(raw: &str) -> Result<String> {
    let url = url::Url::parse(raw)?;
    url.host_str()
        .map(str::to_string)
        .ok_or_else(|| msg("URL has no host"))
}

// ---------------------------------------------------------------------------
// Misc
// ---------------------------------------------------------------------------

pub fn slugify(label: &str) -> String {
    let mut out = String::new();
    for ch in label.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
        } else if !out.ends_with('-') {
            out.push('-');
        }
    }
    let out = out.trim_matches('-').to_string();
    if out.len() < 3 {
        format!("hcl-{out}")
    } else {
        out.chars().take(64).collect()
    }
}

pub fn json<T: serde::Serialize>(value: &T) -> Result<()> {
    println!("{}", serde_json::to_string_pretty(value)?);
    Ok(())
}
