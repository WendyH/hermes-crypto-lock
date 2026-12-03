//! Configuration schemas and startup validation.
//!
//! Two files plus one environment variable describe the system: `server.yaml`
//! with the tenant registry, `vault.yaml` on every host, and
//! `HERMES_MASTER_KEY` in server memory. See `specs/configuration.md`.

#![forbid(unsafe_code)]

pub mod v2;

use std::collections::{BTreeMap, HashSet};
use std::fmt;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use hcl_core::base64url;
use hcl_core::ids::ClientId;
use hcl_core::token::TokenHash;
use hcl_core::vault::decrypt_vault;
use ipnet::IpNet;
use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};
use url::Url;

pub const DEFAULT_SERVER_CONFIG_LINUX: &str = "/etc/hermes-crypto-lock/server.yaml";
pub const DEFAULT_SERVER_CONFIG_WINDOWS: &str = r"C:\ProgramData\hermes\server.yaml";
pub const DEFAULT_CLIENT_CONFIG_LINUX: &str = "/etc/hermes-crypto-lock/vault.yaml";
pub const DEFAULT_CLIENT_CONFIG_WINDOWS: &str = r"C:\ProgramData\hermes\vault.yaml";

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("cannot read {path}: {source}")]
    Read {
        path: PathBuf,
        source: std::io::Error,
    },
    #[error("cannot parse {path}: {source}")]
    Parse {
        path: PathBuf,
        source: serde_yaml::Error,
    },
    #[error("cannot parse {path}: {message}")]
    ParseToml { path: PathBuf, message: String },
    #[error("cannot serialize {path}: {message}")]
    Serialize { path: PathBuf, message: String },
    #[error("invalid configuration:\n{0}")]
    Invalid(ConfigErrors),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ValidationError {
    pub path: String,
    pub reason: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ConfigErrors(pub Vec<ValidationError>);

impl fmt::Display for ConfigErrors {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (index, error) in self.0.iter().enumerate() {
            if index > 0 {
                f.write_str("\n")?;
            }
            write!(f, "  {} -> {}", error.path, error.reason)?;
        }
        Ok(())
    }
}

impl ConfigErrors {
    pub fn push(&mut self, path: impl Into<String>, reason: impl Into<String>) {
        self.0.push(ValidationError {
            path: path.into(),
            reason: reason.into(),
        });
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn into_result(self) -> Result<(), ConfigError> {
        if self.is_empty() {
            Ok(())
        } else {
            Err(ConfigError::Invalid(self))
        }
    }
}

// ---------------------------------------------------------------------------
// Server configuration
// ---------------------------------------------------------------------------

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ServerConfig {
    pub version: u16,
    pub public_base_url: Url,
    pub bind: SocketAddr,
    #[serde(default)]
    pub metrics_bind: Option<SocketAddr>,
    pub tls: TlsConfig,
    #[serde(default)]
    #[serde(serialize_with = "serialize_secret_opt")]
    pub telegram_shared_bot_token: Option<SecretString>,
    #[serde(default)]
    pub limits: LimitsConfig,
    pub clients: Vec<ClientProfile>,
}

impl fmt::Debug for ServerConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ServerConfig")
            .field("version", &self.version)
            .field("public_base_url", &self.public_base_url.as_str())
            .field("bind", &self.bind)
            .field("metrics_bind", &self.metrics_bind)
            .field("tls", &self.tls)
            .field(
                "telegram_shared_bot_token",
                &self
                    .telegram_shared_bot_token
                    .as_ref()
                    .map(|_| "<redacted>"),
            )
            .field("limits", &self.limits)
            .field("clients", &self.clients)
            .finish()
    }
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TlsConfig {
    pub cert_path: PathBuf,
    pub key_path: PathBuf,
    #[serde(default = "default_tls_min")]
    pub min_protocol: TlsVersion,
}

impl fmt::Debug for TlsConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TlsConfig")
            .field("cert_path", &self.cert_path)
            .field("key_path", &self.key_path)
            .field("min_protocol", &self.min_protocol)
            .finish()
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum TlsVersion {
    Tls12,
    Tls13,
}

impl TlsVersion {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Tls12 => "tls12",
            Self::Tls13 => "tls13",
        }
    }
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ClientProfile {
    pub client_id: ClientId,
    #[serde(default)]
    pub description: Option<String>,
    /// `blake3$<64 hex>` over `BLAKE3("hcl/v1/auth-token\0" || auth_token)`.
    pub auth_token_hash: String,
    pub vault_file_path: PathBuf,
    pub telegram: TelegramRouting,
    /// Non-empty allowlist; an empty list is a configuration error, never
    /// "everyone is allowed".
    pub approver_ids: Vec<i64>,
    #[serde(default)]
    pub allowed_cidrs: Vec<IpNet>,
    #[serde(default = "default_max_pending")]
    pub max_pending_sessions: u8,
    #[serde(default = "default_session_ttl")]
    pub session_ttl_seconds: u16,
    #[serde(default = "default_lease_ttl")]
    pub lease_ttl_seconds: u32,
    #[serde(default = "default_true")]
    pub bind_lease_to_peer_ip: bool,
    #[serde(default)]
    pub proxy_routes: BTreeMap<String, UpstreamRoute>,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

impl fmt::Debug for ClientProfile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClientProfile")
            .field("client_id", &self.client_id)
            .field("description", &self.description)
            .field("auth_token_hash", &"<redacted>")
            .field("vault_file_path", &self.vault_file_path)
            .field("telegram", &self.telegram)
            .field("approver_ids", &self.approver_ids)
            .field("allowed_cidrs", &self.allowed_cidrs)
            .field("max_pending_sessions", &self.max_pending_sessions)
            .field("session_ttl_seconds", &self.session_ttl_seconds)
            .field("lease_ttl_seconds", &self.lease_ttl_seconds)
            .field("bind_lease_to_peer_ip", &self.bind_lease_to_peer_ip)
            .field("proxy_routes", &self.proxy_routes)
            .field("enabled", &self.enabled)
            .finish()
    }
}

#[derive(Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct UpstreamRoute {
    /// Base HTTPS URL of the target API (for example `https://api.openai.com`).
    pub upstream_url: Url,
    /// Key in `proxy_secrets` of the tenant vault.
    pub secret_key: String,
    /// Header injected into the upstream request.
    pub inject_header: String,
    /// Header template containing `{secret}`.
    pub inject_format: String,
    #[serde(default = "default_slash")]
    pub path_prefix: String,
    #[serde(default = "default_methods")]
    pub allowed_methods: Vec<String>,
}

impl fmt::Debug for UpstreamRoute {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UpstreamRoute")
            .field("upstream_url", &self.upstream_url.as_str())
            .field("secret_key", &self.secret_key)
            .field("inject_header", &self.inject_header)
            .field("inject_format", &"<template>")
            .field("path_prefix", &self.path_prefix)
            .field("allowed_methods", &self.allowed_methods)
            .finish()
    }
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum TelegramRouting {
    Shared {
        chat_id: i64,
        #[serde(default)]
        message_thread_id: Option<i32>,
    },
    Dedicated {
        #[serde(serialize_with = "serialize_secret")]
        bot_token: SecretString,
        chat_id: i64,
        #[serde(default)]
        message_thread_id: Option<i32>,
    },
}

impl TelegramRouting {
    pub fn chat_id(&self) -> i64 {
        match self {
            Self::Shared { chat_id, .. } | Self::Dedicated { chat_id, .. } => *chat_id,
        }
    }

    pub fn thread_id(&self) -> Option<i32> {
        match self {
            Self::Shared {
                message_thread_id, ..
            }
            | Self::Dedicated {
                message_thread_id, ..
            } => *message_thread_id,
        }
    }

    /// `None` means the shared bot.
    pub fn bot_token(&self) -> Option<&SecretString> {
        match self {
            Self::Shared { .. } => None,
            Self::Dedicated { bot_token, .. } => Some(bot_token),
        }
    }

    pub fn is_dedicated(&self) -> bool {
        matches!(self, Self::Dedicated { .. })
    }
}

impl fmt::Debug for TelegramRouting {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Shared {
                chat_id,
                message_thread_id,
            } => f
                .debug_struct("TelegramRouting::Shared")
                .field("chat_id", chat_id)
                .field("message_thread_id", message_thread_id)
                .finish(),
            Self::Dedicated {
                chat_id,
                message_thread_id,
                ..
            } => f
                .debug_struct("TelegramRouting::Dedicated")
                .field("bot_token", &"<redacted>")
                .field("chat_id", chat_id)
                .field("message_thread_id", message_thread_id)
                .finish(),
        }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct LimitsConfig {
    #[serde(default = "default_init_per_client")]
    pub init_per_minute_per_client: u32,
    #[serde(default = "default_status_per_client")]
    pub status_per_minute_per_client: u32,
    #[serde(default = "default_init_per_ip")]
    pub init_per_minute_per_ip: u32,
    #[serde(default = "default_proxy_per_lease")]
    pub proxy_per_minute_per_lease: u32,
}

impl Default for LimitsConfig {
    fn default() -> Self {
        Self {
            init_per_minute_per_client: default_init_per_client(),
            status_per_minute_per_client: default_status_per_client(),
            init_per_minute_per_ip: default_init_per_ip(),
            proxy_per_minute_per_lease: default_proxy_per_lease(),
        }
    }
}

// ---------------------------------------------------------------------------
// Client configuration
// ---------------------------------------------------------------------------

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ClientConfig {
    pub server_url: Url,
    pub client_id: ClientId,
    #[serde(serialize_with = "serialize_secret")]
    pub auth_token: SecretString,
    pub tls: ClientTlsConfig,
    #[serde(default = "default_timeout_ms")]
    pub timeout_ms: u64,
    #[serde(default = "default_poll_ms")]
    pub poll_interval_ms: u64,
    #[serde(default)]
    pub broker: Option<BrokerConfig>,
    #[serde(default)]
    pub log: LogConfig,
}

/// Local IPC endpoint of `vault-client --broker` and its refresh policy.
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct BrokerConfig {
    /// Named pipe (`\\.\pipe\hcl-<client_id>`) on Windows, socket path on POSIX.
    pub socket: PathBuf,
    /// How long before lease expiry the broker logs `lease_expiring` / renews.
    #[serde(default = "default_renew_before")]
    pub renew_before_seconds: u64,
    /// Renewal always needs a fresh human approval; this only automates the
    /// request. Off by default: the owner decides when to renew.
    #[serde(default)]
    pub auto_renew: bool,
    /// How often the broker asks the server whether the lease is still alive.
    #[serde(default = "default_lease_check")]
    pub lease_check_seconds: u64,
    /// Allow a new message in the agent's chat to start one new approval after
    /// a request went unanswered. An unanswered request never retries on its
    /// own; with this off only a manual renewal or a restart asks again.
    #[serde(default = "default_true")]
    pub rearm_on_activity: bool,
}

impl fmt::Debug for BrokerConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BrokerConfig")
            .field("socket", &self.socket)
            .field("renew_before_seconds", &self.renew_before_seconds)
            .field("auto_renew", &self.auto_renew)
            .field("lease_check_seconds", &self.lease_check_seconds)
            .field("rearm_on_activity", &self.rearm_on_activity)
            .finish()
    }
}

impl fmt::Debug for ClientConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClientConfig")
            .field("server_url", &self.server_url.as_str())
            .field("client_id", &self.client_id)
            .field("auth_token", &"<redacted>")
            .field("tls", &self.tls)
            .field("timeout_ms", &self.timeout_ms)
            .field("poll_interval_ms", &self.poll_interval_ms)
            .field("broker", &self.broker)
            .field("log", &self.log)
            .finish()
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ClientTlsConfig {
    #[serde(default = "default_true")]
    pub verify_platform_roots: bool,
    /// Non-empty list; two pins allow rotation without downtime.
    pub pin_sha256: Vec<SpkiPin>,
    /// Extra PEM trust anchors for a private CA. Requires
    /// `verify_platform_roots: false` (the platform verifier cannot take them);
    /// pinning stays mandatory and is checked after chain validation.
    #[serde(default)]
    pub ca_file: Option<PathBuf>,
}

impl fmt::Debug for ClientTlsConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClientTlsConfig")
            .field("verify_platform_roots", &self.verify_platform_roots)
            .field("pin_sha256", &self.pin_sha256)
            .field("ca_file", &self.ca_file)
            .finish()
    }
}

/// base64url (no padding) of SHA-256 over the DER SubjectPublicKeyInfo.
#[derive(Clone, PartialEq, Eq)]
pub struct SpkiPin([u8; 32]);

impl SpkiPin {
    pub fn parse(value: &str) -> Result<Self, String> {
        base64url::decode_array::<32>(value)
            .map(Self)
            .map_err(|e| format!("pin must be 32-byte base64url: {e}"))
    }

    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl fmt::Debug for SpkiPin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&base64url::encode(&self.0))
    }
}

impl<'de> Deserialize<'de> for SpkiPin {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Self::parse(&raw).map_err(serde::de::Error::custom)
    }
}

impl Serialize for SpkiPin {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&base64url::encode(&self.0))
    }
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct LogConfig {
    #[serde(default = "default_log_level")]
    pub level: String,
    /// `None` — write into the OS cache directory.
    #[serde(default)]
    pub file: Option<PathBuf>,
}

impl Default for LogConfig {
    fn default() -> Self {
        Self {
            level: default_log_level(),
            file: None,
        }
    }
}

// ---------------------------------------------------------------------------
// Defaults
// ---------------------------------------------------------------------------

fn serialize_secret<S: serde::Serializer>(
    value: &SecretString,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    serializer.serialize_str(value.expose_secret())
}

fn serialize_secret_opt<S: serde::Serializer>(
    value: &Option<SecretString>,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    match value {
        Some(value) => serializer.serialize_some(value.expose_secret()),
        None => serializer.serialize_none(),
    }
}

fn default_true() -> bool {
    true
}
fn default_tls_min() -> TlsVersion {
    TlsVersion::Tls13
}
fn default_max_pending() -> u8 {
    1
}
fn default_session_ttl() -> u16 {
    120
}
fn default_lease_ttl() -> u32 {
    28_800
}
fn default_slash() -> String {
    "/".to_string()
}
fn default_methods() -> Vec<String> {
    vec!["GET".to_string(), "POST".to_string()]
}
fn default_init_per_client() -> u32 {
    10
}
fn default_status_per_client() -> u32 {
    60
}
fn default_init_per_ip() -> u32 {
    20
}
fn default_proxy_per_lease() -> u32 {
    300
}
fn default_timeout_ms() -> u64 {
    150_000
}
fn default_poll_ms() -> u64 {
    1_000
}
fn default_renew_before() -> u64 {
    600
}
fn default_lease_check() -> u64 {
    10
}
fn default_log_level() -> String {
    "warn".to_string()
}

// ---------------------------------------------------------------------------
// Loading and validation
// ---------------------------------------------------------------------------

impl ServerConfig {
    pub fn load(path: &Path) -> Result<Self, ConfigError> {
        let raw = std::fs::read_to_string(path).map_err(|source| ConfigError::Read {
            path: path.to_path_buf(),
            source,
        })?;
        serde_yaml::from_str(&raw).map_err(|source| ConfigError::Parse {
            path: path.to_path_buf(),
            source,
        })
    }

    /// Full startup validation, including decrypting every vault with the
    /// master key and checking that every route's `secret_key` exists.
    pub fn validate(&self, master_key: &[u8; 32]) -> Result<(), ConfigError> {
        let mut errors = ConfigErrors::default();
        if self.version != 1 {
            errors.push("version", format!("expected 1, got {}", self.version));
        }
        if self.public_base_url.scheme() != "https" {
            errors.push("public_base_url", "must use the https scheme");
        }
        if self.public_base_url.host_str().is_none() {
            errors.push("public_base_url", "must contain a host");
        }
        // Version 2 servers may start before the first client is enrolled.

        let mut ids = HashSet::new();
        let mut vault_paths = HashSet::new();
        for (index, profile) in self.clients.iter().enumerate() {
            let prefix = format!("clients[{index}]");
            let id_path = format!("{prefix}.client_id");
            if !ids.insert(profile.client_id.clone()) {
                errors.push(id_path, "duplicate client_id");
            }
            if TokenHash::parse(&profile.auth_token_hash).is_err() {
                errors.push(
                    format!("{prefix}.auth_token_hash"),
                    "must match blake3$<64 lowercase hex>",
                );
            }
            if !profile.vault_file_path.is_absolute() {
                errors.push(format!("{prefix}.vault_file_path"), "must be absolute");
            }
            if !vault_paths.insert(profile.vault_file_path.clone()) {
                errors.push(
                    format!("{prefix}.vault_file_path"),
                    "two profiles share one vault file",
                );
            }
            if !(1..=3).contains(&profile.max_pending_sessions) {
                errors.push(
                    format!("{prefix}.max_pending_sessions"),
                    "must be within 1..=3",
                );
            }
            if !(30..=300).contains(&profile.session_ttl_seconds) {
                errors.push(
                    format!("{prefix}.session_ttl_seconds"),
                    "must be within 30..=300",
                );
            }
            if !(300..=86_400).contains(&profile.lease_ttl_seconds) {
                errors.push(
                    format!("{prefix}.lease_ttl_seconds"),
                    "must be within 300..=86400",
                );
            }
            if profile.approver_ids.is_empty() {
                errors.push(format!("{prefix}.approver_ids"), "must not be empty");
            }
            let mut approvers = HashSet::new();
            for approver in &profile.approver_ids {
                if !approvers.insert(*approver) {
                    errors.push(
                        format!("{prefix}.approver_ids"),
                        format!("duplicate approver id {approver}"),
                    );
                }
            }
            if !profile.telegram.is_dedicated() && self.telegram_shared_bot_token.is_none() {
                errors.push(
                    format!("{prefix}.telegram"),
                    "shared routing requires telegram_shared_bot_token",
                );
            }
            for (name, route) in &profile.proxy_routes {
                let route_path = format!("{prefix}.proxy_routes.{name}");
                if !valid_route_name(name) {
                    errors.push(
                        route_path.clone(),
                        "route name must match ^[a-z0-9_-]{2,32}$",
                    );
                }
                if route.upstream_url.scheme() != "https" {
                    errors.push(
                        format!("{route_path}.upstream_url"),
                        "must use the https scheme",
                    );
                }
                if route.inject_header.is_empty() {
                    errors.push(format!("{route_path}.inject_header"), "must not be empty");
                }
                if !route.inject_format.contains("{secret}") {
                    errors.push(
                        format!("{route_path}.inject_format"),
                        "must contain the {secret} placeholder",
                    );
                }
                if !route.path_prefix.starts_with('/') {
                    errors.push(format!("{route_path}.path_prefix"), "must start with '/'");
                }
                if route.allowed_methods.is_empty() {
                    errors.push(format!("{route_path}.allowed_methods"), "must not be empty");
                }
            }

            // Decrypting at startup catches a wrong master key, a corrupted
            // container and a route pointing at a missing proxy secret.
            match std::fs::read(&profile.vault_file_path) {
                Err(source) => errors.push(
                    format!("{prefix}.vault_file_path"),
                    format!("cannot read vault: {source}"),
                ),
                Ok(bytes) => match decrypt_vault(master_key, &profile.client_id, &bytes) {
                    Err(source) => errors.push(
                        format!("{prefix}.vault_file_path"),
                        format!("cannot decrypt vault: {source}"),
                    ),
                    Ok((_header, body)) => {
                        for (name, route) in &profile.proxy_routes {
                            if !body.proxy_secrets.contains_key(&route.secret_key) {
                                errors.push(
                                    format!("{prefix}.proxy_routes.{name}.secret_key"),
                                    format!(
                                        "secret '{}' is missing from the vault",
                                        route.secret_key
                                    ),
                                );
                            }
                        }
                    }
                },
            }
        }

        errors.into_result()
    }
}

impl ClientConfig {
    pub fn load(path: &Path) -> Result<Self, ConfigError> {
        let raw = std::fs::read_to_string(path).map_err(|source| ConfigError::Read {
            path: path.to_path_buf(),
            source,
        })?;
        serde_yaml::from_str(&raw).map_err(|source| ConfigError::Parse {
            path: path.to_path_buf(),
            source,
        })
    }

    pub fn validate(&self) -> Result<(), ConfigError> {
        let mut errors = ConfigErrors::default();
        if self.server_url.scheme() != "https" {
            errors.push("server_url", "must use the https scheme");
        }
        if self.tls.pin_sha256.is_empty() {
            errors.push(
                "tls.pin_sha256",
                "at least one SPKI pin is required (pinning is not optional)",
            );
        }
        if self.tls.ca_file.is_some() && self.tls.verify_platform_roots {
            errors.push(
                "tls.ca_file",
                "extra PEM roots require verify_platform_roots: false",
            );
        }
        if !(250..=5000).contains(&self.poll_interval_ms) {
            errors.push("poll_interval_ms", "must be within 250..=5000");
        }
        if self.timeout_ms == 0 {
            errors.push("timeout_ms", "must be greater than zero");
        }
        if self.log.level.is_empty() {
            errors.push("log.level", "must not be empty");
        }
        if let Some(broker) = &self.broker {
            let socket = broker.socket.to_string_lossy();
            #[cfg(windows)]
            {
                if !socket.starts_with("\\\\.\\pipe\\") {
                    errors.push(
                        "broker.socket",
                        "must be a named pipe path (\\\\.\\pipe\\hcl-<client_id>)",
                    );
                }
            }
            #[cfg(unix)]
            {
                let _ = socket;
                if !broker.socket.is_absolute() {
                    errors.push("broker.socket", "must be an absolute socket path");
                }
            }
            if !(60..=3600).contains(&broker.renew_before_seconds) {
                errors.push("broker.renew_before_seconds", "must be within 60..=3600");
            }
            if !(5..=60).contains(&broker.lease_check_seconds) {
                errors.push("broker.lease_check_seconds", "must be within 5..=60");
            }
        }
        errors.into_result()
    }
}

fn valid_route_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    (2..=32).contains(&bytes.len())
        && bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'-'))
}

pub fn resolve_server_config_path(explicit: Option<PathBuf>) -> Result<PathBuf, ConfigError> {
    if let Some(path) = explicit {
        return Ok(path);
    }
    if let Some(path) = std::env::var_os("HERMES_CONFIG") {
        return Ok(PathBuf::from(path));
    }
    Ok(PathBuf::from(if cfg!(windows) {
        DEFAULT_SERVER_CONFIG_WINDOWS
    } else {
        DEFAULT_SERVER_CONFIG_LINUX
    }))
}

pub fn resolve_client_config_path(explicit: Option<PathBuf>) -> PathBuf {
    if let Some(path) = explicit {
        return path;
    }
    if let Some(path) = std::env::var_os("HCL_CLIENT_CONFIG") {
        return PathBuf::from(path);
    }
    PathBuf::from(if cfg!(windows) {
        DEFAULT_CLIENT_CONFIG_WINDOWS
    } else {
        DEFAULT_CLIENT_CONFIG_LINUX
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn master() -> [u8; 32] {
        [7u8; 32]
    }

    fn sample_profile(dir: &Path) -> ClientProfile {
        let client_id = ClientId::parse("hermes-win-prod-01").unwrap();
        let vault_path = dir.join("hermes-win-prod-01.vault");
        let bytes = hcl_core::vault::seal_vault(
            &master(),
            &client_id,
            BTreeMap::from([("LOCAL_DB_PASS".to_string(), "pw".to_string())]),
            BTreeMap::from([("OPENAI_API_KEY".to_string(), "sk".to_string())]),
            1,
            [1u8; 16],
            [2u8; 12],
            chrono::Utc::now(),
        )
        .unwrap();
        std::fs::write(&vault_path, bytes).unwrap();
        let token_hash =
            TokenHash::from_bytes(hcl_core::token::hash_auth_token("hcl_v1_test")).format();
        ClientProfile {
            client_id,
            description: None,
            auth_token_hash: token_hash,
            vault_file_path: vault_path,
            telegram: TelegramRouting::Shared {
                chat_id: -1001234567890,
                message_thread_id: None,
            },
            approver_ids: vec![111],
            allowed_cidrs: vec!["203.0.113.0/24".parse().unwrap()],
            max_pending_sessions: 1,
            session_ttl_seconds: 120,
            lease_ttl_seconds: 28_800,
            bind_lease_to_peer_ip: true,
            proxy_routes: BTreeMap::from([(
                "openai".to_string(),
                UpstreamRoute {
                    upstream_url: Url::parse("https://api.openai.com").unwrap(),
                    secret_key: "OPENAI_API_KEY".to_string(),
                    inject_header: "Authorization".to_string(),
                    inject_format: "Bearer {secret}".to_string(),
                    path_prefix: "/v1/".to_string(),
                    allowed_methods: vec!["GET".to_string(), "POST".to_string()],
                },
            )]),
            enabled: true,
        }
    }

    fn sample_server(dir: &Path) -> ServerConfig {
        ServerConfig {
            version: 1,
            public_base_url: Url::parse("https://vault.example.com:8443").unwrap(),
            bind: "0.0.0.0:8443".parse().unwrap(),
            metrics_bind: None,
            tls: TlsConfig {
                cert_path: dir.join("fullchain.pem"),
                key_path: dir.join("privkey.pem"),
                min_protocol: TlsVersion::Tls13,
            },
            telegram_shared_bot_token: Some(SecretString::from("123:ABC".to_string())),
            limits: LimitsConfig::default(),
            clients: vec![sample_profile(dir)],
        }
    }

    #[test]
    fn valid_server_config_passes() {
        let dir = tempfile::tempdir().unwrap();
        sample_server(dir.path()).validate(&master()).unwrap();
    }

    #[test]
    fn missing_proxy_secret_fails() {
        let dir = tempfile::tempdir().unwrap();
        let mut config = sample_server(dir.path());
        config.clients[0]
            .proxy_routes
            .get_mut("openai")
            .unwrap()
            .secret_key = "MISSING".to_string();
        let err = config.validate(&master()).unwrap_err().to_string();
        assert!(err.contains("MISSING"), "{err}");
    }

    #[test]
    fn duplicate_client_id_fails() {
        let dir = tempfile::tempdir().unwrap();
        let mut config = sample_server(dir.path());
        let clone = sample_profile(dir.path());
        config.clients.push(clone);
        let err = config.validate(&master()).unwrap_err().to_string();
        assert!(err.contains("duplicate client_id"), "{err}");
    }

    #[test]
    fn shared_routing_requires_shared_bot() {
        let dir = tempfile::tempdir().unwrap();
        let mut config = sample_server(dir.path());
        config.telegram_shared_bot_token = None;
        let err = config.validate(&master()).unwrap_err().to_string();
        assert!(err.contains("telegram_shared_bot_token"), "{err}");
    }

    #[test]
    fn client_config_requires_https_and_pins() {
        let config = ClientConfig {
            server_url: Url::parse("http://vault.example.com").unwrap(),
            client_id: ClientId::parse("hermes-win-prod-01").unwrap(),
            auth_token: SecretString::from("hcl_v1_x".to_string()),
            tls: ClientTlsConfig {
                verify_platform_roots: true,
                pin_sha256: Vec::new(),
                ca_file: None,
            },
            timeout_ms: 150_000,
            poll_interval_ms: 1_000,
            broker: None,
            log: LogConfig::default(),
        };
        let err = config.validate().unwrap_err().to_string();
        assert!(err.contains("https"), "{err}");
        assert!(err.contains("SPKI"), "{err}");
    }

    #[test]
    fn ca_file_requires_the_builtin_root_store() {
        let mut config = ClientConfig {
            server_url: Url::parse("https://vault.example.com:8443").unwrap(),
            client_id: ClientId::parse("hermes-win-prod-01").unwrap(),
            auth_token: SecretString::from("hcl_v1_x".to_string()),
            tls: ClientTlsConfig {
                verify_platform_roots: true,
                pin_sha256: vec![SpkiPin::from_bytes([0u8; 32])],
                ca_file: Some(PathBuf::from("ca.pem")),
            },
            timeout_ms: 150_000,
            poll_interval_ms: 1_000,
            broker: None,
            log: LogConfig::default(),
        };
        let err = config.validate().unwrap_err().to_string();
        assert!(err.contains("ca_file"), "{err}");

        config.tls.verify_platform_roots = false;
        config.validate().unwrap();
    }

    #[test]
    fn broker_section_is_parsed_and_validated() {
        let socket = if cfg!(windows) {
            r"\\.\pipe\hcl-test"
        } else {
            "/run/hermes-crypto-lock/broker.sock"
        };
        let yaml = format!(
            r#"
server_url: "https://vault.example.com:8443"
client_id: "hermes-win-prod-01"
auth_token: "hcl_v1_test"
tls:
  pin_sha256: ["AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"]
broker:
  socket: '{socket}'
  renew_before_seconds: 600
  auto_renew: true
  lease_check_seconds: 10
"#
        );
        let config: ClientConfig = serde_yaml::from_str(&yaml).unwrap();
        config.validate().unwrap();
        let broker = config.broker.as_ref().unwrap();
        assert_eq!(broker.renew_before_seconds, 600);
        assert!(broker.auto_renew);
        assert!(broker.rearm_on_activity);

        let bad = yaml
            .replace("renew_before_seconds: 600", "renew_before_seconds: 10")
            .replace("lease_check_seconds: 10", "lease_check_seconds: 1");
        let err = serde_yaml::from_str::<ClientConfig>(&bad)
            .unwrap()
            .validate()
            .unwrap_err()
            .to_string();
        assert!(err.contains("renew_before_seconds"), "{err}");
        assert!(err.contains("lease_check_seconds"), "{err}");
    }

    #[test]
    fn broker_defaults_are_conservative() {
        let socket = if cfg!(windows) {
            r"\\.\pipe\hcl-test"
        } else {
            "/run/hermes-crypto-lock/broker.sock"
        };
        let yaml = format!(
            r#"
server_url: "https://vault.example.com:8443"
client_id: "hermes-win-prod-01"
auth_token: "hcl_v1_test"
tls:
  pin_sha256: ["AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"]
broker:
  socket: '{socket}'
"#
        );
        let config: ClientConfig = serde_yaml::from_str(&yaml).unwrap();
        config.validate().unwrap();
        let broker = config.broker.as_ref().unwrap();
        assert_eq!(broker.renew_before_seconds, 600);
        assert!(!broker.auto_renew, "renewal must stay a human decision");
        assert!(broker.rearm_on_activity);
        assert_eq!(broker.lease_check_seconds, 10);
    }

    #[test]
    fn invalid_route_name_is_rejected() {
        assert!(valid_route_name("openai"));
        assert!(valid_route_name("open-ai_1"));
        assert!(!valid_route_name("OpenAI"));
        assert!(!valid_route_name("a"));
        assert!(!valid_route_name("bad/name"));
    }
}
