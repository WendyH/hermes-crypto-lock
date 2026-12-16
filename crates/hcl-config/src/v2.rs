//! Version 2 TOML configuration.
//!
//! The user-facing schema is deliberately small: the server file has global
//! providers, Telegram routing and defaults; the client file has four lines.
//! Conversion to the existing internal `ServerConfig`/`ClientConfig` keeps the
//! proven lease, approval and proxy machinery unchanged.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use chrono::{DateTime, Utc};
use hcl_core::base64url;
use hcl_core::ids::ClientId;
use hcl_core::wire::MessageLanguage;
use ipnet::IpNet;
use secrecy::SecretString;
use serde::{Deserialize, Serialize};
use url::Url;

use crate::{
    BrokerConfig, CatalogModel, ClientConfig, ClientProfile, ClientTlsConfig, ConfigError,
    LimitsConfig, LogConfig, ModelCatalog, ModelsSource, RenewalMode, ServerConfig, SpkiPin,
    TelegramRouting, TlsConfig, TlsVersion, UpstreamRoute,
};

// ---------------------------------------------------------------------------
// Files
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ServerFile {
    pub server: ServerSection,
    #[serde(default)]
    pub tls: TlsSection,
    pub telegram: TelegramSection,
    #[serde(default)]
    pub providers: BTreeMap<String, ProviderSection>,
    #[serde(default)]
    pub defaults: DefaultsSection,
    #[serde(default)]
    pub limits: LimitsSection,
    #[serde(default)]
    pub clients: BTreeMap<String, ClientSection>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ServerSection {
    pub listen: String,
    pub url: String,
    #[serde(default = "default_state_dir")]
    pub state_dir: PathBuf,
    #[serde(default = "default_log")]
    pub log: String,
    /// Fill a missing `x-opencode-session` on proxied requests with a
    /// lease-stable value. Default true; false restores blind pass-through for
    /// deployments that must not add headers of this kind.
    #[serde(default = "default_true")]
    pub session_header_fallback: bool,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TlsSection {
    #[serde(default = "default_tls_mode")]
    pub mode: String,
    #[serde(default = "default_tls_days")]
    pub days: u32,
    #[serde(default)]
    pub pin: Option<String>,
    #[serde(default)]
    pub cert: Option<PathBuf>,
    #[serde(default)]
    pub key: Option<PathBuf>,
    /// Root CA to publish in `hcl join` URIs when the served certificate is
    /// issued by a private CA (`mode = "files"`). Without it `join` shipped the
    /// leaf certificate, which is not a trust anchor (`CA:FALSE`) and every
    /// client failed with `UnknownIssuer` after a successful join.
    #[serde(default)]
    pub ca: Option<PathBuf>,
    #[serde(default)]
    pub domain: Option<String>,
    #[serde(default)]
    pub email: Option<String>,
}

impl Default for TlsSection {
    fn default() -> Self {
        Self {
            mode: default_tls_mode(),
            days: default_tls_days(),
            pin: None,
            cert: None,
            key: None,
            ca: None,
            domain: None,
            email: None,
        }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TelegramSection {
    pub bot_token: String,
    pub chat_id: i64,
    pub approvers: Vec<i64>,
    #[serde(default)]
    pub thread_id: Option<i32>,
    /// Language of the approval cards. English unless the deployment says `ru`.
    #[serde(default)]
    pub language: MessageLanguage,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ProviderSection {
    pub upstream: String,
    pub secret: String,
    pub header: String,
    pub format: String,
    #[serde(default = "default_prefix")]
    pub path_prefix: String,
    #[serde(default = "default_methods")]
    pub methods: Vec<String>,
    /// `upstream` (default), `catalog` or `merge`: who answers
    /// `GET <path_prefix>models` on this provider's routes.
    #[serde(default)]
    pub models_source: ModelsSource,
}

/// Per-client model catalog. Metadata only: no secret material.
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CatalogSection {
    #[serde(default)]
    pub label: Option<String>,
    #[serde(default)]
    pub default_model: Option<String>,
    #[serde(default = "default_true")]
    pub reject_unknown_models: bool,
    #[serde(default = "default_inspect_bytes")]
    pub max_inspect_bytes: u64,
    #[serde(default)]
    pub models: Vec<CatalogModel>,
}

impl CatalogSection {
    fn to_internal(&self) -> ModelCatalog {
        ModelCatalog {
            label: self.label.clone(),
            default_model: self.default_model.clone(),
            reject_unknown_models: self.reject_unknown_models,
            max_inspect_bytes: self.max_inspect_bytes,
            models: self.models.clone(),
        }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DefaultsSection {
    #[serde(default)]
    pub providers: Vec<String>,
    #[serde(default)]
    pub allow: AllowSpec,
    #[serde(default = "default_true")]
    pub ip_binding: bool,
    #[serde(default = "default_session")]
    pub session_ttl: String,
    #[serde(default = "default_lease")]
    pub lease_ttl: String,
    #[serde(default = "default_secrets")]
    pub secrets_ttl: String,
    #[serde(default = "default_max_pending")]
    pub max_pending: u8,
    #[serde(default = "default_renewal")]
    pub renewal: String,
    /// Hard cap on one uninterrupted chain of leases (`0` = no silent
    /// renewal). Only meaningful with `renewal = "continuous"`.
    #[serde(default = "default_chain_ttl")]
    pub chain_ttl: String,
    /// Minimum gap between "extended automatically" notices (`off` = none).
    #[serde(default = "default_renewal_notice")]
    pub renewal_notice: String,
    /// One reminder this long before the approval deadline (`off` = none).
    #[serde(default = "default_approval_reminder")]
    pub approval_reminder: String,
    #[serde(default = "default_proxy_timeout")]
    pub proxy_timeout: String,
}

impl Default for DefaultsSection {
    fn default() -> Self {
        Self {
            providers: Vec::new(),
            allow: AllowSpec::default(),
            ip_binding: true,
            session_ttl: default_session(),
            lease_ttl: default_lease(),
            secrets_ttl: default_secrets(),
            max_pending: 1,
            renewal: default_renewal(),
            chain_ttl: default_chain_ttl(),
            renewal_notice: default_renewal_notice(),
            approval_reminder: default_approval_reminder(),
            proxy_timeout: default_proxy_timeout(),
        }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(untagged)]
pub enum AllowSpec {
    Auto(AutoTag),
    Nets(Vec<IpNet>),
}

impl Default for AllowSpec {
    fn default() -> Self {
        Self::Auto(AutoTag::Auto)
    }
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum AutoTag {
    #[default]
    Auto,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct LimitsSection {
    #[serde(default = "default_limit")]
    pub enroll_starts_per_minute_per_ip: u32,
    #[serde(default = "default_limit")]
    pub leases_per_minute_per_client: u32,
    #[serde(default = "default_limit")]
    pub proxy_per_minute_per_lease: u32,
}

impl Default for LimitsSection {
    fn default() -> Self {
        Self {
            enroll_starts_per_minute_per_ip: default_limit(),
            leases_per_minute_per_client: default_limit(),
            proxy_per_minute_per_lease: default_limit(),
        }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ClientSection {
    pub label: String,
    #[serde(default)]
    pub allow: Option<AllowSpec>,
    #[serde(default)]
    pub providers: Option<Vec<String>>,
    #[serde(default)]
    pub session_ttl: Option<String>,
    #[serde(default)]
    pub lease_ttl: Option<String>,
    #[serde(default)]
    pub max_pending: Option<u8>,
    #[serde(default)]
    pub renewal: Option<String>,
    #[serde(default)]
    pub chain_ttl: Option<String>,
    #[serde(default)]
    pub renewal_notice: Option<String>,
    #[serde(default)]
    pub approval_reminder: Option<String>,
    #[serde(default)]
    pub ip_binding: Option<bool>,
    #[serde(default)]
    pub token_hash: Option<String>,
    #[serde(default)]
    pub created: Option<DateTime<Utc>>,
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Optional model catalog this client may select from.
    #[serde(default)]
    pub catalog: Option<CatalogSection>,
    /// Internal: where the encrypted per-client container lives.
    #[serde(default)]
    pub vault_file: Option<PathBuf>,
}

// ---------------------------------------------------------------------------
// Client file and join URI
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ClientFile {
    pub server: String,
    pub token: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pin: Option<String>,
    /// Written by `hcl join`; the wire protocol still needs the stable id.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider: Option<String>,
    /// Broker IPC endpoint for this profile.
    ///
    /// Defaults to `\\.\pipe\hcl-<client_id>`. It is configurable because two
    /// client profiles that happen to share a `client_id` (a copy of an install,
    /// a stand rebuilt with the same label) otherwise fight over one named pipe:
    /// the second broker cannot bind and exits, and the first one answers for the
    /// wrong server. Clones get their own endpoint instead of breaking silently.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub socket: Option<String>,
    /// Seconds before expiry at which the broker starts asking for a renewal.
    /// Default 600 (10 minutes).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub renew_before_seconds: Option<u64>,
    /// Ask for a renewal before the lease expires instead of after it is gone.
    ///
    /// The approval is still a human decision — the broker only opens the
    /// Telegram card early. `false` (the old behaviour) meant a host that ran
    /// for exactly one lease length and then died in the middle of a turn,
    /// because nothing asked until the token was already unusable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auto_renew: Option<bool>,
    /// Allow a new chat message to open one fresh approval after a request went
    /// unanswered. Needs the Hermes plugin; default true.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rearm_on_activity: Option<bool>,
    /// Keep `platform_secrets` in a sealed file so a broker restart (host
    /// reboot, upgrade) serves them before the next approval. Default true;
    /// set false to make every restart wait for a human.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cache_platform_secrets: Option<bool>,
    /// Log level for the broker (`error`, `warn`, `info`, `debug`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub log_level: Option<String>,
    /// Where the broker writes its log. Default: the OS cache directory.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub log_file: Option<String>,
    /// Direct-secret names that stay readable for the whole lease (startup
    /// credentials). Everything else is still handed over exactly once.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub platform_secrets: Vec<String>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct JoinPayload {
    pub v: u8,
    /// Public base URL.
    pub u: String,
    /// Client id (lowercase, stable).
    pub id: String,
    /// Long-lived client auth token.
    pub t: String,
    /// SPKI pin.
    pub p: String,
    /// PEM certificate, base64.
    pub ca: String,
    /// Expiry, ISO-8601.
    pub e: DateTime<Utc>,
}

pub fn encode_join(payload: &JoinPayload) -> Result<String, String> {
    let json = serde_json::to_vec(payload).map_err(|e| e.to_string())?;
    Ok(format!("hcl://join/{}", base64url::encode(&json)))
}

pub fn decode_join(uri: &str) -> Result<JoinPayload, String> {
    let raw = uri
        .strip_prefix("hcl://join/")
        .ok_or_else(|| "join URI must start with hcl://join/".to_string())?;
    let bytes = base64url::decode(raw).map_err(|e| format!("join URI is not base64url: {e}"))?;
    let payload: JoinPayload =
        serde_json::from_slice(&bytes).map_err(|e| format!("join URI payload: {e}"))?;
    if payload.v != 2 {
        return Err(format!("unsupported join version {}", payload.v));
    }
    if payload.e < Utc::now() {
        return Err("join URI has expired".to_string());
    }
    Ok(payload)
}

/// A one-time enrollment code: same transport data as [`JoinPayload`], but it
/// carries a short-lived secret instead of the long-lived client token. The
/// server exchanges the secret for the token exactly once.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct EnrollPayload {
    pub v: u8,
    pub u: String,
    pub id: String,
    /// One-time secret; 32 random bytes, base64url.
    pub s: String,
    pub p: String,
    pub ca: String,
    pub e: DateTime<Utc>,
}

pub fn encode_enroll(payload: &EnrollPayload) -> Result<String, String> {
    let json = serde_json::to_vec(payload).map_err(|e| e.to_string())?;
    Ok(format!("hcl://enroll/{}", base64url::encode(&json)))
}

pub fn decode_enroll(uri: &str) -> Result<EnrollPayload, String> {
    let raw = uri
        .strip_prefix("hcl://enroll/")
        .ok_or_else(|| "enrollment URI must start with hcl://enroll/".to_string())?;
    let bytes =
        base64url::decode(raw).map_err(|e| format!("enrollment URI is not base64url: {e}"))?;
    let payload: EnrollPayload =
        serde_json::from_slice(&bytes).map_err(|e| format!("enrollment URI payload: {e}"))?;
    if payload.v != 2 {
        return Err(format!("unsupported enrollment version {}", payload.v));
    }
    if payload.e < Utc::now() {
        return Err("enrollment URI has expired".to_string());
    }
    if payload.s.len() < 32 {
        return Err("enrollment secret is too short".to_string());
    }
    Ok(payload)
}

// ---------------------------------------------------------------------------
// Loading and conversion
// ---------------------------------------------------------------------------

impl ServerFile {
    pub fn load(path: &Path) -> Result<Self, ConfigError> {
        let raw = std::fs::read_to_string(path).map_err(|source| ConfigError::Read {
            path: path.to_path_buf(),
            source,
        })?;
        toml::from_str(&raw).map_err(|source| ConfigError::ParseToml {
            path: path.to_path_buf(),
            message: source.to_string(),
        })
    }

    pub fn save(&self, path: &Path) -> Result<(), ConfigError> {
        let text = toml::to_string_pretty(self).map_err(|source| ConfigError::Serialize {
            path: path.to_path_buf(),
            message: source.to_string(),
        })?;
        write_atomic(path, text.as_bytes())
    }

    /// Convert to the internal schema. Vault validation is still done by
    /// `ServerConfig::validate` with the master key.
    pub fn to_internal(&self) -> Result<ServerConfig, String> {
        let bind = self
            .server
            .listen
            .parse()
            .map_err(|e| format!("server.listen: {e}"))?;
        let public_base_url =
            Url::parse(&self.server.url).map_err(|e| format!("server.url: {e}"))?;
        let bot_token = resolve_secret(&self.telegram.bot_token)?;
        if self.telegram.approvers.is_empty() {
            return Err("telegram.approvers must not be empty".to_string());
        }
        let tls = TlsConfig {
            cert_path: self
                .tls
                .cert
                .clone()
                .unwrap_or_else(|| self.server.state_dir.join("tls/cert.pem")),
            key_path: self
                .tls
                .key
                .clone()
                .unwrap_or_else(|| self.server.state_dir.join("tls/key.pem")),
            min_protocol: TlsVersion::Tls13,
        };

        let mut clients = Vec::with_capacity(self.clients.len());
        for (id, section) in &self.clients {
            let client_id = ClientId::parse(id.clone()).map_err(|e| e.to_string())?;
            let token_hash = section.token_hash.clone().ok_or_else(|| {
                format!("clients.{id}.token_hash is missing; run `hcl server client add`")
            })?;
            let providers = section
                .providers
                .clone()
                .unwrap_or_else(|| self.defaults.providers.clone());
            let mut proxy_routes = BTreeMap::new();
            for name in &providers {
                let provider = self
                    .providers
                    .get(name)
                    .ok_or_else(|| format!("clients.{id}: unknown provider `{name}`"))?;
                let upstream_url = Url::parse(&provider.upstream)
                    .map_err(|e| format!("providers.{name}.upstream: {e}"))?;
                proxy_routes.insert(
                    name.clone(),
                    UpstreamRoute {
                        upstream_url,
                        secret_key: provider.secret.clone(),
                        inject_header: provider.header.clone(),
                        inject_format: provider.format.clone(),
                        path_prefix: provider.path_prefix.clone(),
                        allowed_methods: provider.methods.clone(),
                        models_source: provider.models_source,
                    },
                );
            }

            let allow = section
                .allow
                .clone()
                .unwrap_or_else(|| self.defaults.allow.clone());
            let allowed_cidrs = match allow {
                AllowSpec::Auto(_) => Vec::new(),
                AllowSpec::Nets(nets) => nets,
            };
            let session_ttl = parse_seconds(
                section
                    .session_ttl
                    .as_deref()
                    .unwrap_or(&self.defaults.session_ttl),
            )?;
            let lease_ttl = parse_seconds(
                section
                    .lease_ttl
                    .as_deref()
                    .unwrap_or(&self.defaults.lease_ttl),
            )?;
            let renewal =
                RenewalMode::parse(section.renewal.as_deref().unwrap_or(&self.defaults.renewal))?;
            let chain_ttl = parse_seconds_or_off(
                section
                    .chain_ttl
                    .as_deref()
                    .unwrap_or(&self.defaults.chain_ttl),
            )?;
            let renewal_notice = parse_seconds_or_off(
                section
                    .renewal_notice
                    .as_deref()
                    .unwrap_or(&self.defaults.renewal_notice),
            )?;
            let approval_reminder = parse_seconds_or_off(
                section
                    .approval_reminder
                    .as_deref()
                    .unwrap_or(&self.defaults.approval_reminder),
            )?;

            clients.push(ClientProfile {
                client_id: client_id.clone(),
                description: Some(section.label.clone()),
                auth_token_hash: token_hash,
                vault_file_path: section.vault_file.clone().unwrap_or_else(|| {
                    self.server
                        .state_dir
                        .join("vaults")
                        .join(format!("{id}.vault"))
                }),
                telegram: TelegramRouting::Shared {
                    chat_id: self.telegram.chat_id,
                    message_thread_id: self.telegram.thread_id,
                },
                approver_ids: self.telegram.approvers.clone(),
                allowed_cidrs,
                max_pending_sessions: section.max_pending.unwrap_or(self.defaults.max_pending),
                session_ttl_seconds: session_ttl.min(u16::MAX as u64) as u16,
                lease_ttl_seconds: lease_ttl.min(u32::MAX as u64) as u32,
                renewal,
                chain_ttl_seconds: chain_ttl,
                renewal_notice_seconds: renewal_notice,
                approval_reminder_seconds: approval_reminder,
                bind_lease_to_peer_ip: section.ip_binding.unwrap_or(self.defaults.ip_binding),
                proxy_routes,
                model_catalog: section.catalog.as_ref().map(CatalogSection::to_internal),
                enabled: section.enabled,
            });
        }

        Ok(ServerConfig {
            version: 2,
            public_base_url,
            bind,
            metrics_bind: None,
            tls,
            telegram_shared_bot_token: Some(SecretString::from(bot_token)),
            message_language: self.telegram.language,
            session_header_fallback: self.server.session_header_fallback,
            limits: LimitsConfig {
                init_per_minute_per_client: self.limits.leases_per_minute_per_client,
                status_per_minute_per_client: 60,
                init_per_minute_per_ip: self.limits.enroll_starts_per_minute_per_ip,
                proxy_per_minute_per_lease: self.limits.proxy_per_minute_per_lease,
            },
            clients,
        })
    }
}

/// A platform secret must be an environment-variable name: the broker hands it
/// to Hermes by that name, and a name with punctuation would be unaddressable
/// from the IPC query string.
fn validate_platform_secrets(names: &[String]) -> Result<(), String> {
    if names.len() > 16 {
        return Err("platform_secrets: at most 16 names".to_string());
    }
    let mut seen = std::collections::BTreeSet::new();
    for name in names {
        let bytes = name.as_bytes();
        let valid = !bytes.is_empty()
            && bytes.len() <= 64
            && (bytes[0].is_ascii_uppercase() || bytes[0] == b'_')
            && bytes
                .iter()
                .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || *b == b'_');
        if !valid {
            return Err(format!(
                "platform_secrets: `{name}` is not an environment-variable name"
            ));
        }
        if !seen.insert(name.as_str()) {
            return Err(format!("platform_secrets: `{name}` is listed twice"));
        }
    }
    Ok(())
}

impl ClientFile {
    pub fn load(path: &Path) -> Result<Self, ConfigError> {
        let raw = std::fs::read_to_string(path).map_err(|source| ConfigError::Read {
            path: path.to_path_buf(),
            source,
        })?;
        toml::from_str(&raw).map_err(|source| ConfigError::ParseToml {
            path: path.to_path_buf(),
            message: source.to_string(),
        })
    }

    pub fn save(&self, path: &Path) -> Result<(), ConfigError> {
        let text = toml::to_string_pretty(self).map_err(|source| ConfigError::Serialize {
            path: path.to_path_buf(),
            message: source.to_string(),
        })?;
        write_atomic(path, text.as_bytes())
    }

    pub fn to_internal(&self, ca_file: Option<PathBuf>) -> Result<ClientConfig, String> {
        let server_url = Url::parse(&self.server).map_err(|e| format!("server: {e}"))?;
        let client_id = ClientId::parse(
            self.client_id
                .clone()
                .ok_or_else(|| "client.toml is missing client_id; run `hcl join`".to_string())?,
        )
        .map_err(|e| e.to_string())?;
        let pin = self
            .pin
            .clone()
            .map(|p| SpkiPin::parse(&p))
            .transpose()?
            .ok_or_else(|| "client.toml is missing pin".to_string())?;
        let socket = match self.socket.as_deref() {
            Some(raw) if !raw.trim().is_empty() => PathBuf::from(raw.trim()),
            _ => default_socket(&client_id),
        };
        let platform_secrets = self.platform_secrets.clone();
        validate_platform_secrets(&platform_secrets)?;
        Ok(ClientConfig {
            server_url,
            client_id,
            auth_token: SecretString::from(self.token.clone()),
            tls: ClientTlsConfig {
                verify_platform_roots: false,
                pin_sha256: vec![pin],
                ca_file,
            },
            // Outlast the server's approval window: a client that gives up at
            // 150 s leaves the card in Telegram with no answerer.
            timeout_ms: 1_200_000,
            poll_interval_ms: 1_000,
            broker: Some(BrokerConfig {
                socket,
                renew_before_seconds: self.renew_before_seconds.unwrap_or(600),
                // Default true: an agent that runs for days must be able to renew
                // before the token dies. The human still approves every lease,
                // this only decides when the card is sent.
                auto_renew: self.auto_renew.unwrap_or(true),
                lease_check_seconds: 10,
                rearm_on_activity: self.rearm_on_activity.unwrap_or(true),
                platform_secrets,
                cache_platform_secrets: self.cache_platform_secrets.unwrap_or(true),
            }),
            log: LogConfig {
                level: self.log_level.clone().unwrap_or_else(|| "warn".to_string()),
                file: self
                    .log_file
                    .clone()
                    .filter(|p| !p.trim().is_empty())
                    .map(PathBuf::from),
            },
        })
    }
}

pub fn default_socket(client_id: &ClientId) -> PathBuf {
    #[cfg(windows)]
    {
        PathBuf::from(format!(r"\\.\pipe\hcl-{}", client_id.as_str()))
    }
    #[cfg(not(windows))]
    {
        let runtime = std::env::var_os("XDG_RUNTIME_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("/run/user/0"));
        runtime
            .join("hcl")
            .join(format!("{}.sock", client_id.as_str()))
    }
}

fn resolve_secret(raw: &str) -> Result<String, String> {
    if let Some(name) = raw.strip_prefix("env:") {
        std::env::var(name).map_err(|_| format!("environment variable {name} is not set"))
    } else {
        Ok(raw.to_string())
    }
}

/// `off` is a first-class value for the optional timers: it means "do not
/// send this message", not "invalid duration".
pub fn parse_seconds_or_off(raw: &str) -> Result<u64, String> {
    if raw.trim().eq_ignore_ascii_case("off") {
        Ok(0)
    } else {
        parse_seconds(raw)
    }
}

pub fn parse_seconds(raw: &str) -> Result<u64, String> {
    let raw = raw.trim();
    if raw.is_empty() {
        return Err("empty duration".to_string());
    }
    if let Ok(value) = raw.parse::<u64>() {
        return Ok(value);
    }
    let (number, unit) = raw.split_at(raw.len() - 1);
    let value: u64 = number
        .parse()
        .map_err(|_| format!("invalid duration `{raw}`"))?;
    let multiplier = match unit {
        "s" => 1,
        "m" => 60,
        "h" => 3_600,
        "d" => 86_400,
        _ => return Err(format!("invalid duration unit in `{raw}`")),
    };
    Ok(value * multiplier)
}

fn write_atomic(path: &Path, bytes: &[u8]) -> Result<(), ConfigError> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|source| ConfigError::Read {
            path: parent.to_path_buf(),
            source,
        })?;
    }
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, bytes).map_err(|source| ConfigError::Read {
        path: tmp.clone(),
        source,
    })?;
    std::fs::rename(&tmp, path).map_err(|source| ConfigError::Read {
        path: path.to_path_buf(),
        source,
    })?;
    Ok(())
}

fn default_state_dir() -> PathBuf {
    PathBuf::from("/var/lib/hcl")
}
fn default_log() -> String {
    "info".to_string()
}
fn default_tls_mode() -> String {
    "auto".to_string()
}
fn default_tls_days() -> u32 {
    365
}
fn default_prefix() -> String {
    "/".to_string()
}
fn default_methods() -> Vec<String> {
    vec!["GET".to_string(), "POST".to_string()]
}
fn default_inspect_bytes() -> u64 {
    64 * 1024
}
fn default_session() -> String {
    // The approval window: long enough that a person who is asleep or away can
    // still answer. The 5-minute default made a night card expire before
    // anyone saw it, and the lease died with it.
    "30m".to_string()
}
fn default_lease() -> String {
    "8h".to_string()
}
fn default_secrets() -> String {
    "8h".to_string()
}
fn default_renewal() -> String {
    "on_activity".to_string()
}
fn default_chain_ttl() -> String {
    "7d".to_string()
}
fn default_renewal_notice() -> String {
    "24h".to_string()
}
fn default_approval_reminder() -> String {
    "10m".to_string()
}
fn default_proxy_timeout() -> String {
    "10m".to_string()
}
fn default_limit() -> u32 {
    10
}
fn default_max_pending() -> u8 {
    1
}
fn default_true() -> bool {
    true
}

impl DefaultsSection {
    pub fn session_seconds(&self) -> Result<u64, String> {
        parse_seconds(&self.session_ttl)
    }
    pub fn lease_seconds(&self) -> Result<u64, String> {
        parse_seconds(&self.lease_ttl)
    }
    pub fn secrets_seconds(&self) -> Result<u64, String> {
        parse_seconds(&self.secrets_ttl)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_approval_window_defaults_to_thirty_minutes() {
        // At two minutes the card expired while the operator read it; at five
        // it expired while the operator slept.
        assert_eq!(parse_seconds(&default_session()).unwrap(), 1800);
    }

    #[test]
    fn reliability_fields_default_and_validate() {
        let mut file = sample();
        let internal = file.to_internal().unwrap();
        assert_eq!(internal.clients[0].renewal, RenewalMode::OnActivity);
        assert_eq!(internal.clients[0].chain_ttl_seconds, 604_800);
        assert_eq!(internal.clients[0].renewal_notice_seconds, 86_400);
        assert_eq!(internal.clients[0].approval_reminder_seconds, 600);

        // Explicit values survive, including `off`.
        file.defaults.renewal = "continuous".to_string();
        file.defaults.chain_ttl = "3d".to_string();
        file.defaults.renewal_notice = "off".to_string();
        let internal = file.to_internal().unwrap();
        assert_eq!(internal.clients[0].renewal, RenewalMode::Continuous);
        assert_eq!(internal.clients[0].chain_ttl_seconds, 259_200);
        assert_eq!(internal.clients[0].renewal_notice_seconds, 0);

        // A typo must fail loudly: an unknown policy silently falling back to
        // `on_activity` would look like the feature never shipped.
        let mut bad = sample();
        bad.defaults.renewal = "sometimes".to_string();
        assert!(bad.to_internal().unwrap_err().contains("renewal"));

        // `manual` was the documented spelling for years; refusing it would
        // stop a server that never used the key from starting after the update.
        let mut legacy = sample();
        legacy.defaults.renewal = "manual".to_string();
        let internal = legacy.to_internal().unwrap();
        assert_eq!(internal.clients[0].renewal, RenewalMode::OnActivity);
    }

    #[test]
    fn a_chain_shorter_than_its_lease_is_rejected() {
        // `sample()` resolves `env:HCL_TEST_BOT_TOKEN`; the other tests set it
        // as a side effect, but a single-test run (and CI ordering) must not
        // depend on that.
        std::env::set_var("HCL_TEST_BOT_TOKEN", "123:abc");
        let mut file = sample();
        file.defaults.renewal = "continuous".to_string();
        file.defaults.lease_ttl = "8h".to_string();
        file.defaults.chain_ttl = "1h".to_string();
        let internal = file.to_internal().unwrap();
        let key = [7u8; 32];
        let err = internal.validate(&key).unwrap_err();
        assert!(
            format!("{err}").contains("chain_ttl_seconds"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn session_header_fallback_defaults_true_and_can_be_disabled() {
        std::env::set_var("HCL_TEST_BOT_TOKEN", "123:abc");
        let file = sample();
        assert!(file.server.session_header_fallback);
        assert!(file.to_internal().unwrap().session_header_fallback);

        let mut disabled = sample();
        disabled.server.session_header_fallback = false;
        assert!(!disabled.to_internal().unwrap().session_header_fallback);
    }

    fn sample() -> ServerFile {
        toml::from_str(
            r#"
[server]
listen = "0.0.0.0:9443"
url = "https://hcl.example.com:9443"
state_dir = "/var/lib/hcl"

[telegram]
bot_token = "env:HCL_TEST_BOT_TOKEN"
chat_id = -1001234567890
approvers = [111111111]

[providers.opencode]
upstream = "https://api.opencode.ai"
secret = "OPENCODE_GO_KEY"
header = "Authorization"
format = "Bearer {secret}"
path_prefix = "/v1/"

[defaults]
providers = ["opencode"]
session_ttl = "2m"
lease_ttl = "8h"

[clients.01jex3k8q9v7m2n4p6r8t0w2xz]
label = "hcl-win-prod-01"
allow = ["203.0.113.20/32"]
token_hash = "blake3$7f83b1657ff1fc53b92dc18148a1d65dfc2d4b1fa3d677284addd200126d9069"
"#,
        )
        .unwrap()
    }

    #[test]
    fn converts_server_file_to_internal_schema() {
        std::env::set_var("HCL_TEST_BOT_TOKEN", "123:abc");
        let file = sample();
        let internal = file.to_internal().unwrap();
        assert_eq!(internal.version, 2);
        assert_eq!(internal.bind.to_string(), "0.0.0.0:9443");
        assert_eq!(internal.clients.len(), 1);
        let client = &internal.clients[0];
        assert_eq!(client.client_id.as_str(), "01jex3k8q9v7m2n4p6r8t0w2xz");
        assert_eq!(client.session_ttl_seconds, 120);
        assert_eq!(client.lease_ttl_seconds, 28_800);
        assert_eq!(client.proxy_routes.len(), 1);
        assert_eq!(
            client.proxy_routes["opencode"].secret_key,
            "OPENCODE_GO_KEY"
        );
        assert_eq!(client.approver_ids, vec![111111111]);
        assert_eq!(client.allowed_cidrs.len(), 1);
        assert_eq!(internal.limits.init_per_minute_per_client, 10);
        assert_eq!(internal.limits.init_per_minute_per_ip, 10);
        assert_eq!(internal.limits.proxy_per_minute_per_lease, 10);
    }

    #[test]
    fn missing_provider_is_rejected() {
        std::env::set_var("HCL_TEST_BOT_TOKEN", "123:abc");
        let mut file = sample();
        file.defaults.providers = vec!["missing".to_string()];
        assert!(file.to_internal().unwrap_err().contains("unknown provider"));
    }

    #[test]
    fn join_uri_round_trips_and_rejects_expiry() {
        let payload = JoinPayload {
            v: 2,
            u: "https://hcl.example.com:9443".to_string(),
            id: "01jex3k8q9v7m2n4p6r8t0w2xz".to_string(),
            t: "hcl_c2_token".to_string(),
            p: "pin".to_string(),
            ca: "pem".to_string(),
            e: Utc::now() + chrono::Duration::minutes(15),
        };
        let uri = encode_join(&payload).unwrap();
        let decoded = decode_join(&uri).unwrap();
        assert_eq!(decoded.id, payload.id);

        let mut expired = payload;
        expired.e = Utc::now() - chrono::Duration::seconds(1);
        let uri = encode_join(&expired).unwrap();
        assert!(decode_join(&uri).unwrap_err().contains("expired"));
    }

    #[test]
    fn enroll_uri_round_trips_and_rejects_expiry() {
        let payload = EnrollPayload {
            v: 2,
            u: "https://hcl.example.com:9443".to_string(),
            id: "hcl-win-prod-01".to_string(),
            s: "A".repeat(43),
            p: "pin".to_string(),
            ca: "pem".to_string(),
            e: Utc::now() + chrono::Duration::minutes(15),
        };
        let uri = encode_enroll(&payload).unwrap();
        let decoded = decode_enroll(&uri).unwrap();
        assert_eq!(decoded.id, payload.id);
        assert_eq!(decoded.s, payload.s);
        assert!(decode_join(&uri).is_err());

        let mut expired = payload;
        expired.e = Utc::now() - chrono::Duration::seconds(1);
        let uri = encode_enroll(&expired).unwrap();
        assert!(decode_enroll(&uri).unwrap_err().contains("expired"));
    }

    #[test]
    fn durations_accept_units_and_numbers() {
        assert_eq!(parse_seconds("120").unwrap(), 120);
        assert_eq!(parse_seconds("2m").unwrap(), 120);
        assert_eq!(parse_seconds("8h").unwrap(), 28_800);
        assert_eq!(parse_seconds("1d").unwrap(), 86_400);
        assert!(parse_seconds("2w").is_err());
    }

    #[test]
    fn client_file_converts_to_internal() {
        let file: ClientFile = toml::from_str(
            r#"
server = "https://hcl.example.com:9443"
token = "hcl_c2_token"
pin = "nmUnYj9gYcWo3rHMExGDc23flOF_-PZRvT4kG5wJdJA"
client_id = "01jex3k8q9v7m2n4p6r8t0w2xz"
"#,
        )
        .unwrap();
        let internal = file.to_internal(None).unwrap();
        assert_eq!(internal.client_id.as_str(), "01jex3k8q9v7m2n4p6r8t0w2xz");
        assert!(!internal.tls.verify_platform_roots);
        assert_eq!(internal.tls.pin_sha256.len(), 1);
        assert!(internal.broker.is_some());
    }

    #[test]
    fn catalog_and_models_source_survive_the_round_trip() {
        std::env::set_var("HCL_TEST_BOT_TOKEN", "123:abc");
        let file: ServerFile = toml::from_str(
            r#"
[server]
listen = "0.0.0.0:9443"
url = "https://vault.example.com:9443"

[telegram]
bot_token = "env:HCL_TEST_BOT_TOKEN"
chat_id = -1001234567890
approvers = [111111111]

[providers.openai]
upstream = "https://api.openai.com"
secret = "OPENAI_API_KEY"
header = "Authorization"
format = "Bearer {secret}"
path_prefix = "/v1/"
models_source = "catalog"

[providers.anthropic]
upstream = "https://api.anthropic.com"
secret = "ANTHROPIC_API_KEY"
header = "x-api-key"
format = "{secret}"
path_prefix = "/v1/"
models_source = "merge"

[defaults]
providers = ["openai", "anthropic"]

[clients.demo]
label = "demo"
token_hash = "blake3$7f83b1657ff1fc53b92dc18148a1d65dfc2d4b1fa3d677284addd200126d9069"

[clients.demo.catalog]
label = "Work"
default_model = "gpt-6-sol"
reject_unknown_models = true
max_inspect_bytes = 32768

[[clients.demo.catalog.models]]
id = "gpt-6-sol"
route = "openai"
context_length = 272000

[[clients.demo.catalog.models]]
id = "claude-opus-4.6"
route = "anthropic"
upstream_model = "claude-opus-4-6"
display_name = "Claude Opus 4.6"
api_mode = "chat_completions"
context_length = 200000
max_output_tokens = 32000

[[clients.demo.catalog.models]]
id = "gpt-6-sol"
route = "openai"
context_length = 1
"#,
        )
        .unwrap();
        let internal = file.to_internal().unwrap();
        assert_eq!(internal.version, 2);
        let profile = &internal.clients[0];
        assert_eq!(
            profile.proxy_routes["openai"].models_source,
            ModelsSource::Catalog
        );
        assert_eq!(
            profile.proxy_routes["anthropic"].models_source,
            ModelsSource::Merge
        );

        let catalog = profile.model_catalog.as_ref().unwrap();
        assert_eq!(catalog.label.as_deref(), Some("Work"));
        assert_eq!(catalog.default_model.as_deref(), Some("gpt-6-sol"));
        assert!(catalog.reject_unknown_models);
        assert_eq!(catalog.max_inspect_bytes, 32_768);
        assert_eq!(catalog.models.len(), 3);
        assert_eq!(catalog.models_for_route("openai").count(), 2);
        let claude = catalog.model("claude-opus-4.6").unwrap();
        assert_eq!(claude.upstream_id(), "claude-opus-4-6");
        assert_eq!(claude.display_name.as_deref(), Some("Claude Opus 4.6"));
        assert_eq!(claude.api_mode, Some(crate::ModelApiMode::ChatCompletions));
        assert!(claude.capabilities.tools);

        // The duplicate id and the unknown route are rejected by validation.
        let dir = tempfile::tempdir().unwrap();
        let mut config = internal;
        config.clients[0].vault_file_path = dir.path().join("v.vault");
        let err = config.validate(&[7u8; 32]).unwrap_err().to_string();
        assert!(err.contains("duplicate model id 'gpt-6-sol'"), "{err}");

        // A provider that declares no `models_source` keeps the pass-through.
        let plain = toml::from_str::<ServerFile>(
            r#"
[server]
listen = "0.0.0.0:9443"
url = "https://vault.example.com:9443"

[telegram]
bot_token = "x"
chat_id = -1
approvers = [1]

[providers.openai]
upstream = "https://api.openai.com"
secret = "OPENAI_API_KEY"
header = "Authorization"
format = "Bearer {secret}"
"#,
        )
        .unwrap();
        let internal = plain.to_internal().unwrap();
        assert!(internal.clients.is_empty(), "no client is enrolled yet");
    }
}

#[cfg(test)]
mod socket_tests {
    use super::*;

    fn client(socket: Option<&str>) -> ClientFile {
        ClientFile {
            server: "https://vault.example.com:9443".to_string(),
            token: "t".to_string(),
            pin: Some("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".to_string()),
            client_id: Some("ws-01".to_string()),
            provider: None,
            socket: socket.map(str::to_string),
            renew_before_seconds: None,
            auto_renew: None,
            rearm_on_activity: None,
            cache_platform_secrets: None,
            platform_secrets: Vec::new(),
            log_level: None,
            log_file: None,
        }
    }

    /// Two profiles can legitimately share a `client_id` (a copied install, a
    /// stand rebuilt under the same label). Without a per-profile endpoint the
    /// second broker cannot bind the pipe and exits, and the first one answers
    /// for the wrong server — a failure that looks like "broker is unavailable".
    #[test]
    fn a_profile_can_carry_its_own_broker_endpoint() {
        let custom = client(Some("/run/hcl/ws-01-clone.sock"))
            .to_internal(None)
            .expect("config");
        assert_eq!(
            custom.broker.expect("broker").socket,
            PathBuf::from("/run/hcl/ws-01-clone.sock")
        );
    }

    #[test]
    fn without_a_socket_the_default_is_derived_from_the_client_id() {
        let default = client(None).to_internal(None).expect("config");
        let socket = default.broker.expect("broker").socket;
        let text = socket.to_string_lossy();
        // Windows names the pipe `hcl-<id>`, POSIX the file `<id>.sock`; both
        // carry the id, which is what keeps profiles apart.
        assert!(text.contains("ws-01"), "default endpoint: {text}");
    }

    #[test]
    fn an_empty_socket_falls_back_to_the_default() {
        let empty = client(Some("   ")).to_internal(None).expect("config");
        let socket = empty.broker.expect("broker").socket;
        assert!(socket.to_string_lossy().contains("ws-01"));
    }
}
