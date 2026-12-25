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
use hcl_core::wire::MessageLanguage;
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
    /// Language of the approval cards. `en` unless the deployment says `ru`.
    #[serde(default)]
    pub message_language: MessageLanguage,
    /// Fill a missing `x-opencode-session` on proxied requests with a
    /// lease-stable value. On by default so older relays and plain `curl` work.
    #[serde(default = "default_true")]
    pub session_header_fallback: bool,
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
            .field("message_language", &self.message_language)
            .field("session_header_fallback", &self.session_header_fallback)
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

/// How a live lease may be continued past its own expiry.
#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum RenewalMode {
    /// Every lease needs a fresh card and a human decision.
    #[default]
    OnActivity,
    /// The server extends a live lease without a card until the chain cap is
    /// reached; a human is asked only when the chain breaks or runs out.
    Continuous,
}

impl RenewalMode {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::OnActivity => "on_activity",
            Self::Continuous => "continuous",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim() {
            // `manual` was the documented spelling before the mode became
            // real; accept it instead of refusing to start the server.
            "on_activity" | "manual" => Ok(Self::OnActivity),
            "continuous" => Ok(Self::Continuous),
            other => Err(format!(
                "renewal: expected `on_activity`, `manual` or `continuous`, got `{other}`"
            )),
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
    /// `on_activity` (default) keeps a human in every lease; `continuous`
    /// lets the server extend a live lease until `chain_ttl_seconds`.
    #[serde(default)]
    pub renewal: RenewalMode,
    /// Hard cap on one uninterrupted chain of leases. `0` disables silent
    /// renewal even under `renewal = "continuous"`.
    #[serde(default = "default_chain_ttl")]
    pub chain_ttl_seconds: u64,
    /// Minimum gap between "extended automatically" notices. `0` = off.
    #[serde(default = "default_renewal_notice")]
    pub renewal_notice_seconds: u64,
    /// How long before the approval deadline one reminder is sent. `0` = off.
    #[serde(default = "default_approval_reminder")]
    pub approval_reminder_seconds: u64,
    #[serde(default = "default_true")]
    pub bind_lease_to_peer_ip: bool,
    #[serde(default)]
    pub proxy_routes: BTreeMap<String, UpstreamRoute>,
    /// Optional per-client model catalog. Metadata only: no secret material,
    /// no new vault keys. Requires `version: 2`.
    #[serde(default)]
    pub model_catalog: Option<ModelCatalog>,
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
            .field("renewal", &self.renewal)
            .field("chain_ttl_seconds", &self.chain_ttl_seconds)
            .field("renewal_notice_seconds", &self.renewal_notice_seconds)
            .field("approval_reminder_seconds", &self.approval_reminder_seconds)
            .field("bind_lease_to_peer_ip", &self.bind_lease_to_peer_ip)
            .field("proxy_routes", &self.proxy_routes)
            .field("model_catalog", &self.model_catalog)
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
    /// Who answers `GET <path_prefix>models` on this route: the upstream
    /// (today's pass-through), the client's catalog, or both merged. Anything
    /// other than `upstream` needs a catalog and requires `GET` in
    /// `allowed_methods`. Requires `version: 2`.
    #[serde(default)]
    pub models_source: ModelsSource,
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
            .field("models_source", &self.models_source)
            .finish()
    }
}

/// Hermes Agent's canonical reasoning-effort vocabulary
/// (`VALID_REASONING_EFFORTS` in `hermes_constants.py`), excluding the explicit
/// "off" level, which Hermes accepts as `none` alongside the ladder.
pub const REASONING_EFFORT_LEVELS: [&str; 7] =
    ["minimal", "low", "medium", "high", "xhigh", "max", "ultra"];

/// The explicit "thinking off" level.
pub const REASONING_EFFORT_NONE: &str = "none";

/// Upper bound for `model_catalog.max_inspect_bytes`: reading more of a request
/// body than this on the proxy path is not worth the latency.
///
/// Raised from 1 MiB to 16 MiB: a Hermes turn carrying a long agent context
/// exceeds 1 MiB, and bodies over the budget are forwarded streamed and cannot
/// be replayed after an upstream HTTP/2 reset. Buffering up to 16 MiB lets the
/// existing one-shot retry cover those requests.
pub const MAX_INSPECT_BYTES: u64 = 16 * 1024 * 1024;

/// A level Hermes can send: a ladder entry or the explicit "off".
pub fn is_reasoning_level(level: &str) -> bool {
    level == REASONING_EFFORT_NONE || REASONING_EFFORT_LEVELS.contains(&level)
}

/// Who answers the model-discovery endpoint of a route.
#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ModelsSource {
    /// Pass the request through to the upstream; today's behaviour.
    #[default]
    Upstream,
    /// Answer from the client's `model_catalog` without calling the upstream.
    Catalog,
    /// Answer with the catalog's ids followed by the upstream's extra ids.
    Merge,
}

impl ModelsSource {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Upstream => "upstream",
            Self::Catalog => "catalog",
            Self::Merge => "merge",
        }
    }
}

/// Wire shape a model speaks upstream, mirroring Hermes' `api_mode`.
#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ModelApiMode {
    ChatCompletions,
    AnthropicMessages,
    CodexResponses,
}

impl ModelApiMode {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::ChatCompletions => "chat_completions",
            Self::AnthropicMessages => "anthropic_messages",
            Self::CodexResponses => "codex_responses",
        }
    }
}

/// Where a thinking level has to travel in the request body, mirroring how
/// Hermes' transports place it for a given provider.
#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ThinkingWire {
    #[default]
    #[serde(rename = "reasoning_effort")]
    ReasoningEffort,
    #[serde(rename = "extra_body.reasoning")]
    ExtraBodyReasoning,
    #[serde(rename = "extra_body.thinking")]
    ExtraBodyThinking,
    #[serde(rename = "none")]
    None,
}

impl ThinkingWire {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::ReasoningEffort => "reasoning_effort",
            Self::ExtraBodyReasoning => "extra_body.reasoning",
            Self::ExtraBodyThinking => "extra_body.thinking",
            Self::None => "none",
        }
    }
}

/// Which levels a model takes and where they travel.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ThinkingSpec {
    /// Range vocabulary: `none` plus any of `REASONING_EFFORT_LEVELS`.
    pub supported: Vec<String>,
    /// Level the catalog recommends; must be one of `supported`.
    #[serde(default)]
    pub default: Option<String>,
    #[serde(default)]
    pub wire: ThinkingWire,
}

/// Declared capabilities. `reasoning` defaults to "the catalog declares levels".
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ModelCapabilities {
    #[serde(default)]
    pub vision: bool,
    #[serde(default = "default_true")]
    pub tools: bool,
    #[serde(default)]
    pub reasoning: Option<bool>,
}

impl Default for ModelCapabilities {
    fn default() -> Self {
        Self {
            vision: false,
            tools: true,
            reasoning: None,
        }
    }
}

/// One selectable model of a client.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CatalogModel {
    /// Exactly what the agent puts into the request's `model` field.
    pub id: String,
    /// Existing `proxy_routes` key this model is served through.
    pub route: String,
    /// Upstream id when it differs from `id` (sent instead of `id`).
    #[serde(default)]
    pub upstream_model: Option<String>,
    #[serde(default)]
    pub display_name: Option<String>,
    #[serde(default)]
    pub api_mode: Option<ModelApiMode>,
    /// Total context window; drives history compression in the agent.
    pub context_length: u64,
    #[serde(default)]
    pub max_output_tokens: Option<u64>,
    #[serde(default)]
    pub capabilities: ModelCapabilities,
    #[serde(default)]
    pub thinking: Option<ThinkingSpec>,
}

impl CatalogModel {
    /// The id to send upstream: `upstream_model` when set, `id` otherwise.
    pub fn upstream_id(&self) -> &str {
        self.upstream_model.as_deref().unwrap_or(&self.id)
    }

    /// `reasoning` as served: the explicit flag, else "the catalog declares
    /// thinking levels for this model".
    pub fn supports_reasoning(&self) -> bool {
        self.capabilities.reasoning.unwrap_or_else(|| {
            self.thinking
                .as_ref()
                .is_some_and(|thinking| !thinking.supported.is_empty())
        })
    }
}

/// Per-client model catalog: what the host may select, never how to reach it.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ModelCatalog {
    /// Provider name the host shows to the human; `HCL` when omitted.
    #[serde(default)]
    pub label: Option<String>,
    /// Preselected model; must be one of `models[].id`.
    #[serde(default)]
    pub default_model: Option<String>,
    /// Reject a proxied request whose `model` is not in this catalog. Off means
    /// today's blind pass-through; a `version: 1` file has no catalog at all.
    #[serde(default = "default_true")]
    pub reject_unknown_models: bool,
    /// Bytes of a JSON request body the proxy may read to check `model`. `0`
    /// disables inspection; a body above the limit is forwarded unchecked
    /// (fail-open), never refused.
    #[serde(default = "default_inspect_bytes")]
    pub max_inspect_bytes: u64,
    pub models: Vec<CatalogModel>,
}

impl ModelCatalog {
    pub fn model(&self, id: &str) -> Option<&CatalogModel> {
        self.models.iter().find(|model| model.id == id)
    }

    /// Resolve a model by bare id or by the provider-qualified `<route>/<id>`
    /// form used when two routes declare the same id. A bare id that appears on
    /// more than one route is ambiguous and resolves to `None`.
    pub fn resolve(&self, id: &str) -> Option<&CatalogModel> {
        if let Some((route, bare)) = id.split_once('/') {
            if let Some(model) = self
                .models
                .iter()
                .find(|model| model.route == route && model.id == bare)
            {
                return Some(model);
            }
        }
        let mut matches = self.models.iter().filter(|model| model.id == id);
        let first = matches.next()?;
        if matches.next().is_some() {
            return None;
        }
        Some(first)
    }

    /// Number of routes that declare `id` (the same route twice still counts
    /// as one provider; validation rejects that separately).
    pub fn routes_for_id(&self, id: &str) -> usize {
        let mut seen = HashSet::new();
        for model in self.models.iter().filter(|model| model.id == id) {
            seen.insert(model.route.as_str());
        }
        seen.len()
    }

    /// Model id exposed to clients: the bare catalog id, or `<route>/<id>` when
    /// the same id exists on more than one route so the two entries stay
    /// distinguishable in a client-side provider/model picker.
    pub fn qualified_id(&self, model: &CatalogModel) -> String {
        if self.routes_for_id(&model.id) > 1 {
            format!("{}/{}", model.route, model.id)
        } else {
            model.id.clone()
        }
    }

    pub fn models_for_route<'a>(
        &'a self,
        route: &'a str,
    ) -> impl Iterator<Item = &'a CatalogModel> + 'a {
        self.models.iter().filter(move |model| model.route == route)
    }

    pub fn has_route(&self, route: &str) -> bool {
        self.models_for_route(route).next().is_some()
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
    /// Direct-secret names the broker keeps readable for the whole lease
    /// instead of handing over once. Startup credentials (a bot token) must
    /// survive a gateway restart without a new approval; everything not named
    /// here keeps the one-shot delivery.
    #[serde(default)]
    pub platform_secrets: Vec<String>,
    /// Keep the bootstrap secrets on disk so a restarted broker (host reboot,
    /// binary upgrade) can serve them before it has a new lease. Without it the
    /// gateway starts without a bot token and no one can approve the card.
    /// Windows DPAPI protects the file; on POSIX it is `0600`.
    #[serde(default = "default_true")]
    pub cache_platform_secrets: bool,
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
/// 64 KiB: enough for a chat request's `model` field plus a system prompt,
/// small enough that reading it costs nothing measurable on the proxy path.
fn default_inspect_bytes() -> u64 {
    64 * 1024
}
fn default_tls_min() -> TlsVersion {
    TlsVersion::Tls13
}
fn default_max_pending() -> u8 {
    1
}
fn default_session_ttl() -> u16 {
    // The approval window: long enough that a person who stepped away can
    // still answer. At five minutes the card expired overnight while the
    // operator slept, and the lease died with it.
    1800
}
fn default_lease_ttl() -> u32 {
    28_800
}
fn default_chain_ttl() -> u64 {
    7 * 86_400
}
fn default_renewal_notice() -> u64 {
    86_400
}
fn default_approval_reminder() -> u64 {
    600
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
    // Must outlast the server's approval window (default 15 min, max 30 min) or
    // the client gives up while the card is still waiting for a human.
    1_200_000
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
        if !matches!(self.version, 1 | 2) {
            errors.push("version", format!("expected 1 or 2, got {}", self.version));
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
            if !(30..=1800).contains(&profile.session_ttl_seconds) {
                errors.push(
                    format!("{prefix}.session_ttl_seconds"),
                    "must be within 30..=1800",
                );
            }
            if !(300..=86_400).contains(&profile.lease_ttl_seconds) {
                errors.push(
                    format!("{prefix}.lease_ttl_seconds"),
                    "must be within 300..=86400",
                );
            }
            // A chain shorter than a single lease would ask for a card before
            // the first lease ever ends. `0` means "no silent renewal".
            if profile.chain_ttl_seconds != 0
                && !(3_600..=2_592_000).contains(&profile.chain_ttl_seconds)
            {
                errors.push(
                    format!("{prefix}.chain_ttl_seconds"),
                    "must be 0 or within 3600..=2592000",
                );
            }
            if profile.renewal == RenewalMode::Continuous
                && profile.chain_ttl_seconds != 0
                && profile.chain_ttl_seconds < u64::from(profile.lease_ttl_seconds)
            {
                errors.push(
                    format!("{prefix}.chain_ttl_seconds"),
                    "must not be shorter than lease_ttl_seconds",
                );
            }
            if profile.renewal_notice_seconds != 0
                && !(60..=604_800).contains(&profile.renewal_notice_seconds)
            {
                errors.push(
                    format!("{prefix}.renewal_notice_seconds"),
                    "must be 0 or within 60..=604800",
                );
            }
            if profile.approval_reminder_seconds != 0
                && !(60..=86_400).contains(&profile.approval_reminder_seconds)
            {
                errors.push(
                    format!("{prefix}.approval_reminder_seconds"),
                    "must be 0 or within 60..=86400",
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
                // A base URL without a trailing slash is joined as a *file*:
                // `https://api.example/provider` + `v1/chat` drops `/provider`
                // and the request lands on a different endpoint. The server also
                // refuses such a route at request time; reject it at load time.
                if route.upstream_url.path() != "/" && !route.upstream_url.path().ends_with('/') {
                    errors.push(
                        format!("{route_path}.upstream_url"),
                        "must end with '/' when it has a path (e.g. https://api.example/provider/)",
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

            validate_model_catalog(&mut errors, &prefix, profile, self.version);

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

fn valid_model_id(value: &str) -> bool {
    let bytes = value.as_bytes();
    (1..=96).contains(&bytes.len()) && bytes.iter().all(u8::is_ascii_graphic)
}

fn valid_label(value: &str, max: usize) -> bool {
    !value.trim().is_empty() && value.chars().count() <= max && !value.chars().any(char::is_control)
}

/// Validates the optional `model_catalog` block and the `models_source`
/// switches that depend on it. Both are `version: 2` only: a `version: 1`
/// server rejects them loudly instead of silently ignoring a catalog that
/// looks configured.
fn validate_model_catalog(
    errors: &mut ConfigErrors,
    prefix: &str,
    profile: &ClientProfile,
    version: u16,
) {
    let catalog = profile.model_catalog.as_ref();
    if catalog.is_some() && version < 2 {
        errors.push(
            format!("{prefix}.model_catalog"),
            "requires version 2 in server.yaml",
        );
    }

    for (name, route) in &profile.proxy_routes {
        if route.models_source == ModelsSource::Upstream {
            continue;
        }
        let path = format!("{prefix}.proxy_routes.{name}.models_source");
        if version < 2 {
            errors.push(path.clone(), "requires version 2 in server.yaml");
        }
        if !route
            .allowed_methods
            .iter()
            .any(|method| method.eq_ignore_ascii_case("GET"))
        {
            errors.push(path.clone(), "requires GET in allowed_methods");
        }
        match catalog {
            Some(catalog) if catalog.has_route(name) => {}
            _ => errors.push(
                path,
                format!("requires a model_catalog entry with route '{name}'"),
            ),
        }
    }

    let Some(catalog) = catalog else {
        return;
    };
    let base = format!("{prefix}.model_catalog");
    if catalog.models.is_empty() {
        errors.push(format!("{base}.models"), "must not be empty");
    }
    if catalog.max_inspect_bytes > MAX_INSPECT_BYTES {
        errors.push(
            format!("{base}.max_inspect_bytes"),
            format!("must not exceed {MAX_INSPECT_BYTES} (16 MiB)"),
        );
    }
    if let Some(label) = &catalog.label {
        if !valid_label(label, 32) {
            errors.push(
                format!("{base}.label"),
                "must be 1..=32 characters without control characters",
            );
        }
    }

    let mut ids: HashSet<(&str, &str)> = HashSet::new();
    for (index, model) in catalog.models.iter().enumerate() {
        let path = format!("{base}.models[{index}]");
        if !valid_model_id(&model.id) {
            errors.push(
                format!("{path}.id"),
                "must be 1..=96 printable ASCII characters without spaces",
            );
        }
        // The same model id on two routes is a real-world case (two providers
        // offering the same upstream model). It is allowed and disambiguated
        // at projection time with `<route>/<id>`; two entries with the same id
        // on one route are still a mistake.
        if !ids.insert((model.id.as_str(), model.route.as_str())) {
            errors.push(
                format!("{path}.id"),
                format!("duplicate model id '{}'", model.id),
            );
        }
        if !profile.proxy_routes.contains_key(&model.route) {
            errors.push(
                format!("{path}.route"),
                format!("route '{}' is not in proxy_routes", model.route),
            );
        }
        if model.context_length == 0 {
            errors.push(
                format!("{path}.context_length"),
                "must be greater than zero",
            );
        }
        if let Some(max_output) = model.max_output_tokens {
            if max_output == 0 {
                errors.push(
                    format!("{path}.max_output_tokens"),
                    "must be greater than zero",
                );
            } else if max_output > model.context_length {
                errors.push(
                    format!("{path}.max_output_tokens"),
                    "must not exceed context_length",
                );
            }
        }
        if let Some(upstream) = &model.upstream_model {
            if !valid_model_id(upstream) {
                errors.push(
                    format!("{path}.upstream_model"),
                    "must be 1..=96 printable ASCII characters without spaces",
                );
            }
        }
        if let Some(display) = &model.display_name {
            if !valid_label(display, 120) {
                errors.push(
                    format!("{path}.display_name"),
                    "must be 1..=120 characters without control characters",
                );
            }
        }
        if let Some(thinking) = &model.thinking {
            validate_thinking(errors, &format!("{path}.thinking"), thinking);
        }
    }

    if let Some(default) = &catalog.default_model {
        if catalog.resolve(default).is_none() {
            let ambiguous = catalog.routes_for_id(default) > 1;
            errors.push(
                format!("{base}.default_model"),
                if ambiguous {
                    format!("'{default}' is declared by multiple routes; use '<route>/{default}'")
                } else {
                    format!("'{default}' is not one of models[].id")
                },
            );
        }
    }
}

fn validate_thinking(errors: &mut ConfigErrors, path: &str, thinking: &ThinkingSpec) {
    if thinking.supported.is_empty() {
        errors.push(format!("{path}.supported"), "must not be empty");
    }
    let mut seen: HashSet<&str> = HashSet::new();
    for (index, level) in thinking.supported.iter().enumerate() {
        if !is_reasoning_level(level) {
            errors.push(
                format!("{path}.supported[{index}]"),
                format!(
                    "'{level}' is not a reasoning level (allowed: none, {})",
                    REASONING_EFFORT_LEVELS.join(", ")
                ),
            );
        }
        if !seen.insert(level.as_str()) {
            errors.push(
                format!("{path}.supported[{index}]"),
                format!("duplicate level '{level}'"),
            );
        }
    }
    if let Some(default) = &thinking.default {
        if !seen.contains(default.as_str()) {
            errors.push(
                format!("{path}.default"),
                format!("'{default}' is not listed in supported"),
            );
        }
    }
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
            renewal: RenewalMode::OnActivity,
            chain_ttl_seconds: 604_800,
            renewal_notice_seconds: 86_400,
            approval_reminder_seconds: 600,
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
                    models_source: ModelsSource::Upstream,
                },
            )]),
            model_catalog: None,
            enabled: true,
        }
    }

    fn sample_server(dir: &Path) -> ServerConfig {
        ServerConfig {
            message_language: MessageLanguage::En,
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
            session_header_fallback: true,
            clients: vec![sample_profile(dir)],
        }
    }

    #[test]
    fn valid_server_config_passes() {
        let dir = tempfile::tempdir().unwrap();
        sample_server(dir.path()).validate(&master()).unwrap();
    }

    #[test]
    fn the_approval_window_accepts_up_to_thirty_minutes() {
        let dir = tempfile::tempdir().unwrap();
        let mut config = sample_server(dir.path());

        config.clients[0].session_ttl_seconds = 1800;
        config.validate(&master()).unwrap();

        config.clients[0].session_ttl_seconds = 1801;
        let err = config.validate(&master()).unwrap_err().to_string();
        assert!(err.contains("session_ttl_seconds"), "{err}");
        assert!(err.contains("30..=1800"), "{err}");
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

    // -----------------------------------------------------------------------
    // Model catalog
    // -----------------------------------------------------------------------

    fn levels(levels: &[&str]) -> Vec<String> {
        levels.iter().map(|level| (*level).to_string()).collect()
    }

    fn sample_catalog() -> ModelCatalog {
        ModelCatalog {
            label: Some("HCL".to_string()),
            default_model: Some("claude-opus-4.6".to_string()),
            reject_unknown_models: true,
            max_inspect_bytes: default_inspect_bytes(),
            models: vec![
                CatalogModel {
                    id: "claude-opus-4.6".to_string(),
                    route: "anthropic".to_string(),
                    upstream_model: Some("claude-opus-4-6".to_string()),
                    display_name: Some("Claude Opus 4.6".to_string()),
                    api_mode: Some(ModelApiMode::ChatCompletions),
                    context_length: 200_000,
                    max_output_tokens: Some(32_000),
                    capabilities: ModelCapabilities {
                        vision: true,
                        tools: true,
                        reasoning: None,
                    },
                    thinking: Some(ThinkingSpec {
                        supported: levels(&["none", "low", "medium", "high", "xhigh", "max"]),
                        default: Some("medium".to_string()),
                        wire: ThinkingWire::ExtraBodyReasoning,
                    }),
                },
                CatalogModel {
                    id: "gpt-6-sol".to_string(),
                    route: "openai".to_string(),
                    upstream_model: None,
                    display_name: None,
                    api_mode: None,
                    context_length: 272_000,
                    max_output_tokens: None,
                    capabilities: ModelCapabilities::default(),
                    thinking: Some(ThinkingSpec {
                        supported: levels(&["low", "medium", "high"]),
                        default: None,
                        wire: ThinkingWire::ReasoningEffort,
                    }),
                },
            ],
        }
    }

    fn catalog_route(name: &str) -> UpstreamRoute {
        UpstreamRoute {
            upstream_url: Url::parse(&format!("https://{name}.example.com")).unwrap(),
            secret_key: "OPENAI_API_KEY".to_string(),
            inject_header: "Authorization".to_string(),
            inject_format: "Bearer {secret}".to_string(),
            path_prefix: "/v1/".to_string(),
            allowed_methods: vec!["GET".to_string(), "POST".to_string()],
            models_source: ModelsSource::Upstream,
        }
    }

    fn catalog_server(dir: &Path, version: u16) -> ServerConfig {
        let mut config = sample_server(dir);
        config.version = version;
        config.clients[0]
            .proxy_routes
            .insert("anthropic".to_string(), catalog_route("anthropic"));
        config.clients[0].model_catalog = Some(sample_catalog());
        config
    }

    fn catalog_error(config: &ServerConfig) -> String {
        config.validate(&master()).unwrap_err().to_string()
    }

    #[test]
    fn catalog_config_passes_on_version_two() {
        let dir = tempfile::tempdir().unwrap();
        let config = catalog_server(dir.path(), 2);
        config.validate(&master()).unwrap();
        let catalog = config.clients[0].model_catalog.as_ref().unwrap();
        assert_eq!(catalog.models_for_route("openai").count(), 1);
        assert!(catalog.has_route("anthropic"));
        assert_eq!(
            catalog.model("claude-opus-4.6").unwrap().upstream_id(),
            "claude-opus-4-6"
        );
        assert!(catalog.model("gpt-6-sol").unwrap().supports_reasoning());
    }

    #[test]
    fn catalog_rejects_duplicate_id() {
        let dir = tempfile::tempdir().unwrap();
        let mut config = catalog_server(dir.path(), 2);
        let clone = config.clients[0].model_catalog.as_ref().unwrap().models[1].clone();
        config.clients[0]
            .model_catalog
            .as_mut()
            .unwrap()
            .models
            .push(clone);
        let err = catalog_error(&config);
        assert!(err.contains("model_catalog.models[2].id"), "{err}");
        assert!(err.contains("duplicate model id 'gpt-6-sol'"), "{err}");
    }

    #[test]
    fn catalog_allows_the_same_id_on_two_routes_and_qualifies_it() {
        let dir = tempfile::tempdir().unwrap();
        let mut config = catalog_server(dir.path(), 2);
        {
            let catalog = config.clients[0].model_catalog.as_mut().unwrap();
            let mut duplicate = catalog.models[1].clone();
            duplicate.route = "anthropic".to_string();
            catalog.models.push(duplicate);
            catalog.default_model = Some("openai/gpt-6-sol".to_string());
        }
        config.validate(&master()).unwrap();
        let catalog = config.clients[0].model_catalog.as_ref().unwrap();
        assert_eq!(catalog.routes_for_id("gpt-6-sol"), 2);
        assert_eq!(
            catalog.qualified_id(catalog.model("gpt-6-sol").unwrap()),
            "openai/gpt-6-sol"
        );
        assert_eq!(
            catalog.resolve("anthropic/gpt-6-sol").unwrap().route,
            "anthropic"
        );
        assert_eq!(catalog.resolve("openai/gpt-6-sol").unwrap().route, "openai");
        assert!(
            catalog.resolve("gpt-6-sol").is_none(),
            "bare id is ambiguous"
        );
        assert_eq!(
            catalog.qualified_id(catalog.model("claude-opus-4.6").unwrap()),
            "claude-opus-4.6",
            "an unambiguous id stays bare"
        );

        // A bare default_model is ambiguous and rejected with a fix hint.
        config.clients[0]
            .model_catalog
            .as_mut()
            .unwrap()
            .default_model = Some("gpt-6-sol".to_string());
        let err = catalog_error(&config);
        assert!(err.contains("model_catalog.default_model"), "{err}");
        assert!(err.contains("use '<route>/gpt-6-sol'"), "{err}");
    }

    #[test]
    fn catalog_requires_known_route() {
        let dir = tempfile::tempdir().unwrap();
        let mut config = catalog_server(dir.path(), 2);
        config.clients[0].model_catalog.as_mut().unwrap().models[1].route = "missing".to_string();
        let err = catalog_error(&config);
        assert!(err.contains("model_catalog.models[1].route"), "{err}");
        assert!(
            err.contains("route 'missing' is not in proxy_routes"),
            "{err}"
        );
    }

    #[test]
    fn catalog_rejects_unknown_effort() {
        let dir = tempfile::tempdir().unwrap();
        let mut config = catalog_server(dir.path(), 2);
        config.clients[0].model_catalog.as_mut().unwrap().models[0]
            .thinking
            .as_mut()
            .unwrap()
            .supported
            .push("hgih".to_string());
        let err = catalog_error(&config);
        assert!(
            err.contains("model_catalog.models[0].thinking.supported[6]"),
            "{err}"
        );
        assert!(err.contains("'hgih' is not a reasoning level"), "{err}");
    }

    #[test]
    fn catalog_thinking_default_must_be_supported() {
        let dir = tempfile::tempdir().unwrap();
        let mut config = catalog_server(dir.path(), 2);
        config.clients[0].model_catalog.as_mut().unwrap().models[0]
            .thinking
            .as_mut()
            .unwrap()
            .default = Some("ultra".to_string());
        let err = catalog_error(&config);
        assert!(
            err.contains("model_catalog.models[0].thinking.default"),
            "{err}"
        );
        assert!(err.contains("'ultra' is not listed in supported"), "{err}");
    }

    #[test]
    fn catalog_rejects_zero_context_length() {
        let dir = tempfile::tempdir().unwrap();
        let mut config = catalog_server(dir.path(), 2);
        config.clients[0].model_catalog.as_mut().unwrap().models[1].context_length = 0;
        let err = catalog_error(&config);
        assert!(
            err.contains("model_catalog.models[1].context_length"),
            "{err}"
        );
    }

    #[test]
    fn catalog_default_model_must_exist() {
        let dir = tempfile::tempdir().unwrap();
        let mut config = catalog_server(dir.path(), 2);
        config.clients[0]
            .model_catalog
            .as_mut()
            .unwrap()
            .default_model = Some("nope".to_string());
        let err = catalog_error(&config);
        assert!(err.contains("model_catalog.default_model"), "{err}");
        assert!(err.contains("'nope' is not one of models[].id"), "{err}");
    }

    #[test]
    fn catalog_requires_version_two() {
        let dir = tempfile::tempdir().unwrap();
        let err = catalog_error(&catalog_server(dir.path(), 1));
        assert!(err.contains("clients[0].model_catalog"), "{err}");
        assert!(err.contains("requires version 2"), "{err}");
    }

    #[test]
    fn models_source_catalog_requires_a_catalog_entry_for_the_route() {
        let dir = tempfile::tempdir().unwrap();
        let mut config = catalog_server(dir.path(), 2);
        config.clients[0]
            .proxy_routes
            .get_mut("openai")
            .unwrap()
            .models_source = ModelsSource::Catalog;
        config.validate(&master()).unwrap();

        // The route exists but the catalog lists nothing for it.
        config.clients[0]
            .proxy_routes
            .get_mut("openai")
            .unwrap()
            .models_source = ModelsSource::Merge;
        config.clients[0]
            .model_catalog
            .as_mut()
            .unwrap()
            .models
            .retain(|model| model.route != "openai");
        let err = catalog_error(&config);
        assert!(err.contains("proxy_routes.openai.models_source"), "{err}");
        assert!(
            err.contains("requires a model_catalog entry with route 'openai'"),
            "{err}"
        );
    }

    #[test]
    fn models_source_requires_get_and_version_two() {
        let dir = tempfile::tempdir().unwrap();
        let mut config = catalog_server(dir.path(), 2);
        config.clients[0]
            .proxy_routes
            .get_mut("openai")
            .unwrap()
            .allowed_methods = vec!["POST".to_string()];
        config.clients[0]
            .proxy_routes
            .get_mut("openai")
            .unwrap()
            .models_source = ModelsSource::Catalog;
        let err = catalog_error(&config);
        assert!(err.contains("requires GET in allowed_methods"), "{err}");

        let dir = tempfile::tempdir().unwrap();
        let mut config = catalog_server(dir.path(), 1);
        config.clients[0].model_catalog = None;
        config.clients[0]
            .proxy_routes
            .get_mut("openai")
            .unwrap()
            .models_source = ModelsSource::Catalog;
        let err = catalog_error(&config);
        assert!(err.contains("models_source"), "{err}");
        assert!(err.contains("requires version 2"), "{err}");
    }

    // -----------------------------------------------------------------------
    // upstream_url with a path
    // -----------------------------------------------------------------------

    #[test]
    fn upstream_url_with_a_path_must_end_with_a_slash() {
        let dir = tempfile::tempdir().unwrap();
        let mut config = sample_server(dir.path());
        config.clients[0]
            .proxy_routes
            .get_mut("openai")
            .unwrap()
            .upstream_url = Url::parse("https://api.example/provider").unwrap();
        let err = config.validate(&master()).unwrap_err().to_string();
        assert!(err.contains("proxy_routes.openai.upstream_url"), "{err}");
        assert!(err.contains("must end with '/'"), "{err}");

        config.clients[0]
            .proxy_routes
            .get_mut("openai")
            .unwrap()
            .upstream_url = Url::parse("https://api.example/provider/").unwrap();
        config.validate(&master()).unwrap();

        // A bare origin has no trailing segment to lose.
        config.clients[0]
            .proxy_routes
            .get_mut("openai")
            .unwrap()
            .upstream_url = Url::parse("https://api.example.com").unwrap();
        config.validate(&master()).unwrap();
    }
}
