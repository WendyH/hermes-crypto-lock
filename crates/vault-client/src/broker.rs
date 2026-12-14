//! Long-lived lease broker: holds the lease in RAM and answers local IPC.
//!
//! The broker never logs a secret or a token, and keeps serving `--token` calls
//! from memory so Hermes' 15-second `key_cmd` budget is never spent waiting on
//! the network or a human. The only secret that touches the disk is the
//! bootstrap class (`platform_secrets`), sealed by DPAPI on Windows — see
//! [`crate::platform_cache`] for why a restart needs it.

use std::collections::BTreeMap;
use std::io;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use hcl_config::{BrokerConfig, ClientConfig};
use hcl_core::ids::ClientId;
use hcl_core::payload::{ClientOutput, ProxyLease};
use hcl_core::wire::LeaseStatusResponse;
use tokio::sync::{watch, Mutex, RwLock};
use tracing::{debug, info, warn};
use zeroize::Zeroize;

use crate::api::{ApiClient, ClientError};
use crate::ipc::{
    self, ActivityResponse, HealthResponse, RenewResponse, SecretsResponse, TokenResponse,
};
use crate::session;

const REQUEST_TIMEOUT: Duration = Duration::from_secs(5);

/// Broker phases. The phase is the single authority on whether a new approval
/// may be started; the lease lock only carries the payload.
const PHASE_ACTIVE: u8 = 0;
const PHASE_PENDING: u8 = 1;
/// The approval window closed without a decision. Cleared by a new chat message
/// (`POST /activity`) or a manual renewal.
const PHASE_UNANSWERED: u8 = 2;
/// A human pressed Deny, or the lease was revoked before its expiry. Sticky
/// until a manual renewal or a restart.
const PHASE_DENIED: u8 = 3;

#[derive(Clone, Debug)]
pub struct BrokerPolicy {
    pub renew_before: Duration,
    pub auto_renew: bool,
    pub lease_check: Duration,
    /// Allow a new chat message to start one new approval after an unanswered
    /// request. Off: only a manual renewal or a restart asks again.
    pub rearm_on_activity: bool,
    /// Direct-secret names kept readable for the whole lease (startup
    /// credentials). Everything else is handed over once.
    pub platform_secrets: Vec<String>,
    /// Sealed file that keeps the bootstrap class across a broker restart.
    pub platform_cache: Option<PathBuf>,
}

impl From<&BrokerConfig> for BrokerPolicy {
    fn from(config: &BrokerConfig) -> Self {
        Self {
            renew_before: Duration::from_secs(config.renew_before_seconds),
            auto_renew: config.auto_renew,
            lease_check: Duration::from_secs(config.lease_check_seconds),
            rearm_on_activity: config.rearm_on_activity,
            platform_secrets: config.platform_secrets.clone(),
            platform_cache: if config.cache_platform_secrets && !config.platform_secrets.is_empty()
            {
                crate::platform_cache::default_path()
            } else {
                None
            },
        }
    }
}

/// What started an approval cycle. Only a manual renewal may override an
/// explicit denial; chat activity never does.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Trigger {
    Startup,
    Manual,
    Activity,
    Auto,
}

/// Result of the no-human renewal attempt.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SilentRenewal {
    /// The server extended the lease; no card.
    Extended,
    /// A human is needed: open the ordinary approval session.
    NeedsHuman,
    /// An explicit revoke: leave the agent stopped, do not ask again.
    Stopped,
}

/// Outcome of a phase CAS.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Begin {
    Started,
    /// Another approval cycle already holds the phase.
    Busy,
    /// The trigger is not allowed in the current phase.
    Suppressed,
}

/// One approval cycle. Tests substitute a scripted source; production uses
/// [`LiveSessionSource`].
#[async_trait]
pub trait SessionSource: Send + Sync {
    async fn acquire(&self) -> Result<ClientOutput, ClientError>;
}

pub struct LiveSessionSource {
    api: Arc<ApiClient>,
    client_id: ClientId,
    timeout_ms: u64,
    shutdown: watch::Receiver<bool>,
}

impl LiveSessionSource {
    pub fn new(
        api: Arc<ApiClient>,
        config: &ClientConfig,
        shutdown: watch::Receiver<bool>,
    ) -> Self {
        Self {
            api,
            client_id: config.client_id.clone(),
            timeout_ms: config.timeout_ms,
            shutdown,
        }
    }
}

#[async_trait]
impl SessionSource for LiveSessionSource {
    async fn acquire(&self) -> Result<ClientOutput, ClientError> {
        let mut shutdown = self.shutdown.clone();
        let acquired =
            session::acquire(&self.api, &self.client_id, self.timeout_ms, &mut shutdown).await?;
        // The broker keeps the payload in RAM for the whole lease, so it acks as
        // soon as the approval cycle succeeded (before IPC starts accepting).
        let _ = self.api.ack(&acquired.session_id.encode()).await;
        Ok(acquired.output)
    }
}

struct LeaseView {
    proxies: BTreeMap<String, ProxyLease>,
    expires_at: Option<DateTime<Utc>>,
}

impl LeaseView {
    fn is_expired(&self, now: DateTime<Utc>) -> bool {
        // A lease without proxy routes has no expiry by design: the direct
        // secrets are valid until the process stops or the approver revokes
        // them. `None` is not "already expired" — the absence of a lease is
        // represented by `BrokerState::lease` itself being `None`.
        self.expires_at
            .map(|expires| now >= expires)
            .unwrap_or(false)
    }
}

pub struct BrokerState {
    source: Box<dyn SessionSource>,
    api: Option<Arc<ApiClient>>,
    policy: BrokerPolicy,
    lease: RwLock<Option<LeaseView>>,
    direct: Mutex<BTreeMap<String, String>>,
    /// Startup credentials named in `platform_secrets`. They are installed with
    /// every approval and never drained by `Secrets`, so a gateway restart can
    /// read the same value while the lease is alive.
    platform: Mutex<BTreeMap<String, String>>,
    renew: Mutex<()>,
    revoked: AtomicBool,
    expiring: AtomicBool,
    phase: AtomicU8,
}

/// Result of the initial approval. `NotApproved` is not fatal: the broker stays
/// up so a later chat message or a manual renewal can ask again.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StartOutcome {
    Approved,
    NotApproved,
}

impl BrokerState {
    pub fn new(
        source: Box<dyn SessionSource>,
        api: Option<Arc<ApiClient>>,
        policy: BrokerPolicy,
    ) -> Self {
        // A restarted broker has no lease yet; the bootstrap credential comes
        // from the sealed cache so the gateway can start before a human
        // approves the next card.
        let platform = policy
            .platform_cache
            .as_deref()
            .map(|path| crate::platform_cache::load(path, &policy.platform_secrets))
            .unwrap_or_default();
        Self {
            source,
            api,
            policy,
            lease: RwLock::new(None),
            direct: Mutex::new(BTreeMap::new()),
            platform: Mutex::new(platform),
            renew: Mutex::new(()),
            revoked: AtomicBool::new(false),
            expiring: AtomicBool::new(false),
            phase: AtomicU8::new(PHASE_ACTIVE),
        }
    }

    /// First approval. An unanswered or denied request is recorded as a phase
    /// and does not abort startup — otherwise a service manager would restart
    /// the broker and ask again in a loop.
    pub async fn start(&self) -> Result<StartOutcome, ClientError> {
        match self.begin(Trigger::Startup) {
            Begin::Started => {}
            Begin::Busy | Begin::Suppressed => return Ok(StartOutcome::NotApproved),
        }
        match self.acquire_cycle(Trigger::Startup).await {
            Ok(()) => Ok(StartOutcome::Approved),
            Err(ClientError::Denied) => Ok(StartOutcome::NotApproved),
            Err(ClientError::Unanswered) => Ok(StartOutcome::NotApproved),
            Err(ClientError::Timeout(_)) => Ok(StartOutcome::NotApproved),
            Err(err) => Err(err),
        }
    }

    pub async fn serve(
        self: Arc<Self>,
        listener: &mut ipc::Listener,
        shutdown: watch::Receiver<bool>,
    ) -> Result<(), ClientError> {
        let poller = self.api.clone().map(|api| {
            let state = self.clone();
            let shutdown = shutdown.clone();
            tokio::spawn(async move { state.poll_lease(api, shutdown).await })
        });
        let renewer = {
            let state = self.clone();
            let shutdown = shutdown.clone();
            tokio::spawn(async move { state.renew_loop(shutdown).await })
        };

        let mut shutting_down = shutdown;
        loop {
            tokio::select! {
                _ = shutting_down.changed() => break,
                accepted = listener.accept() => {
                    match accepted {
                        Ok(connection) => {
                            let state = self.clone();
                            tokio::spawn(async move {
                                if let Err(err) = state.handle(connection).await {
                                    debug!(error = %err, "ipc connection failed");
                                }
                            });
                        }
                        Err(err) => {
                            warn!(error = %err, "ipc accept failed");
                            tokio::time::sleep(Duration::from_millis(50)).await;
                        }
                    }
                }
            }
        }
        if let Some(poller) = poller {
            poller.abort();
        }
        renewer.abort();
        info!("broker stopped");
        Ok(())
    }

    async fn install(&self, mut output: ClientOutput) {
        let mut direct = std::mem::take(&mut output.secrets);
        let mut platform = BTreeMap::new();
        for name in &self.policy.platform_secrets {
            if let Some(value) = direct.remove(name) {
                platform.insert(name.clone(), value);
            }
        }
        if let Some(path) = &self.policy.platform_cache {
            crate::platform_cache::store(path, &platform);
        }
        {
            let mut previous = self.platform.lock().await;
            for value in previous.values_mut() {
                value.zeroize();
            }
            *previous = platform;
        }
        {
            let mut previous = self.direct.lock().await;
            for value in previous.values_mut() {
                value.zeroize();
            }
            *previous = direct;
        }
        let view = LeaseView {
            proxies: std::mem::take(&mut output.proxies),
            expires_at: output.lease_expires_at,
        };
        *self.lease.write().await = Some(view);
        self.revoked.store(false, Ordering::Release);
        self.expiring.store(false, Ordering::Release);
        self.phase.store(PHASE_ACTIVE, Ordering::Release);
    }

    async fn handle(self: Arc<Self>, mut connection: ipc::Connection) -> io::Result<()> {
        let line = match tokio::time::timeout(REQUEST_TIMEOUT, connection.read_line()).await {
            Ok(Ok(Some(line))) => line,
            Ok(Ok(None)) | Ok(Err(_)) | Err(_) => return Ok(()),
        };
        let mut payload = match ipc::Request::parse(&line) {
            Ok(ipc::Request::Token { route }) => match self.token(&route).await {
                Ok(mut response) => {
                    let bytes = serde_json::to_vec(&response);
                    response.access_token.zeroize();
                    bytes
                }
                Err(error) => serde_json::to_vec(&error),
            },
            Ok(ipc::Request::PlatformSecret { name }) => match self.platform_secret(&name).await {
                Ok(mut response) => {
                    let bytes = serde_json::to_vec(&response);
                    response.value.zeroize();
                    bytes
                }
                Err(error) => serde_json::to_vec(&error),
            },
            Ok(ipc::Request::Secrets) => match self.take_secrets().await {
                Ok(mut response) => {
                    let bytes = serde_json::to_vec(&response);
                    let fits = bytes
                        .as_ref()
                        .map(|bytes| bytes.len() < ipc::MAX_LINE)
                        .unwrap_or(false);
                    if fits {
                        for value in response.secrets.values_mut() {
                            value.zeroize();
                        }
                        bytes
                    } else {
                        // Nothing was written: the caller must not lose the
                        // one-shot delivery just because it did not fit.
                        self.restore_secrets(std::mem::take(&mut response.secrets))
                            .await;
                        serde_json::to_vec(&ipc::ErrorResponse::new(
                            ipc::ERROR_INTERNAL,
                            "the direct secret set does not fit into one IPC response",
                        ))
                    }
                }
                Err(error) => serde_json::to_vec(&error),
            },
            Ok(ipc::Request::Health) => serde_json::to_vec(&self.health().await),
            Ok(ipc::Request::Catalog) => match self.catalog().await {
                Ok(response) => {
                    let bytes = serde_json::to_vec(&response);
                    let fits = bytes
                        .as_ref()
                        .map(|bytes| bytes.len() < ipc::MAX_LINE)
                        .unwrap_or(false);
                    if fits {
                        bytes
                    } else {
                        serde_json::to_vec(&ipc::ErrorResponse::new(
                            ipc::ERROR_INTERNAL,
                            "the model catalog does not fit into one IPC response",
                        ))
                    }
                }
                Err(error) => serde_json::to_vec(&error),
            },
            Ok(ipc::Request::Activity) => serde_json::to_vec(&self.activity().await),
            Ok(ipc::Request::Renew) => match self.renew().await {
                Ok(()) => serde_json::to_vec(&RenewResponse {
                    v: ipc::IPC_VERSION,
                    ok: true,
                    lease_expires_at: self
                        .lease_expires_at()
                        .await
                        .map(|expires| expires.to_rfc3339_opts(chrono::SecondsFormat::Secs, true)),
                }),
                Err(err) => {
                    warn!(error = %err, "lease renewal failed");
                    let (code, message) = match err {
                        ClientError::Denied => (
                            ipc::ERROR_DENIED,
                            "the approver denied the request; nothing is retried",
                        ),
                        ClientError::Unanswered | ClientError::Timeout(_) => (
                            ipc::ERROR_UNANSWERED,
                            "nobody answered before the approval window closed",
                        ),
                        ClientError::LeaseUnavailable => {
                            (ipc::ERROR_LEASE_EXPIRED, "lease is expired or revoked")
                        }
                        _ => (ipc::ERROR_INTERNAL, "renewal did not complete"),
                    };
                    serde_json::to_vec(&ipc::ErrorResponse::new(code, message))
                }
            },
            Err(ipc::ProtocolError::VersionMismatch) => {
                serde_json::to_vec(&ipc::ErrorResponse::new(
                    ipc::ERROR_VERSION_MISMATCH,
                    format!("this broker speaks IPC v{}", ipc::IPC_VERSION),
                ))
            }
            Err(ipc::ProtocolError::Malformed) => serde_json::to_vec(&ipc::ErrorResponse::new(
                ipc::ERROR_INTERNAL,
                "malformed request line",
            )),
        }
        .unwrap_or_default();

        let result = connection.write_line(&payload).await;
        payload.zeroize();
        result
    }

    pub async fn token(&self, route: &str) -> Result<TokenResponse, ipc::ErrorResponse> {
        if self.revoked.load(Ordering::Acquire) {
            return Err(lease_error());
        }
        let (has_lease, expires_at, grant) = {
            let lease = self.lease.read().await;
            match lease.as_ref() {
                Some(view) => (true, view.expires_at, view.proxies.get(route).cloned()),
                None => (false, None, None),
            }
        };
        let now = Utc::now();
        if !has_lease {
            self.mark_unavailable("token request without a lease", false)
                .await;
            return Err(lease_state_error(self.revoked.load(Ordering::Acquire)));
        }
        if expires_at.map(|expires| now >= expires).unwrap_or(false) {
            self.mark_unavailable("expired token request", false).await;
            return Err(lease_state_error(self.revoked.load(Ordering::Acquire)));
        }
        let Some(grant) = grant else {
            return Err(ipc::ErrorResponse::new(
                ipc::ERROR_ROUTE_NOT_ALLOWED,
                format!("route `{route}` is not part of this lease"),
            ));
        };
        let expiry = expires_at
            .map(|expires| expires.signed_duration_since(now).num_seconds().max(0) as u64)
            .unwrap_or(0);
        Ok(TokenResponse {
            v: ipc::IPC_VERSION,
            access_token: grant.lease_token.clone(),
            expires_in: expiry,
        })
    }

    /// The catalog behind the live lease. The lease token is the same for every
    /// route of a lease, so any granted route can carry it; the answer is the
    /// server's document, unscoped by route.
    pub async fn catalog(&self) -> Result<ipc::CatalogResponse, ipc::ErrorResponse> {
        if self.revoked.load(Ordering::Acquire) {
            return Err(lease_error());
        }
        let (has_lease, expired, token) = {
            let lease = self.lease.read().await;
            match lease.as_ref() {
                Some(view) => (
                    true,
                    view.is_expired(Utc::now()),
                    view.proxies
                        .values()
                        .next()
                        .map(|grant| grant.lease_token.clone()),
                ),
                None => (false, true, None),
            }
        };
        if !has_lease || expired {
            self.mark_unavailable("catalog request without an active lease", false)
                .await;
            return Err(lease_error());
        }
        let Some(token) = token else {
            // A direct-only lease has no proxy route, so the server has nothing
            // to answer about models.
            return Err(ipc::ErrorResponse::new(
                ipc::ERROR_ROUTE_NOT_ALLOWED,
                "this lease has no proxy route, so there is no model catalog",
            ));
        };
        let Some(api) = &self.api else {
            return Err(ipc::ErrorResponse::new(
                ipc::ERROR_INTERNAL,
                "this broker was started without a server client",
            ));
        };
        match api.catalog(&token).await {
            Ok(catalog) => Ok(ipc::CatalogResponse {
                v: ipc::IPC_VERSION,
                catalog,
            }),
            Err(ClientError::LeaseUnavailable) => {
                self.mark_unavailable("catalog request rejected the lease", true)
                    .await;
                Err(lease_error())
            }
            Err(err) => {
                warn!(error = %err, "catalog request failed");
                Err(ipc::ErrorResponse::new(
                    ipc::ERROR_INTERNAL,
                    "the model catalog could not be fetched",
                ))
            }
        }
    }

    /// One platform secret, repeatedly, for as long as this broker process
    /// lives and the lease was not revoked. A bootstrap credential (the
    /// Telegram bot token) must outlive the lease: it is the only way back
    /// into the chat that can approve the next one. Expiry deliberately does
    /// not gate it; `revoked` still does.
    pub async fn platform_secret(
        &self,
        name: &str,
    ) -> Result<ipc::PlatformSecretResponse, ipc::ErrorResponse> {
        if self.revoked.load(Ordering::Acquire) {
            return Err(lease_error());
        }
        if !self
            .policy
            .platform_secrets
            .iter()
            .any(|configured| configured == name)
        {
            return Err(ipc::ErrorResponse::new(
                ipc::ERROR_PLATFORM_SECRET_NOT_ALLOWED,
                "this name is not listed in platform_secrets for this client",
            ));
        }
        let guard = self.platform.lock().await;
        match guard.get(name) {
            Some(value) => Ok(ipc::PlatformSecretResponse {
                v: ipc::IPC_VERSION,
                name: name.to_string(),
                value: value.clone(),
            }),
            None => Err(ipc::ErrorResponse::new(
                ipc::ERROR_PLATFORM_SECRET_UNAVAILABLE,
                "the platform secret was not delivered with this lease",
            )),
        }
    }

    pub async fn take_secrets(&self) -> Result<SecretsResponse, ipc::ErrorResponse> {
        if self.revoked.load(Ordering::Acquire) {
            return Err(lease_error());
        }
        let (has_lease, expired) = {
            let lease = self.lease.read().await;
            match lease.as_ref() {
                Some(view) => (true, view.is_expired(Utc::now())),
                None => (false, true),
            }
        };
        if !has_lease || expired {
            self.mark_unavailable("secret request without an active lease", false)
                .await;
            return Err(lease_error());
        }
        let mut guard = self.direct.lock().await;
        Ok(SecretsResponse {
            v: ipc::IPC_VERSION,
            secrets: std::mem::take(&mut *guard),
        })
    }

    async fn restore_secrets(&self, mut secrets: BTreeMap<String, String>) {
        let mut guard = self.direct.lock().await;
        if guard.is_empty() {
            *guard = secrets;
        } else {
            // A newer approval already installed its own secrets; the old set
            // is dropped without ever being handed out.
            for value in secrets.values_mut() {
                value.zeroize();
            }
        }
    }

    pub async fn health(&self) -> HealthResponse {
        let lease = self.lease.read().await;
        let revoked = self.revoked.load(Ordering::Acquire);
        let now = Utc::now();
        let view = lease.as_ref();
        let active = view.map(|view| !view.is_expired(now)).unwrap_or(false);
        HealthResponse {
            v: ipc::IPC_VERSION,
            ok: active && !revoked,
            state: if active || revoked || self.phase.load(Ordering::Acquire) != PHASE_ACTIVE {
                self.phase_name().to_string()
            } else {
                "expired".to_string()
            },
            lease_expires_at: view
                .and_then(|view| view.expires_at)
                .map(|expires| expires.to_rfc3339_opts(chrono::SecondsFormat::Secs, true)),
            routes: view
                .map(|view| view.proxies.keys().cloned().collect())
                .unwrap_or_default(),
            revoked,
        }
    }

    fn phase_name(&self) -> &'static str {
        match self.phase.load(Ordering::Acquire) {
            PHASE_ACTIVE => "active",
            PHASE_PENDING => "pending",
            PHASE_UNANSWERED => "unanswered",
            PHASE_DENIED => "denied",
            _ => "unknown",
        }
    }

    /// Manual renewal: always a fresh human decision, and the only path that
    /// may override an explicit deny.
    pub async fn renew(&self) -> Result<(), ClientError> {
        let _guard = self.renew.lock().await;
        match self.begin(Trigger::Manual) {
            Begin::Started => self.acquire_locked(Trigger::Manual).await,
            Begin::Busy | Begin::Suppressed => {
                // An approval is already in flight; wait for its outcome
                // rather than opening a second Telegram message.
                if self.lease_is_usable().await {
                    Ok(())
                } else {
                    Err(ClientError::LeaseUnavailable)
                }
            }
        }
    }

    /// A new chat message is the only activity that may re-arm an unanswered
    /// request. It starts at most one session and returns immediately: the
    /// agent's current call still fails, and the next one succeeds after the
    /// human answers in Telegram.
    pub async fn activity(self: Arc<Self>) -> ActivityResponse {
        if self.lease_is_usable().await {
            return ActivityResponse::new("active");
        }
        if self.revoked.load(Ordering::Acquire) {
            // An explicit revoke is not re-armed by chat messages.
            return ActivityResponse::new("denied");
        }
        match self.phase.load(Ordering::Acquire) {
            PHASE_PENDING => return ActivityResponse::new("pending"),
            PHASE_DENIED => return ActivityResponse::new("denied"),
            PHASE_ACTIVE => {
                // The lease ran out and no poll has noticed yet.
                self.mark_unavailable("activity with an expired lease", false)
                    .await;
            }
            _ => {}
        }
        if self.phase.load(Ordering::Acquire) == PHASE_DENIED {
            return ActivityResponse::new("denied");
        }
        if !self.policy.rearm_on_activity {
            debug!("a new message cannot re-arm: rearm_on_activity is off");
            return ActivityResponse::new("unanswered");
        }
        match self.begin(Trigger::Activity) {
            Begin::Started => {
                let state = self.clone();
                tokio::spawn(async move {
                    let _ = state.acquire_cycle(Trigger::Activity).await;
                });
                ActivityResponse::new("requested")
            }
            Begin::Busy => ActivityResponse::new("pending"),
            Begin::Suppressed => ActivityResponse::new(self.phase_name()),
        }
    }

    async fn lease_is_usable(&self) -> bool {
        if self.revoked.load(Ordering::Acquire) {
            return false;
        }
        let lease = self.lease.read().await;
        lease
            .as_ref()
            .map(|view| !view.is_expired(Utc::now()))
            .unwrap_or(false)
    }

    /// Records that the lease is gone. Expiry is an unanswered approval, so a
    /// later chat message may ask again; an early revoke is an explicit human
    /// decision and stays sticky.
    ///
    /// `explicit` separates the two: only a revoke may zeroize bootstrap
    /// secrets, because an expired lease can be re-armed from the chat while a
    /// revoked one cannot.
    pub async fn mark_unavailable(&self, reason: &str, explicit: bool) {
        let target = if explicit {
            // A revoke is a decision and stays sticky.
            PHASE_DENIED
        } else {
            // Expiry, an unknown token after a restart, or a lease the server
            // no longer has: all re-armable from the chat.
            PHASE_UNANSWERED
        };
        // Set before the phase CAS: a revoke that arrives after the phase
        // already left `active` (an expiry nobody answered) must still kill
        // the bootstrap secrets.
        if explicit {
            self.revoked.store(true, Ordering::Release);
            for map in [&self.platform, &self.direct] {
                let mut guard = map.lock().await;
                for value in guard.values_mut() {
                    value.zeroize();
                }
                guard.clear();
            }
            // A decision must survive a restart: the cache holds exactly what
            // was just zeroized.
            if let Some(path) = &self.policy.platform_cache {
                crate::platform_cache::clear(path);
            }
        }
        if self
            .phase
            .compare_exchange(PHASE_ACTIVE, target, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return;
        }
        if target == PHASE_DENIED {
            warn!(
                reason,
                "lease was revoked before its expiry; no automatic re-request"
            );
        } else {
            warn!(
                reason,
                "lease is no longer usable; waiting for a new chat message or a manual renewal"
            );
        }
    }

    /// CAS the phase before doing any network work, so two callers can never
    /// open two approval sessions.
    fn begin(&self, trigger: Trigger) -> Begin {
        let current = self.phase.load(Ordering::Acquire);
        let from = match trigger {
            Trigger::Startup | Trigger::Auto => {
                if current != PHASE_ACTIVE {
                    return Begin::Suppressed;
                }
                PHASE_ACTIVE
            }
            Trigger::Activity => {
                if !self.policy.rearm_on_activity || current != PHASE_UNANSWERED {
                    return Begin::Suppressed;
                }
                PHASE_UNANSWERED
            }
            Trigger::Manual => {
                if current == PHASE_PENDING {
                    return Begin::Busy;
                }
                current
            }
        };
        match self
            .phase
            .compare_exchange(from, PHASE_PENDING, Ordering::AcqRel, Ordering::Acquire)
        {
            Ok(_) => Begin::Started,
            Err(_) => Begin::Busy,
        }
    }

    async fn acquire_cycle(&self, trigger: Trigger) -> Result<(), ClientError> {
        let _guard = self.renew.lock().await;
        self.acquire_locked(trigger).await
    }

    async fn acquire_locked(&self, trigger: Trigger) -> Result<(), ClientError> {
        info!(?trigger, "starting an approval session");
        match self.source.acquire().await {
            Ok(output) => {
                self.install(output).await;
                info!("lease installed");
                Ok(())
            }
            Err(err) => {
                self.record_failure(&err);
                Err(err)
            }
        }
    }

    fn record_failure(&self, err: &ClientError) {
        let target = match err {
            ClientError::Denied => PHASE_DENIED,
            _ => PHASE_UNANSWERED,
        };
        self.phase.store(target, Ordering::Release);
        match err {
            ClientError::Denied => {
                warn!("the approver denied the request; no automatic re-request")
            }
            ClientError::Unanswered => warn!(
                "no decision before the approval window closed; it counts as a denial \
                 and will not repeat until a new chat message"
            ),
            other => warn!(error = %other, "approval failed; waiting for a new chat message"),
        }
    }

    async fn lease_expires_at(&self) -> Option<DateTime<Utc>> {
        self.lease
            .read()
            .await
            .as_ref()
            .and_then(|view| view.expires_at)
    }

    async fn sample_token(&self) -> Option<String> {
        self.lease
            .read()
            .await
            .as_ref()?
            .proxies
            .values()
            .next()
            .map(|grant| grant.lease_token.clone())
    }

    async fn poll_lease(self: Arc<Self>, api: Arc<ApiClient>, mut shutdown: watch::Receiver<bool>) {
        loop {
            tokio::select! {
                _ = shutdown.changed() => return,
                _ = tokio::time::sleep(self.policy.lease_check) => {}
            }
            // Keep polling after a revocation: a later approval installs a
            // fresh lease and the new token must be watched too.
            if self.revoked.load(Ordering::Acquire) {
                continue;
            }
            let Some(mut token) = self.sample_token().await else {
                continue;
            };
            let status = api.lease_status(&token).await;
            token.zeroize();
            match status {
                Ok(LeaseStatusResponse::Active { expires_at }) => {
                    if let Some(view) = self.lease.write().await.as_mut() {
                        view.expires_at = Some(expires_at);
                    }
                }
                Ok(LeaseStatusResponse::Revoked) => {
                    self.mark_unavailable("the server reports the lease revoked", true)
                        .await
                }
                Ok(LeaseStatusResponse::ExpiredOrRevoked) => {
                    self.mark_unavailable("the server reports the lease gone", false)
                        .await
                }
                // 401 now means "this token is unknown" — typically a server
                // restart. It is not a human decision, so it must stay
                // re-armable from the chat.
                Err(ClientError::Auth(_)) => {
                    self.mark_unavailable("the server does not know this lease", false)
                        .await
                }
                // An older server without the route answers 404: keep serving
                // and let the expiry timer decide.
                Err(err) => debug!(error = %err, "lease status poll failed"),
            }
        }
    }

    /// Ask the server to extend the live lease without a human.
    async fn try_silent_renewal(&self) -> SilentRenewal {
        let Some(api) = &self.api else {
            return SilentRenewal::NeedsHuman;
        };
        let (token, expires_at) = {
            let lease = self.lease.read().await;
            match lease.as_ref() {
                Some(view) => (
                    view.proxies
                        .values()
                        .next()
                        .map(|grant| grant.lease_token.clone()),
                    view.expires_at,
                ),
                None => (None, None),
            }
        };
        let (Some(token), Some(expires_at)) = (token, expires_at) else {
            return SilentRenewal::NeedsHuman;
        };
        let now = Utc::now();
        if now >= expires_at {
            return SilentRenewal::NeedsHuman;
        }
        // What the client needs out of the extension: at least one full
        // renewal window, otherwise the next request lands after the lease is
        // already dead.
        let window = self.policy.renew_before.as_secs().max(60);
        match api.renew_lease(&token, window).await {
            Ok(response) if response.reason.as_deref() == Some("revoked") => {
                self.mark_unavailable("silent renewal refused: revoked", true)
                    .await;
                SilentRenewal::Stopped
            }
            Ok(response) if response.renewed => {
                let Some(new_expiry) = response.expires_at else {
                    warn!("the server renewed the lease without an expiry");
                    return SilentRenewal::NeedsHuman;
                };
                // A "renewal" that buys less than the window is a no-op (the
                // chain is about to end); treating it as success would spin
                // this loop once per second until the lease died.
                if new_expiry.signed_duration_since(now).num_seconds() < window as i64 {
                    warn!(
                        expires_at = %new_expiry,
                        "the server granted less than the renewal window"
                    );
                    return SilentRenewal::NeedsHuman;
                }
                {
                    let mut lease = self.lease.write().await;
                    if let Some(view) = lease.as_mut() {
                        view.expires_at = Some(new_expiry);
                    }
                }
                self.expiring.store(false, Ordering::Release);
                info!(
                    expires_at = %new_expiry,
                    chain_expires_at = ?response.chain_expires_at,
                    "lease renewed without approval"
                );
                SilentRenewal::Extended
            }
            Ok(response) => {
                debug!(reason = ?response.reason, "silent renewal refused");
                SilentRenewal::NeedsHuman
            }
            Err(ClientError::Auth(_)) => {
                // Unknown token: the card path below will open a fresh session.
                debug!("silent renewal: the server does not know this lease");
                SilentRenewal::NeedsHuman
            }
            Err(err) => {
                debug!(error = %err, "silent renewal failed");
                SilentRenewal::NeedsHuman
            }
        }
    }

    /// Only the opt-in `auto_renew` asks before expiry. An unanswered request
    /// becomes a phase and is never retried here.
    async fn renew_loop(self: Arc<Self>, mut shutdown: watch::Receiver<bool>) {
        let mut ticker = tokio::time::interval(Duration::from_secs(1));
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                _ = shutdown.changed() => return,
                _ = ticker.tick() => {}
            }

            if self.phase.load(Ordering::Acquire) != PHASE_ACTIVE {
                continue;
            }
            let Some(expires_at) = self.lease_expires_at().await else {
                continue;
            };
            let threshold = chrono::Duration::from_std(self.policy.renew_before)
                .unwrap_or_else(|_| chrono::Duration::seconds(600));
            if expires_at.signed_duration_since(Utc::now()) > threshold {
                continue;
            }
            if !self.expiring.swap(true, Ordering::AcqRel) {
                warn!("lease_expiring");
            }
            if !self.policy.auto_renew {
                continue;
            }
            // Continuous renewal first: the server may extend the lease in
            // place, which needs no card and no new envelope. Any refusal
            // falls through to the approval path below.
            match self.try_silent_renewal().await {
                SilentRenewal::Extended | SilentRenewal::Stopped => continue,
                SilentRenewal::NeedsHuman => {}
            }
            if self.begin(Trigger::Auto) == Begin::Started {
                let state = self.clone();
                tokio::spawn(async move {
                    let _ = state.acquire_cycle(Trigger::Auto).await;
                });
            }
        }
    }
}

impl Drop for BrokerState {
    fn drop(&mut self) {
        if let Ok(mut platform) = self.platform.try_lock() {
            for value in platform.values_mut() {
                value.zeroize();
            }
        }
        if let Ok(mut direct) = self.direct.try_lock() {
            for value in direct.values_mut() {
                value.zeroize();
            }
        }
    }
}

fn lease_error() -> ipc::ErrorResponse {
    ipc::ErrorResponse::new(ipc::ERROR_LEASE_EXPIRED, "lease is expired or revoked")
}

/// The lease error with the reason attached.
///
/// "Expired on its own clock" and "the server cancelled it" need different
/// reactions: the first is fixed by approving a new lease, the second means
/// somebody restarted the server or rotated the token. One message for both made
/// the agent print a `databricks auth login` hint and left the operator guessing.
fn lease_state_error(revoked: bool) -> ipc::ErrorResponse {
    let (code, message) = if revoked {
        (
            ipc::ERROR_LEASE_REVOKED,
            "the server revoked this lease: it was cancelled before its expiry, \
             usually by a server restart, a configuration reload or a token rotation — \
             run `hcl renew` (a new approval is required)",
        )
    } else {
        (
            ipc::ERROR_LEASE_EXPIRED_ONLY,
            "the lease expired: run `hcl renew` to ask for a new one",
        )
    };
    ipc::ErrorResponse::new(code, message)
}
