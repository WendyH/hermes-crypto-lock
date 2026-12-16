//! Telegram approval channel.
//!
//! The gateway is transport only: it resolves an `approval_ref` to its owning
//! profile, authorizes the Telegram user, and calls [`DecisionSink`]. It never
//! sees a secret. Each bot token gets exactly one long-polling loop (Telegram
//! answers `409 Conflict` to a second `getUpdates` with the same token).

pub mod render;
pub mod texts;

use std::collections::HashMap;
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, SystemTime};

use approval::{
    ApprovalChannel, ApprovalHandle, ApprovalRequest, CallbackAuthorization, ChannelError,
    DecisionOutcome, DecisionSink, Outcome, WithdrawReason,
};
use async_trait::async_trait;
use dashmap::DashMap;
use hcl_config::{ClientProfile, ServerConfig, TelegramRouting};
use hcl_core::ids::{ApprovalRef, ClientId};
use hcl_core::wire::MessageLanguage;

use crate::texts::Texts;
use secrecy::ExposeSecret;
use sha2::{Digest, Sha256};
use teloxide::dispatching::Dispatcher;
use teloxide::dptree::di::DependencyMap;
use teloxide::error_handlers::LoggingErrorHandler;
use teloxide::prelude::*;
use teloxide::types::{
    InlineKeyboardButton, InlineKeyboardMarkup, MessageId, ParseMode, ThreadId, Update,
};
use teloxide::update_listeners::{Polling, UpdateListener};
use tokio::task::JoinHandle;
use tracing::{debug, info, warn};

use render::{
    callback_data, compose, describe_outcome, keeps_revoke_button, outcome_line, request_text,
    CALLBACK_APPROVE, CALLBACK_DENY, CALLBACK_REVOKE,
};

pub const MAX_DEDICATED_BOTS: usize = 16;
const POLL_TIMEOUT: Duration = Duration::from_secs(30);

/// `Bot::new()` uses a 17 second HTTP timeout, which is shorter than our
/// long-poll timeout: every `getUpdates` was aborted as `TimedOut` before
/// Telegram could answer. Explicitly give the client headroom and honor
/// `TELOXIDE_PROXY` for hosts that reach Telegram through a SOCKS proxy.
fn bot_from_token(token: &str) -> Bot {
    let builder =
        teloxide::net::default_reqwest_settings().timeout(POLL_TIMEOUT + Duration::from_secs(15));
    let builder = match std::env::var("TELOXIDE_PROXY") {
        Ok(proxy) if !proxy.is_empty() => builder
            .proxy(reqwest::Proxy::all(proxy).unwrap_or_else(|_| panic!("invalid TELOXIDE_PROXY"))),
        _ => builder,
    };
    Bot::with_client(token, builder.build().expect("client creation failed"))
}

#[derive(Debug, thiserror::Error)]
pub enum GatewayError {
    #[error("at most {MAX_DEDICATED_BOTS} dedicated bots are supported, got {0}")]
    TooManyBots(usize),
    #[error("dedicated bot is unavailable")]
    BotUnavailable,
}

#[derive(Clone)]
struct MessageRecord {
    bot: Bot,
    chat_id: ChatId,
    thread_id: Option<ThreadId>,
    client_id: String,
    message_id: MessageId,
    base_text: String,
    has_proxy: bool,
    lease_ttl_seconds: u32,
}

struct BotRunner {
    stop: teloxide::stop::StopToken,
    handle: JoinHandle<()>,
}

impl BotRunner {
    fn stop(&self) {
        self.stop.stop();
        self.handle.abort();
    }
}

struct HandlerDeps {
    gateway: Weak<TelegramGateway>,
}

pub struct TelegramGateway {
    config: arc_swap::ArcSwap<ServerConfig>,
    sink: Weak<dyn DecisionSink>,
    shared: Mutex<Option<Arc<BotRunner>>>,
    dedicated: Mutex<HashMap<String, Arc<BotRunner>>>,
    broken: DashMap<String, ()>,
    messages: DashMap<ApprovalRef, MessageRecord>,
    usernames: DashMap<ApprovalRef, String>,
    self_weak: std::sync::OnceLock<Weak<TelegramGateway>>,
}

impl std::fmt::Debug for TelegramGateway {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TelegramGateway")
            .field(
                "dedicated",
                &self.dedicated.lock().map(|m| m.len()).unwrap_or(0),
            )
            .field("pending_messages", &self.messages.len())
            .finish()
    }
}

impl TelegramGateway {
    /// Starts the shared bot (if configured) and validates the dedicated bot
    /// budget. Dedicated bots themselves start lazily on their first request.
    pub fn start(
        config: ServerConfig,
        sink: Weak<dyn DecisionSink>,
    ) -> Result<Arc<Self>, GatewayError> {
        check_bot_budget(&config)?;
        let shared_token = config
            .telegram_shared_bot_token
            .as_ref()
            .map(|token| token.expose_secret().to_string());
        let gateway = Arc::new(Self {
            config: arc_swap::ArcSwap::from_pointee(config),
            sink,
            shared: Mutex::new(None),
            dedicated: Mutex::new(HashMap::new()),
            broken: DashMap::new(),
            messages: DashMap::new(),
            usernames: DashMap::new(),
            self_weak: std::sync::OnceLock::new(),
        });
        let _ = gateway.self_weak.set(Arc::downgrade(&gateway));
        if let Some(token) = shared_token {
            let runner = spawn_bot(gateway.clone(), bot_from_token(&token))?;
            *gateway.shared.lock().expect("shared bot lock") = Some(runner);
            info!("telegram shared bot polling started");
        }
        Ok(gateway)
    }

    /// Applies a hot-reloaded config: drops polling loops for tokens no longer
    /// in use and refuses a config that exceeds the dedicated bot budget.
    pub fn sync(&self, config: &ServerConfig) -> Result<(), GatewayError> {
        let tokens = check_bot_budget(config)?;
        let old = self.config.load_full();
        let old_shared = old
            .telegram_shared_bot_token
            .as_ref()
            .map(|t| t.expose_secret().to_string());
        let new_shared = config
            .telegram_shared_bot_token
            .as_ref()
            .map(|t| t.expose_secret().to_string());
        if old_shared != new_shared {
            warn!("telegram_shared_bot_token changed; restart required to apply it");
        }
        self.config.store(Arc::new(config.clone()));

        let mut dedicated = self.dedicated.lock().expect("dedicated bots lock");
        let before = dedicated.len();
        dedicated.retain(|hash, runner| {
            if tokens.contains_key(hash) {
                true
            } else {
                runner.stop();
                false
            }
        });
        let stopped = before - dedicated.len();
        drop(dedicated);
        if stopped > 0 {
            info!(stopped, "stopped orphaned dedicated telegram bots");
        }
        Ok(())
    }

    pub fn shutdown(&self) {
        if let Some(runner) = self
            .shared
            .lock()
            .expect("shared bot lock")
            .as_ref()
            .map(Arc::clone)
        {
            runner.stop();
        }
        for (_, runner) in self.dedicated.lock().expect("dedicated bots lock").drain() {
            runner.stop();
        }
    }

    fn profile(&self, client_id: &ClientId) -> Option<Arc<ClientProfile>> {
        self.config
            .load()
            .clients
            .iter()
            .find(|profile| profile.client_id == *client_id && profile.enabled)
            .map(|profile| Arc::new(profile.clone()))
    }

    /// Resolves the bot for a profile, starting a dedicated polling loop the
    /// first time that token is used.
    fn bot_for(&self, routing: &TelegramRouting) -> Result<Bot, ChannelError> {
        match routing {
            TelegramRouting::Shared { .. } => {
                let guard = self.shared.lock().expect("shared bot lock");
                match guard.as_ref() {
                    Some(_) => self
                        .config
                        .load()
                        .telegram_shared_bot_token
                        .as_ref()
                        .map(|token| bot_from_token(token.expose_secret()))
                        .ok_or(ChannelError::Unavailable),
                    None => Err(ChannelError::Unavailable),
                }
            }
            TelegramRouting::Dedicated { bot_token, .. } => {
                let hash = token_hash(bot_token.expose_secret());
                if self.broken.contains_key(&hash) {
                    return Err(ChannelError::Unauthorized);
                }
                let mut dedicated = self.dedicated.lock().expect("dedicated bots lock");
                if let std::collections::hash_map::Entry::Vacant(entry) = dedicated.entry(hash) {
                    let this = self
                        .self_weak
                        .get()
                        .and_then(Weak::upgrade)
                        .ok_or(ChannelError::Unavailable)?;
                    let runner = spawn_bot(this, bot_from_token(bot_token.expose_secret()))
                        .map_err(|_| ChannelError::Unavailable)?;
                    entry.insert(runner);
                    info!("dedicated telegram bot polling started");
                }
                Ok(bot_from_token(bot_token.expose_secret()))
            }
        }
    }

    fn mark_broken(&self, routing: &TelegramRouting) {
        if let TelegramRouting::Dedicated { bot_token, .. } = routing {
            self.broken
                .insert(token_hash(bot_token.expose_secret()), ());
        }
    }

    fn remember_username(&self, approval_ref: ApprovalRef, username: Option<String>) {
        if let Some(username) = username {
            self.usernames.insert(approval_ref, username);
        }
    }

    fn username(&self, approval_ref: &ApprovalRef) -> Option<String> {
        self.usernames.get(approval_ref).map(|name| name.clone())
    }

    fn record(&self, approval_ref: &ApprovalRef) -> Option<MessageRecord> {
        self.messages.get(approval_ref).map(|r| r.clone())
    }

    /// The configured language of the cards. Read from the live config on every
    /// message, so switching it does not need a restart.
    fn language(&self) -> MessageLanguage {
        self.config.load().message_language
    }

    /// Edits the message with the final state and retires the record when no
    /// live `Revoke` button remains.
    async fn apply_outcome(&self, approval_ref: ApprovalRef, outcome: Outcome) {
        let Some(record) = self.record(&approval_ref) else {
            debug!(session = %approval_ref.log_prefix(), "no telegram message to update");
            return;
        };
        let now: SystemTime = chrono::Utc::now().into();
        let username = self.username(&approval_ref);
        let language = self.language();
        let Some(line) = outcome_line(outcome, username.as_deref(), now, language) else {
            return;
        };
        let text = compose(&record.base_text, &line);
        let keep = keeps_revoke_button(outcome, record.has_proxy);
        let keyboard = if keep {
            revoke_keyboard(&approval_ref, language)
        } else {
            InlineKeyboardMarkup::default()
        };
        if let Err(err) = edit_with_retry(
            &record.bot,
            record.chat_id,
            record.message_id,
            text,
            keyboard,
        )
        .await
        {
            debug!(session = %approval_ref.log_prefix(), ?err, "telegram message update failed");
        }
        if !keep {
            self.messages.remove(&approval_ref);
            self.usernames.remove(&approval_ref);
        }
        debug!(
            session = %approval_ref.log_prefix(),
            state = describe_outcome(outcome),
            "telegram message updated"
        );
    }

    async fn clear_keyboard(&self, approval_ref: &ApprovalRef) {
        let Some(record) = self.record(approval_ref) else {
            return;
        };
        let _ = record
            .bot
            .edit_message_reply_markup(record.chat_id, record.message_id)
            .reply_markup(InlineKeyboardMarkup::default())
            .await;
        self.messages.remove(approval_ref);
        self.usernames.remove(approval_ref);
    }
}

fn token_hash(token: &str) -> String {
    let digest = Sha256::digest(token.as_bytes());
    let mut out = String::with_capacity(64);
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(out, "{byte:02x}");
    }
    out
}

fn check_bot_budget(config: &ServerConfig) -> Result<HashMap<String, usize>, GatewayError> {
    let tokens = dedicated_tokens(config);
    if tokens.len() > MAX_DEDICATED_BOTS {
        return Err(GatewayError::TooManyBots(tokens.len()));
    }
    Ok(tokens)
}

fn dedicated_tokens(config: &ServerConfig) -> HashMap<String, usize> {
    let mut tokens: HashMap<String, usize> = HashMap::new();
    for profile in &config.clients {
        if let TelegramRouting::Dedicated { bot_token, .. } = &profile.telegram {
            *tokens
                .entry(token_hash(bot_token.expose_secret()))
                .or_insert(0) += 1;
        }
    }
    tokens
}

fn approve_keyboard(approval_ref: &ApprovalRef, language: MessageLanguage) -> InlineKeyboardMarkup {
    let texts = Texts::for_language(language);
    InlineKeyboardMarkup::new(vec![vec![
        InlineKeyboardButton::callback(
            texts.button_approve(),
            callback_data(CALLBACK_APPROVE, approval_ref),
        ),
        InlineKeyboardButton::callback(
            texts.button_deny(),
            callback_data(CALLBACK_DENY, approval_ref),
        ),
    ]])
}

fn revoke_keyboard(approval_ref: &ApprovalRef, language: MessageLanguage) -> InlineKeyboardMarkup {
    let texts = Texts::for_language(language);
    InlineKeyboardMarkup::new(vec![vec![InlineKeyboardButton::callback(
        texts.button_revoke(),
        callback_data(CALLBACK_REVOKE, approval_ref),
    )]])
}

fn spawn_bot(gateway: Arc<TelegramGateway>, bot: Bot) -> Result<Arc<BotRunner>, GatewayError> {
    let mut listener = Polling::builder(bot.clone()).timeout(POLL_TIMEOUT).build();
    let stop = listener.stop_token();
    let deps = Arc::new(HandlerDeps {
        gateway: Arc::downgrade(&gateway),
    });
    let mut dependencies = DependencyMap::new();
    dependencies.insert(deps);
    let mut dispatcher =
        Dispatcher::builder(bot, Update::filter_callback_query().endpoint(on_callback))
            .dependencies(dependencies)
            .build();
    let handle = tokio::spawn(async move {
        let error_handler = LoggingErrorHandler::with_custom_text("telegram polling listener");
        // `dispatch_with_listener` panics when the initial `getMe` fails, and
        // the release profile is `panic = "abort"`: one bad or unreachable
        // token would kill the whole server. Log and keep serving instead;
        // approvals fail with `503 approval_channel_unavailable` until fixed.
        if let Err(err) = dispatcher
            .try_dispatch_with_listener(listener, error_handler)
            .await
        {
            warn!(error = %err, "telegram polling stopped");
        }
    });
    Ok(Arc::new(BotRunner { stop, handle }))
}

async fn send_with_retry(
    bot: &Bot,
    chat_id: ChatId,
    thread_id: Option<ThreadId>,
    text: String,
    keyboard: Option<InlineKeyboardMarkup>,
) -> Result<Message, teloxide::RequestError> {
    let mut attempt = 0;
    loop {
        let mut request = bot
            .send_message(chat_id, text.clone())
            .parse_mode(ParseMode::Html);
        if let Some(keyboard) = keyboard.clone() {
            request = request.reply_markup(keyboard);
        }
        if let Some(thread_id) = thread_id {
            request = request.message_thread_id(thread_id);
        }
        match request.send().await {
            Ok(message) => return Ok(message),
            Err(err) if attempt == 0 && render::retry_after(&err).is_some() => {
                tokio::time::sleep(render::retry_after(&err).expect("checked")).await;
                attempt += 1;
            }
            Err(err) => return Err(err),
        }
    }
}

async fn edit_with_retry(
    bot: &Bot,
    chat_id: ChatId,
    message_id: MessageId,
    text: String,
    keyboard: InlineKeyboardMarkup,
) -> Result<(), teloxide::RequestError> {
    let mut attempt = 0;
    loop {
        let request = bot
            .edit_message_text(chat_id, message_id, text.clone())
            .parse_mode(ParseMode::Html)
            .reply_markup(keyboard.clone());
        match request.await {
            Ok(_) => return Ok(()),
            Err(teloxide::RequestError::Api(teloxide::ApiError::MessageNotModified)) => {
                return Ok(())
            }
            Err(err) if attempt == 0 && render::retry_after(&err).is_some() => {
                tokio::time::sleep(render::retry_after(&err).expect("checked")).await;
                attempt += 1;
            }
            Err(err) => return Err(err),
        }
    }
}

fn map_send_error(err: &teloxide::RequestError) -> ChannelError {
    use teloxide::ApiError;
    match err {
        teloxide::RequestError::RetryAfter(seconds) => {
            ChannelError::RateLimited(seconds.duration())
        }
        teloxide::RequestError::Api(ApiError::InvalidToken) => ChannelError::Unauthorized,
        teloxide::RequestError::Api(ApiError::BotBlocked)
        | teloxide::RequestError::Api(ApiError::ChatNotFound) => ChannelError::RecipientMissing,
        _ => ChannelError::Unavailable,
    }
}

#[async_trait]
impl ApprovalChannel for TelegramGateway {
    async fn request(&self, request: ApprovalRequest) -> Result<ApprovalHandle, ChannelError> {
        let profile = self
            .profile(&request.client_id)
            .ok_or(ChannelError::Unavailable)?;
        let bot = self.bot_for(&profile.telegram)?;
        let now: SystemTime = chrono::Utc::now().into();
        let session_encoded = request.session_id.encode();
        let text = request_text(
            &render::RequestView {
                client_id: &request.client_id.to_string(),
                hostname: request.hostname.as_deref(),
                platform: request.platform.as_deref(),
                peer_ip: request.peer_ip,
                direct_secret_count: request.direct_secret_count,
                proxy_route_count: request.proxy_route_count,
                lease_ttl_seconds: request.lease_ttl_seconds,
                renewal_continuous: request.renewal_continuous,
                chain_ttl_seconds: request.chain_ttl_seconds,
                session_id: &session_encoded,
                requested_at: request.requested_at,
                expires_at: request.expires_at,
            },
            now,
            self.language(),
        );
        let thread_id = profile
            .telegram
            .thread_id()
            .map(|id| ThreadId(MessageId(id)));
        let message = match send_with_retry(
            &bot,
            ChatId(profile.telegram.chat_id()),
            thread_id,
            text.clone(),
            Some(approve_keyboard(&request.approval_ref, self.language())),
        )
        .await
        {
            Ok(message) => message,
            Err(err) => {
                let mapped = map_send_error(&err);
                if matches!(mapped, ChannelError::Unauthorized) {
                    self.mark_broken(&profile.telegram);
                    warn!(?err, "telegram denied the bot token");
                } else {
                    warn!(?err, error = ?mapped, "telegram approval request failed");
                }
                return Err(mapped);
            }
        };
        self.messages.insert(
            request.approval_ref,
            MessageRecord {
                bot,
                chat_id: message.chat.id,
                thread_id,
                client_id: request.client_id.to_string(),
                message_id: message.id,
                base_text: text,
                has_proxy: request.proxy_route_count > 0,
                lease_ttl_seconds: request.lease_ttl_seconds,
            },
        );
        info!(
            session = %request.session_id.log_prefix(),
            client = %request.client_id,
            "telegram approval request delivered"
        );
        Ok(ApprovalHandle {
            approval_ref: request.approval_ref,
        })
    }

    async fn withdraw(
        &self,
        handle: &ApprovalHandle,
        reason: WithdrawReason,
    ) -> Result<(), ChannelError> {
        self.apply_outcome(handle.approval_ref, Outcome::Withdrawn(reason))
            .await;
        Ok(())
    }

    async fn update(&self, handle: &ApprovalHandle, outcome: Outcome) -> Result<(), ChannelError> {
        self.apply_outcome(handle.approval_ref, outcome).await;
        Ok(())
    }

    /// Informational only: a lease the server extended without a decision.
    /// No buttons, no state change — the card that approved it still carries
    /// the revoke button.
    async fn renewed(&self, notice: approval::RenewalNotice) -> Result<(), ChannelError> {
        let profile = self
            .profile(&notice.client_id)
            .ok_or(ChannelError::Unavailable)?;
        let bot = self.bot_for(&profile.telegram)?;
        let text = render::renewal_text(
            &notice.client_id.to_string(),
            notice.expires_at,
            notice.chain_expires_at,
            chrono::Utc::now().into(),
            self.language(),
        );
        let thread_id = profile
            .telegram
            .thread_id()
            .map(|id| ThreadId(MessageId(id)));
        send_with_retry(
            &bot,
            ChatId(profile.telegram.chat_id()),
            thread_id,
            text,
            None,
        )
        .await
        .map_err(|err| map_send_error(&err))?;
        Ok(())
    }

    /// One reminder for a pending card. The card itself is untouched.
    async fn remind(&self, handle: &ApprovalHandle, minutes_left: u32) -> Result<(), ChannelError> {
        let Some(record) = self.record(&handle.approval_ref) else {
            return Ok(());
        };
        let text = render::reminder_text(&record.client_id, minutes_left, self.language());
        send_with_retry(&record.bot, record.chat_id, record.thread_id, text, None)
            .await
            .map_err(|err| map_send_error(&err))?;
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Callback handling
// ---------------------------------------------------------------------------

async fn on_callback(
    query: CallbackQuery,
    bot: Bot,
    deps: Arc<HandlerDeps>,
) -> Result<(), teloxide::RequestError> {
    let Some(data) = query.data.clone() else {
        return answer(&bot, &query, None).await;
    };
    let parsed = match parse_callback(&data) {
        Some(parsed) => parsed,
        None => {
            warn!("telegram callback with unknown prefix");
            return answer(&bot, &query, None).await;
        }
    };
    let Some(gateway) = deps.gateway.upgrade() else {
        return answer(&bot, &query, Some("Запрос устарел или сессия закрыта")).await;
    };
    let Some(sink) = gateway.sink.upgrade() else {
        return answer(&bot, &query, Some("Запрос устарел или сессия закрыта")).await;
    };

    let (answer_text, handled) = handle_callback(&gateway, sink, &query, parsed).await;
    if let Err(err) = &handled {
        debug!(?err, "telegram callback side effect failed");
    }
    answer(&bot, &query, answer_text).await
}

enum ParsedCallback {
    Approve(ApprovalRef),
    Deny(ApprovalRef),
    Revoke(ApprovalRef),
}

fn parse_callback(data: &str) -> Option<ParsedCallback> {
    if let Some(rest) = data.strip_prefix(CALLBACK_APPROVE) {
        return ApprovalRef::decode(rest).ok().map(ParsedCallback::Approve);
    }
    if let Some(rest) = data.strip_prefix(CALLBACK_DENY) {
        return ApprovalRef::decode(rest).ok().map(ParsedCallback::Deny);
    }
    if let Some(rest) = data.strip_prefix(CALLBACK_REVOKE) {
        return ApprovalRef::decode(rest).ok().map(ParsedCallback::Revoke);
    }
    None
}

async fn handle_callback(
    gateway: &Arc<TelegramGateway>,
    sink: Arc<dyn DecisionSink>,
    query: &CallbackQuery,
    parsed: ParsedCallback,
) -> (Option<&'static str>, Result<(), teloxide::RequestError>) {
    let approval_ref = match parsed {
        ParsedCallback::Approve(ref r)
        | ParsedCallback::Deny(ref r)
        | ParsedCallback::Revoke(ref r) => *r,
    };
    let Some(message) = query.message.as_ref() else {
        return (Some("Запрос устарел или сессия закрыта"), Ok(()));
    };
    let chat_id = message.chat().id.0;

    let Some(auth) = sink.authorization(approval_ref).await else {
        gateway.clear_keyboard(&approval_ref).await;
        return (Some("Запрос устарел или сессия закрыта"), Ok(()));
    };
    if !authorize(message, &auth, chat_id) {
        return (None, Ok(()));
    }
    let from = &query.from;
    let approver = from.id.0 as i64;
    if !auth.approver_ids.contains(&approver) {
        warn!(client = %auth.client_id, approver, "telegram approval denied: not an approver");
        return (Some("Нет прав"), Ok(()));
    }
    gateway.remember_username(approval_ref, from.username.clone());

    let sink_result = match &parsed {
        ParsedCallback::Approve(_) => sink.approve(approval_ref, approver).await,
        ParsedCallback::Deny(_) => sink.deny(approval_ref, approver).await,
        ParsedCallback::Revoke(_) => sink.revoke_lease(approval_ref, approver).await,
    };
    let outcome = match sink_result {
        Ok(outcome) => outcome,
        Err(err) => {
            warn!(?err, "telegram decision failed");
            return (
                Some("Сервис недоступен, попробуйте ещё раз"),
                Err(teloxide::RequestError::Io(Arc::new(std::io::Error::other(
                    "decision sink failed",
                )))),
            );
        }
    };

    let now: SystemTime = chrono::Utc::now().into();
    match outcome {
        DecisionOutcome::Approved { approver } => {
            let lease = gateway
                .record(&approval_ref)
                .filter(|record| record.has_proxy)
                .map(|record| now + Duration::from_secs(record.lease_ttl_seconds as u64));
            gateway
                .apply_outcome(
                    approval_ref,
                    Outcome::Approved {
                        approver,
                        decided_at: now,
                        lease_expires_at: lease,
                    },
                )
                .await;
            (Some("Одобрено"), Ok(()))
        }
        DecisionOutcome::Denied { approver } => {
            gateway
                .apply_outcome(
                    approval_ref,
                    Outcome::Denied {
                        approver,
                        decided_at: now,
                    },
                )
                .await;
            (Some("Отклонено"), Ok(()))
        }
        DecisionOutcome::Revoked { approver } => {
            gateway
                .apply_outcome(
                    approval_ref,
                    Outcome::Revoked {
                        approver,
                        decided_at: now,
                    },
                )
                .await;
            (Some("Сессия отозвана"), Ok(()))
        }
        DecisionOutcome::AlreadyHandled => (Some("Уже обработано"), Ok(())),
        DecisionOutcome::Expired => {
            gateway.apply_outcome(approval_ref, Outcome::Expired).await;
            (Some("Истекло"), Ok(()))
        }
    }
}

fn authorize(
    message: &teloxide::types::MaybeInaccessibleMessage,
    auth: &CallbackAuthorization,
    chat_id: i64,
) -> bool {
    if chat_id != auth.chat_id {
        warn!("telegram callback from the wrong chat");
        return false;
    }
    if let Some(expected) = auth.message_thread_id {
        let actual = message
            .regular_message()
            .and_then(|message| message.thread_id)
            .map(|id| id.0);
        if actual != Some(MessageId(expected)) {
            warn!("telegram callback from the wrong thread");
            return false;
        }
    }
    true
}

async fn answer(
    bot: &Bot,
    query: &CallbackQuery,
    text: Option<&str>,
) -> Result<(), teloxide::RequestError> {
    let mut request = bot.answer_callback_query(query.id.clone());
    if let Some(text) = text {
        request = request.text(text);
    }
    if let Err(err) = request.await {
        debug!(?err, "answerCallbackQuery failed");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::render::{callback_data, CALLBACK_APPROVE, CALLBACK_DENY, CALLBACK_REVOKE};
    use hcl_config::{ClientProfile, LimitsConfig, TlsConfig, TlsVersion};
    use hcl_core::base64url;
    use hcl_core::ids::ApprovalRef;

    fn approval_ref() -> ApprovalRef {
        let mut bytes = [0u8; 16];
        bytes[0] = 7;
        ApprovalRef::from_bytes(bytes)
    }

    fn config(clients: Vec<ClientProfile>) -> ServerConfig {
        ServerConfig {
            message_language: MessageLanguage::En,
            version: 1,
            public_base_url: "https://vault.example.com".parse().unwrap(),
            bind: "127.0.0.1:8443".parse().unwrap(),
            metrics_bind: None,
            tls: TlsConfig {
                cert_path: "/tmp/cert.pem".into(),
                key_path: "/tmp/key.pem".into(),
                min_protocol: TlsVersion::Tls13,
            },
            telegram_shared_bot_token: None,
            limits: LimitsConfig::default(),
            session_header_fallback: true,
            clients,
        }
    }

    fn dedicated_client(index: usize, token: &str) -> ClientProfile {
        ClientProfile {
            client_id: hcl_core::ids::ClientId::parse(format!("client-{index}")).unwrap(),
            description: None,
            auth_token_hash: "blake3$00".into(),
            vault_file_path: format!("/tmp/vault-{index}.hcl").into(),
            telegram: hcl_config::TelegramRouting::Dedicated {
                bot_token: secrecy::SecretString::from(token),
                chat_id: -100,
                message_thread_id: None,
            },
            approver_ids: vec![1],
            allowed_cidrs: Vec::new(),
            max_pending_sessions: 1,
            session_ttl_seconds: 120,
            lease_ttl_seconds: 600,
            renewal: hcl_config::RenewalMode::OnActivity,
            chain_ttl_seconds: 604_800,
            renewal_notice_seconds: 86_400,
            approval_reminder_seconds: 600,
            bind_lease_to_peer_ip: true,
            proxy_routes: Default::default(),
            model_catalog: None,
            enabled: true,
        }
    }

    #[test]
    fn parses_every_callback_action() {
        let reference = approval_ref();
        for (prefix, expected) in [
            (CALLBACK_APPROVE, 0u8),
            (CALLBACK_DENY, 1),
            (CALLBACK_REVOKE, 2),
        ] {
            let data = callback_data(prefix, &reference);
            let parsed = parse_callback(&data).expect("callback parses");
            let actual = match parsed {
                ParsedCallback::Approve(r) => (r, 0u8),
                ParsedCallback::Deny(r) => (r, 1u8),
                ParsedCallback::Revoke(r) => (r, 2u8),
            };
            assert_eq!(actual, (reference, expected));
        }
        assert!(parse_callback("hcl:x:unknown").is_none());
        assert!(parse_callback("hcl:a:not-base64!!").is_none());
        assert!(parse_callback("").is_none());
    }

    #[test]
    fn rejects_garbage_approval_refs() {
        let encoded = base64url::encode(&[0u8; 4]);
        assert!(parse_callback(&format!("{CALLBACK_APPROVE}{encoded}")).is_none());
    }

    #[test]
    fn deduplicates_shared_dedicated_tokens() {
        let config = config(vec![
            dedicated_client(1, "123:same"),
            dedicated_client(2, "123:same"),
            dedicated_client(3, "456:other"),
        ]);
        let tokens = check_bot_budget(&config).unwrap();
        assert_eq!(tokens.len(), 2);
        assert_eq!(tokens.values().sum::<usize>(), 3);
    }

    #[test]
    fn caps_the_number_of_dedicated_bots() {
        let clients = (0..=MAX_DEDICATED_BOTS)
            .map(|index| dedicated_client(index, &format!("{index}:token")))
            .collect();
        let err = check_bot_budget(&config(clients)).unwrap_err();
        assert!(matches!(err, GatewayError::TooManyBots(n) if n == MAX_DEDICATED_BOTS + 1));
    }

    #[test]
    fn token_hash_is_stable_and_never_leaks_the_token() {
        let hash = token_hash("123:secret");
        assert_eq!(hash, token_hash("123:secret"));
        assert_eq!(hash.len(), 64);
        assert!(!hash.contains("secret"));
    }

    // --- callback authorization -------------------------------------------
    //
    // The gateway is the only place that decides whether a button press may
    // reach the server, so these checks are the security boundary rather than
    // cosmetics. They are pure functions of the update, which keeps them
    // offline: no Bot, no Telegram API.

    fn authorization(chat_id: i64, thread_id: Option<i32>) -> CallbackAuthorization {
        CallbackAuthorization {
            client_id: ClientId::parse("tenant-a").unwrap(),
            chat_id,
            message_thread_id: thread_id,
            approver_ids: vec![42],
        }
    }

    fn message(chat_id: i64, thread_id: Option<i32>) -> teloxide::types::MaybeInaccessibleMessage {
        // Built from JSON so the fixture does not mirror every optional field of
        // the upstream `Message` struct: only message_id, date and chat are
        // required, which keeps this stable across teloxide upgrades.
        let mut json = serde_json::json!({
            "message_id": 1,
            "date": 1_700_000_000i64,
            "chat": {"id": chat_id, "type": "group", "title": "vault owners"},
        });
        if let Some(thread_id) = thread_id {
            json["message_thread_id"] = serde_json::json!(thread_id);
        }
        let message: teloxide::types::Message =
            serde_json::from_value(json).expect("fixture message");
        teloxide::types::MaybeInaccessibleMessage::Regular(Box::new(message))
    }

    #[test]
    fn accepts_a_callback_from_the_expected_chat_and_thread() {
        let auth = authorization(-100_123, Some(7));
        assert!(authorize(&message(-100_123, Some(7)), &auth, -100_123));
    }

    #[test]
    fn rejects_a_callback_from_another_chat() {
        let auth = authorization(-100_123, None);
        // A different group, even with the right thread id, must not decide.
        assert!(!authorize(&message(-100_456, None), &auth, -100_456));
    }

    #[test]
    fn rejects_a_callback_from_another_topic_in_the_same_chat() {
        let auth = authorization(-100_123, Some(7));
        assert!(!authorize(&message(-100_123, Some(9)), &auth, -100_123));
        assert!(!authorize(&message(-100_123, None), &auth, -100_123));
    }

    #[test]
    fn a_threadless_profile_ignores_the_topic() {
        let auth = authorization(-100_123, None);
        assert!(authorize(&message(-100_123, Some(9)), &auth, -100_123));
    }
}
