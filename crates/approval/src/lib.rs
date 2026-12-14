//! The approval boundary: `vault-server` asks for a human decision, the
//! `telegram-gateway` delivers it. The decision itself flows back through
//! [`DecisionSink`], so the channel owns transport only.

use std::net::IpAddr;
use std::time::SystemTime;

use hcl_core::ids::{ApprovalRef, ClientId, SessionId};

#[derive(Clone, Debug)]
pub struct ApprovalRequest {
    pub client_id: ClientId,
    pub session_id: SessionId,
    pub approval_ref: ApprovalRef,
    pub hostname: Option<String>,
    pub platform: Option<String>,
    pub peer_ip: IpAddr,
    pub direct_secret_count: u16,
    pub proxy_route_count: u16,
    pub lease_ttl_seconds: u32,
    /// The profile renews this lease without a card until `chain_ttl_seconds`
    /// from the approval. The card must say so: one Approve covers the whole
    /// chain, not just `lease_ttl_seconds`.
    pub renewal_continuous: bool,
    pub chain_ttl_seconds: u32,
    pub requested_at: SystemTime,
    pub expires_at: SystemTime,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ApprovalHandle {
    pub approval_ref: ApprovalRef,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Decision {
    Approved { approver: i64 },
    Denied { approver: i64 },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WithdrawReason {
    /// The server is shutting down gracefully.
    ShuttingDown,
    /// The profile was disabled or removed by a config reload.
    ProfileRemoved,
    /// The handshake session expired or was cancelled.
    SessionCancelled,
}

/// Outcome pushed back into Telegram so the message reflects the real state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    Approved {
        approver: i64,
        decided_at: SystemTime,
        lease_expires_at: Option<SystemTime>,
    },
    Denied {
        approver: i64,
        decided_at: SystemTime,
    },
    Revoked {
        approver: i64,
        decided_at: SystemTime,
    },
    LeaseExpired,
    Expired,
    Cancelled,
    Withdrawn(WithdrawReason),
}

#[derive(Debug, thiserror::Error)]
pub enum ChannelError {
    #[error("approval channel is unavailable")]
    Unavailable,
    #[error("approval channel is rate limited for {0:?}")]
    RateLimited(std::time::Duration),
    #[error("approval recipient is missing or blocked the bot")]
    RecipientMissing,
    #[error("approval channel rejected the bot token")]
    Unauthorized,
    #[error("approval request is unknown (expired or server restarted)")]
    UnknownRequest,
}

/// Implemented by `vault-server` over `SessionStore` + `LeaseStore`.
///
/// The gateway resolves an `approval_ref` to the owning profile, authorizes the
/// Telegram user, and only then calls one of these methods. Each method performs
/// a CAS transition and returns the state that won.
#[async_trait::async_trait]
pub trait DecisionSink: Send + Sync {
    async fn approve(
        &self,
        approval_ref: ApprovalRef,
        approver: i64,
    ) -> Result<DecisionOutcome, ChannelError>;
    async fn deny(
        &self,
        approval_ref: ApprovalRef,
        approver: i64,
    ) -> Result<DecisionOutcome, ChannelError>;
    async fn revoke_lease(
        &self,
        approval_ref: ApprovalRef,
        approver: i64,
    ) -> Result<DecisionOutcome, ChannelError>;
    /// Authorization context for a callback: owning profile, expected chat and
    /// allowed approvers. `None` means the ref is unknown or already terminal.
    async fn authorization(&self, approval_ref: ApprovalRef) -> Option<CallbackAuthorization>;
}

#[derive(Clone, Debug)]
pub struct CallbackAuthorization {
    pub client_id: ClientId,
    pub chat_id: i64,
    pub message_thread_id: Option<i32>,
    pub approver_ids: Vec<i64>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DecisionOutcome {
    Approved { approver: i64 },
    Denied { approver: i64 },
    Revoked { approver: i64 },
    AlreadyHandled,
    Expired,
}

#[async_trait::async_trait]
pub trait ApprovalChannel: Send + Sync {
    async fn request(&self, request: ApprovalRequest) -> Result<ApprovalHandle, ChannelError>;
    async fn withdraw(
        &self,
        handle: &ApprovalHandle,
        reason: WithdrawReason,
    ) -> Result<(), ChannelError>;
    /// Update the message with the final state (approved/denied/revoked/expired).
    async fn update(&self, handle: &ApprovalHandle, outcome: Outcome) -> Result<(), ChannelError>;

    /// A lease was extended without a decision. Informational only: it must
    /// never create a request or change any state, and a channel that cannot
    /// send it simply ignores it.
    async fn renewed(&self, _notice: RenewalNotice) -> Result<(), ChannelError> {
        Ok(())
    }

    /// One reminder for a card that is still pending and about to expire.
    /// The card and its buttons stay valid; this is a second notification.
    async fn remind(
        &self,
        _handle: &ApprovalHandle,
        _minutes_left: u32,
    ) -> Result<(), ChannelError> {
        Ok(())
    }
}

/// What a channel shows when the server extends a lease on its own.
#[derive(Clone, Debug)]
pub struct RenewalNotice {
    pub client_id: ClientId,
    pub expires_at: SystemTime,
    pub chain_expires_at: SystemTime,
}

/// Test/dev channel: records requests and never decides on its own. Tests drive
/// decisions through `FakeChannel::approve`/`deny` against a `DecisionSink`.
#[derive(Default)]
pub struct FakeChannel {
    requests: std::sync::Mutex<Vec<ApprovalRequest>>,
}

impl FakeChannel {
    pub fn requests(&self) -> Vec<ApprovalRequest> {
        self.requests.lock().expect("fake channel lock").clone()
    }
}

#[async_trait::async_trait]
impl ApprovalChannel for FakeChannel {
    async fn request(&self, request: ApprovalRequest) -> Result<ApprovalHandle, ChannelError> {
        let handle = ApprovalHandle {
            approval_ref: request.approval_ref,
        };
        self.requests
            .lock()
            .expect("fake channel lock")
            .push(request);
        Ok(handle)
    }

    async fn withdraw(
        &self,
        _handle: &ApprovalHandle,
        _reason: WithdrawReason,
    ) -> Result<(), ChannelError> {
        Ok(())
    }

    async fn update(
        &self,
        _handle: &ApprovalHandle,
        _outcome: Outcome,
    ) -> Result<(), ChannelError> {
        Ok(())
    }
}
