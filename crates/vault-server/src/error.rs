//! The single error envelope of the API contract, plus the per-request context
//! used for correlation.

use axum::http::{header, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use hcl_core::wire::{ErrorCode, ErrorEnvelope};

#[derive(Clone, Debug)]
pub struct RequestContext {
    pub request_id: String,
}

impl RequestContext {
    pub fn new(request_id: impl Into<String>) -> Self {
        Self {
            request_id: request_id.into(),
        }
    }
}

#[derive(Debug)]
pub struct ApiError {
    pub status: StatusCode,
    pub code: ErrorCode,
    pub message: String,
    pub request_id: String,
    pub retry_after: Option<u64>,
}

impl ApiError {
    pub fn new(
        ctx: &RequestContext,
        status: StatusCode,
        code: ErrorCode,
        message: impl Into<String>,
    ) -> Self {
        let mut message = message.into();
        // The contract caps message at 256 characters; truncation here protects
        // clients from an accidentally verbose internal error.
        if message.len() > 256 {
            message.truncate(256);
        }
        Self {
            status,
            code,
            message,
            request_id: ctx.request_id.clone(),
            retry_after: None,
        }
    }

    pub fn invalid_request(ctx: &RequestContext, message: impl Into<String>) -> Self {
        Self::new(
            ctx,
            StatusCode::BAD_REQUEST,
            ErrorCode::InvalidRequest,
            message,
        )
    }

    pub fn invalid_credentials(ctx: &RequestContext) -> Self {
        Self::new(
            ctx,
            StatusCode::UNAUTHORIZED,
            ErrorCode::InvalidCredentials,
            "invalid credentials",
        )
    }

    pub fn client_disabled(ctx: &RequestContext, message: impl Into<String>) -> Self {
        Self::new(
            ctx,
            StatusCode::FORBIDDEN,
            ErrorCode::ClientDisabled,
            message,
        )
    }

    pub fn session_not_found(ctx: &RequestContext) -> Self {
        Self::new(
            ctx,
            StatusCode::NOT_FOUND,
            ErrorCode::SessionNotFound,
            "session not found",
        )
    }

    pub fn session_closed(ctx: &RequestContext) -> Self {
        Self::new(
            ctx,
            StatusCode::GONE,
            ErrorCode::SessionClosed,
            "session is already closed",
        )
    }

    pub fn session_already_pending(ctx: &RequestContext) -> Self {
        Self::new(
            ctx,
            StatusCode::CONFLICT,
            ErrorCode::SessionAlreadyPending,
            "another session is already pending for this client",
        )
    }

    pub fn invalid_public_key(ctx: &RequestContext) -> Self {
        Self::new(
            ctx,
            StatusCode::UNPROCESSABLE_ENTITY,
            ErrorCode::InvalidPublicKey,
            "client public key is not a valid X25519 point",
        )
    }

    pub fn rate_limited(ctx: &RequestContext, retry_after: u64) -> Self {
        let mut error = Self::new(
            ctx,
            StatusCode::TOO_MANY_REQUESTS,
            ErrorCode::RateLimited,
            "rate limit exceeded",
        );
        error.retry_after = Some(retry_after.max(1));
        error
    }

    pub fn approval_unavailable(ctx: &RequestContext, retry_after: u64) -> Self {
        let mut error = Self::new(
            ctx,
            StatusCode::SERVICE_UNAVAILABLE,
            ErrorCode::ApprovalChannelUnavailable,
            "approval channel is unavailable",
        );
        error.retry_after = Some(retry_after.max(1));
        error
    }

    pub fn lease_expired(ctx: &RequestContext) -> Self {
        Self::new(
            ctx,
            StatusCode::UNAUTHORIZED,
            ErrorCode::LeaseExpiredOrRevoked,
            "lease expired or revoked",
        )
    }

    pub fn lease_ip_mismatch(ctx: &RequestContext) -> Self {
        Self::new(
            ctx,
            StatusCode::FORBIDDEN,
            ErrorCode::LeaseIpMismatch,
            "lease is bound to a different peer address",
        )
    }

    pub fn route_not_allowed(ctx: &RequestContext) -> Self {
        Self::new(
            ctx,
            StatusCode::FORBIDDEN,
            ErrorCode::RouteNotAllowed,
            "route, method or path is not allowed for this lease",
        )
    }

    /// The route has a catalog and `reject_unknown_models: true`, and the
    /// request asks for a model the catalog does not list.
    pub fn model_not_in_catalog(ctx: &RequestContext, model: &str) -> Self {
        Self::new(
            ctx,
            StatusCode::BAD_REQUEST,
            ErrorCode::ModelNotInCatalog,
            format!("model '{model}' is not in this client's catalog"),
        )
    }

    pub fn upstream_unavailable(ctx: &RequestContext) -> Self {
        Self::new(
            ctx,
            StatusCode::BAD_GATEWAY,
            ErrorCode::UpstreamUnavailable,
            "upstream API is unavailable",
        )
    }

    pub fn internal(ctx: &RequestContext) -> Self {
        Self::new(
            ctx,
            StatusCode::INTERNAL_SERVER_ERROR,
            ErrorCode::InternalError,
            "internal error",
        )
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let envelope = ErrorEnvelope::new(self.code, self.message, self.request_id.clone());
        let mut response = (self.status, Json(envelope)).into_response();
        let headers = response.headers_mut();
        headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
        if let Ok(value) = HeaderValue::from_str(&self.request_id) {
            headers.insert("x-request-id", value);
        }
        if let Some(retry_after) = self.retry_after {
            if let Ok(value) = HeaderValue::from_str(&retry_after.to_string()) {
                headers.insert(header::RETRY_AFTER, value);
            }
        }
        response
    }
}
