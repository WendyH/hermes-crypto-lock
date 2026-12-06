//! `vault-server`: the only process that holds the master key.
//!
//! The crate is split into small modules so the approval boundary, vault
//! handling and the proxy can be tested independently of TLS and Telegram.

#![forbid(unsafe_code)]

pub mod admin;
pub mod api;
pub mod catalog;
pub mod enroll;
pub mod envelope;
pub mod error;
pub mod inspect;
pub mod lease;
pub mod login;
pub mod metrics;
pub mod proxy;
pub mod rate_limit;
pub mod registry;
pub mod serve;
pub mod session;
pub mod state;
pub mod vault;

use std::sync::Arc;

use axum::Router;

use crate::state::AppState;

/// Session API plus the Secretless Egress Proxy, sharing one state and one
/// middleware stack.
pub fn router(state: Arc<AppState>) -> Router {
    api::router(state.clone()).merge(proxy::router(state))
}
