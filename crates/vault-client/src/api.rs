//! HTTP client for the session API and its error classification.

use std::time::Duration;

use hcl_config::ClientConfig;
use hcl_core::ids::ClientId;
use hcl_core::wire::{
    ErrorCode, ErrorEnvelope, LeaseRenewResponse, LeaseStatusResponse, SessionInitResponse,
    SessionStatusResponse,
};
use reqwest::{Response, StatusCode};
use secrecy::{ExposeSecret, SecretString};
use serde::de::DeserializeOwned;
use tokio::sync::watch;
use url::Url;

use crate::cli::ExitCode;

#[derive(serde::Serialize)]
struct InitBody<'a> {
    client_id: &'a ClientId,
    client_public_key: String,
    client_version: &'a str,
    /// The machine's name, shown to the approver. Without it the card said
    /// "unknown", and the person deciding could not tell their own host from
    /// somebody else's.
    #[serde(skip_serializing_if = "Option::is_none")]
    hostname: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    platform: Option<&'a str>,
}

/// This machine's name, for the approval card.
///
/// `COMPUTERNAME` on Windows, `HOSTNAME` elsewhere; a container may have neither,
/// and the server falls back to the client id in that case.
fn hostname() -> Option<String> {
    for key in ["COMPUTERNAME", "HOSTNAME"] {
        if let Ok(value) = std::env::var(key) {
            let trimmed = value.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_string());
            }
        }
    }
    None
}

/// The platform as the wire contract spells it (`windows`, `linux`, `macos`).
fn platform() -> Option<&'static str> {
    match std::env::consts::OS {
        "windows" => Some("windows"),
        "linux" => Some("linux"),
        "macos" => Some("macos"),
        _ => None,
    }
}

const BODY_LIMIT: usize = 1024 * 1024;

#[derive(Debug, thiserror::Error)]
pub enum ClientError {
    #[error("internal error: {0}")]
    Internal(String),
    #[error("configuration: {0}")]
    Config(String),
    #[error("network or TLS failure: {0}")]
    Network(String),
    #[error("authentication rejected: {0}")]
    Auth(String),
    #[error("approver denied the request")]
    Denied,
    #[error("nobody answered before the approval window closed")]
    Unanswered,
    #[error("timed out: {0}")]
    Timeout(String),
    #[error("cryptographic failure: {0}")]
    Crypto(String),
    #[error("session is already closed: {0}")]
    SessionClosed(String),
    #[error("rate limited or approval channel unavailable: {0}")]
    RateLimited(String),
    #[error("interrupted")]
    Interrupted,
    #[error("broker is unavailable: {0}")]
    BrokerUnavailable(String),
    #[error("lease is expired or revoked")]
    LeaseUnavailable,
    /// Same condition with the broker's explanation (expired vs revoked). Both
    /// end in "no token", but the operator's next step differs, so the text is
    /// carried instead of being flattened.
    #[error("{0}")]
    LeaseUnavailableReason(String),
    #[error("IPC contract mismatch: {0}")]
    Ipc(String),
}

impl ClientError {
    pub fn exit_code(&self) -> ExitCode {
        match self {
            Self::Internal(_) => ExitCode::Internal,
            Self::Config(_) => ExitCode::Config,
            Self::Network(_) => ExitCode::Network,
            Self::Auth(_) => ExitCode::Auth,
            Self::Denied => ExitCode::Denied,
            Self::Unanswered => ExitCode::Timeout,
            Self::Timeout(_) | Self::Interrupted => ExitCode::Timeout,
            Self::Crypto(_) => ExitCode::Crypto,
            Self::SessionClosed(_) => ExitCode::SessionClosed,
            Self::RateLimited(_) => ExitCode::RateLimited,
            Self::BrokerUnavailable(_) => ExitCode::Network,
            Self::LeaseUnavailable | Self::LeaseUnavailableReason(_) => ExitCode::Auth,
            Self::Ipc(_) => ExitCode::Config,
        }
    }
}

pub struct ApiClient {
    http: reqwest::Client,
    base: Url,
    auth: SecretString,
    client_id: hcl_core::ids::ClientId,
    /// Sent with every `session/init` so the approval card can name the machine.
    hostname: Option<String>,
    platform: Option<&'static str>,
}

/// Renders the whole `source` chain: reqwest hides rustls and pinning errors
/// behind one line otherwise, which makes a TLS failure impossible to diagnose
/// from the client log.
fn network_error(err: reqwest::Error) -> ClientError {
    let mut message = err.to_string();
    let mut source = std::error::Error::source(&err);
    while let Some(cause) = source {
        message.push_str(": ");
        message.push_str(&cause.to_string());
        source = cause.source();
    }
    ClientError::Network(message)
}

impl ApiClient {
    pub fn new(config: &ClientConfig, tls: rustls::ClientConfig) -> Result<Self, ClientError> {
        let http = reqwest::Client::builder()
            .use_preconfigured_tls(tls)
            .https_only(true)
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(10))
            .timeout(Duration::from_millis(config.timeout_ms))
            .user_agent(concat!("hcl-vault-client/", env!("CARGO_PKG_VERSION")))
            .build()
            .map_err(|err| ClientError::Config(err.to_string()))?;
        Ok(Self {
            http,
            base: config.server_url.clone(),
            auth: config.auth_token.clone(),
            client_id: config.client_id.clone(),
            hostname: hostname(),
            platform: platform(),
        })
    }

    pub async fn init(
        &self,
        client_public_key: String,
        shutdown: &mut watch::Receiver<bool>,
    ) -> Result<SessionInitResponse, ClientError> {
        let body = InitBody {
            client_id: &self.client_id,
            client_public_key,
            client_version: env!("CARGO_PKG_VERSION"),
            hostname: self.hostname.as_deref(),
            platform: self.platform,
        };
        let request = self
            .http
            .post(self.endpoint("api/v1/session/init"))
            .bearer_auth(self.auth.expose_secret())
            .json(&body);
        let response = self.send(request, shutdown).await?;
        let response = self.check(response).await?;
        parse_json(response).await
    }

    pub async fn status(
        &self,
        session_id: &str,
        shutdown: &mut watch::Receiver<bool>,
    ) -> Result<SessionStatusResponse, ClientError> {
        let request = self
            .http
            .get(self.endpoint(&format!("api/v1/session/status/{session_id}")))
            .bearer_auth(self.auth.expose_secret());
        let response = self.send(request, shutdown).await?;
        let response = self.check(response).await?;
        parse_json(response).await
    }

    /// Liveness of an already-issued lease. Used only by the on-host broker.
    pub async fn lease_status(
        &self,
        lease_token: &str,
    ) -> Result<LeaseStatusResponse, ClientError> {
        let request = self
            .http
            .get(self.endpoint("api/v1/lease/status"))
            .header("x-hcl-lease-token", lease_token)
            .timeout(Duration::from_secs(5));
        let response = request.send().await.map_err(|err| {
            if err.is_timeout() {
                ClientError::Timeout(err.to_string())
            } else {
                network_error(err)
            }
        })?;
        let response = self.check(response).await?;
        parse_json(response).await
    }

    /// Ask the server to extend a live lease without opening an approval
    /// session. A refusal (`renewed: false`) is a normal answer: the caller
    /// falls back to the card. `min_remaining` is how much life the client
    /// needs out of the extension; the server refuses when the chain cannot
    /// provide it, so no renewal is ever granted that dies before the client
    /// can ask a human.
    pub async fn renew_lease(
        &self,
        lease_token: &str,
        min_remaining: u64,
    ) -> Result<LeaseRenewResponse, ClientError> {
        let request = self
            .http
            .post(self.endpoint(&format!("api/v1/lease/renew?min_remaining={min_remaining}")))
            .header("x-hcl-lease-token", lease_token)
            .timeout(Duration::from_secs(5));
        let response = request.send().await.map_err(|err| {
            if err.is_timeout() {
                ClientError::Timeout(err.to_string())
            } else {
                network_error(err)
            }
        })?;
        let response = self.check(response).await?;
        parse_json(response).await
    }

    /// The client's model catalog, fetched with a live lease. Metadata only:
    /// ids, routes, context windows and thinking vocabulary — never a secret.
    pub async fn catalog(&self, lease_token: &str) -> Result<serde_json::Value, ClientError> {
        let request = self
            .http
            .get(self.endpoint("api/v1/models"))
            .header("x-hcl-lease-token", lease_token)
            .timeout(Duration::from_secs(10));
        let response = request.send().await.map_err(|err| {
            if err.is_timeout() {
                ClientError::Timeout(err.to_string())
            } else {
                network_error(err)
            }
        })?;
        let response = self.check(response).await?;
        parse_json(response).await
    }

    pub async fn ack(&self, session_id: &str) -> Result<(), ClientError> {
        let request = self
            .http
            .post(self.endpoint(&format!("api/v1/session/{session_id}/ack")))
            .bearer_auth(self.auth.expose_secret())
            .timeout(Duration::from_secs(2));
        let response = request.send().await.map_err(network_error)?;
        if response.status().is_success() || response.status() == StatusCode::GONE {
            return Ok(());
        }
        Err(self.classify(response).await)
    }

    pub async fn delete(&self, session_id: &str) -> Result<(), ClientError> {
        let request = self
            .http
            .delete(self.endpoint(&format!("api/v1/session/{session_id}")))
            .bearer_auth(self.auth.expose_secret())
            .timeout(Duration::from_secs(2));
        let response = request.send().await.map_err(network_error)?;
        if response.status().is_success() || response.status() == StatusCode::GONE {
            return Ok(());
        }
        Err(self.classify(response).await)
    }

    async fn send(
        &self,
        request: reqwest::RequestBuilder,
        shutdown: &mut watch::Receiver<bool>,
    ) -> Result<Response, ClientError> {
        if *shutdown.borrow() {
            return Err(ClientError::Interrupted);
        }
        tokio::select! {
            result = request.send() => {
                result.map_err(|err| {
                    if err.is_timeout() {
                        ClientError::Timeout(err.to_string())
                    } else {
                        network_error(err)
                    }
                })
            }
            _ = shutdown.changed() => Err(ClientError::Interrupted),
        }
    }

    async fn check(&self, response: Response) -> Result<Response, ClientError> {
        if response.status().is_success() {
            return Ok(response);
        }
        Err(self.classify(response).await)
    }

    async fn classify(&self, response: Response) -> ClientError {
        let status = response.status();
        let bytes = response.bytes().await.unwrap_or_default();
        let envelope = if bytes.len() <= BODY_LIMIT {
            serde_json::from_slice::<ErrorEnvelope>(&bytes).ok()
        } else {
            None
        };
        let code = envelope.as_ref().map(|envelope| envelope.error.code);
        let message = envelope
            .map(|envelope| envelope.error.message)
            .unwrap_or_else(|| status.to_string());
        match code {
            Some(ErrorCode::InvalidCredentials | ErrorCode::ClientDisabled) => {
                ClientError::Auth(message)
            }
            Some(ErrorCode::SessionClosed | ErrorCode::SessionNotFound) => {
                ClientError::SessionClosed(message)
            }
            Some(ErrorCode::RateLimited) => ClientError::RateLimited(message),
            Some(ErrorCode::ApprovalChannelUnavailable) => ClientError::RateLimited(message),
            Some(ErrorCode::InvalidPublicKey | ErrorCode::InvalidRequest) => {
                ClientError::Crypto(message)
            }
            Some(ErrorCode::InternalError) => ClientError::Internal(message),
            Some(_) => match status {
                StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN => ClientError::Auth(message),
                StatusCode::GONE => ClientError::SessionClosed(message),
                StatusCode::TOO_MANY_REQUESTS => ClientError::RateLimited(message),
                _ => ClientError::Internal(message),
            },
            None => match status {
                StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN => ClientError::Auth(message),
                StatusCode::NOT_FOUND | StatusCode::GONE => ClientError::SessionClosed(message),
                StatusCode::TOO_MANY_REQUESTS => ClientError::RateLimited(message),
                StatusCode::SERVICE_UNAVAILABLE => ClientError::RateLimited(message),
                _ if status.is_server_error() => ClientError::Internal(message),
                _ => ClientError::Internal(message),
            },
        }
    }

    fn endpoint(&self, path: &str) -> Url {
        let mut base = self.base.clone();
        if !base.path().ends_with('/') {
            let path = format!("{}/", base.path());
            base.set_path(&path);
        }
        base.join(path).unwrap_or_else(|_| self.base.clone())
    }
}

async fn parse_json<T: DeserializeOwned>(response: Response) -> Result<T, ClientError> {
    let bytes = response.bytes().await.map_err(network_error)?;
    if bytes.len() > BODY_LIMIT {
        return Err(ClientError::Internal("response body is too large".into()));
    }
    serde_json::from_slice(&bytes)
        .map_err(|err| ClientError::Internal(format!("invalid server response: {err}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_error_maps_to_the_documented_exit_code() {
        let cases = [
            (ClientError::Internal("x".into()), ExitCode::Internal),
            (ClientError::Config("x".into()), ExitCode::Config),
            (ClientError::Network("x".into()), ExitCode::Network),
            (ClientError::Auth("x".into()), ExitCode::Auth),
            (ClientError::Denied, ExitCode::Denied),
            (ClientError::Timeout("x".into()), ExitCode::Timeout),
            (ClientError::Crypto("x".into()), ExitCode::Crypto),
            (
                ClientError::SessionClosed("x".into()),
                ExitCode::SessionClosed,
            ),
            (ClientError::RateLimited("x".into()), ExitCode::RateLimited),
            (ClientError::Interrupted, ExitCode::Timeout),
            (
                ClientError::BrokerUnavailable("x".into()),
                ExitCode::Network,
            ),
            (ClientError::LeaseUnavailable, ExitCode::Auth),
            (
                ClientError::LeaseUnavailableReason("x".into()),
                ExitCode::Auth,
            ),
            (ClientError::Ipc("x".into()), ExitCode::Config),
        ];
        for (error, expected) in cases {
            assert_eq!(error.exit_code(), expected, "{error}");
        }
    }
}
