//! Delivery, broker and IPC modes, callable from `vault-client` and `hcl`.

use std::io::Write;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use hcl_config::{BrokerConfig, ClientConfig};
use tokio::sync::watch;
use tracing::{info, warn};
use zeroize::Zeroize;

use crate::api::{ApiClient, ClientError};
use crate::broker::{BrokerPolicy, BrokerState, LiveSessionSource, StartOutcome};
use crate::cli::Mode;
use crate::{ipc, output, session, tls};

pub async fn run(config: &ClientConfig, mode: Mode) -> Result<(), ClientError> {
    match mode {
        Mode::Delivery => deliver(config).await,
        Mode::Broker => run_broker(config, || {}).await,
        Mode::Token { route } => print_token(config, &route).await,
        Mode::Secrets => print_secrets(config).await,
        Mode::PlatformSecret { name } => print_platform_secret(config, &name).await,
        Mode::Activity => report_activity(config).await,
        Mode::Renew => renew_now(config).await,
    }
}

/// One approval, one JSON object on stdout.
async fn deliver(config: &ClientConfig) -> Result<(), ClientError> {
    let api = api_client(config)?;
    let (signal_tx, mut shutdown) = watch::channel(false);
    session::spawn_signal_handler(signal_tx);
    let acquired =
        session::acquire(&api, &config.client_id, config.timeout_ms, &mut shutdown).await?;
    output::emit(acquired.output)?;
    let _ = api.ack(&acquired.session_id.encode()).await;
    report("Готово. Ключи получены, программа подтвердила получение. Управлять доступом можно в Telegram.");
    Ok(())
}

/// Long-lived broker: approval once, then RAM-fast IPC answers.
///
/// `on_bound` runs after the socket is bound and before the first approval is
/// awaited. The CLI writes `broker.json` there: writing it earlier would let a
/// second broker that fails to bind clobber (and then delete) the live
/// broker's discovery record.
pub async fn run_broker(config: &ClientConfig, on_bound: impl FnOnce()) -> Result<(), ClientError> {
    let broker = broker_config(config)?;
    let api = Arc::new(api_client(config)?);
    let (signal_tx, shutdown) = watch::channel(false);
    session::spawn_signal_handler(signal_tx);

    // Bind first: a second broker on the same socket must fail before it asks
    // the owner for an approval.
    let mut listener = ipc::Listener::bind(&broker.socket).await.map_err(|err| {
        ClientError::BrokerUnavailable(format!(
            "cannot bind broker socket {:?}: {err}",
            broker.socket.as_os_str()
        ))
    })?;
    on_bound();
    let source = Box::new(LiveSessionSource::new(
        api.clone(),
        config,
        shutdown.clone(),
    ));
    let state = Arc::new(BrokerState::new(
        source,
        Some(api),
        BrokerPolicy::from(broker),
    ));

    // Serve while the first approval is still pending.
    //
    // Startup used to be `state.start().await` followed by `state.serve()`.
    // The approval window is 150 s, so for those 150 s the pipe existed but
    // nobody accepted on it: `hcl token`/`hcl status`/the Hermes plugin hung,
    // Hermes' 15 s key_cmd timeout fired, and the user saw `key_cmd exited 1`
    // instead of "waiting for approval". The broker must answer `/health` with
    // `state: pending` from the first second.
    let starter = {
        let state = state.clone();
        let socket = broker.socket.clone();
        tokio::spawn(async move {
            match state.start().await {
                Ok(StartOutcome::Approved) => info!(
                    socket = %socket.display(),
                    "broker is listening with an approved lease"
                ),
                Ok(StartOutcome::NotApproved) => warn!(
                    socket = %socket.display(),
                    "broker is listening without a lease; a new chat message or `--renew` will ask again"
                ),
                // A network failure at startup must not kill the broker: the
                // service manager would restart it and ask the human again in
                // a loop. Keep serving, report the failure, let the next
                // message or `hcl renew` retry.
                Err(err) => warn!(
                    socket = %socket.display(),
                    error = %err,
                    "first approval failed; broker keeps serving without a lease"
                ),
            }
        })
    };
    let result = state.serve(&mut listener, shutdown).await;
    starter.abort();
    result
}

/// `key_cmd` mode: exactly `{"access_token","expires_in"}` on stdout.
async fn print_token(config: &ClientConfig, route: &str) -> Result<(), ClientError> {
    let response = token_response(config, route).await?;
    let mut output = ipc::TokenOutput {
        access_token: response.access_token,
        expires_in: response.expires_in,
    };
    let result = output::emit_serialized(&output);
    output.access_token.zeroize();
    if result.is_ok() {
        report(&format!(
            "Готово. Временный пропуск работает ещё {}. Hermes заберёт его сам — вводить ничего не надо.",
            duration_text(response.expires_in)
        ));
    }
    result
}

/// Ask the broker for a lease token without printing it.
pub async fn token_response(
    config: &ClientConfig,
    route: &str,
) -> Result<ipc::TokenResponse, ClientError> {
    let broker = broker_config(config)?;
    let request = ipc::Request::Token {
        route: route.to_string(),
    };
    if ipc::Request::parse(&request.to_line()).is_err() {
        return Err(ClientError::Config(format!("invalid route name `{route}`")));
    }
    call_broker(&broker.socket, &request, Duration::from_secs(5)).await
}

/// Ask the broker for the model catalog over its local IPC endpoint. The
/// broker holds the live lease, so this works while a lease is active and never
/// touches the network itself.
pub async fn catalog_response(config: &ClientConfig) -> Result<ipc::CatalogResponse, ClientError> {
    let broker = broker_config(config)?;
    call_broker(
        &broker.socket,
        &ipc::Request::Catalog,
        Duration::from_secs(30),
    )
    .await
}

/// Ask the broker which routes the current lease carries.
///
/// `status` used to guess a route name (`opencode`) and then report "lease
/// unavailable" on a perfectly healthy lease that simply uses another provider —
/// exactly what a second provider on the same client looks like. The broker
/// already knows the truth in `GET /health`, so read it from there.
pub async fn health_response(config: &ClientConfig) -> Result<ipc::HealthResponse, ClientError> {
    let broker = broker_config(config)?;
    call_broker(
        &broker.socket,
        &ipc::Request::Health,
        Duration::from_secs(5),
    )
    .await
}

/// Health probe with a caller-chosen budget, for preflight checks.
///
/// A dead broker must be reported in well under a second: this runs before
/// every Hermes turn when `--ensure` is used, and a 5 s connect timeout on a
/// missing pipe would eat a third of the key_cmd budget.
pub async fn health_probe(
    config: &ClientConfig,
    budget: Duration,
) -> Result<ipc::HealthResponse, ClientError> {
    let broker = broker_config(config)?;
    let raw = ipc::request(
        &broker.socket,
        &ipc::Request::Health.to_line(),
        budget,
        budget,
    )
    .await
    .map_err(|err| ClientError::BrokerUnavailable(err.to_string()))?;
    let response: ipc::HealthResponse = serde_json::from_slice(&raw)
        .map_err(|err| ClientError::Ipc(format!("invalid health response: {err}")))?;
    if response.v != ipc::IPC_VERSION {
        return Err(ClientError::Ipc(format!(
            "broker speaks IPC v{}, client expects v{}",
            response.v,
            ipc::IPC_VERSION
        )));
    }
    Ok(response)
}

/// One-off read of the `direct` secrets, then the broker drops them.
async fn print_secrets(config: &ClientConfig) -> Result<(), ClientError> {
    let broker = broker_config(config)?;
    let response: ipc::SecretsResponse = call_broker(
        &broker.socket,
        &ipc::Request::Secrets,
        Duration::from_secs(5),
    )
    .await?;
    let mut secrets = response.secrets;
    let result = output::emit_serialized(&secrets);
    for value in secrets.values_mut() {
        value.zeroize();
    }
    if result.is_ok() {
        report("Готово. Пароли выданы один раз. Если понадобятся снова — одобрите новый запрос в Telegram.");
    }
    result
}

/// One platform secret (a startup credential). Unlike `--secrets` the broker
/// keeps it, so the same call works after a gateway restart.
async fn print_platform_secret(config: &ClientConfig, name: &str) -> Result<(), ClientError> {
    let broker = broker_config(config)?;
    let mut response: ipc::PlatformSecretResponse = call_broker(
        &broker.socket,
        &ipc::Request::PlatformSecret {
            name: name.to_string(),
        },
        Duration::from_secs(5),
    )
    .await?;
    let result = output::emit_serialized(&response);
    response.value.zeroize();
    result
}

/// Reports a new chat message to the broker. Prints the broker's decision so a
/// human can see why the agent is (or is not) allowed to continue.
async fn report_activity(config: &ClientConfig) -> Result<(), ClientError> {
    let broker = broker_config(config)?;
    let response: serde_json::Value = call_broker(
        &broker.socket,
        &ipc::Request::Activity,
        Duration::from_secs(5),
    )
    .await?;
    output::emit_serialized(&response)
}

/// Manual renewal: asks the broker for a fresh approval and waits for it, so a
/// script or an operator can recover without restarting the broker.
async fn renew_now(config: &ClientConfig) -> Result<(), ClientError> {
    let broker = broker_config(config)?;
    let wait = Duration::from_secs(2 * 3_600);
    let response: serde_json::Value =
        call_broker(&broker.socket, &ipc::Request::Renew, wait).await?;
    output::emit_serialized(&response)
}

async fn call_broker<T: serde::de::DeserializeOwned>(
    socket: &Path,
    request: &ipc::Request,
    response_wait: Duration,
) -> Result<T, ClientError> {
    let raw = ipc::request(
        socket,
        &request.to_line(),
        Duration::from_secs(1),
        response_wait,
    )
    .await
    .map_err(|err| ClientError::BrokerUnavailable(err.to_string()))?;
    // The raw line may carry a lease token or every direct secret; it is wiped
    // when `SensitiveBytes` drops. Only the `v` header is parsed eagerly, so no
    // intermediate `serde_json::Value` holds the secret payload.
    let text = std::str::from_utf8(&raw)
        .map_err(|err| ClientError::Internal(format!("invalid broker response: {err}")))?;
    let header: IpcHeader = serde_json::from_str(text)
        .map_err(|err| ClientError::Internal(format!("invalid broker response: {err}")))?;
    if header.v != ipc::IPC_VERSION {
        return Err(ClientError::Ipc(
            "broker speaks an unsupported IPC version".to_string(),
        ));
    }
    if text.contains("\"error\"") {
        let error: ipc::ErrorResponse = serde_json::from_str(text)
            .map_err(|err| ClientError::Internal(format!("invalid broker error: {err}")))?;
        return Err(broker_error(error));
    }
    serde_json::from_str(text)
        .map_err(|err| ClientError::Internal(format!("invalid broker response: {err}")))
}

#[derive(serde::Deserialize)]
struct IpcHeader {
    v: u8,
}

fn broker_error(error: ipc::ErrorResponse) -> ClientError {
    match error.error.code.as_str() {
        ipc::ERROR_LEASE_EXPIRED => ClientError::LeaseUnavailable,
        // New spellings: keep the broker's own wording, which says whether the
        // lease expired (approve again) or was revoked (check the server).
        ipc::ERROR_LEASE_EXPIRED_ONLY | ipc::ERROR_LEASE_REVOKED => {
            ClientError::LeaseUnavailableReason(error.error.message)
        }
        ipc::ERROR_DENIED => ClientError::Denied,
        ipc::ERROR_UNANSWERED => ClientError::Unanswered,
        ipc::ERROR_ROUTE_NOT_ALLOWED => ClientError::Config(error.error.message),
        ipc::ERROR_PLATFORM_SECRET_NOT_ALLOWED => ClientError::Config(error.error.message),
        ipc::ERROR_PLATFORM_SECRET_UNAVAILABLE => {
            ClientError::LeaseUnavailableReason(error.error.message)
        }
        ipc::ERROR_VERSION_MISMATCH => ClientError::Ipc(error.error.message),
        _ => ClientError::Internal(error.error.message),
    }
}

fn api_client(config: &ClientConfig) -> Result<ApiClient, ClientError> {
    let tls = tls::build(&config.tls).map_err(|err| ClientError::Config(err.to_string()))?;
    ApiClient::new(config, tls)
}

fn broker_config(config: &ClientConfig) -> Result<&BrokerConfig, ClientError> {
    config.broker.as_ref().ok_or_else(|| {
        ClientError::Config("the config has no `broker` section; see `broker.socket`".into())
    })
}

fn count_word(count: u64, one: &str, few: &str, many: &str) -> String {
    let word = match count % 100 {
        11..=14 => many,
        _ => match count % 10 {
            1 => one,
            2..=4 => few,
            _ => many,
        },
    };
    format!("{count} {word}")
}

/// Plain-language duration for the human note on stderr.
fn duration_text(seconds: u64) -> String {
    if seconds >= 3600 && seconds % 3600 == 0 {
        count_word(seconds / 3600, "час", "часа", "часов")
    } else if seconds >= 60 && seconds % 60 == 0 {
        count_word(seconds / 60, "минуту", "минуты", "минут")
    } else {
        count_word(seconds, "секунду", "секунды", "секунд")
    }
}

fn report(message: &str) {
    let mut stderr = std::io::stderr().lock();
    let _ = writeln!(stderr, "{message}");
}
