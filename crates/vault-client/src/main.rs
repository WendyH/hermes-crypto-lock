//! `vault-client`: one run, one delivery, or a long-lived lease broker.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use hcl_config::{BrokerConfig, ClientConfig};
use tokio::sync::watch;
use tracing::{error, info, warn};
use zeroize::Zeroize;

use vault_client::api::{ApiClient, ClientError};
use vault_client::broker::{BrokerPolicy, BrokerState, LiveSessionSource, StartOutcome};
use vault_client::cli::{Cli, ExitCode, Mode};
use vault_client::{config, hermes_config, ipc, logging, output, proc, session, tls};

#[tokio::main]
async fn main() -> std::process::ExitCode {
    proc::install_panic_hook();
    proc::harden();
    let cli = Cli::parse_args();
    let mode = match cli.mode() {
        Ok(mode) => mode,
        Err(message) => {
            report(&message);
            return std::process::ExitCode::from(ExitCode::Config.code());
        }
    };
    let path = cli.config_path();
    let loaded = match config::load(&path) {
        Ok(loaded) => loaded,
        Err((code, message)) => {
            report(&format!("config `{}`: {message}", path.display()));
            return std::process::ExitCode::from(code.code());
        }
    };
    let _log_guard = logging::init(&loaded.config.log, cli.json_logs);
    let code = match run(&loaded.config, &path, mode).await {
        Ok(()) => ExitCode::Success,
        Err(err) => {
            error!(
                exit_code = err.exit_code().code(),
                error = %err,
                "request failed"
            );
            err.exit_code()
        }
    };
    std::process::ExitCode::from(code.code())
}

async fn run(config: &ClientConfig, config_path: &Path, mode: Mode) -> Result<(), ClientError> {
    match mode {
        Mode::Delivery => deliver(config).await,
        Mode::Broker => run_broker(config).await,
        Mode::Token { route } => print_token(config, &route).await,
        Mode::Secrets => print_secrets(config).await,
        Mode::Activity => report_activity(config).await,
        Mode::Renew => renew_now(config).await,
        Mode::Catalog => print_catalog(config).await,
        Mode::WriteHermesConfig {
            target,
            dry_run,
            pin_thinking,
        } => write_hermes_config(config, config_path, target, dry_run, pin_thinking).await,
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
async fn run_broker(config: &ClientConfig) -> Result<(), ClientError> {
    let broker = broker_config(config)?;
    let api = Arc::new(api_client(config)?);
    let (signal_tx, shutdown) = watch::channel(false);
    session::spawn_signal_handler(signal_tx);

    // Bind first: a second broker on the same socket must fail before it asks
    // the owner for an approval.
    let mut listener = ipc::Listener::bind(&broker.socket).await.map_err(|err| {
        ClientError::BrokerUnavailable(format!(
            "cannot bind broker socket `{}`: {err}",
            broker.socket.display()
        ))
    })?;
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
    match state.start().await? {
        StartOutcome::Approved => info!(
            socket = %broker.socket.display(),
            "broker is listening with an approved lease"
        ),
        StartOutcome::NotApproved => warn!(
            socket = %broker.socket.display(),
            "broker is listening without a lease; a new chat message or `--renew` will ask again"
        ),
    }
    state.serve(&mut listener, shutdown).await
}

/// `key_cmd` mode: exactly `{"access_token","expires_in"}` on stdout.
async fn print_token(config: &ClientConfig, route: &str) -> Result<(), ClientError> {
    let broker = broker_config(config)?;
    let request = ipc::Request::Token {
        route: route.to_string(),
    };
    if ipc::Request::parse(&request.to_line()).is_err() {
        return Err(ClientError::Config(format!("invalid route name `{route}`")));
    }
    let response: ipc::TokenResponse =
        call_broker(&broker.socket, &request, Duration::from_secs(5)).await?;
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
    let wait = Duration::from_millis(config.timeout_ms.saturating_add(30_000));
    let response: serde_json::Value =
        call_broker(&broker.socket, &ipc::Request::Renew, wait).await?;
    output::emit_serialized(&response)
}

/// One JSON document: the catalog the server would answer for this client.
async fn print_catalog(config: &ClientConfig) -> Result<(), ClientError> {
    let broker = broker_config(config)?;
    let response: ipc::CatalogResponse = call_broker(
        &broker.socket,
        &ipc::Request::Catalog,
        Duration::from_secs(30),
    )
    .await?;
    output::emit_serialized(&response.catalog)
}

/// Merges the catalog into the Hermes config. Prints one JSON summary on
/// stdout (the client's stdout discipline) and the human diff on stderr.
async fn write_hermes_config(
    config: &ClientConfig,
    config_path: &Path,
    target: Option<PathBuf>,
    dry_run: bool,
    pin_thinking: bool,
) -> Result<(), ClientError> {
    let broker = broker_config(config)?;
    let response: ipc::CatalogResponse = call_broker(
        &broker.socket,
        &ipc::Request::Catalog,
        Duration::from_secs(30),
    )
    .await?;
    let options = hermes_config::Options {
        target: target.unwrap_or_else(default_hermes_config),
        vault_config: config_path.to_path_buf(),
        binary: current_binary(),
        ca_file: config.tls.ca_file.clone(),
        pin_thinking,
        dry_run,
    };
    let plan = hermes_config::apply(&response.catalog, &options).map_err(|err| match err {
        hermes_config::Error::Catalog(message) => ClientError::Config(message),
        other => ClientError::Internal(other.to_string()),
    })?;
    let summary = plan.to_json(&options);
    output::emit_serialized(&summary)?;
    if !plan.diff.is_empty() {
        report("");
        report(&plan.diff);
    }
    let target = options.target.display();
    if dry_run {
        report(&format!(
            "Сухой прогон: `{target}` не изменён. {}",
            if plan.changed {
                "Выше — что изменилось бы."
            } else {
                "Файл уже соответствует каталогу."
            }
        ));
    } else if plan.changed {
        report(&format!(
            "Готово. Каталог записан в `{target}`: провайдеры {}. Выбор модели — `hermes model` или /model.",
            plan.providers.join(", ")
        ));
    } else {
        report(&format!(
            "`{target}` уже соответствует каталогу — ничего не изменено."
        ));
    }
    if let Some(reason) = &plan.skipped_default {
        report(&format!(
            "Модель по умолчанию из каталога не применена: {reason}. Провайдеры и модели записаны, выбор остаётся за вами."
        ));
    }
    Ok(())
}

/// `$HERMES_HOME/config.yaml`, else `~/.hermes/config.yaml`.
fn default_hermes_config() -> PathBuf {
    if let Some(home) = std::env::var_os("HERMES_HOME").filter(|value| !value.is_empty()) {
        return PathBuf::from(home).join("config.yaml");
    }
    dirs::home_dir()
        .map(|home| home.join(".hermes").join("config.yaml"))
        .unwrap_or_else(|| PathBuf::from("config.yaml"))
}

/// The absolute path of this binary, so `key_cmd` keeps working from any cwd.
fn current_binary() -> String {
    std::env::current_exe()
        .map(|path| path.display().to_string())
        .unwrap_or_else(|_| "vault-client".to_string())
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
        ipc::ERROR_DENIED => ClientError::Denied,
        ipc::ERROR_UNANSWERED => ClientError::Unanswered,
        ipc::ERROR_ROUTE_NOT_ALLOWED => ClientError::Config(error.error.message),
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
