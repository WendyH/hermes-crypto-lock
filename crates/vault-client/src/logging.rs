//! Logging: file plus stderr, never stdout.

use std::fs::OpenOptions;

use hcl_config::LogConfig;
use tracing_appender::non_blocking::{NonBlocking, WorkerGuard};
use tracing_subscriber::filter::LevelFilter;
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::util::SubscriberInitExt;
use tracing_subscriber::{EnvFilter, Layer};

pub fn init(log: &LogConfig, json: bool) -> Option<WorkerGuard> {
    let filter = match std::env::var("RUST_LOG") {
        Ok(value) if !value.is_empty() => {
            EnvFilter::try_new(value).unwrap_or_else(|_| EnvFilter::new("warn"))
        }
        _ => EnvFilter::new(level_or_warn(&log.level)),
    };
    let Some((writer, guard)) = file_writer(log) else {
        if json {
            let stderr = tracing_subscriber::fmt::layer()
                .json()
                .with_writer(std::io::stderr)
                .with_filter(LevelFilter::WARN);
            let _ = tracing_subscriber::registry()
                .with(filter)
                .with(stderr)
                .try_init();
        } else {
            let stderr = tracing_subscriber::fmt::layer()
                .with_writer(std::io::stderr)
                .with_filter(LevelFilter::WARN);
            let _ = tracing_subscriber::registry()
                .with(filter)
                .with(stderr)
                .try_init();
        }
        return None;
    };

    if json {
        let file = tracing_subscriber::fmt::layer()
            .json()
            .with_ansi(false)
            .with_writer(writer);
        let stderr = tracing_subscriber::fmt::layer()
            .json()
            .with_writer(std::io::stderr)
            .with_filter(LevelFilter::WARN);
        let _ = tracing_subscriber::registry()
            .with(filter)
            .with(file)
            .with(stderr)
            .try_init();
    } else {
        let file = tracing_subscriber::fmt::layer()
            .with_ansi(false)
            .with_writer(writer);
        let stderr = tracing_subscriber::fmt::layer()
            .with_writer(std::io::stderr)
            .with_filter(LevelFilter::WARN);
        let _ = tracing_subscriber::registry()
            .with(filter)
            .with(file)
            .with(stderr)
            .try_init();
    }
    Some(guard)
}

fn level_or_warn(level: &str) -> &str {
    if level.trim().parse::<LevelFilter>().is_ok() {
        level
    } else {
        "warn"
    }
}

fn file_writer(log: &LogConfig) -> Option<(NonBlocking, WorkerGuard)> {
    let path = match &log.file {
        Some(path) => path.clone(),
        None => {
            let dir = dirs::cache_dir()?.join("hermes-crypto-lock");
            std::fs::create_dir_all(&dir).ok()?;
            dir.join("vault-client.log")
        }
    };
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent).ok()?;
        }
    }
    let mut options = OpenOptions::new();
    options.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let file = options.open(&path).ok()?;
    Some(tracing_appender::non_blocking(file))
}
