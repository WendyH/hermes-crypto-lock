//! Prometheus text metrics on the loopback listener.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use axum::http::header;
use axum::response::IntoResponse;
use axum::routing::get;
use axum::Router;

use crate::state::AppState;

/// `/metrics` on its own loopback listener (never the public TLS port).
pub fn router(state: Arc<AppState>) -> Router {
    Router::new()
        .route("/metrics", get(endpoint))
        .with_state(state)
}

async fn endpoint(
    axum::extract::State(state): axum::extract::State<Arc<AppState>>,
) -> impl IntoResponse {
    (
        [(header::CONTENT_TYPE, "text/plain; version=0.0.4")],
        state.metrics.render(),
    )
}

const STATES: [&str; 5] = ["approved", "denied", "expired", "cancelled", "consumed"];
const TELEGRAM_KINDS: [&str; 3] = ["unavailable", "rate_limited", "recipient_missing"];
/// Why `model` inspection was skipped on a request that the catalog governs.
const INSPECT_SKIPS: [&str; 5] = [
    "method",
    "content_type",
    "oversized",
    "not_json",
    "no_model",
];
const BUCKETS_SECONDS: [f64; 8] = [0.5, 1.0, 2.0, 5.0, 10.0, 30.0, 60.0, 120.0];

#[derive(Default)]
struct Histogram {
    buckets: [AtomicU64; BUCKETS_SECONDS.len()],
    sum_millis: AtomicU64,
    count: AtomicU64,
}

impl Histogram {
    fn observe(&self, elapsed: Duration) {
        let seconds = elapsed.as_secs_f64();
        for (index, bound) in BUCKETS_SECONDS.iter().enumerate() {
            if seconds <= *bound {
                self.buckets[index].fetch_add(1, Ordering::Relaxed);
            }
        }
        self.sum_millis
            .fetch_add(elapsed.as_millis() as u64, Ordering::Relaxed);
        self.count.fetch_add(1, Ordering::Relaxed);
    }
}

#[derive(Default)]
pub struct Metrics {
    sessions_created: AtomicU64,
    sessions_terminal: [AtomicU64; STATES.len()],
    approval_latency: Histogram,
    vault_decrypt_errors: AtomicU64,
    telegram_send_errors: [AtomicU64; TELEGRAM_KINDS.len()],
    catalog_served: AtomicU64,
    model_not_in_catalog: AtomicU64,
    model_rewritten: AtomicU64,
    inspect_skipped: [AtomicU64; INSPECT_SKIPS.len()],
}

impl Metrics {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn session_created(&self) {
        self.sessions_created.fetch_add(1, Ordering::Relaxed);
    }

    pub fn session_terminal(&self, state: &str) {
        if let Some(index) = STATES.iter().position(|s| *s == state) {
            self.sessions_terminal[index].fetch_add(1, Ordering::Relaxed);
        }
    }

    pub fn approval_latency(&self, elapsed: Duration) {
        self.approval_latency.observe(elapsed);
    }

    pub fn vault_decrypt_error(&self) {
        self.vault_decrypt_errors.fetch_add(1, Ordering::Relaxed);
    }

    pub fn telegram_send_error(&self, kind: &str) {
        if let Some(index) = TELEGRAM_KINDS.iter().position(|s| *s == kind) {
            self.telegram_send_errors[index].fetch_add(1, Ordering::Relaxed);
        }
    }

    /// One model-catalog answer, on either surface (`/api/v1/models` or a
    /// locally served `<path_prefix>models`).
    pub fn catalog_served(&self) {
        self.catalog_served.fetch_add(1, Ordering::Relaxed);
    }

    /// A proxied request named a model the catalog does not list.
    pub fn model_not_in_catalog(&self) {
        self.model_not_in_catalog.fetch_add(1, Ordering::Relaxed);
    }

    /// A proxied request carried `model` and the catalog asked for another
    /// upstream id, so the body was rewritten in place.
    pub fn model_rewritten(&self) {
        self.model_rewritten.fetch_add(1, Ordering::Relaxed);
    }

    /// Inspection was not applied. Always fail-open: the request still goes on.
    pub fn inspect_skipped(&self, reason: &str) {
        if let Some(index) = INSPECT_SKIPS.iter().position(|known| *known == reason) {
            self.inspect_skipped[index].fetch_add(1, Ordering::Relaxed);
        }
    }

    pub fn render(&self) -> String {
        let mut out = String::with_capacity(2048);
        out.push_str("# HELP hcl_sessions_created_total Sessions created by init.\n");
        out.push_str("# TYPE hcl_sessions_created_total counter\n");
        out.push_str(&format!(
            "hcl_sessions_created_total {}\n",
            self.sessions_created.load(Ordering::Relaxed)
        ));

        out.push_str("# HELP hcl_sessions_terminal_total Sessions reaching a terminal state.\n");
        out.push_str("# TYPE hcl_sessions_terminal_total counter\n");
        for (index, state) in STATES.iter().enumerate() {
            out.push_str(&format!(
                "hcl_sessions_terminal_total{{state=\"{state}\"}} {}\n",
                self.sessions_terminal[index].load(Ordering::Relaxed)
            ));
        }

        out.push_str(
            "# HELP hcl_session_approval_latency_seconds Time from init to approval decision.\n",
        );
        out.push_str("# TYPE hcl_session_approval_latency_seconds histogram\n");
        for (index, bound) in BUCKETS_SECONDS.iter().enumerate() {
            out.push_str(&format!(
                "hcl_session_approval_latency_seconds_bucket{{le=\"{bound}\"}} {}\n",
                self.approval_latency.buckets[index].load(Ordering::Relaxed)
            ));
        }
        out.push_str(&format!(
            "hcl_session_approval_latency_seconds_bucket{{le=\"+Inf\"}} {}\n",
            self.approval_latency.count.load(Ordering::Relaxed)
        ));
        out.push_str(&format!(
            "hcl_session_approval_latency_seconds_sum {}\n",
            self.approval_latency.sum_millis.load(Ordering::Relaxed) as f64 / 1000.0
        ));
        out.push_str(&format!(
            "hcl_session_approval_latency_seconds_count {}\n",
            self.approval_latency.count.load(Ordering::Relaxed)
        ));

        out.push_str("# HELP hcl_vault_decrypt_errors_total Vault decryption failures.\n");
        out.push_str("# TYPE hcl_vault_decrypt_errors_total counter\n");
        out.push_str(&format!(
            "hcl_vault_decrypt_errors_total {}\n",
            self.vault_decrypt_errors.load(Ordering::Relaxed)
        ));

        out.push_str("# HELP hcl_telegram_send_errors_total Telegram delivery failures.\n");
        out.push_str("# TYPE hcl_telegram_send_errors_total counter\n");
        for (index, kind) in TELEGRAM_KINDS.iter().enumerate() {
            out.push_str(&format!(
                "hcl_telegram_send_errors_total{{kind=\"{kind}\"}} {}\n",
                self.telegram_send_errors[index].load(Ordering::Relaxed)
            ));
        }

        out.push_str("# HELP hcl_model_catalog_served_total Model catalog answers served.\n");
        out.push_str("# TYPE hcl_model_catalog_served_total counter\n");
        out.push_str(&format!(
            "hcl_model_catalog_served_total {}\n",
            self.catalog_served.load(Ordering::Relaxed)
        ));

        out.push_str("# HELP hcl_model_not_in_catalog_total Requests rejected because `model` is not in the catalog.\n");
        out.push_str("# TYPE hcl_model_not_in_catalog_total counter\n");
        out.push_str(&format!(
            "hcl_model_not_in_catalog_total {}\n",
            self.model_not_in_catalog.load(Ordering::Relaxed)
        ));

        out.push_str("# HELP hcl_model_rewritten_total Requests whose `model` was mapped to `upstream_model`.\n");
        out.push_str("# TYPE hcl_model_rewritten_total counter\n");
        out.push_str(&format!(
            "hcl_model_rewritten_total {}\n",
            self.model_rewritten.load(Ordering::Relaxed)
        ));

        out.push_str("# HELP hcl_catalog_validation_skipped_total Requests forwarded without `model` inspection.\n");
        out.push_str("# TYPE hcl_catalog_validation_skipped_total counter\n");
        for (index, reason) in INSPECT_SKIPS.iter().enumerate() {
            out.push_str(&format!(
                "hcl_catalog_validation_skipped_total{{reason=\"{reason}\"}} {}\n",
                self.inspect_skipped[index].load(Ordering::Relaxed)
            ));
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_histogram_and_labels() {
        let metrics = Metrics::new();
        metrics.session_created();
        metrics.session_terminal("denied");
        metrics.telegram_send_error("unavailable");
        metrics.catalog_served();
        metrics.model_not_in_catalog();
        metrics.model_rewritten();
        metrics.inspect_skipped("oversized");
        metrics.approval_latency(Duration::from_millis(750));
        let text = metrics.render();
        assert!(text.contains("hcl_sessions_created_total 1"));
        assert!(text.contains("hcl_sessions_terminal_total{state=\"denied\"} 1"));
        assert!(text.contains("hcl_telegram_send_errors_total{kind=\"unavailable\"} 1"));
        assert!(text.contains("hcl_model_catalog_served_total 1"));
        assert!(text.contains("hcl_model_not_in_catalog_total 1"));
        assert!(text.contains("hcl_model_rewritten_total 1"));
        assert!(text.contains("hcl_catalog_validation_skipped_total{reason=\"oversized\"} 1"));
        assert!(text.contains("hcl_catalog_validation_skipped_total{reason=\"not_json\"} 0"));
        assert!(text.contains("hcl_session_approval_latency_seconds_bucket{le=\"1\"} 1"));
        assert!(text.contains("hcl_session_approval_latency_seconds_count 1"));
    }
}
