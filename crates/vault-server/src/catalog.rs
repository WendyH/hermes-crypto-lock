//! Model catalog projection.
//!
//! Two read-only surfaces answer from the same `model_catalog` data:
//!
//! - `GET /api/v1/models` — the full document a host needs to project the
//!   catalog into its own configuration (routes, context windows, thinking
//!   levels). Requires a live lease.
//! - `GET <path_prefix>models` on a proxied route — answered locally when the
//!   route sets `models_source: catalog|merge`, in the OpenAI-compatible
//!   `{"data":[{"id": ...}]}` shape Hermes' own model picker probes.
//!
//! Metadata only: nothing here reads or renders a secret value.

use std::collections::HashSet;
use std::time::Duration;

use axum::http::{header, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use futures_util::StreamExt;
use hcl_config::{CatalogModel, ModelsSource, UpstreamRoute};
use secrecy::ExposeSecret;
use serde_json::{json, Map, Value};
use tracing::{error, info, warn};

use crate::lease::LeaseRecord;
use crate::registry::ProfileEntry;
use crate::state::AppState;

/// Shape version of the `GET /api/v1/models` document.
pub const CATALOG_VERSION: u64 = 1;
/// Default provider label when the catalog declares none.
const DEFAULT_LABEL: &str = "HCL";
/// An upstream `/models` answer is metadata, so a bounded read is enough; a
/// bigger (or broken) catalog simply leaves the local one intact.
const MAX_UPSTREAM_MODELS_BYTES: usize = 1024 * 1024;
const UPSTREAM_MODELS_TIMEOUT: Duration = Duration::from_secs(5);

/// Path the upstream serves its model list on, derived from the route prefix:
/// `/v1/` and `/v1` both give `/v1/models`, `/` gives `/models`.
pub fn models_path(route: &UpstreamRoute) -> String {
    format!("{}/models", route.path_prefix.trim_end_matches('/'))
}

/// The full catalog document for one client. An empty `models` array is a
/// valid answer: the client has no catalog configured yet.
pub fn document(entry: &ProfileEntry, public_base_url: &str) -> Value {
    let config = &entry.config;
    let base = public_base_url.trim_end_matches('/');
    let routes: Vec<Value> = config
        .proxy_routes
        .iter()
        .map(|(name, route)| {
            json!({
                "name": name,
                "base_url": format!("{base}/proxy/{name}{}", route.path_prefix.trim_end_matches('/')),
                "path_prefix": route.path_prefix,
                "models_source": route.models_source.as_str(),
            })
        })
        .collect();
    let catalog = config.model_catalog.as_ref();
    let models: Vec<Value> = catalog
        .map(|catalog| catalog.models.iter().map(render_model).collect())
        .unwrap_or_default();
    json!({
        "version": CATALOG_VERSION,
        "label": catalog
            .and_then(|catalog| catalog.label.clone())
            .unwrap_or_else(|| DEFAULT_LABEL.to_string()),
        "default_model": catalog.and_then(|catalog| catalog.default_model.clone()),
        "reject_unknown_models": catalog.is_some_and(|catalog| catalog.reject_unknown_models),
        "routes": routes,
        "models": models,
    })
}

fn render_model(model: &CatalogModel) -> Value {
    let mut row = Map::new();
    row.insert("id".to_string(), json!(model.id));
    row.insert("route".to_string(), json!(model.route));
    if let Some(upstream) = &model.upstream_model {
        row.insert("upstream_model".to_string(), json!(upstream));
    }
    if let Some(display) = &model.display_name {
        row.insert("display_name".to_string(), json!(display));
    }
    if let Some(api_mode) = model.api_mode {
        row.insert("api_mode".to_string(), json!(api_mode.as_str()));
    }
    row.insert("context_length".to_string(), json!(model.context_length));
    if let Some(max_output) = model.max_output_tokens {
        row.insert("max_output_tokens".to_string(), json!(max_output));
    }
    row.insert(
        "capabilities".to_string(),
        json!({
            "vision": model.capabilities.vision,
            "tools": model.capabilities.tools,
            "reasoning": model.supports_reasoning(),
        }),
    );
    if let Some(thinking) = &model.thinking {
        row.insert(
            "thinking".to_string(),
            json!({
                "supported": thinking.supported,
                "default": thinking.default,
                "wire": thinking.wire.as_str(),
            }),
        );
    }
    Value::Object(row)
}

/// OpenAI-compatible list Hermes probes (`data[].id`). Catalog rows carry the
/// context window when the catalog knows it; upstream-only rows are listed by
/// id alone.
fn openai_list(entry: &ProfileEntry, route_name: &str, upstream_ids: &[String]) -> Value {
    let mut seen: HashSet<&str> = HashSet::new();
    let mut data: Vec<Value> = Vec::new();
    if let Some(catalog) = &entry.config.model_catalog {
        for model in catalog.models_for_route(route_name) {
            if !seen.insert(model.id.as_str()) {
                continue;
            }
            let mut row = Map::new();
            row.insert("id".to_string(), json!(model.id));
            row.insert("object".to_string(), json!("model"));
            row.insert("owned_by".to_string(), json!("hcl"));
            row.insert("context_length".to_string(), json!(model.context_length));
            if let Some(display) = &model.display_name {
                row.insert("display_name".to_string(), json!(display));
            }
            data.push(Value::Object(row));
        }
    }
    for id in upstream_ids {
        if !seen.insert(id.as_str()) {
            continue;
        }
        data.push(json!({
            "id": id,
            "object": "model",
            "owned_by": "upstream",
        }));
    }
    json!({ "object": "list", "data": data })
}

/// Answers `GET <path_prefix>models` from the catalog instead of the upstream.
///
/// `merge` asks the upstream first and keeps its extra ids after the catalog's.
/// Any upstream failure degrades to the catalog: discovery must not break
/// because one upstream is down.
pub async fn route_models(
    state: &AppState,
    lease: &LeaseRecord,
    entry: &ProfileEntry,
    route_name: &str,
    route: &UpstreamRoute,
) -> Response {
    let upstream_ids = match route.models_source {
        ModelsSource::Merge => upstream_model_ids(state, lease, route_name, route).await,
        _ => Vec::new(),
    };
    let body = openai_list(entry, route_name, &upstream_ids);
    state.metrics.catalog_served();
    info!(
        client_id = %entry.config.client_id,
        route = %route_name,
        source = route.models_source.as_str(),
        models = body["data"].as_array().map(Vec::len).unwrap_or(0),
        "model catalog served locally"
    );
    let mut response = (StatusCode::OK, Json(body)).into_response();
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

async fn upstream_model_ids(
    state: &AppState,
    lease: &LeaseRecord,
    route_name: &str,
    route: &UpstreamRoute,
) -> Vec<String> {
    let Some(secret) = lease.proxy_secrets.get(&route.secret_key) else {
        error!(
            client_id = %lease.client_id,
            route = %route_name,
            "lease is missing the route secret; serving the catalog without upstream ids"
        );
        return Vec::new();
    };
    let Ok(url) = route
        .upstream_url
        .join(models_path(route).trim_start_matches('/'))
    else {
        warn!(route = %route_name, "upstream model list URL is not joinable");
        return Vec::new();
    };
    let Ok(value) = HeaderValue::from_str(
        &route
            .inject_format
            .replace("{secret}", secret.expose_secret()),
    ) else {
        error!(route = %route_name, "inject_format produced an invalid header value");
        return Vec::new();
    };
    let Ok(name) = axum::http::HeaderName::from_bytes(route.inject_header.as_bytes()) else {
        error!(route = %route_name, "inject_header is not a valid header name");
        return Vec::new();
    };

    let request = state
        .upstream_client
        .get(url)
        .header(name, value)
        .timeout(UPSTREAM_MODELS_TIMEOUT);
    let response = match request.send().await {
        Ok(response) => response,
        Err(err) => {
            warn!(?err, route = %route_name, "upstream model list request failed");
            return Vec::new();
        }
    };
    if !response.status().is_success() {
        warn!(
            route = %route_name,
            status = response.status().as_u16(),
            "upstream model list is not available; serving the catalog only"
        );
        return Vec::new();
    }

    let mut buffer: Vec<u8> = Vec::new();
    let mut stream = response.bytes_stream();
    while let Some(chunk) = stream.next().await {
        let Ok(chunk) = chunk else {
            break;
        };
        if buffer.len() + chunk.len() > MAX_UPSTREAM_MODELS_BYTES {
            warn!(route = %route_name, "upstream model list is too large; ignoring it");
            return Vec::new();
        }
        buffer.extend_from_slice(&chunk);
    }

    let Ok(payload) = serde_json::from_slice::<Value>(&buffer) else {
        warn!(route = %route_name, "upstream model list is not JSON; serving the catalog only");
        return Vec::new();
    };
    payload
        .get("data")
        .and_then(Value::as_array)
        .map(|rows| {
            rows.iter()
                .filter_map(|row| row.get("id").and_then(Value::as_str))
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default()
}
