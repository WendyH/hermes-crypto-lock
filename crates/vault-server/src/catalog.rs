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
use hcl_config::{CatalogModel, ModelCatalog, ModelsSource, UpstreamRoute};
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
        .map(|catalog| {
            catalog
                .models
                .iter()
                .map(|model| render_model(catalog, model))
                .collect()
        })
        .unwrap_or_default();
    let default_model = catalog
        .and_then(|catalog| catalog.default_model.as_deref())
        .and_then(|default| {
            catalog.and_then(|catalog| {
                catalog
                    .resolve(default)
                    .map(|model| catalog.qualified_id(model))
            })
        });
    json!({
        "version": CATALOG_VERSION,
        "label": catalog
            .and_then(|catalog| catalog.label.clone())
            .unwrap_or_else(|| DEFAULT_LABEL.to_string()),
        "default_model": default_model,
        "reject_unknown_models": catalog.is_some_and(|catalog| catalog.reject_unknown_models),
        "routes": routes,
        "models": models,
    })
}

fn render_model(catalog: &ModelCatalog, model: &CatalogModel) -> Value {
    let mut row = Map::new();
    let id = catalog.qualified_id(model);
    let qualified = id != model.id;
    row.insert("id".to_string(), json!(id));
    row.insert("route".to_string(), json!(model.route));
    if qualified {
        // Keep the original catalog id visible so clients can map the
        // qualified key back, and mark why the id carries a provider prefix.
        row.insert("model_id".to_string(), json!(model.id));
        row.insert("qualified".to_string(), json!(true));
    }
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
    let mut seen: HashSet<String> = HashSet::new();
    let mut catalog_ids: HashSet<&str> = HashSet::new();
    let mut data: Vec<Value> = Vec::new();
    let catalog = entry.config.model_catalog.as_ref();
    if let Some(catalog) = catalog {
        for model in catalog.models_for_route(route_name) {
            catalog_ids.insert(model.id.as_str());
            let id = catalog.qualified_id(model);
            let qualified = id != model.id;
            if !seen.insert(id.clone()) {
                continue;
            }
            let mut row = Map::new();
            row.insert("id".to_string(), json!(id));
            row.insert("object".to_string(), json!("model"));
            row.insert("owned_by".to_string(), json!("hcl"));
            row.insert("context_length".to_string(), json!(model.context_length));
            if qualified {
                row.insert("model_id".to_string(), json!(model.id));
                row.insert("qualified".to_string(), json!(true));
            }
            if let Some(display) = &model.display_name {
                row.insert("display_name".to_string(), json!(display));
            }
            data.push(Value::Object(row));
        }
    }
    for id in upstream_ids {
        // A local catalog row always wins over the same id from the upstream.
        if catalog_ids.contains(id.as_str()) {
            continue;
        }
        // An upstream-only id that another route's catalog already declares
        // gets the same `<route>/<id>` disambiguation.
        let qualified = catalog.is_some_and(|catalog| {
            catalog
                .models
                .iter()
                .any(|model| model.route != route_name && model.id == *id)
        });
        let rendered = if qualified {
            format!("{route_name}/{id}")
        } else {
            id.clone()
        };
        if !seen.insert(rendered.clone()) {
            continue;
        }
        let mut row = Map::new();
        row.insert("id".to_string(), json!(rendered));
        row.insert("object".to_string(), json!("model"));
        row.insert("owned_by".to_string(), json!("upstream"));
        if qualified {
            row.insert("model_id".to_string(), json!(id));
            row.insert("qualified".to_string(), json!(true));
        }
        data.push(Value::Object(row));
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use std::path::PathBuf;

    use hcl_config::{
        ClientProfile, ModelApiMode, ModelCapabilities, ModelCatalog, TelegramRouting,
        ThinkingSpec, ThinkingWire,
    };
    use hcl_core::ids::ClientId;
    use url::Url;

    fn model(id: &str, route: &str) -> CatalogModel {
        CatalogModel {
            id: id.to_string(),
            route: route.to_string(),
            upstream_model: None,
            display_name: None,
            api_mode: None,
            context_length: 200_000,
            max_output_tokens: None,
            capabilities: ModelCapabilities::default(),
            thinking: None,
        }
    }

    fn entry() -> ProfileEntry {
        let catalog = ModelCatalog {
            label: Some("Work".to_string()),
            default_model: Some("gpt-6-sol".to_string()),
            reject_unknown_models: true,
            max_inspect_bytes: 64 * 1024,
            models: vec![
                CatalogModel {
                    id: "claude-opus-4.6".to_string(),
                    route: "anthropic".to_string(),
                    upstream_model: Some("claude-opus-4-6".to_string()),
                    display_name: Some("Claude Opus 4.6".to_string()),
                    api_mode: Some(ModelApiMode::ChatCompletions),
                    context_length: 200_000,
                    max_output_tokens: Some(32_000),
                    capabilities: ModelCapabilities {
                        vision: true,
                        tools: true,
                        reasoning: None,
                    },
                    thinking: Some(ThinkingSpec {
                        supported: vec!["none".to_string(), "medium".to_string()],
                        default: Some("medium".to_string()),
                        wire: ThinkingWire::ExtraBodyReasoning,
                    }),
                },
                {
                    let mut model = model("gpt-6-sol", "openai");
                    model.thinking = Some(ThinkingSpec {
                        supported: vec!["low".to_string()],
                        default: None,
                        wire: ThinkingWire::ReasoningEffort,
                    });
                    model
                },
            ],
        };
        let config = ClientProfile {
            renewal: hcl_config::RenewalMode::OnActivity,
            chain_ttl_seconds: 604_800,
            renewal_notice_seconds: 86_400,
            approval_reminder_seconds: 600,
            client_id: ClientId::parse("hermes-win-prod-01").unwrap(),
            description: None,
            auth_token_hash: "blake3$00".to_string(),
            vault_file_path: PathBuf::from("v.vault"),
            telegram: TelegramRouting::Shared {
                chat_id: -1,
                message_thread_id: None,
            },
            approver_ids: vec![1],
            allowed_cidrs: Vec::new(),
            max_pending_sessions: 1,
            session_ttl_seconds: 60,
            lease_ttl_seconds: 600,
            bind_lease_to_peer_ip: true,
            proxy_routes: BTreeMap::from([
                (
                    "openai".to_string(),
                    UpstreamRoute {
                        upstream_url: Url::parse("https://api.openai.com").unwrap(),
                        secret_key: "OPENAI_API_KEY".to_string(),
                        inject_header: "authorization".to_string(),
                        inject_format: "Bearer {secret}".to_string(),
                        path_prefix: "/v1/".to_string(),
                        allowed_methods: vec!["GET".to_string(), "POST".to_string()],
                        models_source: ModelsSource::Catalog,
                    },
                ),
                (
                    "anthropic".to_string(),
                    UpstreamRoute {
                        upstream_url: Url::parse("https://api.anthropic.com").unwrap(),
                        secret_key: "ANTHROPIC_API_KEY".to_string(),
                        inject_header: "x-api-key".to_string(),
                        inject_format: "{secret}".to_string(),
                        path_prefix: "/".to_string(),
                        allowed_methods: vec!["GET".to_string(), "POST".to_string()],
                        models_source: ModelsSource::Merge,
                    },
                ),
            ]),
            model_catalog: Some(catalog),
            enabled: true,
        };
        ProfileEntry {
            config,
            auth_token_hash: [0u8; 32],
        }
    }

    #[test]
    fn models_path_follows_the_route_prefix() {
        let entry = entry();
        assert_eq!(
            models_path(&entry.config.proxy_routes["openai"]),
            "/v1/models"
        );
        assert_eq!(
            models_path(&entry.config.proxy_routes["anthropic"]),
            "/models"
        );
    }

    #[test]
    fn document_lists_routes_and_models_without_secrets() {
        let entry = entry();
        let document = document(&entry, "https://vault.example.com");
        assert_eq!(document["version"], CATALOG_VERSION);
        assert_eq!(document["label"], "Work");
        assert_eq!(document["default_model"], "gpt-6-sol");
        assert_eq!(document["reject_unknown_models"], true);
        assert_eq!(document["routes"].as_array().unwrap().len(), 2);
        let openai = document["routes"]
            .as_array()
            .unwrap()
            .iter()
            .find(|route| route["name"] == "openai")
            .unwrap();
        assert_eq!(
            openai["base_url"],
            "https://vault.example.com/proxy/openai/v1"
        );
        assert_eq!(openai["path_prefix"], "/v1/");
        assert_eq!(openai["models_source"], "catalog");

        let models = document["models"].as_array().unwrap();
        assert_eq!(models.len(), 2);
        let claude = models
            .iter()
            .find(|model| model["id"] == "claude-opus-4.6")
            .unwrap();
        assert_eq!(claude["upstream_model"], "claude-opus-4-6");
        assert_eq!(claude["display_name"], "Claude Opus 4.6");
        assert_eq!(claude["api_mode"], "chat_completions");
        assert_eq!(claude["context_length"], 200_000);
        assert_eq!(claude["max_output_tokens"], 32_000);
        assert_eq!(claude["capabilities"]["vision"], true);
        assert_eq!(claude["capabilities"]["reasoning"], true);
        assert_eq!(claude["thinking"]["wire"], "extra_body.reasoning");
        assert_eq!(claude["thinking"]["default"], "medium");

        let text = document.to_string();
        assert!(!text.contains("sk-"), "{text}");
        assert!(!text.contains("OPENAI_API_KEY"), "{text}");
    }

    #[test]
    fn document_without_a_catalog_is_empty_not_an_error() {
        let mut entry = entry();
        entry.config.model_catalog = None;
        let document = document(&entry, "https://vault.example.com/");
        assert_eq!(document["label"], DEFAULT_LABEL);
        assert_eq!(document["default_model"], Value::Null);
        assert_eq!(document["reject_unknown_models"], false);
        assert_eq!(document["models"].as_array().unwrap().len(), 0);
        assert_eq!(
            document["routes"][0]["base_url"],
            "https://vault.example.com/proxy/anthropic"
        );
    }

    #[test]
    fn openai_list_keeps_catalog_order_and_dedupes_upstream_ids() {
        let entry = entry();
        let upstream = vec!["gpt-6-sol".to_string(), "gpt-6-extra".to_string()];
        let list = openai_list(&entry, "openai", &upstream);
        let data = list["data"].as_array().unwrap();
        assert_eq!(data.len(), 2, "{list}");
        assert_eq!(data[0]["id"], "gpt-6-sol");
        assert_eq!(data[0]["owned_by"], "hcl");
        assert_eq!(data[1]["id"], "gpt-6-extra");
        assert_eq!(data[1]["owned_by"], "upstream");
    }

    #[test]
    fn openai_list_for_a_catalog_route_ignores_other_routes() {
        let entry = entry();
        let list = openai_list(&entry, "openai", &[]);
        let data = list["data"].as_array().unwrap();
        assert_eq!(data.len(), 1);
        assert_eq!(data[0]["id"], "gpt-6-sol");
        assert_eq!(data[0]["object"], "model");
    }

    #[test]
    fn duplicate_ids_across_routes_are_provider_qualified() {
        let mut entry = entry();
        {
            let catalog = entry.config.model_catalog.as_mut().unwrap();
            let mut duplicate = model("gpt-6-sol", "anthropic");
            duplicate.display_name = Some("GPT Anthropic".to_string());
            catalog.models.push(duplicate);
            catalog.default_model = Some("openai/gpt-6-sol".to_string());
        }
        let document = document(&entry, "https://vault.example.com");
        let models = document["models"].as_array().unwrap();
        let ids: Vec<&str> = models
            .iter()
            .map(|row| row["id"].as_str().unwrap())
            .collect();
        assert!(ids.contains(&"openai/gpt-6-sol"), "{ids:?}");
        assert!(ids.contains(&"anthropic/gpt-6-sol"), "{ids:?}");
        assert!(ids.contains(&"claude-opus-4.6"), "{ids:?}");
        let qualified = models
            .iter()
            .find(|row| row["id"] == "openai/gpt-6-sol")
            .unwrap();
        assert_eq!(qualified["route"], "openai");
        assert_eq!(qualified["model_id"], "gpt-6-sol");
        assert_eq!(qualified["qualified"], true);
        assert_eq!(document["default_model"], "openai/gpt-6-sol");

        let openai = openai_list(&entry, "openai", &[]);
        let data = openai["data"].as_array().unwrap();
        assert_eq!(data.len(), 1);
        assert_eq!(data[0]["id"], "openai/gpt-6-sol");
        assert_eq!(data[0]["model_id"], "gpt-6-sol");
        let anthropic = openai_list(&entry, "anthropic", &[]);
        let ids: Vec<&str> = anthropic["data"]
            .as_array()
            .unwrap()
            .iter()
            .map(|row| row["id"].as_str().unwrap())
            .collect();
        assert!(ids.contains(&"anthropic/gpt-6-sol"), "{ids:?}");
        assert!(ids.contains(&"claude-opus-4.6"), "{ids:?}");
    }
}
