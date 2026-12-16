//! Projects the server's model catalog into a Hermes Agent `config.yaml`.
//!
//! The generator owns exactly one region of the file: the `providers.<key>`
//! entries it creates (marked with `x-hcl-catalog: model-catalog`, which Hermes
//! ignores) plus, only when the file has none yet, `model` and
//! `agent.reasoning_effort`. Everything else is preserved: unknown top-level
//! blocks, foreign providers, extra keys and their values survive a run
//! unchanged, and a second run over its own output produces the same bytes.
//!
//! Secrets are never written here: `key_cmd` stays the only credential path, as
//! in `specs/hermes-integration.md` — the real key lives in the vault, the lease
//! token is minted per request by `hcl token` from the local broker.
//!
//! Two details are load-bearing and must not be "simplified" away:
//!
//! * both words of `key_cmd` are quoted (`shell_word`), because Hermes runs it
//!   through `subprocess.run(..., shell=True)` and the default Windows install
//!   lives under `C:\Program Files`;
//! * every generated provider carries `ssl_ca_cert` when the client has a
//!   private CA, otherwise Hermes rejects the self-signed server and every turn
//!   fails as "Provider temporarily unavailable".

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use serde_json::Value as Json;
use serde_yaml::{Mapping, Value};

/// Marker inside every generated provider entry. Hermes drops unknown provider
/// fields silently (`_normalize_custom_provider_entry`), so this key is inert.
pub const GENERATED_MARKER: &str = "x-hcl-catalog";
/// Value of the marker: a version tag, not a boolean, so it can grow later.
pub const GENERATED_MARKER_VALUE: &str = "model-catalog";

/// Hermes' reasoning vocabulary (`VALID_REASONING_EFFORTS`) plus the explicit
/// "off" level. Anything else is dropped: a typo must never reach the file.
pub const HERMES_LEVELS: [&str; 8] = [
    "none", "minimal", "low", "medium", "high", "xhigh", "max", "ultra",
];

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("the catalog document is malformed: {0}")]
    Catalog(String),
    #[error("cannot read `{path}`: {source}")]
    Read {
        path: PathBuf,
        source: std::io::Error,
    },
    #[error("cannot write `{path}`: {source}")]
    Write {
        path: PathBuf,
        source: std::io::Error,
    },
    #[error("`{path}` is not valid YAML: {source}")]
    Yaml {
        path: PathBuf,
        source: serde_yaml::Error,
    },
    #[error("`{path}` is not a YAML mapping at the top level")]
    NotMapping { path: PathBuf },
}

/// Inputs that are not the catalog itself.
pub struct Options {
    /// Target `config.yaml` (existing or to be created).
    pub target: PathBuf,
    /// `client.toml` path embedded into every generated `key_cmd`.
    pub vault_config: PathBuf,
    /// Absolute path of this binary, as it should appear in `key_cmd`.
    pub binary: String,
    /// Private CA bundle the Hermes provider must trust (`ssl_ca_cert`), when
    /// the server certificate is not issued by a platform root.
    pub ca_file: Option<PathBuf>,
    /// Also pin `agent.reasoning_overrides` from the catalog defaults. Off by
    /// default: a per-model override shadows Hermes' global `/reasoning`, which
    /// would take the level switch away from the human.
    pub pin_thinking: bool,
    /// Write nothing, only report.
    pub dry_run: bool,
}

/// What a run did (or would do).
#[derive(Debug)]
pub struct Plan {
    /// New file content, `\n` line endings.
    pub text: String,
    pub diff: String,
    pub changed: bool,
    /// Provider keys this generator manages after the run.
    pub providers: Vec<String>,
    pub models: usize,
    /// Set when the catalog's `default_model` was not applied because the file
    /// already selects a model the human chose.
    pub skipped_default: Option<String>,
    /// Provider keys that collided with a foreign entry and got a suffix.
    pub conflicts: Vec<String>,
    /// True when `model.provider`/`model.default` were written.
    pub model_default_applied: bool,
    /// True when `agent.reasoning_effort` was seeded.
    pub reasoning_effort_seeded: bool,
}

impl Plan {
    /// One JSON object for stdout (the client's stdout discipline).
    pub fn to_json(&self, options: &Options) -> Json {
        serde_json::json!({
            "ok": true,
            "target": options.target.display().to_string(),
            "written": !options.dry_run && self.changed,
            "changed": self.changed,
            "providers": self.providers,
            "models": self.models,
            "model_default_applied": self.model_default_applied,
            "reasoning_effort_seeded": self.reasoning_effort_seeded,
            "skipped_default": self.skipped_default,
            "conflicts": self.conflicts,
            "diff": self.diff,
        })
    }
}

struct CatalogModel {
    /// Key exposed in the catalog: bare `id`, or `<route>/<id>` when the same
    /// id is declared by more than one route.
    id: String,
    /// Original catalog id when `id` is provider-qualified.
    model_id: Option<String>,
    route: String,
    qualified: bool,
    display_name: Option<String>,
    api_mode: Option<String>,
    context_length: u64,
    max_output_tokens: Option<u64>,
    vision: bool,
    reasoning: bool,
    levels: Vec<String>,
    default_level: Option<String>,
    wire: Option<String>,
}

struct Catalog {
    label: String,
    default_model: Option<String>,
    routes: BTreeMap<String, String>,
    models: Vec<CatalogModel>,
}

// ---------------------------------------------------------------------------
// Catalog parsing
// ---------------------------------------------------------------------------

fn text(value: &Json, key: &str) -> Option<String> {
    value
        .get(key)
        .and_then(Json::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_string)
}

fn positive(value: &Json, key: &str) -> Option<u64> {
    value.get(key).and_then(Json::as_u64).filter(|n| *n > 0)
}

fn flag(value: &Json, key: &str) -> bool {
    value.get(key).and_then(Json::as_bool).unwrap_or(false)
}

fn parse_model(value: &Json) -> Result<CatalogModel, Error> {
    let id = text(value, "id").ok_or_else(|| Error::Catalog("a model has no `id`".into()))?;
    let route = text(value, "route")
        .ok_or_else(|| Error::Catalog(format!("model `{id}` has no `route`")))?;
    let context_length = positive(value, "context_length")
        .ok_or_else(|| Error::Catalog(format!("model `{id}` has no positive `context_length`")))?;
    let capabilities = value.get("capabilities");
    let thinking = value.get("thinking");
    let mut levels: Vec<String> = thinking
        .and_then(|thinking| thinking.get("supported"))
        .and_then(Json::as_array)
        .map(|levels| {
            levels
                .iter()
                .filter_map(Json::as_str)
                .map(str::trim)
                .filter(|level| HERMES_LEVELS.contains(level))
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default();
    levels.dedup();
    let default_level = thinking
        .and_then(|thinking| text(thinking, "default"))
        .filter(|level| levels.iter().any(|known| known == level));
    let reasoning = capabilities
        .map(|capabilities| flag(capabilities, "reasoning"))
        .unwrap_or(!levels.is_empty());
    Ok(CatalogModel {
        id,
        model_id: text(value, "model_id"),
        route,
        qualified: flag(value, "qualified"),
        display_name: text(value, "display_name"),
        api_mode: text(value, "api_mode"),
        context_length,
        max_output_tokens: positive(value, "max_output_tokens"),
        vision: capabilities
            .map(|value| flag(value, "vision"))
            .unwrap_or(false),
        reasoning,
        levels,
        default_level,
        wire: thinking.and_then(|thinking| text(thinking, "wire")),
    })
}

fn parse_catalog(document: &Json) -> Result<Catalog, Error> {
    if document.get("version").and_then(Json::as_u64) != Some(1) {
        return Err(Error::Catalog(
            "unsupported catalog document version (expected 1)".into(),
        ));
    }
    let label = text(document, "label").unwrap_or_else(|| "HCL".to_string());
    let mut routes = BTreeMap::new();
    if let Some(entries) = document.get("routes").and_then(Json::as_array) {
        for route in entries {
            // The server already put `path_prefix` into `base_url`
            // (`vault-server/src/catalog.rs`); take it verbatim.
            let (Some(name), Some(base_url)) = (text(route, "name"), text(route, "base_url"))
            else {
                continue;
            };
            routes.insert(name, base_url.trim_end_matches('/').to_string());
        }
    }
    let mut models = document
        .get("models")
        .and_then(Json::as_array)
        .map(|models| {
            models
                .iter()
                .map(parse_model)
                .collect::<Result<Vec<_>, _>>()
        })
        .transpose()?
        .unwrap_or_default();
    // Defensive: older servers sent the same bare id on two routes. Qualify
    // those here too, so the generated Hermes keys stay unique.
    let originals: Vec<(String, String)> = models
        .iter()
        .map(|model| (model.id.clone(), model.route.clone()))
        .collect();
    for index in 0..models.len() {
        if models[index].qualified {
            continue;
        }
        let (id, route) = &originals[index];
        let shared = originals
            .iter()
            .enumerate()
            .any(|(other, (other_id, other_route))| {
                other != index && other_id == id && other_route != route
            });
        if shared {
            models[index].model_id = Some(id.clone());
            models[index].id = format!("{route}/{id}");
            models[index].qualified = true;
        }
    }
    Ok(Catalog {
        label,
        default_model: text(document, "default_model"),
        routes,
        models,
    })
}

// ---------------------------------------------------------------------------
// Merge
// ---------------------------------------------------------------------------

fn key(name: &str) -> Value {
    Value::String(name.to_string())
}

fn mapping<'a>(parent: &'a Mapping, name: &str) -> Option<&'a Mapping> {
    parent.get(key(name))?.as_mapping()
}

fn ensure_mapping<'a>(parent: &'a mut Mapping, name: &str) -> &'a mut Mapping {
    if !parent.contains_key(key(name)) {
        parent.insert(key(name), Value::Mapping(Mapping::new()));
    }
    parent
        .get_mut(key(name))
        .expect("just inserted")
        .as_mapping_mut()
        .expect("just inserted a mapping")
}

/// A provider entry this generator created. Only the marker counts: a
/// hand-written provider that happens to point at the proxy is the user's.
fn is_generated(entry: &Value) -> bool {
    entry
        .as_mapping()
        .and_then(|entry| entry.get(key(GENERATED_MARKER)))
        .and_then(Value::as_str)
        == Some(GENERATED_MARKER_VALUE)
}

/// `HCL` -> `hcl`, `My Relay` -> `my-relay`. Hermes' provider ids are
/// case-insensitive, so a lowercase key avoids a class of lookup surprises.
fn provider_key(label: &str, route: &str, multi_route: bool) -> String {
    let base: String = label
        .trim()
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .collect();
    let base = base.trim_matches('-').to_string();
    let base = if base.is_empty() {
        "hcl".to_string()
    } else {
        base
    };
    if multi_route {
        format!("{base}-{route}")
    } else {
        base
    }
}

/// `key_cmd` for one route, exactly the shape `specs/hermes-integration.md`
/// documents: `hcl token --provider <name> --ensure --config <client.toml>`.
///
/// `--ensure` is deliberate: if the broker died (Defender quarantine, logoff,
/// crash), the next turn starts it instead of failing with a generic
/// `key_cmd exited N`. A healthy broker costs one local health probe.
///
/// `--ensure` must come after the route: clap reads `--provider` as taking one
/// value, and a flag between the two used to be fine, but keep the documented
/// order so a hand-edited command still matches this generator.
///
/// Both words of the binary path are quoted (`shell_word`), because Hermes
/// runs `key_cmd` through a shell (`subprocess.run(..., shell=True)`), and the
/// path routinely contains a space (`C:\Program Files\…`).
fn key_cmd(binary: &str, route: &str, config: &Path) -> String {
    let binary = shell_word(binary);
    let config = shell_word(&config.display().to_string());
    format!("{binary} token --provider {route} --ensure --config {config}")
}

/// Quotes one shell word unconditionally.
///
/// Always quoting keeps the contract identical on POSIX and Windows and is
/// immune to later path changes (a `Program Files` install today, a
/// `%LOCALAPPDATA%\My Tools` install tomorrow). Only a literal `"` is escaped;
/// backslashes stay single so the value survives the YAML round-trip unchanged.
fn shell_word(word: &str) -> String {
    format!("\"{}\"", word.replace('"', "\\\""))
}

fn provider_entry(
    label: &str,
    route: &str,
    base_url: &str,
    models: &[&CatalogModel],
    options: &Options,
) -> Value {
    let mut entry = Mapping::new();
    entry.insert(
        key(GENERATED_MARKER),
        Value::String(GENERATED_MARKER_VALUE.into()),
    );
    entry.insert(key("name"), Value::String(format!("{label} ({route})")));
    entry.insert(key("base_url"), Value::String(base_url.to_string()));
    // `api_mode` is per provider in Hermes; only write it when every model of
    // this route agrees, otherwise let Hermes detect it per request.
    let modes: BTreeSet<&str> = models
        .iter()
        .filter_map(|model| model.api_mode.as_deref())
        .collect();
    if modes.len() == 1 {
        entry.insert(
            key("api_mode"),
            Value::String(modes.iter().next().expect("one mode").to_string()),
        );
    }
    entry.insert(
        key("key_cmd"),
        Value::String(key_cmd(&options.binary, route, &options.vault_config)),
    );
    // A private CA (the documented self-signed setup) is not in the
    // platform trust store: without these two keys Hermes rejects the TLS
    // handshake and every turn fails as "provider temporarily unavailable".
    // `ssl_ca_cert` is the path only — no secret, no `ssl_verify: false`.
    if let Some(ca) = &options.ca_file {
        entry.insert(key("ssl_ca_cert"), Value::String(ca.display().to_string()));
    }

    let mut model_map = Mapping::new();
    for model in models {
        let mut fields = Mapping::new();
        if model.qualified {
            // Qualified ids are already unique across providers; keep the
            // provider visible in human-facing lists (`/model`) as well, so a
            // picker cannot show two identical rows.
            let bare = model.model_id.as_deref().unwrap_or(&model.id);
            let shown = model.display_name.as_deref().unwrap_or(bare);
            fields.insert(
                key("name"),
                Value::String(format!("{} · {}", model.route, shown)),
            );
        } else if let Some(display) = &model.display_name {
            fields.insert(key("name"), Value::String(display.clone()));
        }
        fields.insert(
            key("context_length"),
            Value::Number(serde_yaml::Number::from(model.context_length)),
        );
        if let Some(max_output) = model.max_output_tokens {
            fields.insert(
                key("max_output_tokens"),
                Value::Number(serde_yaml::Number::from(max_output)),
            );
        }
        // A real Hermes capability key: `false` hides the effort step in the
        // `/model` picker for models that cannot think.
        fields.insert(key("reasoning"), Value::Bool(model.reasoning));
        if model.vision {
            fields.insert(key("vision"), Value::Bool(true));
        }
        if !model.levels.is_empty() {
            fields.insert(
                key("reasoning_levels"),
                Value::Sequence(
                    model
                        .levels
                        .iter()
                        .map(|level| Value::String(level.clone()))
                        .collect(),
                ),
            );
        }
        if let Some(wire) = &model.wire {
            // Informational: Hermes' `extra_body` is provider-wide, so the wire
            // shape stays the transport's business (see the plan, §2.5).
            fields.insert(key("reasoning_wire"), Value::String(wire.clone()));
        }
        model_map.insert(Value::String(model.id.clone()), Value::Mapping(fields));
    }
    entry.insert(key("models"), Value::Mapping(model_map));
    Value::Mapping(entry)
}

/// Builds the new file content from the current one and a catalog document.
pub fn plan(current: Option<&str>, document: &Json, options: &Options) -> Result<Plan, Error> {
    let catalog = parse_catalog(document)?;
    let original = current.unwrap_or("");
    let mut root: Value = if original.trim().is_empty() {
        Value::Mapping(Mapping::new())
    } else {
        serde_yaml::from_str(original).map_err(|source| Error::Yaml {
            path: options.target.clone(),
            source,
        })?
    };
    if !root.is_mapping() {
        return Err(Error::NotMapping {
            path: options.target.clone(),
        });
    }
    let root = root.as_mapping_mut().expect("checked above");

    // Route -> models, in a deterministic order.
    let mut by_route: BTreeMap<&str, Vec<&CatalogModel>> = BTreeMap::new();
    for model in &catalog.models {
        by_route
            .entry(model.route.as_str())
            .or_default()
            .push(model);
    }
    for models in by_route.values_mut() {
        models.sort_by(|a, b| a.id.cmp(&b.id));
    }
    let multi_route = by_route.len() > 1;

    // Desired provider entries.
    let mut desired: Vec<(String, Value)> = Vec::new();
    let mut skipped_models = 0usize;
    for (route, models) in &by_route {
        let Some(base_url) = catalog.routes.get(*route) else {
            // A model on an unknown route cannot be wired: skip it rather than
            // point the provider at nothing.
            skipped_models += models.len();
            continue;
        };
        let base_url = base_url.trim();
        if base_url.is_empty() {
            skipped_models += models.len();
            continue;
        }
        let key_name = provider_key(&catalog.label, route, multi_route);
        desired.push((
            key_name,
            provider_entry(&catalog.label, route, base_url, models, options),
        ));
    }

    // 1. Prune entries this generator created earlier and no longer wants.
    let wanted: BTreeSet<String> = desired.iter().map(|(name, _)| name.clone()).collect();
    let mut conflicts: Vec<String> = Vec::new();
    let mut final_entries: Vec<(String, Value)> = Vec::new();
    let existing: Vec<(String, Value)> = mapping(root, "providers")
        .map(|providers| {
            providers
                .iter()
                .filter_map(|(key, value)| {
                    key.as_str().map(|name| (name.to_string(), value.clone()))
                })
                .collect()
        })
        .unwrap_or_default();
    let previously_generated: BTreeSet<String> = existing
        .iter()
        .filter(|(_, value)| is_generated(value))
        .map(|(name, _)| name.clone())
        .collect();
    for (name, value) in &existing {
        if is_generated(value) && !wanted.contains(name.as_str()) {
            continue; // stale: a route or a label that left the catalog
        }
        final_entries.push((name.clone(), value.clone()));
    }
    // 2. Insert or replace our entries; never overwrite a foreign one.
    let mut providers: Vec<String> = Vec::new();
    for (name, entry) in desired {
        let foreign = existing
            .iter()
            .find(|(known, _)| *known == name)
            .is_some_and(|(_, value)| !is_generated(value));
        if foreign {
            // A hand-written entry already owns this key: keep it and take the
            // next deterministic name instead of silently replacing the user.
            conflicts.push(name.clone());
            let alternative = format!("{name}-hcl");
            providers.push(alternative.clone());
            final_entries.push((alternative, entry));
            continue;
        }
        providers.push(name.clone());
        match final_entries.iter_mut().find(|(known, _)| *known == name) {
            Some(slot) => slot.1 = entry,
            None => final_entries.push((name, entry)),
        }
    }
    let mut provider_map = Mapping::new();
    for (name, value) in final_entries {
        provider_map.insert(Value::String(name), value);
    }
    if !provider_map.is_empty() || root.contains_key(key("providers")) {
        root.insert(key("providers"), Value::Mapping(provider_map));
    }

    // 3. `model`: only when the file does not select one yet.
    let mut model_default_applied = false;
    let mut skipped_default = None;
    let default_provider = catalog.default_model.as_ref().and_then(|default| {
        catalog
            .models
            .iter()
            .find(|model| &model.id == default)
            .map(|model| {
                (
                    model.id.clone(),
                    provider_key(&catalog.label, &model.route, multi_route),
                )
            })
    });
    if let Some((model_id, provider)) = &default_provider {
        let selected = mapping(root, "model").and_then(|model| model.get(key("provider")));
        match selected {
            None => {
                let model_block = ensure_mapping(root, "model");
                model_block.insert(key("provider"), Value::String(provider.clone()));
                model_block.insert(key("default"), Value::String(model_id.clone()));
                model_default_applied = true;
            }
            Some(current_provider) => {
                let current = current_provider
                    .as_str()
                    .unwrap_or("<not a string>")
                    .to_string();
                // Follow our own key when it was renamed (a route was added or
                // removed, so `hcl` gained or lost its suffix); never touch a
                // provider the human chose.
                let ours = current == *provider
                    || previously_generated.contains(&current)
                    || wanted.contains(current.as_str());
                if ours {
                    let model_block = ensure_mapping(root, "model");
                    if model_block.get(key("provider")) != Some(&Value::String(provider.clone())) {
                        model_block.insert(key("provider"), Value::String(provider.clone()));
                    }
                    if model_block.get(key("default")) != Some(&Value::String(model_id.clone())) {
                        model_block.insert(key("default"), Value::String(model_id.clone()));
                    }
                    model_default_applied = true;
                } else {
                    skipped_default = Some(format!("`model.provider` is already '{current}'"));
                }
            }
        }
    }

    // 4. Thinking: seed the global level only when the human has none, and pin
    //    per-model overrides only on request (an override shadows `/reasoning`).
    let mut reasoning_effort_seeded = false;
    let default_level = catalog
        .default_model
        .as_ref()
        .and_then(|default| {
            catalog
                .models
                .iter()
                .find(|model| &model.id == default)
                .and_then(|model| model.default_level.clone())
        })
        .or_else(|| {
            catalog
                .models
                .iter()
                .find_map(|model| model.default_level.clone())
        });
    if let Some(level) = &default_level {
        let has_effort = mapping(root, "agent")
            .map(|agent| agent.contains_key(key("reasoning_effort")))
            .unwrap_or(false);
        if !has_effort {
            let agent = ensure_mapping(root, "agent");
            agent.insert(key("reasoning_effort"), Value::String(level.clone()));
            reasoning_effort_seeded = true;
        }
    }
    if options.pin_thinking {
        let mut overrides = Mapping::new();
        if let Some(existing) =
            mapping(root, "agent").and_then(|agent| mapping(agent, "reasoning_overrides"))
        {
            overrides = existing.clone();
        }
        for model in &catalog.models {
            if let Some(level) = &model.default_level {
                overrides.insert(
                    Value::String(model.id.clone()),
                    Value::String(level.clone()),
                );
            }
        }
        if !overrides.is_empty() {
            let agent = ensure_mapping(root, "agent");
            agent.insert(key("reasoning_overrides"), Value::Mapping(overrides));
        }
    }

    let text =
        serde_yaml::to_string(&Value::Mapping(root.clone())).map_err(|source| Error::Yaml {
            path: options.target.clone(),
            source,
        })?;
    let normalized_original = normalize(original);
    let normalized_new = normalize(&text);
    Ok(Plan {
        diff: unified_diff(&normalized_original, &normalized_new),
        changed: normalized_original != normalized_new,
        text,
        providers,
        models: catalog.models.len() - skipped_models,
        skipped_default,
        conflicts,
        model_default_applied,
        reasoning_effort_seeded,
    })
}

fn normalize(text: &str) -> String {
    text.replace("\r\n", "\n")
}

// ---------------------------------------------------------------------------
// File access
// ---------------------------------------------------------------------------

/// `\r\n` when the file already uses it, `\n` otherwise, so a Windows config
/// does not flip line endings on every run.
pub fn line_ending(current: Option<&str>) -> &'static str {
    if current.is_some_and(|text| text.contains("\r\n")) {
        "\r\n"
    } else {
        "\n"
    }
}

/// Reads the target (missing is not an error), plans and optionally writes.
pub fn apply(document: &Json, options: &Options) -> Result<Plan, Error> {
    let current = match std::fs::read_to_string(&options.target) {
        Ok(text) => Some(text),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => None,
        Err(source) => {
            return Err(Error::Read {
                path: options.target.clone(),
                source,
            })
        }
    };
    let ended = line_ending(current.as_deref());
    let plan = plan(current.as_deref(), document, options)?;
    if !options.dry_run && plan.changed {
        let body = if ended == "\r\n" {
            plan.text.replace('\n', "\r\n")
        } else {
            plan.text.clone()
        };
        if let Some(parent) = options.target.parent() {
            if !parent.as_os_str().is_empty() && !parent.exists() {
                std::fs::create_dir_all(parent).map_err(|source| Error::Write {
                    path: parent.to_path_buf(),
                    source,
                })?;
            }
        }
        write_atomic(&options.target, body.as_bytes())?;
    }
    Ok(plan)
}

fn write_atomic(path: &Path, bytes: &[u8]) -> Result<(), Error> {
    let temp = path.with_extension(format!(
        "{}.tmp",
        path.extension()
            .and_then(|extension| extension.to_str())
            .unwrap_or("yaml")
    ));
    std::fs::write(&temp, bytes).map_err(|source| Error::Write {
        path: temp.clone(),
        source,
    })?;
    // Windows refuses to rename over an existing file, so remove it first; the
    // file was just read, and a crash here leaves the `.tmp` file behind rather
    // than a half-written config.
    if path.exists() {
        let _ = std::fs::remove_file(path);
    }
    std::fs::rename(&temp, path).map_err(|source| Error::Write {
        path: path.to_path_buf(),
        source,
    })
}

// ---------------------------------------------------------------------------
// Diff
// ---------------------------------------------------------------------------

/// Line diff for `--dry-run`. LCS over lines, three lines of context, `@@`-less
/// hunks: `-` removed, `+` added, ` ` kept. Small inputs only (a config file).
pub fn unified_diff(old: &str, new: &str) -> String {
    let old_lines: Vec<&str> = old.lines().collect();
    let new_lines: Vec<&str> = new.lines().collect();
    let rows = old_lines.len();
    let cols = new_lines.len();
    let mut lcs = vec![vec![0usize; cols + 1]; rows + 1];
    for i in (0..rows).rev() {
        for j in (0..cols).rev() {
            lcs[i][j] = if old_lines[i] == new_lines[j] {
                lcs[i + 1][j + 1] + 1
            } else {
                lcs[i + 1][j].max(lcs[i][j + 1])
            };
        }
    }
    let mut ops: Vec<(char, &str)> = Vec::new();
    let (mut i, mut j) = (0usize, 0usize);
    while i < rows && j < cols {
        if old_lines[i] == new_lines[j] {
            ops.push((' ', old_lines[i]));
            i += 1;
            j += 1;
        } else if lcs[i + 1][j] >= lcs[i][j + 1] {
            ops.push(('-', old_lines[i]));
            i += 1;
        } else {
            ops.push(('+', new_lines[j]));
            j += 1;
        }
    }
    while i < rows {
        ops.push(('-', old_lines[i]));
        i += 1;
    }
    while j < cols {
        ops.push(('+', new_lines[j]));
        j += 1;
    }

    const CONTEXT: usize = 3;
    let changed: Vec<usize> = ops
        .iter()
        .enumerate()
        .filter(|(_, (tag, _))| *tag != ' ')
        .map(|(index, _)| index)
        .collect();
    if changed.is_empty() {
        return String::new();
    }
    let mut keep = vec![false; ops.len()];
    for index in &changed {
        let start = index.saturating_sub(CONTEXT);
        let end = (index + CONTEXT).min(ops.len().saturating_sub(1));
        for slot in keep.iter_mut().take(end + 1).skip(start) {
            *slot = true;
        }
    }
    let mut out = String::from("--- current\n+++ after\n");
    let mut previous = None;
    for (index, (tag, line)) in ops.iter().enumerate() {
        if !keep[index] {
            continue;
        }
        if let Some(previous) = previous {
            if index > previous + 1 {
                out.push_str("...\n");
            }
        }
        out.push(*tag);
        out.push_str(line);
        out.push('\n');
        previous = Some(index);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn document() -> Json {
        serde_json::json!({
            "version": 1,
            "label": "HCL",
            "default_model": "gpt-6-sol",
            "reject_unknown_models": true,
            "routes": [
                {"name": "openai", "base_url": "https://vault.example.com:8443/proxy/openai/v1",
                 "path_prefix": "/v1/", "models_source": "catalog"},
                {"name": "anthropic", "base_url": "https://vault.example.com:8443/proxy/anthropic/v1",
                 "path_prefix": "/v1/", "models_source": "merge"}
            ],
            "models": [
                {"id": "gpt-6-sol", "route": "openai", "display_name": "GPT-6 Sol",
                 "api_mode": "chat_completions", "context_length": 272000,
                 "max_output_tokens": 64000,
                 "capabilities": {"vision": true, "tools": true, "reasoning": true},
                 "thinking": {"supported": ["none", "low", "medium", "high", "xhigh", "max"],
                              "default": "medium", "wire": "reasoning_effort"}},
                {"id": "gpt-6-mini", "route": "openai", "context_length": 128000,
                 "capabilities": {"vision": false, "tools": true, "reasoning": false}},
                {"id": "claude-opus-4.6", "route": "anthropic", "display_name": "Claude Opus 4.6",
                 "context_length": 200000,
                 "capabilities": {"vision": true, "tools": true, "reasoning": true},
                 "thinking": {"supported": ["none", "low", "medium", "high"],
                              "default": "high", "wire": "extra_body.reasoning"}}
            ]
        })
    }

    fn options(dir: &Path, dry_run: bool) -> Options {
        Options {
            target: dir.join("config.yaml"),
            vault_config: dir.join("client.toml"),
            binary: "/usr/local/bin/hcl".to_string(),
            ca_file: None,
            pin_thinking: false,
            dry_run,
        }
    }

    fn parse(text: &str) -> Value {
        serde_yaml::from_str(text).unwrap()
    }

    fn at<'a>(root: &'a Value, path: &[&str]) -> Option<&'a Value> {
        let mut current = root;
        for part in path {
            current = current.as_mapping()?.get(key(part))?;
        }
        Some(current)
    }

    const USER_CONFIG: &str = r#"# my hand-written notes
version: 12
model:
  provider: openrouter
  default: anthropic/claude-opus-4.6
agent:
  reasoning_effort: high
  personalities:
    mentor: "guide, don't lecture"
providers:
  openledger:
    base_url: https://api.openrouter.ai/api/v1
    key_env: OPENROUTER_API_KEY
    models:
      anthropic/claude-opus-4.6:
        context_length: 200000
ui:
  theme: dark
"#;

    #[test]
    fn generator_preserves_unknown_keys() {
        let dir = tempfile::tempdir().unwrap();
        let options = options(dir.path(), false);
        let built = plan(Some(USER_CONFIG), &document(), &options).unwrap();
        let root = parse(&built.text);

        // Unknown top-level block, foreign provider and their extra keys survive.
        assert_eq!(at(&root, &["ui", "theme"]).unwrap().as_str(), Some("dark"));
        assert_eq!(
            at(&root, &["providers", "openledger", "key_env"])
                .unwrap()
                .as_str(),
            Some("OPENROUTER_API_KEY")
        );
        assert_eq!(
            at(
                &root,
                &[
                    "providers",
                    "openledger",
                    "models",
                    "anthropic/claude-opus-4.6",
                    "context_length"
                ]
            )
            .unwrap()
            .as_u64(),
            Some(200_000)
        );
        assert_eq!(
            at(&root, &["agent", "personalities", "mentor"])
                .unwrap()
                .as_str(),
            Some("guide, don't lecture")
        );
        // The human's global level is not overwritten.
        assert_eq!(
            at(&root, &["agent", "reasoning_effort"]).unwrap().as_str(),
            Some("high")
        );
        // A foreign `model.provider` is left alone and reported instead.
        assert_eq!(
            at(&root, &["model", "provider"]).unwrap().as_str(),
            Some("openrouter")
        );
        assert!(built.skipped_default.is_some());
        assert!(!built.model_default_applied);
        // Our providers are there, marked.
        assert_eq!(
            at(&root, &["providers", "hcl-openai", GENERATED_MARKER])
                .unwrap()
                .as_str(),
            Some(GENERATED_MARKER_VALUE)
        );
        assert!(at(&root, &["providers", "hcl-anthropic"]).is_some());
    }

    #[test]
    fn generator_is_idempotent() {
        let dir = tempfile::tempdir().unwrap();
        let options = options(dir.path(), false);
        let first = plan(Some(USER_CONFIG), &document(), &options).unwrap();
        assert!(first.changed);
        let second = plan(Some(&first.text), &document(), &options).unwrap();
        assert!(
            !second.changed,
            "second run must be a no-op:\n{}",
            second.diff
        );
        assert_eq!(second.diff, "");
        assert_eq!(second.text, first.text, "the bytes must not drift");
        // A third run over a fresh file reaches the same bytes as the second.
        let third = plan(None, &document(), &options).unwrap();
        let fourth = plan(Some(&third.text), &document(), &options).unwrap();
        assert_eq!(fourth.text, third.text);
    }

    #[test]
    fn generator_dry_run_does_not_write() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("config.yaml");
        std::fs::write(&target, USER_CONFIG).unwrap();
        let before = std::fs::read(&target).unwrap();

        let options = options(dir.path(), true);
        let built = apply(&document(), &options).unwrap();
        assert!(built.changed);
        assert!(
            built.diff.contains("+")
                && built.diff.contains("hcl-openai")
                && built.diff.contains("key_cmd"),
            "diff should show the added provider:\n{}",
            built.diff
        );
        assert!(built.diff.starts_with("--- current\n+++ after\n"));
        assert_eq!(
            std::fs::read(&target).unwrap(),
            before,
            "--dry-run must not touch the file"
        );
        // The summary says it was not written even though the plan changed.
        let summary = built.to_json(&options);
        assert_eq!(summary["written"], false);
        assert_eq!(summary["changed"], true);
        assert!(summary["diff"].as_str().unwrap().contains("hcl-openai"));
        assert_eq!(summary["target"], target.display().to_string());
    }

    #[test]
    fn generator_prunes_stale_entries() {
        let dir = tempfile::tempdir().unwrap();
        let options = options(dir.path(), false);
        let first = plan(Some(USER_CONFIG), &document(), &options).unwrap();
        let root = parse(&first.text);
        assert!(at(&root, &["providers", "hcl-anthropic"]).is_some());

        // The administrator drops the anthropic route and the mini model.
        let mut shrunk = document();
        shrunk["routes"] = serde_json::json!([
            {"name": "openai", "base_url": "https://vault.example.com:8443/proxy/openai/v1",
             "path_prefix": "/v1/", "models_source": "catalog"}
        ]);
        shrunk["models"] = serde_json::json!([
            {"id": "gpt-6-sol", "route": "openai", "context_length": 272000,
             "capabilities": {"reasoning": true},
             "thinking": {"supported": ["low", "medium"], "default": "medium",
                          "wire": "reasoning_effort"}}
        ]);
        let second = plan(Some(&first.text), &shrunk, &options).unwrap();
        let root = parse(&second.text);
        assert!(
            at(&root, &["providers", "hcl-anthropic"]).is_none(),
            "a removed route must not leave its provider behind:\n{}",
            second.text
        );
        // The user's own selection is untouched by a shrink of our catalog.
        assert_eq!(
            at(&root, &["model", "provider"]).unwrap().as_str(),
            Some("openrouter")
        );
        // The user's own provider is still there, and no suffixed leftovers:
        // a single route means the plain `hcl` key.
        assert!(at(&root, &["providers", "openledger"]).is_some());
        assert!(
            at(&root, &["providers", "hcl-openai"]).is_none(),
            "the old suffixed key must be pruned: {}",
            second.text
        );
        assert!(
            at(&root, &["providers", "hcl", GENERATED_MARKER]).is_some(),
            "{}",
            second.text
        );

        // A fresh file starts with our provider selected. When the catalog drops
        // to a single route the key loses its suffix, and the selection follows
        // the rename instead of dangling at a provider that no longer exists.
        let fresh = plan(None, &document(), &options).unwrap();
        assert_eq!(
            at(&parse(&fresh.text), &["model", "provider"])
                .unwrap()
                .as_str(),
            Some("hcl-openai")
        );
        let renamed = plan(Some(&fresh.text), &shrunk, &options).unwrap();
        let root = parse(&renamed.text);
        assert!(
            at(&root, &["providers", "hcl"]).is_some(),
            "{}",
            renamed.text
        );
        assert!(at(&root, &["providers", "hcl-openai"]).is_none());
        assert_eq!(
            at(&root, &["model", "provider"]).unwrap().as_str(),
            Some("hcl")
        );
        let models = at(&root, &["providers", "hcl", "models"])
            .unwrap()
            .as_mapping()
            .unwrap();
        assert_eq!(models.len(), 1);
        assert!(models.contains_key(Value::String("gpt-6-sol".to_string())));
        let providers = at(&root, &["providers"]).unwrap().as_mapping().unwrap();
        assert_eq!(
            providers.len(),
            1,
            "no stale duplicates in a fresh file: {}",
            renamed.text
        );
        // And the rename is stable: a further run changes nothing.
        assert!(
            !plan(Some(&renamed.text), &shrunk, &options)
                .unwrap()
                .changed
        );
    }

    #[test]
    fn generator_maps_thinking_levels() {
        let dir = tempfile::tempdir().unwrap();
        let options = options(dir.path(), false);
        let mut document = document();
        // An unknown level must never reach the file, even if a server sent one.
        document["models"][0]["thinking"]["supported"] =
            serde_json::json!(["none", "low", "medium", "hgih", "high"]);
        let built = plan(None, &document, &options).unwrap();
        let root = parse(&built.text);

        let levels = at(
            &root,
            &[
                "providers",
                "hcl-openai",
                "models",
                "gpt-6-sol",
                "reasoning_levels",
            ],
        )
        .unwrap();
        let levels: Vec<&str> = levels
            .as_sequence()
            .unwrap()
            .iter()
            .filter_map(Value::as_str)
            .collect();
        assert_eq!(levels, vec!["none", "low", "medium", "high"]);
        assert!(!built.text.contains("hgih"), "unknown level leaked");
        assert_eq!(
            at(
                &root,
                &[
                    "providers",
                    "hcl-openai",
                    "models",
                    "gpt-6-sol",
                    "reasoning"
                ]
            )
            .unwrap()
            .as_bool(),
            Some(true)
        );
        // A model without thinking is marked as such, so the picker hides the step.
        assert_eq!(
            at(
                &root,
                &[
                    "providers",
                    "hcl-openai",
                    "models",
                    "gpt-6-mini",
                    "reasoning"
                ]
            )
            .unwrap()
            .as_bool(),
            Some(false)
        );
        // The catalog default seeds the global level once (fresh file).
        assert_eq!(
            at(&root, &["agent", "reasoning_effort"]).unwrap().as_str(),
            Some("medium")
        );
        assert!(built.reasoning_effort_seeded);
        // No per-model overrides by default: they would shadow `/reasoning`.
        assert!(at(&root, &["agent", "reasoning_overrides"]).is_none());

        // Opt-in: pinning writes only catalog defaults.
        let mut pinning = self::options(dir.path(), false);
        pinning.pin_thinking = true;
        let pinned = plan(None, &document, &pinning).unwrap();
        let root = parse(&pinned.text);
        let overrides = at(&root, &["agent", "reasoning_overrides"]).unwrap();
        assert_eq!(
            overrides
                .as_mapping()
                .unwrap()
                .get(Value::String("gpt-6-sol".to_string()))
                .unwrap()
                .as_str(),
            Some("medium")
        );
        assert_eq!(
            overrides
                .as_mapping()
                .unwrap()
                .get(Value::String("claude-opus-4.6".to_string()))
                .unwrap()
                .as_str(),
            Some("high")
        );
    }

    #[test]
    fn generator_writes_the_documented_key_cmd() {
        let dir = tempfile::tempdir().unwrap();
        let options = options(dir.path(), false);
        let built = plan(None, &document(), &options).unwrap();
        let root = parse(&built.text);
        assert_eq!(
            at(&root, &["providers", "hcl-openai", "key_cmd"])
                .unwrap()
                .as_str(),
            Some(
                format!(
                    "\"/usr/local/bin/hcl\" token --provider openai --ensure --config \"{}\"",
                    dir.path().join("client.toml").display()
                )
                .as_str()
            )
        );

        assert_eq!(
            at(&root, &["providers", "hcl-openai", "base_url"])
                .unwrap()
                .as_str(),
            Some("https://vault.example.com:8443/proxy/openai/v1")
        );
        // A fresh file gets the catalog default selected for the human.
        assert!(built.model_default_applied);
        assert_eq!(
            at(&root, &["model", "provider"]).unwrap().as_str(),
            Some("hcl-openai")
        );
        assert_eq!(
            at(&root, &["model", "default"]).unwrap().as_str(),
            Some("gpt-6-sol")
        );
    }

    /// Hermes runs `key_cmd` with `shell=True`: an unquoted Windows path with a
    /// space never starts. The default install lives in `C:\Program Files`.
    #[test]
    fn windows_key_cmd_paths_are_quoted() {
        let dir = tempfile::tempdir().unwrap();
        let mut options = options(dir.path(), false);
        options.binary = r"C:\Program Files\HCL\bin\hcl.exe".to_string();
        options.vault_config = PathBuf::from(r"C:\ProgramData\HCL\client.toml");
        options.ca_file = Some(PathBuf::from(r"C:\ProgramData\HCL\ca.pem"));
        let built = plan(None, &document(), &options).unwrap();
        let root = parse(&built.text);
        assert_eq!(
            at(&root, &["providers", "hcl-openai", "key_cmd"])
                .unwrap()
                .as_str(),
            Some(
                "\"C:\\Program Files\\HCL\\bin\\hcl.exe\" token --provider openai --ensure --config \"C:\\ProgramData\\HCL\\client.toml\""
            )
        );
        // A private CA must reach Hermes, or every turn dies in the TLS handshake.
        assert_eq!(
            at(&root, &["providers", "hcl-openai", "ssl_ca_cert"])
                .unwrap()
                .as_str(),
            Some(r"C:\ProgramData\HCL\ca.pem")
        );
    }
    #[test]
    fn generator_keeps_the_files_line_endings() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("config.yaml");
        let crlf = USER_CONFIG.replace('\n', "\r\n");
        std::fs::write(&target, &crlf).unwrap();
        let options = options(dir.path(), false);
        let built = apply(&document(), &options).unwrap();
        assert!(built.changed);
        let written = std::fs::read_to_string(&target).unwrap();
        assert!(written.contains("\r\n"), "Windows line endings are kept");
        assert!(!written.replace("\r\n", "").contains('\n'));
        assert!(line_ending(Some(&crlf)) == "\r\n");
        assert!(line_ending(Some("a: b\n")) == "\n");
        assert!(line_ending(None) == "\n");
    }

    #[test]
    fn qualified_duplicate_models_stay_distinguishable_in_hermes() {
        let dir = tempfile::tempdir().unwrap();
        let mut doc = document();
        doc["default_model"] = serde_json::json!("openai/gpt-6-sol");
        let models = doc["models"].as_array_mut().unwrap();
        models[0]["id"] = serde_json::json!("openai/gpt-6-sol");
        models[0]["model_id"] = serde_json::json!("gpt-6-sol");
        models[0]["qualified"] = serde_json::json!(true);
        let mut duplicate = models[0].clone();
        duplicate["id"] = serde_json::json!("anthropic/gpt-6-sol");
        duplicate["route"] = serde_json::json!("anthropic");
        duplicate["display_name"] = serde_json::json!("GPT-6 Sol (Anthropic)");
        models.push(duplicate);

        let built = plan(None, &doc, &options(dir.path(), false)).unwrap();
        let root = parse(&built.text);
        assert_eq!(
            at(
                &root,
                &[
                    "providers",
                    "hcl-openai",
                    "models",
                    "openai/gpt-6-sol",
                    "name"
                ]
            )
            .unwrap()
            .as_str(),
            Some("openai · GPT-6 Sol")
        );
        assert!(at(&root, &["providers", "hcl-openai", "models", "gpt-6-sol"]).is_none());
        assert_eq!(
            at(
                &root,
                &[
                    "providers",
                    "hcl-anthropic",
                    "models",
                    "anthropic/gpt-6-sol",
                    "name"
                ]
            )
            .unwrap()
            .as_str(),
            Some("anthropic · GPT-6 Sol (Anthropic)")
        );
        assert_eq!(
            at(&root, &["model", "provider"]).unwrap().as_str(),
            Some("hcl-openai")
        );
        assert_eq!(
            at(&root, &["model", "default"]).unwrap().as_str(),
            Some("openai/gpt-6-sol")
        );
    }

    #[test]
    fn raw_duplicate_ids_are_qualified_on_the_client_too() {
        let dir = tempfile::tempdir().unwrap();
        let mut doc = document();
        let mut duplicate = doc["models"][0].clone();
        duplicate["route"] = serde_json::json!("anthropic");
        doc["models"].as_array_mut().unwrap().push(duplicate);
        let built = plan(None, &doc, &options(dir.path(), false)).unwrap();
        let root = parse(&built.text);
        assert!(at(
            &root,
            &[
                "providers",
                "hcl-openai",
                "models",
                "openai/gpt-6-sol",
                "name"
            ]
        )
        .is_some());
        assert!(at(
            &root,
            &[
                "providers",
                "hcl-anthropic",
                "models",
                "anthropic/gpt-6-sol",
                "name"
            ]
        )
        .is_some());
    }

    #[test]
    fn generator_refuses_a_non_mapping_file() {
        let dir = tempfile::tempdir().unwrap();
        let options = options(dir.path(), false);
        let err = plan(Some("- just\n- a list\n"), &document(), &options).unwrap_err();
        assert!(matches!(err, Error::NotMapping { .. }), "{err}");
    }
}
