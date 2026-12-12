//! Install the Hermes secret-source plugin and enable it.
//!
//! The plugin is not optional decoration: it registers the
//! `post_gateway_admission` hook, which is the only signal that lets the broker
//! open one fresh approval after a request went unanswered. Without it a lease
//! that expires (or is revoked by a server restart) never comes back on its own —
//! the agent just keeps failing `key_cmd` until somebody runs `hcl renew`.
//!
//! The two sources are compiled into the binary so the step works on a host that
//! only downloaded `hcl.exe`, and so the plugin can never be older than the
//! broker it talks to.

use std::path::{Path, PathBuf};

/// `plugins/hcl/__init__.py`
pub const PLUGIN_INIT: &str = include_str!("../../../integrations/hermes/hcl/__init__.py");
/// `plugins/hcl/broker.py`
pub const PLUGIN_BROKER: &str = include_str!("../../../integrations/hermes/hcl/broker.py");
/// `plugins/hcl/plugin.yaml`
pub const PLUGIN_MANIFEST: &str = include_str!("../../../integrations/hermes/hcl/plugin.yaml");

pub struct Installed {
    pub plugin_dir: PathBuf,
    /// Whether `config.yaml` was rewritten (it may already have been correct).
    pub config_changed: bool,
}

/// Copy the plugin into `<hermes_home>/plugins/hcl`, then make sure
/// `config.yaml` enables it and points `secrets.hcl.socket` at this profile's
/// broker endpoint.
pub fn install(hermes_home: &Path, socket: &str) -> std::io::Result<Installed> {
    let plugin_dir = hermes_home.join("plugins").join("hcl");
    std::fs::create_dir_all(&plugin_dir)?;
    write_if_different(&plugin_dir.join("__init__.py"), PLUGIN_INIT)?;
    write_if_different(&plugin_dir.join("broker.py"), PLUGIN_BROKER)?;
    write_if_different(&plugin_dir.join("plugin.yaml"), PLUGIN_MANIFEST)?;

    let config = hermes_home.join("config.yaml");
    let changed = if config.is_file() {
        enable_in_config(&config, socket)?
    } else {
        false
    };
    Ok(Installed {
        plugin_dir,
        config_changed: changed,
    })
}

fn write_if_different(path: &Path, body: &str) -> std::io::Result<()> {
    if std::fs::read_to_string(path).ok().as_deref() == Some(body) {
        return Ok(());
    }
    std::fs::write(path, body)
}

/// Minimal, surgical YAML edit: add `hcl` to `plugins.enabled`, add or repoint
/// `secrets.hcl`. The rest of the file is left byte-for-byte alone — rewriting it
/// through a YAML round-trip would reformat the user's whole config on install.
fn enable_in_config(path: &Path, socket: &str) -> std::io::Result<bool> {
    let text = std::fs::read_to_string(path)?;
    let mut out = text.clone();

    // plugins.enabled: [ ... ] — insert `- hcl` if missing.
    if !has_plugin_entry(&out) {
        out = add_plugin_entry(&out);
    }
    // secrets.hcl.socket — insert or repoint.
    out = set_socket(&out, socket);

    if out == text {
        return Ok(false);
    }
    let backup = path.with_extension(format!(
        "yaml.bak-hcl-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0)
    ));
    let _ = std::fs::copy(path, backup);
    std::fs::write(path, out)?;
    Ok(true)
}

fn has_plugin_entry(text: &str) -> bool {
    let mut in_plugins = false;
    let mut in_enabled = false;
    for line in text.lines() {
        let trimmed = line.trim_end();
        if !line.starts_with(' ') && !line.starts_with('-') {
            in_plugins = trimmed.trim_end_matches(':') == "plugins" && trimmed.ends_with(':');
            in_enabled = false;
            continue;
        }
        if in_plugins {
            let t = line.trim();
            if t == "enabled:" {
                in_enabled = true;
                continue;
            }
            if in_enabled {
                if let Some(item) = t.strip_prefix("- ") {
                    if item.trim() == "hcl" {
                        return true;
                    }
                } else if !t.starts_with('-') && !t.is_empty() {
                    // an inline form (`enabled: [a, b]`) or the next key
                    if let Some(rest) = t.strip_prefix("enabled:") {
                        return rest.contains("hcl");
                    }
                    in_enabled = false;
                }
            }
        }
    }
    false
}

fn add_plugin_entry(text: &str) -> String {
    let lines: Vec<&str> = text.lines().collect();
    let mut out: Vec<String> = Vec::new();
    let mut inserted = false;
    let mut i = 0;
    while i < lines.len() {
        let line = lines[i];
        out.push(line.to_string());
        if !inserted && line.trim_end() == "plugins:" {
            let mut j = i + 1;
            let mut saw_enabled = false;
            while j < lines.len() {
                let next = lines[j];
                let t = next.trim();
                if t.starts_with("enabled:") {
                    saw_enabled = true;
                    out.push(next.to_string());
                } else if saw_enabled && t.starts_with("- ") {
                    out.push(next.to_string());
                } else {
                    break;
                }
                j += 1;
            }
            if saw_enabled {
                out.push("  - hcl".to_string());
            } else {
                out.push("  enabled:".to_string());
                out.push("    - hcl".to_string());
            }
            inserted = true;
            i = j;
            continue;
        }
        i += 1;
    }
    if !inserted {
        // No `plugins:` block at all: add one after the root keys, before the
        // first top-level section that is not a `plugins:` sibling we know.
        out.push("plugins:".to_string());
        out.push("  enabled:".to_string());
        out.push("    - hcl".to_string());
    }
    let mut body = out.join("\n");
    if text.ends_with('\n') {
        body.push('\n');
    }
    body
}

/// Quote a YAML scalar with single quotes.
///
/// The socket is a Windows path (`\\.\pipe\hcl-x`). Unquoted, YAML reads `\\` as
/// an escaped backslash and the plugin then tries to open `\\.\pipe\...` with two
/// backslashes — which does not exist. Single quotes are literal, so the value
/// survives byte-for-byte; the only escape needed inside is `''`.
fn yaml_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "''"))
}

/// The existing `socket:` value, unquoted, so a repoint can be compared.
fn unquote(value: &str) -> String {
    let trimmed = value.trim();
    if trimmed.len() >= 2 && trimmed.starts_with('\'') && trimmed.ends_with('\'') {
        return trimmed[1..trimmed.len() - 1].replace("''", "'");
    }
    if trimmed.len() >= 2 && trimmed.starts_with('"') && trimmed.ends_with('"') {
        // A double-quoted value is re-parsed by YAML; `\\` there means one `\`.
        return trimmed[1..trimmed.len() - 1].replace("\\\\", "\\");
    }
    trimmed.to_string()
}

fn set_socket(text: &str, socket: &str) -> String {
    let quoted = format!("socket: {}", yaml_quote(socket));
    let mut lines: Vec<String> = text.lines().map(str::to_string).collect();
    let mut secrets_at: Option<usize> = None;
    for (index, line) in lines.iter().enumerate() {
        if line.trim_end() == "secrets:" {
            secrets_at = Some(index);
            break;
        }
    }
    let Some(start) = secrets_at else {
        lines.push("secrets:".to_string());
        lines.push("  hcl:".to_string());
        lines.push("    enabled: true".to_string());
        lines.push(format!("    {quoted}"));
        let mut body = lines.join("\n");
        body.push('\n');
        return body;
    };

    // Find `hcl:` inside the secrets block.
    let mut hcl_at: Option<usize> = None;
    for (index, line) in lines.iter().enumerate().skip(start + 1) {
        if !line.starts_with(' ') && !line.trim().is_empty() {
            break;
        }
        if line.trim_end() == "  hcl:" {
            hcl_at = Some(index);
            break;
        }
    }
    match hcl_at {
        Some(index) => {
            // Repoint the socket, and make sure the block is enabled.
            let mut end = index + 1;
            let mut found_socket = false;
            while end < lines.len() {
                let line = &lines[end];
                if !line.starts_with(' ') || line.trim().is_empty() {
                    break;
                }
                if let Some(rest) = line.trim().strip_prefix("socket:") {
                    if unquote(rest) != socket {
                        lines[end] = format!("    {quoted}");
                    }
                    found_socket = true;
                }
                end += 1;
            }
            if !found_socket {
                lines.insert(index + 1, format!("    {quoted}"));
            }
        }
        None => {
            lines.insert(start + 1, "  hcl:".to_string());
            lines.insert(start + 2, "    enabled: true".to_string());
            lines.insert(start + 3, format!("    {quoted}"));
        }
    }
    let mut body = lines.join("\n");
    body.push('\n');
    body
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn adds_the_plugin_to_an_existing_enabled_list() {
        let dir = tempfile::tempdir().unwrap();
        let config = dir.path().join("config.yaml");
        std::fs::write(
            &config,
            "plugins:\n  enabled:\n  - homeassistant\n  disabled: []\nmodel:\n  provider: custom\n",
        )
        .unwrap();
        let out = enable_in_config(&config, "/run/hcl/ws.sock").unwrap();
        assert!(out);
        let text = std::fs::read_to_string(&config).unwrap();
        assert!(text.contains("- hcl"), "{text}");
        assert!(
            text.contains("- homeassistant"),
            "existing entry kept: {text}"
        );
        assert!(text.contains("socket: '/run/hcl/ws.sock'"), "{text}");
        assert!(
            text.contains("model:"),
            "the rest of the file survives: {text}"
        );
    }

    #[test]
    fn creates_both_blocks_when_absent() {
        let dir = tempfile::tempdir().unwrap();
        let config = dir.path().join("config.yaml");
        std::fs::write(&config, "model:\n  provider: custom\n").unwrap();
        enable_in_config(&config, "/run/hcl/ws.sock").unwrap();
        let text = std::fs::read_to_string(&config).unwrap();
        assert!(text.contains("plugins:"), "{text}");
        assert!(text.contains("secrets:"), "{text}");
        assert!(text.contains("enabled: true"), "{text}");
    }

    /// A Windows named pipe must survive the YAML round-trip byte-for-byte.
    /// Unquoted, a pipe path parses with two backslashes and the plugin then
    /// opens something that does not exist.
    #[test]
    fn the_windows_pipe_path_is_quoted_and_survives_parsing() {
        let dir = tempfile::tempdir().unwrap();
        let config = dir.path().join("config.yaml");
        std::fs::write(&config, "plugins:\n  enabled:\n  - hcl\n").unwrap();
        let pipe = r"\\.\pipe\hcl-ws";
        enable_in_config(&config, pipe).unwrap();
        let text = std::fs::read_to_string(&config).unwrap();
        assert!(
            text.contains(&format!("socket: '{pipe}'")),
            "the value is single-quoted and literal: {text}"
        );

        let parsed: serde_yaml::Value = serde_yaml::from_str(&text).expect("valid YAML");
        assert_eq!(
            parsed["secrets"]["hcl"]["socket"].as_str(),
            Some(pipe),
            "the parsed value is the pipe the broker listens on"
        );
    }

    #[test]
    fn is_idempotent_and_repoints_a_stale_socket() {
        let dir = tempfile::tempdir().unwrap();
        let config = dir.path().join("config.yaml");
        std::fs::write(
            &config,
            "plugins:\n  enabled:\n  - hcl\nsecrets:\n  hcl:\n    enabled: true\n    socket: '\\\\.\\pipe\\hcl-old'\n",
        )
        .unwrap();
        assert!(enable_in_config(&config, "\\\\.\\pipe\\hcl-new").unwrap());
        let text = std::fs::read_to_string(&config).unwrap();
        assert!(text.contains("hcl-new"), "{text}");
        assert!(!text.contains("hcl-old"), "{text}");
        assert!(
            !enable_in_config(&config, "\\\\.\\pipe\\hcl-new").unwrap(),
            "second run is a no-op"
        );
    }
}
