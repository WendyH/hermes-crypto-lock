//! Optional `model` check on the proxy path.
//!
//! A route whose client declares a `model_catalog` with
//! `reject_unknown_models: true` gets its JSON request bodies inspected: the
//! top-level `model` is compared with the catalog, and `upstream_model` replaces
//! it when the catalog asks for a different upstream id. Everything else in the
//! body is forwarded byte for byte.
//!
//! Fail-open is the rule. A body larger than `max_inspect_bytes`, a
//! non-JSON content type, a streaming or unparsable body, or a body without a
//! `model` field is forwarded untouched and counted, never refused: validation
//! must not become a new way for a legitimate request to fail.

use std::ops::Range;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use axum::body::Body;
use axum::http::{header, HeaderMap, Method};
use bytes::Bytes;
use futures_util::{stream, Stream, StreamExt};
use hcl_config::{CatalogModel, ClientProfile};
use hcl_core::ids::ClientId;
use http_body_util::BodyExt;
use tracing::{info, warn};

use crate::error::{ApiError, RequestContext};
use crate::state::AppState;

/// The models of one route, when the catalog governs it for this lease.
pub struct CatalogView<'a> {
    models: Vec<&'a CatalogModel>,
    max_inspect_bytes: usize,
    route: &'a str,
}

impl<'a> CatalogView<'a> {
    /// `None` keeps today's blind behaviour: no catalog, the flag off, the
    /// catalog says nothing about this route, or inspection disabled by
    /// `max_inspect_bytes: 0`.
    pub fn for_route(profile: &'a ClientProfile, route: &'a str) -> Option<Self> {
        let catalog = profile.model_catalog.as_ref()?;
        if !catalog.reject_unknown_models || catalog.max_inspect_bytes == 0 {
            return None;
        }
        let models: Vec<&CatalogModel> = catalog.models_for_route(route).collect();
        if models.is_empty() {
            return None;
        }
        Some(Self {
            models,
            max_inspect_bytes: usize::try_from(catalog.max_inspect_bytes).unwrap_or(usize::MAX),
            route,
        })
    }

    fn lookup(&self, id: &str) -> Option<&CatalogModel> {
        // Clients receive `<route>/<id>` for models whose bare id exists on
        // several routes; accept that form on this route and still accept the
        // bare id for older configs. A prefix naming another route is rejected.
        if let Some(bare) = id
            .strip_prefix(self.route)
            .and_then(|rest| rest.strip_prefix('/'))
        {
            if let Some(model) = self.models.iter().copied().find(|model| model.id == bare) {
                return Some(model);
            }
        }
        self.models.iter().copied().find(|model| model.id == id)
    }
}

fn is_json(content_type: Option<&str>) -> bool {
    let Some(value) = content_type else {
        return false;
    };
    let essence = value
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    essence == "application/json" || essence.ends_with("+json")
}

fn has_body(method: &Method) -> bool {
    matches!(*method, Method::POST | Method::PUT | Method::PATCH)
}

/// Request body prepared for the upstream call.
///
/// A buffered body keeps a copy of its bytes so a transport failure (for
/// example an HTTP/2 `RST_STREAM` from an idle pooled connection) can be replayed
/// once against a fresh connection. A streamed body cannot be replayed: it must
/// be tried exactly once.
///
/// `mode`, `bytes` and `declared` are diagnostic only: they let the proxy log
/// how large the request was and whether it was buffered when an upstream send
/// failed (or when response headers finally arrived).
pub struct UpstreamBody {
    body: Option<reqwest::Body>,
    replay: Option<Bytes>,
    mode: BodyMode,
    bytes: Arc<AtomicU64>,
    declared: Option<u64>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum BodyMode {
    Buffered,
    Streamed,
}

impl BodyMode {
    fn as_str(self) -> &'static str {
        match self {
            Self::Buffered => "buffered",
            Self::Streamed => "streamed",
        }
    }
}

fn declared_length(headers: &HeaderMap) -> Option<u64> {
    headers
        .get(header::CONTENT_LENGTH)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse::<u64>().ok())
}

/// Wraps an incoming body stream so the proxy can report how many bytes have
/// been read from the client at any point (a streamed upload that fails in the
/// middle shows a partial count, a buffered body shows its full length).
fn counted_stream(
    body: Body,
    counter: Arc<AtomicU64>,
) -> impl Stream<Item = Result<Bytes, axum::Error>> + Send + 'static {
    body.into_data_stream().map(move |item| {
        if let Ok(chunk) = &item {
            counter.fetch_add(chunk.len() as u64, Ordering::Relaxed);
        }
        item
    })
}

fn streamed_body(body: Body, declared: Option<u64>) -> UpstreamBody {
    let counter = Arc::new(AtomicU64::new(0));
    let stream = counted_stream(body, counter.clone());
    UpstreamBody::streamed(reqwest::Body::wrap_stream(stream), counter, declared)
}

impl UpstreamBody {
    fn streamed(body: reqwest::Body, bytes: Arc<AtomicU64>, declared: Option<u64>) -> Self {
        Self {
            body: Some(body),
            replay: None,
            mode: BodyMode::Streamed,
            bytes,
            declared,
        }
    }

    fn buffered(bytes: Bytes, declared: Option<u64>) -> Self {
        let counter = Arc::new(AtomicU64::new(bytes.len() as u64));
        Self {
            body: Some(reqwest::Body::from(bytes.clone())),
            replay: Some(bytes),
            mode: BodyMode::Buffered,
            bytes: counter,
            declared,
        }
    }

    /// `"buffered"` or `"streamed"` for log fields.
    pub fn mode(&self) -> &'static str {
        self.mode.as_str()
    }

    /// Body bytes consumed so far (full length for a buffered body, partial for
    /// a streamed body whose upload was interrupted).
    pub fn bytes_read(&self) -> u64 {
        self.bytes.load(Ordering::Relaxed)
    }

    /// Incoming `Content-Length`, when the client declared one.
    pub fn declared_len(&self) -> Option<u64> {
        self.declared
    }

    /// The body for the next attempt, or `None` when the single attempt was
    /// already consumed (a streamed body) or no body was prepared.
    pub fn next_attempt(&mut self) -> Option<reqwest::Body> {
        match self.body.take() {
            Some(body) => Some(body),
            None => self
                .replay
                .as_ref()
                .map(|bytes| reqwest::Body::from(bytes.clone())),
        }
    }

    /// Whether a failed send may be retried with the same bytes.
    pub fn can_retry(&self) -> bool {
        self.replay.is_some()
    }
}

/// Builds the body to send upstream, inspecting `model` when the catalog
/// governs this route. Returns 400 `model_not_in_catalog` only for a body that
/// fit the budget, parsed as JSON and named an unknown model.
#[allow(clippy::too_many_arguments)]
pub async fn body_for_upstream(
    state: &AppState,
    ctx: &RequestContext,
    client_id: &ClientId,
    route_name: &str,
    method: &Method,
    headers: &HeaderMap,
    body: Body,
    view: Option<CatalogView<'_>>,
) -> Result<UpstreamBody, ApiError> {
    let declared = declared_length(headers);
    let Some(view) = view else {
        return Ok(streamed_body(body, declared));
    };
    if !has_body(method) {
        state.metrics.inspect_skipped("method");
        return Ok(streamed_body(body, declared));
    }
    let content_type = headers
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok());
    if !is_json(content_type) {
        state.metrics.inspect_skipped("content_type");
        return Ok(streamed_body(body, declared));
    }
    if let Some(declared_len) = declared {
        if declared_len > view.max_inspect_bytes as u64 {
            // Known size, over budget: never read it, never buffer it.
            state.metrics.inspect_skipped("oversized");
            return Ok(streamed_body(body, declared));
        }
    }

    // Read at most `max_inspect_bytes`; a body that grows past it is forwarded
    // as the already-read prefix plus the rest of the stream.
    let mut body = body;
    let mut buffer: Vec<u8> = Vec::new();
    let mut overflowed = false;
    while let Some(frame) = body.frame().await {
        let frame = frame.map_err(|err| {
            warn!(error = %err, client_id = %client_id, route = %route_name, "request body read failed");
            ApiError::invalid_request(ctx, "request body could not be read")
        })?;
        let Ok(data) = frame.into_data() else {
            continue; // trailers carry nothing we need
        };
        buffer.extend_from_slice(&data);
        if buffer.len() > view.max_inspect_bytes {
            overflowed = true;
            break;
        }
    }
    if overflowed {
        // Fail-open: the request is legitimate, we just cannot judge it.
        state.metrics.inspect_skipped("oversized");
        let prefix = Bytes::from(buffer);
        let counter = Arc::new(AtomicU64::new(prefix.len() as u64));
        let head = stream::once(async move { Ok::<Bytes, axum::Error>(prefix) });
        let tail = counted_stream(body, counter.clone());
        return Ok(UpstreamBody::streamed(
            reqwest::Body::wrap_stream(head.chain(tail)),
            counter,
            declared,
        ));
    }

    let parsed: serde_json::Value = match serde_json::from_slice(&buffer) {
        Ok(value) => value,
        Err(_) => {
            state.metrics.inspect_skipped("not_json");
            return Ok(UpstreamBody::buffered(Bytes::from(buffer), declared));
        }
    };
    let Some(requested) = parsed.get("model").and_then(serde_json::Value::as_str) else {
        state.metrics.inspect_skipped("no_model");
        return Ok(UpstreamBody::buffered(Bytes::from(buffer), declared));
    };
    let Some(model) = view.lookup(requested) else {
        state.metrics.model_not_in_catalog();
        info!(
            client_id = %client_id,
            route = %route_name,
            model = %requested,
            "request rejected: model is not in the client catalog"
        );
        return Err(ApiError::model_not_in_catalog(ctx, requested));
    };
    let upstream_id = model.upstream_id();
    if upstream_id == requested {
        return Ok(UpstreamBody::buffered(Bytes::from(buffer), declared));
    }

    // Only the `model` value changes; every other byte stays as the client sent
    // it, so signatures, ordering and formatting survive.
    let Some(span) = top_level_model_value_span(&buffer) else {
        // The scanner refused a shape serde_json accepted (escaped key, unusual
        // nesting). Fail-open: forward the original body unchanged.
        state.metrics.inspect_skipped("not_json");
        return Ok(UpstreamBody::buffered(Bytes::from(buffer), declared));
    };
    let encoded = serde_json::to_vec(upstream_id).unwrap_or_default();
    let mut rewritten = Vec::with_capacity(buffer.len() + encoded.len());
    rewritten.extend_from_slice(&buffer[..span.start]);
    rewritten.extend_from_slice(&encoded);
    rewritten.extend_from_slice(&buffer[span.end..]);
    state.metrics.model_rewritten();
    info!(
        client_id = %client_id,
        route = %route_name,
        model = %requested,
        upstream_model = %upstream_id,
        "request model mapped to the catalog's upstream id"
    );
    Ok(UpstreamBody::buffered(Bytes::from(rewritten), declared))
}

// ---------------------------------------------------------------------------
// Byte-level `model` rewrite
// ---------------------------------------------------------------------------

fn skip_ws(bytes: &[u8], mut index: usize) -> usize {
    while index < bytes.len() && matches!(bytes[index], b' ' | b'\t' | b'\n' | b'\r') {
        index += 1;
    }
    index
}

/// Parses a string token starting at `index` (which must be `"`). Returns the
/// index just past the closing quote and the unescaped value, or `None` for
/// escapes we refuse to decode (the caller then fails open).
fn parse_string(bytes: &[u8], index: usize) -> Option<(usize, String)> {
    if bytes.get(index) != Some(&b'"') {
        return None;
    }
    let mut value = Vec::new();
    let mut cursor = index + 1;
    while cursor < bytes.len() {
        match bytes[cursor] {
            b'"' => return Some((cursor + 1, String::from_utf8(value).ok()?)),
            b'\\' => {
                let escaped = *bytes.get(cursor + 1)?;
                let decoded = match escaped {
                    b'"' => '"',
                    b'\\' => '\\',
                    b'/' => '/',
                    b'b' => '\u{8}',
                    b'f' => '\u{c}',
                    b'n' => '\n',
                    b'r' => '\r',
                    b't' => '\t',
                    _ => return None, // \uXXXX etc.: not worth decoding here
                };
                let mut encoded = [0u8; 4];
                value.extend_from_slice(decoded.encode_utf8(&mut encoded).as_bytes());
                cursor += 2;
            }
            other => {
                value.push(other);
                cursor += 1;
            }
        }
    }
    None
}

/// Returns the index just past the value starting at `index`.
fn skip_value(bytes: &[u8], index: usize) -> Option<usize> {
    match *bytes.get(index)? {
        b'"' => parse_string(bytes, index).map(|(end, _)| end),
        b'{' => {
            let mut cursor = skip_ws(bytes, index + 1);
            if bytes.get(cursor) == Some(&b'}') {
                return Some(cursor + 1);
            }
            loop {
                let (after_key, _) = parse_string(bytes, cursor)?;
                cursor = skip_ws(bytes, after_key);
                if bytes.get(cursor) != Some(&b':') {
                    return None;
                }
                cursor = skip_ws(bytes, cursor + 1);
                cursor = skip_ws(bytes, skip_value(bytes, cursor)?);
                match *bytes.get(cursor)? {
                    b',' => cursor = skip_ws(bytes, cursor + 1),
                    b'}' => return Some(cursor + 1),
                    _ => return None,
                }
            }
        }
        b'[' => {
            let mut cursor = skip_ws(bytes, index + 1);
            if bytes.get(cursor) == Some(&b']') {
                return Some(cursor + 1);
            }
            loop {
                cursor = skip_ws(bytes, skip_value(bytes, cursor)?);
                match *bytes.get(cursor)? {
                    b',' => cursor = skip_ws(bytes, cursor + 1),
                    b']' => return Some(cursor + 1),
                    _ => return None,
                }
            }
        }
        _ => {
            // Number, true, false, null: consume until a structural byte.
            let mut cursor = index;
            while cursor < bytes.len()
                && !matches!(
                    bytes[cursor],
                    b',' | b'}' | b']' | b' ' | b'\t' | b'\n' | b'\r'
                )
            {
                cursor += 1;
            }
            (cursor > index).then_some(cursor)
        }
    }
}

/// Byte range of the top-level `model` string value, quotes included.
fn top_level_model_value_span(bytes: &[u8]) -> Option<Range<usize>> {
    let mut cursor = skip_ws(bytes, 0);
    if bytes.get(cursor) != Some(&b'{') {
        return None;
    }
    cursor = skip_ws(bytes, cursor + 1);
    loop {
        if bytes.get(cursor) == Some(&b'}') {
            return None;
        }
        let (after_key, key) = parse_string(bytes, cursor)?;
        cursor = skip_ws(bytes, after_key);
        if bytes.get(cursor) != Some(&b':') {
            return None;
        }
        let start = skip_ws(bytes, cursor + 1);
        let end = skip_value(bytes, start)?;
        if key == "model" {
            return (bytes.get(start) == Some(&b'"')).then_some(start..end);
        }
        cursor = skip_ws(bytes, end);
        match *bytes.get(cursor)? {
            b',' => cursor = skip_ws(bytes, cursor + 1),
            b'}' => return None,
            _ => return None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn span(body: &str) -> Option<String> {
        let range = top_level_model_value_span(body.as_bytes())?;
        Some(body[range].to_string())
    }

    #[test]
    fn finds_the_top_level_model_value() {
        assert_eq!(
            span(r#"{"model":"gpt-6-sol","messages":[]}"#).as_deref(),
            Some(r#""gpt-6-sol""#)
        );
        // Nested `model` fields are ignored; whitespace and escapes survive.
        assert_eq!(
            span(
                "{\n  \"tools\": [{\"model\": \"nested\"}],\n  \"model\": \"a\\\"b\",\n  \"x\": 1\n}"
            )
            .as_deref(),
            Some(r#""a\"b""#)
        );
        assert_eq!(span(r#"{"model":42}"#), None);
        assert_eq!(span(r#"{"messages":[]}"#), None);
        assert_eq!(span("[]"), None);
        assert_eq!(span("not json"), None);
    }

    #[test]
    fn a_rewrite_touches_only_the_model_bytes() {
        let body = br#"{"model":"catalogue-id","messages":[{"role":"user","content":"hi"}]}"#;
        let range = top_level_model_value_span(body).unwrap();
        let encoded = serde_json::to_vec("upstream-id").unwrap();
        let mut rewritten = Vec::new();
        rewritten.extend_from_slice(&body[..range.start]);
        rewritten.extend_from_slice(&encoded);
        rewritten.extend_from_slice(&body[range.end..]);
        assert_eq!(
            String::from_utf8(rewritten).unwrap(),
            r#"{"model":"upstream-id","messages":[{"role":"user","content":"hi"}]}"#
        );
    }

    #[test]
    fn content_type_detection_is_strict() {
        assert!(is_json(Some("application/json")));
        assert!(is_json(Some("application/json; charset=utf-8")));
        assert!(is_json(Some("application/vnd.api+json")));
        assert!(!is_json(Some("multipart/form-data; boundary=x")));
        assert!(!is_json(Some("text/plain")));
        assert!(!is_json(None));
    }

    #[test]
    fn only_methods_with_a_body_are_inspected() {
        assert!(has_body(&Method::POST));
        assert!(has_body(&Method::PUT));
        assert!(has_body(&Method::PATCH));
        assert!(!has_body(&Method::GET));
        assert!(!has_body(&Method::DELETE));
    }

    #[test]
    fn a_buffered_body_can_be_replayed_but_a_streamed_one_cannot() {
        let mut buffered =
            UpstreamBody::buffered(Bytes::from_static(br#"{"model":"x"}"#), Some(13));
        assert!(buffered.can_retry());
        assert_eq!(buffered.mode(), "buffered");
        assert_eq!(buffered.bytes_read(), 13);
        assert_eq!(buffered.declared_len(), Some(13));
        assert!(buffered.next_attempt().is_some(), "first attempt");
        assert!(buffered.next_attempt().is_some(), "retry attempt");

        let mut streamed = UpstreamBody::streamed(
            reqwest::Body::from("stream"),
            Arc::new(AtomicU64::new(6)),
            Some(100),
        );
        assert!(!streamed.can_retry());
        assert_eq!(streamed.mode(), "streamed");
        assert_eq!(streamed.bytes_read(), 6);
        assert_eq!(streamed.declared_len(), Some(100));
        assert!(streamed.next_attempt().is_some(), "first attempt");
        assert!(streamed.next_attempt().is_none(), "no second attempt");
    }

    fn profile(catalog: Option<hcl_config::ModelCatalog>) -> ClientProfile {
        ClientProfile {
            client_id: ClientId::parse("hermes-win-prod-01").unwrap(),
            description: None,
            auth_token_hash: "blake3$00".to_string(),
            vault_file_path: std::path::PathBuf::from("v.vault"),
            telegram: hcl_config::TelegramRouting::Shared {
                chat_id: -1,
                message_thread_id: None,
            },
            approver_ids: vec![1],
            allowed_cidrs: Vec::new(),
            max_pending_sessions: 1,
            session_ttl_seconds: 60,
            lease_ttl_seconds: 600,
            renewal: hcl_config::RenewalMode::OnActivity,
            chain_ttl_seconds: 604_800,
            renewal_notice_seconds: 86_400,
            approval_reminder_seconds: 600,
            bind_lease_to_peer_ip: true,
            proxy_routes: Default::default(),
            model_catalog: catalog,
            enabled: true,
        }
    }

    fn catalog(reject: bool, max_inspect_bytes: u64) -> hcl_config::ModelCatalog {
        hcl_config::ModelCatalog {
            label: None,
            default_model: None,
            reject_unknown_models: reject,
            max_inspect_bytes,
            models: vec![
                CatalogModel {
                    id: "known".to_string(),
                    route: "openai".to_string(),
                    upstream_model: None,
                    display_name: None,
                    api_mode: None,
                    context_length: 1,
                    max_output_tokens: None,
                    capabilities: Default::default(),
                    thinking: None,
                },
                CatalogModel {
                    id: "other-route".to_string(),
                    route: "anthropic".to_string(),
                    upstream_model: None,
                    display_name: None,
                    api_mode: None,
                    context_length: 1,
                    max_output_tokens: None,
                    capabilities: Default::default(),
                    thinking: None,
                },
            ],
        }
    }

    #[test]
    fn a_catalog_governs_only_its_own_route() {
        let profile = profile(Some(catalog(true, 1024)));
        let view = CatalogView::for_route(&profile, "openai").expect("route has a model");
        assert!(view.lookup("known").is_some());
        assert!(
            view.lookup("other-route").is_none(),
            "a model of another route must not validate here"
        );
        assert!(CatalogView::for_route(&profile, "missing").is_none());
    }

    #[test]
    fn a_qualified_id_resolves_only_on_its_own_route() {
        let mut catalog = catalog(true, 1024);
        let mut duplicate = catalog.models[0].clone();
        duplicate.route = "anthropic".to_string();
        catalog.models.push(duplicate);
        let profile = profile(Some(catalog));
        let openai = CatalogView::for_route(&profile, "openai").expect("route has models");
        assert!(openai.lookup("known").is_some());
        assert!(openai.lookup("openai/known").is_some());
        assert!(
            openai.lookup("anthropic/known").is_none(),
            "another route's qualified id must not validate here"
        );
        let anthropic = CatalogView::for_route(&profile, "anthropic").expect("route has models");
        assert!(anthropic.lookup("anthropic/known").is_some());
        assert!(anthropic.lookup("openai/known").is_none());
    }

    #[test]
    fn inspection_is_off_without_a_catalog_or_the_flag() {
        assert!(CatalogView::for_route(&profile(None), "openai").is_none());
        assert!(CatalogView::for_route(&profile(Some(catalog(false, 1024))), "openai").is_none());
        assert!(
            CatalogView::for_route(&profile(Some(catalog(true, 0))), "openai").is_none(),
            "max_inspect_bytes: 0 disables inspection"
        );
    }
}
