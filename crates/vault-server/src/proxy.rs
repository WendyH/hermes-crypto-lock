//! Secretless Egress Proxy.
//!
//! The client never sees an upstream API key: it holds a lease token, and this
//! route injects the real secret from the lease into the outbound request. The
//! response is streamed back chunk by chunk so SSE keeps working, and the
//! stream stops as soon as the owner revokes the lease in Telegram.

use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use axum::extract::{Path, Request, State};
use axum::http::{header, HeaderMap, HeaderName, HeaderValue};
use axum::response::Response;
use axum::routing::any;
use axum::Router;
use chrono::Utc;
use futures_util::StreamExt;
use hcl_config::ModelsSource;
use hcl_core::token::hash_lease_token;
use secrecy::ExposeSecret;
use tracing::{error, info, warn};

use crate::error::{ApiError, RequestContext};
use crate::lease::{LeaseCheck, LeaseRecord};
use crate::state::AppState;

const REVOKE_POLL_INTERVAL: Duration = Duration::from_millis(250);
const HOP_BY_HOP: &[&str] = &[
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
];

pub fn router(state: Arc<AppState>) -> Router {
    Router::new()
        .route("/proxy/{route}/{*path}", any(proxy_request))
        .with_state(state)
}

async fn proxy_request(
    State(state): State<Arc<AppState>>,
    ctx: RequestContext,
    path: Result<Path<(String, String)>, axum::extract::rejection::PathRejection>,
    request: Request,
) -> Result<Response, ApiError> {
    let Path((route_name, raw_path)) =
        path.map_err(|_| ApiError::invalid_request(&ctx, "malformed proxy path"))?;

    let (parts, body) = request.into_parts();
    let lease_token = lease_token(&parts.headers)
        .ok_or_else(|| ApiError::lease_expired(&ctx))?
        .to_string();
    let token_hash = hash_lease_token(&lease_token);
    let lease = state
        .leases
        .get(&token_hash)
        .ok_or_else(|| ApiError::lease_expired(&ctx))?;

    let peer_ip = peer_ip(&parts).ok_or_else(|| ApiError::internal(&ctx))?;
    match lease.check(Utc::now(), peer_ip) {
        LeaseCheck::Active => {}
        LeaseCheck::ExpiredOrRevoked => return Err(ApiError::lease_expired(&ctx)),
        LeaseCheck::IpMismatch => {
            warn!(client_id = %lease.client_id, "proxy lease used from the wrong address");
            return Err(ApiError::lease_ip_mismatch(&ctx));
        }
    }

    let entry =
        state.registry.load().get(&lease.client_id).ok_or_else(|| {
            ApiError::client_disabled(&ctx, "client profile is no longer configured")
        })?;
    if !entry.config.enabled {
        return Err(ApiError::client_disabled(
            &ctx,
            "client profile is disabled",
        ));
    }
    let route = entry
        .config
        .proxy_routes
        .get(&route_name)
        .ok_or_else(|| ApiError::route_not_allowed(&ctx))?;
    if !route
        .allowed_methods
        .iter()
        .any(|allowed| allowed.eq_ignore_ascii_case(parts.method.as_str()))
    {
        return Err(ApiError::route_not_allowed(&ctx));
    }

    let normalized_path = normalize_path(&raw_path, &ctx)?;
    if !path_matches_prefix(&normalized_path, &route.path_prefix) {
        return Err(ApiError::route_not_allowed(&ctx));
    }

    state
        .limiters
        .proxy_per_lease
        .check(&hcl_core::base64url::encode(&lease.token_hash))
        .map_err(|retry| ApiError::rate_limited(&ctx, retry))?;

    // Model discovery: when the route declares a catalog source, the answer is
    // built locally instead of reaching the upstream. `upstream` (the default)
    // keeps the pass-through behaviour byte for byte.
    if parts.method == axum::http::Method::GET
        && route.models_source != ModelsSource::Upstream
        && normalized_path == crate::catalog::models_path(route)
    {
        return Ok(crate::catalog::route_models(&state, &lease, &entry, &route_name, route).await);
    }

    let mut url = route
        .upstream_url
        .join(normalized_path.trim_start_matches('/'))
        .map_err(|err| {
            error!(?err, route = %route_name, "upstream URL join failed");
            ApiError::internal(&ctx)
        })?;
    if !url
        .path()
        .starts_with(route.upstream_url.path().trim_end_matches('/'))
    {
        // `Url::join` replaces the last path segment when the base has no
        // trailing slash: `https://api.example/provider` + `v1/chat` becomes
        // `https://api.example/v1/chat`, silently dropping `/provider`. Reject the
        // route instead of sending the request somewhere else; config validation
        // flags the same shape at load time.
        error!(
            route = %route_name,
            upstream = %route.upstream_url,
            joined = %url,
            "upstream_url needs a trailing slash; the last path segment would be lost"
        );
        return Err(ApiError::internal(&ctx));
    }
    if let Some(query) = parts.uri.query() {
        url.set_query(Some(query));
    }

    let secret = lease.proxy_secrets.get(&route.secret_key).ok_or_else(|| {
        error!(
            client_id = %lease.client_id,
            route = %route_name,
            "lease is missing the route secret; configuration changed after the lease was issued"
        );
        ApiError::internal(&ctx)
    })?;
    let injected = HeaderValue::from_str(
        &route
            .inject_format
            .replace("{secret}", secret.expose_secret()),
    )
    .map_err(|err| {
        error!(?err, route = %route_name, "inject_format produced an invalid header value");
        ApiError::internal(&ctx)
    })?;

    let upstream_headers = outbound_headers(&parts.headers, &route.inject_header, injected, &ctx)?;
    // When the catalog governs this route, the top-level `model` is checked
    // against it (and mapped to `upstream_model` when they differ). Every other
    // body is forwarded untouched; a body over the budget is fail-open.
    let catalog_view = crate::inspect::CatalogView::for_route(&entry.config, &route_name);
    let upstream_body = crate::inspect::body_for_upstream(
        &state,
        &ctx,
        &lease.client_id,
        &route_name,
        &parts.method,
        &parts.headers,
        body,
        catalog_view,
    )
    .await?;

    let upstream_request = state
        .upstream_client
        .request(parts.method.clone(), url.clone())
        .headers(upstream_headers)
        .body(upstream_body);

    let upstream = upstream_request.send().await.map_err(|err| {
        warn!(
            ?err,
            client_id = %lease.client_id,
            route = %route_name,
            %url,
            "upstream request failed"
        );
        ApiError::upstream_unavailable(&ctx)
    });

    let upstream = match upstream {
        Ok(response) => response,
        Err(err) => return Err(err),
    };
    info!(
        client_id = %lease.client_id,
        route = %route_name,
        method = %parts.method,
        status = upstream.status().as_u16(),
        "proxy request"
    );

    let status = upstream.status();
    let forwarded: Vec<(HeaderName, HeaderValue)> = upstream
        .headers()
        .iter()
        .filter(|(name, _)| {
            !is_hop_by_hop(name)
                && **name != header::CONTENT_LENGTH
                && **name != header::TRANSFER_ENCODING
        })
        .map(|(name, value)| (name.clone(), value.clone()))
        .collect();
    let mut response = Response::new(Body::from_stream(guarded_stream(
        upstream.bytes_stream(),
        lease.clone(),
    )));
    *response.status_mut() = status;
    for (name, value) in forwarded {
        response.headers_mut().append(name, value);
    }
    Ok(response)
}

pub(crate) fn lease_token(headers: &HeaderMap) -> Option<String> {
    if let Some(value) = headers.get("x-hcl-lease-token") {
        return value.to_str().ok().map(ToOwned::to_owned);
    }
    let value = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    let (scheme, token) = value.split_once(' ')?;
    if scheme.eq_ignore_ascii_case("bearer") && !token.is_empty() {
        Some(token.to_string())
    } else {
        None
    }
}

fn normalize_path(raw: &str, ctx: &RequestContext) -> Result<String, ApiError> {
    let trimmed = raw.trim_start_matches('/');
    if trimmed.is_empty()
        || trimmed.contains('\\')
        || trimmed
            .split('/')
            .any(|segment| segment == ".." || segment == ".")
    {
        return Err(ApiError::route_not_allowed(ctx));
    }
    Ok(format!("/{trimmed}"))
}

/// `path_prefix` is a prefix of the **upstream** path, while the client's own
/// base URL carries the same prefix (`https://h/proxy/<route>/v1` → request path
/// `/v1/chat/completions`). A literal `starts_with` therefore rejects every
/// documented client: with `path_prefix: "/v1/"` the path is `/v1/...` and never
/// begins with `v1/`, so all proxied calls answered `403 route_not_allowed`.
/// Accept the prefix with or without its leading/trailing slash; keeping the
/// segment boundary means `/v10/...` still does not match `/v1`.
fn path_matches_prefix(path: &str, prefix: &str) -> bool {
    let bare = prefix.trim_matches('/');
    let trimmed = path.trim_matches('/');
    if bare.is_empty() {
        return true;
    }
    if !trimmed.starts_with(bare) {
        return false;
    }
    if trimmed.len() == bare.len() {
        return true;
    }
    matches!(trimmed.as_bytes()[bare.len()], b'/' | b'?')
}

fn outbound_headers(
    incoming: &HeaderMap,
    inject_name: &str,
    injected: HeaderValue,
    ctx: &RequestContext,
) -> Result<HeaderMap, ApiError> {
    let connection_listed: Vec<String> = incoming
        .get_all(header::CONNECTION)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .map(|token| token.trim().to_ascii_lowercase())
        .collect();

    let mut headers = HeaderMap::new();
    for (name, value) in incoming {
        if name == header::HOST
            || name == header::AUTHORIZATION
            || name == header::CONTENT_LENGTH
            || name.as_str().eq_ignore_ascii_case("x-hcl-lease-token")
            || is_hop_by_hop(name)
            || connection_listed.iter().any(|token| token == name.as_str())
        {
            continue;
        }
        headers.append(name.clone(), value.clone());
    }
    let name = HeaderName::from_bytes(inject_name.as_bytes()).map_err(|err| {
        error!(
            ?err,
            header = inject_name,
            "inject_header is not a valid header name"
        );
        ApiError::internal(ctx)
    })?;
    headers.insert(name, injected);
    Ok(headers)
}

fn is_hop_by_hop(name: &HeaderName) -> bool {
    HOP_BY_HOP
        .iter()
        .any(|hop| name.as_str().eq_ignore_ascii_case(hop))
}

fn peer_ip(parts: &axum::http::request::Parts) -> Option<std::net::IpAddr> {
    parts
        .extensions
        .get::<axum::extract::ConnectInfo<std::net::SocketAddr>>()
        .map(|info| info.0.ip())
}

/// Streams upstream bytes through, ending the body once the lease is revoked.
fn guarded_stream<S>(
    stream: S,
    lease: Arc<LeaseRecord>,
) -> impl futures_util::Stream<Item = Result<bytes::Bytes, std::io::Error>> + Send + 'static
where
    S: futures_util::Stream<Item = reqwest::Result<bytes::Bytes>> + Send + 'static,
{
    futures_util::stream::unfold(
        (Box::pin(stream), lease),
        |(mut stream, lease)| async move {
            loop {
                if lease.is_revoked() {
                    return None;
                }
                tokio::select! {
                    item = StreamExt::next(&mut stream) => {
                        return item.map(|result| {
                            (
                                result.map_err(|err| std::io::Error::other(err.to_string())),
                                (stream, lease),
                            )
                        });
                    }
                    _ = tokio::time::sleep(REVOKE_POLL_INTERVAL) => continue,
                }
            }
        },
    )
}

#[cfg(test)]
mod tests {
    use super::path_matches_prefix;
    use url::Url;

    #[test]
    fn documented_prefix_allows_the_documented_client() {
        // The regression: `"/v1/".starts_with` never matched `/v1/...`, so every
        // proxied call answered 403 route_not_allowed.
        assert!(path_matches_prefix("/v1/chat/completions", "/v1/"));
        assert!(path_matches_prefix("/v1/models", "/v1/"));
        assert!(path_matches_prefix("/v1", "/v1/"));
    }

    #[test]
    fn prefix_keeps_the_segment_boundary() {
        assert!(!path_matches_prefix("/v10/chat/completions", "/v1/"));
        assert!(!path_matches_prefix("/openai-dev/chat", "/openai"));
        assert!(path_matches_prefix("/openai/chat", "/openai"));
    }

    #[test]
    fn root_prefix_allows_everything() {
        assert!(path_matches_prefix("/anything", "/"));
        assert!(path_matches_prefix("/", "/"));
    }

    /// The exact shape rejected at request time: `Url::join` treats a base
    /// without a trailing slash as a file and drops its last segment.
    #[test]
    fn a_base_without_a_trailing_slash_loses_its_last_segment() {
        let base = Url::parse("https://api.example/provider").unwrap();
        let joined = base.join("v1/chat").unwrap();
        assert_eq!(joined.as_str(), "https://api.example/v1/chat");
        assert!(!joined.path().starts_with(base.path().trim_end_matches('/')));

        let fixed = Url::parse("https://api.example/provider/").unwrap();
        let joined = fixed.join("v1/chat").unwrap();
        assert_eq!(joined.as_str(), "https://api.example/provider/v1/chat");
        assert!(joined
            .path()
            .starts_with(fixed.path().trim_end_matches('/')));

        // A bare origin has no path to lose, so the join is correct either way.
        let origin = Url::parse("https://api.example.com").unwrap();
        assert_eq!(
            origin.join("v1/chat").unwrap().as_str(),
            "https://api.example.com/v1/chat"
        );
    }
}
