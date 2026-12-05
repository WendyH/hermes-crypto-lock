# API

The normative description is [`specs/openapi.yaml`](../../specs/openapi.yaml)
and [`specs/api-contract.md`](../../specs/api-contract.md). This page is a map.

Base path: `/api/v1`. All bodies are JSON. Authentication is either
`Authorization: Bearer <auth_token>` on `init`, or the token in the body; sending
both with different values is `400 invalid_request`.

## Operations

| Method | Path | Purpose |
| --- | --- | --- |
| `POST` | `/session/init` | start a session, create the Telegram approval |
| `GET` | `/session/status/{session_id}` | poll state, receive the envelope once |
| `POST` | `/session/{session_id}/ack` | confirm receipt, destroy the envelope |
| `DELETE` | `/session/{session_id}` | cancel a pending session |
| `GET` | `/lease/status` | check a lease by token |
| `GET` | `/models` | the client's model catalog (metadata, lease required) |
| `GET` | `/health` | liveness, no auth |
| `ANY` | `/proxy/{route}/{*path}` | egress proxy, lease token required |

The proxy is a catch-all: the path may contain several segments. The configured
`allowed_methods` and `path_prefix` decide whether a request is accepted. A
method outside the list is `403 route_not_allowed`, not `405`.

## Model catalog

`GET /models` returns what the tenant may select, never how it is reached:
routes with their ready-made proxy `base_url`, and each model's id, context
window, capabilities and thinking vocabulary. It requires a live lease, so a
Telegram revoke removes the catalog with the proxy access. With no
`model_catalog` configured it answers `200` with an empty `models` array.

A route that sets `models_source: catalog` (or `merge`) also answers
`GET <path_prefix>models` locally — `/proxy/openai/v1/models` for
`path_prefix: /v1/` — in the OpenAI shape `{"data":[{"id": …}]}` that Hermes'
model picker probes. `merge` asks the upstream first and falls back to the
catalog when it fails; the default `upstream` keeps passing the request through.
The proxy reads the body only to check `model`, and only where the catalog
governs the route (`version: 2`, a `model_catalog`, `reject_unknown_models:
true`). Up to `max_inspect_bytes` of a JSON request is inspected (default 64
KiB, capped at 1 MiB, `0` disables inspection); an unknown `model` gets
`400 model_not_in_catalog` without reaching the upstream, and an explicit
`upstream_model` rewrites only the bytes of the `model` field. Everything else
— a bigger body, non-JSON, a body without a `model`, a streamed answer — is
forwarded uninspected (fail-open), exactly as before.

## Session states

`pending` → `approved` → `consumed`, or `denied` / `expired` / `cancelled`.

`status` is idempotent before `ack`: it returns the same ciphertext. After `ack`
it returns `410 session_closed`. A session that expires before approval returns
`200` with `state=expired` and no payload.

## Lease

A lease exists only for profiles with `proxy_routes`. `lease/status` returns
`200` with `expired_or_revoked` for a known lease that is no longer active;
after the sweeper removes it, the same token returns `401`. Clients should treat
both as "get a new lease".

## Errors

Every error has the same shape:

```json
{"error":{"code":"route_not_allowed","message":"...","request_id":"..."}}
```

`message` is for humans and may change; branch on `code`. See
[error codes](../reference/error-codes.md).

## Retry

- `429` — wait for `retry_after_ms`.
- `503 approval_channel_unavailable` — retry after fixing Telegram; the slot is
  already released.
- `401 lease_expired_or_revoked` — start a new session, do not retry the request.
- `502 upstream_unavailable` — the provider is down; retry with backoff.
