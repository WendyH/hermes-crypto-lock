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
| `GET` | `/health` | liveness, no auth |
| `ANY` | `/proxy/{route}/{*path}` | egress proxy, lease token required |

The proxy is a catch-all: the path may contain several segments. The configured
`allowed_methods` and `path_prefix` decide whether a request is accepted. A
method outside the list is `403 route_not_allowed`, not `405`.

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
