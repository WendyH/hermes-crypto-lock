# Error codes

Every API error uses the same envelope:

```json
{"error":{"code":"route_not_allowed","message":"...","request_id":"..."}}
```

Branch on `code`, never on `message` or the HTTP status alone.

| Code | HTTP | Meaning | What to do |
| --- | ---: | --- | --- |
| `invalid_request` | 400 | malformed JSON, missing field, conflicting `Authorization` and body token | fix the request; do not retry unchanged |
| `invalid_credentials` | 401 | unknown client or wrong auth token (deliberately indistinguishable) | re-issue the token |
| `lease_expired_or_revoked` | 401 | lease unknown, expired or revoked | start a new session; do not retry the proxy call |
| `lease_ip_mismatch` | 403 | lease used from a different address | fix NAT/VPN or disable IP binding for the profile |
| `route_not_allowed` | 403 | unknown route, method not allowed, or path outside `path_prefix` | check `proxy_routes` and the path |
| `client_disabled` | 403 | profile disabled or removed | re-enable the profile |
| `session_not_found` | 404 | unknown session id | start a new session |
| `session_already_pending` | 409 | a session is already pending for this client | wait for the decision or cancel it |
| `session_closed` | 410 | session consumed, cancelled or expired | start a new session |
| `invalid_public_key` | 422 | X25519 key is malformed or low-order | generate a fresh key pair |
| `rate_limited` | 429 | a limiter tripped | wait `retry_after_ms`; do not retry in a loop |
| `approval_channel_unavailable` | 503 | Telegram delivery failed; the slot is released | fix connectivity, retry |
| `upstream_unavailable` | 502 | the provider did not answer | retry with backoff |
| `model_not_in_catalog` | 400 | the proxy refused `model` before the upstream because it is not in the client's catalog | pick a model from the catalog (`/model` in Hermes) |
| `internal_error` | 500 | unexpected server failure | report with `request_id` |

## Notes

- `invalid_credentials` intentionally covers "no such client" and "wrong token".
  Do not try to distinguish them.
- `lease_expired_or_revoked` is also returned when the server restarted and the
  in-memory lease store is gone.
- A known but expired lease may briefly return `200 expired_or_revoked` before
  the sweeper removes it, then `401`. Treat both as "new lease needed".
- `message` is capped at 256 characters and may change. It is not an API.
