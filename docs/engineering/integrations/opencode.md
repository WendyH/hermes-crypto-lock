# OpenCode integration

OpenCode CLI and Desktop reach HCL through a small loopback relay that ships in
`integrations/opencode/hcl-lease-plugin`. The plugin is intentionally thin:
HCL keeps the provider key, the relay only swaps a placeholder `Authorization`
for a lease token.

## Why a relay

OpenCode 2.4.3 removed the V1 `chat.headers` hook. A custom `providers.<id>`
entry is resolved by the native provider path and never reaches the V2
`aisdk.hook("language", …)` callback. A local HTTP relay is the adapter that
sees every request and can add a fresh lease to it, for both the CLI and
Desktop (they share this config and the bundled CLI).

```text
OpenCode → http://127.0.0.1:38999/v1 → relay
  relay: hcl --config <client.toml> token --provider <route>
  relay: remove the placeholder Authorization
  relay: add x-hcl-lease-token and x-opencode-session
       → https://<server>/proxy/<route>/v1/...
       → upstream (HCL injects the real provider key)
```

The relay reads `server`, `pin` and `provider` from the same `client.toml` that
`hcl install` writes. No second copy of the URL or pin is needed.

## Lease handling

- Every request asks the broker for a token (`hcl token --provider <route>`);
  nothing is cached, so a revocation or a fresh approval takes effect on the
  next request without restarting OpenCode.
- The relay removes the incoming `Authorization` header. The provider entry's
  `apiKey: "hcl"` is a placeholder and is never sent anywhere.
- The lease token goes into `x-hcl-lease-token`, not into `Authorization`, so
  a provider that also uses a bearer key cannot confuse the two.
- `x-opencode-session` is generated once per relay process and reused for every
  request and retry. A value supplied by OpenCode is forwarded unchanged;
  `HCL_OPENCODE_SESSION` pins one across restarts.
- Since 2.1.1 the server also fills a missing `x-opencode-session` with a
  lease-stable value, so an older relay and plain `curl` keep working. Set
  `session_header_fallback = false` in `[server]` to opt out of that fallback;
  a gap in the log at `debug` level shows when the fallback fired.

## Model IDs and `/model`

The plugin implementation lives in `dist/index.js`; the root `index.js`
re-exports it so both a directory plugin entry and a package-style entry work.

The server catalog keeps a bare `id` when it is unique. When two routes declare
the same model id, the catalog exposes `<route>/<id>` on both entries and keeps
the bare source id in `model_id`; `hcl write-hermes-config` writes that
qualified id as the provider's model key and prefixes the display name with the
route, for example `commandcode · deepseek-v4.1-flash`. Pick it in Telegram as
`/model commandcode/deepseek-v4.1-flash` (or add
`--provider hcl-commandcode`); the explicit choice belongs to the session and
wins over a sticky provider fallback. Requests carrying the qualified id are
mapped back to the bare or `upstream_model` id only on the matching route, so a
provider-qualified choice cannot land on the other upstream. Bare ids keep
working on their own route for older configs.

## TLS

The relay uses the same rules as the `hcl` client:

- `pin` from `client.toml` is the base64url SHA-256 of the server's DER SPKI.
  The relay checks it on every connection; there is no insecure mode.
- `ca.pem` next to `client.toml` is used when present (self-signed server or a
  private CA). `HCL_CA_FILE` overrides the path.
- A pin mismatch fails the connection before any request is sent.

## Configuration

`integrations/opencode/opencode.jsonc.example` is the reference. The plugin
directory, not a single file, goes into `plugins`. `HCL_RELAY_PORT` must match
`providers.hcl.settings.baseURL`.

The relay listens on `127.0.0.1` only and is unauthenticated, like the broker
socket: any process under the same account can use it. That is the documented
trust level; a local administrator can read process memory either way.

## Failure modes

| Condition | Relay result |
| --- | --- |
| `hcl token` exits 5/6/7/9 (not approved, denied, timeout, revoked) | `503` with an actionable message |
| `hcl token` exits 4 (broker or server unreachable) | `503` |
| `hcl token` exits 8 (pin mismatch) | `500` |
| invalid JSON or no `hcl_lease_` token | `502`, request not forwarded |
| upstream 4xx/5xx | passed through unchanged |

`GET /__hcl/relay` is an unauthenticated liveness probe for
`scripts/opencode_smoke.ps1`; it does not ask the broker for a lease, so
probing it cannot start an approval cycle.

## Testing

- `node --test integrations/opencode/hcl-lease-plugin` covers the config
  reader, the pin check and URL building.
- `scripts/opencode_smoke.ps1` exercises a real host: CLI presence, models,
  one model request, relay health and placeholder-key stripping.
- `crates/vault-server` tests cover the server-side `x-opencode-session`
  fallback.
