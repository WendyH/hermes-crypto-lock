# HCL lease plugin for OpenCode V2

This plugin lets OpenCode CLI and Desktop use models through the HCL proxy. The
real provider key stays on the server; OpenCode sees a placeholder `apiKey` and a
short-lived `hcl_lease_…` token.

Tested with OpenCode **2.4.3** and HCL **2.2.0**. It relies on the V2 `plugins`
key and a loopback relay; newer OpenCode releases may change the plugin API.

The implementation is in `dist/index.js`; the root `index.js` re-exports it so
both a directory `plugins` entry and a package-style entry resolve to the same
relay. HCL `2.2.0` closes the model-routing gaps around it: the server catalog
keeps colliding model ids apart as `<route>/<id>`, selects the matching route
when a qualified model is chosen in `/model`, and fills a missing
`x-opencode-session` with a lease-stable value (since `2.1.1`).

## How it works

OpenCode 2.4.3 removed the V1 `chat.headers` hook, and a custom provider entry
does not reach the V2 `aisdk.hook("language", …)` path. The plugin therefore
starts a loopback relay:

```text
OpenCode → http://127.0.0.1:38999/v1 → relay
  relay: hcl --config <client.toml> token --provider <route>
  relay: remove the placeholder Authorization
  relay: add x-hcl-lease-token and x-opencode-session
       → https://<server>/proxy/<route>/v1/...
       → provider (HCL injects the real key)
```

The relay reads `server`, `pin` and `provider` from `client.toml`, verifies the
server's SPKI pin, binds to `127.0.0.1` only and does not cache the lease: every
request asks the broker, so revocation takes effect immediately.

`x-opencode-session` is generated **once per relay process** (not per request)
and reused for every call and retry of that OpenCode session. A fresh UUID per
request would make the gateway route each call separately and defeat its
cache. If OpenCode sends its own header it is preserved; `HCL_OPENCODE_SESSION`
pins a value across restarts. A 2.1.1+ server also derives a lease-stable value
when the header is absent, so an older relay still works.

## Requirements

- OpenCode 2.4.3 with the V2 `plugins` key.
- Node.js 20+.
- HCL 2.2.0+ installed with `hcl install --install-self` and an approved lease.
- No extra environment variables if the default `client.toml` exists;
  `HCL_SERVER_URL` overrides the URL when it does not.

## Environment

| Variable | Required | Default |
| --- | --- | --- |
| `HCL_CONFIG` | no | `%LOCALAPPDATA%\HCL\client.toml` / `~/.config/hcl/client.toml` |
| `HCL_CLIENT` | no | `%LOCALAPPDATA%\HCL\bin\hcl.exe` / `~/.local/bin/hcl` |
| `HCL_SERVER_URL` | no | `server` from `client.toml` |
| `HCL_PIN` | no | `pin` from `client.toml` |
| `HCL_CA_FILE` | private CA only | `ca.pem` next to `client.toml`, if it exists |
| `HCL_PROVIDER` | no | `provider` from `client.toml`, else `opencode` |
| `HCL_RELAY_PORT` | no | `38999` |
| `HCL_OPENCODE_SESSION` | no | UUID, generated once per relay process |
| `HCL_LEASE_DEBUG` | no | unset; `1` logs metadata only |

The 1.2 names `HCL_VAULT_CONFIG`, `HCL_VAULT_CLIENT` and `HCL_VAULT_ROUTE` are
still accepted as fallbacks.

`HCL_RELAY_PORT` must match `providers.hcl.settings.baseURL`.

## Config

Use the plugin directory, not a single file:

```jsonc
{
  "$schema": "https://opencode.ai/config.json",
  "providers": {
    "hcl": {
      "name": "HCL",
      "package": "@opencode/ai/providers/openai-compatible",
      "settings": {
        "baseURL": "http://127.0.0.1:38999/v1",
        "apiKey": "hcl"
      }
    }
  },
  "plugins": ["<ABS_PATH_TO_REPO>/integrations/opencode/hcl-lease-plugin"]
}
```

## Failure behaviour

| Condition | Result |
| --- | --- |
| `hcl token` exits 5/6/7/9 (not approved, denied, timeout, revoked) | `503` with a readable message |
| `hcl token` exits 4 (broker or server unreachable) | `503`, check the broker |
| `hcl token` exits 8 (pin mismatch) | `500`, fix `pin` or the certificate |
| no `hcl_lease_` token / invalid JSON | `502`, request not forwarded |
| missing CA file | `500` (local config error) |
| TLS handshake failure | `502` |
| upstream 4xx/5xx | passed through unchanged |

## Security

- The provider key never enters the local config, environment or logs.
- `apiKey: "hcl"` is removed before the request leaves the host.
- Lease values are never logged.
- The relay verifies the SPKI pin from `client.toml` on every connection; there
  is no "insecure" switch.
- The relay is loopback-only but unauthenticated: any process as the same user
  can use it. That is the same trust level as the broker socket.
- A local administrator can dump process memory; the same limit applies to the
  Hermes plugin.

## Troubleshooting

- `opencode models` is empty: check the lease (`hcl status`), the broker, and
  the plugin path.
- Port 38999 busy: the relay treats an existing listener as its own. Stop the
  other process or change both `HCL_RELAY_PORT` and `baseURL`.
- `500 HCL server URL is not set`: install the client or export
  `HCL_SERVER_URL`.
- `400 Request is missing x-opencode-session`: the server is older than 2.1.1.
  Update the server; the relay always sends the header itself.
- `HCL lease is unavailable`: approve the new session in Telegram, then retry —
  OpenCode does not need a restart.
