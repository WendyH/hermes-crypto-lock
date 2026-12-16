# OpenCode integration

Use OpenCode CLI or Desktop through the HCL proxy. OpenCode sees a placeholder
`apiKey` and a loopback relay; the real provider key stays on the server.

Tested with OpenCode **2.4.3**. Newer V2 builds may work but are not guaranteed;
OpenCode 2.4.3 removed the V1 `chat.headers` hook, which is why this is a relay
and not a header hook. Plugin version **1.2.5** and newer send the
`x-opencode-session` header; the `1.2.5` server also fills it for older relays.

## Requirements

- OpenCode 2.4.3, V2 `plugins` config key.
- Node.js 20+.
- A running HCL broker: `vault-client --broker --config <path>`.
- `vault-client --token --route opencode --config <path>` works.
- The server route is configured with `path_prefix: "/v1/"` and
  `allowed_methods: [GET, POST]`.

## Environment

| Variable | Required | Default |
| --- | --- | --- |
| `HCL_SERVER_URL` | **yes** | — (the relay returns 500 without it) |
| `HCL_VAULT_CLIENT` | no | `C:\Program Files\HermesCryptoLock\vault-client.exe` / `/usr/local/bin/vault-client` |
| `HCL_VAULT_CONFIG` | no | `%ProgramData%\hermes\vault.yaml` / `/etc/hermes-crypto-lock/vault.yaml` |
| `HCL_CA_FILE` | only for a private CA | platform roots |
| `HCL_VAULT_ROUTE` | no | `opencode` |
| `HCL_RELAY_PORT` | no | `38999` |
| `HCL_OPENCODE_SESSION` | no | UUID, generated once per relay process |
| `HCL_LEASE_DEBUG` | no | unset; `1` logs metadata only |

`HCL_RELAY_PORT` must match `providers.hcl.settings.baseURL`.

## Config

Use the plugin **directory**, not a single file:

```jsonc
{
  "$schema": "https://opencode.ai/config.json",
  "model": "hcl/hy4-flash-free",
  "providers": {
    "hcl": {
      "name": "HCL",
      "package": "@opencode/ai/providers/openai-compatible",
      "settings": {
        "baseURL": "http://127.0.0.1:38999/v1",
        "apiKey": "hcl"
      },
      "models": {
        "hy4-flash-free": {
          "name": "hy4-flash-free",
          "modelID": "hy4-flash"
        }
      }
    }
  },
  "plugins": ["<ABS_PATH_TO_REPO>/integrations/opencode/hcl-lease-plugin"]
}
```

The `modelID` alias is intentional: the upstream lists `hy4-flash`, the
user-facing name stays `hcl/hy4-flash-free`.

## How the relay works

```text
OpenCode → http://127.0.0.1:38999/v1 → relay
  relay: vault-client --token --route opencode
  relay: remove placeholder Authorization
  relay: add x-hcl-lease-token and x-opencode-session
       → https://<server>/proxy/opencode/v1/...
       → provider (key injected by HCL)
```

The relay binds to `127.0.0.1` only and does not cache the lease. A revoked lease
fails on the next request; a newly approved session works without restarting
OpenCode.

The relay generates `x-opencode-session` once per process and reuses it for
every request and retry of that OpenCode session; a fresh UUID per request would
split the gateway's routing and cache. An incoming header from OpenCode is
preserved unchanged. `HCL_OPENCODE_SESSION` pins the value if you need the same
id across restarts. With an older relay the `1.2.5+` server derives a stable
value from the lease instead of failing with `400`.

## Failure behaviour

| Condition | Result |
| --- | --- |
| `--token` exits 5 (not approved / revoked) | `503` with a readable message |
| `--token` times out | `503`, check the broker |
| no `hcl_lease_` token / invalid JSON | `502`, request not forwarded |
| missing CA file | `500` (local config error) |
| TLS handshake failure | `502` |
| upstream 4xx/5xx | passed through unchanged |

## Security

- The provider key never enters the local config, environment or logs.
- `apiKey: "hcl"` is removed before the request leaves the host.
- Lease values are never logged.
- The relay is loopback-only, but it is **not authenticated**: any process
  running as the same user can call it and use the broker. This does not cross a
  user boundary; it is the same trust level as the broker socket.
- A local administrator can dump process memory; that is the same limit as the
  Hermes integration.

## Troubleshooting

- `opencode models` is empty: check `HCL_SERVER_URL`, the broker and the plugin
  path.
- Port 38999 is busy: the relay treats an existing listener as its own and may
  report success. Stop the other process or change `HCL_RELAY_PORT` and
  `baseURL` together.
- `500 HCL_SERVER_URL is not set`: export it in the environment that starts
  OpenCode, not only in an interactive shell.
- `400 Request is missing x-opencode-session` from the provider: update the
  relay (1.2.5+) and/or the server (1.2.5+); restart OpenCode so the updated
  plugin is loaded. A proxied request without the header is filled by the server
  on 1.2.5+, so this error means an older server is still running.

## Rollback

Save a copy of `opencode.jsonc` before editing. To roll back, restore your copy
and remove the plugin directory from `plugins`. There is no generated backup with
a timestamp.
