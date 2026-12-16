# HCL lease plugin for OpenCode V2

This plugin lets OpenCode CLI and Desktop use models through the HCL proxy. The
real provider key stays on the server; OpenCode sees a placeholder `apiKey` and a
short-lived `hcl_lease_…` token.

Tested with OpenCode **2.4.3**. It relies on the V2 `plugins` key and a loopback
relay; newer releases may change the plugin API. Plugin version **1.2.5** (and
newer) sends the `x-opencode-session` header; the `1.2.5` server also fills it
for older copies of this relay.

## How it works

OpenCode 2.4.3 removed the V1 `chat.headers` hook, and a custom provider entry
does not reach the V2 `aisdk.hook("language", …)` path. The plugin therefore
starts a loopback relay:

```text
OpenCode → http://127.0.0.1:38999/v1 → relay
  relay: vault-client --token --route opencode --config <path>
  relay: remove the placeholder Authorization
  relay: add x-hcl-lease-token and x-opencode-session
       → https://<server>/proxy/opencode/v1/...
       → provider (HCL injects the real key)
```

The relay binds to `127.0.0.1` only and does not cache the lease: every request
asks the broker, so revocation takes effect immediately.

`x-opencode-session` is generated **once per relay process** (not per request)
and reused for every call and retry of that OpenCode session. A fresh UUID per
request would make the gateway route each call separately and defeat its
cache. If OpenCode sends its own header it is preserved; `HCL_OPENCODE_SESSION`
pins a value across restarts. With an older relay the `1.2.5+` server derives a
lease-stable value instead of returning `400`.

## Requirements

- OpenCode 2.4.3 with the V2 `plugins` key.
- Node.js 20+.
- A running broker and a working `vault-client --token --route opencode`.
- `HCL_SERVER_URL` set in the environment that starts OpenCode.
- `HCL_CA_FILE` only if the server uses a private CA.

## Environment

| Variable | Required | Default |
| --- | --- | --- |
| `HCL_SERVER_URL` | **yes** | — (the relay returns 500 without it) |
| `HCL_VAULT_CLIENT` | no | `C:\Program Files\HermesCryptoLock\vault-client.exe` / `/usr/local/bin/vault-client` |
| `HCL_VAULT_CONFIG` | no | `%ProgramData%\hermes\vault.yaml` / `/etc/hermes-crypto-lock/vault.yaml` |
| `HCL_CA_FILE` | private CA only | platform roots |
| `HCL_VAULT_ROUTE` | no | `opencode` |
| `HCL_RELAY_PORT` | no | `38999` |
| `HCL_OPENCODE_SESSION` | no | UUID, generated once per relay process |
| `HCL_LEASE_DEBUG` | no | unset; `1` logs metadata only |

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
- The relay is loopback-only but unauthenticated: any process as the same user
  can use it. That is the same trust level as the broker socket.
- A local administrator can dump process memory; the same limit applies to the
  Hermes plugin.

## Troubleshooting

- `opencode models` is empty: check `HCL_SERVER_URL`, the broker and the plugin
  path.
- Port 38999 busy: the relay may treat an existing listener as its own. Stop the
  other process or change both `HCL_RELAY_PORT` and `baseURL`.
- `500 HCL_SERVER_URL is not set`: export it where OpenCode starts.
- `400 Request is missing x-opencode-session`: update the relay (1.2.5+) and the
  server (1.2.5+), then restart OpenCode. On 1.2.5+ the server also fills the
  header for older relays, so this means an older server is still deployed.
