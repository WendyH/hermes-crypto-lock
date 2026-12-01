# Configuration

The normative field-by-field reference is
[`specs/configuration.md`](../../specs/configuration.md). This page explains the
shape and the defaults that matter.

## `server.yaml`

```yaml
bind: 0.0.0.0:8443
public_base_url: "https://vault.example.com:8443"
metrics_bind: 127.0.0.1:9101
tls:
  cert_path: /etc/hermes-crypto-lock/tls/fullchain.pem
  key_path: /etc/hermes-crypto-lock/tls/privkey.pem
  min_protocol: tls13
telegram_shared_bot_token: "..."
clients:
  - client_id: hermes-win-prod-01
    auth_token_hash: "blake3$..."
    vault_file_path: /var/lib/hermes-crypto-lock/vaults/hermes-win-prod-01.vault
    approver_ids: [111111111]
    telegram:
      mode: shared
      chat_id: -1001234567890
      message_thread_id: 42
    allowed_cidrs: ["203.0.113.0/24"]
    session_ttl_seconds: 120
    lease_ttl_seconds: 28800
    bind_lease_to_peer_ip: true
    proxy_routes:
      openai:
        upstream_url: "https://api.openai.com"
        secret_key: OPENAI_API_KEY
        inject_header: Authorization
        inject_format: "Bearer {secret}"
        path_prefix: "/v1/"
        allowed_methods: [GET, POST]
```

Validation ranges:

- `max_pending_sessions` 1..=3
- `session_ttl_seconds` 30..=300
- `lease_ttl_seconds` 300..=86400
- `poll_interval_ms` 250..=5000
- `approver_ids` must be non-empty
- `tls.pin_sha256` (client) must be non-empty
- `path_prefix` must start with `/`

`telegram.mode: dedicated` requires its own `bot_token`. An empty
`approver_ids` is an error, never "allow everyone".

## `vault.yaml` (client)

```yaml
server_url: "https://vault.example.com:8443"
client_id: hermes-win-prod-01
auth_token: "hcl_v1_..."
tls:
  verify_platform_roots: true
  pin_sha256: ["<43 chars>"]
timeout_ms: 150000
poll_interval_ms: 1000
broker:
  socket: /run/hermes-crypto-lock/broker.sock
  renew_before_seconds: 600
  auto_renew: false
  lease_check_seconds: 10
log:
  level: warn
  file: null
```

On Windows the default config path is `C:\ProgramData\hermes\vault.yaml`; on
Linux `/etc/hermes-crypto-lock/vault.yaml`.

## Environment

| Variable | Used by | Meaning |
| --- | --- | --- |
| `HERMES_MASTER_KEY` | server | 32-byte base64 master key; required for `vault` and `serve` |
| `HCL_CLIENT_CONFIG` | client | config path when `--config` is absent |
| `HCL_BROKER_SOCKET` | plugin | fallback socket when the Hermes config has none |
| `TELEGRAM_BOT_TOKEN` | server | shared bot token (preferred over the YAML field) |
| `RUST_LOG` | both | log filter; `info` shows startup lines |

## Hot reload

The server watches `server.yaml` and reloads atomically. A profile removed from
the file is disabled and its leases are revoked. Vault files are not decrypted
during reload.
