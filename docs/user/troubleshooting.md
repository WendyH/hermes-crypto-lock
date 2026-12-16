# Troubleshooting

Find the symptom; the cause is usually in the first two lines.

## Ask from the chat first: `/hcl`

When the agent on the host runs Hermes with the HCL plugin, the plugin
registers `/hcl`:

- `/hcl status` — lease state and time left, routes, broker pid/integrity/version.
- `/hcl doctor` — every check, with the failing ones spelled out.
- `/hcl renew` — asks for a new approval in Telegram (the command returns at
  once; the lease appears after the approval).
- `/hcl logs [N]` — the last N lines of the client log.

The command is loaded when the gateway starts: after updating the plugin files
run `hermes gateway restart` (or schedule it) before expecting `/hcl` to answer.

## No Telegram message after the agent asks for a lease

- The broker logs `approval_channel_unavailable` or a Telegram error. Check the
  bot token and that the server can reach `api.telegram.org`.
- The client id does not match a profile, or the profile is disabled.
- The source address is outside `allowed_cidrs`.
- The bot cannot post to the configured chat/thread.

Check the server log and `journalctl -u hcl-broker -f` (add `RUST_LOG=info` to
see `broker is listening`).

## `401 invalid_credentials`

The auth token does not match the profile, or the profile does not exist. Both
cases deliberately look the same. Re-issue the token with
`hcl-server token new --client <id>`.

## `403 lease_ip_mismatch`

The lease was issued for one address and is used from another (NAT, VPN, a
container). Either disable `bind_lease_to_peer_ip` for that profile or make the
egress address stable.

## `403 route_not_allowed`

- The route name in `--route` / `key_cmd` does not exist in `proxy_routes`.
- The path does not start with `path_prefix`.
- The HTTP method is not in `allowed_methods`.
- `base_url` was assembled by hand without the prefix. Use the value from the
  lease payload.

## `401 lease_expired_or_revoked`

The lease expired, was revoked, or the broker restarted. Start a new session and
approve it.

## `429 rate_limited`

A per-client, per-IP or per-lease limiter tripped. Wait for `retry_after_ms`.
Do not retry in a tight loop.

## `503 approval_channel_unavailable`

The server could not deliver the approval request. The session slot is released;
try again after fixing Telegram connectivity.

## The plugin is loaded but the agent sees no secrets

- The plugin directory is `plugins/hcl`, not `secrets_hcl.py`.
- `secrets.hcl.enabled` is true in the Hermes config.
- The broker socket in the Hermes config matches the one in `client.toml`.
- Hermes was restarted after the change.
- The broker is running under the **same account** as Hermes.

## `vault-client` exits with code 3

The config file was not found. Pass `--config` or place it at the default path
(`%LOCALAPPDATA%\HCL\client.toml` on Windows,
`~/.config/hcl/client.toml` on Linux).

## `vault-client` exits with code 4

The broker socket is missing or the server is unreachable. Start the broker,
check the socket path, and check the server URL.

## `400 Request is missing x-opencode-session`

The OpenCode Go gateway routes requests by `x-opencode-session` and rejects a
request without it. Since 2.1.1 the server adds a lease-stable value when the
header is absent, so seeing this means the server is older than 2.1.1 or the
request bypasses the proxy. Update the server. A value sent by the relay or the
client is forwarded unchanged; when the server generates one, the value is
logged at `debug` level (`x-opencode-session is missing; generated a
lease-stable value`).

## Port 38999 is already in use (OpenCode relay)

The relay treats an existing listener as its own and reports success. Stop the
other process or set a different `HCL_RELAY_PORT`.

## The server does not start after installing TLS

- The service account cannot traverse `/etc/hermes-crypto-lock/tls`. The
  directory must be `0750 root:<service>`.
- `tls.cert_path` / `tls.key_path` point to names that do not exist. The example
  expects `fullchain.pem` and `privkey.pem`.
- The certificate is a CA certificate, not a leaf. rustls rejects
  `CaUsedAsEndEntity`.
