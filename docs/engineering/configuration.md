# Configuration (2.0)

The normative field-by-field reference is
[`specs/v2-configuration.md`](../../specs/v2-configuration.md). This page shows
the shape and the defaults that matter.

Two files describe a deployment: the server's `config.toml` and the client's
short `client.toml`. The master key lives next to the server config in
`master.key`; provider secrets live only in vaults.

## `config.toml` (server)

```toml
[server]
listen = "0.0.0.0:9443"
url = "https://hcl.example.com:9443"
state_dir = "/var/lib/hermes-crypto-lock"
log = "info"
session_header_fallback = true                   # fill missing x-opencode-session (default true)

[tls]
mode = "files"                                   # "auto" (self-signed) | "files"
days = 365
cert = "/etc/hermes-crypto-lock/tls/cert.pem"
key = "/etc/hermes-crypto-lock/tls/key.pem"
ca = "/etc/hermes-crypto-lock/tls/root-ca.pem"   # published to clients as ca.pem

[telegram]
bot_token = "env:HCL_BOT_TOKEN"                  # or a literal token in a 0600 file
chat_id = -1001234567890
approvers = [111111111]
language = "ru"                                  # "en" by default

[providers.commandcode]
upstream = "https://api.example.com/provider/"
secret = "COMMANDCODE_API_KEY"
header = "Authorization"
format = "Bearer {secret}"
path_prefix = "/v1/"
methods = ["GET", "POST"]
models_source = "merge"                          # "upstream" | "catalog" | "merge"

[defaults]
providers = ["commandcode"]
allow = ["203.0.113.20/32"]
ip_binding = true
session_ttl = "30m"                              # approval window, 30s..30m
lease_ttl = "8h"
max_pending = 1
renewal = "on_activity"                          # on_activity | manual | continuous
chain_ttl = "7d"                                 # continuous: cap on one chain
renewal_notice = "24h"                           # off | duration
approval_reminder = "10m"                        # off | duration
proxy_timeout = "10m"

[clients.laptop-01]
label = "laptop-01"
allow = ["203.0.113.20/32"]
enabled = true
```

Defaults: `session_ttl = 30m`, `lease_ttl = 8h`, `max_pending = 1`,
`renewal = "on_activity"`, `chain_ttl = 7d`, `renewal_notice = 24h`,
`approval_reminder = 10m`, `proxy_timeout = "10m"`. A client section inherits
`[defaults]` and may override `allow`, `providers`, TTLs, `max_pending` and the
renewal keys. With `renewal = "continuous"` the server extends a live lease in
place until `chain_ttl`; every renewal is still capped by a human-approved
chain, and the approval card shows that horizon.

`upstream` must not include `path_prefix`; the prefix is appended when the proxy
builds the request. A provider's `secret` is the **name** of a vault secret, not
the value.

`session_header_fallback = true` (the default) makes the proxy attach a
lease-stable UUID in `x-opencode-session` when a client omitted the header; an
explicit client header is forwarded untouched. Set it to `false` to disable the
fallback.

A client catalog may declare the same `models[].id` on two different routes: the
server exposes colliding entries as `<route>/<id>` (with the bare id in
`model_id`) and `hcl write-hermes-config` uses that qualified key and displays
the route (`commandcode · <model>`) so `/model` is unambiguous. `default_model`
must use the qualified form when the bare id collides. The same id twice on one
route is still rejected.

## `client.toml` (client)

```toml
server = "https://hcl.example.com:9443"
client_id = "laptop-01"
token = "hcl_v1_..."
pin = "<43-char SPKI pin>"
# socket = '\\.\pipe\hcl-laptop-01'   # optional: a distinct endpoint per profile
```

`hcl join` / `hcl login` write it together with `ca.pem` and `client.yaml`.
`hcl install --join` replaces an existing file; `--skip-join` keeps it.

## Validation

`hcl server config validate` decrypts every vault and checks that each route's
secret exists, so it catches both syntax and missing keys. `hcl server config
show` prints a redacted summary. Both are safe to run on a live server.
