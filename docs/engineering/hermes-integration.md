# Hermes integration

Hermes can load HCL as a secret-source plugin. The plugin reads `direct` secrets
from the local broker over IPC and returns them to Hermes in memory. It also
registers a `post_gateway_admission` hook that reports every admitted chat
message to the broker (IPC `POST /activity`), so an unanswered approval is
re-requested only when the user actually writes to the agent.

Normative detail: [`specs/hermes-integration.md`](../../specs/hermes-integration.md).

## Plugin vs CLI

- **Plugin** — the directory `integrations/hermes/hcl/` (`plugin.yaml`,
  `__init__.py`, `broker.py`, `commands.py`). Copy it to `<HERMES_HOME>/plugins/hcl`.
- **CLI** — `integrations/hermes/secrets_hcl.py`. A diagnostic wrapper around the
  IPC call; it is not a plugin.

Do not rename `secrets_hcl.py` to `secrets.hcl` and call it a plugin. That
misdirection existed in older docs and is wrong.

## Enable

```yaml
secrets:
  hcl:
    enabled: true
    socket: "/run/hermes-crypto-lock/broker.sock"
```

Windows:

```yaml
secrets:
  hcl:
    enabled: true
    socket: '\\.\pipe\hcl-hermes-win-prod-01'
```

`requires_hermes: ">=0.22.7"`.

## Chat commands

The plugin registers one in-session command, `/hcl`, so the operator does not
need a console on the host:

| Command | What it shows |
|---|---|
| `/hcl status` | lease state and remaining time, routes, broker pid/integrity/version, server |
| `/hcl doctor` | every `hcl doctor` check; failed ones are listed with their detail |
| `/hcl renew` | starts `hcl renew` detached; the approval still happens in Telegram |
| `/hcl logs [N]` | the last N lines of the client log (default 20) |

The handler shells out to the installed binary in a worker thread, with an 8 s
budget for `status` and 25 s for `doctor`; `renew` is never awaited, so the chat
turn does not hang for the whole approval window. The command never prints a
token.

## Providers (the proxy, not the plugin)

The plugin only supplies `direct` secrets. Model traffic goes through HCL's
proxy, which Hermes reaches as a custom provider — one per route:

```yaml
providers:
  hcl-opencode:
    x-hcl-catalog: model-catalog       # written by hcl; Hermes ignores it
    base_url: https://host:9443/proxy/opencode/v1
    key_cmd: "\"/usr/local/bin/hcl\" --token --route opencode --config \"/etc/hcl/client.toml\""
    ssl_ca_cert: /etc/hcl/ca.pem
```

`hcl write-hermes-config` generates that block from the server's model catalog
(fetched over `GET /catalog` on the broker IPC, so no extra approval). Do not
hand-edit it:

- **both words of `key_cmd` are quoted** — Hermes runs it through
  `subprocess.run(..., shell=True)`, so an unquoted `C:\Program Files\...`
  splits at the space and the helper never starts;
- **`ssl_ca_cert` is required** for a self-signed server — without it Hermes
  rejects the TLS handshake and every turn fails as "Provider temporarily
  unavailable", which looks exactly like a dead upstream.

`hcl write-hermes-config --dry-run` prints the diff; a second run over its own
output reports `changed: false`.

## Socket resolution

`broker.fetch()` uses, in order:

1. the `socket` argument passed by the caller;
2. `secrets.hcl.socket` from the Hermes config;
3. `HCL_BROKER_SOCKET` from the environment;
4. the platform default.

The environment variable is a **fallback**, not an override. If a config value is
present and wrong, the env var will not rescue it.

## IPC

One line of JSON per request, one line per response. The request limit is 256 KiB
(`MAX_LINE`, 64 KiB before `GET /catalog` arrived), not 8 KiB. A larger response
is an explicit `internal` error, not a truncated answer.

Requests:

```json
{"v":1,"op":"token","route":"openai"}
{"v":1,"op":"secrets"}
{"v":1,"op":"health"}
```

`health` reports route names and expiry; it never reports values. If a
`direct`-only lease has no expiry, the field is omitted.

`GET /catalog` (or `hcl write-hermes-config`) asks the broker to fetch
`GET /api/v1/models` with its live lease and return the server's document
verbatim. It carries metadata only — model ids, routes, context windows and
thinking levels — never a lease token or a vault secret. The answer is
`{"v":1,"catalog":{...}}`.

## Failure behaviour

- No broker: the plugin logs a warning without values and returns an empty map
  (fail-open by design, so Hermes can still start).
- Revoked or expired lease: `lease_expired_or_revoked`; the plugin returns no
  values.
- Direct-only lease: valid until the process stops or the approver revokes it.

## Security boundary

The socket is `0600` on Unix and a named pipe with the creating process's default
DACL on Windows. The broker must run under the **same account** as Hermes.
`SYSTEM`/`Administrators` can also open the pipe; this is documented in the
spec, not a bug.

## Printing secrets

`secrets_hcl.py` prints the JSON to the terminal. That output can land in shell
history or a log. Prefer the plugin; use the CLI only for diagnosis.
