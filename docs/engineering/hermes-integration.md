# Hermes integration

Hermes can load HCL as a secret-source plugin. The plugin reads `direct` secrets
from the local broker over IPC and returns them to Hermes in memory. It also
registers a `post_gateway_admission` hook that reports every admitted chat
message to the broker (IPC `POST /activity`), so an unanswered approval is
re-requested only when the user actually writes to the agent.

Normative detail: [`specs/hermes-integration.md`](../../specs/hermes-integration.md).

## Plugin vs CLI

- **Plugin** — the directory `integrations/hermes/hcl/` (`plugin.yaml`,
  `__init__.py`, `broker.py`). Copy it to `<HERMES_HOME>/plugins/hcl`.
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

## Socket resolution

`broker.fetch()` uses, in order:

1. the `socket` argument passed by the caller;
2. `secrets.hcl.socket` from the Hermes config;
3. `HCL_BROKER_SOCKET` from the environment;
4. the platform default.

The environment variable is a **fallback**, not an override. If a config value is
present and wrong, the env var will not rescue it.

## IPC

One line of JSON per request, one line per response. The line limit is 256 KiB
(`MAX_LINE`, 64 KiB before `GET /catalog` arrived), not 8 KiB. A larger response
is an explicit `internal` error, not a truncated answer.

Requests (one line each, `METHOD /path?...&v=1`):

```text
GET /token?route=<name>&v=1
GET /secrets?v=1
GET /health?v=1
POST /renew?v=1
POST /activity?v=1
GET /catalog?v=1        # the client's model catalog, metadata only
```

`health` reports route names and expiry; it never reports values. If a
`direct`-only lease has no expiry, the field is omitted.

## Model catalog

`GET /catalog?v=1` returns the document the server answers on
`GET /api/v1/models` — the same lease, the same metadata, no secret. On the host,
`vault-client --write-hermes-config` projects it into `providers.<label>[-<route>]`
entries of `config.yaml` (see
[client-cli](client-cli.md#modes)); it owns only the entries it created, so
`/model` and `/reasoning` keep working exactly as in a hand-written config.
The plugin itself still hands over `direct` secrets only — the catalog is a CLI
concern.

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
