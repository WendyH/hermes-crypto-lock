# Hermes secret-source plugin

The plugin is the directory `hcl/` (`plugin.yaml`, `__init__.py`, `broker.py`).
It reads `direct` secrets from the local broker over IPC once at Hermes startup
and returns them as a `dict[str, str]`.

It also registers a `post_gateway_admission` hook. Every admitted chat message
is reported to the broker with `POST /activity`; after an approval request went
unanswered, that is what opens exactly one new request. While a request is
waiting, or after an explicit Deny/revoke, the hook answers in the chat instead
of letting the agent call the provider without a lease. IPC errors are
fail-open: the turn proceeds exactly as before the hook existed.

`secrets_hcl.py` is a **diagnostic CLI**, not the plugin. Do not copy it into
`plugins/` and call it a plugin.

Startup credentials can be marked in `secrets.hcl.platform` (or in the client's
`platform_secrets`): the plugin reads them with `GET /platform-secret`, and the
broker keeps them for the whole lease, so a gateway restart does not need a new
approval.

Proxy secrets are not read by the plugin: providers call
`/proxy/{route}/...` and obtain a lease through `key_cmd`
(`vault-client --token --route <name>`).

## Install

1. Start the broker under the **same account** as Hermes (the socket is `0600`).
2. Copy `hcl/` to `<HERMES_HOME>/plugins/hcl`. The Windows installer does this
   automatically unless `-SkipHermesPlugin` is passed.
3. Enable the source in `<HERMES_HOME>/config.yaml`:

   ```yaml
   plugins:
     enabled: [hcl]
   secrets:
     hcl:
       enabled: true
       socket: '\\.\pipe\hcl-hermes'
   ```

4. Pick the socket path:

   | Platform | Default | Override |
   | --- | --- | --- |
   | Windows | `\\.\pipe\hcl-hermes` | `secrets.hcl.socket`, then `HCL_BROKER_SOCKET` |
   | Linux | `/run/hermes-crypto-lock/broker.sock` | same |

   The config value wins; the environment variable is a fallback. Prefer the
   same `broker.socket` value as in `vault.yaml`.

Requires `requires_hermes >= 0.22.7` (see `plugin.yaml`).

## Behaviour

- Success: `{"KEY": "VALUE", ...}` — exactly what the broker returned.
- Broker unavailable, error response or a different IPC version: a warning on
  `stderr` without values, and an empty map. Hermes still starts (fail-open).
- A second `fetch()` while the same lease lives returns an empty map: direct
  secrets are handed out once and zeroized. A new set requires a renewal (a new
  Telegram approval).
- The plugin does not write to `os.environ`, does not log values, and does not
  retain them after returning.
- The activity hook only sends `POST /activity`; it never reads or prints a
  secret and never waits for a human.

## Diagnostics

```bash
# health: version, lease expiry, route names — no values
python secrets_hcl.py --socket '\\.\pipe\hcl-hermes' --health

# one-shot direct secrets; this prints values to the terminal
python secrets_hcl.py --socket '\\.\pipe\hcl-hermes'
```

Exit code `4` means the broker is unavailable; `0` means a response was
received.

Printing secrets sends them to terminal scrollback and possibly shell history.
Use the plugin for normal operation; use the CLI only for diagnosis.
