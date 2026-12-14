# Client CLI (2.0)

The client is the `hcl` binary. It never holds a provider key: it asks the local
broker for a lease token, and the broker asks the server (with a human approval)
when the lease is missing or expired.

## Commands

| Command | What it does | Output |
| --- | --- | --- |
| `hcl install --install-self --join …` | install the binary, join, autostart, Hermes wiring | steps on stdout |
| `hcl join <uri>` | write `client.toml`/`client.yaml`/`ca.pem` from a join code | config path |
| `hcl login <url> --pin … --client … --ca …` | device login approved in Telegram | config path |
| `hcl broker` | long-lived process: holds the lease in RAM, serves IPC | logs on stderr |
| `hcl broker --install/--uninstall/--status` | autostart and discovery | status |
| `hcl token --provider <route> [--ensure]` | one lease token for a provider | `{"access_token":"hcl_lease_…","expires_in":…}` |
| `hcl secrets` | the `direct` secrets once | `{"KEY":"VALUE"}` |
| `hcl platform-secret <NAME>` | a startup credential, readable for the whole lease | `{"v":1,"name":…,"value":…}` |
| `hcl activity` | report a new chat message (re-arms one approval) | state |
| `hcl renew` | ask for a new approval and wait | result |
| `hcl status [--json]` | config, lease, broker, routes | human or JSON |
| `hcl doctor [--fix] [--json]` | config, CA, pin, broker, IPC, autostart, Hermes | checks |
| `hcl trust --pin … --ca …` | update the pin/CA after a certificate change | — |
| `hcl write-hermes-config [--dry-run]` | write `hcl-*` providers into Hermes | diff/status |
| `hcl logout` | remove the local config | — |

`hcl token`, `hcl secrets`, `hcl platform-secret`, `hcl activity` and `hcl renew` require a
broker. They never contact the server directly and never print the long-lived provider key.

A **platform secret** is a direct secret named in `platform_secrets` in `client.toml`
(`["TELEGRAM_BOT_TOKEN"]`). The broker keeps it for the whole lease, so a gateway restart
reads the same value without a new approval; everything not listed stays one-shot.

`hcl token --ensure` probes the broker, starts it detached if it is dead, waits
for the pipe and then mints. Hermes' generated `key_cmd` uses it, so a dead
broker is reported with the real exit code instead of a generic failure.

## stdout discipline

`hcl token` writes **exactly one JSON object** to `stdout`; progress, warnings
and errors go to `stderr` and the log. That is what makes it usable as a Hermes
`key_cmd`. Do not wrap the output in shell text: parse `access_token` instead of
passing the whole line to an HTTP header.

## Exit codes

| Code | Name | Meaning |
| ---: | --- | --- |
| 0 | Success | lease issued, payload printed |
| 1 | Internal | unexpected local failure |
| 2 | Config | the config is invalid |
| 3 | Config missing | the config file was not found |
| 4 | Network | the server or broker is unreachable |
| 5 | Auth | the token was rejected, or the lease expired/was revoked |
| 6 | Denied | the approver pressed Deny |
| 7 | Timeout | no decision before the session deadline (silence counts as a denial) |
| 8 | Crypto | decryption or pinning failed |
| 9 | Session closed | the session was consumed, cancelled or lost |
| 10 | Rate limited | the server asked the client to slow down |

A non-zero exit is a hard failure. Scripts should branch on the code, not on the
message text. See [exit codes](../reference/exit-codes.md).

## Config resolution

`--config <path>` wins. Otherwise `HCL_CLIENT_CONFIG`. Otherwise the OS default:

- Windows: `%LOCALAPPDATA%\HCL\client.toml`
- Linux: `~/.config/hcl/client.toml` (`$XDG_CONFIG_HOME/hcl/client.toml`)

`ca.pem`, `client.yaml`, `broker.json` and `last_error.json` live next to it.

## TLS

The client verifies the SPKI pin and, when `ca.pem` is present, the chain
against that CA. A wrong pin exits with code 8. There is no insecure switch.

## Logging

Default level is `warn`. `--json-logs` switches to structured JSON on stderr.
The log file is in the OS cache directory — `%LOCALAPPDATA%\hermes-crypto-lock\
vault-client.log` on Windows, `~/.cache/hermes-crypto-lock/vault-client.log` on
Linux. It never contains secret values or lease tokens.
