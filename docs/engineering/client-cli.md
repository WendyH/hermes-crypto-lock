# Client CLI

`vault-client` has six modes. The default is a one-shot delivery: acquire an
approved lease, print the secrets once, exit.

## Modes

| Mode | What it does | Output |
| --- | --- | --- |
| default | one-shot session, wait for approval, print the payload | one JSON object with `secrets` and `proxies` |
| `--broker` | long-lived process, holds the lease in RAM, serves local IPC | no stdout; logs on stderr |
| `--token --route <name>` | asks a running broker for one lease token | `{"access_token":"hcl_lease_...","expires_in":28800}` |
| `--secrets` | asks a running broker for the `direct` secrets once | `{"KEY":"VALUE"}` |
| `--activity` | reports a new message in the agent's chat | `{"state":"active"}` or `pending`/`requested`/`unanswered`/`denied` |
| `--renew` | asks for a new approval and waits for the decision | `{"v":1,"ok":true,"lease_expires_at":"..."}` |
| `--catalog` | asks the broker for the client's model catalog | the catalog document (`version`, `label`, `routes`, `models`) |
| `--write-hermes-config` | projects that catalog into a Hermes `config.yaml` (`--dry-run`, `--pin-thinking`, `--hermes-config <path>`) | a summary object `{ok, target, written, changed, providers, models, diff}` |

`--token`, `--secrets`, `--activity`, `--renew`, `--catalog` and
`--write-hermes-config` require a broker. The last two read the server's
`GET /api/v1/models` over the broker's live lease: no new approval, no secret in
the answer.

`--write-hermes-config` writes only the `providers.<label>[-<route>]` entries it
created (marked `x-hcl-catalog: model-catalog`, a key Hermes ignores) plus
`model`/`agent.reasoning_effort` when the file has none. Unknown blocks, other
providers and an existing model choice survive; a second run is a byte-for-byte
no-op, and `--dry-run` prints the diff on stderr while the file stays untouched.
Credentials are never written: the generated `key_cmd` is
`vault-client --token --route <route> --config <vault.yaml>`, exactly the wiring
in [the Hermes guide](hermes-integration.md). They never
contact the server directly and never print the long-lived provider key.

`--activity` is for integrations that can see the chat: after a request went
unanswered, the first such call opens exactly one new approval. It never mints
a token. `--renew` is the manual override; it is also the only path that
clears an explicit Deny or a Telegram revoke.

## stdout discipline

The client writes **exactly one JSON object** to `stdout` in the default,
`--token` and `--secrets` modes. Everything else — progress, warnings, errors —
goes to `stderr` or the log file. This is what makes it usable as a Hermes
`key_cmd`.

Do not wrap the output in shell text. If you need a single value, parse
`access_token`; do not pass the whole line to an HTTP header.

## Exit codes

| Code | Name | Meaning |
| ---: | --- | --- |
| 0 | Success | lease issued, payload printed |
| 1 | Internal | unexpected local failure |
| 2 | Config | the config is invalid |
| 3 | Config missing | the config file was not found |
| 4 | Network | the server is unreachable |
| 5 | Auth | the auth token was rejected |
| 6 | Denied | the approver pressed Deny |
| 7 | Timeout | no decision before the session deadline (silence counts as a denial) |
| 8 | Crypto | decryption or pinning failed |
| 9 | Session closed | the session was consumed, cancelled or lost |
| 10 | Rate limited | the server asked the client to slow down |

A non-zero exit is a hard failure. Scripts should branch on the code, not on the
message text. See [exit codes](../reference/exit-codes.md).

## Config resolution

`--config <path>` wins. Otherwise `HCL_CLIENT_CONFIG`. Otherwise the OS default:

- Linux: `/etc/hermes-crypto-lock/vault.yaml`
- Windows: `C:\ProgramData\hermes\vault.yaml`

## TLS

The client verifies the platform roots and the SPKI pin. A wrong pin exits with
code 8. A private CA requires `ca_file` and `verify_platform_roots: false`.

## Logging

Default level is `warn`. `--json-logs` switches to structured JSON on stderr.
The log file is in the OS cache directory, not next to the config. It never
contains secret values or lease tokens.
