# Exit codes

`vault-client` uses a small, stable set of exit codes. Scripts should branch on
the number, not on stderr text.

| Code | Name | Meaning | Typical action |
| ---: | --- | --- | --- |
| 0 | Success | lease issued and output written | none |
| 1 | Internal | unexpected local failure | report a bug with the log |
| 2 | Config | config is syntactically or semantically invalid | fix `client.toml` |
| 3 | Config missing | config file not found | pass `--config` or install the default |
| 4 | Network | server unreachable or broker socket missing | check URL, firewall, broker |
| 5 | Auth | auth token rejected | re-issue the token |
| 6 | Denied | approver pressed Deny | do not retry in a loop; `--renew` or a broker restart starts a new decision |
| 7 | Timeout | no decision before the deadline (silence = denial) | nothing retries on a timer; a new chat message or `--renew` asks again |
| 8 | Crypto | pin mismatch, decryption failure, bad key | check the pin and the server certificate |
| 9 | Session closed | session consumed, cancelled or lost (including server restart) | start a new session |
| 10 | Rate limited | server asked the client to slow down | wait and retry with backoff |

## Notes

- `--token` and `--secrets` return `5` when the broker has no active lease; the
  broker maps that to `lease_expired_or_revoked`. They never start an approval
  on their own.
- `--activity` always exits `0` when the broker answers, printing its state
  (`active`, `pending`, `requested`, `unanswered`, `denied`). It is a signal,
  not an access check.
- A server restart loses in-memory sessions; the next status call returns
  `session_closed`, so the client exits `9`, not `7`.
- A wrong TLS pin exits `8` before any request is sent.
- `stdout` is empty on every non-zero exit; diagnostics are on `stderr`.
