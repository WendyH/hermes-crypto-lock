# Threat model

## Trusted

- The `vault-server` process and its configuration.
- The Telegram Bot API as a **delivery channel** (TLS); not its content.
- The approver as the only source of an approval decision.

## Untrusted

- The filesystem and memory of the agent host.
- Any local administrator of that host.
- The network between the host and the server.
- Other tenants of the same server.

## Threats

| # | Threat | Mechanism | Residual risk |
| --- | --- | --- | --- |
| 1 | Reading files on the host (backup, RDP admin) | No provider secret on disk; `stdout` goes into the agent's pipe | The client `auth_token` is on the host: it can trigger approval spam, but cannot obtain a secret without an approver. Revoke the token. |
| 2 | MITM with a substituted system CA | Mandatory SPKI pin after normal chain validation | An attacker who can rewrite the client config can also rewrite the pin; protect the config with ACLs. |
| 3 | Memory dump of the agent or client by a local admin | In `proxy` mode the real key is never in host memory, only a lease token bound to the host IP and revocable in Telegram. In `direct` mode `zeroize` in `vault-client` narrows the copy window, but the consuming process still holds the value. | A malicious admin can use a stolen proxy lease token from the same host until expiry or revocation; `direct` values in the agent's memory remain readable to root/SYSTEM until that process exits or the provider key is rotated; revoking stops new deliveries but cannot recall a copy. |
| 4 | Using the server as an open proxy (SSRF) after token theft | Routes are declarative: fixed `upstream_url`, allowlisted methods and path prefix. Arbitrary URLs are impossible. | Calls inside the allowed API (e.g. token generation) until revocation or rate limit. |
| 5 | Core dump and swap | `RLIMIT_CORE=0`, `PR_SET_DUMPABLE=0` on Linux, WER dialog disabled on Windows | The OS swap file is outside the client's control; for `proxy` secrets a swap leak becomes useless after the lease TTL. |
| 6 | Disk or snapshot theft | Vault files are encrypted; the master key is only in server memory | A server memory dump or reading the process environment yields the master key. |
| 7 | Replay of an intercepted envelope or a network break | AAD binds the key, both public keys, `session_id` and `client_id`; repeat `GET /status` before `ack` returns the same ciphertext under the one-time `pk_c`; after `ack` it is `410`. | None without `sk_c` in that client process. |
| 8 | A stranger in the Telegram chat presses Approve/Revoke | Session/lease lookup by `approval_ref`, then `from.id ∈ approver_ids` and the profile's `chat_id`. | A compromised approver account acts as the approver. |
| 9 | Brute force of `auth_token` / `lease_token` and DoS on verification | 256-bit CSPRNG tokens, constant-time BLAKE3-256, `10 init/min` per profile | No practical brute force or CPU/OOM DoS. |
| 10 | Secret leakage through logs | Logs go to stderr/file; values are redacted; `Debug` never prints secret contents | Third-party crates that log request bodies must be excluded in dependency review. |
| 11 | Reverse engineering the client | `strip`, LTO, `panic = "abort"`, no symbols | A determined attacker recovers the logic; anti-debug is a deterrent, not a boundary. |
| 12 | Approval after the client gave up | `expires_at` plus `DELETE` on cancellation | If the client is killed with `SIGKILL`, the session lives until TTL (2 min) and never becomes `consumed` without `ack`. |
| 13 | Phishing: a look-alike bot asks to approve | Dedicated bot for sensitive tenants; a stable bot name | Social engineering is not solved technically. |

## Bootstrap secret cache

`platform_secrets` (the Telegram bot token) are the only secrets the broker writes
to disk, and only when `cache_platform_secrets` is on (default). The point is
unattended recovery: after a reboot the card that restores access is delivered to
Telegram, so the gateway must be able to start before any lease exists.

- Windows: `CryptProtectData` (DPAPI) under the user's profile. Another account
  cannot decrypt or forge the blob; the user's own malware could, as it could
  read `client.toml` with the long-lived auth token.
- POSIX: `0600` file in `$XDG_STATE_HOME/hcl` (no DPAPI equivalent). This is a
  deliberate best-effort step, documented rather than hidden.
- An explicit revoke clears both the in-memory maps and the file, so a decision
  is not undone by the next restart.
- The cache never holds provider keys or one-shot direct secrets.

## Invariants

A violation of any of these is a defect, not a configuration choice.

1. A plaintext `proxy` secret exists only in `vault-server` RAM and never leaves
   the server — not in `status`, not in an error header, not in a log.
2. A plaintext `direct` secret exists only in `vault-server` RAM (between vault
   decryption and re-encryption) and in `vault-client` RAM (between decryption
   and writing to `stdout`).
3. No secret byte reaches disk on either side: no temp file (including the admin
   CLI that reads `stdin`), no log, no config.
4. Issuing and activating a `lease_token` requires `state = approved`. Every
   other state, including a Telegram delivery failure, is a refusal.
5. The vault is not decrypted before the session is `approved`; Telegram
   metadata comes from the authenticated `HCL1` header.
6. The session payload is encrypted under the client process's one-time `pk_c`;
   after `ack` (or `expires_at`) the envelope is destroyed and the session is
   `consumed`.
7. Every `lease_token` is bound to `client_id`, the profile's allowed
   `UpstreamRoute` list and the host IP (`peer_ip` / `allowed_cidrs`), and is
   invalidated immediately by Revoke or by disabling the profile.
8. A tenant's vault is decrypted with a key derived from the master key and
   `client_id`; the same file key is never used for two tenants.
9. The client's `stdout` contains exactly one JSON object and nothing else.
   Diagnostics go to `stderr` and the OS cache directory.
10. `approval_ref` is random and lives in server memory; the Telegram message
    contains nothing that can issue a secret without the server.
11. The client's X25519 private key exists only in RAM, is never serialized, and
    is zeroized on exit.

## The main residual risk

On a host with other local administrators, the strongest mode is `proxy`: the
real key never enters host memory, and a memory dump yields only a lease token
bound to that host, route and time. In `direct` mode, an administrator with
kernel rights can read the secret from the agent's memory while it is in use.
This difference is a design choice, not a bug.
