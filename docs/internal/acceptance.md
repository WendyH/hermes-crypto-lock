# Acceptance status

The normative matrix is [`specs/acceptance.md`](../../specs/acceptance.md)
(AC-01…AC-50). This page records what is actually verified, so the public docs
do not overclaim.

## Automated

Covered by `cargo test --workspace` and the installer tests:

- crypto vectors and vault tamper cases;
- session lifecycle, parallel status, ack, cancel;
- approval authorization and stale callbacks;
- lease expiry, revocation, IP binding, rate limits;
- proxy flow, SSE, header injection;
- broker IPC, `--token`, `--secrets`, zeroization;
- installer helper parsing (PowerShell).

## Partially covered

These criteria have a test or a CI check, but not the full claim in
`specs/acceptance.md`: AC-02 (only `shared` routing has a unit test), AC-36
(static CRT and PE subsystem are not asserted), AC-43 (exit code is checked,
wall-clock time is not).

## Manual

These are exercised manually, not in CI. The author's deployment (Hermes Agent
runs on HCL) has completed the full Telegram approval cycle; no reproducible
transcript is stored in this repository.

- a full session against a real Telegram bot;
- a real upstream provider through the proxy;
- Windows scheduled-task registration on a clean VM.

## Not done

- A recorded live Telegram end-to-end run is **not** part of this repository.
  Run it as an operational acceptance step on your own bot before trusting a
  production deployment.
- macOS and ARM64 builds.
- Soak, fuzzing and long-running memory measurements.

## How to run the live check

1. Configure a bot and one client profile.
2. Start the server and the client.
3. Approve the request in Telegram.
4. Confirm `--token` returns a lease and the proxy call succeeds.
5. Press Revoke and confirm the next call fails with `lease_expired_or_revoked`.

Record the date, versions and result in your own operations log. Do not commit
bot tokens, lease tokens or vault files.
