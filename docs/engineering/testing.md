# Testing

## What runs

`cargo test --workspace` runs unit tests and integration tests in each crate.
The suite covers:

- RFC 7748 / RFC 5869 / NIST AES-GCM vectors;
- the `HCL1` header and AAD tamper cases;
- session state transitions, parallel `status`, `ack`, cancellation;
- approval authorization (wrong user, wrong chat, stale callback);
- lease expiry, revocation, IP binding, rate limits;
- the full proxy flow, including SSE and header injection;
- broker IPC, `--token`, `--secrets`, zeroization and oversized responses;
- model catalog qualification for duplicate ids across routes and provider-qualified routing;
- OpenCode relay parser/pin/URL unit tests (`node --test integrations/opencode/hcl-lease-plugin/test/relay.test.js`);
- installer helper parsing (PowerShell tests, separate).

## What is not automated

- A full cycle against a live Telegram bot. It has been exercised manually in the
  author's deployment (Hermes Agent runs on it), but there is no reproducible
  transcript or CI job; run it as an operational acceptance step.
- macOS and ARM64.
- A real upstream provider in CI. The proxy tests use a local stub.
- Long-running soak or fuzzing.

## Running one area

```bash
cargo test -p hcl-core
cargo test -p vault-server --test api_flow
cargo test -p vault-client --test broker
cargo test -p telegram-gateway
```

## Test conventions

- A test name is a sentence: `a_revoked_lease_stops_issuing_tokens`.
- Timings are asserted only where the contract promises a bound; otherwise the
  test would be flaky.
- A test that needs a network service is ignored or gated, never silently green.
- `specs/acceptance.md` maps AC ids to test names. If you rename a test, update
  the matrix.

## CI

`.github/workflows/ci.yml` runs:

- `spec graph` — `python scripts/validate_specs.py`;
- `test (ubuntu-latest)` and `test (windows-latest)`;
- `cargo audit`, now blocking.

The release workflow builds on a tag and publishes the artifacts.
