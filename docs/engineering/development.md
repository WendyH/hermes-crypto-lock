# Development

## Requirements

- Rust 1.85+ (the workspace pins `rust-version = "1.85"`)
- Python 3.10+ for `scripts/validate_specs.py` and `PyYAML`
- Linux or Windows; the test suite runs on both in CI

## Build

```bash
cargo build --workspace
cargo build --release -p vault-server -p vault-client
```

The binaries are `hcl-server` and `vault-client`.

## Local gate

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
python scripts/validate_specs.py
cargo audit
```

The installer tests are separate:

```bash
bash deploy/tests/install-client.test.sh
```

```powershell
pwsh -File deploy/tests/install-client-params.tests.ps1
pwsh -File deploy/tests/install-helpers.tests.ps1
```

## Layout

| Crate | Responsibility |
| --- | --- |
| `hcl-core` | primitives, vault, wire types, IDs, tokens |
| `hcl-config` | serde schemas and validation |
| `vault-server` | API, sessions, leases, proxy, admin CLI |
| `vault-client` | delivery, broker, IPC client |
| `telegram-gateway` | Bot API polling, rendering, callbacks |
| `approval` | approval channel trait and types |

`specs/` holds the normative contracts; `crates/*/SPEC.md` holds module-level
notes. When code and prose disagree, the code plus a test is the bug report; fix
one of them in the same change.

## Style

- No `unsafe` in the workspace (the crates forbid it).
- Secrets use `secrecy`/`zeroize`; never format them with `Debug`.
- The client's `stdout` stays a single JSON object.
- New behaviour needs a test; a doc-only change needs a link check.

## Docs

- User and admin docs are in `docs/user` and `docs/admin`.
- Engineering docs are in `docs/engineering`.
- Run the link check before committing: `python scripts/validate_specs.py`
  checks local links in spec files; use `lychee` for the whole tree if
  available.
