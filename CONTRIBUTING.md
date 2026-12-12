# Contributing

Thanks for taking the time to improve Hermes Crypto Lock.

## Before you start

- Read `docs/engineering/architecture.md` and `docs/engineering/threat-model.md`.
- For a security issue, follow `SECURITY.md` instead of opening a public issue.
- For a large change, open an issue first so the design can be discussed.

## Local gate

The repository must pass all of these before a pull request is ready:

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo build --release --workspace
python scripts/validate_specs.py
cargo audit
```

PowerShell installer tests:

```bash
bash deploy/tests/install-client.test.sh
```

```powershell
pwsh -File deploy/tests/install-client-params.tests.ps1
pwsh -File deploy/tests/install-helpers.tests.ps1
```

If a command is not available on your platform, say so in the pull request and
explain what you ran instead.

## Documentation changes

- One source of truth per fact: install commands live in `docs/admin/`, the
  error catalogue in `docs/reference/error-codes.md`.
- Use shaped placeholders (`hcl_v1_...`, `hcl_lease_...`, `<server>`,
  `<client_id>`), never `***` or `«redacted»`.
- Do not add real hostnames, IP addresses, personal paths or dated backups.
- Update `docs/internal/acceptance.md` when behaviour or a test changes.

## Commits and pull requests

- Keep commits focused; explain the why in the message.
- Add a test for a behaviour change. A documentation-only change does not need
  one, but must pass the link and spec checks.
- Do not include secrets, vault files, `.env` files or release artifacts.
- By contributing you agree that your contribution is licensed under the WTFPL
  (see `LICENSE`).
