# Documentation

Choose the path that matches what you are doing.

**Language:** the front door, user guides, admin checklists and engineering
summaries are English. The deep normative material is Russian: `specs/*.md`,
`crates/*/SPEC.md`, [architecture](engineering/architecture.md),
[product](engineering/product.md), [glossary](reference/glossary.md), and the two
detailed server runbooks [install](admin/install.md) and
[operations](admin/operations.md). English pages summarise those specs and link
to them; commands, paths and configuration keys are identical in both languages.

## I want to use it

You run an AI agent and an administrator has already set up the vault server.

- [Quickstart](user/quickstart.md) — four values, one installer, one approval.
- [Install the client](user/install.md) — one binary, one join code, no admin
  rights.
- [Client settings](user/client-settings.md) — renewal, logging, and what
  `hcl status` means when the lease is gone.
- [The approval card](user/approval-card.md) — what the person in Telegram sees,
  and how to switch its language.
- [How approval works](user/how-approval-works.md) — what the Telegram message
  means and what each button does.
- [What is protected](user/what-is-protected.md) — the honest boundary.
- [FAQ](user/faq.md)
- [Troubleshooting](user/troubleshooting.md) — by symptom.

## I run the server

- [Install server and client](admin/install.md) — the full guide.
- [Operations](admin/operations.md) — keys, vault, rotation, revoke, backup,
  upgrade, uninstall.
- [Telegram bot](admin/telegram-bot.md)
- [TLS and pinning](admin/tls-and-pinning.md)
- [Vault and tokens](admin/vault-and-tokens.md)
- [Monitoring](admin/monitoring.md)
- [Hardening](admin/hardening.md)

## I read code, specs or threat models

- [Engineering index](engineering/index.md)
- [Second client on a stand migrated from 1.2.x](engineering/second-client-on-an-inherited-stand.md)
- [Architecture](engineering/architecture.md)
- [Threat model](engineering/threat-model.md)
- [Crypto protocol](engineering/crypto-protocol.md)
- [API](engineering/api.md)
- [Configuration](engineering/configuration.md)
- [Client CLI and exit codes](engineering/client-cli.md)
- [Hermes integration](engineering/hermes-integration.md)
- [OpenCode integration](engineering/integrations/opencode.md)
- [Development](engineering/development.md)
- [Testing](engineering/testing.md)
- [Release process](engineering/release.md)
- [Design decisions](internal/decisions.md) — licence, modes, release history

## Reference

- [Glossary](reference/glossary.md)
- [Error codes](reference/error-codes.md)
- [Exit codes](reference/exit-codes.md)
- [Compatibility](reference/compatibility.md)
