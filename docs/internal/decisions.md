# Decisions

This file records the choices made for the public release. It is internal: it
explains why the tree looks the way it does.

## License

WTFPL v2. `license = "WTFPL"` in the workspace, `LICENSE` in the root. The
license is not OSI-approved and has no patent grant; dependencies keep their own
licenses.

## Language

English is the front door (`README.md`, user guides, engineering and security
docs). Russian remains for the two detailed admin runbooks (`docs/admin/install.md`,
`docs/admin/operations.md`); `README.ru.md` mirrors the front door. Bot messages
are Russian in this release; i18n is a product gap, not a docs gap.

## History

The public tree must not contain the old internal runbooks. Publish from a clean
history (a new repository or `git filter-repo`), not by flipping visibility on a
history that contains hostnames, IPs and personal paths.

## Platforms

Linux x86_64 for the server; Linux and Windows x86_64 for the client. macOS and
ARM64 are not claimed until they are built and tested.

## Maturity

`1.1.0` is a working release. The live Telegram approval cycle has been exercised
in the author's deployment (Hermes Agent runs on it); no reproducible transcript
is stored in the repository, and the docs say so instead of claiming a CI E2E.

## Integrations

- Hermes: plugin directory `integrations/hermes/hcl`.
- OpenCode: loopback relay, tested with 2.4.3.
- ThinkRail: uses `vault-client --token` directly; the old `hcl-lease.ps1` is
  gone.

## Docs layout

`docs/user`, `docs/admin`, `docs/engineering`, `docs/reference`,
`docs/internal`. `specs/` stays at the root because it is the normative contract
and the validator's input.
