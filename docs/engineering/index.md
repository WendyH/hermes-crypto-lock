# Engineering

This section is for people who will read the code, integrate with the API, or
review the threat model. The user-facing path starts at
[docs/index.md](../index.md).

## Start here

1. [Product and non-goals](product.md) — what the system is for, and what it
   deliberately does not do.
2. [Architecture](architecture.md) — components, trust boundaries, data flow.
3. [Threat model](threat-model.md) — 13 threats, mechanisms, residual risk.
4. [Crypto protocol](crypto-protocol.md) — X25519, HKDF, AES-GCM, `HCL1`.
5. [API](api.md) — seven operations, including the catch-all proxy.
6. [Configuration](configuration.md) — `config.toml` and `client.toml`.
7. [Client CLI](client-cli.md) — modes, stdout discipline, exit codes.

## Integrations

- [Hermes plugin](hermes-integration.md)
- [OpenCode relay](integrations/opencode.md)

## Process

- [Development](development.md)
- [Testing](testing.md)
- [Release](release.md)

## Migrations


- [A second client on a stand migrated from 1.2.x](second-client-on-an-inherited-stand.md)
  — the two places enrolment used to break, and what the code does now.

## Normative specs

The `specs/` directory is the source of truth for the wire contract and the
acceptance matrix. These documents explain and link; they do not override a
normative spec.

| Spec | Contents |
| --- | --- |
| [`specs/api-contract.md`](../../specs/api-contract.md) | operations, states, error codes, retry rules |
| [`specs/crypto-protocol.md`](../../specs/crypto-protocol.md) | primitives, key schedule, vault format, test vectors |
| [`specs/configuration.md`](../../specs/configuration.md) | every field, default, range |
| [`specs/hermes-integration.md`](../../specs/hermes-integration.md) | IPC, plugin, renewal |
| [`specs/acceptance.md`](../../specs/acceptance.md) | AC-01…AC-50 and their status |
| [`specs/openapi.yaml`](../../specs/openapi.yaml) | OpenAPI 3.1 description |
| [`crates/hcl-core/src/lib.rs`](../../crates/hcl-core/src/lib.rs) | crypto, vault container, wire types |
| [`crates/hcl-config/src/lib.rs`](../../crates/hcl-config/src/lib.rs) | config schema and limits |
| [`crates/vault-server/SPEC.md`](../../crates/vault-server/SPEC.md) | server modules and lifecycle |
| [`crates/vault-client/SPEC.md`](../../crates/vault-client/SPEC.md) | client modes and IPC |
| [`crates/telegram-gateway/SPEC.md`](../../crates/telegram-gateway/SPEC.md) | approval channel |
