# Security policy

## Supported versions

Security fixes are provided for the latest `1.x` release. Older releases may
receive a fix at the maintainer's discretion; upgrade before reporting unless
the issue prevents upgrading.

## Reporting a vulnerability

Please do **not** open a public issue for a suspected vulnerability.

Use GitHub's private vulnerability reporting:

<https://github.com/WendyH/hermes-crypto-lock/security/advisories/new>

Include:

- affected version and platform;
- a description of the impact and the attacker model;
- reproduction steps or a proof of concept;
- whether the issue is already public.

Do not include real vault contents, master keys, bot tokens or lease tokens.
Use synthetic values (`hcl_v1_...`, `hcl_lease_...`).

## Scope

In scope:

- the cryptographic protocol and the `HCL1` container;
- the HTTP API, the egress proxy and the lease lifecycle;
- the Telegram approval flow and its authorization checks;
- the local broker (named pipe / Unix socket) and the Hermes plugin;
- the installers and the release artifacts.

Out of scope:

- an attacker who already has root/Administrator or the user's session;
- a compromised Telegram account or bot token;
- a compromised upstream provider;
- denial of service caused by resource exhaustion on a host the attacker
  already controls.

## Disclosure

We aim to acknowledge a report within 3 business days and to publish an
advisory after a fix is available. Credit is given unless you ask otherwise.
