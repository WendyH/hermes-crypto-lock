# Release process

## Versioning

Semantic versioning for the binaries and the wire contract. A change to the
`HCL1` format, the envelope schema or the API that breaks a deployed client is a
major change. Additive fields are minor.

The workspace version lives in `Cargo.toml` under `[workspace.package]`; crate
manifests inherit it. `plugin.yaml` carries its own version and must be bumped
with the plugin.

## Checklist

1. Update `CHANGELOG.md` (user-visible effects, not commit titles).
2. Bump `[workspace.package].version`, `integrations/hermes/hcl/plugin.yaml`
   and `integrations/opencode/hcl-lease-plugin/package.json`.
3. Run the local gate from `CONTRIBUTING.md`.
4. Tag `vX.Y.Z` and push the tag.
5. The release workflow builds Linux and Windows, packages the installers,
   examples, Hermes plugin and OpenCode relay, writes `SHA256SUMS`, and
   publishes the GitHub release.
6. Verify the release from a clean host: download the assets, run the installer,
   confirm the checksum and a health check.

## Artifacts

- `hermes-crypto-lock-<version>-x86_64-unknown-linux-gnu.tar.gz`
- `hermes-crypto-lock-<version>-x86_64-pc-windows-msvc.zip`
- `install.sh` (server), `install-hcl.ps1` (Windows client),
  `install-hcl-client.sh` (Linux client)
- `SHA256SUMS`

## Integrity

The installers verify the SHA-256 checksum from `SHA256SUMS`. They do **not**
verify a cryptographic signature. Do not describe the check as a signature.

If signing is added later, publish the public key and the signature as separate
assets and make the installer verify them before extraction.

## Rollback

- Keep the previous release assets and the previous `config.toml` /
  `client.toml`.
- A downgrade must not change the vault format; if it does, restore the backup
  instead.
- Revoke client tokens that were issued for the bad release.
