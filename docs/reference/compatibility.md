# Compatibility

## Platforms

| Platform | Server | Client | Status |
| --- | --- | --- | --- |
| Linux x86_64 | yes | yes | built and tested in CI |
| Windows x86_64 | no (server is Linux/systemd) | yes | built and tested in CI |
| macOS | no | no | not built or tested |
| ARM64 | no | no | not published |

The server is a Linux systemd service. The client runs on Linux and Windows.

## Versions

- Workspace version: `1.2.5`.
- Wire schema: `schema_version: 1`.
- API (OpenAPI): `1.2.0` — `GET /api/v1/models` (1.1.0) and the
  `model_not_in_catalog` error code (1.2.0) were added additively; every 1.0.0
  operation is unchanged.
- Server config schema: `version: 1` and `version: 2` (v2 adds `model_catalog`
  and `models_source`). A v2 profile whose catalog has `reject_unknown_models:
  true` (the default) refuses unknown `model` values with `400
  model_not_in_catalog`; `reject_unknown_models: false` or `max_inspect_bytes: 0`
  restores the blind pass-through. A v2 file is not readable by a 1.2.0 server,
  so keep a v1 copy before downgrading.
- Vault format: `HCL1`, `format_version: 1`.
- Hermes plugin: `1.2.5`, `requires_hermes >= 0.22.7`.
- OpenCode relay: tested with OpenCode 2.4.3, Node 20+; since `1.2.5` it sends
  a stable `x-opencode-session` per relay process. The `1.2.5` server also fills
  the header for older clients, so older relays keep working.
- ThinkRail: tested with 0.5.0 / pi 1.6.1 / Bun 1.4.4 on Windows.

A change to the envelope schema, the `HCL1` layout or the API that breaks a
deployed client is a major version change. Additive optional fields are minor.

## TLS

- TLS 1.2 minimum; TLS 1.3 preferred.
- The client always verifies the SPKI pin. There is no "insecure" switch.
- A private CA requires `ca_file` and `verify_platform_roots: false`.

## Hermes

The plugin uses IPC v1 over a Unix socket or a Windows named pipe. The socket is
`0600`; the broker and Hermes must run as the same account. The request line is
limited to 256 KiB (64 KiB before the catalog request was added).

## OpenCode

Tested with 2.4.3. The plugin relies on the V2 `plugins` key and a loopback
relay; a future OpenCode release may change the plugin API. Pin the tested
version if your setup is critical.

## Upgrade notes

- The installer verifies a SHA-256 checksum, not a signature.
- `vault.yaml` and `server.yaml` are not overwritten by an upgrade.
- Active leases survive a client restart only if the broker keeps running; a
  server restart drops all in-memory leases.
