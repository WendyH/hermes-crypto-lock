# Compatibility

## Platforms

| Platform | Server | Client | Status |
| --- | --- | --- | --- |
| Linux x86_64 (glibc ≥ 2.39) | yes | yes | built and tested in CI |
| Linux x86_64 (glibc < 2.39) | no | **no** | the published binary needs a newer glibc; see below |
| Windows x86_64 | no (server is Linux/systemd) | yes | built and tested in CI |
| macOS | no | no | not built or tested |
| ARM64 | no | no | not published |

The server is a Linux systemd service. The client runs on Linux and Windows.

### The published Linux binary needs glibc 2.39

The release job builds on `ubuntu-latest` (currently Ubuntu 24.04), so the
resulting binary links against glibc 2.39 and **does not start** on older
distributions — Debian 12 and Ubuntu 22.04 (glibc 2.36) fail with:

```
/lib/x86_64-linux-gnu/libc.so.6: version `GLIBC_2.39' not found
```

That failure happens *after* the installer has copied the file, so it looks like
"installed, then the command does not run". Check before deploying with
`ldd --version`; if it reports less than 2.39, build from source on the target
(`cargo build --release -p hcl`) or wait for a release built against an older
baseline. Windows and the server build are unaffected.

## Versions

- Workspace version: `2.0.0`.
- Wire schema: `schema_version: 1`.
- Vault format: `HCL1`, `format_version: 1`.
- Hermes plugin: `2.0.0`, `requires_hermes >= 0.22.7`.
- OpenCode relay: tested with OpenCode 2.4.3, Node 20+.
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
limited to 64 KiB.

## OpenCode

Tested with 2.4.3. The plugin relies on the V2 `plugins` key and a loopback
relay; a future OpenCode release may change the plugin API. Pin the tested
version if your setup is critical.

## Upgrade notes

- The installer verifies a SHA-256 checksum, not a signature.
- An existing `client.toml` is kept unless `--force` or `--join` says otherwise.
- Active leases survive a client restart only if the broker keeps running; a
  server restart drops all in-memory leases.
