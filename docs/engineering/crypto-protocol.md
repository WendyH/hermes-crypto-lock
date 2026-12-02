# Crypto protocol

This is a summary. The normative document is
[`specs/crypto-protocol.md`](../../specs/crypto-protocol.md); if the two differ,
the spec wins.

## Primitives

| Purpose | Primitive |
| --- | --- |
| Key agreement | X25519 (`x25519-dalek` 3.x) |
| Key derivation | HKDF-SHA256 |
| Payload encryption | AES-256-GCM |
| Token hashing | BLAKE3-256 |
| Encoding | base64url without padding |

Both sides generate an X25519 key pair per session. The client sends its public
key in `init`; the server returns its public key and a 32-byte salt. The shared
secret is derived with HKDF using a domain-separated `info` string that includes
`client_id`. The session key encrypts exactly one envelope.

The private key is held as `StaticSecret` in memory but is used once per session
and zeroized afterwards. It is not serialized.

## Envelope

The plaintext payload is a JSON object:

```json
{
  "client_id": "hermes-win-prod-01",
  "issued_at": "2026-01-01T12:00:00Z",
  "lease_expires_at": "2026-01-01T20:00:00Z",
  "secrets": {"LOCAL_DB_PASS": "..."},
  "proxies": {
    "openai": {
      "base_url": "https://vault.example.com:8443/proxy/openai/v1",
      "lease_token": "hcl_lease_..."
    }
  },
  "schema_version": 1
}
```

For a `direct`-only profile, `proxies` is empty and `lease_expires_at` is
`null`; the broker keeps its copy until the process stops or the approver
revokes it. A copy already delivered to the consumer is outside the broker's
control.

The AAD binds `client_id`, `session_id`, `pk_c`, `pk_s` and the salt. A different
session or key produces a decryption failure, not a partial payload.

## Vault container `HCL1`

```text
offset  size  field
0       4     magic "HCL1"
4       1     format_version
5       1     alg_id
6       2     direct_count (u16 BE)
8       2     proxy_count  (u16 BE)
10      2     reserved
12      4     generation (u32 BE)
16      16    file_salt
32      12    nonce
44      ...   ciphertext || tag
```

The header is authenticated as AAD, so counts and generation cannot be changed
without breaking decryption. `vault show-meta` prints the header without
decrypting.

## What the protocol does not protect

- A compromised server or master key.
- A malicious client that legitimately obtains a lease.
- Traffic content after the proxy forwards it.
- The agent host's own secrets.

## Test vectors

RFC 7748 (X25519), RFC 5869 (HKDF) and NIST AES-GCM vectors are covered in
`crates/hcl-core/tests/`. The vault round-trip and tamper cases are in the same
crate.
