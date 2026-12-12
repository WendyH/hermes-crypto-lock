# TLS and pinning

The server speaks HTTPS only. The client verifies the platform roots **and** a
SHA-256 pin of the server's SubjectPublicKeyInfo (SPKI). A wrong pin is a hard
failure, not a warning.

## Certificate

Use a leaf certificate with the full chain:

```text
/etc/hermes-crypto-lock/tls/fullchain.pem
/etc/hermes-crypto-lock/tls/privkey.pem
```

The service account must be able to traverse the directory:

```bash
sudo chown root:hermes-crypto-lock /etc/hermes-crypto-lock/tls
sudo chmod 0750 /etc/hermes-crypto-lock/tls
sudo chmod 0640 /etc/hermes-crypto-lock/tls/*
```

`config.example.toml` expects exactly these names. If you use different names,
change `tls.cert_path` and `tls.key_path` together.

A self-signed certificate must be a **leaf** (`CA:FALSE`), not a CA. rustls
rejects `CaUsedAsEndEntity` even if the pin matches.

## Compute the pin

```bash
openssl x509 -in fullchain.pem -noout -pubkey \
  | openssl pkey -pubin -outform DER \
  | openssl dgst -sha256 -binary \
  | base64 | tr '+/' '-_' | tr -d '='
```

The result is 43 base64url characters. Put it in `client.toml`:

```yaml
tls:
  verify_platform_roots: true
  pin_sha256:
    - "<43 chars>"
```

## Private CA

If the server certificate is signed by a CA that is not in the platform store:

```yaml
tls:
  verify_platform_roots: false
  ca_file: "/etc/hermes-crypto-lock/private-ca.pem"
  pin_sha256:
    - "<43 chars>"
```

The CA file is public; the pin still binds the client to one key.

## Rotation

1. Issue the new certificate with the same key pair to keep the pin, or a new key
   pair if you intend to change the pin.
2. Copy `fullchain.pem` / `privkey.pem` into place.
3. `systemctl reload hcl-server` (or restart).
4. Distribute the new pin to clients **before** they reconnect if the key
   changed.

Clients fail closed. There is no "ignore pin" switch.
