# Vault and tokens

## Master key

`install-server.sh` creates `/etc/hermes-crypto-lock/server.env` with
`HERMES_MASTER_KEY` (32 random bytes, base64). The file is `0600`/`0640
root:hermes-crypto-lock` and is loaded by systemd, not exported into a shell.

Losing the key means losing every vault. Back it up separately from the vault
files; keeping both on the same host defeats the purpose.

## Create a vault

The vault is created from JSON on `stdin`; no plaintext file is written:

```bash
printf '%s' '{"direct_secrets":{"LOCAL_DB_PASS":"..."},"proxy_secrets":{"OPENAI_API_KEY":"sk-..."}}' \
  | sudo runuser -u hermes-crypto-lock -- bash -c '
      set -a; . /etc/hermes-crypto-lock/server.env; set +a
      hcl-server --config /etc/hermes-crypto-lock/server.yaml \
        vault create --client hermes-win-prod-01 --stdin'
```

Run `vault create/update/set` as the **service user**, otherwise the file is
owned by root and the server rejects the hot reload.

## Update and inspect

```bash
# add or replace one proxy secret without echoing it
sudo runuser -u hermes-crypto-lock -- bash -c '
  set -a; . /etc/hermes-crypto-lock/server.env; set +a
  hcl-server --config /etc/hermes-crypto-lock/server.yaml \
    vault set --client hermes-win-prod-01 --proxy OPENAI_API_KEY'

# header only: counts, generation, salt — no decryption
sudo runuser -u hermes-crypto-lock -- bash -c '
  set -a; . /etc/hermes-crypto-lock/server.env; set +a
  hcl-server --config /etc/hermes-crypto-lock/server.yaml \
    vault show-meta --client hermes-win-prod-01'

# verify the file can be decrypted with the current key
sudo runuser -u hermes-crypto-lock -- bash -c '
  set -a; . /etc/hermes-crypto-lock/server.env; set +a
  hcl-server --config /etc/hermes-crypto-lock/server.yaml check'
```

`vault show-meta` prints `format_version`, not the crate version.

## Client token

```bash
hcl-server token new --client hermes-win-prod-01
```

The token is printed once on `stdout`; the `blake3$...` hash goes to `stderr`.
Put the hash in `auth_token_hash` and give the token to the client. The server
never stores the token itself.

## Rotation

1. `token new --client <id>`.
2. Update `auth_token_hash` in `server.yaml`.
3. Reload the server (`systemctl reload hcl-server` or send `SIGHUP`).
4. Install the new token on the client and restart the broker.

Old tokens stop working at reload. Active leases are not affected; revoke them
explicitly if the host is suspect.
