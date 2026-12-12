# Vault and tokens (2.0)

## Master key

`hcl server setup` creates `<config-dir>/master.key` — 32 random bytes in
base64. The file is `0600` and owned by the service account. The server and the
admin CLI read it from there; `HERMES_MASTER_KEY` is used only when the file is
absent (manual install). The key never reaches a client host.

A vault is sealed with `(master_key, client_id)`. That means:

- a vault cannot be copied to another client — decryption would fail;
- there is no export: recreating a profile means entering the secret again;
- losing the key loses every vault. Back it up separately from the vault files.

## Secrets

```bash
# proxy secret: the value is prompted without echo
sudo -u hermes-crypto-lock hcl server secret set COMMANDCODE_API_KEY

# from a pipe when a script supplies the value
printf '%s\n' "$KEY" | sudo -u hermes-crypto-lock hcl server secret set COMMANDCODE_API_KEY --stdin

# a direct secret of one client
sudo -u hermes-crypto-lock hcl server secret set LOCAL_DB_PASS --client laptop-01 --kind direct

# names only, never values
sudo -u hermes-crypto-lock hcl server secret ls
sudo -u hermes-crypto-lock hcl server secret rm OPENCODE_GO_KEY --yes
```

Proxy secrets live in the shared providers vault and its template; a new client
gets a copy on `client add`. Direct secrets are delivered to that client in the
envelope and live only in its vault.

Run these commands as the service account: otherwise the vault file becomes
owned by root and the server rejects the hot reload.

## Providers

```bash
sudo -u hermes-crypto-lock hcl server provider add commandcode \
  --upstream https://api.example.com/provider/ \
  --secret COMMANDCODE_API_KEY \
  --path-prefix /v1/ --methods GET,POST
```

`--secret` is the name of a vault secret, not its value. A provider is global:
clients get its routes from `[defaults] providers`, while the key itself stays on
the server.

## Client tokens

```bash
# a new client: prints a one-time join URI that carries the token
sudo -u hermes-crypto-lock hcl server client add laptop-01 --allow 203.0.113.20/32 --json

# reserve the id for device login (no token in the output)
sudo -u hermes-crypto-lock hcl server client add laptop-01 --allow 203.0.113.20/32 --pending

# a new token for an existing client
sudo -u hermes-crypto-lock hcl server client rotate laptop-01 --json
```

The server stores only a `blake3$...` hash of the token. The token itself exists
in two places: the command output (once) and the client's `client.toml`.

## Rotation

1. `hcl server client rotate <id>` — prints a new `hcl://join/...`.
2. Deliver the code to the client as a file (never through chat) and run
   `hcl install --join '...' --force` there.
3. The old token stops working immediately; the client's active lease is revoked
   when the config reloads, so one new approval is required.

`rotate` affects **every** copy of the token, including old configs and fallback
installations. A second machine needs `client add` with a new id, not `rotate`.
