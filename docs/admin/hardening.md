# Hardening

The defaults are conservative. These are the checks worth doing before exposing
the server to a network.

## Host

- Dedicated Linux host or VM; no interactive users beyond the administrator.
- Full-disk encryption if the host is not physically controlled.
- Firewall: expose only `bind` (usually 9443). `metrics_bind` stays on loopback.
- Automatic security updates for the OS and OpenSSL.

## Service account

- `hcl-server` runs as `hermes-crypto-lock` with `NoNewPrivileges`,
  `ProtectSystem=strict`, `ProtectHome=true` and a read-only config path.
- `/etc/hermes-crypto-lock` is `0750 root:hermes-crypto-lock`.
- `/etc/hermes-crypto-lock/server.env` is `0600` or `0640`, never world-readable.
- Vault files are `0600`, owned by the service account.

## Network

- TLS 1.2 minimum; prefer 1.3.
- Keep `allowed_cidrs` as narrow as possible per client.
- Keep `bind_lease_to_peer_ip: true` unless NAT makes it impossible.
- Rate limits (`init`, `status`, `proxy`) are per client/IP/lease; do not raise
  them to hide a retry loop.

## Agent host

- The broker and the agent run under the **same** account; the socket is `0600`.
- The agent host holds the client auth token, not the provider key. Protect the
  token like a password: it can request leases, though each one still needs
  approval.
- Do not put provider keys in the agent's `.env` "just in case". That defeats the
  deployment.
- On Windows, the scheduled task runs as the same user as Hermes, not LocalSystem.

## Telegram

- Use a dedicated bot for production, or a dedicated chat per trust group.
- `approver_ids` contains people, not the bot.
- Enable 2FA on the Telegram accounts of approvers.
- Revoke the bot token if a phone or session is lost.

## Backups

- Back up the master key **separately** from the vault files.
- Back up `config.toml`, `master.key` and the TLS key — separately from the vaults.
- Test a restore on a clean host before you need it.
