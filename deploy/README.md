# Hermes Crypto Lock — release archive

Self-contained build. Full documentation:
<https://github.com/WendyH/hermes-crypto-lock/tree/main/docs>.

## Layout

| Path | Contents |
| --- | --- |
| `bin/hcl` | unified CLI: server, client, broker (upstream archives) |
| `bin/hcl-server` | vault server, API and proxy (Linux archive only) |
| `bin/vault-client` | one-shot client and broker wrapper (both archives) |
| `deploy/install.sh` | Linux server installer (`hcl server setup` + systemd unit) |
| `deploy/install-hcl.ps1` | Windows client installer (per-user, no admin) |
| `deploy/install-hcl-client.sh` | Linux client installer (systemd **user** unit) |
| `deploy/systemd/` | systemd units; `.in` files are filled by the installer |
| `deploy/server.example.yaml` | server configuration reference |
| `integrations/hermes/` | Hermes secret-source plugin |
| `README.md` | project overview |

## Install

Server (Linux, root). The bot token comes from the environment, never from argv:

```bash
export HCL_TELEGRAM_BOT_TOKEN='...'
curl -fsSL https://raw.githubusercontent.com/WendyH/hermes-crypto-lock/main/deploy/install.sh \
  | sudo bash -s -- --url https://hcl.example.com:9443 \
      --chat-id 123456789 --approvers 123456789
```

The script installs `bin/hcl`, creates the service account, writes
`/etc/hermes-crypto-lock/config.toml` with `master.key`, and starts
`hcl.service`. Re-running it upgrades the binary and the unit but keeps the
config and does not restart the service.

Client (Windows, per-user, no admin):

```powershell
.\install-hcl.ps1 -JoinUri "hcl://join/..." 
# or device login:
.\install-hcl.ps1 -ServerUrl https://hcl.example.com:9443 -Pin <pin> `
  -ClientId laptop-01 -CaFile cert.pem
```

It installs `hcl.exe` under `%LOCALAPPDATA%\HCL\bin`, adds it to the user
`PATH`, joins or logs in, registers the per-user `HCL-Broker` autostart, installs
the Hermes plugin and runs `hcl doctor`. Flags: `-NoBroker`, `-SkipJoin`,
`-SkipHermes`, `-WaitSeconds`, `-Force`.

Client (Linux, per-user, no root):

```bash
./install-hcl-client.sh --join "hcl://join/..."
# or: ./install-hcl-client.sh --server https://hcl.example.com:9443 \
#       --pin <pin> --client-id laptop-01 --ca cert.pem
```

Both client installers delegate to `hcl install`, so they cannot drift from the
CLI. Details: [`docs/user/install.md`](../docs/user/install.md).
