# Hermes Crypto Lock — release archive

This folder is a self-contained build. Full documentation:
<https://github.com/WendyH/hermes-crypto-lock/tree/main/docs>.

## Layout

| Path | Contents |
| --- | --- |
| `bin/hcl` | unified 2.0 CLI: server, client, broker (both archives) |
| `bin/hcl-server` | vault server, API, proxy, admin CLI (Linux archive only) |
| `bin/vault-client` | one-shot client, broker, `--token` / `--secrets` (both archives; thin wrapper) |
| `deploy/install.sh` | Linux server one-liner for 2.0 (`hcl server setup` + systemd unit) |
| `deploy/install-server.sh` | Linux server installer (systemd) |
| `deploy/install-client.sh` | Linux client installer |
| `deploy/install-client.ps1` | Windows client installer (needs `install-helpers.ps1`) |
| `deploy/install-hcl.ps1` | Windows client one-liner for 2.0 (`hcl` + per-user broker) |
| `deploy/install-hcl-client.sh` | Linux client one-liner for 2.0 (`hcl` + systemd user unit) |
| `deploy/systemd/` | systemd units; `.in` files are filled by the installer |
| `deploy/windows/` | scheduled-task registration for the broker |
| `deploy/server.example.yaml` | server config reference |
| `deploy/vault.example.yaml` | client/broker config reference |
| `integrations/hermes/` | Hermes secret-source plugin |
| `README.md` | project overview |

## Install

2.0 alpha server (Linux, root) — one line, token from the environment:

```bash
export HCL_TELEGRAM_BOT_TOKEN='...'
curl -fsSL https://raw.githubusercontent.com/WendyH/hermes-crypto-lock/main/deploy/install.sh \
  | sudo bash -s -- --url https://203.0.113.10:9443 \
      --chat-id 123456789 --approvers 123456789
```

The script downloads `bin/hcl`, creates `/etc/hermes-crypto-lock/config.toml`
and `/var/lib/hermes-crypto-lock`, installs the `hcl.service` unit and starts it.
It does not re-run setup on upgrades and never restarts an existing service.

2.0 alpha client (Windows, per-user, no admin):

```powershell
irm https://raw.githubusercontent.com/WendyH/hermes-crypto-lock/main/deploy/install-hcl.ps1 -OutFile install-hcl.ps1
.\install-hcl.ps1 -JoinUri "hcl://enroll/..."
# or device login:
.\install-hcl.ps1 -ServerUrl https://203.0.113.10:9443 -Pin ... `
  -ClientId hcl-win-prod-02 -CaFile cert.pem
```

It installs `hcl.exe` under `%LOCALAPPDATA%\HCL\bin`, joins or logs in, installs
the per-user `HCL-Broker` task and runs `hcl doctor`. Pass `-NoBroker` to skip
the task, `-SkipJoin` to only install the binary, `-Force` to replace a config.

2.0 alpha client (Linux, per-user, no root):

```bash
curl -fsSL https://raw.githubusercontent.com/WendyH/hermes-crypto-lock/main/deploy/install-hcl-client.sh \
  | bash -s -- --join "hcl://enroll/..."
# or device login:
./install-hcl-client.sh --server https://203.0.113.10:9443 --pin ... \
  --client-id pc-01 --ca cert.pem
```

It installs `~/.local/bin/hcl`, joins or logs in, installs the systemd user
unit and runs `hcl doctor`. Same `--no-broker`, `--skip-join`, `--force`,
`--no-path` switches.

1.2 server (Linux, root):

```bash
sudo bash deploy/install-server.sh --version 1.2.0
```

Client (Linux):

```bash
sudo bash deploy/install-client.sh --version 1.2.0 --broker --user "$USER"
```

Client (Windows, PowerShell as Administrator, both files in one folder):

```powershell
.\install-client.ps1 -Version 1.2.0
```

The installers verify `SHA256SUMS`; they do not verify a cryptographic
signature.

## Verify

```bash
sha256sum -c SHA256SUMS
```

## License

WTFPL v2. Third-party dependencies keep their own licenses.
