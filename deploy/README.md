# Hermes Crypto Lock — release archive

This folder is a self-contained build. Full documentation:
<https://github.com/WendyH/hermes-crypto-lock/tree/main/docs>.

## Layout

| Path | Contents |
| --- | --- |
| `bin/hcl-server` | vault server, API, proxy, admin CLI (Linux archive only) |
| `bin/vault-client` | one-shot client, broker, `--token` / `--secrets` (both archives) |
| `deploy/install-server.sh` | Linux server installer (systemd) |
| `deploy/install-client.sh` | Linux client installer |
| `deploy/install-client.ps1` | Windows client installer (self-contained since 1.2.2) |
| `deploy/uninstall-client.ps1` | Windows client uninstaller (since 1.2.3) |
| `deploy/systemd/` | systemd units; `.in` files are filled by the installer |
| `deploy/windows/` | scheduled-task registration for the broker |
| `deploy/server.example.yaml` | server config reference (schema `version: 1`) |
| `deploy/server.example.v2.yaml` | the same with a per-client model catalog (schema `version: 2`) |
| `deploy/vault.example.yaml` | client/broker config reference |
| `integrations/hermes/` | Hermes secret-source plugin |
| `README.md` | project overview |

## Install

Server (Linux, root):

```bash
sudo bash deploy/install-server.sh --version 1.2.4
```

Client (Linux, one command: binary, config, broker unit, Hermes plugin and
providers):

```bash
sudo bash deploy/install-client.sh --version 1.2.4 --broker --user "$USER"
```

Client (Windows, a normal PowerShell — no Administrator rights needed):

```powershell
.\install-client.ps1 -Version 1.2.4
```

The installers verify `SHA256SUMS`; they do not verify a cryptographic
signature.

## Verify

```bash
sha256sum -c SHA256SUMS
```

## License

WTFPL v2. Third-party dependencies keep their own licenses.
