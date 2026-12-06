# Quickstart

This page is for the person using an AI agent, not the person running the vault
server. You need four values from your administrator and about five minutes.

## What to ask your administrator

- **Server URL**, for example `https://vault.example.com:8443`.
- **Your client ID**, for example `hermes-win-prod-01`.
- **Auth token**, starting with `hcl_v1_`.
- **TLS pin** (43-character base64url) and, on a private-CA server, the root
  CA. Since 1.2.2 the Windows installer fetches both from the release assets
  by itself; ask for them only as a fallback.

You do not need the provider API key. That is the point: it stays on the server.

## Windows

Open a **normal** PowerShell window — no Administrator rights are needed (the
installer is per-user: `%LOCALAPPDATA%\HermesCryptoLock`, config in
`%LOCALAPPDATA%\hermes`, autostart via the `HKCU` Run key) — and paste one
command, no files to pre-download:

```powershell
powershell -ExecutionPolicy Bypass -Command "iwr -UseBasicParsing https://raw.githubusercontent.com/WendyH/hermes-crypto-lock/main/deploy/install-client.ps1 -OutFile $env:TEMP\hcl-install.ps1; & $env:TEMP\hcl-install.ps1"
```

For a machine-wide install, run it from an elevated PowerShell with
`-Dest "$env:ProgramFiles\HermesCryptoLock" -ConfigDir "C:\ProgramData\hermes" -RegisterBroker`.

The installer asks for the server URL, your client ID and the auth token
(hidden input), then fetches the root CA and TLS pin published next to the
release and shows their fingerprints for confirmation. It verifies the
release **SHA-256 checksum**, not a cryptographic signature, registers and
starts the broker, waits for you to press **Approve** in the vault bot's
Telegram chat and writes the server model catalog into the Hermes config.

If the release does not publish a CA/pin, pass `-Pin` and `-CaFile`
explicitly. To install without prompts (for several machines):

```powershell
$env:HCL_SERVER_URL = 'https://vault.example.com:8443'
$env:HCL_CLIENT_ID  = 'hermes-win-prod-01'
$env:HCL_AUTH_TOKEN = 'hcl_v1_...'
$env:HCL_PIN        = '...'
$env:HCL_CA_FILE    = 'C:\ProgramData\hermes\tls\server-root-ca.pem'
.\install-client.ps1 -NoPrompt -RegisterBroker
```

To remove the client later, run the uninstaller from an elevated PowerShell
the same one-command way:

```powershell
powershell -ExecutionPolicy Bypass -Command "iwr -UseBasicParsing https://raw.githubusercontent.com/WendyH/hermes-crypto-lock/main/deploy/uninstall-client.ps1 -OutFile $env:TEMP\hcl-uninstall.ps1; & $env:TEMP\hcl-uninstall.ps1"
```

It removes the program, the scheduled task, `vault.yaml`, and the generated
Hermes providers, but never foreign providers or your model choice.

## Linux

```bash
gh release download -R WendyH/hermes-crypto-lock -p install-client.sh
sudo bash install-client.sh --broker --user "$USER"
```

`--user` must be the account that runs the agent: the broker socket is `0600`
and only that account can open it. One command does it all — binary, config,
the `hcl-broker` unit, the Hermes plugin, `plugins.hcl`/`secrets.hcl`, and the
providers generated from the server catalog after you press **Approve**. Pass
`--hermes-home` if Hermes lives elsewhere, or `--skip-hermes` to leave the agent
untouched. To remove: `sudo bash install-client.sh --uninstall` (add `--purge`
to also drop `vault.yaml` and the CA).

## First run

1. Start the agent (or run the command below). The broker asks the server for a
   lease, and the server sends a request to Telegram. Starting the broker alone
   does not send a message.
2. Open the message, check the computer name and address, press **Approve**.
3. Verify that the local broker answers:

   Windows:
   ```powershell
   & "$env:ProgramFiles\HermesCryptoLock\vault-client.exe" --token --route openai `
     --config "$env:ProgramData\hermes\vault.yaml"
   ```

   Linux:
   ```bash
   vault-client --token --route openai --config /etc/hermes-crypto-lock/vault.yaml
   ```

   The answer is one JSON object:

   ```json
   {"access_token":"hcl_lease_...","expires_in":28800}
   ```

   `hcl_lease_...` is a lease token, not the provider key. Pass only the
   `access_token` value to an HTTP client; the whole line is for `key_cmd`.

4. Restart the agent so it picks up the plugin.

## If something does not work

- No Telegram message: check that the broker is running and the bot token is
  configured. See [troubleshooting](troubleshooting.md).
- `401` / `403` / `429`: the [error codes](../reference/error-codes.md) page maps
  each code to the usual cause.
- The agent still asks for an API key: the plugin is not enabled or the agent was
  not restarted.

## What next

- [How approval works](how-approval-works.md)
- [What is protected](what-is-protected.md)
- [FAQ](faq.md)
