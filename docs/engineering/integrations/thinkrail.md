# ThinkRail integration

ThinkRail (and its `pi` runtime) can use an HCL route through a command that
prints one lease token. ThinkRail runs the command through a shell with a
10-second timeout and ignores stderr, so the command must be fast and quiet.

Tested with ThinkRail 0.5.0 / pi 1.6.1 on Windows. Other versions may differ.

## Requirements

- ThinkRail 0.5.0, pi 1.6.1, Bun 1.4.4 (as tested).
- A running HCL broker under the same account as ThinkRail.
- A route on the server with `path_prefix: "/v1/"` and the methods you need.
- `vault-client --token --route <route> --config <path>` returns a token in
  under 10 seconds.

You do **not** need a separate `hcl-lease.ps1`; use `vault-client` directly.

## Provider

In `models.json`, point the provider at the HCL proxy and use a command for
`apiKey`:

```json
{
  "providers": {
    "hcl": {
      "name": "HCL",
      "baseURL": "https://<server>:8443/proxy/opencode/v1",
      "apiKey": "vault-client --token --route opencode --config \"C:\\ProgramData\\hermes\\vault.yaml\"",
      "models": [
        {
          "id": "hy4-flash",
          "name": "hy4-flash-free",
          "contextWindow": 1048576,
          "maxOutputTokens": 65536
        }
      ]
    }
  }
}
```

`apiKey` here is a **command**, not a literal key. ThinkRail executes it and uses
stdout as the bearer value. The output is one JSON object; ThinkRail takes the
token field, so the command must not print anything else.

If your ThinkRail build expects a plain token on stdout, wrap the command:

```powershell
vault-client --token --route opencode --config "C:\ProgramData\hermes\vault.yaml" |
  ConvertFrom-Json | Select-Object -ExpandProperty access_token
```

The wrapper must stay under 10 seconds. A cold `vault-client` start plus a
Telegram approval can exceed that; approve first, then retry.

## Config

`config.json` should reference the same provider and model ids. Keep the
`contextWindow` consistent with `models.json`; do not copy a value from a
different upstream.

## Renewal and revoke

The broker handles renewal; each renewal is a new Telegram decision. Revoke in
Telegram invalidates the lease immediately. ThinkRail does not cache the token
beyond what the provider runtime does, so the next request asks again.

## Security

- The provider key stays on the server; ThinkRail sees a lease token.
- The `apiKey` command runs through a shell. Quote paths; do not put a literal
  key in the command.
- stderr is ignored by ThinkRail; diagnose with the broker log, not the ThinkRail
  output.
- The command line may be visible in the process list. It contains a path, not a
  secret.

## Rollback

Save copies of `models.json`, `config.json` and `auth.json` before editing. To
roll back, restore your copies and remove the HCL provider. There is no
DPAPI backup created by HCL.

## Limitations

- Windows only in the tested configuration.
- The 10-second command timeout is a hard limit; a pending approval will time
  out.
- ThinkRail-specific model lists and costs change upstream; the example is a
  shape, not a catalogue.
