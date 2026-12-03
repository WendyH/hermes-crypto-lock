# Hermes Crypto Lock

**Keep long-lived API keys off the machines that run AI agents.**

Hermes Crypto Lock (HCL) is a small secrets vault with a human approval step. An
agent asks for a key; you approve the request in Telegram; the agent receives a
short-lived lease instead of the key itself. The real credential never leaves the
vault server, and an egress proxy injects it into outbound requests.

> **Name note:** HCL here means *Hermes Crypto Lock*, not HashiCorp Configuration
> Language. The user-facing command is `hcl`; it runs the server and the client
> in-process. `hcl-server` and `vault-client` remain as thin wrappers for older
> installations.
>
> **v2 alpha:** [`specs/v2-status.md`](specs/v2-status.md) lists what the new `hcl`
> command already does and what is still missing.

## The problem

AI agents usually run with a `.env` file full of provider keys. On a shared host,
anyone with read access to that file — or to the process environment — has your
OpenAI, Anthropic or OpenCode account. Rotating a key means touching every host.

HCL moves the key to one hardened server. In **proxy** mode the agent host holds
only a revocable lease token; the server injects the key into outbound requests.
In **direct** mode the host receives the local secret once over IPC, for tools
that cannot use an HTTP proxy.

- the agent host holds **no long-lived provider key** in either mode;
- every new lease needs a **human decision in Telegram**;
- the approver can **revoke** an active lease immediately;
- the proxy can enforce the route, method and path the key is allowed to reach.

## How it works

```text
 AI agent                vault server                  Telegram
    │                         │                            │
    │ 1. init (X25519 pk)     │                            │
    ├────────────────────────►│ 2. approval request        │
    │                         ├───────────────────────────►│
    │                         │ 3. "Approve" / "Deny"      │
    │                         │◄───────────────────────────┤
    │ 4. one-time envelope    │                            │
    │◄────────────────────────┤                            │
    │ 5. lease token + base_url                            │
    │                         │                            │
    │ 6. GET /proxy/openai/v1/models  (lease token)        │
    ├────────────────────────►│ 7. inject real key         │
    │                         ├───────────────────────────► upstream
```

Steps 5–7 are the `proxy` path. A `direct` session stops after step 4: the
envelope contains the local secret and no proxy lease.

Two delivery modes:

- **proxy** — the agent gets a lease token and a `base_url`; the server injects
  the provider key. Best for HTTP APIs and for agents that should never see the
  secret.
- **direct** — the agent gets the local secret once over a local IPC socket
  from the broker. Best for databases and tools that cannot use an HTTP proxy.
  The value is zeroized by `vault-client` after it is written to `stdout`, but it
  remains in the memory of the process that consumes it until that process exits
  or the upstream credential is rotated. Stopping the broker or revoking the
  lease stops new deliveries, but cannot recall a copy already handed out.
  Direct secrets do not get a proxy-lease TTL.

Both modes are approved in Telegram. The vault is encrypted at rest with
AES-256-GCM under a key derived from the master key with HKDF-SHA256; session
envelopes use X25519 + HKDF-SHA256 + AES-256-GCM. The format is documented in
[the crypto protocol](docs/engineering/crypto-protocol.md).

## What it protects — and what it does not

**Protected:** provider API keys on a host that other people can administer. In
`proxy` mode the host sees a lease, not the key. In `direct` mode the host
receives the secret value for the process that needs it; a local administrator
can read it there. Proxy leases are scoped, expire, and are revocable. A direct
secret has no proxy TTL; revoking the lease stops new deliveries, but cannot
erase a copy already in the agent's memory. Rotate the upstream key if that
matters.

**Not protected:** secrets that already live on the agent host (local passwords,
SSH keys, files). A local administrator can read them while they are in use. HCL
does not claim otherwise.

Also out of scope: a compromised Telegram account or bot token, a compromised
vault server, and an attacker who is already root on the agent host.

## Install

You need:

- a Linux x86_64 host with systemd for the server;
- a TLS certificate for the server name (`fullchain.pem` + `privkey.pem`);
- a Telegram bot and the numeric chat id of the approver;
- a Linux or Windows x86_64 host for each agent.

- **Just want to use it?** Ask your administrator for four values, then follow
  the [user quickstart](docs/user/quickstart.md).
- **Setting up the server?** Start with
  [server installation](docs/admin/install.md).
- **Reading the code?** Start with the
  [engineering index](docs/engineering/index.md).
- **All documentation:** [docs/index.md](docs/index.md).

### 2.0 alpha (one binary)

```bash
export HCL_TELEGRAM_BOT_TOKEN='...'
curl -fsSL https://raw.githubusercontent.com/WendyH/hermes-crypto-lock/main/deploy/install.sh \
  | sudo bash -s -- --url https://203.0.113.10:9443 \
      --chat-id 123456789 --approvers 123456789
```

The server installer downloads `hcl`, writes `/etc/hermes-crypto-lock/config.toml`
and a systemd unit. Provider secrets and clients are added afterwards with
`hcl server provider add`, `hcl server secret set` and `hcl server client add`.
A client either redeems a `hcl://enroll/…` code or asks for approval with
`hcl login https://host:9443 --pin … --client <id> --ca cert.pem`.

On Windows the client installer is per-user (no admin rights):

```powershell
irm https://raw.githubusercontent.com/WendyH/hermes-crypto-lock/main/deploy/install-hcl.ps1 -OutFile install-hcl.ps1
.\install-hcl.ps1 -JoinUri "hcl://enroll/…"
# or: .\install-hcl.ps1 -ServerUrl https://host:9443 -Pin … -ClientId hcl-win-prod-02 -CaFile cert.pem
```

It unpacks `hcl.exe` under `%LOCALAPPDATA%\HCL\bin`, adds it to the user `PATH`,
joins/logs in, installs the per-user `HCL-Broker` task and runs `hcl doctor`.
`specs/v2-status.md` lists what the alpha does and what is still missing.

On Linux the client installer is also per-user:

```bash
curl -fsSL https://raw.githubusercontent.com/WendyH/hermes-crypto-lock/main/deploy/install-hcl-client.sh \
  | bash -s -- --join "hcl://enroll/…"
```

### 1.2 installers

```bash
# get the installers
gh release download v1.2.0 -R WendyH/hermes-crypto-lock \
  -p install-server.sh -p install-client.sh -p install-client.ps1 -p install-helpers.ps1

# server (Linux, root)
sudo bash install-server.sh --version 1.2.0

# client (Linux)
sudo bash install-client.sh --version 1.2.0 --broker --user "$USER"
```

Windows: download `install-client.ps1` and `install-helpers.ps1` into one folder
and run `.\install-client.ps1 -Version 1.2.0` as Administrator.

The installers download the release, verify its SHA-256 checksum, write the
config and, on Windows, install the Hermes plugin. They do **not** verify a
cryptographic signature.

## Status

- Version `2.0.0-alpha.1` (one `hcl` binary, TOML, single-use enrollment) on top of
  the shipped `1.2.0`; Linux x86_64 server and Linux/Windows x86_64 clients.
- 155 tests across six crates; `cargo audit` is a blocking CI gate.
- Live end-to-end approval has been exercised in the author's deployment (Hermes
  Agent runs on it), but no reproducible transcript or CI test is in this
  repository. Run the [acceptance check](docs/internal/acceptance.md) on your own
  bot before a production rollout.
- macOS is not built or tested. ARM64 is not published.

## Repository map

| Path | What is there |
| --- | --- |
| `crates/hcl-core` | crypto, vault container, wire types |
| `crates/hcl-config` | schemas and validation |
| `crates/vault-server` | API, leases, egress proxy, admin CLI |
| `crates/vault-client` | one-shot delivery, broker, `--token` / `--secrets` |
| `crates/telegram-gateway` | approval channel |
| `integrations/hermes` | Hermes secret-source plugin |
| `integrations/opencode` | local relay plugin for OpenCode |
| `deploy/` | installers, examples, systemd units |
| `specs/` | normative API, config, crypto and acceptance specs |

## Security and contributing

- Report vulnerabilities privately: see [SECURITY.md](SECURITY.md).
- Development setup and the local gate: [CONTRIBUTING.md](CONTRIBUTING.md).
- The threat model is in [docs/engineering/threat-model.md](docs/engineering/threat-model.md).

## License

WTFPL v2 — see [LICENSE](LICENSE). Third-party dependencies keep their own
licenses; see [THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md).
