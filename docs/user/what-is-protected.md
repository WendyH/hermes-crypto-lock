# What is protected — and what is not

HCL has a narrow, explicit claim. Read this before trusting it with a key.

## Protected

A long-lived provider key (OpenAI, Anthropic, OpenCode, an internal API) is stored
encrypted on the vault server. The agent host receives one of:

- a **lease token** and a `base_url` for the egress proxy — the key is injected
  server-side and never reaches the host;
- a **short-lived direct secret** over a local IPC socket, handed out once and
  zeroized after use.

In both cases the host does not hold the long-lived key in a file or environment
variable. The lease is scoped to routes, expires, and can be revoked from
Telegram.

## Not protected

- **Secrets that already live on the agent host.** A local administrator can read
  a local password, an SSH key or a file while the process uses it. HCL does not
  sandbox the host.
- **A compromised agent process.** If the agent is malicious, it can use any
  lease it legitimately obtained for the allowed routes until the lease expires
  or is revoked.
- **Traffic content.** The proxy forwards request and response bodies. It does not
  inspect or redact prompts.
- **A compromised Telegram account or bot token.** The approver identity is the
  security boundary.
- **A compromised vault server or master key.** The vault is encrypted at rest,
  but the server decrypts it in memory to build an envelope.

## Shared hosts

HCL is designed for the case where the agent host is administered by someone
else. It reduces what that person can steal: a lease instead of a key, limited to
specific routes and time. It does not make the host trusted, and it does not
protect data the host already has.

## The one-line version

> HCL protects provider keys from the agent host. It does not protect the agent
> host from itself.
