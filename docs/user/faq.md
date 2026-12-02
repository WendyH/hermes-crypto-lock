# FAQ

**Do I need to know what a lease is?**
No. A lease is a temporary pass. You approve it in Telegram; the agent uses it
until it expires or you revoke it.

**Where is my API key?**
On the vault server, encrypted. It is not in the agent's `.env`, config or
environment. The agent receives a lease token or a one-time local secret.

**Can the agent read the key if it tries?**
In `proxy` mode, no: the key is injected by the server. In `direct` mode the agent
receives the secret value, but only for the lifetime of the lease and only once
per approval.

**What happens if I press "Deny"?**
No lease is issued. The agent gets a denial and must stop asking until a new
session is started.

**What happens when the lease expires?**
The proxy rejects the token and the broker stops answering. A renewal is a new
request that you approve or deny.

**Can I revoke after approving?**
Yes. The "Revoke access" button stays under the message for the lease lifetime.
Revocation is immediate.

**Does the Telegram message contain the key?**
Never. It contains the computer name, address, route names, duration and a
reference.

**What if I lose my phone?**
Use another approver account if one is configured, or ask the administrator to
revoke the token and the active leases on the server. Telegram account security
is part of the trust boundary.

**Does it work on macOS?**
Not currently. Linux and Windows are built and tested; macOS is not.

**Is the release signed?**
The installer verifies a SHA-256 checksum from the same release. A cryptographic
signature is not yet part of the release process.

**Can I use it with several agents on one host?**
Yes, if they use the same broker socket and the same client id, or separate
client ids for separate approvals. Separate ids give you separate audit and
revocation.

**Where do I report a security issue?**
Privately, per [SECURITY.md](../../SECURITY.md). Do not open a public issue.
