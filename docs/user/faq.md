# FAQ

**Do I need to know what a lease is?**
No. A lease is a temporary pass. You approve it in Telegram; the agent uses it
until it expires or you revoke it. Proxy leases expire. A direct secret has no
proxy TTL; it stays in the process until that process exits or the provider key
is rotated, and revoking only stops new deliveries.

**Where is my API key?**
On the vault server, encrypted. It is not in the agent's `.env`, config or
environment. The agent receives a lease token or a one-time local secret.

**Can the agent read the key if it tries?**
In `proxy` mode, no: the key is injected by the server. In `direct` mode the agent
receives the secret value once per approval; it stays in that process's memory
until the process exits or the provider key is rotated. Revoking the lease stops
new deliveries but cannot erase a copy already delivered.

**What happens if I press "Deny"?**
No lease is issued. The agent gets a denial and must stop asking until a new
session is started.

**What happens when the lease expires?**
For proxy secrets, the proxy rejects the token and the broker stops answering. A
direct secret has no proxy TTL; a delivered value stays valid until the consuming
process exits or the provider key is rotated. Revoking stops new deliveries but
cannot recall a copy already handed out. A renewal may be automatic (`continuous`): the
server extends the lease until `chain_ttl` (seven days by default), and the
card shows that horizon. After the chain ends, or with `on_activity`, a renewal
is a new request that you approve or deny.

**Can I revoke after approving?**
Yes. The "Revoke access" button stays under the message for the lease lifetime.
Revocation is immediate for a proxy lease. For a direct secret it stops new
deliveries, but cannot erase a copy already in the agent's memory; rotate the
provider key if that matters.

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
