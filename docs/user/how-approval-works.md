# How approval works

Every new lease starts with a message in Telegram. Nothing is handed out until a
human presses a button.

## The message

```text
🔐 Someone is asking to use your keys

Computer: "ws-01" (Windows), address 10.0.0.5.
Wants: 2 services and 1 local password.
For: 8 hours, until 20:01 UTC.

If this was not you, press "Deny".

Support reference: 7f2a91c4, created 12:01:44 UTC.
```

The computer name and address are there on purpose: they are how you decide
whether the request is yours. The message never contains a key, a token or a
secret value.

## The buttons

- **Approve** — issues one lease for the requested routes and duration. The
  agent receives the envelope once.
- **Deny** — no lease. The agent gets a denial and must not retry in a loop.
- **Revoke access** — appears after approval and stays for the lease lifetime.
  Pressing it invalidates a proxy lease immediately, including in-flight proxy
  requests that have not reached the upstream yet. For a direct secret it stops
  new deliveries; it cannot erase a copy already in the agent's memory.

## Renewal

A proxy lease has a fixed lifetime. What happens at its end depends on the
stand's `renewal` mode. With `continuous` the server extends the same lease
without a new card until the chain cap (`chain_ttl`, seven days by default);
the card states that horizon explicitly. Once the chain ends, or if the stand
uses `on_activity`, a renewal is a **new** human decision and the broker opens a
fresh card. Denying a renewal stops the broker: it will not ask again until a
new session is started.

## If nobody answers

A request that gets no answer before its window closes is treated as a denial.
The message changes to "⌛ Not confirmed in time — access was not granted", and
the broker sends nothing else on its own: no retries, no new messages on a
timer.

Access can be requested again in exactly two ways:

- a new message in the chat with the agent — the plugin reports it to the
  broker, which opens one fresh approval request;
- `vault-client --renew` on the host (or a broker restart), which asks
  immediately and waits for the decision.

While a request is already waiting in Telegram, further chat messages do not
open a second one. Pressing **Deny** is stronger than silence: it stays in force
until a manual renewal or a restart. Revoking an active lease in Telegram is
also treated as an explicit decision and is not re-requested automatically.

Direct secrets have no proxy TTL: they stay in the consuming process until it
exits or the provider key is rotated. Revoking stops new deliveries but cannot
erase a copy already handed out.

## If you did not request it

Press **Deny** and tell your administrator. A request means some process on that
computer has the client token and is trying to obtain a lease. Denying blocks
this attempt; it does not rotate the token. The administrator should revoke the
token if the host is not trusted.

## What the approver does not see

- provider keys;
- `direct` secret values;
- the agent's prompt or traffic content.

The approver sees metadata only: client id, hostname, source address, route
names, requested duration and a short reference.
