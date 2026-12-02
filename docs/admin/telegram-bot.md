# Telegram bot

The bot is the approval channel. It is the only place where a human decision is
made, so treat its token and the approver list as part of the security boundary.

## Create the bot

1. Open [@BotFather](https://t.me/BotFather), send `/newbot`, choose a name and a
   username.
2. Copy the token into `telegram_shared_bot_token` in
   `/etc/hermes-crypto-lock/server.yaml` (mode `0640`, owner
   `root:hermes-crypto-lock`). For `telegram.mode: dedicated`, put it in that
   profile's `telegram.bot_token` instead. Do not use a `TELEGRAM_BOT_TOKEN`
   environment variable: the server does not read one.
3. Add the bot to the chat that will receive approvals. For a group, give it
   permission to send messages.
4. Get the chat id (negative for groups, e.g. `-1001234567890`) and, for forum
   topics, the thread id.

The token is in the config file, readable by the service account only. Check the
permissions rather than assuming `systemctl show` hides anything.

## Shared vs dedicated

- `telegram.mode: shared` — one bot serves several client profiles, each with its
  own `chat_id` and optional `message_thread_id`. The bot does not need to be an
  administrator in the chat.
- `telegram.mode: dedicated` — the profile has its own `bot_token`. Use it when
  approvers for different clients must not see each other's requests.

`approver_ids` is an allowlist of Telegram user ids. An empty list is a
configuration error, not "everyone".

## What the approver sees

Client id, hostname, source address, route names, requested duration and a short
reference. Never a key or a secret value.

## Buttons

`Approve`, `Deny`, and after approval `Revoke access`. A callback is accepted
only from an id in `approver_ids` and only for the matching chat/thread. The
server answers stale or foreign callbacks without changing state.

## Test

After starting the server, trigger a session from a client. If nothing arrives:

- check `journalctl -u hcl-server -n 100` for Telegram errors;
- verify the bot can post in the chat (send a message manually);
- if the server needs a SOCKS proxy, set `TELOXIDE_PROXY` in `server.env`;
- check that `approver_ids` contains **your user id**, not the bot id.

## Rotate the token

1. `/revoke` in BotFather, create a new token.
2. Replace `telegram_shared_bot_token` in `server.yaml` (or the dedicated
   profile's `telegram.bot_token`).
3. `systemctl restart hcl-server`.
4. Old approval messages stop working; active leases remain valid until expiry
   or revocation.
