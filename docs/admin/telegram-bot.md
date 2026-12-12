# Telegram bot

The bot is the approval channel. It is the only place where a human decision is
made, so treat its token and the approver list as part of the security boundary.

## Create the bot

1. Open [@BotFather](https://t.me/BotFather), send `/newbot`, choose a name and a
   username.
2. Put the token into `[telegram] bot_token` in
   `/etc/hermes-crypto-lock/config.toml` (mode `0600`, owner
   `hermes-crypto-lock`). The value may be `env:HCL_BOT_TOKEN`, in which case the
   token stays in the environment instead of the file.
3. Add the bot to the chat that will receive approvals. For a group, give it
   permission to send messages.
4. Get the chat id (negative for groups, e.g. `-1001234567890`) and, for forum
   topics, the thread id.

The token is in the config file, readable by the service account only. Check the
permissions rather than assuming `systemctl show` hides anything.

## One bot, per-client cards

In 2.0 the bot is global: `[telegram] bot_token`, `chat_id`, `approvers` and an
optional `thread_id`. Every client's card goes to that chat; the card names the
client id and the machine, so one approver can tell them apart. `approvers` is an
allowlist of Telegram user ids; an empty list is a configuration error, not
"everyone".

## What the approver sees

Client id, hostname, source address, route names, requested duration and a short
reference. Never a key or a secret value.

## Buttons

`Approve`, `Deny`, and after approval `Revoke access`. A callback is accepted
only from an id in `approver_ids` and only for the matching chat/thread. The
server answers stale or foreign callbacks without changing state.

## Test

After starting the server, trigger a session from a client. If nothing arrives:

- check `journalctl -u hcl -n 100` for Telegram errors;
- verify the bot can post in the chat (send a message manually);
- if the server needs a SOCKS proxy, set `TELOXIDE_PROXY` in the unit's
  environment;
- check that `approvers` contains **your user id**, not the bot id.

## Rotate the token

1. `/revoke` in BotFather, create a new token.
2. Replace `[telegram] bot_token` in `config.toml`.
3. `systemctl restart hcl`.
4. Old approval messages stop working; active leases remain valid until expiry
   or revocation.
