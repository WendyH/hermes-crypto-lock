# Monitoring

## Health

```bash
curl -s https://vault.example.com:8443/api/v1/health
```

Returns `{"status":"ok","version":"..."}`. It does not touch the vault and does
not require a token.

## Metrics

`metrics_bind` must be a loopback address. The server exposes Prometheus text
format at `/metrics`:

- `hcl_sessions_created_total`
- `hcl_sessions_terminal_total{state}`
- `hcl_session_approval_latency_seconds` (histogram)
- `hcl_vault_decrypt_errors_total`
- `hcl_telegram_send_errors_total{kind}`
- `hcl_model_catalog_served_total` — catalog answers served, on both surfaces
- `hcl_model_not_in_catalog_total` — requests refused because `model` is not in the catalog
- `hcl_catalog_validation_skipped_total{reason}` — governed requests forwarded without a check (`method` / `content_type` / `oversized` / `not_json` / `no_model`)
  (`GET /api/v1/models` and a locally answered `GET <path_prefix>models`). A
  flat or zero counter with a configured catalog means hosts never discover it.

A scrape config:

```yaml
scrape_configs:
  - job_name: hermes-crypto-lock
    static_configs:
      - targets: ["127.0.0.1:9101"]
```

## What to alert on

- `hcl_vault_decrypt_errors_total` increasing — wrong master key or a corrupt
  vault.
- `hcl_telegram_send_errors_total` increasing — approvals are not reaching a
  human; sessions will time out.
- approval latency above the session TTL — the approver is not responding.
- a sustained `rate_limited` count — a client is retrying too aggressively.

## Logs

`journalctl -u hcl-server -f` and `journalctl -u hcl-broker -f`. The broker logs
`broker is listening` at `info`; the default level is `warn`, so set
`RUST_LOG=info` in the unit or the environment when diagnosing.

Logs contain request ids, client ids, route names and status codes. They do not
contain secret values or lease tokens.
