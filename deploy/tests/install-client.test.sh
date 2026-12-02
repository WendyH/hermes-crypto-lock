#!/usr/bin/env bash
# Offline smoke test for install-client.sh: no network, no root, no real secrets.
set -euo pipefail

root="$(cd "$(dirname "$0")/../.." && pwd)"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

ok() { printf 'ok - %s\n' "$1"; }
fail() { printf 'FAIL - %s\n' "$1" >&2; exit 1; }

bash -n "$root/deploy/install-client.sh" || fail 'bash syntax'
ok 'bash syntax'

printf '%s\n' '#!/bin/sh' 'exit 0' > "$tmp/vault-client"
chmod +x "$tmp/vault-client"

FAKE_TOKEN='hcl_v1_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'
FAKE_PIN="$(printf 'p%.0s' $(seq 1 43))"
CA="$tmp/private-ca.pem"
: > "$CA"

run_install() {
  bash "$root/deploy/install-client.sh" \
    --binary "$tmp/vault-client" \
    --dest "$tmp/bin" \
    --config-dir "$tmp/config" \
    --runtime-dir hcl-test \
    --server-url 'https://vault.example.invalid:9443' \
    --client-id hcl-test-01 \
    --auth-token "$FAKE_TOKEN" \
    --pin "$FAKE_PIN" \
    --ca-file "$CA" \
    --yes > "$tmp/install.log" 2>&1
}

run_install || { cat "$tmp/install.log" >&2; fail 'unattended install'; }
ok 'unattended install'

cfg="$tmp/config/vault.yaml"
grep -q '^server_url: "https://vault.example.invalid:9443"' "$cfg" || fail 'server_url'
grep -q '^client_id: "hcl-test-01"' "$cfg" || fail 'client_id'
grep -q "^auth_token: \"$FAKE_TOKEN\"" "$cfg" || fail 'auth_token'
grep -q "^    - \"$FAKE_PIN\"" "$cfg" || fail 'pin'
grep -q "^  ca_file: '$CA'" "$cfg" || fail 'ca_file'
grep -q '^  verify_platform_roots: false' "$cfg" || fail 'verify_platform_roots'
grep -q "^  socket: '/run/hcl-test/broker.sock'" "$cfg" || fail 'socket'
ok 'generated config fields'

before="$(sha256sum "$cfg" | cut -d' ' -f1)"
run_install || { cat "$tmp/install.log" >&2; fail 'second install'; }
after="$(sha256sum "$cfg" | cut -d' ' -f1)"
[ "$before" = "$after" ] || fail 'idempotency'
ok 'idempotent config'

if grep -q "$FAKE_TOKEN" "$tmp/install.log"; then fail 'token leaked to log'; fi
ok 'no token in installer output'

printf '%s\n' 'install-client.sh tests: ok'
