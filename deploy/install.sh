#!/usr/bin/env bash
# Hermes Crypto Lock 2.0 — one-line Linux server install.
#
#   curl -fsSL https://raw.githubusercontent.com/<repo>/main/deploy/install.sh \
#     | sudo bash -s -- --url https://203.0.113.10:9443 \
#         --chat-id 123456789 --approvers 123456789
#
# The Telegram bot token is read from HCL_TELEGRAM_BOT_TOKEN or
# --telegram-token-file; it is never put in argv. Re-running the script upgrades
# the binary and the unit but does not re-run setup or restart the service.
set -euo pipefail

REPO="${HCL_REPO:-WendyH/hermes-crypto-lock}"
VERSION="${HCL_VERSION:-2.0.0-alpha.1}"
PREFIX="${HCL_PREFIX:-/opt/hermes-crypto-lock}"
CONFIG_DIR="${HCL_CONFIG_DIR:-/etc/hermes-crypto-lock}"
STATE_DIR="${HCL_STATE_DIR:-/var/lib/hermes-crypto-lock}"
SERVICE_USER="${HCL_USER:-hermes-crypto-lock}"
URL=""
LISTEN="0.0.0.0:9443"
CHAT_ID=""
APPROVERS=""
TOKEN_FILE=""
BINARY_DIR=""
NO_SERVICE=0
NO_START=0
FORCE=0
DAYS=365
ASSUME_YES=0

usage() {
  cat <<'EOF'
Usage: install.sh [options]

  --url URL              public URL clients use (required on first install)
  --listen ADDR          bind address (default: 0.0.0.0:9443)
  --chat-id ID           Telegram chat for approvals
  --approvers IDS        comma-separated Telegram user ids
  --telegram-token-file  file containing the bot token (or HCL_TELEGRAM_BOT_TOKEN)
  --version VER          release to install (default: 2.0.0-alpha.1)
  --prefix DIR           install prefix (default: /opt/hermes-crypto-lock)
  --config-dir DIR       config directory (default: /etc/hermes-crypto-lock)
  --state-dir DIR        vault/state directory (default: /var/lib/hermes-crypto-lock)
  --user NAME            service account (default: hermes-crypto-lock)
  --binary-dir DIR       use a local hcl binary instead of downloading
  --days N               certificate lifetime (default: 365)
  --no-service           do not create the user/unit or start anything
  --no-start             write the unit but do not enable/start it
  --force                overwrite an existing config (destroys the old setup)
  -y, --yes              do not ask for confirmation
  -h, --help             show this help

Environment: HCL_REPO, HCL_VERSION, HCL_GITHUB_TOKEN, HCL_TELEGRAM_BOT_TOKEN.
EOF
}

die() { printf 'install: %s\n' "$*" >&2; exit 1; }
log() { printf '==> %s\n' "$*"; }

while [ $# -gt 0 ]; do
  case "$1" in
    --url) URL="${2:?--url needs a value}"; shift 2 ;;
    --listen) LISTEN="${2:?--listen needs a value}"; shift 2 ;;
    --chat-id) CHAT_ID="${2:?--chat-id needs a value}"; shift 2 ;;
    --approvers) APPROVERS="${2:?--approvers needs a value}"; shift 2 ;;
    --telegram-token-file) TOKEN_FILE="${2:?--telegram-token-file needs a value}"; shift 2 ;;
    --version) VERSION="${2:?--version needs a value}"; shift 2 ;;
    --prefix) PREFIX="${2:?--prefix needs a value}"; shift 2 ;;
    --config-dir) CONFIG_DIR="${2:?--config-dir needs a value}"; shift 2 ;;
    --state-dir) STATE_DIR="${2:?--state-dir needs a value}"; shift 2 ;;
    --user) SERVICE_USER="${2:?--user needs a value}"; shift 2 ;;
    --binary-dir) BINARY_DIR="${2:?--binary-dir needs a value}"; shift 2 ;;
    --days) DAYS="${2:?--days needs a value}"; shift 2 ;;
    --no-service) NO_SERVICE=1; shift ;;
    --no-start) NO_START=1; shift ;;
    --force) FORCE=1; shift ;;
    -y|--yes) ASSUME_YES=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) die "unknown option: $1 (try --help)" ;;
  esac
done

[ "$(uname -s)" = "Linux" ] || die "this installer supports Linux"

if [ "$NO_SERVICE" -eq 0 ] && [ "$(id -u)" -ne 0 ]; then
  die "run as root, or pass --no-service to install into a user-writable prefix"
fi

if [ -z "$BINARY_DIR" ]; then
  command -v curl >/dev/null 2>&1 || die "curl is required"
  command -v tar >/dev/null 2>&1 || die "tar is required"
  TMP="$(mktemp -d)"
  trap 'rm -rf "$TMP"' EXIT
  ASSET="hermes-crypto-lock-${VERSION}-x86_64-unknown-linux-gnu.tar.gz"
  DIRECT="https://github.com/${REPO}/releases/download/v${VERSION}/${ASSET}"
  log "downloading ${ASSET}"
  if ! curl -fsSL --retry 3 -o "$TMP/$ASSET" "$DIRECT" 2>/dev/null; then
    TOKEN="${HCL_GITHUB_TOKEN:-${GITHUB_TOKEN:-${GH_TOKEN:-}}}"
    [ -n "$TOKEN" ] || die "cannot download ${DIRECT}; set HCL_GITHUB_TOKEN for a private repo"
    command -v python3 >/dev/null 2>&1 || die "python3 is required to resolve a private asset"
    API="https://api.github.com/repos/${REPO}/releases/tags/v${VERSION}"
    ASSET_ID="$(curl -fsSL -H "Authorization: Bearer ${TOKEN}" "$API" | python3 -c '
import json, sys
name = sys.argv[1]
for asset in json.load(sys.stdin).get("assets", []):
    if asset.get("name") == name:
        print(asset["id"])
        break
' "$ASSET")"
    [ -n "$ASSET_ID" ] || die "release v${VERSION} has no asset ${ASSET}"
    curl -fsSL -H "Authorization: Bearer ${TOKEN}" \
      -H "Accept: application/octet-stream" \
      -o "$TMP/$ASSET" \
      "https://api.github.com/repos/${REPO}/releases/assets/${ASSET_ID}"
  fi
  log "extracting"
  tar -xzf "$TMP/$ASSET" -C "$TMP"
  HCL_BIN="$(find "$TMP" -type f -path '*/bin/hcl' -print -quit)"
  [ -n "$HCL_BIN" ] || die "the archive does not contain bin/hcl"
else
  HCL_BIN="$BINARY_DIR/hcl"
  [ -x "$HCL_BIN" ] || die "$HCL_BIN is missing or not executable"
fi

log "installing $($HCL_BIN --version) to $PREFIX/bin/hcl"
if [ "$NO_SERVICE" -eq 0 ]; then
  id "$SERVICE_USER" >/dev/null 2>&1 || \
    useradd --system --home "$STATE_DIR" --shell /usr/sbin/nologin "$SERVICE_USER"
fi
install -d -m 0755 "$PREFIX/bin"
install -d -m 0750 "$CONFIG_DIR" "$STATE_DIR"
install -d -m 0750 "$STATE_DIR/log"
install -m 0755 "$HCL_BIN" "$PREFIX/bin/hcl"
if [ "$NO_SERVICE" -eq 0 ]; then
  ln -sf "$PREFIX/bin/hcl" /usr/local/bin/hcl
fi

FIRST_INSTALL=0
if [ ! -f "$CONFIG_DIR/config.toml" ] || [ "$FORCE" -eq 1 ]; then
  FIRST_INSTALL=1
  [ -n "$URL" ] || die "--url is required on the first install"
  [ -n "$CHAT_ID" ] || die "--chat-id is required on the first install"
  [ -n "$APPROVERS" ] || die "--approvers is required on the first install"
  if [ -n "$TOKEN_FILE" ]; then
    [ -r "$TOKEN_FILE" ] || die "cannot read $TOKEN_FILE"
    BOT_TOKEN="$(tr -d '\r\n' < "$TOKEN_FILE")"
  else
    BOT_TOKEN="${HCL_TELEGRAM_BOT_TOKEN:-}"
    if [ -z "$BOT_TOKEN" ] && [ -t 0 ]; then
      read -r -s -p "Telegram bot token: " BOT_TOKEN
      printf '\n'
    fi
  fi
  [ -n "$BOT_TOKEN" ] || die "set HCL_TELEGRAM_BOT_TOKEN or --telegram-token-file"

  if [ "$FORCE" -eq 1 ] && [ "$ASSUME_YES" -eq 0 ]; then
    read -r -p "Overwrite $CONFIG_DIR/config.toml? [y/N] " answer
    [ "$answer" = "y" ] || [ "$answer" = "Y" ] || die "aborted"
  fi

  log "creating config.toml and the TLS certificate"
  printf '%s\n' "$BOT_TOKEN" | "$HCL_BIN" server setup \
    --config "$CONFIG_DIR/config.toml" \
    --state-dir "$STATE_DIR" \
    --url "$URL" \
    --listen "$LISTEN" \
    --chat-id "$CHAT_ID" \
    --approvers "$APPROVERS" \
    --days "$DAYS" \
    --telegram-token-stdin >/dev/null
  unset BOT_TOKEN
else
  log "config already exists; keeping it (use --force to recreate)"
fi

if [ "$NO_SERVICE" -eq 0 ]; then
  chown -R "$SERVICE_USER:$SERVICE_USER" "$CONFIG_DIR" "$STATE_DIR"
  chmod 0600 "$CONFIG_DIR/config.toml" "$CONFIG_DIR/master.key"
  log "writing /etc/systemd/system/hcl.service"
  cat > /etc/systemd/system/hcl.service <<EOF
[Unit]
Description=Hermes Crypto Lock
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=$SERVICE_USER
Group=$SERVICE_USER
ExecStart=$PREFIX/bin/hcl server serve --config $CONFIG_DIR/config.toml
Restart=on-failure
RestartSec=3
NoNewPrivileges=true
PrivateTmp=true
ProtectHome=true
ProtectSystem=strict
ReadWritePaths=$CONFIG_DIR $STATE_DIR
AmbientCapabilities=CAP_NET_BIND_SERVICE

[Install]
WantedBy=multi-user.target
EOF
  systemctl daemon-reload
  if [ "$NO_START" -eq 0 ]; then
    systemctl enable --now hcl
  fi
fi

if [ "$FIRST_INSTALL" -eq 1 ]; then
  cat <<EOF

Server configured.
  binary:  $PREFIX/bin/hcl
  config:  $CONFIG_DIR/config.toml
  state:   $STATE_DIR
  pin:     $("$HCL_BIN" server tls show --config "$CONFIG_DIR/config.toml" 2>/dev/null | awk -F': *' '/pin/ {print $2; exit}')

Next (once):
  hcl server provider add opencode --upstream https://api.opencode.ai --secret OPENCODE_GO_KEY
  printf '%s\n' '<provider-key>' | hcl server secret set OPENCODE_GO_KEY --stdin
  hcl server client add hcl-win-prod-01 --allow <egress-ip>/32 --providers opencode
EOF
fi

if [ "$NO_SERVICE" -eq 0 ] && [ "$NO_START" -eq 0 ]; then
  sleep 1
  if curl -fsS --cacert "$STATE_DIR/tls/cert.pem" \
      "https://127.0.0.1:${LISTEN##*:}/api/v1/health" >/dev/null 2>&1; then
    log "health check ok"
  else
    log "service started; health check not reachable yet (check: systemctl status hcl)"
  fi
fi
