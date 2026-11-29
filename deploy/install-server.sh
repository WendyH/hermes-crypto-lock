#!/usr/bin/env bash
# Hermes Crypto Lock — install the vault server on a Linux host.
#
#   sudo ./install-server.sh --version 1.0.1
#   sudo ./install-server.sh --binary-dir ./target/release --no-service
#
# The script is idempotent: it never overwrites server.yaml, server.env or an
# existing vault. Re-running it upgrades the binaries and the systemd unit.
set -euo pipefail

REPO="${HCL_REPO:-WendyH/hermes-crypto-lock}"
VERSION="${HCL_VERSION:-1.0.1}"
PREFIX="/opt/hermes-crypto-lock"
CONFIG_DIR="/etc/hermes-crypto-lock"
STATE_DIR="/var/lib/hermes-crypto-lock"
SERVICE_USER="hermes-crypto-lock"
BINARY_DIR=""
NO_SERVICE=0
START=0
ASSUME_YES=0

usage() {
  cat <<'EOF'
Usage: install-server.sh [options]

  -v, --version VER     release to install (default: 1.0.1, env HCL_VERSION)
      --prefix DIR      install prefix (default: /opt/hermes-crypto-lock)
      --config-dir DIR  configuration directory (default: /etc/hermes-crypto-lock)
      --state-dir DIR   vault/state directory (default: /var/lib/hermes-crypto-lock)
      --user NAME       service account (default: hermes-crypto-lock)
      --binary-dir DIR  use local hcl-server/vault-client instead of downloading
      --no-service      do not create the systemd unit or the service account
      --start           run `hcl-server check` and start the unit after install
  -y, --yes             do not ask for confirmation
  -h, --help            show this help

Environment:
  HCL_REPO          GitHub repository (default: WendyH/hermes-crypto-lock)
  HCL_VERSION       release version (same as --version)
  HCL_GITHUB_TOKEN  token with Contents: read (or GITHUB_TOKEN / GH_TOKEN),
                    required while the repository is private
EOF
}

die() { printf 'install-server: %s\n' "$*" >&2; exit 1; }
log() { printf '==> %s\n' "$*"; }

while [ $# -gt 0 ]; do
  case "$1" in
    -v|--version) VERSION="${2:?--version needs a value}"; shift 2 ;;
    --prefix) PREFIX="${2:?--prefix needs a value}"; shift 2 ;;
    --config-dir) CONFIG_DIR="${2:?--config-dir needs a value}"; shift 2 ;;
    --state-dir) STATE_DIR="${2:?--state-dir needs a value}"; shift 2 ;;
    --user) SERVICE_USER="${2:?--user needs a value}"; shift 2 ;;
    --binary-dir) BINARY_DIR="${2:?--binary-dir needs a value}"; shift 2 ;;
    --no-service) NO_SERVICE=1; shift ;;
    --start) START=1; shift ;;
    -y|--yes) ASSUME_YES=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) die "unknown option: $1 (try --help)" ;;
  esac
done

[ "$(id -u)" -eq 0 ] || [ "$NO_SERVICE" -eq 1 ] || \
  die "run as root, or pass --no-service to install into a user-writable prefix"

case "$(uname -s)" in
  Linux) ;;
  *) die "this installer supports Linux; on Windows use install-client.ps1" ;;
esac
case "$(uname -m)" in
  x86_64|amd64) ARCH="x86_64-unknown-linux-gnu" ;;
  *) die "no prebuilt release for $(uname -m); build with cargo or use --binary-dir" ;;
esac

need() { command -v "$1" >/dev/null 2>&1 || die "required command not found: $1"; }
need tar
need install
if [ -n "$BINARY_DIR" ]; then
  [ -x "$BINARY_DIR/hcl-server" ] || die "$BINARY_DIR/hcl-server not found"
  [ -x "$BINARY_DIR/vault-client" ] || die "$BINARY_DIR/vault-client not found"
else
  if command -v curl >/dev/null 2>&1; then
    fetch() { curl -fsSL --retry 3 -o "$2" "$1"; }
    api_get() { curl -fsSL --retry 3 -H "Authorization: Bearer $TOKEN" "$1"; }
    api_download() {
      curl -fsSL --retry 3 -H "Authorization: Bearer $TOKEN" \
        -H "Accept: application/octet-stream" -o "$2" "$1"
    }
  elif command -v wget >/dev/null 2>&1; then
    fetch() { wget -q -O "$2" "$1"; }
    api_get() { wget -q --header="Authorization: Bearer $TOKEN" -O - "$1"; }
    api_download() {
      wget -q --header="Authorization: Bearer $TOKEN" \
        --header="Accept: application/octet-stream" -O "$2" "$1"
    }
  else
    die "curl or wget is required to download the release"
  fi
fi

# The repository is private by default: authenticated downloads go through the
# GitHub API. A token needs only "Contents: read" on this repository.
TOKEN="${HCL_GITHUB_TOKEN:-${GITHUB_TOKEN:-${GH_TOKEN:-}}}"

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

if [ -z "$BINARY_DIR" ]; then
  ASSET="hermes-crypto-lock-${VERSION}-${ARCH}.tar.gz"
  BASE="https://github.com/${REPO}/releases/download/v${VERSION}"
  log "downloading ${ASSET}"
  if [ -n "$TOKEN" ]; then
    RELEASE_JSON="$(api_get "https://api.github.com/repos/${REPO}/releases/tags/v${VERSION}")" || \
      die "cannot read release v${VERSION}; check HCL_GITHUB_TOKEN and HCL_REPO"
    asset_id() {
      if command -v jq >/dev/null 2>&1; then
        printf '%s' "$RELEASE_JSON" | jq -r --arg n "$1" '.assets[] | select(.name==$n) | .id' | head -n1
      elif command -v python3 >/dev/null 2>&1; then
        printf '%s' "$RELEASE_JSON" | python3 -c \
          'import json,sys; d=json.load(sys.stdin); print(next(a["id"] for a in d["assets"] if a["name"]==sys.argv[1]))' "$1"
      else
        # The API prints "id" before "name" for each asset; nested uploader ids
        # come after it, so the last id before the matching name is the asset.
        printf '%s' "$RELEASE_JSON" | awk -v name="$1" '
          /"id":/ { line=$0; gsub(/[^0-9]/, "", line); if (line != "") id=line }
          index($0, "\"name\": \"" name "\"") { print id; exit }
        '
      fi
    }
    id="$(asset_id "$ASSET")" || die "release v${VERSION} has no asset ${ASSET}"
    api_download "https://api.github.com/repos/${REPO}/releases/assets/${id}" "$TMP/$ASSET"
    id="$(asset_id "SHA256SUMS")" || die "release v${VERSION} has no SHA256SUMS"
    api_download "https://api.github.com/repos/${REPO}/releases/assets/${id}" "$TMP/SHA256SUMS"
  else
    fetch "${BASE}/${ASSET}" "$TMP/$ASSET"
    fetch "${BASE}/SHA256SUMS" "$TMP/SHA256SUMS"
  fi
  ( cd "$TMP" && grep " ${ASSET}\$" SHA256SUMS | sha256sum -c - ) || die "checksum verification failed"
  tar -xzf "$TMP/$ASSET" -C "$TMP"
  SRC="$(find "$TMP" -maxdepth 1 -type d -name 'hermes-crypto-lock-*' | head -n1)"
  [ -n "$SRC" ] || die "unexpected archive layout"
  BINARY_DIR="$SRC/bin"
  EXAMPLE_DIR="$SRC/deploy"
else
  EXAMPLE_DIR="$(cd "$(dirname "$0")" && pwd)"
fi

if [ "$ASSUME_YES" -eq 0 ]; then
  printf 'Install Hermes Crypto Lock server %s into %s? [y/N] ' "$VERSION" "$PREFIX"
  read -r answer
  case "$answer" in y|Y|yes|YES) ;; *) die "cancelled" ;; esac
fi

log "installing binaries into $PREFIX/bin"
install -d -m 0755 "$PREFIX/bin"
install -m 0755 "$BINARY_DIR/hcl-server" "$PREFIX/bin/hcl-server"
install -m 0755 "$BINARY_DIR/vault-client" "$PREFIX/bin/vault-client"

if [ "$NO_SERVICE" -eq 0 ]; then
  log "creating service account $SERVICE_USER"
  if ! getent group "$SERVICE_USER" >/dev/null 2>&1; then
    groupadd --system "$SERVICE_USER"
  fi
  if ! getent passwd "$SERVICE_USER" >/dev/null 2>&1; then
    useradd --system --gid "$SERVICE_USER" --home-dir "$STATE_DIR" \
      --shell /usr/sbin/nologin "$SERVICE_USER"
  fi
fi

install -d -m 0750 "$CONFIG_DIR"
install -d -m 0700 "$STATE_DIR" "$STATE_DIR/vaults"
if [ "$NO_SERVICE" -eq 0 ]; then
  chown -R "$SERVICE_USER:$SERVICE_USER" "$STATE_DIR"
  chown root:"$SERVICE_USER" "$CONFIG_DIR"
fi

if [ ! -f "$CONFIG_DIR/server.yaml" ]; then
  if [ -f "$EXAMPLE_DIR/server.example.yaml" ]; then
    install -m 0640 "$EXAMPLE_DIR/server.example.yaml" "$CONFIG_DIR/server.yaml"
    log "wrote $CONFIG_DIR/server.yaml from the example — edit it before starting"
  else
    log "warning: server.example.yaml not found; create $CONFIG_DIR/server.yaml manually"
  fi
else
  log "keeping existing $CONFIG_DIR/server.yaml"
fi

if [ "$NO_SERVICE" -eq 0 ] && [ -f "$CONFIG_DIR/server.yaml" ]; then
  # The service account must read the config (and the TLS files copied later),
  # but only root may write it.
  chown root:"$SERVICE_USER" "$CONFIG_DIR/server.yaml"
  chmod 0640 "$CONFIG_DIR/server.yaml"
fi

if [ ! -f "$CONFIG_DIR/server.env" ]; then
  umask 077
  key="$(openssl rand -base64 32 2>/dev/null || head -c 32 /dev/urandom | base64 | tr -d '\n')"
  {
    echo "# Hermes Crypto Lock master key. Keep this file root-only (0600)."
    echo "HERMES_MASTER_KEY=$key"
  } > "$CONFIG_DIR/server.env"
  log "generated $CONFIG_DIR/server.env with a new master key"
else
  log "keeping existing $CONFIG_DIR/server.env"
fi
if [ "$NO_SERVICE" -eq 0 ]; then
  chown root:"$SERVICE_USER" "$CONFIG_DIR/server.env"
  chmod 0640 "$CONFIG_DIR/server.env"
else
  chmod 0600 "$CONFIG_DIR/server.env"
fi

if [ "$NO_SERVICE" -eq 0 ]; then
  unit_src=""
  for candidate in "$EXAMPLE_DIR/systemd/hcl-server.service.in" \
                   "$(dirname "$0")/systemd/hcl-server.service.in"; do
    [ -f "$candidate" ] && unit_src="$candidate" && break
  done
  [ -n "$unit_src" ] || die "hcl-server.service.in not found"
  sed -e "s|@USER@|$SERVICE_USER|g" \
      -e "s|@PREFIX@|$PREFIX|g" \
      -e "s|@CONFIG_DIR@|$CONFIG_DIR|g" \
      -e "s|@STATE_DIR@|$STATE_DIR|g" \
      "$unit_src" > /etc/systemd/system/hcl-server.service
  chmod 0644 /etc/systemd/system/hcl-server.service
  systemctl daemon-reload
  systemctl enable hcl-server.service >/dev/null
  log "installed and enabled hcl-server.service"
fi

if [ "$START" -eq 1 ]; then
  log "checking the configuration"
  if [ "$NO_SERVICE" -eq 0 ]; then
    # Run as the service account: it owns the vaults and can read server.yaml.
    runuser -u "$SERVICE_USER" -- bash -c \
      'set -a; . "$1"; set +a; exec "$2" --config "$3" check' _ \
      "$CONFIG_DIR/server.env" "$PREFIX/bin/hcl-server" "$CONFIG_DIR/server.yaml"
    systemctl restart hcl-server.service
    systemctl --no-pager --lines=5 status hcl-server.service || true
  else
    # shellcheck disable=SC1090
    set -a; . "$CONFIG_DIR/server.env"; set +a
    "$PREFIX/bin/hcl-server" --config "$CONFIG_DIR/server.yaml" check
  fi
fi

cat <<EOF

Installed Hermes Crypto Lock $VERSION.

Next steps:
  1. Edit $CONFIG_DIR/server.yaml:
       public_base_url, tls.cert_path/key_path, telegram_shared_bot_token,
       clients[].auth_token_hash, vault_file_path, approver_ids, chat_id.
  2. Issue a client token (prints the token once, the blake3 hash on stderr):
       sudo runuser -u $SERVICE_USER -- $PREFIX/bin/hcl-server --config $CONFIG_DIR/server.yaml token new --client <client_id>
  3. Create the vault from JSON on stdin:
       printf '%s' '{"direct_secrets":{},"proxy_secrets":{"OPENAI_API_KEY":"sk-..."}}' | sudo runuser -u $SERVICE_USER -- bash -c 'set -a; . $CONFIG_DIR/server.env; set +a; $PREFIX/bin/hcl-server --config $CONFIG_DIR/server.yaml vault create --client <client_id> --stdin'
  4. Validate and start:
       systemctl start hcl-server
       journalctl -u hcl-server -f

Full guide: https://github.com/$REPO/blob/main/deploy/INSTALL.md
EOF
