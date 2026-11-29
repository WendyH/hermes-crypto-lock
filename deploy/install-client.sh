#!/usr/bin/env bash
# Hermes Crypto Lock — install the client (and optionally the lease broker)
# on a Linux host that runs Hermes Agent.
#
#   sudo ./install-client.sh --version 1.0.1
#   sudo ./install-client.sh --version 1.0.1 --broker --user hermes
#   ./install-client.sh --binary-dir ./target/release --dest ~/.local/bin --no-service
set -euo pipefail

REPO="${HCL_REPO:-WendyH/hermes-crypto-lock}"
VERSION="${HCL_VERSION:-1.0.1}"
DEST="/usr/local/bin"
CONFIG_DIR="/etc/hermes-crypto-lock"
SERVICE_USER="${SUDO_USER:-hermes}"
RUNTIME_DIR="hermes-crypto-lock"
BINARY=""
BROKER=0
ASSUME_YES=0

usage() {
  cat <<'EOF'
Usage: install-client.sh [options]

  -v, --version VER     release to install (default: 1.0.1, env HCL_VERSION)
      --dest DIR        binary directory (default: /usr/local/bin)
      --config-dir DIR  config directory (default: /etc/hermes-crypto-lock)
      --binary PATH     use a local vault-client binary
      --broker          install a systemd unit for `vault-client --broker`
      --user NAME       account that runs Hermes and the broker (default: $SUDO_USER)
      --runtime-dir DIR runtime directory name for the broker socket
  -y, --yes             do not ask for confirmation
  -h, --help            show this help

Environment:
  HCL_REPO          GitHub repository (default: WendyH/hermes-crypto-lock)
  HCL_VERSION       release version (same as --version)
  HCL_GITHUB_TOKEN  token with Contents: read (or GITHUB_TOKEN / GH_TOKEN),
                    required while the repository is private
EOF
}

die() { printf 'install-client: %s\n' "$*" >&2; exit 1; }
log() { printf '==> %s\n' "$*"; }

while [ $# -gt 0 ]; do
  case "$1" in
    -v|--version) VERSION="${2:?--version needs a value}"; shift 2 ;;
    --dest) DEST="${2:?--dest needs a value}"; shift 2 ;;
    --config-dir) CONFIG_DIR="${2:?--config-dir needs a value}"; shift 2 ;;
    --binary) BINARY="${2:?--binary needs a value}"; shift 2 ;;
    --broker) BROKER=1; shift ;;
    --user) SERVICE_USER="${2:?--user needs a value}"; shift 2 ;;
    --runtime-dir) RUNTIME_DIR="${2:?--runtime-dir needs a value}"; shift 2 ;;
    -y|--yes) ASSUME_YES=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) die "unknown option: $1 (try --help)" ;;
  esac
done

case "$(uname -s)" in
  Linux) ;;
  *) die "this installer supports Linux; on Windows use install-client.ps1" ;;
esac
case "$(uname -m)" in
  x86_64|amd64) ARCH="x86_64-unknown-linux-gnu" ;;
  *) die "no prebuilt release for $(uname -m); pass --binary" ;;
esac

need() { command -v "$1" >/dev/null 2>&1 || die "required command not found: $1"; }
need install

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

# The repository is private by default: authenticated downloads go through the
# GitHub API. A token needs only "Contents: read" on this repository.
TOKEN="${HCL_GITHUB_TOKEN:-${GITHUB_TOKEN:-${GH_TOKEN:-}}}"

if [ -n "$BINARY" ]; then
  [ -x "$BINARY" ] || die "$BINARY is not executable"
  EXAMPLE_DIR="$(cd "$(dirname "$0")" && pwd)"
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
  BINARY="$SRC/bin/vault-client"
  EXAMPLE_DIR="$SRC/deploy"
fi

if [ "$ASSUME_YES" -eq 0 ]; then
  printf 'Install Hermes Crypto Lock client %s into %s? [y/N] ' "$VERSION" "$DEST"
  read -r answer
  case "$answer" in y|Y|yes|YES) ;; *) die "cancelled" ;; esac
fi

log "installing vault-client into $DEST"
install -d -m 0755 "$DEST"
install -m 0755 "$BINARY" "$DEST/vault-client"

install -d -m 0750 "$CONFIG_DIR"
if [ ! -f "$CONFIG_DIR/vault.yaml" ]; then
  if [ -f "$EXAMPLE_DIR/vault.example.yaml" ]; then
    install -m 0600 "$EXAMPLE_DIR/vault.example.yaml" "$CONFIG_DIR/vault.yaml"
    log "wrote $CONFIG_DIR/vault.yaml from the example — fill in server_url, auth_token and the pin"
  else
    log "warning: vault.example.yaml not found; create $CONFIG_DIR/vault.yaml manually"
  fi
else
  log "keeping existing $CONFIG_DIR/vault.yaml"
fi

if [ "$(id -u)" -eq 0 ] && id -u "$SERVICE_USER" >/dev/null 2>&1; then
  # Hermes Agent and the broker run as $SERVICE_USER; only that account (and
  # root) may read the auth token.
  chown root:"$SERVICE_USER" "$CONFIG_DIR" "$CONFIG_DIR/vault.yaml"
  chmod 0750 "$CONFIG_DIR"
  chmod 0640 "$CONFIG_DIR/vault.yaml"
fi

if [ "$BROKER" -eq 1 ]; then
  [ "$(id -u)" -eq 0 ] || die "--broker requires root (it installs a systemd unit)"
  unit_src=""
  for candidate in "$EXAMPLE_DIR/systemd/hcl-broker.service.in" \
                   "$(dirname "$0")/systemd/hcl-broker.service.in"; do
    [ -f "$candidate" ] && unit_src="$candidate" && break
  done
  [ -n "$unit_src" ] || die "hcl-broker.service.in not found"
  BIN_PATH="$DEST/vault-client"
  CONFIG_PATH="$CONFIG_DIR/vault.yaml"
  sed -e "s|@USER@|$SERVICE_USER|g" \
      -e "s|@BIN@|$BIN_PATH|g" \
      -e "s|@CONFIG@|$CONFIG_PATH|g" \
      -e "s|@CONFIG_DIR@|$CONFIG_DIR|g" \
      -e "s|@RUNTIME@|$RUNTIME_DIR|g" \
      "$unit_src" > /etc/systemd/system/hcl-broker.service
  chmod 0644 /etc/systemd/system/hcl-broker.service
  systemctl daemon-reload
  systemctl enable hcl-broker.service >/dev/null
  log "installed and enabled hcl-broker.service for $SERVICE_USER"
fi

cat <<EOF

Installed Hermes Crypto Lock client $VERSION.

Next steps:
  1. Edit $CONFIG_DIR/vault.yaml: server_url, client_id, auth_token,
     tls.pin_sha256 (and ca_file for a private CA), broker.socket.
  2. Check the one-shot flow:
       vault-client --config $CONFIG_DIR/vault.yaml
  3. Start the broker (if installed):
       systemctl start hcl-broker
       journalctl -u hcl-broker -f
  4. Hermes provider key_cmd:
       vault-client --token --route openai --config $CONFIG_DIR/vault.yaml

Full guide: https://github.com/$REPO/blob/main/deploy/INSTALL.md
EOF
