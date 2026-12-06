#!/usr/bin/env bash
# Hermes Crypto Lock — install the client (and optionally the lease broker)
# on a Linux host that runs Hermes Agent.
#
#   sudo ./install-client.sh --version 1.2.4
#   sudo ./install-client.sh --version 1.2.4 --broker --user hermes
#   ./install-client.sh --binary-dir ./target/release --dest ~/.local/bin --no-service
#   sudo ./install-client.sh --uninstall           # stop the broker, remove the binary
#   sudo ./install-client.sh --uninstall --purge   # ...and drop vault.yaml + CA
set -euo pipefail

REPO="${HCL_REPO:-WendyH/hermes-crypto-lock}"
VERSION="${HCL_VERSION:-1.2.4}"
DEST="/usr/local/bin"
CONFIG_DIR="/etc/hermes-crypto-lock"
SERVICE_USER="${SUDO_USER:-hermes}"
RUNTIME_DIR="hermes-crypto-lock"
BINARY=""
BROKER=0
MODE=install
PURGE=0
ASSUME_YES=0
NO_PROMPT=0
SERVER_URL="${HCL_SERVER_URL:-}"
CLIENT_ID="${HCL_CLIENT_ID:-}"
AUTH_TOKEN="${HCL_AUTH_TOKEN:-}"
PIN="${HCL_PIN:-}"
CA_FILE="${HCL_CA_FILE:-}"
SOCKET="${HCL_BROKER_SOCKET:-}"
SKIP_HERMES=0
SKIP_HERMES_CONFIG=0

usage() {
  cat <<'EOF'
Usage: install-client.sh [options]

  -v, --version VER     release to install (default: 1.2.4, env HCL_VERSION)
      --dest DIR        binary directory (default: /usr/local/bin)
      --config-dir DIR  config directory (default: /etc/hermes-crypto-lock)
      --binary PATH     use a local vault-client binary
      --broker          install a systemd unit for `vault-client --broker`
      --user NAME       account that runs Hermes and the broker (default: $SUDO_USER)
      --runtime-dir DIR runtime directory name for the broker socket
      --server-url URL  HTTPS address of the HCL server
      --client-id ID    client profile name
      --auth-token TOK  client token (prefer HCL_AUTH_TOKEN: argv is visible)
      --pin PIN         SPKI SHA-256 pin of the server certificate
      --ca-file PATH    private CA certificate (sets verify_platform_roots: false)
      --socket PATH     broker socket (default: /run/<runtime-dir>/broker.sock)
      --skip-hermes     do not install the plugin / touch the Hermes config
      --skip-hermes-config
                        install the plugin but leave config.yaml alone
      --hermes-home DIR Hermes home (default: $HERMES_HOME, /home/<user>/.hermes)
      --uninstall       remove the client: stop/disable hcl-broker.service, delete
                        the vault-client binary; kept by default: vault.yaml, CA
      --purge           with --uninstall: also remove the whole config directory
      --no-prompt       never ask questions; leave any missing values as-is
  -y, --yes             do not ask for installation confirmation
  -h, --help            show this help

Without --no-prompt, a fresh vault.yaml is filled in by a short interactive
wizard. All values can also come from the environment:
  HCL_SERVER_URL, HCL_CLIENT_ID, HCL_AUTH_TOKEN, HCL_PIN, HCL_CA_FILE,
  HCL_BROKER_SOCKET

Environment:
  HCL_REPO          GitHub repository (default: WendyH/hermes-crypto-lock)
  HCL_VERSION       release version (same as --version)
  HCL_GITHUB_TOKEN  optional token for API rate limits (Contents: read)
EOF
}

die() { printf 'install-client: %s\n' "$*" >&2; exit 1; }
log() { printf '==> %s\n' "$*"; }

valid_url()    { [[ "$1" =~ ^https://[^[:space:]/]+(:[0-9]+)?/?$ ]]; }
valid_client() { [[ "$1" =~ ^[a-z0-9][a-z0-9_-]{2,63}$ ]]; }
valid_token()  { [[ "$1" =~ ^hcl_v1_[A-Za-z0-9_-]{20,}$ ]]; }
valid_pin()    { [[ "$1" =~ ^[A-Za-z0-9_-]{43}=?$ ]]; }
# Escape the characters that are special inside a sed replacement.
sed_escape()   { printf '%s' "$1" | sed -e 's/[\\&|]/\\&/g'; }

while [ $# -gt 0 ]; do
  case "$1" in
    -v|--version) VERSION="${2:?--version needs a value}"; shift 2 ;;
    --dest) DEST="${2:?--dest needs a value}"; shift 2 ;;
    --config-dir) CONFIG_DIR="${2:?--config-dir needs a value}"; shift 2 ;;
    --binary) BINARY="${2:?--binary needs a value}"; shift 2 ;;
    --broker) BROKER=1; shift ;;
    --user) SERVICE_USER="${2:?--user needs a value}"; shift 2 ;;
    --runtime-dir) RUNTIME_DIR="${2:?--runtime-dir needs a value}"; shift 2 ;;
    --server-url) SERVER_URL="${2:?--server-url needs a value}"; shift 2 ;;
    --client-id) CLIENT_ID="${2:?--client-id needs a value}"; shift 2 ;;
    --auth-token) AUTH_TOKEN="${2:?--auth-token needs a value}"; shift 2 ;;
    --pin) PIN="${2:?--pin needs a value}"; shift 2 ;;
    --ca-file) CA_FILE="${2:?--ca-file needs a value}"; shift 2 ;;
    --socket) SOCKET="${2:?--socket needs a value}"; shift 2 ;;
    --skip-hermes) SKIP_HERMES=1; shift ;;
    --skip-hermes-config) SKIP_HERMES_CONFIG=1; shift ;;
    --hermes-home) HERMES_HOME="${2:?--hermes-home needs a value}"; shift 2 ;;
    --uninstall) MODE=uninstall; shift ;;
    --purge) PURGE=1; shift ;;
    --no-prompt) NO_PROMPT=1; shift ;;
    -y|--yes) ASSUME_YES=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) die "unknown option: $1 (try --help)" ;;
  esac
done

if [ "$MODE" = uninstall ]; then
  unit_path=/etc/systemd/system/hcl-broker.service
  root=0
  if [ "$(id -u)" -eq 0 ]; then root=1; fi
  if [ -f "$unit_path" ]; then
    [ "$root" -eq 1 ] || die "--uninstall needs sudo to remove $unit_path"
    systemctl stop hcl-broker.service 2>/dev/null || true
    systemctl disable hcl-broker.service 2>/dev/null || true
    rm -f "$unit_path"
    systemctl daemon-reload
    systemctl reset-failed 2>/dev/null || true
    log "stopped and removed hcl-broker.service"
  fi
  if [ -e "$DEST/vault-client" ]; then
    rm -f "$DEST/vault-client" 2>/dev/null ||
      die "cannot remove $DEST/vault-client (run with sudo?)"
    log "removed $DEST/vault-client"
  else
    log "skip: no $DEST/vault-client"
  fi
  if [ "$root" -eq 1 ] && [ -d "/run/$RUNTIME_DIR" ]; then
    rm -rf "/run/$RUNTIME_DIR"
    log "removed /run/$RUNTIME_DIR (broker socket)"
  fi
  if [ "$PURGE" -eq 1 ]; then
    if [ -d "$CONFIG_DIR" ]; then
      rm -rf "$CONFIG_DIR" 2>/dev/null ||
        die "cannot remove $CONFIG_DIR (run with sudo?)"
      log "removed $CONFIG_DIR (vault.yaml, downloaded CA)"
    fi
  else
    log "kept $CONFIG_DIR (pass --purge to remove vault.yaml and the CA)"
  fi
  log "uninstalled; restart Hermes if its config referenced the broker"
  exit 0
fi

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

# Public releases download straight from github.com. A token is optional and only
# needed for API rate limits or a private mirror (Contents: read).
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

# First-run wizard: ask only for values we do not already have. Passing every
# value as a parameter/environment variable gives a fully unattended install.
if [ ! -f "$CONFIG_DIR/vault.yaml" ] && [ "$NO_PROMPT" -eq 0 ]; then
  printf '\n%s\n' 'Hermes Crypto Lock — первая настройка клиента'
  printf '%s\n' 'Эти данные выдаёт администратор сервера (см. docs/admin/install.md).' ''
  while ! valid_url "$SERVER_URL"; do
    read -rp 'HTTPS-адрес сервера (https://host:port): ' SERVER_URL
    valid_url "$SERVER_URL" || printf '%s\n' 'Нужен HTTPS-адрес вида https://host:port' >&2
  done
  while ! valid_client "$CLIENT_ID"; do
    read -rp 'Имя клиента (client_id, латиницей): ' CLIENT_ID
    valid_client "$CLIENT_ID" || printf '%s\n' 'Имя: 3..64 символа, a-z/0-9/-/_, начинается с буквы или цифры' >&2
  done
  while ! valid_token "$AUTH_TOKEN"; do
    read -rs -p 'Токен клиента (hcl_v1_..., ввод скрыт): ' AUTH_TOKEN
    printf '\n'
    valid_token "$AUTH_TOKEN" || printf '%s\n' 'Токен должен начинаться с hcl_v1_' >&2
  done
  while ! valid_pin "$PIN"; do
    read -rp 'SPKI SHA-256 pin (43 символа base64url): ' PIN
    valid_pin "$PIN" || printf '%s\n' 'Ожидается 43 символа base64url' >&2
  done
  if [ -z "$CA_FILE" ]; then
    read -rp 'Свой CA-сертификат? [y/N] ' answer
    case "$answer" in y|Y|yes|YES|д|Д|да|Да) read -rp 'Путь к CA-файлу: ' CA_FILE ;; esac
  fi
  printf '\n'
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
    # Fill what the wizard/parameters gave us. The socket must match the one
    # the systemd unit creates, not the Windows example value.
    [ -n "$SOCKET" ] || SOCKET="/run/${RUNTIME_DIR}/broker.sock"
    SED_ARGS=()
    if [ -n "$SERVER_URL" ]; then SED_ARGS+=(-e "s|^server_url:.*|server_url: \"$(sed_escape "$SERVER_URL")\"|"); fi
    if [ -n "$CLIENT_ID" ]; then SED_ARGS+=(-e "s|^client_id:.*|client_id: \"$(sed_escape "$CLIENT_ID")\"|"); fi
    if [ -n "$AUTH_TOKEN" ]; then SED_ARGS+=(-e "s|^auth_token:.*|auth_token: \"$(sed_escape "$AUTH_TOKEN")\"|"); fi
    if [ -n "$PIN" ]; then SED_ARGS+=(-e "s|\"REPLACE_WITH_BASE64URL_SHA256_OF_SPKI\"|\"$(sed_escape "$PIN")\"|"); fi
    SED_ARGS+=(-e "s|^  socket:.*|  socket: '$(sed_escape "$SOCKET")'|")
    if [ -n "$CA_FILE" ]; then
      SED_ARGS+=(-e "s|^  verify_platform_roots:.*|  verify_platform_roots: false|")
      SED_ARGS+=(-e "s|^  # ca_file:.*|  ca_file: '$(sed_escape "$CA_FILE")'|")
    fi
    sed -i "${SED_ARGS[@]}" "$CONFIG_DIR/vault.yaml"
    if [ -n "$SERVER_URL" ] && [ -n "$AUTH_TOKEN" ] && [ -n "$PIN" ]; then
      log "wrote $CONFIG_DIR/vault.yaml with the supplied connection details"
    else
      log "wrote $CONFIG_DIR/vault.yaml from the example — fill in the remaining placeholders"
    fi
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

# --- Hermes side -------------------------------------------------------------
# Windows installed the plugin and providers from one command while Linux needed
# a manual tarball unpack; do the same here so both platforms behave alike.
# Everything is opt-out: --skip-hermes leaves the agent untouched.
HERMES_HOME_DIR="${HERMES_HOME:-}"
if [ -z "$HERMES_HOME_DIR" ]; then
  for candidate in "/home/$SERVICE_USER/.hermes" "$HOME/.hermes"; do
    [ -d "$candidate" ] && HERMES_HOME_DIR="$candidate" && break
  done
fi

if [ "$SKIP_HERMES" -eq 0 ] && [ -n "$HERMES_HOME_DIR" ] && [ -d "$HERMES_HOME_DIR" ]; then
  plugin_src="$EXAMPLE_DIR/integrations/hermes/hcl"
  if [ -d "$plugin_src" ]; then
    install -d -m 0755 "$HERMES_HOME_DIR/plugins"
    rm -rf "$HERMES_HOME_DIR/plugins/hcl"
    cp -r "$plugin_src" "$HERMES_HOME_DIR/plugins/hcl"
    [ "$(id -u)" -eq 0 ] && chown -R "$SERVICE_USER": "$HERMES_HOME_DIR/plugins/hcl" 2>/dev/null || true
    log "installed the Hermes secret-source plugin into $HERMES_HOME_DIR/plugins/hcl"
  else
    log "warning: integrations/hermes/hcl is not in the archive; plugin not installed"
  fi

  if [ "$SKIP_HERMES_CONFIG" -eq 0 ] && [ -f "$HERMES_HOME_DIR/config.yaml" ]; then
    HERMES_PYTHON="${HERMES_PYTHON:-$(command -v python3 || true)}"
    if [ -n "$HERMES_PYTHON" ] && "$HERMES_PYTHON" -c 'import yaml' 2>/dev/null; then
      SOCKET="$SOCKET" "$HERMES_PYTHON" - "$HERMES_HOME_DIR/config.yaml" <<'PY'
import os, sys, shutil, time, yaml
path = sys.argv[1]
socket = os.environ["SOCKET"]
shutil.copyfile(path, f"{path}.bak-hcl-{time.strftime('%Y%m%d%H%M%S')}")
with open(path, encoding="utf-8") as handle:
    raw = handle.read()
config = yaml.safe_load(raw) or {}
plugins = config.setdefault("plugins", {})
enabled = plugins.setdefault("enabled", [])
if isinstance(enabled, list) and "hcl" not in enabled:
    enabled.append("hcl")
if not isinstance(config.get("secrets"), dict):
    config["secrets"] = {}
config["secrets"]["hcl"] = {"enabled": True, "socket": socket}
with open(path, "w", encoding="utf-8", newline="\r\n" if "\r\n" in raw else "\n") as handle:
    yaml.safe_dump(config, handle, sort_keys=False, allow_unicode=True)
print("plugins.hcl and secrets.hcl synced")
PY
      log "enabled secrets.hcl in $HERMES_HOME_DIR/config.yaml (backup saved)"
    else
      log "warning: python3 with PyYAML not found; enable plugins.hcl and secrets.hcl by hand"
    fi
  fi

  # Providers come from the server catalog: one approval, then the model list,
  # key_cmd and the private CA all land in config.yaml correctly.
  if [ "$SKIP_HERMES_CONFIG" -eq 0 ] && [ "$BROKER" -eq 1 ]; then
    log "starting hcl-broker and asking for one approval (check Telegram)"
    systemctl restart hcl-broker.service || true
    tried=0
    while [ "$tried" -lt 60 ]; do
      if vault-client --write-hermes-config --config "$CONFIG_DIR/vault.yaml" >/dev/null 2>&1; then
        log "wrote HCL providers into the Hermes config"
        break
      fi
      tried=$((tried + 1))
      sleep 5
    done
    [ "$tried" -lt 60 ] || log "warning: no lease yet; approve in Telegram, then run:
       vault-client --write-hermes-config --config $CONFIG_DIR/vault.yaml"
  fi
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

Full guide: https://github.com/$REPO/blob/main/docs/admin/install.md
EOF
