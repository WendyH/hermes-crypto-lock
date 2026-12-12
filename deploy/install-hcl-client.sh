#!/usr/bin/env bash
# Hermes Crypto Lock 2.0 - install the `hcl` client on Linux (per-user).
#
#   curl -fsSL https://raw.githubusercontent.com/WendyH/hermes-crypto-lock/main/deploy/install-hcl-client.sh \
#     | bash -s -- --join "hcl://enroll/..."
#   ./install-hcl-client.sh --server https://host:9443 --pin ... --client-id pc-01 --ca cert.pem
#
# No root: the binary goes to ~/.local/bin, the config to ~/.config/hcl, and the
# broker runs as a systemd *user* unit. Never prints the token.
set -euo pipefail

VERSION="${HCL_VERSION:-2.0.0}"
REPO="${HCL_REPO:-WendyH/hermes-crypto-lock}"
DEST="${HCL_DEST:-$HOME/.local/bin}"
CONFIG="${HCL_CONFIG:-$HOME/.config/hcl/client.toml}"
JOIN="${HCL_JOIN_URI:-}"
SERVER="${HCL_SERVER_URL:-}"
PIN="${HCL_PIN:-}"
CLIENT_ID="${HCL_CLIENT_ID:-}"
CA="${HCL_CA_FILE:-}"
BINARY_DIR="${HCL_BINARY_DIR:-}"
SKIP_JOIN=0
SKIP_HERMES=0
WAIT_SECONDS="${HCL_WAIT_SECONDS:-300}"
NO_BROKER=0
NO_PATH=0
FORCE=0

usage() {
    cat <<'EOF'
Usage: install-hcl-client.sh [options]

  --join URI          redeem a one-time hcl://enroll/... code
  --server URL        device login instead: https://host:9443
  --pin PIN           SPKI pin (required with --server)
  --client-id ID      client id reserved by the admin (required with --server)
  --ca FILE           server PEM certificate (self-signed servers)
  --version V         release version (default 2.0.0)
  --dest DIR          install directory (default ~/.local/bin)
  --config FILE       client.toml path (default ~/.config/hcl/client.toml)
  --binary-dir DIR    use a local build instead of downloading
  --skip-join         install the binary only
  --no-broker         do not install the systemd user unit
  --skip-hermes       do not write the HCL providers into Hermes config.yaml
  --wait SECONDS      wait for the Telegram approval before writing them (default 300)
  --no-path           do not add the install directory to ~/.profile
  --force             replace an existing config
  -h, --help
EOF
}

while [ $# -gt 0 ]; do
    case "$1" in
        --join) JOIN="$2"; shift 2 ;;
        --server) SERVER="$2"; shift 2 ;;
        --pin) PIN="$2"; shift 2 ;;
        --client-id) CLIENT_ID="$2"; shift 2 ;;
        --ca) CA="$2"; shift 2 ;;
        --version) VERSION="$2"; shift 2 ;;
        --dest) DEST="$2"; shift 2 ;;
        --config) CONFIG="$2"; shift 2 ;;
        --binary-dir) BINARY_DIR="$2"; shift 2 ;;
        --skip-join) SKIP_JOIN=1; shift ;;
        --no-broker) NO_BROKER=1; shift ;;
        --skip-hermes) SKIP_HERMES=1; shift ;;
        --wait) WAIT_SECONDS="$2"; shift 2 ;;
        --no-path) NO_PATH=1; shift ;;
        --force) FORCE=1; shift ;;
        -h|--help) usage; exit 0 ;;
        *) echo "unknown option: $1" >&2; usage >&2; exit 2 ;;
    esac
done

step() { printf '==> %s\n' "$*"; }
die() { printf 'error: %s\n' "$*" >&2; exit 1; }

command -v curl >/dev/null 2>&1 || die "curl is required"
command -v tar >/dev/null 2>&1 || die "tar is required"

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

if [ -n "$BINARY_DIR" ]; then
    [ -x "$BINARY_DIR/hcl" ] || die "no executable hcl in $BINARY_DIR"
    binary="$BINARY_DIR/hcl"
else
    asset="hermes-crypto-lock-$VERSION-x86_64-unknown-linux-gnu.tar.gz"
    base="https://github.com/$REPO/releases/download/v$VERSION"
    step "downloading $asset"
    curl -fsSL "$base/$asset" -o "$work/$asset"
    curl -fsSL "$base/SHA256SUMS" -o "$work/SHA256SUMS"
    expected="$(awk -v name="$asset" '$2 == name || $2 == "*" name { print $1 }' "$work/SHA256SUMS")"
    [ -n "$expected" ] || die "SHA256SUMS has no entry for $asset"
    actual="$(sha256sum "$work/$asset" | awk '{print $1}')"
    [ "$actual" = "$expected" ] || die "checksum mismatch for $asset"
    mkdir -p "$work/expanded"
    tar -xzf "$work/$asset" -C "$work/expanded"
    binary="$(find "$work/expanded" -type f -name hcl -perm -u+x | head -n 1)"
    [ -n "$binary" ] || die "the archive does not contain hcl"
fi

mkdir -p "$DEST"
install -m 0755 "$binary" "$DEST/hcl"
step "installed $DEST/hcl"

if [ "$NO_PATH" -eq 0 ]; then
    profile="$HOME/.profile"
    touch "$profile"
    if ! grep -Fqs "HCL path" "$profile"; then
        printf '\n# HCL path\ncase ":$PATH:" in *":%s:"*) ;; *) export PATH="%s:$PATH" ;; esac\n' \
            "$DEST" "$DEST" >>"$profile"
        step "added $DEST to PATH in $profile (restart the shell)"
    fi
    case ":$PATH:" in *":$DEST:"*) ;; *) export PATH="$DEST:$PATH" ;; esac
fi

"$DEST/hcl" --version

if [ "$SKIP_JOIN" -eq 0 ]; then
    if [ -f "$CONFIG" ] && [ "$FORCE" -eq 0 ]; then
        step "$CONFIG already exists; keeping it (pass --force to replace)"
    elif [ -n "$JOIN" ]; then
        step "joining with the enrollment code"
        if [ "$FORCE" -eq 1 ]; then
            "$DEST/hcl" --config "$CONFIG" join "$JOIN" --force
        else
            "$DEST/hcl" --config "$CONFIG" join "$JOIN"
        fi
    elif [ -n "$SERVER" ]; then
        [ -n "$PIN" ] || die "--pin is required with --server"
        [ -n "$CLIENT_ID" ] || die "--client-id is required with --server"
        [ -n "$CA" ] || die "--ca is required for the self-signed server"
        [ -f "$CA" ] || die "cannot read $CA"
        step "asking Telegram to approve $CLIENT_ID"
        "$DEST/hcl" --config "$CONFIG" login "$SERVER" \
            --pin "$PIN" --client "$CLIENT_ID" --ca "$CA"
    else
        die "pass --join, or --server with --pin, --client-id and --ca"
    fi
fi

if [ "$NO_BROKER" -eq 0 ] || [ "${SKIP_HERMES:-0}" -eq 0 ]; then
    # The CLI copies the binary too (`--install-self`, honouring
    # `HCL_INSTALL_BIN`), so "where hcl lives" has one implementation, not two
    # that can disagree. `--skip-join` with no config means "binary only", which
    # the CLI refuses by design; the join above already happened, so run the
    # remaining steps without it.
    HCL_INSTALL_BIN="$DEST/hcl"
    export HCL_INSTALL_BIN
    install_args=(install --install-self)
    [ "${NO_PATH:-0}" -eq 1 ] && install_args+=(--no-path)
    if [ -n "$JOIN" ]; then
        install_args+=(--join "$JOIN")
    elif [ -n "$SERVER" ]; then
        install_args+=(--server "$SERVER" --pin "$PIN" --client-id "$CLIENT_ID" --ca "$CA")
    fi
    [ "$FORCE" -eq 1 ] && install_args+=(--force)
    if [ "$SKIP_JOIN" -eq 1 ] && [ -f "$CONFIG" ]; then
        install_args+=(--skip-join)
    fi
    [ "$NO_BROKER" -eq 1 ] && install_args+=(--no-broker)
    if [ "${SKIP_HERMES:-0}" -eq 1 ]; then
        install_args+=(--skip-hermes)
    fi
    [ -n "${HERMES_HOME:-}" ] && install_args+=(--hermes-home "$HERMES_HOME")
    install_args+=(--wait "$WAIT_SECONDS")
    step "running: hcl install"
    "$DEST/hcl" --config "$CONFIG" "${install_args[@]}"
fi

if [ -f "$CONFIG" ]; then
    step "running diagnostics"
    "$DEST/hcl" --config "$CONFIG" doctor --json
else
    step "no client config yet; skipping diagnostics"
fi

# The provider block is what makes Hermes usable; without it the agent never
# talks to the proxy. Linux had no equivalent of the Windows step at all.
if [ "${SKIP_HERMES:-0}" -eq 0 ] && [ -f "$CONFIG" ]; then
    HERMES_HOME_DIR="${HERMES_HOME:-$HOME/.hermes}"
    if [ -f "$HERMES_HOME_DIR/config.yaml" ]; then
        step "writing the HCL providers into $HERMES_HOME_DIR/config.yaml"
        if "$DEST/hcl" --config "$CONFIG" write-hermes-config \
            --hermes-config "$HERMES_HOME_DIR/config.yaml" --wait "${WAIT_SECONDS:-300}"; then
            step "Hermes now has the HCL providers (restart the agent to pick them up)"
        else
            printf 'warning: the provider block was not written; approve the broker in Telegram, then run:\n  %s --config %s write-hermes-config\n' \
                "$DEST/hcl" "$CONFIG" >&2
        fi
    else
        step "no Hermes config at $HERMES_HOME_DIR/config.yaml; skipping the provider block"
    fi
fi

printf '\nDone. Next:\n  hcl status\n  hcl token\n'
