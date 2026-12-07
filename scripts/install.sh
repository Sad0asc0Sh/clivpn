#!/usr/bin/env bash
# CLIVPN secure zero-touch bootstrap installer & upgrader (Linux Debian/Ubuntu, amd64/arm64).
#
# Panel fresh install:
#   curl -fsSL https://raw.githubusercontent.com/Sad0asc0Sh/clivpn/main/scripts/install.sh | sudo bash -s -- --panel
#
# Node enrollment (pass single-use token via env/file/stdin — NEVER via CLI argv):
#   CLIVPN_ENROLL_TOKEN="clivpn_enr_..." curl -fsSL ... | sudo -E bash -s -- --node --panel-url https://P:8443 --node-id node-2 --pin SHA256
#
# Upgrade existing v1.9.3/v1.10.x installation (preserves config, DB, credentials, Node identity):
#   sudo ./scripts/install.sh --upgrade
set -euo pipefail

MODE=""
UPGRADE=0
REPAIR=0
SKIP_SETUP=0
NON_INTERACTIVE=0
INSTALL_DOCKER=0
ALLOW_LOCAL_UNVERIFIED=0

PANEL_URL=""
NODE_ID=""
PIN=""
CA_CERT=""
BINARY=""
EXPECTED_SHA256=""
CHECKSUMS_FILE=""
REPO=""
VERSION=""
ENROLL_TOKEN_FILE=""
TOKEN_FILE=""
TOKEN_STDIN=0

BIN_PATH="${CLIVPN_BIN_PATH:-/usr/local/bin/clivpn}"
ETC_DIR="${CLIVPN_ETC_DIR:-/etc/clivpn}"
DATA_DIR="${CLIVPN_DATA_DIR:-/var/lib/clivpn}"
SYSTEMD_DIR="${CLIVPN_SYSTEMD_DIR:-/etc/systemd/system}"
MIN_DISK_MB="${CLIVPN_MIN_DISK_MB:-100}"
MIN_RAM_MB="${CLIVPN_MIN_RAM_MB:-200}"

usage() {
  cat <<'EOF'
Usage: install.sh [OPTIONS]

Modes (auto-detected on --upgrade / --repair when config exists):
  --panel                   Install/converge CLIVPN Panel mode
  --node                    Install/converge CLIVPN Node mode
  --upgrade                 Upgrade existing CLIVPN binary & preserve credentials/DB
  --repair                  Re-verify binary/unit and run unified repair setup

Artifact & verification:
  --binary PATH             Install a local binary (requires --checksum, --checksums-file, or --allow-local-unverified)
  --checksum SHA256         Expected 64-hex SHA-256 checksum for --binary
  --checksums-file PATH     Local SHA256SUMS manifest for --binary
  --allow-local-unverified  Explicitly opt out of checksum check for local dev --binary
  --repo OWNER/REPO         GitHub repository (default: Sad0asc0Sh/clivpn)
  --version TAG             Pinned release tag (e.g. v1.10.0)
  --pin SHA256[,SHA256]     Panel TLS leaf certificate SHA-256 pin(s)
  --ca-cert PATH            Trusted CA / self-signed PEM certificate for Panel HTTPS

Node enrollment:
  --panel-url URL           Panel HTTPS URL (e.g. https://panel.example:8443)
  --node-id ID              Node identifie
  --enroll-token-file PATH  File containing single-use enrollment token (mode 0600 recommended)
  --token-file PATH         File containing bound node token (mode 0600 recommended)
  --token-stdin             Read enrollment/node token from stdin (avoid shell argv)
  Env: CLIVPN_ENROLL_TOKEN or CLIVPN_TOKEN

Lifecycle behavior:
  --install-docker          Authorize installing Docker Engine if missing (Panel mode only)
  --non-interactive         Run clivpn setup without interactive prompts
  --yes                     Alias for --non-interactive
  --skip-setup              Do not invoke 'clivpn setup --all' after installation
  -h, --help                Show this help and exit
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --panel) MODE="panel"; shift ;;
    --node) MODE="node"; shift ;;
    --upgrade) UPGRADE=1; shift ;;
    --repair) REPAIR=1; shift ;;
    --skip-setup) SKIP_SETUP=1; shift ;;
    --non-interactive|--yes) NON_INTERACTIVE=1; shift ;;
    --install-docker) INSTALL_DOCKER=1; shift ;;
    --allow-local-unverified) ALLOW_LOCAL_UNVERIFIED=1; shift ;;
    --panel-url) PANEL_URL="${2:-}"; shift 2 ;;
    --node-id) NODE_ID="${2:-}"; shift 2 ;;
    --pin) PIN="${2:-}"; shift 2 ;;
    --ca-cert) CA_CERT="${2:-}"; shift 2 ;;
    --binary) BINARY="${2:-}"; shift 2 ;;
    --checksum) EXPECTED_SHA256="${2:-}"; shift 2 ;;
    --checksums-file) CHECKSUMS_FILE="${2:-}"; shift 2 ;;
    --repo) REPO="${2:-}"; shift 2 ;;
    --version) VERSION="${2:-}"; shift 2 ;;
    --enroll-token-file) ENROLL_TOKEN_FILE="${2:-}"; shift 2 ;;
    --token-file) TOKEN_FILE="${2:-}"; shift 2 ;;
    --token-stdin) TOKEN_STDIN=1; shift ;;
    --token|--token=*|--enroll-token|--enroll-token=*)
      echo "ERROR: passing tokens on the command line ($1) is rejected because CLI arguments are visible in process listings and shell history." >&2
      echo "Use CLIVPN_ENROLL_TOKEN=..., CLIVPN_TOKEN=..., --enroll-token-file, --token-file, or --token-stdin instead." >&2
      exit 1
      ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown argument: $1" >&2; usage >&2; exit 1 ;;
  esac
done

log() { echo "[clivpn-install] $*"; }
fail() { echo "[clivpn-install] ERROR: $*" >&2; exit 1; }

# --- OS, arch, permissions & resource preflight ---
[[ "${EUID}" -eq 0 || "${CLIVPN_ALLOW_NONROOT_TEST:-0}" == "1" ]] || fail "Please run as root (sudo)."
[[ "$(uname -s)" == "Linux" ]] || fail "clivpn supports Linux hosts only."

if [[ "${CLIVPN_SKIP_OS_CHECK:-0}" != "1" ]]; then
  if [[ -r /etc/os-release ]]; then
    # shellcheck disable=SC1091
    . /etc/os-release
    os_check="${ID:-} ${ID_LIKE:-}"
    if [[ ! " $os_check " =~ [[:space:]](debian|ubuntu)[[:space:]] ]]; then
      fail "Unsupported Linux distribution (${ID:-unknown}); supported: Debian and Ubuntu."
    fi
  else
    fail "/etc/os-release missing; cannot verify Debian/Ubuntu host."
  fi
fi

case "$(uname -m)" in
  x86_64|amd64) ARCH="amd64" ;;
  aarch64|arm64) ARCH="arm64" ;;
  *) fail "Unsupported architecture $(uname -m); supported: amd64, arm64." ;;
esac

# Auto-detect existing config/mode on --upgrade / --repair or re-install
EXISTING_CONFIG="$ETC_DIR/config.yaml"
if [[ -z "$MODE" && -r "$EXISTING_CONFIG" ]]; then
  detected_mode="$(awk -F: '/^[[:space:]]*mode:[[:space:]]*/ {gsub(/[[:space:]"\x27]/, "", $2); print $2; exit}' "$EXISTING_CONFIG" 2>/dev/null || true)"
  if [[ "$detected_mode" == "panel" || "$detected_mode" == "node" ]]; then
    MODE="$detected_mode"
    log "Detected existing installation in mode=$MODE at $EXISTING_CONFIG"
  fi
fi
[[ -n "$MODE" ]] || fail "Specify --panel or --node (no existing $EXISTING_CONFIG detected to infer mode)."

# Read secrets securely (env / file / stdin only — never argv).
RESOLVED_ENROLL_TOKEN="${CLIVPN_ENROLL_TOKEN:-}"
RESOLVED_BOUND_TOKEN="${CLIVPN_TOKEN:-}"
if [[ -n "$ENROLL_TOKEN_FILE" ]]; then
  [[ -r "$ENROLL_TOKEN_FILE" ]] || fail "Cannot read --enroll-token-file: $ENROLL_TOKEN_FILE"
  RESOLVED_ENROLL_TOKEN="$(tr -d '\r\n' < "$ENROLL_TOKEN_FILE")"
fi
if [[ -n "$TOKEN_FILE" ]]; then
  [[ -r "$TOKEN_FILE" ]] || fail "Cannot read --token-file: $TOKEN_FILE"
  RESOLVED_BOUND_TOKEN="$(tr -d '\r\n' < "$TOKEN_FILE")"
fi
if [[ "$TOKEN_STDIN" -eq 1 ]]; then
  read -r stdin_tok || true
  stdin_tok="$(printf '%s' "$stdin_tok" | tr -d '\r\n')"
  if [[ -z "$RESOLVED_ENROLL_TOKEN" && -z "$RESOLVED_BOUND_TOKEN" ]]; then
    RESOLVED_ENROLL_TOKEN="$stdin_tok"
  fi
fi

# Verify disk & RAM capacity.
mkdir -p "$(dirname "$BIN_PATH")" "$ETC_DIR" "$DATA_DIR" "$SYSTEMD_DIR"
avail_mb="$(df -Pm "$(dirname "$BIN_PATH")" | awk 'NR==2 {print $4}')"
if [[ -n "$avail_mb" && "$avail_mb" -lt "$MIN_DISK_MB" ]]; then
  fail "Insufficient disk space (${avail_mb}MB available, require >= ${MIN_DISK_MB}MB)."
fi
if [[ -r /proc/meminfo ]]; then
  mem_mb="$(awk '/MemTotal:/ {printf "%d", $2/1024}' /proc/meminfo)"
  if [[ -n "$mem_mb" && "$mem_mb" -lt "$MIN_RAM_MB" ]]; then
    fail "Insufficient memory (${mem_mb}MB RAM, require >= ${MIN_RAM_MB}MB)."
  fi
fi

# Staging directory cleaned on exit.
STAGE_DIR="$(mktemp -d "${TMPDIR:-/tmp}/clivpn-install.XXXXXX")"
chmod 0700 "$STAGE_DIR"
cleanup_stage() {
  rm -rf "$STAGE_DIR"
}
trap cleanup_stage EXIT

# Install only missing role-specific dependencies.
ensure_missing_deps() {
  local missing=()
  command -v awk >/dev/null 2>&1 || missing+=(gawk)
  command -v sha256sum >/dev/null 2>&1 || missing+=(coreutils)
  if [[ -z "$BINARY" || -n "$PANEL_URL" ]]; then
    command -v curl >/dev/null 2>&1 || missing+=(curl)
    if [[ ! -f /etc/ssl/certs/ca-certificates.crt ]]; then
      missing+=(ca-certificates)
    fi
  fi
  if [[ -n "$PIN" ]]; then
    command -v openssl >/dev/null 2>&1 || missing+=(openssl)
  fi
  if [[ "${#missing[@]}" -gt 0 ]]; then
    if [[ "${CLIVPN_SKIP_APT:-0}" == "1" ]]; then
      fail "Missing required tools (${missing[*]}) and CLIVPN_SKIP_APT=1."
    fi
    command -v apt-get >/dev/null 2>&1 || fail "Missing dependencies (${missing[*]}) and apt-get unavailable."
    log "Installing missing dependencies: ${missing[*]}"
    DEBIAN_FRONTEND=noninteractive apt-get update -qq
    DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends "${missing[@]}"
  fi

  if [[ "$MODE" == "panel" && "$INSTALL_DOCKER" -eq 1 ]]; then
    if ! command -v docker >/dev/null 2>&1; then
      if [[ "${CLIVPN_SKIP_APT:-0}" == "1" ]]; then
        fail "Docker installation requested (--install-docker) while CLIVPN_SKIP_APT=1."
      fi
      log "Installing Docker Engine (explicitly authorized via --install-docker; existing workloads untouched)..."
      DEBIAN_FRONTEND=noninteractive apt-get update -qq
      DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends docker.io
      systemctl enable docker >/dev/null 2>&1 || true
      systemctl start docker >/dev/null 2>&1 || true
    else
      log "Docker already installed; preserving existing containers and daemon configuration."
    fi
  fi
}
ensure_missing_deps

# Network preflight only for remote artifact downloads.
if [[ -z "$BINARY" && "${CLIVPN_SKIP_NET_CHECK:-0}" != "1" ]]; then
  if [[ -n "$PANEL_URL" && -z "$REPO" ]]; then
    probe_url="${PANEL_URL%/}/healthz"
  else
    probe_url="https://github.com"
  fi
  # Perform TLS/TCP check without -k when CA/public endpoint; pin check happens in prepare_panel_trust.
  if [[ -z "$PIN" && -z "$CA_CERT" && "$probe_url" == https://* ]]; then
    curl --proto '=https' --tlsv1.2 -fsSLI --connect-timeout 8 "$probe_url" >/dev/null || fail "Network check failed for $probe_url"
  fi
fi

# --- Checksum verification helpers ---
normalize_hex() {
  printf '%s' "$1" | tr '[:upper:]' '[:lower:]' | tr -d '[:space:]'
}

verify_file_against_hex() {
  local file="$1" expect="$2" label="$3" actual
  expect="$(normalize_hex "$expect")"
  [[ "$expect" =~ ^[0-9a-f]{64}$ ]] || fail "Invalid SHA-256 digest for $label: '$expect'"
  actual="$(sha256sum "$file" | awk '{print tolower($1)}')"
  [[ "$actual" == "$expect" ]] || fail "SHA-256 mismatch for $label: expected=$expect actual=$actual"
  log "Verified SHA-256 for $label ($actual)."
}

verify_file_against_sums() {
  local sums_file="$1" target_name="$2" file="$3" expect
  [[ -s "$sums_file" ]] || fail "Missing or empty checksums manifest ($sums_file); refusing unverified install."
  expect="$(awk -v name="$target_name" '{
    f = $2;
    sub(/^\*/, "", f);
    if (f == name) { print tolower($1); exit }
  }' "$sums_file")"
  [[ -n "$expect" ]] || fail "Checksum manifest does not list '$target_name'; refusing unverified install."
  verify_file_against_hex "$file" "$expect" "$target_name"
}

prepare_panel_tls_args() {
  PANEL_CURL_ARGS=(--proto '=https' --tlsv1.2 -fsSL)
  if [[ "${CLIVPN_ALLOW_LOOPBACK_HTTP:-0}" == "1" && "$PANEL_URL" =~ ^http://(127\.0\.0\.1|localhost|\[::1\])(:[0-9]+)?(/|$) ]]; then
    PANEL_CURL_ARGS=(-fsSL)
    return 0
  fi
  [[ "$PANEL_URL" == https://* ]] || fail "Panel URL must use HTTPS (got: $PANEL_URL)"
  if [[ -n "$CA_CERT" ]]; then
    [[ -r "$CA_CERT" ]] || fail "Cannot read --ca-cert file: $CA_CERT"
    PANEL_CURL_ARGS+=(--cacert "$CA_CERT")
    return 0
  fi
  if [[ -n "$PIN" ]]; then
    local hostport host port cert_pem="$STAGE_DIR/panel.crt" got_pin norm_pins matched=0
    hostport="${PANEL_URL#https://}"
    hostport="${hostport%%/*}"
    if [[ "$hostport" == \[*\]* ]]; then
      host="${hostport#\[}"
      host="${host%%\]*}"
      port="${hostport#*\]}"
      port="${port#:}"
    elif [[ "$hostport" == *:* ]]; then
      host="${hostport%:*}"
      port="${hostport##*:}"
    else
      host="$hostport"
      port="443"
    fi
    [[ -n "$port" ]] || port="443"
    log "Pinning Panel TLS leaf certificate for $host:$port ..."
    openssl s_client -servername "$host" -connect "$host:$port" </dev/null 2>/dev/null \
      | openssl x509 -outform PEM > "$cert_pem" \
      || fail "Failed to retrieve TLS certificate from $host:$port"
    got_pin="$(openssl x509 -in "$cert_pem" -outform DER 2>/dev/null | sha256sum | awk '{print tolower($1)}')"
    [[ "$got_pin" =~ ^[0-9a-f]{64}$ ]] || fail "Failed to compute TLS certificate pin for $host:$port"
    norm_pins="$(printf '%s' "$PIN" | tr '[:upper:]' '[:lower:]' | sed 's/sha256://g; s/://g; s/[[:space:]]//g')"
    IFS=',' read -ra pin_list <<< "$norm_pins"
    for p in "${pin_list[@]}"; do
      if [[ -n "$p" && "$p" == "$got_pin" ]]; then
        matched=1
        break
      fi
    done
    [[ "$matched" -eq 1 ]] || fail "Panel TLS certificate pin mismatch (got=$got_pin)"
    log "Panel TLS certificate pin verified ($got_pin)."
    PANEL_CURL_ARGS+=(--cacert "$cert_pem")
  fi
}

# --- Legacy v0/v1 migration if present ---
if [[ -d /etc/xui-insight || -d /var/lib/xui-insight || -f /etc/systemd/system/xui-insight.service ]]; then
  log "Legacy xui-insight detected — migrating paths safely to clivpn..."
  if [[ "${CLIVPN_SKIP_SYSTEMCTL:-0}" != "1" ]] && command -v systemctl >/dev/null 2>&1; then
    systemctl stop xui-insight 2>/dev/null || true
    systemctl disable xui-insight 2>/dev/null || true
  fi
  [[ -d /etc/xui-insight && ! -d "$ETC_DIR" ]] && mv /etc/xui-insight "$ETC_DIR"
  [[ -d /var/lib/xui-insight && ! -d "$DATA_DIR" ]] && mv /var/lib/xui-insight "$DATA_DIR"
  [[ -f "$DATA_DIR/insight.db" && ! -f "$DATA_DIR/clivpn.db" ]] && mv "$DATA_DIR/insight.db" "$DATA_DIR/clivpn.db"
  rm -f "$SYSTEMD_DIR/xui-insight.service"
fi

install -d -m 0755 "$ETC_DIR" "$DATA_DIR" "$DATA_DIR/geoip" "$DATA_DIR/bin" "$DATA_DIR/backups" "$SYSTEMD_DIR"

# --- Stage and verify target binary BEFORE mutating live binary ---
STAGED_BIN="$STAGE_DIR/clivpn"
STAGED_SUMS="$STAGE_DIR/SHA256SUMS"

download_github() {
  local repo="${REPO:-Sad0asc0Sh/clivpn}" base asset="clivpn-linux-$ARCH"
  if [[ -n "${CLIVPN_GITHUB_BASE:-}" ]]; then
    base="${CLIVPN_GITHUB_BASE%/}"
  elif [[ -n "$VERSION" ]]; then
    base="https://github.com/$repo/releases/download/$VERSION"
  else
    base="https://github.com/$repo/releases/latest/download"
  fi
  local gh_curl=(curl --proto '=https' --tlsv1.2 -fsSL)
  if [[ "$base" == http://127.0.0.1* || "$base" == http://localhost* || "$base" == file://* ]]; then
    gh_curl=(curl -fsSL)
  fi
  log "Downloading $asset and SHA256SUMS from $base ..."
  "${gh_curl[@]}" "$base/SHA256SUMS" -o "$STAGED_SUMS" || fail "Failed to download required SHA256SUMS from $base"
  "${gh_curl[@]}" "$base/$asset" -o "$STAGED_BIN" || fail "Failed to download $asset from $base"
  chmod 0755 "$STAGED_BIN"
  verify_file_against_sums "$STAGED_SUMS" "$asset" "$STAGED_BIN"
}

download_panel() {
  local base="${PANEL_URL%/}" asset="clivpn-$ARCH" tok auth_cfg="$STAGE_DIR/curl-auth.cfg"
  tok="${RESOLVED_BOUND_TOKEN:-$RESOLVED_ENROLL_TOKEN}"
  prepare_panel_tls_args
  local cmd=("${PANEL_CURL_ARGS[@]}")
  if [[ -n "$tok" ]]; then
    printf 'header = "Authorization: Bearer %s"\n' "$tok" > "$auth_cfg"
    chmod 0600 "$auth_cfg"
    cmd+=(-K "$auth_cfg")
  fi
  log "Downloading $asset and SHA256SUMS from Panel $base ..."
  curl "${cmd[@]}" "$base/dl/SHA256SUMS" -o "$STAGED_SUMS" || fail "Panel /dl/SHA256SUMS unavailable; refusing unverified fallback."
  curl "${cmd[@]}" "$base/dl/$asset" -o "$STAGED_BIN" || fail "Failed to download $asset from Panel $base"
  chmod 0755 "$STAGED_BIN"
  verify_file_against_sums "$STAGED_SUMS" "$asset" "$STAGED_BIN"
}

if [[ -n "$BINARY" ]]; then
  [[ -r "$BINARY" ]] || fail "Local binary not readable: $BINARY"
  install -m 0755 "$BINARY" "$STAGED_BIN"
  if [[ -n "$EXPECTED_SHA256" ]]; then
    verify_file_against_hex "$STAGED_BIN" "$EXPECTED_SHA256" "$(basename "$BINARY")"
  elif [[ -n "$CHECKSUMS_FILE" ]]; then
    verify_file_against_sums "$CHECKSUMS_FILE" "$(basename "$BINARY")" "$STAGED_BIN" 2>/dev/null \
      || verify_file_against_sums "$CHECKSUMS_FILE" "clivpn-linux-$ARCH" "$STAGED_BIN"
  elif [[ -r "$(dirname "$BINARY")/SHA256SUMS" ]]; then
    adj="$(dirname "$BINARY")/SHA256SUMS"
    verify_file_against_sums "$adj" "$(basename "$BINARY")" "$STAGED_BIN" 2>/dev/null \
      || verify_file_against_sums "$adj" "clivpn-linux-$ARCH" "$STAGED_BIN"
  elif [[ "$ALLOW_LOCAL_UNVERIFIED" -eq 1 ]]; then
    log "WARNING: installing local binary without checksum verification (--allow-local-unverified)."
  else
    fail "Local --binary requires --checksum, --checksums-file, adjacent SHA256SUMS, or explicit --allow-local-unverified."
  fi
elif [[ -n "$REPO" ]]; then
  download_github
elif [[ -n "$PANEL_URL" ]]; then
  download_panel
else
  download_github
fi

# Pre-swap smoke validation
if [[ "${CLIVPN_SKIP_SMOKE:-0}" != "1" ]]; then
  if ! "$STAGED_BIN" version >/dev/null 2>&1; then
    fail "Staged binary failed pre-swap 'clivpn version' smoke check; existing installation untouched."
  fi
fi

# --- Secure backup of existing installation ---
WAS_ACTIVE=0
if [[ "${CLIVPN_SKIP_SYSTEMCTL:-0}" != "1" ]] && command -v systemctl >/dev/null 2>&1; then
  if systemctl is-active --quiet clivpn 2>/dev/null; then
    WAS_ACTIVE=1
  fi
fi

HAS_BACKUP=0
BACKUP_DIR=""
if [[ -f "$BIN_PATH" || -f "$EXISTING_CONFIG" ]]; then
  BACKUP_DIR="$DATA_DIR/backups/$(date -u +%Y%m%dT%H%M%SZ)-$$"
  install -d -m 0700 "$BACKUP_DIR"
  [[ -f "$BIN_PATH" ]] && install -m 0755 "$BIN_PATH" "$BACKUP_DIR/clivpn"
  [[ -f "$EXISTING_CONFIG" ]] && install -m 0600 "$EXISTING_CONFIG" "$BACKUP_DIR/config.yaml"
  [[ -f "$SYSTEMD_DIR/clivpn.service" ]] && install -m 0644 "$SYSTEMD_DIR/clivpn.service" "$BACKUP_DIR/clivpn.service"
  [[ -f "$DATA_DIR/clivpn.db" ]] && install -m 0600 "$DATA_DIR/clivpn.db" "$BACKUP_DIR/clivpn.db"
  HAS_BACKUP=1
  log "Created pre-change backup in $BACKUP_DIR"
fi

rollback_upgrade() {
  local reason="$1"
  echo "[clivpn-install] ERROR: $reason — rolling back..." >&2
  if [[ "$HAS_BACKUP" -eq 1 ]]; then
    [[ -f "$BACKUP_DIR/clivpn" ]] && {
      install -m 0755 "$BACKUP_DIR/clivpn" "${BIN_PATH}.rollback.$$"
      mv -f "${BIN_PATH}.rollback.$$" "$BIN_PATH"
    }
    [[ -f "$BACKUP_DIR/config.yaml" ]] && install -m 0600 "$BACKUP_DIR/config.yaml" "$EXISTING_CONFIG"
    [[ -f "$BACKUP_DIR/clivpn.service" ]] && install -m 0644 "$BACKUP_DIR/clivpn.service" "$SYSTEMD_DIR/clivpn.service"
    if [[ "${CLIVPN_SKIP_SYSTEMCTL:-0}" != "1" ]] && command -v systemctl >/dev/null 2>&1; then
      systemctl daemon-reload || true
      if [[ "$WAS_ACTIVE" -eq 1 ]]; then
        systemctl restart clivpn || true
      fi
    fi
    echo "[clivpn-install] Rollback completed from $BACKUP_DIR." >&2
  fi
  exit 1
}

# --- Atomic binary replacement ---
TMP_TARGET="${BIN_PATH}.new.$$"
install -m 0755 "$STAGED_BIN" "$TMP_TARGET"
mv -f "$TMP_TARGET" "$BIN_PATH"
log "Installed binary to $BIN_PATH"

# --- Canonical systemd unit ---
UNIT_PATH="$SYSTEMD_DIR/clivpn.service"
REPO_UNIT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." 2>/dev/null && pwd)/systemd/clivpn.service"
if [[ -r "$REPO_UNIT" && "$BIN_PATH" == "/usr/local/bin/clivpn" && "$ETC_DIR" == "/etc/clivpn" && "$DATA_DIR" == "/var/lib/clivpn" ]]; then
  install -m 0644 "$REPO_UNIT" "$UNIT_PATH"
else
  cat > "$UNIT_PATH" <<EOF
[Unit]
Description=CLIVPN zero-touch monitoring & intelligent operations service
After=network-online.target
Wants=network-online.target
StartLimitIntervalSec=300
StartLimitBurst=5

[Service]
ExecStart=$BIN_PATH daemon
ExecReload=/bin/kill -HUP \$MAINPID
Restart=on-failure
RestartSec=10
TimeoutStopSec=30
User=root
CapabilityBoundingSet=CAP_NET_RAW
AmbientCapabilities=CAP_NET_RAW
NoNewPrivileges=true
ProtectSystem=full
ProtectHome=true
PrivateTmp=true
ReadWritePaths=$DATA_DIR $ETC_DIR

[Install]
WantedBy=multi-user.target
EOF
  chmod 0644 "$UNIT_PATH"
fi

# --- Panel artifacts & templates (never overwrite existing config.yaml/DB) ---
if [[ "$MODE" == "panel" ]]; then
  install -m 0755 "$BIN_PATH" "$DATA_DIR/bin/clivpn-$ARCH.new.$$"
  mv -f "$DATA_DIR/bin/clivpn-$ARCH.new.$$" "$DATA_DIR/bin/clivpn-$ARCH"
  (
    cd "$DATA_DIR/bin"
    rm -f .SHA256SUMS.tmp
    for f in clivpn-*; do
      [[ -f "$f" && "$f" != *.new.* && "$f" != *.bak ]] && sha256sum "$f" >> .SHA256SUMS.tmp
    done
    [[ -f .SHA256SUMS.tmp ]] && mv -f .SHA256SUMS.tmp SHA256SUMS
  )
  install -d -m 0755 "$ETC_DIR/n8n"
  "$BIN_PATH" n8n install-templates --dir "$ETC_DIR/n8n" >/dev/null 2>&1 || true
fi

if [[ "${CLIVPN_SKIP_SYSTEMCTL:-0}" != "1" ]] && command -v systemctl >/dev/null 2>&1; then
  systemctl daemon-reload
  systemctl enable clivpn.service >/dev/null 2>&1 || true
fi

# --- Run unified setup lifecycle controller (secrets passed strictly via env/file, never argv) ---
if [[ "$SKIP_SETUP" -eq 0 ]]; then
  export CLIVPN_CONFIG="$EXISTING_CONFIG"
  export CLIVPN_ENROLL_TOKEN="$RESOLVED_ENROLL_TOKEN"
  export CLIVPN_TOKEN="$RESOLVED_BOUND_TOKEN"
  SETUP_ARGS=(setup --all --config "$EXISTING_CONFIG")
  if [[ "$MODE" == "panel" ]]; then
    SETUP_ARGS+=(--panel)
  else
    SETUP_ARGS+=(--node)
    [[ -n "$PANEL_URL" ]] && SETUP_ARGS+=(--panel-url "$PANEL_URL")
    [[ -n "$NODE_ID" ]] && SETUP_ARGS+=(--node-id "$NODE_ID")
    [[ -n "$PIN" ]] && SETUP_ARGS+=(--pin "$PIN")
  fi
  [[ "$REPAIR" -eq 1 ]] && SETUP_ARGS+=(--repair)
  [[ "$NON_INTERACTIVE" -eq 1 || ! -t 0 ]] && SETUP_ARGS+=(--non-interactive)
  [[ "$WAS_ACTIVE" -eq 0 ]] && SETUP_ARGS+=(--skip-service-restart)
  if ! "$BIN_PATH" "${SETUP_ARGS[@]}"; then
    if [[ "$UPGRADE" -eq 1 || "$HAS_BACKUP" -eq 1 ]]; then
      rollback_upgrade "unified setup controller failed after binary replacement"
    fi
    fail "unified setup failed"
  fi
fi

# --- Restart active service & verify health after upgrade ---
if [[ "$WAS_ACTIVE" -eq 1 && "${CLIVPN_SKIP_SYSTEMCTL:-0}" != "1" ]] && command -v systemctl >/dev/null 2>&1; then
  if ! systemctl restart clivpn; then
    rollback_upgrade "systemctl restart clivpn failed"
  fi
  sleep 1
  if ! systemctl is-active --quiet clivpn; then
    rollback_upgrade "clivpn.service failed post-upgrade active check"
  fi
fi

log "Installation/upgrade converged cleanly ($MODE mode, $ARCH)."
if [[ "$SKIP_SETUP" -eq 1 ]]; then
  echo "Run: $BIN_PATH setup --all --$MODE"
fi
