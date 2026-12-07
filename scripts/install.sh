#!/usr/bin/env bash
# clivpn installer — Linux only.
#   ./install.sh --panel                          panel mode (interactive first-run wizard)
#   ./install.sh --panel --binary ./bin/clivpn    install a local binary
#   ./install.sh --panel --repo sad0asc0sh/clivpn download latest GitHub Release
#   ./install.sh --node --panel-url https://P:8443 --node-id N --token T [--pin SHA256]
set -euo pipefail

MODE=""
PANEL_URL="" NODE_ID="" TOKEN="" PIN=""
BINARY="" REPO="" VERSION=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    --panel) MODE=panel; shift;;
    --node) MODE=node; shift;;
    --panel-url) PANEL_URL="$2"; shift 2;;
    --node-id) NODE_ID="$2"; shift 2;;
    --token) TOKEN="$2"; shift 2;;
    --pin) PIN="$2"; shift 2;;
    --binary) BINARY="$2"; shift 2;;
    --repo) REPO="$2"; shift 2;;
    --version) VERSION="$2"; shift 2;;
    *) echo "unknown arg: $1"; exit 1;;
  esac
done

[[ $EUID -eq 0 ]] || { echo "Please run as root (sudo)."; exit 1; }
[[ -n "$MODE" ]] || { echo "Specify --panel or --node"; exit 1; }
[[ "$(uname -s)" == "Linux" ]] || { echo "clivpn is Linux-only."; exit 1; }

case "$(uname -m)" in
  x86_64|amd64) ARCH=amd64;;
  aarch64|arm64) ARCH=arm64;;
  *) echo "unsupported architecture: $(uname -m)"; exit 1;;
esac

# --- Migrate legacy xui-insight installation if detected ---
if [[ -d /etc/xui-insight || -d /var/lib/xui-insight || -f /etc/systemd/system/xui-insight.service ]]; then
  echo "Legacy xui-insight detected — migrating to clivpn..."
  systemctl stop xui-insight 2>/dev/null || true
  systemctl disable xui-insight 2>/dev/null || true
  [[ -d /etc/xui-insight && ! -d /etc/clivpn ]] && mv /etc/xui-insight /etc/clivpn
  [[ -d /var/lib/xui-insight && ! -d /var/lib/clivpn ]] && mv /var/lib/xui-insight /var/lib/clivpn
  [[ -f /var/lib/clivpn/insight.db && ! -f /var/lib/clivpn/clivpn.db ]] && mv /var/lib/clivpn/insight.db /var/lib/clivpn/clivpn.db
  rm -f /etc/systemd/system/xui-insight.service
  systemctl daemon-reload
fi

install -d /etc/clivpn /var/lib/clivpn/geoip /var/lib/clivpn/bin

# --- Obtain the binary ---
github_download() {
  local repo="${REPO:-sad0asc0sh/clivpn}" base expect actual
  if [[ -n "$VERSION" ]]; then
    base="https://github.com/$repo/releases/download/$VERSION"
  else
    base="https://github.com/$repo/releases/latest/download"
  fi
  echo "Downloading clivpn-linux-$ARCH from $base ..."
  curl -fsSL "$base/clivpn-linux-$ARCH" -o /usr/local/bin/clivpn || return 1
  if curl -fsSL "$base/SHA256SUMS" -o /tmp/clivpn-SHA256SUMS 2>/dev/null; then
    expect="$(grep "clivpn-linux-$ARCH" /tmp/clivpn-SHA256SUMS | awk '{print $1}')"
    actual="$(sha256sum /usr/local/bin/clivpn | awk '{print $1}')"
    [[ -n "$expect" && "$expect" == "$actual" ]] || { echo "checksum mismatch — aborting"; rm -f /usr/local/bin/clivpn; return 1; }
    echo "SHA-256 verified."
  fi
  chmod 0755 /usr/local/bin/clivpn
}
panel_download() {
  if [[ -n "$TOKEN" ]]; then
    curl -fsSLk -H "Authorization: Bearer $TOKEN" "$PANEL_URL/dl/clivpn-$ARCH" -o /usr/local/bin/clivpn
  else
    curl -fsSLk "$PANEL_URL/dl/clivpn-$ARCH" -o /usr/local/bin/clivpn
  fi
  chmod 0755 /usr/local/bin/clivpn
}
if [[ -n "$BINARY" ]]; then
  install -m 0755 "$BINARY" /usr/local/bin/clivpn
elif [[ -n "$REPO" ]]; then
  # Explicit --repo wins, even alongside --panel-url.
  github_download
elif [[ -n "$PANEL_URL" ]]; then
  if ! panel_download; then
    echo "Panel /dl failed — falling back to GitHub Releases..."
    github_download
  fi
else
  github_download
fi

# --- Node config ---
if [[ "$MODE" == node ]]; then
  [[ -n "$PANEL_URL" && -n "$NODE_ID" && -n "$TOKEN" ]] || { echo "--node needs --panel-url, --node-id, --token"; exit 1; }
  cat > /etc/clivpn/config.yaml <<EOF
mode: node
node:
  panel_url: "$PANEL_URL"
  node_id: "$NODE_ID"
  token: "$TOKEN"
  pin_sha256: "$PIN"
  push_interval_secs: 60
EOF
  chmod 0600 /etc/clivpn/config.yaml
else
  # Panel: publish this arch binary for remote-node downloads and install bundled n8n templates.
  install -m 0755 /usr/local/bin/clivpn "/var/lib/clivpn/bin/clivpn-$ARCH"
  echo "Installing bundled n8n templates to /etc/clivpn/n8n ..."
  /usr/local/bin/clivpn n8n install-templates --dir /etc/clivpn/n8n
fi

# --- Systemd unit ---
if [[ -f "$(dirname "$0")/../systemd/clivpn.service" ]]; then
  install -m 0644 "$(dirname "$0")/../systemd/clivpn.service" /etc/systemd/system/clivpn.service
else
  cat > /etc/systemd/system/clivpn.service <<'EOF'
[Unit]
Description=clivpn passive telemetry for 3x-ui
After=network-online.target
Wants=network-online.target

[Service]
ExecStart=/usr/local/bin/clivpn daemon
Restart=on-failure
RestartSec=5
User=root
CapabilityBoundingSet=CAP_NET_RAW
AmbientCapabilities=CAP_NET_RAW
NoNewPrivileges=true
ProtectSystem=full
ReadWritePaths=/var/lib/clivpn /etc/clivpn

[Install]
WantedBy=multi-user.target
EOF
fi

systemctl daemon-reload
systemctl enable clivpn.service

echo
echo "Installed clivpn ($MODE mode, $ARCH)."
echo "Next steps:"
if [[ "$MODE" == panel ]]; then
  echo "  1. clivpn init       # unified guided setup (3x-ui, Cloudflare DNS, AI, n8n, Telegram & readiness)"
  echo "  2. clivpn geoip-update --license-key YOUR_MAXMIND_KEY"
  echo "  3. systemctl start clivpn"
else
  echo "  1. systemctl start clivpn"
  echo "  2. clivpn status"
fi