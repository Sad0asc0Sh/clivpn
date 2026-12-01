#!/usr/bin/env bash
# xui-insight installer — Linux only.
#   ./install.sh --panel                     install panel mode (interactive first-run wizard)
#   ./install.sh --node --panel-url https://P:8443 --node-id N --token T [--pin SHA256]
#   ./install.sh --panel --binary ./bin/xui-insight
set -euo pipefail

MODE=""
PANEL_URL="" NODE_ID="" TOKEN="" PIN=""
BINARY=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    --panel) MODE=panel; shift;;
    --node) MODE=node; shift;;
    --panel-url) PANEL_URL="$2"; shift 2;;
    --node-id) NODE_ID="$2"; shift 2;;
    --token) TOKEN="$2"; shift 2;;
    --pin) PIN="$2"; shift 2;;
    --binary) BINARY="$2"; shift 2;;
    *) echo "unknown arg: $1"; exit 1;;
  esac
done

[[ $EUID -eq 0 ]] || { echo "Please run as root (sudo)."; exit 1; }
[[ -n "$MODE" ]] || { echo "Specify --panel or --node"; exit 1; }
[[ "$(uname -s)" == "Linux" ]] || { echo "xui-insight is Linux-only."; exit 1; }

install -d /etc/xui-insight /var/lib/xui-insight/geoip /var/lib/xui-insight/bin

# Auto-detect architecture for panel binary downloads.
case "$(uname -m)" in
  x86_64|amd64) ARCH=amd64;;
  aarch64|arm64) ARCH=arm64;;
  *) echo "unsupported architecture: $(uname -m)"; exit 1;;
esac

if [[ -n "$BINARY" ]]; then
  install -m 0755 "$BINARY" /usr/local/bin/xui-insight
elif [[ -n "$PANEL_URL" ]]; then
  if [[ -n "$TOKEN" ]]; then
    curl -fsSLk -H "Authorization: Bearer $TOKEN" "$PANEL_URL/dl/xui-insight-$ARCH" -o /usr/local/bin/xui-insight
  else
    curl -fsSLk "$PANEL_URL/dl/xui-insight-$ARCH" -o /usr/local/bin/xui-insight
  fi
  chmod 0755 /usr/local/bin/xui-insight
else
  echo "Provide --binary PATH or --panel-url URL"; exit 1
fi

if [[ "$MODE" == node ]]; then
  [[ -n "$PANEL_URL" && -n "$NODE_ID" && -n "$TOKEN" ]] || { echo "--node needs --panel-url, --node-id, --token"; exit 1; }
  cat > /etc/xui-insight/config.yaml <<EOF
mode: node
node:
  panel_url: "$PANEL_URL"
  node_id: "$NODE_ID"
  token: "$TOKEN"
  pin_sha256: "$PIN"
  push_interval_secs: 60
EOF
  chmod 0600 /etc/xui-insight/config.yaml
else
  # Panel: publish this arch binary for remote-node downloads. Drop the other
  # arch (xui-insight-arm64 / xui-insight-amd64) into /var/lib/xui-insight/bin too.
  install -m 0755 /usr/local/bin/xui-insight "/var/lib/xui-insight/bin/xui-insight-$ARCH"
fi

install -m 0644 "$(dirname "$0")/../systemd/xui-insight.service" /etc/systemd/system/xui-insight.service 2>/dev/null || \
cat > /etc/systemd/system/xui-insight.service <<'EOF'
[Unit]
Description=xui-insight passive telemetry for 3x-ui
After=network-online.target
Wants=network-online.target

[Service]
ExecStart=/usr/local/bin/xui-insight daemon
Restart=on-failure
RestartSec=5
User=root
CapabilityBoundingSet=CAP_NET_RAW
AmbientCapabilities=CAP_NET_RAW
NoNewPrivileges=true
ProtectSystem=full
ReadWritePaths=/var/lib/xui-insight /etc/xui-insight

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable xui-insight.service

echo
echo "Installed xui-insight ($MODE mode)."
echo "Next steps:"
if [[ "$MODE" == panel ]]; then
  echo "  1. xui-insight            # first-run pairing wizard (3x-ui URL + API token)"
  echo "  2. xui-insight geoip-update --license-key YOUR_MAXMIND_KEY"
  echo "  3. systemctl start xui-insight"
else
  echo "  1. systemctl start xui-insight"
  echo "  2. xui-insight status"
fi