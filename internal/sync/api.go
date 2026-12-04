// Package sync implements the panel<->node control and ingestion API.
// Nodes are stateless: they pull their assigned port list and push
// anonymized 60-second batches over HTTPS with a Bearer node token.
package sync

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	stdsync "sync"
	"time"

	"clivpn/internal/storage"
)

// Assignment is one inbound port assigned to a node.
type Assignment struct {
	InboundID int    `json:"inbound_id"`
	Port      uint16 `json:"port"`
	Protocol  string `json:"protocol"`
	Transport string `json:"transport"`
	Security  string `json:"security"`
}

// ConfigResp is returned by GET /api/v1/nodes/config.
type ConfigResp struct {
	NodeID        string       `json:"node_id"`
	Inbounds      []Assignment `json:"inbounds"`
	PushIntervalS int          `json:"push_interval_secs"`
	PanelTime     time.Time    `json:"panel_time"`
}

// IngestPayload is the 60-second batch pushed by a node.
type IngestPayload struct {
	NodeID                 string               `json:"node_id"`
	Buckets                []storage.Bucket     `json:"buckets"`
	Probes                 []storage.ProbeEvent `json:"probes"`
	PPS                    float64              `json:"pps"`
	PortsObserved          int                  `json:"ports_observed"`
	CollectorStatus        string               `json:"collector_status"`
	ScannerPacketsFiltered uint64               `json:"scanner_packets_filtered,omitempty"`
}

// PanelAPI serves the node-facing endpoints plus installer/binary download
// and an optionally mounted benchmark handler isolated from node credentials.
type PanelAPI struct {
	Store            *storage.Store
	Tokens           map[string]string // node token -> node ID (guarded by mu)
	Assign           func(nodeID string) []Assignment
	BenchmarkHandler http.Handler // authenticated separately at /api/v1/benchmark/
	BinaryPath       string       // path of the running binary for /dl/clivpn
	BinDir           string       // dir holding per-arch binaries (default /var/lib/clivpn/bin)
	mu               stdsync.RWMutex
}

// SetTokens atomically replaces the token map (safe to call while serving).
func (p *PanelAPI) SetTokens(m map[string]string) {
	p.mu.Lock()
	p.Tokens = m
	p.mu.Unlock()
}

func (p *PanelAPI) tokenLookup(tok string) (string, bool) {
	p.mu.RLock()
	defer p.mu.RUnlock()
	nodeID, ok := p.Tokens[tok]
	return nodeID, ok
}

func (p *PanelAPI) auth(r *http.Request) (string, bool) {
	h := r.Header.Get("Authorization")
	if strings.HasPrefix(h, "Bearer ") {
		if nodeID, ok := p.tokenLookup(strings.TrimPrefix(h, "Bearer ")); ok {
			return nodeID, true
		}
	}
	// Installer downloads may pass the node token as a query parameter.
	if tok := r.URL.Query().Get("token"); tok != "" {
		if nodeID, ok := p.tokenLookup(tok); ok {
			return nodeID, true
		}
	}
	return "", false
}

func (p *PanelAPI) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		fmt.Fprintln(w, "ok")
	})
	mux.HandleFunc("/api/v1/nodes/config", func(w http.ResponseWriter, r *http.Request) {
		nodeID, ok := p.auth(r)
		if !ok {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		var inbs []Assignment
		if p.Assign != nil {
			inbs = p.Assign(nodeID)
		}
		writeJSON(w, ConfigResp{NodeID: nodeID, Inbounds: inbs, PushIntervalS: 60, PanelTime: time.Now()})
	})
	mux.HandleFunc("/api/v1/nodes/ingest", func(w http.ResponseWriter, r *http.Request) {
		nodeID, ok := p.auth(r)
		if !ok {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		var payload IngestPayload
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 32<<20)).Decode(&payload); err != nil {
			http.Error(w, "bad payload", http.StatusBadRequest)
			return
		}
		if payload.NodeID != nodeID {
			http.Error(w, "node id mismatch", http.StatusForbidden)
			return
		}
		if err := p.Store.MergeBuckets(payload.Buckets); err != nil {
			http.Error(w, "store error", http.StatusInternalServerError)
			return
		}
		if err := p.Store.InsertProbeEvents(payload.Probes); err != nil {
			http.Error(w, "store error", http.StatusInternalServerError)
			return
		}
		_ = p.Store.UpsertNode(storage.Node{
			ID: nodeID, Name: nodeID, Addr: r.RemoteAddr,
			LastHeartbeat: time.Now(), Online: true,
			PortsObserved: payload.PortsObserved, PPS: payload.PPS,
			CollectorStatus:        payload.CollectorStatus,
			ScannerPacketsFiltered: payload.ScannerPacketsFiltered,
		})
		writeJSON(w, map[string]any{"ok": true})
	})
	mux.HandleFunc("/install.sh", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/x-shellscript")
		fmt.Fprint(w, nodeInstallScript)
	})
	mux.HandleFunc("/dl/clivpn", func(w http.ResponseWriter, r *http.Request) {
		if p.BinaryPath == "" {
			http.Error(w, "binary unavailable", http.StatusNotFound)
			return
		}
		b, err := os.ReadFile(p.BinaryPath)
		if err != nil {
			http.Error(w, "binary unavailable", http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Write(b)
	})
	// Per-architecture authenticated downloads for remote nodes.
	mux.HandleFunc("/dl/clivpn-amd64", func(w http.ResponseWriter, r *http.Request) {
		p.serveArchBinary(w, r, "amd64")
	})
	mux.HandleFunc("/dl/clivpn-arm64", func(w http.ResponseWriter, r *http.Request) {
		p.serveArchBinary(w, r, "arm64")
	})
	if p.BenchmarkHandler != nil {
		// Isolated from node_tokens auth; BenchmarkHandler verifies scoped agent credentials itself.
		mux.Handle("/api/v1/benchmark/", p.BenchmarkHandler)
	}
	return mux
}

// serveArchBinary serves /var/lib/clivpn/bin/clivpn-<arch> when
// present, falling back to the running binary (BinaryPath) or
// /usr/local/bin/clivpn for the matching architecture. Requires a valid
// node token (Bearer header or ?token= query).
func (p *PanelAPI) serveArchBinary(w http.ResponseWriter, r *http.Request, arch string) {
	if _, ok := p.auth(r); !ok {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	binDir := p.BinDir
	if binDir == "" {
		binDir = "/var/lib/clivpn/bin"
	}
	candidates := []string{filepath.Join(binDir, "clivpn-"+arch)}
	if runtime.GOARCH == arch {
		if p.BinaryPath != "" {
			candidates = append(candidates, p.BinaryPath)
		}
		candidates = append(candidates, "/usr/local/bin/clivpn")
	}
	for _, path := range candidates {
		b, err := os.ReadFile(path)
		if err != nil || len(b) == 0 {
			continue
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Content-Disposition", "attachment; filename=clivpn-"+arch)
		w.Write(b)
		return
	}
	http.Error(w, "binary unavailable for "+arch, http.StatusNotFound)
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

// installScriptURL is the public, unauthenticated installer source. Fetching
// the script from GitHub (rather than the panel's TLS endpoint) means the
// generated one-liner never fails with 401 before install.sh even starts.
const installScriptURL = "https://raw.githubusercontent.com/Sad0asc0Sh/clivpn/main/scripts/install.sh"

// JoinCommand builds the one-line copy-paste installer for a node.
func JoinCommand(panelURL, nodeID, token, pinSHA256 string) string {
	panelURL = strings.TrimRight(panelURL, "/")
	cmd := fmt.Sprintf("curl -fsSL %s | bash -s -- --node --panel-url %s --node-id %s --token %s",
		installScriptURL, panelURL, nodeID, token)
	if pinSHA256 != "" {
		cmd += " --pin " + pinSHA256
	}
	return cmd
}

// CertFingerprint returns the SHA-256 hex pin of a PEM certificate file.
func CertFingerprint(certPath string) (string, error) {
	pemBytes, err := os.ReadFile(certPath)
	if err != nil {
		return "", err
	}
	der := pemDecodeCert(pemBytes)
	if der == nil {
		return "", fmt.Errorf("no certificate in %s", certPath)
	}
	sum := sha256.Sum256(der)
	return hex.EncodeToString(sum[:]), nil
}

// nodeInstallScript is served at /install.sh; it downloads the binary from
// the panel, writes node config and installs the systemd service.
const nodeInstallScript = `#!/usr/bin/env bash
set -euo pipefail
MODE=node; PANEL_URL=""; NODE_ID=""; TOKEN=""; PIN=""
while [[ $# -gt 0 ]]; do case "$1" in
  --panel) MODE=panel; shift;;
  --node) MODE=node; shift;;
  --panel-url) PANEL_URL="$2"; shift 2;;
  --node-id) NODE_ID="$2"; shift 2;;
  --token) TOKEN="$2"; shift 2;;
  --pin) PIN="$2"; shift 2;;
  *) echo "unknown arg $1"; exit 1;;
esac; done
[[ $EUID -eq 0 ]] || { echo "run as root"; exit 1; }
install -d /etc/clivpn /var/lib/clivpn/geoip
case "$(uname -m)" in
  x86_64|amd64) ARCH=amd64;;
  aarch64|arm64) ARCH=arm64;;
  *) echo "unsupported architecture: $(uname -m)"; exit 1;;
esac
if [[ -n "$PANEL_URL" ]]; then
  curl -fsSLk -H "Authorization: Bearer $TOKEN" "$PANEL_URL/dl/clivpn-$ARCH" -o /usr/local/bin/clivpn
else
  echo "provide --panel-url or install the binary manually"; exit 1
fi
chmod 0755 /usr/local/bin/clivpn
if [[ "$MODE" == node ]]; then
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
fi
cat > /etc/systemd/system/clivpn.service <<'EOF'
[Unit]
Description=clivpn passive telemetry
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
systemctl daemon-reload
systemctl enable --now clivpn.service
echo "clivpn installed. Next: clivpn status"
`
