// Package sync implements the panel<->node control, enrollment, health,
// artifact distribution, and telemetry ingestion API.
package sync

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	stdsync "sync"
	"time"

	"clivpn/internal/storage"
)

const (
	// DefaultMinCompatibleNodeVersion is the baseline node agent version compatible with v1.10.0 panels.
	DefaultMinCompatibleNodeVersion = "v1.9.0"
	maxJSONRequestBytes             = 2 << 20 // 2 MiB for enroll/health
)

// Assignment is one inbound port assigned to a node.
type Assignment struct {
	InboundID int    `json:"inbound_id"`
	Port      uint16 `json:"port"`
	Protocol  string `json:"protocol"`
	Transport string `json:"transport"`
	Security  string `json:"security"`
}

// UpgradeDirective informs an enrolled node of a staged release rollout.
type UpgradeDirective struct {
	UpgradeID      string `json:"upgrade_id"`
	TargetVersion  string `json:"target_version"`
	ArtifactURL    string `json:"artifact_url"`
	ArtifactSHA256 string `json:"artifact_sha256"`
}

// ConfigResp is returned by GET /api/v1/nodes/config.
type ConfigResp struct {
	NodeID               string            `json:"node_id"`
	Inbounds             []Assignment      `json:"inbounds"`
	PushIntervalS        int               `json:"push_interval_secs"`
	PanelTime            time.Time         `json:"panel_time"`
	PanelVersion         string            `json:"panel_version,omitempty"`
	MinCompatibleVersion string            `json:"min_compatible_version,omitempty"`
	Compatible           bool              `json:"compatible"`
	DesiredUpgrade       *UpgradeDirective `json:"desired_upgrade,omitempty"`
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
	AgentVersion           string               `json:"agent_version,omitempty"`
	Arch                   string               `json:"arch,omitempty"`
	OSInfo                 string               `json:"os_info,omitempty"`
	Capabilities           []string             `json:"capabilities,omitempty"`
	HostMetrics            *HostMetricsSnapshot `json:"host_metrics,omitempty"`
}

// EnrollmentRequest exchanges a short-lived single-use enrollment token for a bound credential.
type EnrollmentRequest struct {
	NodeID       string   `json:"node_id"`
	EnrollToken  string   `json:"enroll_token"`
	AgentVersion string   `json:"agent_version,omitempty"`
	Arch         string   `json:"arch,omitempty"`
	OSInfo       string   `json:"os_info,omitempty"`
	Capabilities []string `json:"capabilities,omitempty"`
}

// EnrollmentResponse returns the newly minted bound node credential.
type EnrollmentResponse struct {
	NodeID               string    `json:"node_id"`
	KeyID                string    `json:"key_id"`
	NodeToken            string    `json:"node_token"`
	PanelVersion         string    `json:"panel_version,omitempty"`
	MinCompatibleVersion string    `json:"min_compatible_version,omitempty"`
	EnrolledAt           time.Time `json:"enrolled_at"`
}

// NodeHealthReport is sent over POST /api/v1/nodes/health with HMAC authentication.
type NodeHealthReport struct {
	NodeID          string               `json:"node_id"`
	AgentVersion    string               `json:"agent_version"`
	Arch            string               `json:"arch,omitempty"`
	OSInfo          string               `json:"os_info,omitempty"`
	CollectorStatus string               `json:"collector_status,omitempty"`
	PortsObserved   int                  `json:"ports_observed"`
	PPS             float64              `json:"pps"`
	ReconnectCount  int                  `json:"reconnect_count,omitempty"`
	BufferedBuckets int                  `json:"buffered_buckets,omitempty"`
	UpgradeID       string               `json:"upgrade_id,omitempty"`
	UpgradeState    string               `json:"upgrade_state,omitempty"`
	UpgradeDetail   string               `json:"upgrade_detail,omitempty"`
	Capabilities    []string             `json:"capabilities,omitempty"`
	HostMetrics     *HostMetricsSnapshot `json:"host_metrics,omitempty"`
	Timestamp       int64                `json:"timestamp"`
}

// PanelAPI serves the node-facing endpoints plus authenticated binary downloads
// and an optionally mounted benchmark handler isolated from node credentials.
type PanelAPI struct {
	Store                *storage.Store
	Tokens               map[string]string // legacy node token -> node ID (guarded by mu)
	Assign               func(nodeID string) []Assignment
	BenchmarkHandler     http.Handler // authenticated separately at /api/v1/benchmark/
	BinaryPath           string       // path of the running binary
	BinDir               string       // dir holding per-arch binaries (default /var/lib/clivpn/bin)
	PanelVersion         string       // reported in ConfigResp & EnrollmentResponse
	MinCompatibleVersion string       // minimum compatible node agent version
	Now                  func() time.Time
	mu                   stdsync.RWMutex
}

func (p *PanelAPI) now() time.Time {
	if p.Now != nil {
		return p.Now().UTC()
	}
	return time.Now().UTC()
}

func (p *PanelAPI) minCompat() string {
	if strings.TrimSpace(p.MinCompatibleVersion) != "" {
		return strings.TrimSpace(p.MinCompatibleVersion)
	}
	return DefaultMinCompatibleNodeVersion
}

// SetTokens atomically replaces the legacy in-memory token map (safe to call while serving).
func (p *PanelAPI) SetTokens(m map[string]string) {
	p.mu.Lock()
	p.Tokens = m
	p.mu.Unlock()
}

func (p *PanelAPI) authenticate(r *http.Request) (nodeID string, tokenHash string, ok bool) {
	h := r.Header.Get("Authorization")
	if !strings.HasPrefix(h, "Bearer ") {
		return "", "", false
	}
	rawTok := strings.TrimSpace(strings.TrimPrefix(h, "Bearer "))
	if rawTok == "" {
		return "", "", false
	}
	th := HashToken(rawTok)

	// 1. Authoritative SQLite hashed node credentials (immediate enrollment & revocation).
	if p.Store != nil {
		if cred, err := p.Store.LookupActiveNodeCredentialByHash(th); err == nil {
			if subtle.ConstantTimeCompare([]byte(cred.TokenHash), []byte(th)) == 1 {
				_ = p.Store.TouchNodeCredential(cred.KeyID, p.now())
				return cred.NodeID, th, true
			}
		}
	}

	// 2. Fallback to in-memory legacy token map with constant-time comparison.
	p.mu.RLock()
	defer p.mu.RUnlock()
	for candidate, nid := range p.Tokens {
		if len(candidate) == len(rawTok) && subtle.ConstantTimeCompare([]byte(candidate), []byte(rawTok)) == 1 {
			return nid, th, true
		}
	}
	return "", "", false
}

// authenticateDownload validates Bearer tokens for /dl/* artifact endpoints,
// accepting either an active node credential or an unconsumed enrollment token
// (read-only, without consuming it).
func (p *PanelAPI) authenticateDownload(r *http.Request) bool {
	if _, _, ok := p.authenticate(r); ok {
		return true
	}
	if p.Store == nil {
		return false
	}
	h := r.Header.Get("Authorization")
	if !strings.HasPrefix(h, "Bearer ") {
		return false
	}
	rawTok := strings.TrimSpace(strings.TrimPrefix(h, "Bearer "))
	if rawTok == "" {
		return false
	}
	th := HashToken(rawTok)
	rec, err := p.Store.LookupActiveNodeEnrollmentByHash(th, p.now())
	return err == nil && subtle.ConstantTimeCompare([]byte(rec.TokenHash), []byte(th)) == 1
}

func (p *PanelAPI) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		fmt.Fprintln(w, "ok")
	})

	mux.HandleFunc("/api/v1/nodes/enroll", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if p.Store == nil {
			http.Error(w, "enrollment storage unavailable", http.StatusServiceUnavailable)
			return
		}
		var req EnrollmentRequest
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxJSONRequestBytes)).Decode(&req); err != nil {
			http.Error(w, "bad payload", http.StatusBadRequest)
			return
		}
		req.NodeID = strings.TrimSpace(req.NodeID)
		req.EnrollToken = strings.TrimSpace(req.EnrollToken)
		if req.NodeID == "" || req.EnrollToken == "" {
			http.Error(w, "node_id and enroll_token are required", http.StatusBadRequest)
			return
		}
		now := p.now()
		enrollHash := HashToken(req.EnrollToken)
		if _, err := p.Store.ConsumeNodeEnrollment(req.NodeID, enrollHash, now); err != nil {
			http.Error(w, "invalid, expired, or already-used enrollment token", http.StatusUnauthorized)
			return
		}

		rawNodeTok, nodeTokHash, keyID, err := GenerateToken(NodeTokenPrefix)
		if err != nil {
			http.Error(w, "credential generation failed", http.StatusInternalServerError)
			return
		}
		if err := p.Store.InsertNodeCredential(storage.NodeCredentialRecord{
			KeyID:     keyID,
			NodeID:    req.NodeID,
			TokenHash: nodeTokHash,
			CreatedAt: now,
		}); err != nil {
			http.Error(w, "credential storage failed", http.StatusInternalServerError)
			return
		}

		capsJSON, _ := json.Marshal(req.Capabilities)
		status := storage.NodeStatusOnline
		reason := "enrolled"
		if req.AgentVersion != "" && storage.CompareSemver(req.AgentVersion, p.minCompat()) < 0 {
			status = storage.NodeStatusIncompatible
			reason = fmt.Sprintf("agent %s < min compatible %s", req.AgentVersion, p.minCompat())
		}
		_ = p.Store.RecordNodeAgentHeartbeat(storage.NodeAgentHeartbeat{
			ID:               req.NodeID,
			Addr:             r.RemoteAddr,
			Online:           true,
			AgentVersion:     req.AgentVersion,
			Arch:             req.Arch,
			OSInfo:           req.OSInfo,
			CapabilitiesJSON: string(capsJSON),
			Status:           status,
			StatusReason:     reason,
			HeartbeatAt:      now,
			EnrolledAt:       now,
		})
		_ = p.Store.RecordMaintenanceEvent(storage.MaintenanceEventRecord{
			Timestamp: now,
			Kind:      "fleet_enroll",
			Target:    req.NodeID,
			Status:    "ok",
			Summary:   fmt.Sprintf("node %s enrolled (key=%s, version=%s)", req.NodeID, keyID, req.AgentVersion),
		})
		writeJSON(w, EnrollmentResponse{
			NodeID:               req.NodeID,
			KeyID:                keyID,
			NodeToken:            rawNodeTok,
			PanelVersion:         p.PanelVersion,
			MinCompatibleVersion: p.minCompat(),
			EnrolledAt:           now,
		})
	})

	mux.HandleFunc("/api/v1/nodes/config", func(w http.ResponseWriter, r *http.Request) {
		nodeID, _, ok := p.authenticate(r)
		if !ok {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		var inbs []Assignment
		if p.Assign != nil {
			inbs = p.Assign(nodeID)
		}
		agentVer := strings.TrimSpace(r.Header.Get("X-CLIVPN-Agent-Version"))
		minCompat := p.minCompat()
		compat := true
		if agentVer != "" && minCompat != "" && storage.CompareSemver(agentVer, minCompat) < 0 {
			compat = false
		}
		var directive *UpgradeDirective
		if p.Store != nil {
			if up, err := p.Store.LatestNodeUpgrade(nodeID); err == nil && (up.State == "queued" || up.State == "staged") {
				arch := strings.TrimSpace(up.Arch)
				if arch == "" {
					arch = strings.TrimSpace(r.Header.Get("X-CLIVPN-Arch"))
				}
				if arch == "" {
					arch = "amd64"
				}
				directive = &UpgradeDirective{
					UpgradeID:      up.ID,
					TargetVersion:  up.TargetVersion,
					ArtifactURL:    "/dl/clivpn-" + arch,
					ArtifactSHA256: up.ArtifactSHA256,
				}
			}
		}
		writeJSON(w, ConfigResp{
			NodeID:               nodeID,
			Inbounds:             inbs,
			PushIntervalS:        60,
			PanelTime:            p.now(),
			PanelVersion:         p.PanelVersion,
			MinCompatibleVersion: minCompat,
			Compatible:           compat,
			DesiredUpgrade:       directive,
		})
	})

	mux.HandleFunc("/api/v1/nodes/ingest", func(w http.ResponseWriter, r *http.Request) {
		nodeID, _, ok := p.authenticate(r)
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
		for _, b := range payload.Buckets {
			if b.NodeID != nodeID {
				http.Error(w, "bucket node_id mismatch", http.StatusForbidden)
				return
			}
		}
		for _, pr := range payload.Probes {
			if pr.NodeID != nodeID {
				http.Error(w, "probe node_id mismatch", http.StatusForbidden)
				return
			}
		}
		if p.Store == nil {
			http.Error(w, "store unavailable", http.StatusServiceUnavailable)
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
		now := p.now()
		status := storage.NodeStatusOnline
		reason := ""
		if payload.AgentVersion != "" && storage.CompareSemver(payload.AgentVersion, p.minCompat()) < 0 {
			status = storage.NodeStatusIncompatible
			reason = fmt.Sprintf("agent %s < min compatible %s", payload.AgentVersion, p.minCompat())
		}
		capsJSON := ""
		if len(payload.Capabilities) > 0 {
			b, _ := json.Marshal(payload.Capabilities)
			capsJSON = string(b)
		}
		healthJSON := ""
		if payload.HostMetrics != nil {
			hbRaw, _ := json.Marshal(NodeHealthReport{
				NodeID:          nodeID,
				AgentVersion:    payload.AgentVersion,
				Arch:            payload.Arch,
				OSInfo:          payload.OSInfo,
				CollectorStatus: payload.CollectorStatus,
				PortsObserved:   payload.PortsObserved,
				PPS:             payload.PPS,
				Capabilities:    payload.Capabilities,
				HostMetrics:     payload.HostMetrics,
				Timestamp:       now.Unix(),
			})
			healthJSON = string(hbRaw)
		}
		_ = p.Store.RecordNodeAgentHeartbeat(storage.NodeAgentHeartbeat{
			ID:                     nodeID,
			Addr:                   r.RemoteAddr,
			Online:                 true,
			PortsObserved:          payload.PortsObserved,
			PPS:                    payload.PPS,
			CollectorStatus:        payload.CollectorStatus,
			ScannerPacketsFiltered: payload.ScannerPacketsFiltered,
			AgentVersion:           payload.AgentVersion,
			Arch:                   payload.Arch,
			OSInfo:                 payload.OSInfo,
			CapabilitiesJSON:       capsJSON,
			HealthJSON:             healthJSON,
			Status:                 status,
			StatusReason:           reason,
			HeartbeatAt:            now,
		})
		writeJSON(w, map[string]any{"ok": true})
	})

	mux.HandleFunc("/api/v1/nodes/health", func(w http.ResponseWriter, r *http.Request) {
		nodeID, tokenHash, ok := p.authenticate(r)
		if !ok {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		body, err := io.ReadAll(io.LimitReader(r.Body, maxJSONRequestBytes))
		if err != nil {
			http.Error(w, "bad payload", http.StatusBadRequest)
			return
		}
		tsHdr := r.Header.Get("X-CLIVPN-Timestamp")
		nonce := r.Header.Get("X-CLIVPN-Nonce")
		sigHdr := r.Header.Get("X-CLIVPN-Signature")
		now := p.now()
		if err := VerifyNodeRequest(tokenHash, r.Method, r.URL.Path, tsHdr, nonce, sigHdr, body, now, DefaultMaxSkew); err != nil {
			http.Error(w, "invalid signature: "+err.Error(), http.StatusUnauthorized)
			return
		}
		var rep NodeHealthReport
		if err := json.Unmarshal(body, &rep); err != nil {
			http.Error(w, "bad json", http.StatusBadRequest)
			return
		}
		if rep.NodeID != nodeID {
			http.Error(w, "node id mismatch", http.StatusForbidden)
			return
		}
		if p.Store == nil {
			http.Error(w, "store unavailable", http.StatusServiceUnavailable)
			return
		}
		fresh, err := p.Store.RecordNodeNonceIfNew(nodeID, nonce, now.Add(2*DefaultMaxSkew+time.Minute), now)
		if err != nil {
			http.Error(w, "replay check failed", http.StatusInternalServerError)
			return
		}
		if !fresh {
			http.Error(w, "replayed nonce rejected", http.StatusForbidden)
			return
		}

		healthRaw, _ := json.Marshal(rep)
		capsRaw, _ := json.Marshal(rep.Capabilities)
		status := storage.NodeStatusOnline
		reason := ""
		if rep.AgentVersion != "" && storage.CompareSemver(rep.AgentVersion, p.minCompat()) < 0 {
			status = storage.NodeStatusIncompatible
			reason = fmt.Sprintf("agent %s < min compatible %s", rep.AgentVersion, p.minCompat())
		}
		if rep.UpgradeState == "rollback" {
			status = storage.NodeStatusRollback
			reason = rep.UpgradeDetail
		} else if rep.UpgradeState == "failed" {
			status = storage.NodeStatusActionRequired
			reason = rep.UpgradeDetail
		} else if rep.UpgradeState == "staged" {
			status = storage.NodeStatusUpgrading
			reason = rep.UpgradeDetail
		}
		_ = p.Store.RecordNodeAgentHeartbeat(storage.NodeAgentHeartbeat{
			ID:               nodeID,
			Addr:             r.RemoteAddr,
			Online:           true,
			PortsObserved:    rep.PortsObserved,
			PPS:              rep.PPS,
			CollectorStatus:  rep.CollectorStatus,
			AgentVersion:     rep.AgentVersion,
			Arch:             rep.Arch,
			OSInfo:           rep.OSInfo,
			CapabilitiesJSON: string(capsRaw),
			HealthJSON:       string(healthRaw),
			UpgradeState:     rep.UpgradeState,
			Status:           status,
			StatusReason:     reason,
			HeartbeatAt:      now,
		})
		if rep.UpgradeID != "" && rep.UpgradeState != "" {
			_ = p.Store.UpdateNodeUpgradeState(rep.UpgradeID, nodeID, rep.UpgradeState, rep.UpgradeDetail, now)
			_ = p.Store.RecordMaintenanceEvent(storage.MaintenanceEventRecord{
				Timestamp: now,
				Kind:      "node_upgrade",
				Target:    nodeID,
				Status:    rep.UpgradeState,
				Summary:   fmt.Sprintf("node %s upgrade %s: %s", nodeID, rep.UpgradeID, rep.UpgradeState),
				Detail:    rep.UpgradeDetail,
			})
		}
		writeJSON(w, map[string]any{"ok": true, "status": status})
	})

	mux.HandleFunc("/install.sh", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/x-shellscript")
		_, _ = io.WriteString(w, nodeInstallScript)
	})
	mux.HandleFunc("/dl/clivpn", func(w http.ResponseWriter, r *http.Request) {
		if !p.authenticateDownload(r) {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		if p.BinaryPath == "" {
			http.Error(w, "binary unavailable", http.StatusNotFound)
			return
		}
		serveBinaryFile(w, r, p.BinaryPath, "clivpn")
	})
	// Per-architecture authenticated downloads for remote nodes.
	mux.HandleFunc("/dl/clivpn-amd64", func(w http.ResponseWriter, r *http.Request) {
		p.serveArchBinary(w, r, "amd64")
	})
	mux.HandleFunc("/dl/clivpn-arm64", func(w http.ResponseWriter, r *http.Request) {
		p.serveArchBinary(w, r, "arm64")
	})
	mux.HandleFunc("/dl/SHA256SUMS", func(w http.ResponseWriter, r *http.Request) {
		p.serveSHA256SUMS(w, r)
	})
	if p.BenchmarkHandler != nil {
		// Isolated from node_credentials auth; BenchmarkHandler verifies scoped agent credentials itself.
		mux.Handle("/api/v1/benchmark/", p.BenchmarkHandler)
	}
	return mux
}

func (p *PanelAPI) resolveArchBinaryPath(arch string) string {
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
		info, err := os.Stat(path)
		if err == nil && !info.IsDir() && info.Size() > 0 {
			return path
		}
	}
	return ""
}

func serveBinaryFile(w http.ResponseWriter, r *http.Request, path, downloadName string) {
	f, err := os.Open(path)
	if err != nil {
		http.Error(w, "binary unavailable", http.StatusNotFound)
		return
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || info.IsDir() || info.Size() == 0 {
		http.Error(w, "binary unavailable", http.StatusNotFound)
		return
	}
	h := sha256.New()
	if _, herr := io.Copy(h, f); herr == nil {
		w.Header().Set("X-Checksum-SHA256", hex.EncodeToString(h.Sum(nil)))
	}
	_, _ = f.Seek(0, io.SeekStart)
	w.Header().Set("Content-Type", "application/octet-stream")
	if downloadName != "" {
		w.Header().Set("Content-Disposition", "attachment; filename="+downloadName)
	}
	http.ServeContent(w, r, downloadName, info.ModTime(), f)
}

func (p *PanelAPI) serveArchBinary(w http.ResponseWriter, r *http.Request, arch string) {
	if !p.authenticateDownload(r) {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	path := p.resolveArchBinaryPath(arch)
	if path == "" {
		http.Error(w, "binary unavailable for "+arch, http.StatusNotFound)
		return
	}
	serveBinaryFile(w, r, path, "clivpn-"+arch)
}

func (p *PanelAPI) serveSHA256SUMS(w http.ResponseWriter, r *http.Request) {
	if !p.authenticateDownload(r) {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	var out strings.Builder
	for _, arch := range []string{"amd64", "arm64"} {
		path := p.resolveArchBinaryPath(arch)
		if path == "" {
			continue
		}
		f, err := os.Open(path)
		if err != nil {
			continue
		}
		h := sha256.New()
		_, cerr := io.Copy(h, f)
		_ = f.Close()
		if cerr == nil {
			fmt.Fprintf(&out, "%s  clivpn-%s\n", hex.EncodeToString(h.Sum(nil)), arch)
		}
	}
	if out.Len() == 0 {
		http.Error(w, "no binaries available for checksum manifest", http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	_, _ = io.WriteString(w, out.String())
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

const installScriptURL = "https://raw.githubusercontent.com/Sad0asc0Sh/clivpn/main/scripts/install.sh"

// JoinCommand builds a secret-safe shell command using CLIVPN_ENROLL_TOKEN via
// environment variable rather than exposing tokens as CLI arguments in ps/history.
func JoinCommand(panelURL, nodeID, token, pinSHA256 string) string {
	panelURL = strings.TrimRight(panelURL, "/")
	var b strings.Builder
	if strings.TrimSpace(token) != "" {
		safeTok := strings.ReplaceAll(token, "'", "")
		fmt.Fprintf(&b, "CLIVPN_ENROLL_TOKEN='%s' ", safeTok)
	}
	fmt.Fprintf(&b, "curl --proto '=https' --tlsv1.2 -fsSL %s | bash -s -- --node --panel-url %s --node-id %s",
		installScriptURL, panelURL, nodeID)
	if pinSHA256 != "" {
		b.WriteString(" --pin " + pinSHA256)
	}
	return b.String()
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

// nodeInstallScript is served at /install.sh; it verifies TLS pin and SHA256SUMS
// without insecure TLS flags or plaintext --token argv secrets.
const nodeInstallScript = `#!/usr/bin/env bash
set -euo pipefail
PANEL_URL=""; NODE_ID=""; PIN=""; ENROLL_TOKEN="${CLIVPN_ENROLL_TOKEN:-}"; BOUND_TOKEN="${CLIVPN_TOKEN:-}"
while [[ $# -gt 0 ]]; do case "$1" in
  --node) shift;;
  --panel-url) PANEL_URL="$2"; shift 2;;
  --node-id) NODE_ID="$2"; shift 2;;
  --pin) PIN="$2"; shift 2;;
  --enroll-token-file) ENROLL_TOKEN="$(tr -d '\r\n' < "$2")"; shift 2;;
  --token-file) BOUND_TOKEN="$(tr -d '\r\n' < "$2")"; shift 2;;
  --token|--token=*) echo "ERROR: --token on CLI argv is disabled; set CLIVPN_ENROLL_TOKEN or use --enroll-token-file" >&2; exit 1;;
  *) echo "unknown arg $1"; exit 1;;
esac; done
[[ $EUID -eq 0 ]] || { echo "run as root"; exit 1; }
[[ -n "$PANEL_URL" && -n "$NODE_ID" ]] || { echo "need --panel-url and --node-id"; exit 1; }
ARCH_RAW="$(uname -m)"
case "$ARCH_RAW" in
  x86_64|amd64) ARCH=amd64;;
  aarch64|arm64) ARCH=arm64;;
  *) echo "unsupported architecture: $ARCH_RAW"; exit 1;;
esac
STAGE="$(mktemp -d)"
chmod 0700 "$STAGE"
trap 'rm -rf "$STAGE"' EXIT
TOK="${BOUND_TOKEN:-$ENROLL_TOKEN}"
[[ -n "$TOK" ]] || { echo "set CLIVPN_ENROLL_TOKEN, CLIVPN_TOKEN, or pass --enroll-token-file"; exit 1; }
printf 'header = "Authorization: Bearer %s"\n' "$TOK" > "$STAGE/curl-auth.cfg"
chmod 0600 "$STAGE/curl-auth.cfg"
CURL_TLS=(--proto '=https' --tlsv1.2 -fsSL -K "$STAGE/curl-auth.cfg")
if [[ -n "$PIN" ]]; then
  hp="${PANEL_URL#https://}"; hp="${hp%%/*}"
  if [[ "$hp" == \[*\]* ]]; then
    h="${hp#\[}"; h="${h%%\]*}"; p="${hp#*\]}"; p="${p#:}"
  elif [[ "$hp" == *:* ]]; then
    h="${hp%:*}"; p="${hp##*:}"
  else
    h="$hp"; p=443
  fi
  [[ -n "$p" ]] || p=443
  openssl s_client -servername "$h" -connect "$h:$p" </dev/null 2>/dev/null | openssl x509 -outform PEM > "$STAGE/panel.crt"
  got="$(openssl x509 -in "$STAGE/panel.crt" -outform DER | sha256sum | awk '{print tolower($1)}')"
  norm_pins="$(printf '%s' "$PIN" | tr '[:upper:]' '[:lower:]' | sed 's/sha256://g; s/://g; s/[[:space:]]//g')"
  matched=0
  IFS=',' read -ra pin_list <<< "$norm_pins"
  for candidate in "${pin_list[@]}"; do
    if [[ -n "$candidate" && "$candidate" == "$got" ]]; then matched=1; break; fi
  done
  [[ "$matched" -eq 1 ]] || { echo "TLS certificate pin mismatch"; exit 1; }
  CURL_TLS+=(--cacert "$STAGE/panel.crt")
fi
install -d /etc/clivpn /var/lib/clivpn/geoip
curl "${CURL_TLS[@]}" "${PANEL_URL%/}/dl/SHA256SUMS" -o "$STAGE/SHA256SUMS"
curl "${CURL_TLS[@]}" "${PANEL_URL%/}/dl/clivpn-$ARCH" -o "$STAGE/clivpn"
expect="$(awk -v f="clivpn-$ARCH" '{sub(/^\*/, "", $2); if ($2 == f) {print tolower($1); exit}}' "$STAGE/SHA256SUMS")"
actual="$(sha256sum "$STAGE/clivpn" | awk '{print tolower($1)}')"
[[ -n "$expect" && "$expect" == "$actual" ]] || { echo "SHA-256 verification failed"; exit 1; }
install -m 0755 "$STAGE/clivpn" /usr/local/bin/clivpn.new
mv -f /usr/local/bin/clivpn.new /usr/local/bin/clivpn
CLIVPN_ENROLL_TOKEN="$ENROLL_TOKEN" CLIVPN_TOKEN="$BOUND_TOKEN" /usr/local/bin/clivpn setup --all --node --panel-url "$PANEL_URL" --node-id "$NODE_ID" --pin "$PIN" --non-interactive
`
