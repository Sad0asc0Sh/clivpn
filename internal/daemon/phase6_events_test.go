package daemon

import (
	"context"
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"clivpn/internal/analyzer"
	"clivpn/internal/automation"
	"clivpn/internal/config"
	"clivpn/internal/mcp"
	"clivpn/internal/orchestration"
	"clivpn/internal/remediate"
	"clivpn/internal/storage"
)

type stubPhase6MCP struct {
	mu      sync.Mutex
	current map[string]any
}

func (m *stubPhase6MCP) CallTool(_ context.Context, name string, args map[string]any) (*mcp.ToolResult, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if name == "get_inbound" {
		raw, _ := json.Marshal(m.current)
		return &mcp.ToolResult{Content: []mcp.ContentBlock{{Type: "text", Text: string(raw)}}}, nil
	}
	if name == "update_inbound" {
		next := map[string]any{}
		for k, v := range m.current {
			next[k] = v
		}
		for k, v := range args {
			next[k] = v
		}
		m.current = next
		return &mcp.ToolResult{Content: []mcp.ContentBlock{{Type: "text", Text: `{"ok":true}`}}}, nil
	}
	return nil, fmt.Errorf("unexpected mcp tool %q", name)
}

func TestPhase6DaemonEmitsRemediationCapacityPerfAndDailyDigestEvents(t *testing.T) {
	dir := t.TempDir()
	st, err := storage.Open(filepath.Join(dir, "phase6_daemon.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	cfg := config.Default()
	cfg.Storage.DBPath = filepath.Join(dir, "phase6_daemon.db")
	cfg.Automation.Enabled = true
	cfg.Automation.Mode = automation.ModeApproval
	cfg.Automation.SnapshotKeyPath = filepath.Join(dir, "auto-snap.key")
	cfg.Remediation.AutoApply = false
	cfg.Remediation.SnapshotKeyPath = filepath.Join(dir, "remed-snap.key")
	cfg.N8N.Enabled = true
	cfg.N8N.BaseURL = "http://127.0.0.1:59991" // intentionally unreachable: async outbox must never block daemon
	cfg.N8N.AllowInsecureLoopback = true
	cfg.N8N.SigningSecret = "phase6-daemon-test-signing-secret-0123456789"
	cfg.N8N.AllowedWorkflows = []string{
		orchestration.WorkflowIncidentNotification,
		orchestration.WorkflowAuthorizedDNSRecovery,
		orchestration.WorkflowRecoveryVerification,
		orchestration.WorkflowRecoveryFailureReport,
	}

	rt, err := automation.NewRuntime(cfg, st)
	if err != nil {
		t.Fatal(err)
	}
	defer rt.Close()

	now := time.Now().UTC()

	// 1. Seed a node with high CPU pressure + a recent passive window to exercise RunAnalysisWithEvents.
	if err := st.UpsertNode(storage.Node{
		ID:            "master",
		Name:          "Master Node",
		Addr:          "203.0.113.10",
		Online:        true,
		LastHeartbeat: now,
		HealthJSON:    fmt.Sprintf(`{"host_metrics":{"collected_at":%q,"source":"procfs","os":"linux","cpu_percent":94.5,"memory_percent":70.0}}`, now.Format(time.RFC3339)),
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertInbounds([]storage.Inbound{{
		ID: 1, NodeID: "master", Port: 443, Protocol: "vless", Transport: "tcp", Direct: true,
	}}); err != nil {
		t.Fatal(err)
	}
	if err := st.MergeBuckets([]storage.Bucket{{
		WindowStart: now.Truncate(5 * time.Minute),
		NodeID:      "master",
		InboundID:   1,
		Port:        443,
		Protocol:    "vless",
		Transport:   "tcp",
		ASN:         197207,
		ISP:         "MCI",
		Province:    "Tehran",
		Attempts:    20,
		OK:          20,
		Samples:     []float64{45, 50},
		GoodputKBps: 520,
	}}); err != nil {
		t.Fatal(err)
	}

	az := analyzer.New(analyzer.Config{MinSamples: 5}, nil)
	RunAnalysisWithEvents(st, az, nil, rt)

	// 2. Daily digest emission cleanly enqueues intelligence.daily_summary.
	RunAIDigestWithEvents(context.Background(), nil, st, nil, rt)

	// 3. Phase 5 Remediation -> AttachRemediationEvents emits change.authorized, change.post_verified, change.rollback_reported.
	mcpStub := &stubPhase6MCP{
		current: map[string]any{
			"id":       1,
			"node_id":  "master",
			"port":     443,
			"protocol": "vless",
			"enable":   true,
			"remark":   "direct-edge",
			"tag":      "inbound-1",
			"up":       0,
			"down":     0,
			"settings": map[string]any{
				"decryption": "none",
				"clients":    []any{map[string]any{"id": "11111111-2222-3333-4444-555555555555", "email": "u@example.com"}},
			},
			"streamSettings": map[string]any{
				"network":  "tcp",
				"security": "reality",
				"realitySettings": map[string]any{
					"show":        false,
					"dest":        "www.google.com:443",
					"xver":        0,
					"serverNames": []any{"www.google.com"},
					"privateKey":  "priv-test-redacted",
					"shortIds":    []any{"abcd"},
				},
			},
		},
	}
	eng := remediate.NewWithOptions(st, mcpStub, cfg.Remediation, remediate.Options{
		SnapshotKeyPath: cfg.Remediation.SnapshotKeyPath,
	})
	AttachRemediationEvents(rt, eng)

	plan := remediate.Plan{
		NodeID:    "master",
		InboundID: 1,
		Action:    remediate.ActionRotatePort,
		After:     map[string]any{"port": 8443},
		Reason:    "port interference test",
	}
	op, err := eng.Prepare(context.Background(), plan, "admin:ops")
	if err != nil {
		t.Fatalf("Prepare: %v", err)
	}
	if _, err := eng.Execute(context.Background(), op.OperationID, "admin:ops"); err != nil {
		t.Fatalf("Execute: %v", err)
	}
	if _, err := eng.Rollback(context.Background(), op.OperationID, "admin:ops"); err != nil {
		t.Fatalf("Rollback: %v", err)
	}

	items, err := st.ListOutbox(50)
	if err != nil {
		t.Fatal(err)
	}
	seenTypes := map[string]bool{}
	for _, it := range items {
		seenTypes[it.EventType] = true
		if strings.Contains(it.PayloadJSON, "priv-test-redacted") || strings.Contains(it.PayloadJSON, "11111111-2222") {
			t.Fatalf("outbox item %s leaked secret material: %s", it.EventType, it.PayloadJSON)
		}
	}
	for _, want := range []string{
		orchestration.EventServerCapacityAlert,
		orchestration.EventPerformanceAnalysisReport,
		orchestration.EventDailyIntelligenceSummary,
		orchestration.EventChangeAuthorized,
		orchestration.EventPostChangeVerified,
		orchestration.EventRollbackReported,
	} {
		if !seenTypes[want] {
			t.Fatalf("expected async outbox event %q to be recorded; got %v", want, seenTypes)
		}
	}
}
