package remediate

import (
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"clivpn/internal/config"
	"clivpn/internal/mcp"
	"clivpn/internal/storage"
)

type mockMCP struct {
	calls     []call
	getState  string
	failApply bool
}

type call struct {
	tool string
	args map[string]any
}

func (m *mockMCP) CallTool(ctx context.Context, name string, args map[string]any) (*mcp.ToolResult, error) {
	m.calls = append(m.calls, call{tool: name, args: args})
	if name == "get_inbound" {
		return &mcp.ToolResult{Content: []mcp.ContentBlock{{Type: "text", Text: m.getState}}}, nil
	}
	if m.failApply {
		return nil, context.DeadlineExceeded
	}
	return &mcp.ToolResult{Content: []mcp.ContentBlock{{Type: "text", Text: `{"ok":true}`}}}, nil
}

func seedStore(t *testing.T) *storage.Store {
	t.Helper()
	store, err := storage.Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })
	now := time.Now()
	// master/1: vless+tcp reality, probed (score 60). master/2: healthy ws.
	if err := store.UpsertInbounds([]storage.Inbound{
		{ID: 1, NodeID: "master", Port: 443, Protocol: "vless", Transport: "tcp", Security: "reality", Tag: "direct-reality", Direct: true},
		{ID: 2, NodeID: "master", Port: 8443, Protocol: "vless", Transport: "ws", Security: "tls", Tag: "direct-ws", Direct: true},
	}); err != nil {
		t.Fatal(err)
	}
	if err := store.InsertProbeEvents([]storage.ProbeEvent{
		{Time: now.Add(-10 * time.Minute), NodeID: "master", InboundID: 1, Kind: "replay", Score: 60},
	}); err != nil {
		t.Fatal(err)
	}
	// Two recent ROUTE_DISRUPTED alerts for master/1 on AS44244.
	for _, ago := range []time.Duration{20 * time.Minute, 50 * time.Minute} {
		if err := store.InsertAlert(storage.AlertRecord{
			Time: now.Add(-ago), Kind: "ROUTE_DISRUPTED", NodeID: "master", InboundID: 1, ASN: 44244, Province: "Tehran",
		}); err != nil {
			t.Fatal(err)
		}
	}
	// Healthy alternative for AS44244 on master/2.
	if err := store.UpsertRankings([]storage.Ranking{
		{ASN: 44244, Province: "Tehran", NodeID: "master", InboundID: 2, Score: 80, Success: 90, P50: 50, EarlyDrop: 2, UpdatedAt: now, ExpiresAt: now.Add(6 * time.Hour)},
	}); err != nil {
		t.Fatal(err)
	}
	return store
}

func testCfg() config.RemediationConfig {
	return config.RemediationConfig{
		AutoApply:      false,
		RealityTargets: []string{"www.cloudflare.com:443"},
		PortCandidates: []uint16{443, 8443, 2087, 2096},
		MCPGetTool:     "get_inbound",
		MCPUpdateTool:  "update_inbound",
	}
}

func TestPlanGeneration(t *testing.T) {
	store := seedStore(t)
	e := New(store, nil, testCfg())
	plans, err := e.Plan(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(plans) != 3 {
		t.Fatalf("expected 3 plans (rotate port, rotate reality, disable), got %d: %+v", len(plans), plans)
	}
	// Deterministic order & indices.
	for i, p := range plans {
		if p.Index != i+1 {
			t.Errorf("plan %d index = %d", i, p.Index)
		}
		if p.NodeID != "master" || p.InboundID != 1 {
			t.Errorf("unexpected target %+v", p)
		}
	}
	if plans[0].Action != ActionRotatePort || plans[0].After["port"] != uint16(2087) {
		t.Errorf("rotate port plan = %+v", plans[0])
	}
	if plans[1].Action != ActionRotateReality || plans[1].After["reality_target"] != "www.cloudflare.com:443" {
		t.Errorf("rotate reality plan = %+v", plans[1])
	}
	if plans[2].Action != ActionDisableInbound || plans[2].After["enable"] != false {
		t.Errorf("disable plan = %+v", plans[2])
	}
}

func TestApplyPersistsBeforeSnapshot(t *testing.T) {
	store := seedStore(t)
	m := &mockMCP{getState: `{"id":1,"node_id":"master","port":443,"security":"reality","enable":true}`}
	e := New(store, m, testCfg())
	plans, _ := e.Plan(context.Background())
	logID, err := e.Apply(context.Background(), plans[0], "operator")
	if err != nil {
		t.Fatalf("Apply: %v", err)
	}
	entry, err := store.RemediationByID(logID)
	if err != nil {
		t.Fatal(err)
	}
	if entry.Status != "applied" || entry.AppliedBy != "operator" {
		t.Errorf("entry = %+v", entry)
	}
	var before map[string]any
	if err := json.Unmarshal([]byte(entry.BeforeJSON), &before); err != nil {
		t.Fatal(err)
	}
	if before["port"] != float64(443) {
		t.Errorf("before snapshot port = %v", before["port"])
	}
	// The update tool must have been called with the rotated port.
	var update *call
	for i := range m.calls {
		if m.calls[i].tool == "update_inbound" {
			update = &m.calls[i]
		}
	}
	if update == nil || update.args["port"] != uint16(2087) {
		t.Errorf("update call = %+v", update)
	}
}

func TestRollbackRestoresBefore(t *testing.T) {
	store := seedStore(t)
	m := &mockMCP{getState: `{"id":1,"node_id":"master","port":443,"enable":true}`}
	e := New(store, m, testCfg())
	plans, _ := e.Plan(context.Background())
	logID, err := e.Apply(context.Background(), plans[0], "op")
	if err != nil {
		t.Fatal(err)
	}
	m.calls = nil
	if err := e.Rollback(context.Background(), logID, "op"); err != nil {
		t.Fatalf("Rollback: %v", err)
	}
	if len(m.calls) != 1 || m.calls[0].tool != "update_inbound" {
		t.Fatalf("rollback calls = %+v", m.calls)
	}
	if m.calls[0].args["port"] != float64(443) {
		t.Errorf("rollback did not restore port 443: %+v", m.calls[0].args)
	}
	entry, _ := store.RemediationByID(logID)
	if entry.Status != "rolled_back" {
		t.Errorf("status = %s", entry.Status)
	}
}

func TestRollbackRejectsNonApplied(t *testing.T) {
	store := seedStore(t)
	m := &mockMCP{getState: `{"id":1,"port":443}`, failApply: true}
	e := New(store, m, testCfg())
	plans, _ := e.Plan(context.Background())
	logID, err := e.Apply(context.Background(), plans[0], "op")
	if err == nil {
		t.Fatal("expected apply failure")
	}
	entry, _ := store.RemediationByID(logID)
	if entry.Status != "failed" {
		t.Errorf("status = %s", entry.Status)
	}
	if err := e.Rollback(context.Background(), logID, "op"); err == nil || !strings.Contains(err.Error(), "only applied") {
		t.Errorf("expected rollback rejection, got %v", err)
	}
}

func TestDiff(t *testing.T) {
	before := map[string]any{"port": 443, "enable": true}
	after := map[string]any{"port": 2087, "enable": true}
	d := Diff(before, after)
	if !strings.Contains(d, "port: 443 -> 2087") {
		t.Errorf("diff = %q", d)
	}
	if strings.Contains(d, "enable:") {
		t.Errorf("unchanged field shown: %q", d)
	}
}

func TestPlanAvoidsPortCollisionOnSameNode(t *testing.T) {
	store, err := storage.Open(filepath.Join(t.TempDir(), "collision.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	now := time.Now()
	if err := store.UpsertInbounds([]storage.Inbound{
		{ID: 40, NodeID: "master", Port: 2053, Protocol: "vless", Transport: "ws", Security: "tls", Direct: true},
		{ID: 44, NodeID: "master", Port: 2083, Protocol: "vless", Transport: "xhttp", Security: "reality", Direct: true},
		{ID: 50, NodeID: "master", Port: 8443, Protocol: "vless", Transport: "grpc", Security: "tls", Direct: false}, // already active on master
		{ID: 27, NodeID: "1", Port: 2053, Protocol: "vless", Transport: "xhttp", Security: "reality", Direct: true},
	}); err != nil {
		t.Fatal(err)
	}
	if err := store.InsertProbeEvents([]storage.ProbeEvent{
		{Time: now, NodeID: "master", InboundID: 40, Kind: "replay", Score: 60},
		{Time: now, NodeID: "master", InboundID: 44, Kind: "replay", Score: 80},
		{Time: now, NodeID: "1", InboundID: 27, Kind: "replay", Score: 60},
	}); err != nil {
		t.Fatal(err)
	}

	cfg := config.RemediationConfig{
		PortCandidates: []uint16{2053, 8443, 443, 2087},
		MCPGetTool:     "get_inbound",
		MCPUpdateTool:  "update_inbound",
	}
	e := New(store, nil, cfg)
	plans, err := e.Plan(context.Background())
	if err != nil {
		t.Fatal(err)
	}

	masterPorts := map[uint16]bool{}
	var node1Port uint16
	for _, p := range plans {
		if p.Action != ActionRotatePort {
			continue
		}
		port := p.After["port"].(uint16)
		if p.NodeID == "master" {
			if port == 2053 || port == 2083 || port == 8443 {
				t.Fatalf("master assigned already-active port %d: %+v", port, p)
			}
			if masterPorts[port] {
				t.Fatalf("port collision on master: duplicate port %d across plans: %+v", port, plans)
			}
			masterPorts[port] = true
		} else if p.NodeID == "1" {
			if port == 2053 {
				t.Fatalf("node 1 assigned its own current port: %+v", p)
			}
			node1Port = port
		}
	}
	if len(masterPorts) != 2 || !masterPorts[443] || !masterPorts[2087] {
		t.Fatalf("expected master/40 and master/44 to receive distinct clean ports 443 & 2087, got %+v", masterPorts)
	}
	if node1Port == 0 {
		t.Fatalf("node 1 should independently pick an unused port on node 1, got %+v", plans)
	}
}