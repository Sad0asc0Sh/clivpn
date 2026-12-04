package remediate

import (
	"context"
	"encoding/json"
	"fmt"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"clivpn/internal/config"
	"clivpn/internal/mcp"
	"clivpn/internal/storage"
)

// fakeCall records one MCP tool invocation.
type fakeCall struct {
	tool string
	args map[string]any
}

// fakeMCP is a controllable MCP stand-in. It never contacts a real panel.
type fakeMCP struct {
	mu sync.Mutex

	current map[string]any
	calls   []fakeCall

	// getPayload overrides the serialized get_inbound response when non-empty.
	getPayload string

	// getHook overrides the get_inbound response per request. It runs with the
	// fake's lock held, so it may read m.current directly.
	getHook func(m *fakeMCP, args map[string]any) (string, error)

	getErr        error
	updateErr     error
	getToolErr    bool
	updateToolErr bool

	failGets    int
	failUpdates int

	// updateHook replaces the default "apply args to current" behaviour.
	updateHook func(args map[string]any) (map[string]any, error)
	// beforeUpdate runs before an update is applied, for crash simulation.
	beforeUpdate func(args map[string]any)
}

func (m *fakeMCP) CallTool(ctx context.Context, name string, args map[string]any) (*mcp.ToolResult, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.calls = append(m.calls, fakeCall{tool: name, args: args})

	switch name {
	case "get_inbound":
		if m.failGets > 0 {
			m.failGets--
			return nil, context.DeadlineExceeded
		}
		if m.getErr != nil {
			return nil, m.getErr
		}
		if m.getToolErr {
			return &mcp.ToolResult{IsError: true, Content: []mcp.ContentBlock{{Type: "text", Text: "tool failed"}}}, nil
		}
		if m.getHook != nil {
			payload, err := m.getHook(m, args)
			if err != nil {
				return nil, err
			}
			return &mcp.ToolResult{Content: []mcp.ContentBlock{{Type: "text", Text: payload}}}, nil
		}
		payload := m.getPayload
		if payload == "" {
			raw, _ := json.Marshal(m.current)
			payload = string(raw)
		}
		return &mcp.ToolResult{Content: []mcp.ContentBlock{{Type: "text", Text: payload}}}, nil

	case "update_inbound":
		if m.failUpdates > 0 {
			m.failUpdates--
			return nil, context.DeadlineExceeded
		}
		if m.updateErr != nil {
			return nil, m.updateErr
		}
		if m.updateToolErr {
			return &mcp.ToolResult{IsError: true, Content: []mcp.ContentBlock{{Type: "text", Text: "update rejected"}}}, nil
		}
		if m.beforeUpdate != nil {
			m.beforeUpdate(args)
		}
		if m.updateHook != nil {
			next, err := m.updateHook(args)
			if err != nil {
				return nil, err
			}
			m.current = next
		} else {
			m.current = deepCopyMap(args)
		}
		return &mcp.ToolResult{Content: []mcp.ContentBlock{{Type: "text", Text: `{"ok":true}`}}}, nil

	default:
		return nil, fmt.Errorf("unexpected MCP tool %s", name)
	}
}

func (m *fakeMCP) updateCount() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	n := 0
	for _, c := range m.calls {
		if c.tool == "update_inbound" {
			n++
		}
	}
	return n
}

func (m *fakeMCP) getCount() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	n := 0
	for _, c := range m.calls {
		if c.tool == "get_inbound" {
			n++
		}
	}
	return n
}

func (m *fakeMCP) setCurrent(state map[string]any) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.current = state
}

func (m *fakeMCP) state() map[string]any {
	m.mu.Lock()
	defer m.mu.Unlock()
	return deepCopyMap(m.current)
}

func deepCopyMap(in map[string]any) map[string]any {
	raw, err := json.Marshal(in)
	if err != nil {
		return map[string]any{}
	}
	var out map[string]any
	if err := json.Unmarshal(raw, &out); err != nil {
		return map[string]any{}
	}
	return out
}

// validInbound builds a complete, restorable vless inbound payload.
func validInbound(id, port int, enable bool) map[string]any {
	return map[string]any{
		"id":       id,
		"node_id":  "master",
		"port":     port,
		"protocol": "vless",
		"enable":   enable,
		"remark":   "direct-reality",
		"tag":      "inbound-" + fmt.Sprint(id),
		"up":       0,
		"down":     0,
		"settings": map[string]any{
			"decryption": "none",
			"clients": []any{
				map[string]any{"id": "11111111-2222-3333-4444-555555555555", "email": "a@example.com", "flow": ""},
				map[string]any{"id": "66666666-7777-8888-9999-000000000000", "email": "b@example.com", "flow": ""},
			},
		},
		"streamSettings": map[string]any{
			"network":  "tcp",
			"security": "reality",
			"realitySettings": map[string]any{
				"dest":        "www.speedtest.net:443",
				"serverNames": []any{"www.speedtest.net"},
				"privateKey":  "demo-private-key",
				"publicKey":   "demo-public-key",
			},
		},
		"sniffing": map[string]any{"enabled": true, "destOverride": []any{"http", "tls"}},
		"allocate": map[string]any{"strategy": "always"},
	}
}

// testConfig returns a deterministic remediation configuration.
func testConfig(keyPath string) config.RemediationConfig {
	return config.RemediationConfig{
		AutoApply:                 false,
		RealityTargets:            []string{"www.cloudflare.com:443"},
		PortCandidates:            []uint16{443, 8443, 2087, 2096},
		MCPGetTool:                "get_inbound",
		MCPUpdateTool:             "update_inbound",
		SnapshotKeyPath:           keyPath,
		LockLeaseSeconds:          300,
		LockAcquireTimeoutSeconds: 2,
		PrepareTTLSeconds:         900,
	}
}

// testEnv bundles a store, an engine and the fake MCP.
type testEnv struct {
	t      *testing.T
	store  *storage.Store
	engine *Engine
	mcp    *fakeMCP
	clock  *fakeClock
	dir    string
}

type fakeClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

func newTestEnv(t *testing.T) *testEnv {
	t.Helper()
	dir := t.TempDir()
	store, err := storage.Open(filepath.Join(dir, "clivpn.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })

	clock := &fakeClock{now: time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)}
	keyPath := filepath.Join(dir, "snapshot.key")
	m := &fakeMCP{current: validInbound(1, 443, true)}
	engine := NewWithOptions(store, m, testConfig(keyPath), Options{
		Now:             clock.Now,
		SnapshotKeyPath: keyPath,
	})
	return &testEnv{t: t, store: store, engine: engine, mcp: m, clock: clock, dir: dir}
}

// seedProbedInbound registers a probed Direct inbound so Plan produces a
// ROTATE_PORT plan for it.
func (env *testEnv) seedProbedInbound(id, port int) {
	env.t.Helper()
	if err := env.store.UpsertInbounds([]storage.Inbound{{
		ID: id, NodeID: "master", Port: uint16(port), Protocol: "vless",
		Transport: "tcp", Security: "reality", Tag: "direct", Direct: true,
	}}); err != nil {
		env.t.Fatal(err)
	}
	if err := env.store.InsertProbeEvents([]storage.ProbeEvent{{
		Time: env.clock.Now().Add(-5 * time.Minute), NodeID: "master", InboundID: id,
		Kind: "replay", Score: 60,
	}}); err != nil {
		env.t.Fatal(err)
	}
}

func (env *testEnv) rotatePortPlan(inboundID, port int) Plan {
	return Plan{
		NodeID: "master", InboundID: inboundID, Action: ActionRotatePort,
		Reason: "test", After: map[string]any{"port": port},
	}
}

func (env *testEnv) disablePlan(inboundID int) Plan {
	return Plan{
		NodeID: "master", InboundID: inboundID, Action: ActionDisableInbound,
		Reason: "test", After: map[string]any{"enable": false},
	}
}

// prepareAndExecute runs the full happy path and returns the final operation.
func (env *testEnv) prepareAndExecute(plan Plan) *storage.Operation {
	env.t.Helper()
	op, err := env.engine.Prepare(context.Background(), plan, "tester")
	if err != nil {
		env.t.Fatalf("Prepare: %v", err)
	}
	applied, err := env.engine.Execute(context.Background(), op.OperationID, "tester")
	if err != nil {
		env.t.Fatalf("Execute: %v", err)
	}
	return applied
}
