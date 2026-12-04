package remediate

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"clivpn/internal/storage"
)

// The plan-generation behaviour of the previous release is preserved verbatim;
// only the apply/rollback tests changed, because the unsafe partial-snapshot
// fallback they exercised has been removed by design.

func TestPlanGeneration(t *testing.T) {
	env := newTestEnv(t)
	now := env.clock.Now()
	if err := env.store.UpsertInbounds([]storage.Inbound{
		{ID: 1, NodeID: "master", Port: 443, Protocol: "vless", Transport: "tcp", Security: "reality", Tag: "direct-reality", Direct: true},
		{ID: 2, NodeID: "master", Port: 8443, Protocol: "vless", Transport: "ws", Security: "tls", Tag: "direct-ws", Direct: true},
	}); err != nil {
		t.Fatal(err)
	}
	if err := env.store.InsertProbeEvents([]storage.ProbeEvent{
		{Time: now.Add(-10 * time.Minute), NodeID: "master", InboundID: 1, Kind: "replay", Score: 60},
	}); err != nil {
		t.Fatal(err)
	}
	for _, ago := range []time.Duration{20 * time.Minute, 50 * time.Minute} {
		if err := env.store.InsertAlert(storage.AlertRecord{
			Time: now.Add(-ago), Kind: "ROUTE_DISRUPTED", NodeID: "master", InboundID: 1, ASN: 44244, Province: "Tehran",
		}); err != nil {
			t.Fatal(err)
		}
	}
	if err := env.store.UpsertRankings([]storage.Ranking{
		{ASN: 44244, Province: "Tehran", NodeID: "master", InboundID: 2, Score: 80, Success: 90, P50: 50, EarlyDrop: 2,
			UpdatedAt: now, ExpiresAt: now.Add(6 * time.Hour)},
	}); err != nil {
		t.Fatal(err)
	}

	plans, err := env.engine.Plan(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(plans) != 3 {
		t.Fatalf("expected 3 plans (rotate port, rotate reality, disable), got %d: %+v", len(plans), plans)
	}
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

func TestPlanAvoidsPortCollisionOnSameNode(t *testing.T) {
	env := newTestEnv(t)
	now := env.clock.Now()
	if err := env.store.UpsertInbounds([]storage.Inbound{
		{ID: 40, NodeID: "master", Port: 2053, Protocol: "vless", Transport: "ws", Security: "tls", Direct: true},
		{ID: 44, NodeID: "master", Port: 2083, Protocol: "vless", Transport: "xhttp", Security: "reality", Direct: true},
		{ID: 50, NodeID: "master", Port: 8443, Protocol: "vless", Transport: "grpc", Security: "tls", Direct: false},
		{ID: 27, NodeID: "1", Port: 2053, Protocol: "vless", Transport: "xhttp", Security: "reality", Direct: true},
	}); err != nil {
		t.Fatal(err)
	}
	if err := env.store.InsertProbeEvents([]storage.ProbeEvent{
		{Time: now, NodeID: "master", InboundID: 40, Kind: "replay", Score: 60},
		{Time: now, NodeID: "master", InboundID: 44, Kind: "replay", Score: 80},
		{Time: now, NodeID: "1", InboundID: 27, Kind: "replay", Score: 60},
	}); err != nil {
		t.Fatal(err)
	}

	env.engine.cfg.PortCandidates = []uint16{2053, 8443, 443, 2087}
	plans, err := env.engine.Plan(context.Background())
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

func TestDiffRedactsSensitiveAndStructuredValues(t *testing.T) {
	before := map[string]any{
		"settings":       map[string]any{"clients": []any{map[string]any{"id": "secret-uuid"}}},
		"streamSettings": map[string]any{"realitySettings": map[string]any{"privateKey": "secret"}},
		"port":           443,
	}
	after := map[string]any{
		"settings":       map[string]any{"clients": []any{map[string]any{"id": "other-uuid"}}},
		"streamSettings": map[string]any{"realitySettings": map[string]any{"privateKey": "other"}},
		"port":           2087,
	}
	d := Diff(before, after)
	for _, secret := range []string{"secret-uuid", "other-uuid", "secret", "privateKey"} {
		if strings.Contains(d, secret) {
			t.Fatalf("diff leaked %q: %s", secret, d)
		}
	}
	if !strings.Contains(d, "[redacted]") {
		t.Fatalf("expected redaction marker: %s", d)
	}
	if !strings.Contains(d, "port: 443 -> 2087") {
		t.Fatalf("scalar change must still be shown: %s", d)
	}
}

func TestApplyPersistsFullSnapshotAndVerifies(t *testing.T) {
	env := newTestEnv(t)
	env.seedProbedInbound(1, 443)

	op, err := env.engine.Prepare(context.Background(), env.rotatePortPlan(1, 2087), "operator")
	if err != nil {
		t.Fatalf("Prepare: %v", err)
	}
	if op.State != StatePrepared {
		t.Fatalf("state after prepare = %q", op.State)
	}
	if !op.RollbackEligible() {
		t.Fatal("a snapshot written by this release must be rollback eligible")
	}
	if op.SnapshotSchemaVersion != storage.SnapshotSchemaVersion {
		t.Fatalf("snapshot schema = %d", op.SnapshotSchemaVersion)
	}
	if env.mcp.updateCount() != 0 {
		t.Fatal("Prepare must not send any update request")
	}

	applied, err := env.engine.Execute(context.Background(), op.OperationID, "operator")
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	if applied.State != StateApplied {
		t.Fatalf("state = %q", applied.State)
	}
	if applied.VerifiedAt.IsZero() {
		t.Fatal("applied operation must record a verification time")
	}
	if applied.ObservedRevision == "" {
		t.Fatal("applied operation must record the observed revision")
	}
	if env.mcp.updateCount() != 1 {
		t.Fatalf("update calls = %d, want 1", env.mcp.updateCount())
	}
	if got := env.mcp.state()["port"]; toIntMust(t, got) != 2087 {
		t.Fatalf("live port = %v", got)
	}
	// The stored snapshot must be protected, never plaintext.
	if !IsEnvelope(op.BeforeJSON) {
		t.Fatal("stored snapshot must be a protected envelope")
	}
	if strings.Contains(op.BeforeJSON, "11111111-2222-3333-4444-555555555555") {
		t.Fatal("stored snapshot leaked a client credential in plaintext")
	}
	// The transition ledger must record the full lifecycle.
	transitions, err := env.store.Transitions(op.OperationID)
	if err != nil {
		t.Fatal(err)
	}
	var path []string
	for _, tr := range transitions {
		path = append(path, tr.To)
	}
	want := []string{StatePrepared, StateApplying, StateVerifying, StateApplied}
	if strings.Join(path, ",") != strings.Join(want, ",") {
		t.Fatalf("transition path = %v, want %v", path, want)
	}
}

func TestRollbackRestoresVerifiedBeforeState(t *testing.T) {
	env := newTestEnv(t)
	env.seedProbedInbound(1, 443)
	applied := env.prepareAndExecute(env.rotatePortPlan(1, 2087))

	op, err := env.engine.Rollback(context.Background(), applied.OperationID, "op")
	if err != nil {
		t.Fatalf("Rollback: %v", err)
	}
	if op.State != StateRolledBack {
		t.Fatalf("state = %q", op.State)
	}
	if op.RollbackVerifiedAt.IsZero() {
		t.Fatal("rollback must record its verification time")
	}
	if op.RestoredRevision == "" {
		t.Fatal("rollback must record the restored revision")
	}
	if got := env.mcp.state()["port"]; toIntMust(t, got) != 443 {
		t.Fatalf("port after rollback = %v", got)
	}
	if env.mcp.updateCount() != 2 {
		t.Fatalf("update calls = %d, want 2", env.mcp.updateCount())
	}
	// Client records must be intact after the round trip.
	clients, ok := env.mcp.state()["settings"].(map[string]any)["clients"].([]any)
	if !ok || len(clients) != 2 {
		t.Fatalf("client records changed: %+v", env.mcp.state()["settings"])
	}
}

func TestExecuteIsIdempotentByOperationID(t *testing.T) {
	env := newTestEnv(t)
	env.seedProbedInbound(1, 443)
	applied := env.prepareAndExecute(env.rotatePortPlan(1, 2087))
	updatesAfterApply := env.mcp.updateCount()

	for i := 0; i < 3; i++ {
		again, err := env.engine.Execute(context.Background(), applied.OperationID, "op")
		if err != nil {
			t.Fatalf("replayed Execute: %v", err)
		}
		if again.State != StateApplied {
			t.Fatalf("replayed state = %q", again.State)
		}
	}
	if env.mcp.updateCount() != updatesAfterApply {
		t.Fatalf("replaying a terminal operation must not mutate again: %d -> %d",
			updatesAfterApply, env.mcp.updateCount())
	}
}

func TestRollbackIsIdempotent(t *testing.T) {
	env := newTestEnv(t)
	env.seedProbedInbound(1, 443)
	applied := env.prepareAndExecute(env.rotatePortPlan(1, 2087))
	if _, err := env.engine.Rollback(context.Background(), applied.OperationID, "op"); err != nil {
		t.Fatal(err)
	}
	updates := env.mcp.updateCount()
	for i := 0; i < 2; i++ {
		op, err := env.engine.Rollback(context.Background(), applied.OperationID, "op")
		if err != nil {
			t.Fatalf("repeated rollback: %v", err)
		}
		if op.State != StateRolledBack {
			t.Fatalf("state = %q", op.State)
		}
	}
	if env.mcp.updateCount() != updates {
		t.Fatal("repeated rollback must not send another update")
	}
}

func TestRollbackRejectsNonAppliedOperation(t *testing.T) {
	env := newTestEnv(t)
	env.seedProbedInbound(1, 443)
	op, err := env.engine.Prepare(context.Background(), env.rotatePortPlan(1, 2087), "op")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := env.engine.Rollback(context.Background(), op.OperationID, "op"); err == nil {
		t.Fatal("a prepared operation must not be rollback eligible")
	}
	if env.mcp.updateCount() != 0 {
		t.Fatal("rejected rollback must not send an update")
	}
}

func TestPreviewIsReadOnlyAndRequiresAuthoritativeSnapshot(t *testing.T) {
	env := newTestEnv(t)
	before, after, err := env.engine.Preview(context.Background(), env.rotatePortPlan(1, 2087))
	if err != nil {
		t.Fatalf("Preview: %v", err)
	}
	if toIntMust(t, before["port"]) != 443 || toIntMust(t, after["port"]) != 2087 {
		t.Fatalf("preview = %v -> %v", before["port"], after["port"])
	}
	ops, err := env.store.Operations(10)
	if err != nil {
		t.Fatal(err)
	}
	if len(ops) != 0 {
		t.Fatalf("read-only preview must not persist an operation: %+v", ops)
	}
	if env.mcp.updateCount() != 0 {
		t.Fatal("preview must never mutate")
	}
}

func TestPreviewRejectsPartialLocalFallback(t *testing.T) {
	env := newTestEnv(t)
	// A local inbound row exists, but the live payload is unusable.
	env.seedProbedInbound(1, 443)
	env.mcp.getPayload = `{"id":1,"node_id":"master","port":443}`
	if _, _, err := env.engine.Preview(context.Background(), env.rotatePortPlan(1, 2087)); err == nil {
		t.Fatal("preview must not fall back to partial local metadata")
	}
}

func TestPrepareRejectsUnsupportedRealityRotation(t *testing.T) {
	env := newTestEnv(t)
	plan := Plan{
		NodeID: "master", InboundID: 1, Action: ActionRotateReality,
		Reason: "test", After: map[string]any{"reality_target": "www.cloudflare.com:443"},
	}
	if _, err := env.engine.Prepare(context.Background(), plan, "op"); err == nil {
		t.Fatal("REALITY rotation must be rejected as a protected security-critical change")
	} else if !strings.Contains(err.Error(), CodeSecurityCritical) {
		t.Fatalf("unexpected error: %v", err)
	}
	if env.mcp.updateCount() != 0 {
		t.Fatal("rejected prepare must not mutate")
	}
	ops, _ := env.store.Operations(10)
	if len(ops) != 0 {
		t.Fatal("rejected prepare must not persist an operation")
	}
}

func TestReportIsStructuredAndSecretFree(t *testing.T) {
	env := newTestEnv(t)
	env.seedProbedInbound(1, 443)
	applied := env.prepareAndExecute(env.rotatePortPlan(1, 2087))

	report, err := env.engine.Report(applied.OperationID)
	if err != nil {
		t.Fatalf("Report: %v", err)
	}
	rendered := report.Render()
	for _, want := range []string{
		"operation:", "action:", "state:", applied.State,
		"snapshot:", "revisions:", "lock:", "mcp:", "verify:", "rollback:",
		"transitions:",
	} {
		if !strings.Contains(rendered, want) {
			t.Fatalf("report missing %q:\n%s", want, rendered)
		}
	}
	for _, secret := range []string{
		"11111111-2222-3333-4444-555555555555",
		"demo-private-key",
		"demo-public-key",
	} {
		if strings.Contains(rendered, secret) {
			t.Fatalf("report leaked %q:\n%s", secret, rendered)
		}
	}
	if !strings.Contains(rendered, "does not prove") {
		t.Fatalf("report must state the verification scope limitation:\n%s", rendered)
	}
	if !report.SnapshotValidated || !report.SnapshotRollbackEligible {
		t.Fatalf("snapshot flags = %v/%v", report.SnapshotValidated, report.SnapshotRollbackEligible)
	}
}

func TestOperationsAndTransitionsAreQueryable(t *testing.T) {
	env := newTestEnv(t)
	env.seedProbedInbound(1, 443)
	applied := env.prepareAndExecute(env.rotatePortPlan(1, 2087))

	ops, err := env.engine.Operations(10)
	if err != nil || len(ops) != 1 {
		t.Fatalf("operations = %+v, err=%v", ops, err)
	}
	byID, err := env.engine.Operation(applied.OperationID)
	if err != nil || byID.OperationID != applied.OperationID {
		t.Fatalf("lookup by operation id failed: %v", err)
	}
	byLogID, err := env.engine.Operation(jsonNumber(applied.ID))
	if err != nil || byLogID.OperationID != applied.OperationID {
		t.Fatalf("lookup by numeric log id failed: %v", err)
	}
	transitions, err := env.engine.Transitions(applied.OperationID)
	if err != nil || len(transitions) != 4 {
		t.Fatalf("transitions = %d, err=%v", len(transitions), err)
	}
}

func jsonNumber(id int64) string {
	raw, _ := json.Marshal(id)
	return string(raw)
}

func toIntMust(t *testing.T, v any) int {
	t.Helper()
	n, err := toInt(v)
	if err != nil {
		t.Fatalf("toInt(%v): %v", v, err)
	}
	return n
}
