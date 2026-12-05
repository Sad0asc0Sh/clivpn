package remediate

import (
	"context"
	"errors"
	"testing"

	"clivpn/internal/storage"
)

func protectForTest(t *testing.T, env *testEnv, inboundID int) {
	t.Helper()
	if err := env.store.UpsertInboundProtection(storage.InboundProtection{
		NodeID: "master", InboundID: inboundID, Reason: "operator override in progress", Actor: "admin:3",
		CreatedAt: env.clock.Now(),
	}); err != nil {
		t.Fatal(err)
	}
}

func wantProtectionRefusal(t *testing.T, err error) {
	t.Helper()
	var snapErr *SnapshotError
	if !errors.As(err, &snapErr) || snapErr.Code != CodeInboundProtected {
		t.Fatalf("expected an inbound_protected refusal, got %v", err)
	}
}

func TestManualInboundProtectionBlocksNewMutationsButKeepsRollback(t *testing.T) {
	env := newTestEnv(t)
	env.seedProbedInbound(1, 443)
	protectForTest(t, env, 1)

	// A protected inbound refuses preparation; nothing is sent to the panel.
	_, err := env.engine.Prepare(context.Background(), env.rotatePortPlan(1, 2087), "operator")
	wantProtectionRefusal(t, err)
	if env.mcp.updateCount() != 0 {
		t.Fatal("a protected inbound must not be mutated")
	}

	// A protection added after preparation still wins: the prepared change is never sent.
	if err := env.store.RemoveInboundProtection("master", 1); err != nil {
		t.Fatal(err)
	}
	prepared, err := env.engine.Prepare(context.Background(), env.rotatePortPlan(1, 2087), "operator")
	if err != nil {
		t.Fatalf("Prepare without protection: %v", err)
	}
	protectForTest(t, env, 1)
	_, err = env.engine.Execute(context.Background(), prepared.OperationID, "operator")
	wantProtectionRefusal(t, err)
	if env.mcp.updateCount() != 0 {
		t.Fatal("a prepared change on a protected inbound must not be sent")
	}

	// A protection never blocks the protective restore of an already-applied change.
	if err := env.store.RemoveInboundProtection("master", 1); err != nil {
		t.Fatal(err)
	}
	applied := env.prepareAndExecute(env.rotatePortPlan(1, 2087))
	protectForTest(t, env, 1)
	rolledBack, err := env.engine.Rollback(context.Background(), applied.OperationID, "admin:3")
	if err != nil || rolledBack.State != StateRolledBack || rolledBack.RollbackVerifiedAt.IsZero() {
		t.Fatalf("verified rollback must stay available on a protected inbound: %+v err=%v", rolledBack, err)
	}
	if got := env.mcp.state()["port"]; toIntMust(t, got) != 443 {
		t.Fatalf("port after rollback = %v, want the restored 443", got)
	}

	// Lifting the protection (an operator action) makes the inbound mutable again, and the
	// read-only status reports protections while they exist.
	st, err := env.engine.Status(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(st.ProtectedInbounds) != 1 || st.ProtectedInbounds[0].InboundID != 1 || st.ProtectedInbounds[0].Actor != "admin:3" {
		t.Fatalf("status must report the manual protection: %+v", st.ProtectedInbounds)
	}
	if err := env.store.RemoveInboundProtection("master", 1); err != nil {
		t.Fatal(err)
	}
	if _, err := env.engine.Prepare(context.Background(), env.rotatePortPlan(1, 2087), "operator"); err != nil {
		t.Fatalf("an unprotected inbound must stay mutable: %v", err)
	}
}

func TestEmergencyStopFailsClosedInRemediation(t *testing.T) {
	env := newTestEnv(t)
	env.seedProbedInbound(1, 443)
	op, err := env.engine.Prepare(context.Background(), env.rotatePortPlan(1, 2087), "operator")
	if err != nil {
		t.Fatal(err)
	}
	if err := env.store.SetSetting("autopilot_emergency_stop", `{"engaged":true,"by":"admin:9"}`); err != nil {
		t.Fatal(err)
	}
	_, err = env.engine.Execute(context.Background(), op.OperationID, "operator")
	var snapErr *SnapshotError
	if !errors.As(err, &snapErr) || snapErr.Code != CodePaused {
		t.Fatalf("expected CodePaused during emergency stop, got %v", err)
	}
	if env.mcp.updateCount() != 0 {
		t.Fatal("no mutation may be sent when emergency stop is engaged")
	}

	if err := env.store.SetSetting("autopilot_emergency_stop", "{corrupt"); err != nil {
		t.Fatal(err)
	}
	_, err = env.engine.Execute(context.Background(), op.OperationID, "operator")
	if !errors.As(err, &snapErr) || snapErr.Code != CodePauseUnreadable {
		t.Fatalf("expected CodePauseUnreadable on corrupt emergency stop state, got %v", err)
	}
}
