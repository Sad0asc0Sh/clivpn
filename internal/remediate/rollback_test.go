package remediate

import (
	"context"
	"strings"
	"testing"

	"clivpn/internal/storage"
)

func TestAutomaticCompensationOfPartialMutation(t *testing.T) {
	env := newTestEnv(t)
	env.seedProbedInbound(1, 443)
	op, err := env.engine.Prepare(context.Background(), env.rotatePortPlan(1, 2087), "op")
	if err != nil {
		t.Fatal(err)
	}
	// The server applies only part of the intended change on the first request:
	// it writes a different port than intended, which is a partial mutation.
	// Later requests (the automatic compensation) must be applied faithfully.
	firstCall := true
	env.mcp.updateHook = func(args map[string]any) (map[string]any, error) {
		if firstCall {
			firstCall = false
			partial := deepCopyMap(args)
			partial["port"] = 9999
			return partial, nil
		}
		return deepCopyMap(args), nil
	}
	result, execErr := env.engine.Execute(context.Background(), op.OperationID, "op")
	if execErr == nil {
		t.Fatal("a partial mutation must not be reported as applied")
	}
	if result.State != StateRolledBack {
		t.Fatalf("state = %q, want rolled_back after automatic compensation", result.State)
	}
	if result.RollbackVerifiedAt.IsZero() {
		t.Fatal("automatic compensation must record its verification time")
	}
	if result.RestoredRevision == "" {
		t.Fatal("automatic compensation must record the restored revision")
	}
	if got := env.mcp.state()["port"]; toIntMust(t, got) != 443 {
		t.Fatalf("port after compensation = %v, want the before-state 443", got)
	}
}

func TestRollbackVerificationFailureIsNeverReportedAsSuccess(t *testing.T) {
	env := newTestEnv(t)
	env.seedProbedInbound(1, 443)
	applied := env.prepareAndExecute(env.rotatePortPlan(1, 2087))

	// The restore request is accepted but the read-back shows a different state.
	env.mcp.updateHook = func(args map[string]any) (map[string]any, error) {
		broken := deepCopyMap(args)
		broken["port"] = 1234
		return broken, nil
	}
	op, err := env.engine.Rollback(context.Background(), applied.OperationID, "op")
	if err == nil {
		t.Fatal("a failed rollback verification must be an error")
	}
	if op.State == StateRolledBack {
		t.Fatalf("rollback success must never be reported: state=%q", op.State)
	}
	if op.State != StateManualInterventionNeeded {
		t.Fatalf("state = %q, want manual_intervention_required", op.State)
	}
	if !IsBlocking(op.State) {
		t.Fatal("a failed rollback must block further mutations")
	}
}

func TestRollbackRefusesToOverwriteNewerConflictingConfiguration(t *testing.T) {
	env := newTestEnv(t)
	env.seedProbedInbound(1, 443)
	applied := env.prepareAndExecute(env.rotatePortPlan(1, 2087))

	// Another administrator changes a protected field after our apply.
	conflicting := validInbound(1, 2087, true)
	conflicting["remark"] = "changed by another administrator"
	env.mcp.setCurrent(conflicting)

	op, err := env.engine.Rollback(context.Background(), applied.OperationID, "op")
	if err == nil {
		t.Fatal("rollback must refuse to overwrite unrelated changes")
	}
	if op == nil {
		t.Fatalf("rollback must return the operation it refused: %v", err)
	}
	if op.State != StateConflictDetected {
		t.Fatalf("state = %q, want conflict_detected (err=%v)", op.State, err)
	}
	if env.mcp.updateCount() != 1 {
		t.Fatalf("no restore request may be sent: updates = %d", env.mcp.updateCount())
	}
	if got := env.mcp.state()["remark"]; got != "changed by another administrator" {
		t.Fatalf("the conflicting change must be preserved, got %v", got)
	}
}

func TestRollbackWhilePausedRemainsAvailable(t *testing.T) {
	env := newTestEnv(t)
	env.seedProbedInbound(1, 443)
	applied := env.prepareAndExecute(env.rotatePortPlan(1, 2087))

	if err := env.engine.Pause(context.Background(), "op"); err != nil {
		t.Fatal(err)
	}
	op, err := env.engine.Rollback(context.Background(), applied.OperationID, "op")
	if err != nil {
		t.Fatalf("safe rollback must remain available while paused: %v", err)
	}
	if op.State != StateRolledBack {
		t.Fatalf("state = %q", op.State)
	}
}

func TestRollbackAgainstAlreadyRestoredStateIsVerifiedNoOp(t *testing.T) {
	env := newTestEnv(t)
	env.seedProbedInbound(1, 443)
	applied := env.prepareAndExecute(env.rotatePortPlan(1, 2087))

	// Someone already restored the before-state.
	env.mcp.setCurrent(validInbound(1, 443, true))
	updatesBefore := env.mcp.updateCount()

	op, err := env.engine.Rollback(context.Background(), applied.OperationID, "op")
	if err != nil {
		t.Fatalf("Rollback: %v", err)
	}
	if op.State != StateRolledBack {
		t.Fatalf("state = %q", op.State)
	}
	if env.mcp.updateCount() != updatesBefore {
		t.Fatal("no restore request is needed when the before-state is already live")
	}
}

func TestRollbackWithRemoteTimeoutQuarantinesOperation(t *testing.T) {
	env := newTestEnv(t)
	env.seedProbedInbound(1, 443)
	applied := env.prepareAndExecute(env.rotatePortPlan(1, 2087))

	env.mcp.failUpdates = 1
	op, err := env.engine.Rollback(context.Background(), applied.OperationID, "op")
	if err == nil {
		t.Fatal("a rollback transport failure must not be reported as success")
	}
	if op.State == StateRolledBack {
		t.Fatalf("state = %q", op.State)
	}
	if op.State != StateManualInterventionNeeded {
		t.Fatalf("state = %q, want manual_intervention_required", op.State)
	}
}

func TestRollbackRejectsUnknownReference(t *testing.T) {
	env := newTestEnv(t)
	if _, err := env.engine.Rollback(context.Background(), "op-does-not-exist", "op"); err == nil {
		t.Fatal("an unknown operation must be rejected")
	}
	if _, err := env.engine.Rollback(context.Background(), "not-a-number", "op"); err == nil {
		t.Fatal("an invalid reference must be rejected")
	}
}

func TestRollbackAcceptsNumericLogIDForBackwardCompatibility(t *testing.T) {
	env := newTestEnv(t)
	env.seedProbedInbound(1, 443)
	applied := env.prepareAndExecute(env.rotatePortPlan(1, 2087))
	op, err := env.engine.Rollback(context.Background(), itoa(applied.ID), "op")
	if err != nil {
		t.Fatalf("numeric log IDs must remain supported: %v", err)
	}
	if op.State != StateRolledBack {
		t.Fatalf("state = %q", op.State)
	}
}

func TestClassifyRemoteState(t *testing.T) {
	before := mustSnapshot(t, validInbound(1, 443, true))
	m := Mutation{Action: ActionRotatePort, Port: intPtr(2087)}
	expected, _ := m.Apply(before)

	if got := ClassifyRemoteState(before, expected, mustSnapshot(t, validInbound(1, 443, true))); got != RemoteOriginalPresent {
		t.Fatalf("unchanged state = %q", got)
	}
	if got := ClassifyRemoteState(before, expected, mustSnapshot(t, expected)); got != RemoteIntendedPresent {
		t.Fatalf("intended state = %q", got)
	}
	partial := deepCopyMap(expected)
	partial["port"] = 9999
	if got := ClassifyRemoteState(before, expected, mustSnapshot(t, partial)); got != RemotePartial {
		t.Fatalf("partial state = %q", got)
	}
	conflicting := deepCopyMap(expected)
	conflicting["remark"] = "someone else"
	if got := ClassifyRemoteState(before, expected, mustSnapshot(t, conflicting)); got != RemoteConflicting {
		t.Fatalf("conflicting state = %q", got)
	}
	if got := ClassifyRemoteState(before, expected, nil); got != RemoteUndetermined {
		t.Fatalf("nil observation = %q", got)
	}
	if got := ClassifyRemoteState(nil, expected, mustSnapshot(t, expected)); got != RemoteUndetermined {
		t.Fatalf("nil before = %q", got)
	}
}

func TestClearBlockRejectsNonBlockingOperation(t *testing.T) {
	env := newTestEnv(t)
	env.seedProbedInbound(1, 443)
	applied := env.prepareAndExecute(env.rotatePortPlan(1, 2087))
	if _, err := env.engine.ClearBlock(context.Background(), applied.OperationID, "op"); err == nil {
		t.Fatal("a non-blocking operation must not be clearable")
	}
}

func TestClearBlockRequiresExplicitOperatorAction(t *testing.T) {
	env := newTestEnv(t)
	env.seedProbedInbound(1, 443)
	op, err := env.engine.Prepare(context.Background(), env.rotatePortPlan(1, 2087), "op")
	if err != nil {
		t.Fatal(err)
	}
	drifted := validInbound(1, 443, true)
	drifted["remark"] = "changed"
	env.mcp.setCurrent(drifted)
	if _, err := env.engine.Execute(context.Background(), op.OperationID, "op"); err == nil {
		t.Fatal("drift must abort")
	}
	blocked, err := env.store.OperationByID(op.OperationID)
	if err != nil {
		t.Fatal(err)
	}
	if !IsBlocking(blocked.State) {
		t.Fatalf("state = %q", blocked.State)
	}
	cleared, err := env.engine.ClearBlock(context.Background(), op.OperationID, "admin")
	if err != nil {
		t.Fatalf("ClearBlock: %v", err)
	}
	if IsBlocking(cleared.State) {
		t.Fatalf("state = %q must no longer block", cleared.State)
	}
	transitions, err := env.store.Transitions(op.OperationID)
	if err != nil {
		t.Fatal(err)
	}
	last := transitions[len(transitions)-1]
	if last.Reason != "block_cleared_by_operator" || !strings.Contains(last.Detail, "admin") {
		t.Fatalf("clearing must be recorded with the actor: %+v", last)
	}
}

func TestLegacyIncompleteSnapshotCannotRollback(t *testing.T) {
	env := newTestEnv(t)
	legacy := storage.Operation{
		OperationID: "op-legacy-2", CreatedAt: env.clock.Now(), UpdatedAt: env.clock.Now(),
		NodeID: "master", InboundID: 1, Action: ActionRotatePort, State: StateApplied,
		BeforeJSON: `{"id":1,"port":443,"protocol":"vless","enable":true}`,
	}
	if _, err := env.store.InsertOperation(legacy); err != nil {
		t.Fatal(err)
	}
	if _, err := env.engine.Rollback(context.Background(), "op-legacy-2", "op"); err == nil {
		t.Fatal("a legacy record must never authorize a rollback")
	}
	if env.mcp.updateCount() != 0 {
		t.Fatal("no update may be sent for a legacy record")
	}
}

func itoa(id int64) string {
	return strings.TrimSpace(strings.Replace(strings.Repeat("", 0)+formatInt(id), "\n", "", -1))
}

func formatInt(id int64) string {
	if id == 0 {
		return "0"
	}
	neg := id < 0
	if neg {
		id = -id
	}
	var buf [24]byte
	i := len(buf)
	for id > 0 {
		i--
		buf[i] = byte('0' + id%10)
		id /= 10
	}
	if neg {
		i--
		buf[i] = '-'
	}
	return string(buf[i:])
}
