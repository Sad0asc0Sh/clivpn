package remediate

import (
	"context"
	"encoding/json"
	"strings"
	"sync"
	"testing"
	"time"

	"clivpn/internal/storage"
)

func TestPauseBlocksNewMutations(t *testing.T) {
	env := newTestEnv(t)
	env.seedProbedInbound(1, 443)
	op, err := env.engine.Prepare(context.Background(), env.rotatePortPlan(1, 2087), "op")
	if err != nil {
		t.Fatal(err)
	}
	if err := env.engine.Pause(context.Background(), "admin"); err != nil {
		t.Fatal(err)
	}

	if _, err := env.engine.Execute(context.Background(), op.OperationID, "op"); err == nil {
		t.Fatal("a paused engine must refuse a new mutation")
	}
	if env.mcp.updateCount() != 0 {
		t.Fatal("no mutation may be sent while remediation is paused")
	}
	stored, err := env.store.OperationByID(op.OperationID)
	if err != nil {
		t.Fatal(err)
	}
	if stored.State != StatePrepared {
		t.Fatalf("state = %q, want prepared: a refused mutation must not advance the state machine", stored.State)
	}
}

func TestPauseDoesNotBlockReadOnlyOperations(t *testing.T) {
	env := newTestEnv(t)
	env.seedProbedInbound(1, 443)
	if err := env.engine.Pause(context.Background(), "admin"); err != nil {
		t.Fatal(err)
	}

	plans, err := env.engine.Plan(context.Background())
	if err != nil {
		t.Fatalf("Plan must remain available while paused: %v", err)
	}
	if len(plans) == 0 {
		t.Fatal("Plan must still analyse the probed inbound")
	}
	if _, _, err := env.engine.Preview(context.Background(), env.rotatePortPlan(1, 2087)); err != nil {
		t.Fatalf("Preview must remain available while paused: %v", err)
	}
	if _, err := env.engine.Status(context.Background()); err != nil {
		t.Fatalf("Status must remain available while paused: %v", err)
	}
	if env.mcp.updateCount() != 0 {
		t.Fatal("read-only operations must never mutate")
	}
}

func TestPauseIsPersistentAcrossProcesses(t *testing.T) {
	env := newTestEnv(t)
	if err := env.engine.Pause(context.Background(), "admin"); err != nil {
		t.Fatal(err)
	}

	st, err := env.restartEngine().PauseState(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !st.Paused {
		t.Fatal("the kill-switch must survive a process restart")
	}
	if st.By != "admin" {
		t.Fatalf("paused by = %q, want admin", st.By)
	}
	if st.At.IsZero() {
		t.Fatal("the pause time must be recorded")
	}
}

func TestPauseDefaultsToNotPaused(t *testing.T) {
	env := newTestEnv(t)
	st, err := env.engine.PauseState(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if st.Paused {
		t.Fatal("remediation must not start paused")
	}
}

func TestPauseRecordsTheActorAndTime(t *testing.T) {
	env := newTestEnv(t)
	before := env.clock.Now()
	if err := env.engine.Pause(context.Background(), "operator-7"); err != nil {
		t.Fatal(err)
	}
	st, err := env.engine.PauseState(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if st.By != "operator-7" {
		t.Fatalf("paused by = %q", st.By)
	}
	if st.At.Before(before) || st.At.After(before.Add(time.Second)) {
		t.Fatalf("paused at = %s, want ~%s", st.At, before)
	}
}

func TestResumeAllowsMutationsAgain(t *testing.T) {
	env := newTestEnv(t)
	env.seedProbedInbound(1, 443)
	if err := env.engine.Pause(context.Background(), "admin"); err != nil {
		t.Fatal(err)
	}
	if err := env.engine.Resume(context.Background(), "admin"); err != nil {
		t.Fatal(err)
	}

	applied := env.prepareAndExecute(env.rotatePortPlan(1, 2087))
	if applied.State != StateApplied {
		t.Fatalf("state = %q, want applied after resume", applied.State)
	}
}

func TestResumeDoesNotEnableAutonomousOptimization(t *testing.T) {
	env := newTestEnv(t)
	if err := env.engine.Pause(context.Background(), "admin"); err != nil {
		t.Fatal(err)
	}
	if err := env.engine.Resume(context.Background(), "admin"); err != nil {
		t.Fatal(err)
	}
	st, err := env.engine.Status(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if st.AutoApply {
		t.Fatal("resuming must never enable autonomous optimization")
	}
	if st.Pause.Paused {
		t.Fatal("resume must clear the pause flag")
	}
}

func TestUnreadablePauseStateDeniesMutations(t *testing.T) {
	env := newTestEnv(t)
	env.seedProbedInbound(1, 443)
	op, err := env.engine.Prepare(context.Background(), env.rotatePortPlan(1, 2087), "op")
	if err != nil {
		t.Fatal(err)
	}
	// A pause flag that cannot be interpreted must fail closed.
	if err := env.store.SetSetting(SettingPaused, "not-a-boolean"); err != nil {
		t.Fatal(err)
	}

	if _, err := env.engine.Execute(context.Background(), op.OperationID, "op"); err == nil {
		t.Fatal("an unreadable pause state must deny new mutations")
	}
	if env.mcp.updateCount() != 0 {
		t.Fatal("no mutation may be sent when the kill-switch state is unknown")
	}
}

func TestPauseIsRecheckedImmediatelyBeforeTheExternalWrite(t *testing.T) {
	env := newTestEnv(t)
	env.seedProbedInbound(1, 443)
	op, err := env.engine.Prepare(context.Background(), env.rotatePortPlan(1, 2087), "op")
	if err != nil {
		t.Fatal(err)
	}

	// The operator pauses during the confirmation window, after the drift check
	// has already passed. The pause must still be honoured before the request
	// is transmitted.
	paused := false
	env.mcp.getHook = func(m *fakeMCP, args map[string]any) (string, error) {
		if !paused {
			paused = true
			if err := env.engine.Pause(context.Background(), "admin"); err != nil {
				return "", err
			}
		}
		raw, err := json.Marshal(m.current)
		return string(raw), err
	}

	result, err := env.engine.Execute(context.Background(), op.OperationID, "op")
	if err != nil {
		t.Fatalf("a pause before the write must be reconciled, not reported as a failure: %v", err)
	}
	if result.State != StateAborted {
		t.Fatalf("state = %q, want aborted", result.State)
	}
	if env.mcp.updateCount() != 0 {
		t.Fatal("a pause discovered immediately before the write must prevent the request")
	}
}

func TestReconciliationRemainsAvailableWhilePaused(t *testing.T) {
	env := newTestEnv(t)
	env.seedProbedInbound(1, 443)
	op, err := env.engine.Prepare(context.Background(), env.rotatePortPlan(1, 2087), "op")
	if err != nil {
		t.Fatal(err)
	}
	env.mcp.setCurrent(validInbound(1, 2087, true))
	env.crashWhileApplying(op.OperationID)

	if err := env.engine.Pause(context.Background(), "admin"); err != nil {
		t.Fatal(err)
	}
	reconciled, err := env.restartEngine().Reconcile(context.Background())
	if err != nil {
		t.Fatalf("Reconcile must remain available while paused: %v", err)
	}
	if len(reconciled) != 1 {
		t.Fatalf("reconciled = %d, want 1", len(reconciled))
	}
	if reconciled[0].State != StateApplied {
		t.Fatalf("state = %q, want applied", reconciled[0].State)
	}
}

func TestProtectiveRollbackRemainsAvailableWhilePaused(t *testing.T) {
	env := newTestEnv(t)
	env.seedProbedInbound(1, 443)
	// A genuine partial mutation triggers automatic compensation while paused.
	before := mustSnapshot(t, validInbound(1, 443, true))
	expectedAfter := deepCopyMap(before.Raw)
	expectedAfter["port"] = 2087
	expectedAfter["enable"] = false
	ring, err := env.engine.keyRing()
	if err != nil {
		t.Fatal(err)
	}
	beforeRaw, _ := json.Marshal(before.Raw)
	afterRaw, _ := json.Marshal(expectedAfter)
	beforeEnv, err := ring.Protect(beforeRaw)
	if err != nil {
		t.Fatal(err)
	}
	afterEnv, err := ring.Protect(afterRaw)
	if err != nil {
		t.Fatal(err)
	}
	now := env.clock.Now()
	op := storage.Operation{
		OperationID: "op-paused-partial", CreatedAt: now, UpdatedAt: now,
		NodeID: "master", InboundID: 1, Action: ActionRotatePort, Actor: "op",
		State: StateOutcomeUnknown, BeforeJSON: beforeEnv, AfterJSON: afterEnv,
		BeforeSHA256: before.Hash, AfterSHA256: SHA256Hex(mustCanonical(afterRaw)),
		BeforeRevision: before.Revision, SnapshotSchemaVersion: storage.SnapshotSchemaVersion,
		SnapshotKeyID: ring.KeyID(), AttemptCount: 1,
	}
	if _, err := env.store.InsertOperation(op); err != nil {
		t.Fatal(err)
	}
	env.mcp.setCurrent(validInbound(1, 2087, true))

	if err := env.engine.Pause(context.Background(), "admin"); err != nil {
		t.Fatal(err)
	}
	result, err := env.engine.ReconcileOperation(context.Background(), &op, "reconcile")
	if err != nil {
		t.Fatalf("protective compensation while paused failed: %v", err)
	}
	if result.State != StateRolledBack {
		t.Fatalf("state = %q, want rolled_back", result.State)
	}
	if got := toIntMust(t, env.mcp.state()["port"]); got != 443 {
		t.Fatalf("port = %d, want the restored before-state 443", got)
	}
}

func TestStatusReportsTheKillSwitchState(t *testing.T) {
	env := newTestEnv(t)
	if err := env.engine.Pause(context.Background(), "admin"); err != nil {
		t.Fatal(err)
	}
	st, err := env.engine.Status(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !st.Pause.Paused || st.Pause.By != "admin" {
		t.Fatalf("pause = %+v", st.Pause)
	}
	if st.AutoApply {
		t.Fatal("autonomous optimization must remain disabled in this milestone")
	}
	if st.SnapshotSchema != 1 {
		t.Fatalf("snapshot schema = %d", st.SnapshotSchema)
	}
}

func TestPauseRefusalNamesTheOperatorAndTheResumeCommand(t *testing.T) {
	env := newTestEnv(t)
	env.seedProbedInbound(1, 443)
	op, err := env.engine.Prepare(context.Background(), env.rotatePortPlan(1, 2087), "op")
	if err != nil {
		t.Fatal(err)
	}
	if err := env.engine.Pause(context.Background(), "admin"); err != nil {
		t.Fatal(err)
	}
	_, err = env.engine.Execute(context.Background(), op.OperationID, "op")
	if err == nil {
		t.Fatal("a paused engine must refuse a new mutation")
	}
	if !strings.Contains(err.Error(), CodePaused) {
		t.Fatalf("error = %v, want the %s reason code", err, CodePaused)
	}
	if !strings.Contains(err.Error(), "admin") {
		t.Fatalf("error = %v, want the pausing operator", err)
	}
	if !strings.Contains(err.Error(), "resume") {
		t.Fatalf("error = %v, want the resume command", err)
	}
}

func TestPauseBlocksEveryConcurrentExecute(t *testing.T) {
	env := newTestEnv(t)
	env.seedProbedInbound(1, 443)
	op, err := env.engine.Prepare(context.Background(), env.rotatePortPlan(1, 2087), "op")
	if err != nil {
		t.Fatal(err)
	}
	if err := env.engine.Pause(context.Background(), "admin"); err != nil {
		t.Fatal(err)
	}

	var wg sync.WaitGroup
	var mu sync.Mutex
	var attempted int
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := env.engine.Execute(context.Background(), op.OperationID, "op"); err == nil {
				mu.Lock()
				attempted++
				mu.Unlock()
			}
		}()
	}
	wg.Wait()

	if attempted != 0 {
		t.Fatalf("%d concurrent executes bypassed the kill-switch", attempted)
	}
	if env.mcp.updateCount() != 0 {
		t.Fatal("no mutation may be sent while remediation is paused")
	}
}
