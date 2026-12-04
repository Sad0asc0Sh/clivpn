package remediate

import (
	"context"
	"encoding/json"
	"path/filepath"
	"testing"
	"time"

	"clivpn/internal/storage"
)

// restartEngine builds an engine that shares the durable store and the fake
// panel but owns fresh in-process state, as a restarted daemon would.
func (env *testEnv) restartEngine() *Engine {
	keyPath := filepath.Join(env.dir, "snapshot.key")
	return NewWithOptions(env.store, env.mcp, testConfig(keyPath), Options{
		Now:             env.clock.Now,
		SnapshotKeyPath: keyPath,
	})
}

// crashWhileApplying simulates a process that died immediately after persisting
// the durable `applying` state. The external request may or may not have
// reached the panel, and no lease or in-memory state survives.
func (env *testEnv) crashWhileApplying(operationID string) {
	env.t.Helper()
	stored, err := env.store.OperationByID(operationID)
	if err != nil {
		env.t.Fatal(err)
	}
	stored.State = StateApplying
	stored.AttemptCount++
	stored.UpdatedAt = env.clock.Now()
	if err := env.store.UpdateOperation(stored); err != nil {
		env.t.Fatal(err)
	}
}

// leaveOrphanedLease simulates a crashed writer that never released the lease it
// held for one operation.
func (env *testEnv) leaveOrphanedLease(operationID string, nodeID string, inboundID int, expired bool) {
	env.t.Helper()
	now := env.clock.Now()
	expires := now.Add(5 * time.Minute)
	if expired {
		expires = now.Add(-time.Minute)
	}
	if _, err := env.store.AcquireLock(storage.Lock{
		NodeID: nodeID, InboundID: inboundID, OwnerID: "dead-process",
		OperationID: operationID, LeaseToken: "orphan-token",
		AcquiredAt: now.Add(-time.Hour), ExpiresAt: expires, HeartbeatAt: now.Add(-time.Hour),
	}, now); err != nil {
		env.t.Fatal(err)
	}
}

func TestCrashBeforeTheRequestReachedThePanelIsReconciledAsNeverApplied(t *testing.T) {
	env := newTestEnv(t)
	env.seedProbedInbound(1, 443)
	op, err := env.engine.Prepare(context.Background(), env.rotatePortPlan(1, 2087), "op")
	if err != nil {
		t.Fatal(err)
	}
	env.crashWhileApplying(op.OperationID)

	reconciled, err := env.restartEngine().Reconcile(context.Background())
	if err != nil {
		t.Fatalf("Reconcile: %v", err)
	}
	if len(reconciled) != 1 {
		t.Fatalf("reconciled = %d, want 1", len(reconciled))
	}
	if reconciled[0].State != StateAborted {
		t.Fatalf("state = %q, want aborted", reconciled[0].State)
	}
	if reconciled[0].ErrorCode != CodeNoRemoteChange {
		t.Fatalf("error code = %q, want %q", reconciled[0].ErrorCode, CodeNoRemoteChange)
	}
	if env.mcp.updateCount() != 0 {
		t.Fatal("reconciliation must never replay an unresolved mutation")
	}
	if got := toIntMust(t, env.mcp.state()["port"]); got != 443 {
		t.Fatalf("port = %d, want the untouched before-state 443", got)
	}
}

func TestCrashAfterTheRemoteWriteLandedIsReconciledAsApplied(t *testing.T) {
	env := newTestEnv(t)
	env.seedProbedInbound(1, 443)
	op, err := env.engine.Prepare(context.Background(), env.rotatePortPlan(1, 2087), "op")
	if err != nil {
		t.Fatal(err)
	}
	// The request reached the panel before the process died.
	env.mcp.setCurrent(validInbound(1, 2087, true))
	env.crashWhileApplying(op.OperationID)

	reconciled, err := env.restartEngine().Reconcile(context.Background())
	if err != nil {
		t.Fatalf("Reconcile: %v", err)
	}
	if len(reconciled) != 1 {
		t.Fatalf("reconciled = %d, want 1", len(reconciled))
	}
	if reconciled[0].State != StateApplied {
		t.Fatalf("state = %q, want applied", reconciled[0].State)
	}
	if reconciled[0].VerifiedAt.IsZero() {
		t.Fatal("a reconciled apply must record its verification time")
	}
	if reconciled[0].ObservedRevision == "" {
		t.Fatal("a reconciled apply must record the observed revision")
	}
	if env.mcp.updateCount() != 0 {
		t.Fatal("reconciliation must never replay a mutation that already landed")
	}
}

func TestCrashWithAmbiguousThirdValueIsQuarantined(t *testing.T) {
	env := newTestEnv(t)
	env.seedProbedInbound(1, 443)
	op, err := env.engine.Prepare(context.Background(), env.rotatePortPlan(1, 2087), "op")
	if err != nil {
		t.Fatal(err)
	}
	// The panel stored a third port (9999) that matches neither 443 nor 2087.
	env.mcp.setCurrent(validInbound(1, 9999, true))
	env.crashWhileApplying(op.OperationID)

	reconciled, err := env.restartEngine().Reconcile(context.Background())
	if err != nil {
		t.Fatalf("Reconcile: %v", err)
	}
	if len(reconciled) != 1 {
		t.Fatalf("reconciled = %d, want 1", len(reconciled))
	}
	if reconciled[0].State != StateManualInterventionNeeded {
		t.Fatalf("state = %q, want manual_intervention_required", reconciled[0].State)
	}
	if reconciled[0].ErrorCode != CodeAmbiguousOwnership {
		t.Fatalf("error code = %q, want %q", reconciled[0].ErrorCode, CodeAmbiguousOwnership)
	}
	if got := toIntMust(t, env.mcp.state()["port"]); got != 9999 {
		t.Fatalf("port = %d, want untouched 9999", got)
	}
	if env.mcp.updateCount() != 0 {
		t.Fatalf("no automatic overwrite may be sent for ambiguous ownership: updates = %d", env.mcp.updateCount())
	}
}

func TestCrashWithGenuinePartialMutationIsAutomaticallyCompensated(t *testing.T) {
	env := newTestEnv(t)
	env.seedProbedInbound(1, 443)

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
		OperationID: "op-crash-partial", CreatedAt: now, UpdatedAt: now,
		NodeID: "master", InboundID: 1, Action: ActionRotatePort, Actor: "op",
		State: StateApplying, BeforeJSON: beforeEnv, AfterJSON: afterEnv,
		BeforeSHA256: before.Hash, AfterSHA256: SHA256Hex(mustCanonical(afterRaw)),
		BeforeRevision: before.Revision, SnapshotSchemaVersion: storage.SnapshotSchemaVersion,
		SnapshotKeyID: ring.KeyID(), AttemptCount: 1,
	}
	if _, err := env.store.InsertOperation(op); err != nil {
		t.Fatal(err)
	}
	// Only port=2087 landed (intended); enable stayed true (before).
	env.mcp.setCurrent(validInbound(1, 2087, true))

	reconciled, err := env.restartEngine().Reconcile(context.Background())
	if err != nil {
		t.Fatalf("Reconcile: %v", err)
	}
	if len(reconciled) != 1 {
		t.Fatalf("reconciled = %d, want 1", len(reconciled))
	}
	if reconciled[0].State != StateRolledBack {
		t.Fatalf("state = %q, want rolled_back", reconciled[0].State)
	}
	if reconciled[0].RestoredRevision == "" {
		t.Fatal("compensation must record the restored revision")
	}
	if reconciled[0].RollbackVerifiedAt.IsZero() {
		t.Fatal("compensation must record its verification time")
	}
	if got := toIntMust(t, env.mcp.state()["port"]); got != 443 {
		t.Fatalf("port = %d, want the restored before-state 443", got)
	}
	if env.mcp.updateCount() != 1 {
		t.Fatalf("only the compensating restore may be sent: updates = %d", env.mcp.updateCount())
	}
}

func TestCrashWithConflictingExternalChangeIsNotAutomaticallyRestored(t *testing.T) {
	env := newTestEnv(t)
	env.seedProbedInbound(1, 443)
	op, err := env.engine.Prepare(context.Background(), env.rotatePortPlan(1, 2087), "op")
	if err != nil {
		t.Fatal(err)
	}
	conflicting := validInbound(1, 2087, true)
	conflicting["remark"] = "changed by another administrator"
	env.mcp.setCurrent(conflicting)
	env.crashWhileApplying(op.OperationID)

	reconciled, err := env.restartEngine().Reconcile(context.Background())
	if err != nil {
		t.Fatalf("a pass over several operations must not fail as a whole: %v", err)
	}
	if len(reconciled) != 1 {
		t.Fatalf("reconciled = %d, want 1", len(reconciled))
	}
	if reconciled[0].State != StateConflictDetected {
		t.Fatalf("state = %q, want conflict_detected", reconciled[0].State)
	}
	if reconciled[0].ErrorCode != CodeDriftDetected {
		t.Fatalf("error code = %q, want %q", reconciled[0].ErrorCode, CodeDriftDetected)
	}
	if !IsBlocking(reconciled[0].State) {
		t.Fatal("a conflicting change must block further mutations")
	}
	if env.mcp.updateCount() != 0 {
		t.Fatal("no automatic restore may overwrite another administrator's change")
	}
	if got := env.mcp.state()["remark"]; got != "changed by another administrator" {
		t.Fatalf("the conflicting change must be preserved, got %v", got)
	}
}

func TestReconcileOperationReportsAConflictAsAnError(t *testing.T) {
	env := newTestEnv(t)
	env.seedProbedInbound(1, 443)
	op, err := env.engine.Prepare(context.Background(), env.rotatePortPlan(1, 2087), "op")
	if err != nil {
		t.Fatal(err)
	}
	conflicting := validInbound(1, 2087, true)
	conflicting["remark"] = "changed by another administrator"
	env.mcp.setCurrent(conflicting)
	env.crashWhileApplying(op.OperationID)

	stored, err := env.store.OperationByID(op.OperationID)
	if err != nil {
		t.Fatal(err)
	}
	resolved, err := env.restartEngine().ReconcileOperation(context.Background(), &stored, "reconcile")
	if err == nil {
		t.Fatal("resolving a single operation must report the conflict as an error")
	}
	if resolved.State != StateConflictDetected {
		t.Fatalf("state = %q, want conflict_detected", resolved.State)
	}
	if env.mcp.updateCount() != 0 {
		t.Fatal("no automatic restore may overwrite another administrator's change")
	}
}

func TestReconcileQuarantinesWhenTheRemoteStateCannotBeEstablished(t *testing.T) {
	env := newTestEnv(t)
	env.seedProbedInbound(1, 443)
	op, err := env.engine.Prepare(context.Background(), env.rotatePortPlan(1, 2087), "op")
	if err != nil {
		t.Fatal(err)
	}
	env.crashWhileApplying(op.OperationID)
	env.mcp.getErr = context.DeadlineExceeded

	reconciled, err := env.restartEngine().Reconcile(context.Background())
	if err != nil {
		t.Fatalf("Reconcile must not fail as a whole: %v", err)
	}
	if len(reconciled) != 1 {
		t.Fatalf("reconciled = %d, want 1", len(reconciled))
	}
	quarantined := reconciled[0]
	if quarantined.State != StateManualInterventionNeeded {
		t.Fatalf("state = %q, want manual_intervention_required", quarantined.State)
	}
	if quarantined.ErrorCode != CodeSnapshotUnavailable {
		t.Fatalf("error code = %q, want %q", quarantined.ErrorCode, CodeSnapshotUnavailable)
	}
	if env.mcp.updateCount() != 0 {
		t.Fatal("an unknown remote state must never authorize a mutation")
	}

	// Every piece of evidence must survive for the operator.
	if quarantined.OperationID != op.OperationID ||
		quarantined.BeforeJSON != op.BeforeJSON ||
		quarantined.AfterJSON != op.AfterJSON ||
		quarantined.BeforeSHA256 != op.BeforeSHA256 ||
		quarantined.BeforeRevision != op.BeforeRevision ||
		quarantined.SnapshotSchemaVersion != storage.SnapshotSchemaVersion {
		t.Fatalf("quarantine must preserve all evidence: %+v", quarantined)
	}

	// The inbound stays blocked until an operator reconciles it.
	env.mcp.getErr = nil
	if _, err := env.engine.Prepare(context.Background(), env.rotatePortPlan(1, 2087), "op"); err == nil {
		t.Fatal("a quarantined inbound must block new mutations")
	}
	if env.mcp.updateCount() != 0 {
		t.Fatal("no mutation may be sent for a quarantined inbound")
	}
}

func TestReconcileQuarantinesAnOperationWithoutARestorableSnapshot(t *testing.T) {
	env := newTestEnv(t)
	now := env.clock.Now()
	legacy := storage.Operation{
		OperationID: "op-legacy-crash", CreatedAt: now, UpdatedAt: now,
		NodeID: "master", InboundID: 1, Action: ActionRotatePort, State: StateApplying,
		BeforeJSON: `{"id":1,"port":443,"protocol":"vless","enable":true}`,
	}
	if _, err := env.store.InsertOperation(legacy); err != nil {
		t.Fatal(err)
	}

	reconciled, err := env.restartEngine().Reconcile(context.Background())
	if err != nil {
		t.Fatalf("Reconcile: %v", err)
	}
	if len(reconciled) != 1 {
		t.Fatalf("reconciled = %d, want 1", len(reconciled))
	}
	if reconciled[0].State != StateManualInterventionNeeded {
		t.Fatalf("state = %q, want manual_intervention_required", reconciled[0].State)
	}
	if reconciled[0].ErrorCode != CodeRollbackIneligible {
		t.Fatalf("error code = %q, want %q", reconciled[0].ErrorCode, CodeRollbackIneligible)
	}
	if env.mcp.updateCount() != 0 {
		t.Fatal("an ineligible snapshot must never authorize a mutation")
	}
}

func TestReconcileClosesAnExpiredPreparationWithoutMutating(t *testing.T) {
	env := newTestEnv(t)
	env.seedProbedInbound(1, 443)
	if _, err := env.engine.Prepare(context.Background(), env.rotatePortPlan(1, 2087), "op"); err != nil {
		t.Fatal(err)
	}
	env.clock.Advance(2 * time.Hour)

	reconciled, err := env.restartEngine().Reconcile(context.Background())
	if err != nil {
		t.Fatalf("Reconcile: %v", err)
	}
	if len(reconciled) != 1 {
		t.Fatalf("reconciled = %d, want 1", len(reconciled))
	}
	if reconciled[0].State != StateAborted {
		t.Fatalf("state = %q, want aborted", reconciled[0].State)
	}
	if reconciled[0].ErrorCode != CodeNeverExecuted {
		t.Fatalf("error code = %q, want %q", reconciled[0].ErrorCode, CodeNeverExecuted)
	}
	if env.mcp.updateCount() != 0 {
		t.Fatal("an expired preparation must never be executed by reconciliation")
	}
}

func TestReconcileLeavesAnUnexpiredPreparationUntouched(t *testing.T) {
	env := newTestEnv(t)
	env.seedProbedInbound(1, 443)
	op, err := env.engine.Prepare(context.Background(), env.rotatePortPlan(1, 2087), "op")
	if err != nil {
		t.Fatal(err)
	}
	getsBefore := env.mcp.getCount()

	reconciled, err := env.restartEngine().Reconcile(context.Background())
	if err != nil {
		t.Fatalf("Reconcile: %v", err)
	}
	if len(reconciled) != 0 {
		t.Fatalf("an unexpired preparation must not be reconciled: %+v", reconciled)
	}
	stored, err := env.store.OperationByID(op.OperationID)
	if err != nil {
		t.Fatal(err)
	}
	if stored.State != StatePrepared {
		t.Fatalf("state = %q, want prepared", stored.State)
	}
	if env.mcp.getCount() != getsBefore {
		t.Fatal("a prepared operation has never transmitted a request and needs no remote inspection")
	}
}

func TestReconcileContinuesAfterOneOperationCannotBeResolved(t *testing.T) {
	env := newTestEnv(t)
	env.seedProbedInbound(1, 443)
	env.seedProbedInbound(2, 8443)

	states := map[int]map[string]any{
		1: validInbound(1, 443, true),
		2: validInbound(2, 8443, true),
	}
	// The second inbound's remote state becomes unreachable, so its operation
	// must be quarantined without stopping the pass.
	unreachable := false
	env.mcp.getHook = func(m *fakeMCP, args map[string]any) (string, error) {
		id := toIntMust(t, args["id"])
		if id == 2 && unreachable {
			return "", context.DeadlineExceeded
		}
		raw, err := json.Marshal(states[id])
		return string(raw), err
	}

	first, err := env.engine.Prepare(context.Background(), env.rotatePortPlan(1, 2087), "op")
	if err != nil {
		t.Fatal(err)
	}
	second, err := env.engine.Prepare(context.Background(), env.rotatePortPlan(2, 2096), "op")
	if err != nil {
		t.Fatal(err)
	}
	// The first operation's request landed before the process died.
	states[1] = validInbound(1, 2087, true)
	unreachable = true
	env.crashWhileApplying(first.OperationID)
	env.crashWhileApplying(second.OperationID)

	reconciled, err := env.restartEngine().Reconcile(context.Background())
	if err != nil {
		t.Fatalf("Reconcile: %v", err)
	}
	if len(reconciled) != 2 {
		t.Fatalf("reconciled = %d, want 2", len(reconciled))
	}
	byID := map[string]storage.Operation{}
	for _, op := range reconciled {
		byID[op.OperationID] = op
	}
	if got := byID[first.OperationID].State; got != StateApplied {
		t.Fatalf("first operation state = %q, want applied", got)
	}
	if got := byID[second.OperationID].State; got != StateManualInterventionNeeded {
		t.Fatalf("second operation state = %q, want manual_intervention_required", got)
	}
}

func TestReconcileTakesOverTheExpiredLeaseOfTheOperationItResolves(t *testing.T) {
	env := newTestEnv(t)
	env.seedProbedInbound(1, 443)
	op, err := env.engine.Prepare(context.Background(), env.rotatePortPlan(1, 2087), "op")
	if err != nil {
		t.Fatal(err)
	}
	env.mcp.setCurrent(validInbound(1, 2087, true))
	env.crashWhileApplying(op.OperationID)
	env.leaveOrphanedLease(op.OperationID, "master", 1, true)

	reconciled, err := env.restartEngine().Reconcile(context.Background())
	if err != nil {
		t.Fatalf("Reconcile: %v", err)
	}
	if len(reconciled) != 1 {
		t.Fatalf("reconciled = %d, want 1", len(reconciled))
	}
	if reconciled[0].State != StateApplied {
		t.Fatalf("state = %q, want applied: an orphaned lease of the operation being "+
			"reconciled must not deadlock recovery (error=%q %q)",
			reconciled[0].State, reconciled[0].ErrorCode, reconciled[0].ErrorDetail)
	}
}

func TestReconcileRespectsTheLiveLeaseOfAnotherOperation(t *testing.T) {
	env := newTestEnv(t)
	env.seedProbedInbound(1, 443)
	crashed, err := env.engine.Prepare(context.Background(), env.rotatePortPlan(1, 2087), "op")
	if err != nil {
		t.Fatal(err)
	}
	env.crashWhileApplying(crashed.OperationID)

	// A different, still-live writer holds the lease on the same inbound.
	env.leaveOrphanedLease("op-live", "master", 1, false)

	reconciled, err := env.restartEngine().Reconcile(context.Background())
	if err != nil {
		t.Fatalf("Reconcile: %v", err)
	}
	if len(reconciled) != 1 {
		t.Fatalf("reconciled = %d, want 1", len(reconciled))
	}
	if reconciled[0].State != StateApplying {
		t.Fatalf("state = %q, want unchanged %q while another live writer holds the lease", reconciled[0].State, StateApplying)
	}
	if env.mcp.updateCount() != 0 {
		t.Fatal("a live lease of another writer must never be bypassed")
	}
	if _, ok, err := env.store.LockByInbound("master", 1); err != nil || !ok {
		t.Fatalf("the live lease must be preserved: ok=%v err=%v", ok, err)
	}
	stored, err := env.store.OperationByID(crashed.OperationID)
	if err != nil || stored.State != StateApplying {
		t.Fatalf("persisted state must stay %q without holding the lock: %+v err=%v", StateApplying, stored, err)
	}
}

func TestReconcileReleasesTheLeaseOfATerminalOperation(t *testing.T) {
	env := newTestEnv(t)
	env.seedProbedInbound(1, 443)
	applied := env.prepareAndExecute(env.rotatePortPlan(1, 2087))
	env.leaveOrphanedLease(applied.OperationID, "master", 1, false)

	if _, err := env.restartEngine().Reconcile(context.Background()); err != nil {
		t.Fatalf("Reconcile: %v", err)
	}
	if _, ok, err := env.store.LockByInbound("master", 1); err != nil || ok {
		t.Fatalf("the lease of an operation that can no longer mutate must be released: ok=%v err=%v", ok, err)
	}
}

func TestReconcileKeepsTheLiveLeaseOfAPreparation(t *testing.T) {
	env := newTestEnv(t)
	// A preparation lease has no operation row. It must never be released while
	// it is still live, or a concurrent preparation could be authorized.
	env.leaveOrphanedLease("prepare", "master", 1, false)

	if _, err := env.restartEngine().Reconcile(context.Background()); err != nil {
		t.Fatalf("Reconcile: %v", err)
	}
	if _, ok, err := env.store.LockByInbound("master", 1); err != nil || !ok {
		t.Fatalf("a live preparation lease must be preserved: ok=%v err=%v", ok, err)
	}
}

func TestReconcileReleasesAnExpiredLeaseWhoseOperationNoLongerExists(t *testing.T) {
	env := newTestEnv(t)
	env.leaveOrphanedLease("op-vanished", "master", 7, true)

	if _, err := env.restartEngine().Reconcile(context.Background()); err != nil {
		t.Fatalf("Reconcile: %v", err)
	}
	locks, err := env.store.Locks()
	if err != nil {
		t.Fatal(err)
	}
	if len(locks) != 0 {
		t.Fatalf("an expired lease with no operation must be released: %+v", locks)
	}
}

func TestExecuteOfAnInterruptedOperationReconcilesInsteadOfRetrying(t *testing.T) {
	env := newTestEnv(t)
	env.seedProbedInbound(1, 443)
	op, err := env.engine.Prepare(context.Background(), env.rotatePortPlan(1, 2087), "op")
	if err != nil {
		t.Fatal(err)
	}
	env.crashWhileApplying(op.OperationID)

	result, err := env.restartEngine().Execute(context.Background(), op.OperationID, "op")
	if err != nil {
		t.Fatalf("Execute must reconcile an interrupted operation: %v", err)
	}
	if result.State != StateAborted {
		t.Fatalf("state = %q, want aborted", result.State)
	}
	if env.mcp.updateCount() != 0 {
		t.Fatal("an interrupted operation must never be blindly retried")
	}
}

func TestReconcileRecordsEveryTransitionInTheAppendOnlyLedger(t *testing.T) {
	env := newTestEnv(t)
	env.seedProbedInbound(1, 443)
	op, err := env.engine.Prepare(context.Background(), env.rotatePortPlan(1, 2087), "op")
	if err != nil {
		t.Fatal(err)
	}
	env.mcp.setCurrent(validInbound(1, 2087, true))
	env.crashWhileApplying(op.OperationID)

	if _, err := env.restartEngine().Reconcile(context.Background()); err != nil {
		t.Fatalf("Reconcile: %v", err)
	}
	transitions, err := env.store.Transitions(op.OperationID)
	if err != nil {
		t.Fatal(err)
	}
	if len(transitions) < 3 {
		t.Fatalf("transitions = %+v, want prepared, reconciling and applied", transitions)
	}
	if transitions[0].To != StatePrepared {
		t.Fatalf("first transition = %q, want prepared", transitions[0].To)
	}
	last := transitions[len(transitions)-1]
	if last.From != StateReconciling || last.To != StateApplied {
		t.Fatalf("last transition = %q -> %q, want reconciling -> applied", last.From, last.To)
	}
	for i := 1; i < len(transitions); i++ {
		if transitions[i].ID <= transitions[i-1].ID {
			t.Fatalf("the ledger must be append-only and ordered: %+v", transitions)
		}
	}
}

func TestExecuteAbortsWhenTheLeaseIsLostBeforeTheExternalWrite(t *testing.T) {
	env := newTestEnv(t)
	env.seedProbedInbound(1, 443)
	op, err := env.engine.Prepare(context.Background(), env.rotatePortPlan(1, 2087), "op")
	if err != nil {
		t.Fatal(err)
	}

	// The lease disappears while the operation is between its drift check and
	// the external request, as happens when a renewal is interrupted or another
	// process releases the orphaned lease during recovery.
	released := false
	env.mcp.getHook = func(m *fakeMCP, args map[string]any) (string, error) {
		if !released {
			released = true
			if _, err := env.store.ReleaseLocksByOperation(op.OperationID); err != nil {
				return "", err
			}
		}
		raw, err := json.Marshal(m.current)
		return string(raw), err
	}

	result, err := env.engine.Execute(context.Background(), op.OperationID, "op")
	if err == nil {
		t.Fatal("a lost lease must abort the operation")
	}
	if result.State == StateApplied || result.State == StateApplying {
		t.Fatalf("state = %q, want no durable applying state", result.State)
	}
	if env.mcp.updateCount() != 0 {
		t.Fatal("no mutation may be transmitted without the lease")
	}
	if got := toIntMust(t, env.mcp.state()["port"]); got != 443 {
		t.Fatalf("port = %d, want the untouched before-state 443", got)
	}
}

func TestReconcileIsIdempotent(t *testing.T) {
	env := newTestEnv(t)
	env.seedProbedInbound(1, 443)
	op, err := env.engine.Prepare(context.Background(), env.rotatePortPlan(1, 2087), "op")
	if err != nil {
		t.Fatal(err)
	}
	env.mcp.setCurrent(validInbound(1, 2087, true))
	env.crashWhileApplying(op.OperationID)

	engine := env.restartEngine()
	if _, err := engine.Reconcile(context.Background()); err != nil {
		t.Fatalf("first Reconcile: %v", err)
	}
	updatesAfterFirst := env.mcp.updateCount()
	second, err := engine.Reconcile(context.Background())
	if err != nil {
		t.Fatalf("second Reconcile: %v", err)
	}
	if len(second) != 0 {
		t.Fatalf("a resolved operation must not be reconciled again: %+v", second)
	}
	if env.mcp.updateCount() != updatesAfterFirst {
		t.Fatal("a second reconciliation pass must not mutate anything")
	}
	stored, err := env.store.OperationByID(op.OperationID)
	if err != nil {
		t.Fatal(err)
	}
	if stored.State != StateApplied {
		t.Fatalf("state = %q, want applied", stored.State)
	}
}
