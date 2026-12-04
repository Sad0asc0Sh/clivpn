package remediate

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"clivpn/internal/storage"
)

func TestRegressionClassifyThirdValueIsAmbiguousNotPartial(t *testing.T) {
	before := mustSnapshot(t, validInbound(1, 443, true))
	m := Mutation{Action: ActionRotatePort, Port: intPtr(2087)}
	expected, err := m.Apply(before)
	if err != nil {
		t.Fatal(err)
	}

	thirdPort := validInbound(1, 9999, true)
	got := ClassifyRemoteState(before, expected, mustSnapshot(t, thirdPort))
	if got == RemotePartial {
		t.Fatalf("unexpected third value port=9999 must never be classified as %q (ownership cannot be established)", got)
	}
	if got != RemoteAmbiguous {
		t.Fatalf("ClassifyRemoteState = %q, want %q", got, RemoteAmbiguous)
	}
}

func TestRegressionClassifyUnrelatedMutableFieldIsConflicting(t *testing.T) {
	t.Run("rotate_port_with_external_enable_change", func(t *testing.T) {
		before := mustSnapshot(t, validInbound(1, 443, true))
		m := Mutation{Action: ActionRotatePort, Port: intPtr(2087)}
		expected, err := m.Apply(before)
		if err != nil {
			t.Fatal(err)
		}

		external := validInbound(1, 2087, false)
		got := ClassifyRemoteState(before, expected, mustSnapshot(t, external))
		if got != RemoteConflicting {
			t.Fatalf("external enable change during ROTATE_PORT classified as %q, want %q", got, RemoteConflicting)
		}
	})

	t.Run("disable_inbound_with_external_port_change", func(t *testing.T) {
		before := mustSnapshot(t, validInbound(1, 443, true))
		m := Mutation{Action: ActionDisableInbound, Enable: boolPtr(false)}
		expected, err := m.Apply(before)
		if err != nil {
			t.Fatal(err)
		}

		external := validInbound(1, 9999, false)
		got := ClassifyRemoteState(before, expected, mustSnapshot(t, external))
		if got != RemoteConflicting {
			t.Fatalf("external port change during DISABLE_DEGRADED_INBOUND classified as %q, want %q", got, RemoteConflicting)
		}
	})
}

func TestRegressionClassifyIgnoresVolatileCountersOnIntendedState(t *testing.T) {
	before := mustSnapshot(t, validInbound(1, 443, true))
	m := Mutation{Action: ActionRotatePort, Port: intPtr(2087)}
	expected, err := m.Apply(before)
	if err != nil {
		t.Fatal(err)
	}

	live := deepCopyMap(expected)
	live["up"] = 123456
	live["down"] = 654321
	got := ClassifyRemoteState(before, expected, mustSnapshot(t, live))
	if got != RemoteIntendedPresent {
		t.Fatalf("volatile counter change with intended state classified as %q, want %q", got, RemoteIntendedPresent)
	}
}

func TestRegressionThirdValueDuringExecuteQuarantinesWithoutOverwrite(t *testing.T) {
	env := newTestEnv(t)
	env.seedProbedInbound(1, 443)
	op, err := env.engine.Prepare(context.Background(), env.rotatePortPlan(1, 2087), "op")
	if err != nil {
		t.Fatal(err)
	}

	env.mcp.updateHook = func(args map[string]any) (map[string]any, error) {
		other := deepCopyMap(args)
		other["port"] = 9999
		return other, nil
	}
	res, execErr := env.engine.Execute(context.Background(), op.OperationID, "op")
	if execErr == nil {
		t.Fatal("third-value outcome must return error")
	}
	if res.State != StateManualInterventionNeeded {
		t.Fatalf("state = %q, want %q (must quarantine, never auto-restore)", res.State, StateManualInterventionNeeded)
	}
	if env.mcp.updateCount() != 1 {
		t.Fatalf("updateCount = %d, want 1 (must not send automatic restore)", env.mcp.updateCount())
	}
	if got := toIntMust(t, env.mcp.state()["port"]); got != 9999 {
		t.Fatalf("port = %d, want preserved 9999", got)
	}
}

func TestRegressionVerificationTimeoutDoesNotSelfDeadlockLease(t *testing.T) {
	env := newTestEnv(t)
	env.engine.locks.acquireTimeout = 200 * time.Millisecond
	env.seedProbedInbound(1, 443)
	op, err := env.engine.Prepare(context.Background(), env.rotatePortPlan(1, 2087), "op")
	if err != nil {
		t.Fatal(err)
	}

	// Succeed on Prepare (1) and Execute drift-check (2), fail on post-apply
	// read-back (3) and subsequent reconcile fetch (4) so we hit verification timeout
	// while Execute holds the lease.
	getCalls := 0
	env.mcp.getHook = func(m *fakeMCP, args map[string]any) (string, error) {
		getCalls++
		if getCalls >= 2 {
			return "", context.DeadlineExceeded
		}
		raw, err := json.Marshal(m.current)
		return string(raw), err
	}

	res, execErr := env.engine.Execute(context.Background(), op.OperationID, "op")
	if execErr == nil {
		t.Fatal("verification timeout must return error")
	}
	if strings.Contains(execErr.Error(), CodeInboundLocked) || res.ErrorCode == CodeInboundLocked {
		t.Fatalf("Execute self-deadlocked on its own lease: state=%q code=%q err=%v", res.State, res.ErrorCode, execErr)
	}
	if res.State != StateManualInterventionNeeded {
		t.Fatalf("state = %q, want %q", res.State, StateManualInterventionNeeded)
	}
}

func TestRegressionVerificationTimeoutWithLiveStateLaterRecoveredUsesHeldLease(t *testing.T) {
	env := newTestEnv(t)
	env.engine.locks.acquireTimeout = 200 * time.Millisecond
	env.seedProbedInbound(1, 443)
	op, err := env.engine.Prepare(context.Background(), env.rotatePortPlan(1, 2087), "op")
	if err != nil {
		t.Fatal(err)
	}

	// Succeed on Execute drift check (call 1), fail on VerifyApplied (call 2),
	// then succeed on lease-aware reconciliation (call 3) after remote write succeeded.
	getCalls := 0
	env.mcp.getHook = func(m *fakeMCP, args map[string]any) (string, error) {
		getCalls++
		if getCalls == 2 {
			return "", context.DeadlineExceeded
		}
		raw, err := json.Marshal(m.current)
		return string(raw), err
	}

	res, execErr := env.engine.Execute(context.Background(), op.OperationID, "op")
	if execErr != nil {
		t.Fatalf("lease-aware reconcile should resolve verified live state without self-deadlock: %v", execErr)
	}
	if res.State != StateApplied {
		t.Fatalf("state = %q, want %q", res.State, StateApplied)
	}
	if got := env.mcp.updateCount(); got != 1 {
		t.Fatalf("updateCount = %d, want 1", got)
	}
}

func TestRegressionLeaseLossBeforeCompensationBlocksRestoreWrite(t *testing.T) {
	env := newTestEnv(t)
	env.seedProbedInbound(1, 443)

	before := mustSnapshot(t, validInbound(1, 443, true))
	// Construct a stored operation with a multi-field expectedAfter so genuine
	// partial application (one intended field moved, one still at before) triggers
	// compensation in ReconcileOperation.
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
		OperationID: "op-partial-lease-loss", CreatedAt: now, UpdatedAt: now,
		NodeID: "master", InboundID: 1, Action: ActionRotatePort, Actor: "op",
		State: StateOutcomeUnknown, BeforeJSON: beforeEnv, AfterJSON: afterEnv,
		BeforeSHA256: before.Hash, AfterSHA256: SHA256Hex(mustCanonical(afterRaw)),
		BeforeRevision: before.Revision, SnapshotSchemaVersion: storage.SnapshotSchemaVersion,
		SnapshotKeyID: ring.KeyID(), AttemptCount: 1,
	}
	if _, err := env.store.InsertOperation(op); err != nil {
		t.Fatal(err)
	}

	// Remote state has port=2087 (exact intended) and enable=true (still before).
	env.mcp.setCurrent(validInbound(1, 2087, true))

	// Simulate lease loss during FetchSnapshot inside ReconcileOperation.
	dropped := false
	env.mcp.getHook = func(m *fakeMCP, args map[string]any) (string, error) {
		if !dropped {
			dropped = true
			if _, err := env.store.ReleaseLocksByOperation(op.OperationID); err != nil {
				return "", err
			}
		}
		raw, err := json.Marshal(m.current)
		return string(raw), err
	}

	_, recErr := env.engine.ReconcileOperation(context.Background(), &op, "reconcile")
	if recErr == nil {
		t.Fatal("compensation without held lease must fail")
	}
	if env.mcp.updateCount() != 0 {
		t.Fatalf("compensation sent %d update(s) without owning the lease", env.mcp.updateCount())
	}
}

func TestRegressionLeaseLossBeforeRollbackWriteBlocksRestore(t *testing.T) {
	env := newTestEnv(t)
	env.seedProbedInbound(1, 443)
	applied := env.prepareAndExecute(env.rotatePortPlan(1, 2087))
	updatesBefore := env.mcp.updateCount()

	dropped := false
	env.mcp.getHook = func(m *fakeMCP, args map[string]any) (string, error) {
		if !dropped {
			dropped = true
			if _, err := env.store.ReleaseLocksByOperation(applied.OperationID); err != nil {
				return "", err
			}
		}
		raw, err := json.Marshal(m.current)
		return string(raw), err
	}

	_, rbErr := env.engine.Rollback(context.Background(), applied.OperationID, "op")
	if rbErr == nil {
		t.Fatal("rollback without held lease must fail")
	}
	if env.mcp.updateCount() != updatesBefore {
		t.Fatalf("rollback sent %d extra update(s) without owning the lease", env.mcp.updateCount()-updatesBefore)
	}
}

func TestRegressionConcurrentReconcileDoesNotClobberLiveExecute(t *testing.T) {
	env := newTestEnv(t)
	env.engine.locks.acquireTimeout = 150 * time.Millisecond
	env.seedProbedInbound(1, 443)
	op, err := env.engine.Prepare(context.Background(), env.rotatePortPlan(1, 2087), "op")
	if err != nil {
		t.Fatal(err)
	}

	inUpdate := make(chan struct{})
	releaseUpdate := make(chan struct{})
	env.mcp.beforeUpdate = func(args map[string]any) {
		close(inUpdate)
		<-releaseUpdate
	}

	var execRes *storage.Operation
	var execErr error
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		execRes, execErr = env.engine.Execute(context.Background(), op.OperationID, "op")
	}()

	<-inUpdate
	// Execute now holds the lease and has persisted StateApplying.
	// Concurrent Reconcile must NOT overwrite DB state to StateReconciling without holding the lock!
	_, _ = env.restartEngine().Reconcile(context.Background())

	storedMid, err := env.store.OperationByID(op.OperationID)
	if err != nil {
		t.Fatal(err)
	}
	if storedMid.State == StateReconciling {
		close(releaseUpdate)
		wg.Wait()
		t.Fatalf("concurrent Reconcile clobbered active operation state to %q without holding lock", storedMid.State)
	}

	close(releaseUpdate)
	wg.Wait()
	if execErr != nil {
		t.Fatalf("active Execute failed because concurrent Reconcile interfered: %v", execErr)
	}
	if execRes.State != StateApplied {
		t.Fatalf("exec state = %q, want %q", execRes.State, StateApplied)
	}
}

func TestRegressionConcurrentExecuteDoesNotDuplicateMutation(t *testing.T) {
	env := newTestEnv(t)
	env.seedProbedInbound(1, 443)
	op, err := env.engine.Prepare(context.Background(), env.rotatePortPlan(1, 2087), "op")
	if err != nil {
		t.Fatal(err)
	}

	enteredUpdate := make(chan struct{})
	allowUpdateFinish := make(chan struct{})
	var once sync.Once
	env.mcp.beforeUpdate = func(args map[string]any) {
		once.Do(func() {
			close(enteredUpdate)
			<-allowUpdateFinish
		})
	}

	var wg sync.WaitGroup
	var res1, res2 *storage.Operation
	var err1, err2 error
	wg.Add(1)
	go func() {
		defer wg.Done()
		res1, err1 = env.engine.Execute(context.Background(), op.OperationID, "op1")
	}()

	<-enteredUpdate
	// Start second Execute while first holds the lock (simulates two callers that
	// both resolved op in StatePrepared before acquiring the lease).
	wg.Add(1)
	go func() {
		defer wg.Done()
		res2, err2 = env.engine.Execute(context.Background(), op.OperationID, "op2")
	}()

	time.Sleep(50 * time.Millisecond)
	close(allowUpdateFinish)
	wg.Wait()

	if err1 != nil {
		t.Fatalf("first execute err = %v", err1)
	}
	if res1.State != StateApplied {
		t.Fatalf("res1 state = %q", res1.State)
	}
	if err2 != nil && !errors.Is(err2, ErrInboundLocked) {
		t.Fatalf("second execute err = %v", err2)
	}
	if err2 == nil && res2.State != StateApplied {
		t.Fatalf("res2 state = %q", res2.State)
	}
	if got := env.mcp.updateCount(); got != 1 {
		t.Fatalf("updateCount = %d, want 1 (duplicate external write occurred)", got)
	}
}

func TestRegressionStaleOperationTransitionRejectedByCAS(t *testing.T) {
	env := newTestEnv(t)
	env.seedProbedInbound(1, 443)
	op, err := env.engine.Prepare(context.Background(), env.rotatePortPlan(1, 2087), "op")
	if err != nil {
		t.Fatal(err)
	}
	staleCopy := *op

	// Advance the persisted operation to StateApplying via a fresh copy.
	if err := env.engine.transition(op, StateApplying, "", ""); err != nil {
		t.Fatal(err)
	}
	// Attempting to transition the stale StatePrepared copy must fail CAS
	// without appending a duplicate transition row.
	if err := env.engine.transition(&staleCopy, StateApplying, "", ""); err == nil || !errors.Is(err, storage.ErrStateConflict) {
		t.Fatalf("stale CAS transition error = %v, want storage.ErrStateConflict", err)
	}
	trs, err := env.store.Transitions(op.OperationID)
	if err != nil {
		t.Fatal(err)
	}
	if len(trs) != 2 {
		t.Fatalf("transitions = %d, want exactly 2 (prepared, applying)", len(trs))
	}
}
