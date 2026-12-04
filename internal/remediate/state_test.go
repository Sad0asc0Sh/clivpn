package remediate

import (
	"strings"
	"testing"

	"clivpn/internal/storage"
)

func TestStateMachineTransitionsAreValidated(t *testing.T) {
	valid := []struct{ from, to string }{
		{"", StatePrepared},
		{StatePrepared, StateApplying},
		{StatePrepared, StateAborted},
		{StatePrepared, StateConflictDetected},
		{StatePrepared, StateManualInterventionNeeded},
		{StateApplying, StateVerifying},
		{StateApplying, StateOutcomeUnknown},
		{StateVerifying, StateApplied},
		{StateVerifying, StateVerificationFailed},
		{StateVerifying, StateConflictDetected},
		{StateVerifying, StateOutcomeUnknown},
		{StateVerificationFailed, StateRollingBack},
		{StateVerificationFailed, StateAborted},
		{StateVerificationFailed, StateConflictDetected},
		{StateVerificationFailed, StateManualInterventionNeeded},
		{StateOutcomeUnknown, StateReconciling},
		{StateOutcomeUnknown, StateManualInterventionNeeded},
		{StateReconciling, StateApplied},
		{StateReconciling, StateRollingBack},
		{StateReconciling, StateAborted},
		{StateReconciling, StateConflictDetected},
		{StateReconciling, StateOutcomeUnknown},
		{StateReconciling, StateManualInterventionNeeded},
		{StateRollingBack, StateRolledBack},
		{StateRollingBack, StateRollbackFailed},
		{StateRollingBack, StateConflictDetected},
		{StateRollingBack, StateManualInterventionNeeded},
		{StateApplied, StateRollingBack},
		{StateApplied, StateConflictDetected},
		{StateApplied, StateManualInterventionNeeded},
		{StateRollbackFailed, StateManualInterventionNeeded},
		// Operator-only block clearing.
		{StateConflictDetected, StateAborted},
		{StateManualInterventionNeeded, StateAborted},
	}
	for _, tc := range valid {
		if !CanTransition(tc.from, tc.to) {
			t.Errorf("%q -> %q must be permitted", tc.from, tc.to)
		}
	}

	invalid := []struct{ from, to string }{
		{"", StateApplying},
		{"", StateApplied},
		{StatePrepared, StateApplied},
		{StatePrepared, StateVerifying},
		{StateApplying, StateApplied},
		{StateApplying, StateAborted},
		{StateVerifying, StateAborted},
		{StateApplied, StateAborted},
		{StateApplied, StateVerifying},
		{StateRolledBack, StateRollingBack},
		{StateAborted, StateApplying},
		{StateConflictDetected, StateApplying},
		{StateManualInterventionNeeded, StateApplying},
		{StateRollbackFailed, StateRolledBack},
		{StateOutcomeUnknown, StateApplied},
		{StateOutcomeUnknown, StateAborted},
	}
	for _, tc := range invalid {
		if CanTransition(tc.from, tc.to) {
			t.Errorf("%q -> %q must be rejected", tc.from, tc.to)
		}
	}
}

func TestStateClassification(t *testing.T) {
	for _, s := range []string{StateAborted, StateConflictDetected, StateRolledBack,
		StateRollbackFailed, StateManualInterventionNeeded} {
		if !IsTerminal(s) {
			t.Errorf("%q must be terminal", s)
		}
	}
	for _, s := range []string{StatePrepared, StateApplying, StateVerifying,
		StateRollingBack, StateOutcomeUnknown, StateReconciling} {
		if IsTerminal(s) {
			t.Errorf("%q must not be terminal", s)
		}
		if !IsInFlight(s) {
			t.Errorf("%q must be in flight", s)
		}
	}
	if IsInFlight(StateApplied) || IsInFlight(StateAborted) {
		t.Error("terminal outcomes must not be in flight")
	}
	for _, s := range []string{StateConflictDetected, StateRollbackFailed, StateManualInterventionNeeded} {
		if !IsBlocking(s) {
			t.Errorf("%q must block further mutations", s)
		}
	}
	if IsBlocking(StateApplied) || IsBlocking(StateRolledBack) {
		t.Error("successful outcomes must not block")
	}
}

func TestAllowedTransitionsIsSorted(t *testing.T) {
	got := AllowedTransitions(StateVerifying)
	for i := 1; i < len(got); i++ {
		if got[i-1] > got[i] {
			t.Fatalf("allowed transitions must be sorted: %v", got)
		}
	}
	if len(got) == 0 {
		t.Fatal("verifying must have allowed transitions")
	}
}

func TestInvalidTransitionIsRejectedAndNotPersisted(t *testing.T) {
	env := newTestEnv(t)
	op := storage.Operation{
		OperationID: "op-invalid", CreatedAt: env.clock.Now(), UpdatedAt: env.clock.Now(),
		NodeID: "master", InboundID: 1, Action: ActionRotatePort, State: "",
	}
	id, err := env.store.InsertOperation(op)
	if err != nil {
		t.Fatal(err)
	}
	op.ID = id

	if err := env.engine.transition(&op, StateApplied, "", ""); err == nil {
		t.Fatal("an invalid transition must be rejected")
	} else if _, ok := err.(*ErrInvalidTransition); !ok {
		t.Fatalf("error type = %T, want *ErrInvalidTransition", err)
	}
	transitions, err := env.store.Transitions(op.OperationID)
	if err != nil {
		t.Fatal(err)
	}
	if len(transitions) != 0 {
		t.Fatalf("a rejected transition must not be persisted: %+v", transitions)
	}
	stored, err := env.store.OperationByID(op.OperationID)
	if err != nil {
		t.Fatal(err)
	}
	if stored.State != "" {
		t.Fatalf("state must be unchanged, got %q", stored.State)
	}
}

func TestTransitionLedgerIsAppendOnlyAndOrdered(t *testing.T) {
	env := newTestEnv(t)
	op := storage.Operation{
		OperationID: "op-ledger", CreatedAt: env.clock.Now(), UpdatedAt: env.clock.Now(),
		NodeID: "master", InboundID: 1, Action: ActionRotatePort, State: "",
	}
	id, err := env.store.InsertOperation(op)
	if err != nil {
		t.Fatal(err)
	}
	op.ID = id

	for _, to := range []string{StatePrepared, StateApplying, StateVerifying, StateApplied} {
		if err := env.engine.transition(&op, to, "reason-"+to, "detail-"+to); err != nil {
			t.Fatalf("transition to %s: %v", to, err)
		}
	}
	transitions, err := env.store.Transitions(op.OperationID)
	if err != nil {
		t.Fatal(err)
	}
	if len(transitions) != 4 {
		t.Fatalf("transitions = %d, want 4", len(transitions))
	}
	want := []string{StatePrepared, StateApplying, StateVerifying, StateApplied}
	for i, tr := range transitions {
		if tr.To != want[i] {
			t.Fatalf("transition %d = %q, want %q", i, tr.To, want[i])
		}
		if tr.Reason != "reason-"+want[i] || tr.Detail != "detail-"+want[i] {
			t.Fatalf("transition %d metadata = %q/%q", i, tr.Reason, tr.Detail)
		}
		if i > 0 && tr.From != want[i-1] {
			t.Fatalf("transition %d from = %q, want %q", i, tr.From, want[i-1])
		}
		if i > 0 && tr.ID <= transitions[i-1].ID {
			t.Fatal("transition IDs must increase monotonically")
		}
	}
}

func TestErrInvalidTransitionMessageListsAllowedStates(t *testing.T) {
	err := &ErrInvalidTransition{From: StateApplied, To: StateAborted}
	if !strings.Contains(err.Error(), "rolling_back") {
		t.Fatalf("error must list allowed states: %s", err.Error())
	}
}

func TestOperationRollbackEligibility(t *testing.T) {
	base := storage.Operation{
		SnapshotSchemaVersion: storage.SnapshotSchemaVersion,
		BeforeSHA256:          "hash",
		BeforeRevision:        "rev",
		BeforeJSON:            "envelope",
	}
	if !base.RollbackEligible() {
		t.Fatal("a complete snapshot must be eligible")
	}
	for name, mutate := range map[string]func(*storage.Operation){
		"legacy_schema":  func(o *storage.Operation) { o.SnapshotSchemaVersion = 0 },
		"future_schema":  func(o *storage.Operation) { o.SnapshotSchemaVersion = 99 },
		"missing_hash":   func(o *storage.Operation) { o.BeforeSHA256 = "" },
		"missing_rev":    func(o *storage.Operation) { o.BeforeRevision = "" },
		"missing_before": func(o *storage.Operation) { o.BeforeJSON = "" },
	} {
		op := base
		mutate(&op)
		if op.RollbackEligible() {
			t.Fatalf("%s must not be rollback eligible", name)
		}
	}
}

func TestOperationInFlightAndTerminalHelpers(t *testing.T) {
	if !(storage.Operation{State: storage.StateApplying}).InFlight() {
		t.Fatal("applying must be in flight")
	}
	if (storage.Operation{State: storage.StateApplied}).InFlight() {
		t.Fatal("applied must not be in flight")
	}
	if !(storage.Operation{State: storage.StateApplied}).Terminal() {
		t.Fatal("applied must be terminal for storage purposes")
	}
	if (storage.Operation{State: storage.StatePrepared}).Terminal() {
		t.Fatal("prepared must not be terminal")
	}
}
