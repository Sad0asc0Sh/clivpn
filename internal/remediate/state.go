package remediate

import (
	"fmt"
	"sort"
	"time"

	"clivpn/internal/storage"
)

// State is one remediation operation lifecycle state.
type State = string

// Lifecycle states. The names are persisted, so they must stay stable.
const (
	StatePrepared                 = storage.StatePrepared
	StateApplying                 = storage.StateApplying
	StateVerifying                = storage.StateVerifying
	StateApplied                  = storage.StateApplied
	StateAborted                  = storage.StateAborted
	StateConflictDetected         = storage.StateConflictDetected
	StateVerificationFailed       = storage.StateVerificationFailed
	StateOutcomeUnknown           = storage.StateOutcomeUnknown
	StateReconciling              = storage.StateReconciling
	StateRollingBack              = storage.StateRollingBack
	StateRolledBack               = storage.StateRolledBack
	StateRollbackFailed           = storage.StateRollbackFailed
	StateManualInterventionNeeded = storage.StateManualInterventionNeeded
)

// validTransitions is the complete set of permitted state changes. Anything
// outside this table is rejected, so an invalid transition can never be
// persisted and can never gate an external side effect.
var validTransitions = map[State][]State{
	// A newly created operation starts prepared.
	"": {StatePrepared},

	StatePrepared: {StateApplying, StateAborted, StateConflictDetected, StateManualInterventionNeeded},

	// The update request may be in flight; only verification, an ambiguous
	// outcome or reconciliation may follow. A process that dies in this state
	// leaves the operation here, so reconciliation must be reachable.
	StateApplying: {StateVerifying, StateOutcomeUnknown, StateReconciling},

	StateVerifying: {StateApplied, StateVerificationFailed, StateConflictDetected,
		StateOutcomeUnknown, StateReconciling},

	StateVerificationFailed: {StateRollingBack, StateAborted, StateConflictDetected, StateManualInterventionNeeded},

	// An ambiguous network failure is never resolved by assumption.
	StateOutcomeUnknown: {StateReconciling, StateManualInterventionNeeded},

	StateReconciling: {StateApplied, StateVerifying, StateVerificationFailed, StateRollingBack, StateAborted, StateConflictDetected,
		StateOutcomeUnknown, StateManualInterventionNeeded},

	StateRollingBack: {StateRolledBack, StateRollbackFailed, StateConflictDetected,
		StateManualInterventionNeeded, StateReconciling},

	// An operator may roll back a successfully applied operation. A rollback
	// that discovers unrelated administrative changes records a conflict, and an
	// ambiguous state quarantines for manual intervention.
	StateApplied: {StateRollingBack, StateConflictDetected, StateManualInterventionNeeded},

	StateRollbackFailed: {StateManualInterventionNeeded},

	// Operator-only overrides. These are reachable exclusively through
	// Engine.ClearBlock after an administrator has reconciled the inbound by
	// hand; no automatic code path may take them.
	StateConflictDetected:         {StateAborted},
	StateManualInterventionNeeded: {StateAborted},
}

// terminalStates are final: no further automatic transition is permitted.
// Blocking states remain terminal for automatic purposes but accept the
// explicit operator override above.
var terminalStates = map[State]bool{
	StateAborted:                  true,
	StateConflictDetected:         true,
	StateRolledBack:               true,
	StateRollbackFailed:           true,
	StateManualInterventionNeeded: true,
}

// blockingStates require operator reconciliation before the affected inbound
// may be mutated again.
var blockingStates = map[State]bool{
	StateConflictDetected:         true,
	StateRollbackFailed:           true,
	StateManualInterventionNeeded: true,
}

// inFlightStates are states in which a remote mutation may still be in
// progress, so a lease expiry alone must never authorize a new mutation.
var inFlightStates = map[State]bool{
	StatePrepared:       true,
	StateApplying:       true,
	StateVerifying:      true,
	StateRollingBack:    true,
	StateOutcomeUnknown: true,
	StateReconciling:    true,
}

// IsTerminal reports whether a state is final.
func IsTerminal(state State) bool { return terminalStates[state] }

// IsBlocking reports whether a state blocks further mutations on its inbound.
func IsBlocking(state State) bool { return blockingStates[state] }

// IsInFlight reports whether a remote mutation may still be in progress.
func IsInFlight(state State) bool { return inFlightStates[state] }

// CanTransition reports whether from -> to is permitted.
func CanTransition(from, to State) bool {
	for _, allowed := range validTransitions[from] {
		if allowed == to {
			return true
		}
	}
	return false
}

// AllowedTransitions returns the permitted next states of a state, sorted.
func AllowedTransitions(from State) []State {
	out := append([]State(nil), validTransitions[from]...)
	sort.Strings(out)
	return out
}

// ErrInvalidTransition is returned when a state change is not permitted.
type ErrInvalidTransition struct {
	From State
	To   State
}

func (e *ErrInvalidTransition) Error() string {
	return fmt.Sprintf("invalid remediation state transition %q -> %q (allowed: %v)", e.From, e.To, AllowedTransitions(e.From))
}

// transition persists a validated state change atomically via CAS.
//
// Both the transition ledger insert and the conditional operation update
// (requiring persisted status == op.State) execute in one SQLite transaction,
// so stale operation objects or concurrent transitions cannot corrupt state.
func (e *Engine) transition(op *storage.Operation, to State, reason, detail string) error {
	if !CanTransition(op.State, to) {
		return &ErrInvalidTransition{From: op.State, To: to}
	}
	now := e.clock()
	from := op.State
	fromStage := op.LifecycleStage
	if fromStage == "" && from != "" {
		fromStage = stageForState(from, *op, "")
	}
	next := *op
	next.State = to
	next.UpdatedAt = now
	if reason != "" {
		next.ErrorCode = reason
	}
	if detail != "" {
		next.ErrorDetail = detail
	}
	toStage := stageForState(to, next, reason)
	next.LifecycleStage = toStage
	tr := storage.Transition{
		OperationID: op.OperationID,
		From:        from,
		To:          to,
		FromStage:   fromStage,
		ToStage:     toStage,
		At:          now,
		Reason:      reason,
		Detail:      detail,
	}
	if err := e.store.TransitionOperation(next, from, tr); err != nil {
		return fmt.Errorf("persist transition: %w", err)
	}
	*op = next
	e.notifyLifecycleChange(next, detail)
	return nil
}

// fail records an error on an operation without changing its state.
func (e *Engine) recordError(op *storage.Operation, code, detail string) {
	op.ErrorCode = code
	op.ErrorDetail = detail
	op.UpdatedAt = e.clock()
	_ = e.store.UpdateOperation(*op)
}

func (e *Engine) clock() time.Time {
	if e.now != nil {
		return e.now()
	}
	return time.Now()
}
