package remediate

import (
	"context"
	"fmt"

	"clivpn/internal/storage"
)

// Reconcile inspects every unfinished operation and resolves it against the
// live remote state.
//
// It never replays an unresolved mutation. An operation whose remote state
// cannot be established is quarantined for manual intervention, all evidence is
// preserved, and further mutations on the affected inbound are blocked.
func (e *Engine) Reconcile(ctx context.Context) ([]storage.Operation, error) {
	ops, err := e.store.UnfinishedOperations()
	if err != nil {
		return nil, err
	}
	var out []storage.Operation
	for i := range ops {
		op := ops[i]
		switch op.State {
		case StatePrepared:
			// A prepared operation has never transmitted a mutation, so there is
			// nothing to reconcile. An expired preparation is closed explicitly.
			if !op.ExpiresAt.IsZero() && e.clock().After(op.ExpiresAt) {
				if err := e.transition(&op, StateAborted, CodeNeverExecuted,
					"preparation expired without execution"); err == nil {
					out = append(out, op)
				}
			}
			continue
		}
		reconciled, err := e.ReconcileOperation(ctx, &op, "reconcile")
		if reconciled != nil {
			out = append(out, *reconciled)
		}
		if err != nil {
			// Reconciliation of one operation must not stop the others.
			continue
		}
	}
	e.releaseStaleLocks()
	return out, nil
}

// releaseStaleLocks drops leases that can no longer be used by the operation
// that took them.
//
// An operation that is no longer in flight can never mutate again: any further
// mutation or rollback acquires a fresh lease, so its lease is safe to release.
// An in-flight operation's lease is left in place, because a TTL expiry alone
// must never authorize a new mutation while a remote operation may still be in
// progress.
//
// A lease that references no operation row is treated separately: a preparation
// lease has no operation row, and a live lease may still belong to a running
// writer, so only an expired one may be released.
func (e *Engine) releaseStaleLocks() {
	locks, err := e.store.Locks()
	if err != nil {
		return
	}
	now := e.clock()
	for _, l := range locks {
		op, err := e.store.OperationByID(l.OperationID)
		if err == nil {
			if !IsInFlight(op.State) {
				_, _ = e.store.ReleaseLocksByOperation(l.OperationID)
			}
			continue
		}
		if l.Expired(now) {
			_, _ = e.store.ReleaseLocksByOperation(l.OperationID)
		}
	}
}

// ReconcileOperation resolves one ambiguous or interrupted operation.
//
// It acquires the reconciliation lease BEFORE mutating the operation's state
// so a concurrent active writer on the same inbound is never clobbered. When
// the caller already owns the inbound lease, call reconcileWithLease directly.
func (e *Engine) ReconcileOperation(ctx context.Context, op *storage.Operation, actor string) (*storage.Operation, error) {
	if op == nil {
		return nil, snapshotErr(CodeNotPrepared, "nil operation")
	}
	if e.mcp == nil {
		return op, snapshotErr(CodeMCPUnavailable, "MCP client unavailable; cannot reconcile")
	}
	lease, err := e.locks.AcquireForReconcile(ctx, op.NodeID, op.InboundID, op.OperationID)
	if err != nil {
		// Another writer holds the inbound lease. Do NOT modify operation state
		// in storage without holding the lease.
		return op, err
	}
	defer func() { _ = e.locks.Release(lease) }()

	return e.reconcileWithLease(ctx, lease, op.OperationID, actor)
}

// reconcileWithLease executes reconciliation while holding an already-verified
// inbound lease, avoiding non-reentrant lock deadlock and ensuring the
// authoritative operation state is re-read under the lock.
func (e *Engine) reconcileWithLease(ctx context.Context, lease *lease, operationID, actor string) (*storage.Operation, error) {
	if err := e.verifyLease(lease); err != nil {
		return nil, err
	}

	fresh, err := e.store.OperationByID(operationID)
	if err != nil {
		return nil, err
	}
	op := &fresh

	if op.State == StateApplied || IsTerminal(op.State) {
		return op, nil
	}
	if op.State == StatePrepared {
		if !op.ExpiresAt.IsZero() && e.clock().After(op.ExpiresAt) {
			if err := e.transition(op, StateAborted, CodeNeverExecuted,
				"preparation expired without execution"); err != nil {
				return op, err
			}
		}
		return op, nil
	}

	if op.State != StateReconciling {
		if err := e.transition(op, StateReconciling, CodeReconciled, "reconciliation started"); err != nil {
			return op, err
		}
	}

	before, err := e.loadSnapshot(op)
	if err != nil {
		return e.quarantine(op, CodeRollbackIneligible, err.Error())
	}
	expectedAfter, err := e.loadExpectedAfter(op)
	if err != nil {
		return e.quarantine(op, CodeRollbackIneligible, err.Error())
	}
	mutation, err := e.mutationFor(*op)
	if err != nil {
		return e.quarantine(op, CodeUnknownAction, err.Error())
	}

	observed, err := FetchSnapshot(ctx, e.mcp, e.snapshotConfig(op.NodeID, op.InboundID))
	if err != nil {
		// The remote state cannot be established. It must remain explicitly
		// unknown until an operator reconciles it.
		return e.quarantine(op, CodeSnapshotUnavailable, err.Error())
	}
	op.ObservedRevision = observed.Revision

	switch ClassifyRemoteState(before, expectedAfter, observed) {
	case RemoteOriginalPresent:
		if err := e.transition(op, StateAborted, CodeNoRemoteChange,
			"reconciled: live configuration matches the before-state"); err != nil {
			return op, err
		}
		return op, nil

	case RemoteIntendedPresent:
		v := verifyAgainst(before, expectedAfter, observed, mutation)
		if !v.Verified {
			return e.quarantine(op, CodeVerificationFailed,
				fmt.Sprintf("reconciled: intended state present but verification failed: %v", v.Failures))
		}
		op.ObservedRevision = v.ObservedRevision
		op.VerifiedAt = e.clock()
		if e.healthVerifier != nil || e.requireHealthCheck {
			return e.verifyAndCompensateHealth(ctx, lease, op, before, observed, expectedAfter, nil)
		}
		op.ServiceHealthStatus = "readback_only_health_not_probed"
		if err := e.transition(op, StateApplied, CodeReconciled,
			"reconciled: intended state verified live"); err != nil {
			return op, err
		}
		return op, nil

	case RemotePartial:
		if err := e.verifyLease(lease); err != nil {
			return e.quarantine(op, CodeLockNotHeld, err.Error())
		}
		if err := e.transition(op, StateRollingBack, CodeAutoRollback,
			"reconciled: partial mutation owned by this operation"); err != nil {
			return op, err
		}
		restored, err := e.restoreBefore(ctx, lease, op, before)
		op.RestoredRevision = restored
		if err != nil {
			if terr := e.transition(op, StateRollbackFailed, CodeVerificationFailed, err.Error()); terr != nil {
				return op, terr
			}
			return e.quarantine(op, CodeVerificationFailed, "reconciled rollback failed: "+err.Error())
		}
		op.RollbackVerifiedAt = e.clock()
		if err := e.transition(op, StateRolledBack, CodeAutoRollback,
			"reconciled: compensated and verified"); err != nil {
			return op, err
		}
		return op, nil

	case RemoteConflicting:
		if err := e.transition(op, StateConflictDetected, CodeDriftDetected,
			"reconciled: live configuration contains changes this operation does not own"); err != nil {
			return op, err
		}
		return op, snapshotErr(CodeDriftDetected, "reconciled: conflicting external change detected")

	case RemoteAmbiguous:
		return e.quarantine(op, CodeAmbiguousOwnership,
			"reconciled: live configuration contains an unexpected value whose ownership cannot be established")

	default:
		return e.quarantine(op, CodeSnapshotUnavailable, "reconciled: remote state could not be classified")
	}
}

// quarantine marks an operation for manual intervention, preserving all
// evidence and blocking further mutations on the affected inbound.
func (e *Engine) quarantine(op *storage.Operation, code, detail string) (*storage.Operation, error) {
	e.recordError(op, code, detail)
	if op.State == StateManualInterventionNeeded {
		return op, snapshotErr(code, "%s", detail)
	}
	if err := e.transition(op, StateManualInterventionNeeded, code, detail); err != nil {
		return op, err
	}
	return op, snapshotErr(code, "%s", detail)
}
