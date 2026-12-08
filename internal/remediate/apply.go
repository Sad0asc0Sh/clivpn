package remediate

import (
	"context"
	"fmt"

	"clivpn/internal/storage"
)

// Execute applies a prepared operation through the centralized safety
// boundary.
//
// Execute is idempotent by operation ID: a terminal operation returns its known
// outcome without sending any mutation, and an operation whose remote outcome
// is ambiguous is reconciled rather than blindly retried.
func (e *Engine) Execute(ctx context.Context, ref, actor string) (*storage.Operation, error) {
	op, err := e.resolveOperation(ref)
	if err != nil {
		return nil, err
	}

	switch {
	case op.State == StatePrepared:
		// Proceed below.
	case op.State == StateApplied || IsTerminal(op.State):
		// Known outcome: never create a duplicate mutation. A rollback of an
		// applied operation is a separate, explicit operator action.
		return &op, nil
	default:
		// applying / verifying / rolling_back / outcome_unknown / reconciling:
		// the remote outcome may still be unresolved.
		return e.ReconcileOperation(ctx, &op, actor)
	}

	if e.mcp == nil {
		return nil, snapshotErr(CodeMCPUnavailable, "MCP client unavailable")
	}
	if err := e.assertNotPaused(ctx); err != nil {
		return nil, err
	}
	if err := e.assertInboundAvailable(op.NodeID, op.InboundID); err != nil {
		return nil, err
	}

	lease, err := e.locks.Acquire(ctx, op.NodeID, op.InboundID, op.OperationID)
	if err != nil {
		return &op, err
	}
	defer func() { _ = e.locks.Release(lease) }()
	if err := e.verifyLease(lease); err != nil {
		return &op, err
	}

	// Re-read authoritative operation state after acquiring the lease so stale
	// callers never replay or double-write an already-transitioned operation.
	fresh, err := e.store.OperationByID(op.OperationID)
	if err != nil {
		return &op, err
	}
	op = fresh
	switch {
	case op.State == StatePrepared:
		// Proceed below.
	case op.State == StateApplied || IsTerminal(op.State):
		return &op, nil
	default:
		return e.reconcileWithLease(ctx, lease, op.OperationID, actor)
	}
	if err := e.assertNotPaused(ctx); err != nil {
		return &op, err
	}
	// A manual protection or frozen service added after preparation still wins: the prepared change is not sent.
	if err := e.assertInboundNotProtected(op.NodeID, op.InboundID); err != nil {
		return &op, err
	}
	if err := e.assertServiceNotFrozen(op.NodeID, op.InboundID); err != nil {
		return &op, err
	}
	if err := e.assertInboundAvailable(op.NodeID, op.InboundID); err != nil {
		return &op, err
	}
	if isAutonomousActor(actor) && !e.cfg.AutoApply {
		return &op, snapshotErr(CodeApprovalRequired, "autonomous execution rejected: explicit human operator approval is required")
	}
	// A prepared operation has a bounded confirmation window.
	if !op.ExpiresAt.IsZero() && e.clock().After(op.ExpiresAt) {
		if err := e.transition(&op, StateAborted, CodeOperationExpired,
			fmt.Sprintf("preparation expired at %s", op.ExpiresAt.UTC().Format("2006-01-02T15:04:05Z"))); err != nil {
			return &op, err
		}
		return &op, snapshotErr(CodeOperationExpired, "operation %s expired before execution; prepare a fresh operation", op.OperationID)
	}
	mutation, err := e.mutationFor(op)
	if err != nil {
		return &op, err
	}
	// The stored snapshot must still be intact before it can authorize anything.
	prepared, err := e.loadSnapshot(&op)
	if err != nil {
		if terr := e.transition(&op, StateAborted, CodeRollbackIneligible, err.Error()); terr != nil {
			return &op, terr
		}
		return &op, err
	}

	// Drift detection: re-fetch and revalidate immediately before applying.
	live, err := FetchSnapshot(ctx, e.mcp, e.snapshotConfig(op.NodeID, op.InboundID))
	if err != nil {
		if terr := e.transition(&op, StateAborted, CodeSnapshotUnavailable, err.Error()); terr != nil {
			return &op, terr
		}
		return &op, err
	}
	if live.Revision != op.BeforeRevision {
		if terr := e.transition(&op, StateConflictDetected, CodeDriftDetected,
			fmt.Sprintf("live revision %s differs from prepared revision %s", live.Revision, op.BeforeRevision)); terr != nil {
			return &op, terr
		}
		return &op, snapshotErr(CodeDriftDetected,
			"live configuration changed since preparation; a fresh preparation is required")
	}
	if err := e.verifyLease(lease); err != nil {
		return &op, err
	}

	// The proposed change must still be valid against the live state.
	expectedAfter, err := mutation.Apply(live)
	if err != nil {
		if terr := e.transition(&op, StateAborted, CodeInvalidValue, err.Error()); terr != nil {
			return &op, terr
		}
		return &op, err
	}
	if err := AssertOnlyAllowedFieldsChanged(live.Raw, expectedAfter); err != nil {
		if terr := e.transition(&op, StateAborted, CodeProtectedMutation, err.Error()); terr != nil {
			return &op, terr
		}
		return &op, err
	}

	// Verify target listener port still has no conflicts immediately before writing.
	if mutation.Action == ActionRotatePort && mutation.Port != nil && *mutation.Port != live.Port {
		if conflicts := e.detectPortConflicts(ctx, op.NodeID, op.InboundID, *mutation.Port); len(conflicts) > 0 {
			c := conflicts[0]
			msg := fmt.Sprintf("listener port %d conflicts with %s (%s/%d %s)", *mutation.Port, c.Source, c.NodeID, c.InboundID, c.Remark)
			if terr := e.transition(&op, StateConflictDetected, CodePortConflict, msg); terr != nil {
				return &op, terr
			}
			return &op, snapshotErr(CodePortConflict, "%s", msg)
		}
		if e.portChecker != nil {
			listen, _ := live.Raw["listen"].(string)
			avail, reason, cerr := e.portChecker.CheckPortAvailable(ctx, op.NodeID, op.InboundID, *mutation.Port, live.Protocol, listen)
			if cerr != nil || !avail {
				msg := firstNonEmpty(reason, fmt.Sprint(cerr))
				if terr := e.transition(&op, StateConflictDetected, CodePortConflict, msg); terr != nil {
					return &op, terr
				}
				return &op, snapshotErr(CodePortConflict, "host listener port %d unavailable: %s", *mutation.Port, msg)
			}
		}
	}
	// Persist the durable applying state BEFORE sending the external request.
	if op.AuthorizationRef == "" && !isAutonomousActor(actor) {
		op.AuthorizationRef = "auth:" + op.OperationID + ":" + actor
	}
	op.AttemptCount++
	if err := e.transition(&op, StateApplying, "", ""); err != nil {
		return &op, err
	}

	// The pause state is checked immediately before every new external mutation,
	// after the durable `applying` state is persisted, so the window between the
	// operator's confirmation and the transmitted request is as small as
	// possible. Reconcile directly using the already-held lease.
	if err := e.assertNotPaused(ctx); err != nil {
		if terr := e.transition(&op, StateOutcomeUnknown, CodePaused, err.Error()); terr != nil {
			return &op, terr
		}
		return e.reconcileWithLease(ctx, lease, op.OperationID, actor)
	}

	updateErr := e.sendUpdate(ctx, lease, expectedAfter)
	if se, ok := updateErr.(*SnapshotError); ok && se.Code == CodeLockNotHeld {
		_ = e.transition(&op, StateOutcomeUnknown, CodeLockNotHeld, updateErr.Error())
		return &op, updateErr
	}
	if err := e.transition(&op, StateVerifying, "", ""); err != nil {
		return &op, err
	}
	return e.resolveAfterUpdate(ctx, lease, &op, prepared, live, expectedAfter, mutation, updateErr)
}

// sendUpdate verifies lease ownership and transmits the mutation request,
// classifying the outcome at both the transport and tool layers.
func (e *Engine) sendUpdate(ctx context.Context, l *lease, after map[string]any) error {
	if err := e.verifyLease(l); err != nil {
		return err
	}
	res, err := e.mcp.CallTool(ctx, e.updateTool(), after)
	if err != nil {
		if res != nil && res.IsError {
			return snapshotErr(CodeMCPToolError, "update tool reported failure: %s", truncate(res.Text(), 200))
		}
		return snapshotErr(CodeMCPTransportError, "update transport failure: %v", err)
	}
	if res == nil {
		return snapshotErr(CodeEmptyPayload, "update returned no result")
	}
	if res.IsError {
		return snapshotErr(CodeMCPToolError, "update tool reported failure: %s", truncate(res.Text(), 200))
	}
	return nil
}

// resolveAfterUpdate performs the independent read-back verification and, on
// failure, determines the actual remote state before choosing a recovery
// action.
func (e *Engine) resolveAfterUpdate(
	ctx context.Context,
	l *lease,
	op *storage.Operation,
	before *Snapshot,
	live *Snapshot,
	expectedAfter map[string]any,
	mutation Mutation,
	updateErr error,
) (*storage.Operation, error) {
	observed, verification, fetchErr := VerifyApplied(ctx, e.mcp, e.snapshotConfig(op.NodeID, op.InboundID),
		before, expectedAfter, mutation)
	if fetchErr != nil {
		if terr := e.transition(op, StateOutcomeUnknown, CodeVerificationTimeout, fetchErr.Error()); terr != nil {
			return op, terr
		}
		return e.reconcileWithLease(ctx, l, op.OperationID, op.Actor)
	}

	if verification.Verified {
		op.ObservedRevision = verification.ObservedRevision
		op.VerifiedAt = e.clock()
		return e.verifyAndCompensateHealth(ctx, l, op, before, observed, expectedAfter, updateErr)
	}

	// Verification failed: determine the actual remote state.
	if observed == nil {
		if terr := e.transition(op, StateOutcomeUnknown, CodeVerificationTimeout,
			"live state could not be established after update"); terr != nil {
			return op, terr
		}
		return e.reconcileWithLease(ctx, l, op.OperationID, op.Actor)
	}

	state := ClassifyRemoteState(before, expectedAfter, observed)
	op.ObservedRevision = observed.Revision
	switch state {
	case RemoteOriginalPresent:
		// Nothing was changed remotely; there is nothing to restore.
		if terr := e.transition(op, StateVerificationFailed, CodeNoRemoteChange,
			"verification failed but live state is unchanged"); terr != nil {
			return op, terr
		}
		if terr := e.transition(op, StateAborted, CodeNoRemoteChange, "no remote change occurred"); terr != nil {
			return op, terr
		}
		return op, snapshotErr(CodeNoRemoteChange, "update did not change the live configuration")

	case RemoteIntendedPresent:
		// The intended state is live but verification reported a difference.
		// This must not be reported as applied.
		if terr := e.transition(op, StateVerificationFailed, CodeVerificationFailed,
			"intended state present but verification reported differences"); terr != nil {
			return op, terr
		}
		if terr := e.transition(op, StateManualInterventionNeeded, CodeVerificationFailed,
			fmt.Sprintf("verification failures: %v", verification.Failures)); terr != nil {
			return op, terr
		}
		return op, snapshotErr(CodeVerificationFailed, "verification failed; manual intervention required")

	case RemoteConflicting:
		if terr := e.transition(op, StateConflictDetected, CodeDriftDetected,
			"live configuration contains changes this operation does not own"); terr != nil {
			return op, terr
		}
		return op, snapshotErr(CodeDriftDetected,
			"verification failed and unrelated administrative changes were detected; no automatic restore")

	case RemoteAmbiguous:
		if terr := e.transition(op, StateVerificationFailed, CodeAmbiguousOwnership,
			"live configuration contains an unexpected value whose ownership cannot be established"); terr != nil {
			return op, terr
		}
		return e.quarantine(op, CodeAmbiguousOwnership,
			"verification failed with an unexpected value; automatic restoration refused")

	case RemotePartial:
		// This operation strictly owns every observed change (subset of exact
		// intended field values), so automatic compensation is safe.
		if terr := e.transition(op, StateVerificationFailed, CodeVerificationFailed,
			fmt.Sprintf("partial mutation detected: %v", verification.Failures)); terr != nil {
			return op, terr
		}
		if err := e.verifyLease(l); err != nil {
			return e.quarantine(op, CodeLockNotHeld, err.Error())
		}
		if terr := e.transition(op, StateRollingBack, CodeAutoRollback,
			"automatic compensation of a partial mutation"); terr != nil {
			return op, terr
		}
		restored, err := e.restoreBefore(ctx, l, op, before)
		op.RestoredRevision = restored
		if err != nil {
			if terr := e.transition(op, StateRollbackFailed, CodeVerificationFailed, err.Error()); terr != nil {
				return op, terr
			}
			if terr := e.transition(op, StateManualInterventionNeeded, CodeVerificationFailed,
				"automatic compensation failed; manual reconciliation required"); terr != nil {
				return op, terr
			}
			return op, err
		}
		op.RollbackVerifiedAt = e.clock()
		if terr := e.transition(op, StateRolledBack, CodeAutoRollback, "compensated and verified"); terr != nil {
			return op, terr
		}
		return op, snapshotErr(CodeVerificationFailed,
			"verification failed; the operation was automatically rolled back and verified")

	default:
		if terr := e.transition(op, StateOutcomeUnknown, CodeSnapshotUnavailable,
			"remote state could not be classified"); terr != nil {
			return op, terr
		}
		return e.reconcileWithLease(ctx, l, op.OperationID, op.Actor)
	}
}

// mutationFor rebuilds the typed mutation of a stored operation.
func (e *Engine) mutationFor(op storage.Operation) (Mutation, error) {
	after, err := e.loadExpectedAfter(&op)
	if err != nil {
		return Mutation{}, err
	}
	plan := Plan{NodeID: op.NodeID, InboundID: op.InboundID, Action: op.Action}
	switch op.Action {
	case ActionRotatePort:
		port, err := toInt(after["port"])
		if err != nil {
			return Mutation{}, snapshotErr(CodeInvalidValue, "stored port: %v", err)
		}
		plan.After = map[string]any{"port": port}
	case ActionDisableInbound:
		plan.After = map[string]any{"enable": after["enable"]}
	default:
		return Mutation{}, snapshotErr(CodeUnknownAction, "action %q is not supported", op.Action)
	}
	return MutationFromPlan(plan)
}
