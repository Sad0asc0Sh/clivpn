package remediate

import (
	"context"
	"encoding/json"
	"fmt"

	"clivpn/internal/storage"
)

// RemoteState classifies the actual live state of an inbound after an
// ambiguous or failed operation. Recovery decisions must be based on this
// classification, never on an assumption about what the remote call did.
type RemoteState string

const (
	// RemoteOriginalPresent means the live configuration still matches the
	// verified before-state: nothing was changed remotely.
	RemoteOriginalPresent RemoteState = "original_present"
	// RemoteIntendedPresent means the live configuration fully matches the
	// intended after-state.
	RemoteIntendedPresent RemoteState = "intended_present"
	// RemotePartial means the live configuration differs from the before-state
	// only by a subset of the exact intended field values of this operation,
	// with remaining intended fields still at their before-values.
	RemotePartial RemoteState = "partial_mutation"
	// RemoteConflicting means the live configuration contains changes to fields
	// outside this operation (protected, unknown, or other mutable fields);
	// automatic restoration would overwrite another administrator's work.
	RemoteConflicting RemoteState = "conflicting_external_change"
	// RemoteAmbiguous means an intended field has an unexpected third value
	// that equals neither the before-state nor the intended after-state, so
	// remote ownership cannot be safely established.
	RemoteAmbiguous RemoteState = "ambiguous_ownership"
	// RemoteUndetermined means the live state could not be established.
	RemoteUndetermined RemoteState = "undetermined"
)

// ClassifyRemoteState determines the actual remote state conservatively for
// the specific operation described by before and expectedAfter.
//
// Documented volatile traffic counters (up/down) are ignored; every other
// non-volatile field must match either before, expectedAfter, or be flagged
// as conflicting/ambiguous. An unexpected third value on an intended field
// is never treated as an operation-owned partial mutation.
func ClassifyRemoteState(before *Snapshot, expectedAfter map[string]any, observed *Snapshot) RemoteState {
	if observed == nil || before == nil || len(expectedAfter) == 0 {
		return RemoteUndetermined
	}
	if err := AssertProtectedFieldsPreserved(before.Raw, observed.Raw); err != nil {
		return RemoteConflicting
	}
	if err := assertClientsPreserved(before, observed); err != nil {
		return RemoteConflicting
	}

	beforeNV := withoutVolatile(before.Raw)
	expectedNV := withoutVolatile(expectedAfter)
	observedNV := withoutVolatile(observed.Raw)

	intended := ChangedFields(beforeNV, expectedNV)
	if len(intended) == 0 {
		return RemoteUndetermined
	}
	intendedSet := make(map[string]bool, len(intended))
	for _, f := range intended {
		intendedSet[f] = true
	}

	actualChanged := ChangedFields(beforeNV, observedNV)
	if len(actualChanged) == 0 || observed.Revision == before.Revision {
		return RemoteOriginalPresent
	}
	for _, field := range actualChanged {
		if !intendedSet[field] {
			return RemoteConflicting
		}
	}

	var atExpected, atBefore, atThird int
	for _, field := range intended {
		gotVal, gotOK := observedNV[field]
		wantVal, wantOK := expectedNV[field]
		prevVal, prevOK := beforeNV[field]
		switch {
		case gotOK == wantOK && equalJSON(gotVal, wantVal):
			atExpected++
		case gotOK == prevOK && equalJSON(gotVal, prevVal):
			atBefore++
		default:
			atThird++
		}
	}

	if atThird > 0 {
		return RemoteAmbiguous
	}
	if atExpected == len(intended) {
		return RemoteIntendedPresent
	}
	if atExpected > 0 && atBefore > 0 {
		return RemotePartial
	}
	return RemoteUndetermined
}

// loadSnapshot unprotects and revalidates the stored before-snapshot.
//
// Integrity is verified against the stored hash and revision before the
// snapshot may be used for restoration. A legacy or incomplete record is
// never eligible.
func (e *Engine) loadSnapshot(op *storage.Operation) (*Snapshot, error) {
	if !op.RollbackEligible() {
		return nil, snapshotErr(CodeRollbackIneligible,
			"operation %s has snapshot_schema_version=%d, before_sha256=%q, before_revision=%q; "+
				"only snapshots written by this release are eligible for restoration",
			op.OperationID, op.SnapshotSchemaVersion, op.BeforeSHA256, op.BeforeRevision)
	}
	ring, err := e.keyRing()
	if err != nil {
		return nil, err
	}
	plaintext, err := ring.Unprotect(op.BeforeJSON)
	if err != nil {
		return nil, err
	}
	snap, err := ParseSnapshot(plaintext, e.snapshotConfig(op.NodeID, op.InboundID))
	if err != nil {
		return nil, err
	}
	if snap.Hash != op.BeforeSHA256 {
		return nil, snapshotErr(CodeRollbackIneligible,
			"stored snapshot integrity hash mismatch for %s", op.OperationID)
	}
	if snap.Revision != op.BeforeRevision {
		return nil, snapshotErr(CodeRollbackIneligible,
			"stored snapshot revision mismatch for %s", op.OperationID)
	}
	return snap, nil
}

// loadExpectedAfter unprotects the stored intended after-state.
func (e *Engine) loadExpectedAfter(op *storage.Operation) (map[string]any, error) {
	ring, err := e.keyRing()
	if err != nil {
		return nil, err
	}
	plaintext, err := ring.Unprotect(op.AfterJSON)
	if err != nil {
		return nil, err
	}
	return canonicalObject(plaintext)
}

// restoreBefore sends the verified before-configuration and confirms the
// restoration with an independent read-back.
//
// It never reports success when the read-back verification fails.
func (e *Engine) restoreBefore(ctx context.Context, l *lease, op *storage.Operation, before *Snapshot) (string, error) {
	if before.ID != op.InboundID {
		return "", snapshotErr(CodeIdentityMismatch,
			"snapshot inbound id %d does not match operation inbound %d", before.ID, op.InboundID)
	}
	payload, err := json.Marshal(before.Raw)
	if err != nil {
		return "", snapshotErr(CodeInsufficient, "encode restore payload: %v", err)
	}
	var args map[string]any
	if err := json.Unmarshal(payload, &args); err != nil {
		return "", snapshotErr(CodeInsufficient, "decode restore payload: %v", err)
	}
	if err := e.verifyLease(l); err != nil {
		return "", err
	}
	res, err := e.mcp.CallTool(ctx, e.updateTool(), args)
	if err != nil {
		if res != nil && res.IsError {
			return "", snapshotErr(CodeMCPToolError, "restore rejected by tool: %s", truncate(res.Text(), 200))
		}
		return "", snapshotErr(CodeMCPTransportError, "restore transport failure: %v", err)
	}
	if res == nil || res.IsError {
		return "", snapshotErr(CodeMCPToolError, "restore returned no successful result")
	}
	observed, err := FetchSnapshot(ctx, e.mcp, e.snapshotConfig(op.NodeID, op.InboundID))
	if err != nil {
		return "", snapshotErr(CodeVerificationTimeout, "restore read-back failed: %v", err)
	}
	if observed.Revision != before.Revision {
		return observed.Revision, snapshotErr(CodeVerificationFailed,
			"restore read-back revision %s does not match before revision %s", observed.Revision, before.Revision)
	}
	return observed.Revision, nil
}

// Rollback restores the verified before-state of an operation.
//
// Rollback remains available while remediation is paused. It refuses to
// overwrite unrelated administrative changes, and it never reports success
// when the read-back verification fails.
func (e *Engine) Rollback(ctx context.Context, ref, actor string) (*storage.Operation, error) {
	resolved, err := e.resolveOperation(ref)
	if err != nil {
		return nil, err
	}
	op := resolved
	// Idempotency: a completed rollback returns its known outcome.
	if op.State == StateRolledBack {
		return &op, nil
	}
	if op.State == StateRollingBack || op.State == StateOutcomeUnknown || op.State == StateReconciling {
		return nil, snapshotErr(CodeNotPrepared,
			"operation %s is %s; run 'clivpn remediate reconcile' before requesting another rollback",
			op.OperationID, op.State)
	}
	if op.State != StateApplied && op.State != StateVerificationFailed {
		return nil, snapshotErr(CodeNotPrepared,
			"operation %s is %q; only applied operations can be rolled back", op.OperationID, op.State)
	}
	before, err := e.loadSnapshot(&op)
	if err != nil {
		return nil, err
	}
	if err := e.assertInboundAvailable(op.NodeID, op.InboundID); err != nil {
		return nil, err
	}

	lease, err := e.locks.Acquire(ctx, op.NodeID, op.InboundID, op.OperationID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = e.locks.Release(lease) }()
	if err := e.verifyLease(lease); err != nil {
		return nil, err
	}

	// Re-read authoritative operation state after acquiring the lease.
	op, err = e.store.OperationByID(op.OperationID)
	if err != nil {
		return nil, err
	}
	if op.State == StateRolledBack {
		return &op, nil
	}
	if op.State == StateRollingBack || op.State == StateOutcomeUnknown || op.State == StateReconciling {
		return nil, snapshotErr(CodeNotPrepared,
			"operation %s is %s; run 'clivpn remediate reconcile' before requesting another rollback",
			op.OperationID, op.State)
	}
	if op.State != StateApplied && op.State != StateVerificationFailed {
		return nil, snapshotErr(CodeNotPrepared,
			"operation %s is %q; only applied operations can be rolled back", op.OperationID, op.State)
	}
	before, err = e.loadSnapshot(&op)
	if err != nil {
		return nil, err
	}
	if err := e.assertInboundAvailable(op.NodeID, op.InboundID); err != nil {
		return nil, err
	}

	current, err := FetchSnapshot(ctx, e.mcp, e.snapshotConfig(op.NodeID, op.InboundID))
	if err != nil {
		return nil, snapshotErr(CodeSnapshotUnavailable, "cannot establish live state before rollback: %v", err)
	}
	expectedAfter, err := e.loadExpectedAfter(&op)
	if err != nil {
		return nil, err
	}
	state := ClassifyRemoteState(before, expectedAfter, current)
	switch state {
	case RemoteOriginalPresent:
		// Nothing to restore; the before-state is already live and verified.
		if err := e.transition(&op, StateRollingBack, CodeReconciled, "before-state already present"); err != nil {
			return nil, err
		}
		op.RestoredRevision = current.Revision
		op.RollbackVerifiedAt = e.clock()
		if err := e.transition(&op, StateRolledBack, CodeReconciled, "no restoration required; verified"); err != nil {
			return nil, err
		}
		return &op, nil
	case RemotePartial:
		if op.State != StateVerificationFailed {
			return e.quarantine(&op, CodeAmbiguousOwnership,
				"live configuration diverged partially after apply; automatic rollback refused")
		}
	case RemoteConflicting:
		if err := e.transition(&op, StateConflictDetected, CodeDriftDetected,
			"live configuration contains changes this operation does not own"); err != nil {
			return nil, err
		}
		return &op, snapshotErr(CodeDriftDetected,
			"rollback refused: live configuration contains unrelated administrative changes")
	case RemoteAmbiguous:
		return e.quarantine(&op, CodeAmbiguousOwnership,
			"live configuration contains an unexpected value whose ownership cannot be established; no automatic restore")
	case RemoteUndetermined:
		return e.quarantine(&op, CodeSnapshotUnavailable, "live state could not be determined")
	}

	if err := e.verifyLease(lease); err != nil {
		return &op, err
	}
	if err := e.transition(&op, StateRollingBack, "", "operator rollback"); err != nil {
		return nil, err
	}
	restored, err := e.restoreBefore(ctx, lease, &op, before)
	op.RestoredRevision = restored
	if err != nil {
		e.recordError(&op, CodeVerificationFailed, err.Error())
		if terr := e.transition(&op, StateRollbackFailed, CodeVerificationFailed, err.Error()); terr != nil {
			return &op, terr
		}
		if terr := e.transition(&op, StateManualInterventionNeeded, CodeVerificationFailed,
			"rollback verification failed; manual reconciliation required"); terr != nil {
			return &op, terr
		}
		return &op, err
	}
	op.RollbackVerifiedAt = e.clock()
	if err := e.transition(&op, StateRolledBack, "", "restored and verified"); err != nil {
		return &op, err
	}
	return &op, nil
}

// resolveOperation accepts either a persistent operation ID or a numeric
// remediation_log ID, so existing operator workflows keep working.
func (e *Engine) resolveOperation(ref string) (storage.Operation, error) {
	if op, err := e.store.OperationByID(ref); err == nil {
		return op, nil
	}
	var id int64
	if _, err := fmt.Sscanf(ref, "%d", &id); err == nil && id > 0 {
		return e.store.OperationByLogID(id)
	}
	return storage.Operation{}, fmt.Errorf("no remediation operation %q", ref)
}

// Operations returns recent operations, newest first.
func (e *Engine) Operations(limit int) ([]storage.Operation, error) {
	return e.store.Operations(limit)
}

// Operation returns one operation by ID or numeric log ID.
func (e *Engine) Operation(ref string) (storage.Operation, error) {
	return e.resolveOperation(ref)
}

// Transitions returns the append-only transition ledger of one operation.
func (e *Engine) Transitions(operationID string) ([]storage.Transition, error) {
	return e.store.Transitions(operationID)
}

// ClearBlock marks a blocking operation as reconciled so its inbound may be
// mutated again. It requires explicit operator action.
func (e *Engine) ClearBlock(ctx context.Context, ref, actor string) (*storage.Operation, error) {
	op, err := e.resolveOperation(ref)
	if err != nil {
		return nil, err
	}
	if !IsBlocking(op.State) {
		return &op, fmt.Errorf("operation %s is %q and does not block its inbound", op.OperationID, op.State)
	}
	if op.State == StateRollbackFailed {
		if err := e.transition(&op, StateManualInterventionNeeded, "operator_escalation_for_clear",
			fmt.Sprintf("escalated by %s before clearing block", actor)); err != nil {
			return nil, err
		}
	}
	if err := e.transition(&op, StateAborted, "block_cleared_by_operator",
		fmt.Sprintf("cleared by %s", actor)); err != nil {
		return nil, err
	}
	return &op, nil
}
