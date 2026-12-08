package remediate

import (
	"context"
	"fmt"
	"strings"

	"clivpn/internal/storage"
)

// Phase 5 canonical change-management lifecycle stages.
//
// Primary forward path:
//
//	observed -> proposed -> validated -> lab_tested -> authorized -> executing -> verifying -> committed
//
// Failure / rollback / escalation paths:
//
//	rejected | aborted | outcome_unknown | conflict_detected | rollback_required | rolled_back | manual_intervention_required
const (
	StageObserved   = "observed"
	StageProposed   = "proposed"
	StageValidated  = "validated"
	StageLabTested  = "lab_tested"
	StageAuthorized = "authorized"
	StageExecuting  = "executing"
	StageVerifying  = "verifying"
	StageCommitted  = "committed"

	StageRejected                   = "rejected"
	StageAborted                    = "aborted"
	StageOutcomeUnknown             = "outcome_unknown"
	StageConflictDetected           = "conflict_detected"
	StageRollbackRequired           = "rollback_required"
	StageRolledBack                 = "rolled_back"
	StageManualInterventionRequired = "manual_intervention_required"
)

// Phase 5 preflight and verification failure codes.
const (
	CodeApprovalRequired      = "explicit_approval_required"
	CodePortConflict          = "listener_port_conflict"
	CodeCompatibilityFailed   = "capability_compatibility_failed"
	CodeLabValidationRequired = "lab_validation_required"
	CodeServiceFrozen         = "service_frozen"
	CodeServiceHealthFailed   = "service_health_verification_failed"
	CodeLifecycleInvalid      = "invalid_lifecycle_transition"
	CodeAuthorizationInvalid  = "authorization_invalid"
)

var validStageTransitions = map[string]map[string]bool{
	"": {
		StageObserved:  true,
		StageProposed:  true,
		StageValidated: true,
		StageRejected:  true,
		StageAborted:   true,
	},
	StageObserved: {
		StageProposed:  true,
		StageValidated: true,
		StageRejected:  true,
		StageAborted:   true,
	},
	StageProposed: {
		StageValidated: true,
		StageRejected:  true,
		StageAborted:   true,
	},
	StageValidated: {
		StageLabTested:                  true,
		StageAuthorized:                 true,
		StageExecuting:                  true,
		StageRejected:                   true,
		StageAborted:                    true,
		StageConflictDetected:           true,
		StageManualInterventionRequired: true,
	},
	StageLabTested: {
		StageAuthorized:                 true,
		StageExecuting:                  true,
		StageRejected:                   true,
		StageAborted:                    true,
		StageConflictDetected:           true,
		StageManualInterventionRequired: true,
	},
	StageAuthorized: {
		StageExecuting:                  true,
		StageRejected:                   true,
		StageAborted:                    true,
		StageConflictDetected:           true,
		StageManualInterventionRequired: true,
	},
	StageExecuting: {
		StageVerifying:                  true,
		StageOutcomeUnknown:             true,
		StageConflictDetected:           true,
		StageRollbackRequired:           true,
		StageAborted:                    true,
		StageManualInterventionRequired: true,
	},
	StageVerifying: {
		StageCommitted:                  true,
		StageOutcomeUnknown:             true,
		StageConflictDetected:           true,
		StageRollbackRequired:           true,
		StageManualInterventionRequired: true,
	},
	StageOutcomeUnknown: {
		StageVerifying:                  true,
		StageCommitted:                  true,
		StageConflictDetected:           true,
		StageRollbackRequired:           true,
		StageRolledBack:                 true,
		StageManualInterventionRequired: true,
	},
	StageRollbackRequired: {
		StageRolledBack:                 true,
		StageConflictDetected:           true,
		StageManualInterventionRequired: true,
	},
	StageCommitted: {
		StageRollbackRequired:           true,
		StageRolledBack:                 true,
		StageConflictDetected:           true,
		StageManualInterventionRequired: true,
	},
	StageConflictDetected: {
		StageAborted: true,
	},
	StageManualInterventionRequired: {
		StageAborted: true,
	},
}

// ValidLifecycleTransition reports whether moving from fromStage to toStage is valid.
func ValidLifecycleTransition(fromStage, toStage string) bool {
	if fromStage == toStage {
		return toStage != ""
	}
	next, ok := validStageTransitions[fromStage]
	if !ok {
		return false
	}
	return next[toStage]
}

// LifecycleStageOf returns the canonical Phase 5 change-management lifecycle stage for op,
// computing a deterministic projection for legacy operations that predate the stage column.
func LifecycleStageOf(op storage.Operation) string {
	if s := strings.TrimSpace(op.LifecycleStage); s != "" {
		return s
	}
	return stageForState(op.State, op, "")
}

func stageForState(toState State, op storage.Operation, code string) string {
	switch toState {
	case StatePrepared:
		if strings.TrimSpace(op.AuthorizationRef) != "" {
			return StageAuthorized
		}
		if strings.TrimSpace(op.LabRunID) != "" {
			return StageLabTested
		}
		if s := strings.TrimSpace(op.LifecycleStage); s == StageAuthorized || s == StageLabTested || s == StageValidated {
			return s
		}
		return StageValidated
	case StateApplying:
		return StageExecuting
	case StateVerifying:
		return StageVerifying
	case StateApplied:
		return StageCommitted
	case StateAborted:
		switch code {
		case CodeApprovalRequired, CodePortConflict, CodeCompatibilityFailed,
			CodeLabValidationRequired, CodeServiceFrozen, CodeInboundProtected,
			CodeAuthorizationInvalid:
			return StageRejected
		}
		if op.LifecycleStage == StageRejected {
			return StageRejected
		}
		return StageAborted
	case StateConflictDetected:
		return StageConflictDetected
	case StateVerificationFailed, StateRollingBack:
		return StageRollbackRequired
	case StateOutcomeUnknown, StateReconciling:
		return StageOutcomeUnknown
	case StateRolledBack:
		return StageRolledBack
	case StateRollbackFailed, StateManualInterventionNeeded:
		return StageManualInterventionRequired
	default:
		if s := strings.TrimSpace(op.LifecycleStage); s != "" {
			return s
		}
		return StageObserved
	}
}

func isAutonomousActor(actor string) bool {
	a := strings.ToLower(strings.TrimSpace(actor))
	return a == "" ||
		a == "autopilot" ||
		strings.HasPrefix(a, "autopilot:") ||
		a == "autonomous" ||
		strings.HasPrefix(a, "autonomous:") ||
		a == "system:auto"
}

func (e *Engine) transitionWithStage(op *storage.Operation, to State, toStage, reason, detail string) error {
	from := op.State
	fromStage := op.LifecycleStage
	if fromStage == "" && from != "" {
		fromStage = stageForState(from, *op, "")
	}
	if !CanTransition(from, to) {
		return &ErrInvalidTransition{From: from, To: to}
	}
	if strings.TrimSpace(toStage) == "" {
		toStage = stageForState(to, *op, reason)
	}
	now := e.clock()
	next := *op
	next.State = to
	next.LifecycleStage = toStage
	next.UpdatedAt = now
	tr := storage.Transition{
		OperationID: op.OperationID,
		From:        from,
		To:          to,
		FromStage:   fromStage,
		ToStage:     toStage,
		At:          now,
		Reason:      reason,
		Detail:      truncate(detail, 240),
	}
	if err := e.store.TransitionOperation(next, from, tr); err != nil {
		return err
	}
	*op = next
	e.notifyLifecycleChange(next, detail)
	return nil
}

func (e *Engine) advancePreparedStage(op *storage.Operation, toStage, reason, detail string) error {
	if op.State != StatePrepared {
		return snapshotErr(CodeLifecycleInvalid, "operation %s is in state %q, want prepared", op.OperationID, op.State)
	}
	fromStage := LifecycleStageOf(*op)
	if !ValidLifecycleTransition(fromStage, toStage) {
		return snapshotErr(CodeLifecycleInvalid, "cannot advance lifecycle stage from %q to %q", fromStage, toStage)
	}
	now := e.clock()
	next := *op
	next.LifecycleStage = toStage
	next.UpdatedAt = now
	tr := storage.Transition{
		OperationID: op.OperationID,
		From:        op.State,
		To:          op.State,
		FromStage:   fromStage,
		ToStage:     toStage,
		At:          now,
		Reason:      reason,
		Detail:      truncate(detail, 240),
	}
	if err := e.store.TransitionOperation(next, StatePrepared, tr); err != nil {
		return err
	}
	*op = next
	return nil
}

// RecordLabVerification validates and attaches a completed laboratory validation run
// to a prepared operation, advancing its lifecycle stage to lab_tested.
func (e *Engine) RecordLabVerification(ctx context.Context, ref, labRunID, actor string) (*storage.Operation, error) {
	if strings.TrimSpace(labRunID) == "" {
		return nil, snapshotErr(CodeLabValidationRequired, "lab_run_id is required")
	}
	if strings.TrimSpace(actor) == "" {
		return nil, snapshotErr(CodeAuthorizationInvalid, "operator actor is required to record lab verification")
	}
	op, err := e.Operation(ref)
	if err != nil {
		return nil, err
	}
	if op.State != StatePrepared {
		return &op, snapshotErr(CodeLifecycleInvalid, "operation %s is %q, not prepared", op.OperationID, op.State)
	}
	run, err := e.store.GetLabRun(strings.TrimSpace(labRunID))
	if err != nil {
		return &op, snapshotErr(CodeLabValidationRequired, "lab run %q not found: %v", labRunID, err)
	}
	if strings.TrimSpace(run.FailureCategory) != "" || strings.EqualFold(run.Status, "failed") || strings.EqualFold(run.Status, "rejected") {
		return &op, snapshotErr(CodeLabValidationRequired, "lab run %q did not pass validation (status=%q)", run.LabRunID, run.Status)
	}
	if !run.RealRuntimeValidated && !strings.EqualFold(run.Status, "passed") && !strings.EqualFold(run.Status, "verified") && !strings.EqualFold(run.Status, "completed") {
		return &op, snapshotErr(CodeLabValidationRequired, "lab run %q is incomplete (status=%q)", run.LabRunID, run.Status)
	}
	// If we have a linked digital twin, verify the lab run matches its protocol cleanly.
	if twin, ok, _ := e.store.GetInboundDigitalTwin(op.NodeID, op.InboundID); ok && twin.Protocol != "" {
		if profRev, perr := e.store.GetLabProfileRevision(run.ProfileID, run.ProfileRevision); perr == nil && profRev.Protocol != "" {
			if !strings.EqualFold(strings.TrimSpace(profRev.Protocol), strings.TrimSpace(twin.Protocol)) {
				return &op, snapshotErr(CodeLabValidationRequired, "lab run %q protocol %q does not match inbound protocol %q", run.LabRunID, profRev.Protocol, twin.Protocol)
			}
		}
	}
	op.LabRunID = run.LabRunID
	if err := e.advancePreparedStage(&op, StageLabTested, "lab_verified", fmt.Sprintf("lab_run=%s actor=%s", run.LabRunID, strings.TrimSpace(actor))); err != nil {
		return &op, err
	}
	return &op, nil
}

// AuthorizeOperation records explicit operator approval on a prepared operation,
// advancing its lifecycle stage from validated/lab_tested to authorized.
func (e *Engine) AuthorizeOperation(ctx context.Context, ref, actor, authorizationRef string) (*storage.Operation, error) {
	if isAutonomousActor(actor) {
		return nil, snapshotErr(CodeApprovalRequired, "autonomous actor %q cannot grant operator authorization", actor)
	}
	if err := e.assertNotPaused(ctx); err != nil {
		return nil, err
	}
	op, err := e.Operation(ref)
	if err != nil {
		return nil, err
	}
	if err := e.assertInboundNotProtected(op.NodeID, op.InboundID); err != nil {
		return &op, err
	}
	if err := e.assertServiceNotFrozen(op.NodeID, op.InboundID); err != nil {
		return &op, err
	}
	if op.State != StatePrepared {
		return &op, snapshotErr(CodeLifecycleInvalid, "operation %s is %q, not prepared", op.OperationID, op.State)
	}
	if e.clock().After(op.ExpiresAt) {
		return &op, snapshotErr(CodeOperationExpired, "prepared operation %s expired; prepare a new plan", op.OperationID)
	}
	authRef := strings.TrimSpace(authorizationRef)
	if authRef == "" {
		authRef = "auth:" + op.OperationID + ":" + strings.TrimSpace(actor)
	}
	op.AuthorizationRef = authRef
	if err := e.advancePreparedStage(&op, StageAuthorized, "operator_authorized", fmt.Sprintf("actor=%s ref=%s", strings.TrimSpace(actor), authRef)); err != nil {
		return &op, err
	}
	return &op, nil
}

// RejectPreparedOperation marks a prepared operation as rejected and releases any held lease.
func (e *Engine) RejectPreparedOperation(ctx context.Context, ref, actor, reason string) (*storage.Operation, error) {
	if strings.TrimSpace(actor) == "" {
		return nil, snapshotErr(CodeAuthorizationInvalid, "actor is required to reject an operation")
	}
	op, err := e.Operation(ref)
	if err != nil {
		return nil, err
	}
	if op.State != StatePrepared {
		return &op, snapshotErr(CodeLifecycleInvalid, "operation %s is %q, not prepared", op.OperationID, op.State)
	}
	if lease, ok, lerr := e.store.LockByInbound(op.NodeID, op.InboundID); lerr == nil && ok && lease.OperationID == op.OperationID {
		_, _ = e.store.ReleaseLock(op.NodeID, op.InboundID, lease.LeaseToken)
	}
	if strings.TrimSpace(reason) == "" {
		reason = "rejected by operator " + strings.TrimSpace(actor)
	}
	e.recordError(&op, CodeApprovalRequired, reason)
	if err := e.transitionWithStage(&op, StateAborted, StageRejected, CodeApprovalRequired, reason); err != nil {
		return &op, err
	}
	return &op, nil
}
