package automation

import (
	"encoding/json"
	"strings"
	"time"

	"clivpn/internal/storage"
)

// RecordPlanDecision persists the pre-decision evidence, authorization, actual
// execution result, and rollback state of one recovery operation.
//
// It records a PROPOSED improvement only. A verified improvement requires an
// independent post-change measurement, which is written later by
// RecordVerifiedOutcome; DNS readback and service health prove the change took
// effect, not that performance improved.
func RecordPlanDecision(store *storage.Store, plan storage.RecoveryPlanRecord, inc storage.ServiceIncidentRecord, ep storage.ServiceEndpointRecord, op storage.AutomationOperationRecord, diagID string, now time.Time) error {
	if store == nil || strings.TrimSpace(op.OperationID) == "" {
		return nil
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	baseline, _ := json.Marshal(map[string]any{
		"incident_id":         plan.IncidentID,
		"incident_category":   inc.Category,
		"incident_severity":   inc.Severity,
		"evidence_refs":       plan.EvidenceRefs,
		"evidence_expires_at": inc.EvidenceExpiresAt,
		"last_observed_at":    inc.LastObservedAt,
		"planned_action":      plan.ProposedAction,
		"target_hostname":     plan.TargetHostname,
		"target_destination":  plan.TargetDestination,
		"risk_level":          plan.RiskLevel,
	})
	validation, _ := json.Marshal(map[string]any{
		"policy_eligible":      plan.PolicyEligible,
		"policy_reason":        plan.RejectionReason,
		"automation_mode":      plan.AutomationMode,
		"approved_by":          plan.ApprovedBy,
		"approved_at":          plan.ApprovedAt,
		"independent_verifier": true,
	})
	post, _ := json.Marshal(map[string]any{
		"operation_status":  op.Status,
		"dns_readback_ok":   op.DNSReadbackOK,
		"service_health_ok": op.ServiceHealthOK,
		"error_code":        op.ErrorCode,
		"rollback_verified": op.RollbackVerified,
	})
	quality := storage.DecisionEvidenceUnverified
	impact := "unverified: no independent performance measurement yet"
	state := storage.DecisionImprovementProposed
	switch op.Status {
	case storage.AutoStateRecovered:
		if op.DNSReadbackOK && op.ServiceHealthOK {
			quality = storage.DecisionEvidenceVerified
		}
	case storage.AutoStateRolledBack:
		state = storage.DecisionImprovementRolledBack
		impact = "rolled_back: change did not verify"
	case storage.AutoStateOutcomeUnknown, storage.AutoStateManualInterventionReq:
		quality = storage.DecisionEvidenceMissing
	}
	if !inc.EvidenceExpiresAt.IsZero() && now.After(inc.EvidenceExpiresAt) {
		quality = storage.DecisionEvidenceStale
	}
	auth := strings.TrimSpace(plan.ApprovedBy)
	if auth == "" {
		auth = "mode:" + strings.TrimSpace(plan.AutomationMode)
	}
	rec := storage.DecisionMemoryRecord{
		DecisionID:        "operation:" + op.OperationID,
		Source:            storage.DecisionSourceAutomationPlan,
		ResourceKind:      "dns_endpoint",
		ResourceKey:       ep.ServiceID,
		ConfigRevision:    ep.ConfigRevision,
		MeasurementScope:  "dns_failover",
		ISPFamily:         inc.ISPScope,
		Objective:         "",
		BaselineJSON:      string(baseline),
		ProposedChange:    plan.ProposedAction,
		ValidationJSON:    string(validation),
		ExecutionOutcome:  op.Status,
		PostChangeJSON:    string(post),
		ReliabilityImpact: impact,
		RollbackOutcome:   op.ErrorCode,
		EvidenceQuality:   quality,
		OperatorDecision:  storage.DecisionOperatorApproved,
		DecidedAt:         now,
		OperationID:       op.OperationID,
		IncidentID:        plan.IncidentID,
		DiagnosisID:       diagID,
		AuthorizationRef:  auth,
		ImprovementState:  state,
		OutcomeVerified:   false,
		RollbackVerified:  op.RollbackVerified,
		CreatedAt:         now,
		UpdatedAt:         now,
	}
	return store.UpsertDecisionMemory(rec)
}

// RecordPlanRejection remembers a refused decision so the same action is not
// silently re-proposed without new evidence.
func RecordPlanRejection(store *storage.Store, plan storage.RecoveryPlanRecord, actor, reason string, now time.Time) error {
	if store == nil {
		return nil
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	validation, _ := json.Marshal(map[string]any{"rejection_reason": reason, "actor": actor, "policy_eligible": plan.PolicyEligible})
	rec := storage.DecisionMemoryRecord{
		DecisionID:        "plan-rejected:" + plan.PlanID,
		Source:            storage.DecisionSourceAutomationPlan,
		ResourceKind:      "dns_endpoint",
		ResourceKey:       plan.ServiceID,
		BaselineJSON:      "{}",
		ProposedChange:    plan.ProposedAction,
		ValidationJSON:    string(validation),
		ExecutionOutcome:  "rejected",
		ReliabilityImpact: "not_executed",
		EvidenceQuality:   storage.DecisionEvidenceUnverified,
		OperatorDecision:  storage.DecisionOperatorRejected,
		DecidedAt:         now,
		IncidentID:        plan.IncidentID,
		AuthorizationRef:  actor,
		ImprovementState:  storage.DecisionImprovementRejected,
		CreatedAt:         now,
		UpdatedAt:         now,
	}
	return store.UpsertDecisionMemory(rec)
}

// RecordRollbackDecision updates the original decision with the verified
// rollback result instead of creating a second, disconnected history.
func RecordRollbackDecision(store *storage.Store, op storage.AutomationOperationRecord, now time.Time) error {
	if store == nil || strings.TrimSpace(op.OperationID) == "" {
		return nil
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	id := "operation:" + op.OperationID
	rec, err := store.GetDecisionMemory(id)
	if err != nil {
		rec = storage.DecisionMemoryRecord{DecisionID: id, OperationID: op.OperationID, CreatedAt: now}
	}
	rec.RollbackOutcome = op.Status
	rec.RollbackVerified = op.RollbackVerified
	rec.ImprovementState = storage.DecisionImprovementRolledBack
	rec.ReliabilityImpact = "rolled_back: no improvement claimed"
	if op.RollbackVerified {
		rec.EvidenceQuality = storage.DecisionEvidenceVerified
	}
	rec.UpdatedAt = now
	return store.UpsertDecisionMemory(rec)
}

// RecordVerifiedOutcome attaches an independently measured outcome to an
// existing decision. Only a measured, non-regressed result may set
// OutcomeVerified and ImprovementState=verified.
func RecordVerifiedOutcome(store *storage.Store, operationID, impact string, verified bool, evidenceJSON string, now time.Time) error {
	if store == nil || strings.TrimSpace(operationID) == "" {
		return nil
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	rec, err := store.GetDecisionMemory("operation:" + operationID)
	if err != nil {
		return err
	}
	rec.PostChangeJSON = evidenceJSON
	rec.ReliabilityImpact = impact
	rec.OutcomeVerified = verified
	if verified {
		rec.ImprovementState = storage.DecisionImprovementVerified
	} else if rec.ImprovementState == storage.DecisionImprovementProposed {
		rec.ImprovementState = storage.DecisionImprovementIneffective
	}
	rec.UpdatedAt = now
	return store.UpsertDecisionMemory(rec)
}

// SuppressingDecision reports whether an identical action was already rejected
// or proven ineffective at or after since, i.e. without new evidence.
func SuppressingDecision(records []storage.DecisionMemoryRecord, action string, since time.Time) (storage.DecisionMemoryRecord, bool) {
	action = strings.TrimSpace(action)
	for _, r := range records {
		if strings.TrimSpace(r.ProposedChange) != action {
			continue
		}
		switch r.ImprovementState {
		case storage.DecisionImprovementRejected, storage.DecisionImprovementIneffective, storage.DecisionImprovementRegressed:
		default:
			continue
		}
		if !since.IsZero() && r.DecidedAt.Before(since) {
			// Older evidence may be superseded by the current episode.
			continue
		}
		return r, true
	}
	return storage.DecisionMemoryRecord{}, false
}
