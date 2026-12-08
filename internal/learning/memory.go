package learning

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	"clivpn/internal/storage"
)

// Normalized effectiveness outcomes for one remembered decision.
const (
	OutcomeImprovedVerified   = "improved_verified"
	OutcomeImprovedUnverified = "improved_unverified"
	OutcomeRegressed          = "regressed"
	OutcomeIneffective        = "ineffective"
	OutcomeRolledBack         = "rolled_back"
	OutcomeRejected           = "rejected"
	OutcomePending            = "pending"
	OutcomeUnverified         = "unverified"
)

// SyncResult reports one idempotent decision-memory projection run.
type SyncResult struct {
	Scanned  int      `json:"scanned"`
	Upserted int      `json:"upserted"`
	Skipped  int      `json:"skipped"`
	Errors   []string `json:"errors,omitempty"`
}

func decisionMemoryID(source, key string) string {
	sum := sha256.Sum256([]byte(source + "|" + strings.TrimSpace(key)))
	return "dec-" + hex.EncodeToString(sum[:10])
}

func mustJSON(v any) string {
	raw, err := json.Marshal(v)
	if err != nil {
		return "{}"
	}
	return string(raw)
}

func cohortOf(ispScope string) string {
	parts := strings.FieldsFunc(ispScope, func(r rune) bool { return r == ',' || r == '|' || r == '/' || r == ';' })
	seen := map[string]bool{}
	var out []string
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p == "" || seen[strings.ToLower(p)] {
			continue
		}
		seen[strings.ToLower(p)] = true
		out = append(out, p)
	}
	sort.Strings(out)
	return strings.Join(out, ",")
}

func evidenceQualityOf(inc storage.ServiceIncidentRecord, verified bool, now time.Time) string {
	if verified {
		return storage.DecisionEvidenceVerified
	}
	switch {
	case inc.EvidenceExpiresAt.IsZero():
		return storage.DecisionEvidenceMissing
	case now.After(inc.EvidenceExpiresAt):
		return storage.DecisionEvidenceStale
	default:
		return storage.DecisionEvidenceUnverified
	}
}

// SyncDecisionMemory projects the authoritative recovery-plan and remediation ledgers into
// decision memory. It is idempotent: stable decision IDs mean a restart or repeated run
// updates the same rows instead of duplicating history, and the original creation time is
// preserved.
func SyncDecisionMemory(store *storage.Store, objective string, now time.Time) (SyncResult, error) {
	res := SyncResult{}
	if store == nil {
		return res, fmt.Errorf("store is required")
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}

	plans, err := store.ListRecoveryPlans("", 500)
	if err != nil {
		res.Errors = append(res.Errors, "recovery_plans_unreadable")
	}
	opByPlan := map[string]storage.AutomationOperationRecord{}
	if ops, oerr := store.ListAutomationOperations("", 500); oerr == nil {
		for _, op := range ops {
			if op.PlanID == "" {
				continue
			}
			if _, exists := opByPlan[op.PlanID]; !exists {
				opByPlan[op.PlanID] = op
			}
		}
	}
	for _, plan := range plans {
		res.Scanned++
		if strings.TrimSpace(plan.PlanID) == "" {
			res.Skipped++
			continue
		}
		ep, _ := store.GetServiceEndpoint(plan.ServiceID)
		inc, _ := store.GetServiceIncident(plan.IncidentID)
		op, hasOp := opByPlan[plan.PlanID]
		verified := hasOp && op.DNSReadbackOK && op.ServiceHealthOK
		reliability := "unverified"
		rollback := ""
		switch {
		case hasOp && op.RollbackVerified:
			reliability = "rolled_back_verified"
			rollback = "verified_rollback"
		case hasOp && (rollbackRequiredStatus(op.Status) || op.Status == storage.AutoStateOutcomeUnknown):
			reliability = "rollback_required"
			rollback = "rollback_required"
		case hasOp && op.Status == storage.AutoStateRolledBack:
			reliability = "rolled_back_unverified"
			rollback = "rolled_back_unverified"
		case hasOp && op.Status == storage.AutoStateRecovered && verified:
			reliability = "verified_healthy"
		case hasOp && op.Status != "":
			reliability = "unverified_" + op.Status
		}
		operator := storage.DecisionOperatorPending
		switch plan.Status {
		case "approved":
			operator = storage.DecisionOperatorApproved
		case "rejected":
			operator = storage.DecisionOperatorRejected
		}
		decidedAt := plan.CreatedAt
		if !plan.ApprovedAt.IsZero() {
			decidedAt = plan.ApprovedAt
		}
		if hasOp && !op.CompletedAt.IsZero() {
			decidedAt = op.CompletedAt
		}
		resourceKey := strings.TrimSpace(ep.ServiceID)
		if ep.NodeID != "" {
			resourceKey = fmt.Sprintf("%s|%d", ep.NodeID, ep.InboundID)
		}
		rec := storage.DecisionMemoryRecord{
			DecisionID:       decisionMemoryID(storage.DecisionSourceAutomationPlan, plan.PlanID),
			Source:           storage.DecisionSourceAutomationPlan,
			ResourceKind:     "service_endpoint",
			ResourceKey:      resourceKey,
			ConfigRevision:   ep.ConfigRevision,
			MeasurementScope: "service_endpoint",
			ISPFamily:        cohortOf(inc.ISPScope),
			Objective:        strings.TrimSpace(objective),
			BaselineJSON: mustJSON(map[string]any{
				"incident_category":   inc.Category,
				"severity":            inc.Severity,
				"confirmation_count":  inc.ConfirmationCount,
				"icmp_only":           inc.ICMPOnly,
				"evidence_ref_count":  len(inc.EvidenceRefs),
				"evidence_expires_at": inc.EvidenceExpiresAt,
				"policy_mode":         plan.AutomationMode,
			}),
			ProposedChange: plan.ProposedAction,
			ValidationJSON: mustJSON(map[string]any{
				"policy_eligible": plan.PolicyEligible,
				// Only the fact of a rejection is remembered. Rejection text can contain
				// an operator identity ("rejected by <actor>") and is not needed for
				// learning, so it is deliberately not persisted.
				"rejection_recorded": strings.TrimSpace(plan.RejectionReason) != "",
				"risk_level":         plan.RiskLevel,
				"target_hostname":    plan.TargetHostname,
				"verification_reqs":  plan.VerificationReqs,
				"rollback_reqs":      plan.RollbackReqs,
				"plan_status":        plan.Status,
				"expires_at":         plan.ExpiresAt,
			}),
			ExecutionOutcome:  "not_executed",
			PostChangeJSON:    mustJSON(map[string]any{"dns_readback_ok": false, "service_health_ok": false}),
			ReliabilityImpact: reliability,
			RollbackOutcome:   rollback,
			EvidenceQuality:   evidenceQualityOf(inc, verified, now),
			OperatorDecision:  operator,
			DecidedAt:         decidedAt,
			CreatedAt:         decidedAt,
			UpdatedAt:         now,
		}
		if hasOp {
			rec.OperationID = op.OperationID
			rec.ExecutionOutcome = op.Status
			rec.PostChangeJSON = mustJSON(map[string]any{
				"dns_readback_ok":                    op.DNSReadbackOK,
				"service_health_ok":                  op.ServiceHealthOK,
				"observed_revision_matches_expected": op.ExpectedRevision != "" && op.ObservedRevision == op.ExpectedRevision,
				"restored_revision_present":          op.RestoredRevision != "",
			})
		}
		if err := store.UpsertDecisionMemory(rec); err != nil {
			res.Errors = append(res.Errors, "plan_upsert_failed")
			continue
		}
		res.Upserted++
	}

	rems, rerr := store.Operations(500)
	if rerr != nil {
		res.Errors = append(res.Errors, "remediation_operations_unreadable")
	}
	for _, op := range rems {
		res.Scanned++
		if strings.TrimSpace(op.OperationID) == "" {
			res.Skipped++
			continue
		}
		reliability := "unverified"
		rollback := ""
		switch {
		case !op.RollbackVerifiedAt.IsZero():
			reliability = "rolled_back_verified"
			rollback = "verified_rollback"
		case op.State == storage.StateRolledBack:
			reliability = "rolled_back_unverified"
			rollback = "rolled_back_unverified"
		case op.State == storage.StateRollbackFailed || op.State == storage.StateManualInterventionNeeded || op.State == storage.StateConflictDetected:
			reliability = "rollback_required"
			rollback = "rollback_required"
		case op.State == storage.StateApplied && !op.VerifiedAt.IsZero():
			reliability = "verified_healthy"
		case op.State != "":
			reliability = "unverified_" + op.State
		}
		operator := storage.DecisionOperatorSystem
		switch {
		case strings.TrimSpace(op.AuthorizationRef) != "":
			operator = storage.DecisionOperatorApproved
		case op.State == storage.StatePrepared:
			operator = storage.DecisionOperatorPending
		}
		revision := op.ObservedRevision
		if revision == "" {
			revision = op.BeforeRevision
		}
		evidence := storage.DecisionEvidenceUnverified
		if !op.VerifiedAt.IsZero() {
			evidence = storage.DecisionEvidenceVerified
		} else if op.State == storage.StatePrepared {
			evidence = storage.DecisionEvidenceMissing
		}
		rec := storage.DecisionMemoryRecord{
			DecisionID:       decisionMemoryID(storage.DecisionSourceRemediation, op.OperationID),
			Source:           storage.DecisionSourceRemediation,
			ResourceKind:     "inbound",
			ResourceKey:      fmt.Sprintf("%s|%d", op.NodeID, op.InboundID),
			ConfigRevision:   revision,
			MeasurementScope: "inbound_listener",
			Objective:        strings.TrimSpace(objective),
			BaselineJSON: mustJSON(map[string]any{
				"before_revision_present": op.BeforeRevision != "",
				"attempt_count":           op.AttemptCount,
				"snapshot_schema_version": op.SnapshotSchemaVersion,
			}),
			ProposedChange: op.Action,
			ValidationJSON: mustJSON(map[string]any{
				"rollback_eligible":         op.RollbackEligible(),
				"lifecycle_stage":           op.LifecycleStage,
				"authorization_ref_present": op.AuthorizationRef != "",
				"lab_run_present":           op.LabRunID != "",
				"port_plan_present":         op.PortPlanJSON != "",
			}),
			ExecutionOutcome: op.State,
			PostChangeJSON: mustJSON(map[string]any{
				"verified_at_present":       !op.VerifiedAt.IsZero(),
				"service_health_status":     op.ServiceHealthStatus,
				"restored_revision_present": op.RestoredRevision != "",
			}),
			ReliabilityImpact: reliability,
			RollbackOutcome:   rollback,
			EvidenceQuality:   evidence,
			OperatorDecision:  operator,
			DecidedAt:         op.UpdatedAt,
			OperationID:       op.OperationID,
			CreatedAt:         op.CreatedAt,
			UpdatedAt:         now,
		}
		if err := store.UpsertDecisionMemory(rec); err != nil {
			res.Errors = append(res.Errors, "remediation_upsert_failed")
			continue
		}
		res.Upserted++
	}
	return res, nil
}

func rollbackRequiredStatus(status string) bool {
	switch status {
	case storage.AutoStateRollbackRequired, storage.AutoStateConflictDetected,
		storage.AutoStateManualInterventionReq:
		return true
	default:
		return false
	}
}

type postChangeObservation struct {
	DNSReadbackOK     bool `json:"dns_readback_ok"`
	ServiceHealthOK   bool `json:"service_health_ok"`
	ObservedRevMatch  bool `json:"observed_revision_matches_expected"`
	VerifiedAtPresent bool `json:"verified_at_present"`
}

// Effectiveness is the normalized evaluation of one remembered decision.
type Effectiveness struct {
	DecisionID        string `json:"decision_id"`
	Outcome           string `json:"outcome"`
	Verified          bool   `json:"verified"`
	ReliabilityImpact string `json:"reliability_impact"`
	EvidenceQuality   string `json:"evidence_quality"`
}

// EvaluateDecision classifies one decision from its recorded outcome. It never upgrades a
// result to "improved" without independent post-change verification.
func EvaluateDecision(r storage.DecisionMemoryRecord) Effectiveness {
	e := Effectiveness{
		DecisionID:        r.DecisionID,
		ReliabilityImpact: r.ReliabilityImpact,
		EvidenceQuality:   r.EvidenceQuality,
	}
	var post postChangeObservation
	_ = json.Unmarshal([]byte(r.PostChangeJSON), &post)
	verified := (post.DNSReadbackOK && post.ServiceHealthOK) || post.VerifiedAtPresent
	switch {
	case r.OperatorDecision == storage.DecisionOperatorRejected:
		e.Outcome = OutcomeRejected
	case strings.Contains(r.RollbackOutcome, "verified"):
		e.Outcome = OutcomeRolledBack
		e.Verified = true
	case strings.Contains(r.RollbackOutcome, "rollback"):
		e.Outcome = OutcomeIneffective
	case strings.Contains(r.ReliabilityImpact, "rollback_required") || strings.Contains(r.ReliabilityImpact, "outcome_unknown"):
		e.Outcome = OutcomeIneffective
	case strings.Contains(r.ReliabilityImpact, "rolled_back"):
		e.Outcome = OutcomeRolledBack
	case r.ExecutionOutcome == storage.AutoStateRecovered || r.ExecutionOutcome == storage.StateApplied:
		if verified {
			e.Outcome = OutcomeImprovedVerified
			e.Verified = true
		} else {
			e.Outcome = OutcomeImprovedUnverified
		}
	case r.ExecutionOutcome == storage.AutoStateAborted || r.ExecutionOutcome == storage.StateAborted ||
		r.ExecutionOutcome == storage.StateVerificationFailed || strings.Contains(r.ExecutionOutcome, "failed"):
		e.Outcome = OutcomeRegressed
	case r.ExecutionOutcome == "" || r.ExecutionOutcome == "not_executed":
		if r.OperatorDecision == storage.DecisionOperatorPending {
			e.Outcome = OutcomePending
		} else {
			e.Outcome = OutcomeUnverified
		}
	default:
		e.Outcome = OutcomeUnverified
	}
	return e
}

// CohortStats aggregates decisions by ISP cohort and performance objective.
type CohortStats struct {
	ISPFamily   string `json:"isp_family"`
	Objective   string `json:"objective"`
	Total       int    `json:"total"`
	Improved    int    `json:"improved"`
	Regressed   int    `json:"regressed"`
	RolledBack  int    `json:"rolled_back"`
	Rejected    int    `json:"rejected"`
	Ineffective int    `json:"ineffective"`
}

// ActionStats aggregates effectiveness by proposed action.
type ActionStats struct {
	Action      string `json:"action"`
	Attempted   int    `json:"attempted"`
	Improved    int    `json:"improved"`
	Regressed   int    `json:"regressed"`
	Ineffective int    `json:"ineffective"`
	Rejected    int    `json:"rejected"`
	RolledBack  int    `json:"rolled_back"`
}

// RejectionPattern is a repeatedly rejected recommendation.
type RejectionPattern struct {
	ResourceKey string `json:"resource_key"`
	Action      string `json:"action"`
	Count       int    `json:"count"`
}

// DecisionStats is the deterministic evaluation of decision memory.
type DecisionStats struct {
	Total                int                `json:"total"`
	Decided              int                `json:"decided"`
	Pending              int                `json:"pending"`
	ImprovedVerified     int                `json:"improved_verified"`
	ImprovedUnverified   int                `json:"improved_unverified"`
	Regressed            int                `json:"regressed"`
	Ineffective          int                `json:"ineffective"`
	RolledBack           int                `json:"rolled_back"`
	VerifiedRollbacks    int                `json:"verified_rollbacks"`
	Rejected             int                `json:"rejected"`
	Unverified           int                `json:"unverified"`
	RollbackFrequencyPct float64            `json:"rollback_frequency_pct"`
	RepeatedlyRejected   int                `json:"repeatedly_rejected"`
	Cohorts              []CohortStats      `json:"cohorts,omitempty"`
	Actions              []ActionStats      `json:"actions,omitempty"`
	IneffectiveActions   []string           `json:"ineffective_actions,omitempty"`
	RepeatedRejections   []RejectionPattern `json:"repeated_rejections,omitempty"`
}

// AnalyzeDecisionMemory evaluates previous recommendations: verified improvements,
// ineffective or repeatedly rejected changes, and rollback frequency.
func AnalyzeDecisionMemory(records []storage.DecisionMemoryRecord) DecisionStats {
	st := DecisionStats{Total: len(records)}
	cohorts := map[string]*CohortStats{}
	actions := map[string]*ActionStats{}
	rejections := map[string]*RejectionPattern{}
	for _, r := range records {
		e := EvaluateDecision(r)
		switch e.Outcome {
		case OutcomePending:
			st.Pending++
		default:
			st.Decided++
		}
		switch e.Outcome {
		case OutcomeImprovedVerified:
			st.ImprovedVerified++
		case OutcomeImprovedUnverified:
			st.ImprovedUnverified++
		case OutcomeRegressed:
			st.Regressed++
		case OutcomeIneffective:
			st.Ineffective++
		case OutcomeRolledBack:
			st.RolledBack++
			if strings.Contains(r.RollbackOutcome, "verified") {
				st.VerifiedRollbacks++
			}
		case OutcomeRejected:
			st.Rejected++
		case OutcomeUnverified:
			st.Unverified++
		}
		ck := r.ISPFamily + "|" + r.Objective
		c := cohorts[ck]
		if c == nil {
			c = &CohortStats{ISPFamily: r.ISPFamily, Objective: r.Objective}
			cohorts[ck] = c
		}
		c.Total++
		switch e.Outcome {
		case OutcomeImprovedVerified, OutcomeImprovedUnverified:
			c.Improved++
		case OutcomeRegressed:
			c.Regressed++
		case OutcomeIneffective:
			c.Ineffective++
		case OutcomeRolledBack:
			c.RolledBack++
		case OutcomeRejected:
			c.Rejected++
		}
		ak := r.ProposedChange
		if ak == "" {
			ak = "unknown"
		}
		a := actions[ak]
		if a == nil {
			a = &ActionStats{Action: ak}
			actions[ak] = a
		}
		a.Attempted++
		switch e.Outcome {
		case OutcomeImprovedVerified, OutcomeImprovedUnverified:
			a.Improved++
		case OutcomeRegressed:
			a.Regressed++
		case OutcomeIneffective:
			a.Ineffective++
		case OutcomeRolledBack:
			a.RolledBack++
		case OutcomeRejected:
			a.Rejected++
		}
		if e.Outcome == OutcomeRejected {
			rk := r.ResourceKey + "|" + ak
			p := rejections[rk]
			if p == nil {
				p = &RejectionPattern{ResourceKey: r.ResourceKey, Action: ak}
				rejections[rk] = p
			}
			p.Count++
		}
	}
	if st.Decided > 0 {
		st.RollbackFrequencyPct = float64(st.RolledBack) / float64(st.Decided) * 100
	}
	for _, c := range cohorts {
		st.Cohorts = append(st.Cohorts, *c)
	}
	sort.Slice(st.Cohorts, func(i, j int) bool {
		if st.Cohorts[i].ISPFamily != st.Cohorts[j].ISPFamily {
			return st.Cohorts[i].ISPFamily < st.Cohorts[j].ISPFamily
		}
		return st.Cohorts[i].Objective < st.Cohorts[j].Objective
	})
	for _, a := range actions {
		st.Actions = append(st.Actions, *a)
		if (a.Ineffective+a.Regressed) >= 2 && (a.Ineffective+a.Regressed) >= a.Improved {
			st.IneffectiveActions = append(st.IneffectiveActions, a.Action)
		}
	}
	sort.Slice(st.Actions, func(i, j int) bool { return st.Actions[i].Action < st.Actions[j].Action })
	sort.Strings(st.IneffectiveActions)
	for _, p := range rejections {
		if p.Count >= 2 {
			st.RepeatedRejections = append(st.RepeatedRejections, *p)
		}
	}
	sort.Slice(st.RepeatedRejections, func(i, j int) bool {
		if st.RepeatedRejections[i].Count != st.RepeatedRejections[j].Count {
			return st.RepeatedRejections[i].Count > st.RepeatedRejections[j].Count
		}
		return st.RepeatedRejections[i].ResourceKey < st.RepeatedRejections[j].ResourceKey
	})
	st.RepeatedlyRejected = len(st.RepeatedRejections)
	return st
}
