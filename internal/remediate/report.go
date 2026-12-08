package remediate

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"clivpn/internal/storage"
)

// Report is the structured, secret-free audit record of one operation.
//
// It never contains a full inbound configuration, a UUID, a password or a
// private key: the intended change is rendered only as a redacted diff of the
// fields this release is allowed to change.
type Report struct {
	OperationID    string    `json:"operation_id"`
	LogID          int64     `json:"log_id"`
	Action         string    `json:"action"`
	NodeID         string    `json:"node_id"`
	InboundID      int       `json:"inbound_id"`
	Actor          string    `json:"actor"`
	CreatedAt      time.Time `json:"created_at"`
	UpdatedAt      time.Time `json:"updated_at"`
	State          string    `json:"state"`
	LifecycleStage string    `json:"lifecycle_stage"`

	BeforeRevision   string `json:"before_revision,omitempty"`
	ObservedRevision string `json:"observed_revision,omitempty"`
	RestoredRevision string `json:"restored_revision,omitempty"`

	SnapshotValidated        bool   `json:"snapshot_validated"`
	SnapshotSchemaVersion    int    `json:"snapshot_schema_version"`
	SnapshotKeyID            string `json:"snapshot_key_id,omitempty"`
	SnapshotRollbackEligible bool   `json:"snapshot_rollback_eligible"`

	RedactedDiff string `json:"redacted_diff,omitempty"`

	LockStatus              string    `json:"lock_status"`
	MCPOutcome              string    `json:"mcp_outcome"`
	VerificationStatus      string    `json:"verification_status"`
	ServiceHealthStatus     string    `json:"service_health_status,omitempty"`
	ServiceHealthVerifiedAt time.Time `json:"service_health_verified_at,omitempty"`
	RollbackStatus          string    `json:"rollback_status"`
	AuthorizationRef        string    `json:"authorization_ref,omitempty"`
	LabRunID                string    `json:"lab_run_id,omitempty"`

	PortPlan     *PortResourcePlan       `json:"port_plan,omitempty"`
	ImpactReport *DependencyImpactReport `json:"impact_report,omitempty"`

	ErrorCode    string `json:"error_code,omitempty"`
	ErrorDetail  string `json:"error_detail,omitempty"`
	AttemptCount int    `json:"attempt_count"`

	RecoveryRequirement string               `json:"recovery_requirement,omitempty"`
	Transitions         []storage.Transition `json:"transitions,omitempty"`
}

// Report builds the audit record of one operation.
func (e *Engine) Report(ref string) (Report, error) {
	op, err := e.resolveOperation(ref)
	if err != nil {
		return Report{}, err
	}
	rep := Report{
		OperationID:              op.OperationID,
		LogID:                    op.ID,
		Action:                   op.Action,
		NodeID:                   op.NodeID,
		InboundID:                op.InboundID,
		Actor:                    op.Actor,
		CreatedAt:                op.CreatedAt,
		UpdatedAt:                op.UpdatedAt,
		State:                    op.State,
		LifecycleStage:           LifecycleStageOf(op),
		BeforeRevision:           op.BeforeRevision,
		ObservedRevision:         op.ObservedRevision,
		RestoredRevision:         op.RestoredRevision,
		SnapshotSchemaVersion:    op.SnapshotSchemaVersion,
		SnapshotKeyID:            op.SnapshotKeyID,
		SnapshotRollbackEligible: op.RollbackEligible(),
		ServiceHealthStatus:      op.ServiceHealthStatus,
		ServiceHealthVerifiedAt:  op.ServiceHealthVerifiedAt,
		AuthorizationRef:         op.AuthorizationRef,
		LabRunID:                 op.LabRunID,
		ErrorCode:                op.ErrorCode,
		ErrorDetail:              op.ErrorDetail,
		AttemptCount:             op.AttemptCount,
	}
	if strings.TrimSpace(op.PortPlanJSON) != "" {
		var pp PortResourcePlan
		if json.Unmarshal([]byte(op.PortPlanJSON), &pp) == nil {
			rep.PortPlan = &pp
		}
	}
	if strings.TrimSpace(op.ImpactJSON) != "" {
		var imp DependencyImpactReport
		if json.Unmarshal([]byte(op.ImpactJSON), &imp) == nil {
			rep.ImpactReport = &imp
		}
	}
	rep.SnapshotValidated = op.SnapshotSchemaVersion == storage.SnapshotSchemaVersion &&
		op.BeforeSHA256 != "" && op.BeforeRevision != ""

	// Redacted intended diff. A snapshot that cannot be opened is reported as
	// unavailable rather than partially rendered.
	if before, err := e.loadSnapshot(&op); err == nil {
		if after, err := e.loadExpectedAfter(&op); err == nil {
			rep.RedactedDiff = Diff(before.Raw, after)
		} else {
			rep.RedactedDiff = "  (intended after-state unavailable)\n"
		}
	} else {
		rep.RedactedDiff = "  (snapshot unavailable: " + err.Error() + ")\n"
	}

	rep.LockStatus = e.lockStatus(op)
	rep.MCPOutcome = mcpOutcome(op)
	rep.VerificationStatus = verificationStatus(op)
	rep.RollbackStatus = rollbackStatus(op)
	rep.RecoveryRequirement = recoveryRequirement(op)

	if transitions, err := e.store.Transitions(op.OperationID); err == nil {
		rep.Transitions = transitions
	}
	return rep, nil
}

func (e *Engine) lockStatus(op storage.Operation) string {
	l, ok, err := e.store.LockByInbound(op.NodeID, op.InboundID)
	if err != nil {
		return "unknown (" + err.Error() + ")"
	}
	if !ok {
		return "not held"
	}
	if l.OperationID == op.OperationID {
		return fmt.Sprintf("held by this operation (expires %s)", l.ExpiresAt.UTC().Format(time.RFC3339))
	}
	return fmt.Sprintf("held by operation %s", l.OperationID)
}

func mcpOutcome(op storage.Operation) string {
	switch op.State {
	case StateApplied:
		if op.ErrorCode == "update_reported_error_but_verified" {
			return "update reported an error, but the intended state was verified live"
		}
		return "update accepted and verified"
	case StateOutcomeUnknown, StateReconciling:
		return "ambiguous: the remote outcome was not established"
	case StateVerificationFailed, StateManualInterventionNeeded:
		return "update outcome rejected by read-back verification"
	case StateAborted:
		return "no update transmitted"
	case StateRolledBack:
		return "update applied then compensated"
	case StateRollbackFailed:
		return "update applied; compensation failed"
	case StateConflictDetected:
		return "update not transmitted; live configuration drifted"
	case StatePrepared:
		return "no update transmitted"
	default:
		return op.State
	}
}

func verificationStatus(op storage.Operation) string {
	if !op.VerifiedAt.IsZero() {
		return "configuration read-back verified at " + op.VerifiedAt.UTC().Format(time.RFC3339) +
			" (scope=" + ScopeConfigurationReadBack + "; does not prove runtime health or ISP performance)"
	}
	switch op.State {
	case StateVerificationFailed, StateManualInterventionNeeded:
		return "configuration read-back FAILED"
	case StateOutcomeUnknown, StateReconciling:
		return "not verified: remote state unknown"
	case StateAborted, StatePrepared:
		return "not applicable: no mutation transmitted"
	default:
		return "not verified"
	}
}

func rollbackStatus(op storage.Operation) string {
	if !op.RollbackVerifiedAt.IsZero() {
		return "restored and verified at " + op.RollbackVerifiedAt.UTC().Format(time.RFC3339)
	}
	switch op.State {
	case StateRolledBack:
		return "rolled back (verification time not recorded)"
	case StateRollingBack:
		return "rollback in progress"
	case StateRollbackFailed:
		return "rollback FAILED"
	case StateManualInterventionNeeded:
		return "rollback not completed; manual intervention required"
	default:
		return "no rollback performed"
	}
}

func recoveryRequirement(op storage.Operation) string {
	switch op.State {
	case StateManualInterventionNeeded:
		return "manual reconciliation required; further mutations on this inbound are blocked until " +
			"'clivpn remediate clear-block " + op.OperationID + "'"
	case StateConflictDetected:
		return "a fresh preparation is required; further mutations on this inbound are blocked until " +
			"'clivpn remediate clear-block " + op.OperationID + "'"
	case StateRollbackFailed:
		return "rollback verification failed; reconcile by hand, then clear the block"
	case StateOutcomeUnknown, StateReconciling:
		return "run 'clivpn remediate reconcile' to resolve the ambiguous outcome"
	default:
		return ""
	}
}

// Render returns a deterministic, secret-free operator report.
func (r Report) Render() string {
	var b strings.Builder
	fmt.Fprintf(&b, "operation:   %s (remediation_log id=%d)\n", r.OperationID, r.LogID)
	fmt.Fprintf(&b, "action:      %s on %s/%d\n", r.Action, r.NodeID, r.InboundID)
	fmt.Fprintf(&b, "actor:       %s\n", r.Actor)
	fmt.Fprintf(&b, "created:     %s\n", r.CreatedAt.UTC().Format(time.RFC3339))
	fmt.Fprintf(&b, "updated:     %s\n", r.UpdatedAt.UTC().Format(time.RFC3339))
	fmt.Fprintf(&b, "state:       %s\n", r.State)
	fmt.Fprintf(&b, "stage:       %s\n", r.LifecycleStage)
	if r.AuthorizationRef != "" {
		fmt.Fprintf(&b, "auth_ref:    %s\n", r.AuthorizationRef)
	}
	if r.LabRunID != "" {
		fmt.Fprintf(&b, "lab_run_id:  %s\n", r.LabRunID)
	}
	fmt.Fprintf(&b, "attempts:    %d\n", r.AttemptCount)
	fmt.Fprintf(&b, "snapshot:    validated=%v schema=%d key=%s rollback_eligible=%v\n",
		r.SnapshotValidated, r.SnapshotSchemaVersion, r.SnapshotKeyID, r.SnapshotRollbackEligible)
	fmt.Fprintf(&b, "revisions:   before=%s observed=%s restored=%s\n",
		orDash(r.BeforeRevision), orDash(r.ObservedRevision), orDash(r.RestoredRevision))
	fmt.Fprintf(&b, "lock:        %s\n", r.LockStatus)
	fmt.Fprintf(&b, "mcp:         %s\n", r.MCPOutcome)
	fmt.Fprintf(&b, "verify:      %s\n", r.VerificationStatus)
	if r.ServiceHealthStatus != "" {
		fmt.Fprintf(&b, "health:      %s", r.ServiceHealthStatus)
		if !r.ServiceHealthVerifiedAt.IsZero() {
			fmt.Fprintf(&b, " (verified at %s)", r.ServiceHealthVerifiedAt.UTC().Format(time.RFC3339))
		}
		b.WriteString("\n")
	}
	fmt.Fprintf(&b, "rollback:    %s\n", r.RollbackStatus)
	if r.PortPlan != nil {
		fmt.Fprintf(&b, "port_plan:   listener=%d->%d advertised=%d->%d client_affected=%v sub_sync=%v\n",
			r.PortPlan.CurrentListenerPort, r.PortPlan.TargetListenerPort,
			r.PortPlan.CurrentAdvertisedPort, r.PortPlan.TargetAdvertisedPort,
			r.PortPlan.ClientConfigAffected, r.PortPlan.SubscriptionSyncNeeded)
		for _, d := range r.PortPlan.DNSRecords {
			fmt.Fprintf(&b, "dns_ref:     %s [%s] proxied=%v contains_port=%v dns_change=%v\n",
				d.FQDN, d.RecordType, d.Proxied, d.ContainsConnectionPort, d.RequiresDNSChange)
		}
	}
	if r.ImpactReport != nil {
		fmt.Fprintf(&b, "disruption:  clients=%d active=%d disruptive=%v explicit_approval_req=%v\n",
			r.ImpactReport.Disruption.TotalClients, r.ImpactReport.Disruption.ActiveClients,
			r.ImpactReport.Disruption.WillDisruptActiveUsers, r.ImpactReport.Disruption.RequiresExplicitApproval)
	}
	fmt.Fprintf(&b, "diff (redacted):\n%s", r.RedactedDiff)
	if r.ErrorCode != "" {
		fmt.Fprintf(&b, "error:       %s: %s\n", r.ErrorCode, r.ErrorDetail)
	}
	if r.RecoveryRequirement != "" {
		fmt.Fprintf(&b, "recovery:    %s\n", r.RecoveryRequirement)
	}
	if len(r.Transitions) > 0 {
		b.WriteString("transitions:\n")
		for _, t := range r.Transitions {
			from := t.From
			if from == "" {
				from = "(new)"
			}
			fmt.Fprintf(&b, "  %s  %s -> %s", t.At.UTC().Format(time.RFC3339), from, t.To)
			if t.Reason != "" {
				fmt.Fprintf(&b, "  [%s]", t.Reason)
			}
			if t.Detail != "" {
				fmt.Fprintf(&b, "  %s", t.Detail)
			}
			b.WriteString("\n")
		}
	}
	return b.String()
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}
