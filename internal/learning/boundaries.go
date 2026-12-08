package learning

import "strings"

// OptimizationProposal is a candidate change produced by learning or AI advice. It is an
// input to the boundary review, never an authorization.
type OptimizationProposal struct {
	ResourceKey              string   `json:"resource_key"`
	ConfigRevision           string   `json:"config_revision"`
	Action                   string   `json:"action"`
	Objective                string   `json:"objective"`
	ReliabilityPreserved     bool     `json:"reliability_preserved"`
	PeakSpeedGainPct         float64  `json:"peak_speed_gain_pct"`
	ReliabilityRegressionPct float64  `json:"reliability_regression_pct"`
	SyntheticBandwidthLimit  bool     `json:"synthetic_bandwidth_limit"`
	BoundedExperiment        bool     `json:"bounded_experiment"`
	ExperimentBudgetMinutes  int      `json:"experiment_budget_minutes"`
	ProtectedResource        bool     `json:"protected_resource"`
	PolicyChange             bool     `json:"policy_change"`
	LabEvidenceRef           string   `json:"lab_evidence_ref"`
	EvidenceRefs             []string `json:"evidence_refs"`
}

// PromotionBoundary is the deterministic verdict for one proposal. DeploymentAuthorized is
// always false: only the verified remediation engine after explicit operator authorization
// may promote a production setting.
type PromotionBoundary struct {
	LabEligible                   bool     `json:"lab_eligible"`
	LabRequired                   bool     `json:"lab_required"`
	LabEvidencePresent            bool     `json:"lab_evidence_present"`
	DeploymentAuthorized          bool     `json:"deployment_authorized"` // always false
	RequiresOperatorAuthorization bool     `json:"requires_operator_authorization"`
	ExecutionPath                 string   `json:"execution_path"`
	BlockedReasons                []string `json:"blocked_reasons,omitempty"`
}

// MaxBoundedExperimentMinutes is the ceiling for any isolated experiment window.
const MaxBoundedExperimentMinutes = 120

// ReviewOptimizationProposal enforces the Phase 8 optimization boundaries:
// no reliability sacrifice for peak speed, no synthetic bandwidth limits, no unbounded
// production experiments, no rewriting protected configuration or operator policy, and no
// promotion without lab evidence and the remediation path.
func ReviewOptimizationProposal(p OptimizationProposal) PromotionBoundary {
	b := PromotionBoundary{
		LabRequired:                   true,
		DeploymentAuthorized:          false,
		RequiresOperatorAuthorization: true,
		ExecutionPath:                 "remediate.Engine",
	}
	block := func(reason string) { b.BlockedReasons = append(b.BlockedReasons, reason) }

	if p.SyntheticBandwidthLimit {
		block("synthetic_user_bandwidth_limit_forbidden")
	}
	if !p.ReliabilityPreserved || p.ReliabilityRegressionPct > 0 {
		block("reliability_must_not_be_sacrificed_for_peak_speed")
	}
	if !p.BoundedExperiment || p.ExperimentBudgetMinutes <= 0 || p.ExperimentBudgetMinutes > MaxBoundedExperimentMinutes {
		block("unbounded_or_excessive_production_experiment")
	}
	if p.ProtectedResource {
		block("protected_configuration_or_inbound")
	}
	if p.PolicyChange {
		block("learning_or_ai_cannot_modify_operator_policy")
	}
	if len(p.EvidenceRefs) == 0 {
		block("evidence_references_required")
	}
	if strings.TrimSpace(p.ConfigRevision) == "" {
		block("configuration_revision_required")
	}
	if strings.TrimSpace(p.ResourceKey) == "" {
		block("resource_identity_required")
	}
	b.LabEvidencePresent = strings.TrimSpace(p.LabEvidenceRef) != ""
	b.LabEligible = len(b.BlockedReasons) == 0
	if b.LabEligible && !b.LabEvidencePresent {
		// A safe candidate may be *sent* to the isolated lab, but not promoted until the lab
		// produces evidence.
		b.BlockedReasons = append(b.BlockedReasons, "lab_evidence_required_before_promotion")
	}
	return b
}
