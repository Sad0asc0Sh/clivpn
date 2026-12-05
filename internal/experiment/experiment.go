// Package experiment implements controlled A/B experiment definitions,
// paired-run comparability enforcement, Student-t paired statistical
// summaries, and advisory-only evaluation backed by internal/optimizer.
package experiment

import (
	"fmt"
	"math"
	"sort"
	"strings"
	"time"

	"clivpn/internal/benchmark"
	"clivpn/internal/optimizer"
)

// MeasurementContext captures the controlled invariants shared across both arms
// of an experiment so accidental environmental drift is rejected.
type MeasurementContext struct {
	ISPFamily         string               `json:"isp_family,omitempty"`
	ASN               uint                 `json:"asn,omitempty"`
	AccessType        benchmark.AccessType `json:"access_type,omitempty"`
	Region            string               `json:"region,omitempty"`
	AgentCapabilities []string             `json:"agent_capabilities,omitempty"`
	CoreVersion       string               `json:"core_version,omitempty"`
	ClientVersion     string               `json:"client_version,omitempty"`
	MaxPairingSkew    time.Duration        `json:"max_pairing_skew,omitempty"`
	MaxEvidenceAge    time.Duration        `json:"max_evidence_age,omitempty"`
	ByteBudget        int64                `json:"byte_budget,omitempty"`
}

// Definition describes an authenticated, controlled A/B experiment comparing two
// declared configuration revisions under equivalent workloads and endpoints.
type Definition struct {
	ExperimentID         string             `json:"experiment_id"`
	Name                 string             `json:"name"`
	BaselineArm          string             `json:"baseline_arm"`
	CandidateArm         string             `json:"candidate_arm"`
	BaselineRevision     string             `json:"baseline_revision"`
	CandidateRevision    string             `json:"candidate_revision"`
	WorkloadID           string             `json:"workload_id"`
	WorkloadVersion      string             `json:"workload_version"`
	EndpointID           string             `json:"endpoint_id"`
	PolicyVersion        string             `json:"policy_version"`
	AllowProtocolDiff    bool               `json:"allow_protocol_diff,omitempty"`
	AllowLabEvidence     bool               `json:"allow_lab_evidence,omitempty"`
	AllowSmokeComparison bool               `json:"allow_smoke_comparison,omitempty"`
	Context              MeasurementContext `json:"context"`
	Authenticated        bool               `json:"authenticated"`
	CreatedBy            string             `json:"created_by,omitempty"`
	CreatedAt            time.Time          `json:"created_at"`
}

// PairedObservation groups one time-matched baseline and candidate measurement.
type PairedObservation struct {
	PairID     string                     `json:"pair_id"`
	ObservedAt time.Time                  `json:"observed_at"`
	Baseline   benchmark.ResultSubmission `json:"baseline"`
	Candidate  benchmark.ResultSubmission `json:"candidate"`
}

// PairedMetricStat summarizes paired differences (candidate - baseline).
// Confidence intervals are reported ONLY when n >= 5 using exact Student-t
// critical values; heuristic confidence percentages are never generated.
type PairedMetricStat struct {
	Pairs       int     `json:"pairs"`
	MeanDelta   float64 `json:"mean_delta"`
	MedianDelta float64 `json:"median_delta"`
	StdDev      float64 `json:"std_dev"`
	CI95Low     float64 `json:"ci95_low,omitempty"`
	CI95High    float64 `json:"ci95_high,omitempty"`
	CIAvailable bool    `json:"ci_available"`
	Note        string  `json:"note,omitempty"`
}

// EvaluationSummary holds paired comparison statistics and the advisory
// optimizer outcome. DeploymentApproved is always false.
type EvaluationSummary struct {
	ExperimentID        string           `json:"experiment_id"`
	PairID              string           `json:"pair_id,omitempty"`
	Comparable          bool             `json:"comparable"`
	ComparabilityIssues []string         `json:"comparability_issues,omitempty"`
	PairCount           int              `json:"pair_count"`
	DownloadDelta       PairedMetricStat `json:"download_delta_mbps"`
	UploadDelta         PairedMetricStat `json:"upload_delta_mbps"`
	P95RTTDelta         PairedMetricStat `json:"p95_rtt_delta_ms"`
	SuccessRateDelta    PairedMetricStat `json:"success_rate_delta"`
	OptimizerResult     optimizer.Result `json:"optimizer_result"`
	DeploymentApproved  bool             `json:"deployment_approved"`
	Caveats             []string         `json:"caveats,omitempty"`
}

// ValidateDefinition verifies that an experiment definition is complete and
// explicitly authenticated.
func ValidateDefinition(def Definition) error {
	if strings.TrimSpace(def.ExperimentID) == "" {
		return fmt.Errorf("experiment_id is required")
	}
	if !def.Authenticated {
		return fmt.Errorf("experiment %q is not authenticated", def.ExperimentID)
	}
	if strings.TrimSpace(def.BaselineArm) == "" || strings.TrimSpace(def.CandidateArm) == "" {
		return fmt.Errorf("baseline_arm and candidate_arm are required")
	}
	if def.BaselineArm == def.CandidateArm {
		return fmt.Errorf("baseline_arm and candidate_arm must be distinct")
	}
	if strings.TrimSpace(def.BaselineRevision) == "" || strings.TrimSpace(def.CandidateRevision) == "" {
		return fmt.Errorf("baseline_revision and candidate_revision are required")
	}
	if strings.TrimSpace(def.WorkloadID) == "" || strings.TrimSpace(def.WorkloadVersion) == "" {
		return fmt.Errorf("workload_id and workload_version are required")
	}
	if strings.TrimSpace(def.EndpointID) == "" {
		return fmt.Errorf("endpoint_id is required")
	}
	pv := strings.TrimSpace(def.PolicyVersion)
	if pv != "" && pv != optimizer.PolicyVersion {
		return fmt.Errorf("unsupported policy_version %q", pv)
	}
	return nil
}

func isSmokeMeasurement(sub benchmark.ResultSubmission) bool {
	if sub.MeasurementClass == benchmark.ClassFunctionalSmoke {
		return true
	}
	if sub.DLTransferredBytes > 0 || sub.ULTransferredBytes > 0 || sub.DLAttemptedBytes > 0 || sub.ULAttemptedBytes > 0 {
		return benchmark.ClassifyMeasurement(sub) == benchmark.ClassFunctionalSmoke
	}
	return false
}

// CheckPairComparability validates that both runs inside a pair belong to the
// declared experiment, match workload/endpoint/software/access context, and
// stay within the allowed timing skew without undeclared differences.
func CheckPairComparability(def Definition, pair PairedObservation) []string {
	var issues []string
	if strings.TrimSpace(pair.PairID) == "" {
		issues = append(issues, "pair_id_absent")
	}
	b, c := pair.Baseline, pair.Candidate
	if b.EvidenceSource != c.EvidenceSource {
		issues = append(issues, fmt.Sprintf("evidence_source_mismatch:%s!=%s", b.EvidenceSource, c.EvidenceSource))
	}
	if b.PathClassification != c.PathClassification {
		issues = append(issues, fmt.Sprintf("path_classification_mismatch:%s!=%s", b.PathClassification, c.PathClassification))
	}
	bTrust := benchmark.DeriveTrustLevel(b.EvidenceSource, b.PathClassification)
	cTrust := benchmark.DeriveTrustLevel(c.EvidenceSource, c.PathClassification)
	if bTrust != cTrust {
		issues = append(issues, fmt.Sprintf("trust_level_mismatch:%s!=%s", bTrust, cTrust))
	}
	if b.GoodputKind != c.GoodputKind {
		issues = append(issues, fmt.Sprintf("goodput_kind_mismatch:%s!=%s", b.GoodputKind, c.GoodputKind))
	}
	if !def.AllowSmokeComparison && (isSmokeMeasurement(b) || isSmokeMeasurement(c)) {
		issues = append(issues, "smoke_test_not_sustainable_benchmark")
	}
	if def.AllowLabEvidence {
		if b.EvidenceSource != benchmark.SourceLabValidation || c.EvidenceSource != benchmark.SourceLabValidation ||
			b.PathClassification != benchmark.PathControlledLab || c.PathClassification != benchmark.PathControlledLab {
			issues = append(issues, "lab_experiment_requires_lab_validation_and_controlled_lab_path")
		}
	} else {
		if !b.EvidenceSource.IsOperationalEligible() || !c.EvidenceSource.IsOperationalEligible() {
			issues = append(issues, fmt.Sprintf("non_operational_evidence_source:%s/%s", b.EvidenceSource, c.EvidenceSource))
		}
		if b.PathClassification == benchmark.PathControlledLab || c.PathClassification == benchmark.PathControlledLab {
			issues = append(issues, "lab_path_forbidden_in_operational_experiment")
		}
		if b.PathClassification == benchmark.PathEndpointAuthenticated || c.PathClassification == benchmark.PathEndpointAuthenticated {
			issues = append(issues, "endpoint_auth_only_forbidden_in_operational_experiment")
		}
		if b.PathClassification == benchmark.PathUnverified || c.PathClassification == benchmark.PathUnverified {
			issues = append(issues, "path_unverified_for_operational_experiment")
		}
		if (b.InboundID > 0 || c.InboundID > 0) &&
			(!b.PathClassification.EligibleForInboundOperational() || !c.PathClassification.EligibleForInboundOperational()) {
			issues = append(issues, "path_unverified_for_inbound_experiment")
		}
	}
	if b.ExperimentID != def.ExperimentID || c.ExperimentID != def.ExperimentID {
		issues = append(issues, "pair_experiment_id_mismatch")
	}
	if b.ExperimentArm != "" && b.ExperimentArm != def.BaselineArm {
		issues = append(issues, fmt.Sprintf("baseline_arm_mismatch:%s!=%s", b.ExperimentArm, def.BaselineArm))
	}
	if c.ExperimentArm != "" && c.ExperimentArm != def.CandidateArm {
		issues = append(issues, fmt.Sprintf("candidate_arm_mismatch:%s!=%s", c.ExperimentArm, def.CandidateArm))
	}
	if b.ConfigRevision != def.BaselineRevision {
		issues = append(issues, fmt.Sprintf("baseline_revision_mismatch:%s!=%s", b.ConfigRevision, def.BaselineRevision))
	}
	if c.ConfigRevision != def.CandidateRevision {
		issues = append(issues, fmt.Sprintf("candidate_revision_mismatch:%s!=%s", c.ConfigRevision, def.CandidateRevision))
	}
	if b.WorkloadID != def.WorkloadID || c.WorkloadID != def.WorkloadID {
		issues = append(issues, "workload_id_mismatch")
	}
	if b.WorkloadVersion != def.WorkloadVersion || c.WorkloadVersion != def.WorkloadVersion {
		issues = append(issues, "workload_version_mismatch")
	}
	if b.EndpointID != def.EndpointID || c.EndpointID != def.EndpointID {
		issues = append(issues, "endpoint_id_mismatch")
	}
	if b.AgentID == "" || b.AgentID != c.AgentID {
		issues = append(issues, fmt.Sprintf("agent_mismatch:%s!=%s", b.AgentID, c.AgentID))
	}
	if b.AccessType != c.AccessType || (def.Context.AccessType != "" && b.AccessType != def.Context.AccessType) {
		issues = append(issues, "access_type_mismatch")
	}
	if b.CoreVersion != c.CoreVersion || (def.Context.CoreVersion != "" && b.CoreVersion != def.Context.CoreVersion) {
		issues = append(issues, "core_version_mismatch")
	}
	if (b.CoreBinarySHA256 != "" || c.CoreBinarySHA256 != "") && b.CoreBinarySHA256 != c.CoreBinarySHA256 {
		issues = append(issues, fmt.Sprintf("core_artifact_sha256_mismatch:%s!=%s", shortHash(b.CoreBinarySHA256), shortHash(c.CoreBinarySHA256)))
	}
	if (b.ConnectionContext != "" || c.ConnectionContext != "") && b.ConnectionContext != c.ConnectionContext {
		issues = append(issues, fmt.Sprintf("isolation_context_mismatch:%s!=%s", b.ConnectionContext, c.ConnectionContext))
	}
	if def.AllowLabEvidence {
		if (b.ConnectionContext == "isolated_laboratory_loopback" && c.ConnectionContext == "container_network_none_loopback_tunnel") ||
			(c.ConnectionContext == "isolated_laboratory_loopback" && b.ConnectionContext == "container_network_none_loopback_tunnel") {
			issues = append(issues, "cannot_mix_synthetic_loopback_with_real_container_isolation")
		}
	}
	if b.ClientVersion != c.ClientVersion || (def.Context.ClientVersion != "" && b.ClientVersion != def.Context.ClientVersion) {
		issues = append(issues, "client_version_mismatch")
	}
	if b.Parallelism != c.Parallelism {
		issues = append(issues, fmt.Sprintf("parallelism_mismatch:%d!=%d", b.Parallelism, c.Parallelism))
	}
	if !def.AllowProtocolDiff && (b.Protocol != c.Protocol || b.Transport != c.Transport || b.Security != c.Security) {
		issues = append(issues, "undeclared_protocol_transport_security_diff")
	}
	if maxSkew := def.Context.MaxPairingSkew; maxSkew > 0 && !b.MeasuredAt.IsZero() && !c.MeasuredAt.IsZero() {
		skew := c.MeasuredAt.Sub(b.MeasuredAt)
		if skew < 0 {
			skew = -skew
		}
		if skew > maxSkew {
			issues = append(issues, fmt.Sprintf("pair_timing_skew_exceeded:%s>%s", skew, maxSkew))
		}
	}
	return issues
}

// two-tailed 95% Student-t critical values (alpha = 0.05) for df = 1..30.
var tCrit95 = [...]float64{
	0:  0,
	1:  12.7062,
	2:  4.3027,
	3:  3.1824,
	4:  2.7764,
	5:  2.5706,
	6:  2.4469,
	7:  2.3646,
	8:  2.3060,
	9:  2.2622,
	10: 2.2281,
	11: 2.2010,
	12: 2.1788,
	13: 2.1604,
	14: 2.1448,
	15: 2.1314,
	16: 2.1199,
	17: 2.1098,
	18: 2.1009,
	19: 2.0930,
	20: 2.0860,
	21: 2.0796,
	22: 2.0739,
	23: 2.0687,
	24: 2.0639,
	25: 2.0595,
	26: 2.0555,
	27: 2.0518,
	28: 2.0484,
	29: 2.0452,
	30: 2.0423,
}

func studentTCritical95(df int) float64 {
	if df <= 0 {
		return 0
	}
	if df < len(tCrit95) {
		return tCrit95[df]
	}
	return 1.95996
}

// ComputePairedStat computes exact paired delta statistics and a 95% Student-t
// confidence interval when at least 5 finite pairs are available.
func ComputePairedStat(deltas []float64) PairedMetricStat {
	clean := make([]float64, 0, len(deltas))
	for _, d := range deltas {
		if !math.IsNaN(d) && !math.IsInf(d, 0) {
			clean = append(clean, d)
		}
	}
	n := len(clean)
	if n == 0 {
		return PairedMetricStat{Note: "no_usable_pairs"}
	}
	var sum float64
	for _, v := range clean {
		sum += v
	}
	mean := sum / float64(n)

	sorted := append([]float64(nil), clean...)
	sort.Float64s(sorted)
	var median float64
	if n%2 == 1 {
		median = sorted[n/2]
	} else {
		median = (sorted[n/2-1] + sorted[n/2]) / 2
	}

	if n < 2 {
		return PairedMetricStat{
			Pairs:       n,
			MeanDelta:   mean,
			MedianDelta: median,
			Note:        "insufficient_pairs_for_ci_min_5",
		}
	}
	var sq float64
	for _, v := range clean {
		d := v - mean
		sq += d * d
	}
	sd := math.Sqrt(sq / float64(n-1))
	out := PairedMetricStat{
		Pairs:       n,
		MeanDelta:   mean,
		MedianDelta: median,
		StdDev:      sd,
	}
	if n < 5 {
		out.Note = "insufficient_pairs_for_ci_min_5"
		return out
	}
	se := sd / math.Sqrt(float64(n))
	margin := studentTCritical95(n-1) * se
	out.CI95Low = mean - margin
	out.CI95High = mean + margin
	out.CIAvailable = true
	out.Note = "student_t_95_ci"
	return out
}

// Evaluate validates the experiment definition and all paired runs, computes
// paired statistical deltas, and calls optimizer.EvaluateExperiment.
// DeploymentApproved is unconditionally false.
func Evaluate(
	def Definition,
	pairs []PairedObservation,
	baselineAgg optimizer.Measurement,
	candidateAgg optimizer.Measurement,
	p optimizer.Policy,
	now time.Time,
) EvaluationSummary {
	summary := EvaluationSummary{
		ExperimentID:       def.ExperimentID,
		PairCount:          len(pairs),
		DeploymentApproved: false,
		Caveats: []string{
			"controlled experiments evaluate distinct revisions under paired laboratory/benchmark conditions only",
			"review eligibility never authorizes production rollout or autonomous config deployment",
		},
	}

	if err := ValidateDefinition(def); err != nil {
		summary.Comparable = false
		summary.ComparabilityIssues = append(summary.ComparabilityIssues, err.Error())
	} else {
		summary.Comparable = true
	}

	if def.AllowLabEvidence {
		summary.Caveats = append(summary.Caveats, "laboratory_evidence_not_iranian_isp_field_evidence")
		if baselineAgg.Source != string(benchmark.SourceLabValidation) || candidateAgg.Source != string(benchmark.SourceLabValidation) {
			summary.Comparable = false
			summary.ComparabilityIssues = append(summary.ComparabilityIssues, "lab_experiment_aggregate_source_mismatch")
		}
	} else if baselineAgg.Source == string(benchmark.SourceLabValidation) || candidateAgg.Source == string(benchmark.SourceLabValidation) {
		summary.Comparable = false
		summary.ComparabilityIssues = append(summary.ComparabilityIssues, "lab_aggregate_forbidden_in_operational_experiment")
	}

	var dlDeltas, ulDeltas, p95Deltas, srDeltas []float64
	failedPairs := 0
	maxAge := def.Context.MaxEvidenceAge
	if maxAge <= 0 {
		maxAge = p.MaxMeasurementAge
	}
	if def.AllowSmokeComparison {
		summary.Caveats = append(summary.Caveats, "smoke_test_comparison_not_sustained_benchmark_evidence")
	}
	for _, pair := range pairs {
		if summary.PairID == "" && pair.PairID != "" {
			summary.PairID = pair.PairID
		}
		if iss := CheckPairComparability(def, pair); len(iss) > 0 {
			summary.Comparable = false
			for _, s := range iss {
				summary.ComparabilityIssues = append(summary.ComparabilityIssues, fmt.Sprintf("%s:%s", pair.PairID, s))
			}
		}
		if !now.IsZero() && maxAge > 0 {
			for armName, ts := range map[string]time.Time{"baseline": pair.Baseline.MeasuredAt, "candidate": pair.Candidate.MeasuredAt} {
				if ts.IsZero() {
					summary.Comparable = false
					summary.ComparabilityIssues = append(summary.ComparabilityIssues, fmt.Sprintf("%s:%s_measured_at_absent", pair.PairID, armName))
				} else if ts.After(now.Add(5 * time.Minute)) {
					summary.Comparable = false
					summary.ComparabilityIssues = append(summary.ComparabilityIssues, fmt.Sprintf("%s:%s_measured_in_future", pair.PairID, armName))
				} else if now.Sub(ts) > maxAge {
					summary.Comparable = false
					summary.ComparabilityIssues = append(summary.ComparabilityIssues, fmt.Sprintf("%s:%s_evidence_expired:%s>%s", pair.PairID, armName, now.Sub(ts), maxAge))
				}
			}
		}
		bFailed := pair.Baseline.Successes == 0 || strings.TrimSpace(pair.Baseline.CancelReason) != ""
		cFailed := pair.Candidate.Successes == 0 || strings.TrimSpace(pair.Candidate.CancelReason) != ""
		if bFailed || cFailed {
			failedPairs++
		}
		if pair.Baseline.DLGoodputMbps.Usable() && pair.Candidate.DLGoodputMbps.Usable() {
			dlDeltas = append(dlDeltas, pair.Candidate.DLGoodputMbps.Value-pair.Baseline.DLGoodputMbps.Value)
		}
		if pair.Baseline.ULGoodputMbps.Usable() && pair.Candidate.ULGoodputMbps.Usable() {
			ulDeltas = append(ulDeltas, pair.Candidate.ULGoodputMbps.Value-pair.Baseline.ULGoodputMbps.Value)
		}
		if pair.Baseline.RTTP95Ms.Usable() && pair.Candidate.RTTP95Ms.Usable() {
			p95Deltas = append(p95Deltas, pair.Candidate.RTTP95Ms.Value-pair.Baseline.RTTP95Ms.Value)
		}
		if pair.Baseline.SuccessRate.Usable() && pair.Candidate.SuccessRate.Usable() {
			srDeltas = append(srDeltas, pair.Candidate.SuccessRate.Value-pair.Baseline.SuccessRate.Value)
		}
	}
	if failedPairs > 0 {
		summary.Caveats = append(summary.Caveats, fmt.Sprintf("failed_pairs_preserved:%d/%d (never dropped before evaluation)", failedPairs, len(pairs)))
	}

	summary.DownloadDelta = ComputePairedStat(dlDeltas)
	summary.UploadDelta = ComputePairedStat(ulDeltas)
	summary.P95RTTDelta = ComputePairedStat(p95Deltas)
	summary.SuccessRateDelta = ComputePairedStat(srDeltas)

	pairID := summary.PairID
	if pairID == "" {
		pairID = def.ExperimentID + "-agg"
	}
	contract := optimizer.ExperimentContract{
		ExperimentID:      def.ExperimentID,
		BaselineArm:       def.BaselineArm,
		CandidateArm:      def.CandidateArm,
		BaselineRevision:  def.BaselineRevision,
		CandidateRevision: def.CandidateRevision,
		WorkloadID:        def.WorkloadID,
		PairID:            pairID,
		PolicyVersion:     optimizer.PolicyVersion,
		AllowProtocolDiff: def.AllowProtocolDiff,
		Authenticated:     def.Authenticated && summary.Comparable,
	}
	res := optimizer.EvaluateExperiment(contract, baselineAgg, candidateAgg, p, now)
	res.DeploymentApproved = false
	if def.AllowSmokeComparison {
		res.ReviewEligible = false
		res.Caveats = append(res.Caveats, "smoke_test_comparison_not_sustained_benchmark_evidence")
	}
	if !summary.Comparable {
		res.ReviewEligible = false
		res.Comparability.Comparable = false
		res.Comparability.Reasons = append(res.Comparability.Reasons, summary.ComparabilityIssues...)
	}
	summary.OptimizerResult = res
	summary.DeploymentApproved = false
	return summary
}

func shortHash(h string) string {
	h = strings.TrimSpace(h)
	if len(h) > 12 {
		return h[:12]
	}
	return h
}
