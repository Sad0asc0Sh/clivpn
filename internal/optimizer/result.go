package optimizer

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

// Result is the structured outcome of one offline evaluation.
//
// ReviewEligible means only that a human may review the candidate. It is never
// a deployment authorization: DeploymentApproved is always false, by
// construction, in every code path of this package.
type Result struct {
	// DecisionID is a deterministic identifier derived from the inputs and the
	// policy, so an identical evaluation always produces an identical ID.
	DecisionID string `json:"decision_id"`

	// ReviewEligible reports whether every hard gate passed.
	ReviewEligible bool `json:"review_eligible"`
	// DeploymentApproved is always false. This engine cannot authorize
	// production deployment under any policy or input.
	DeploymentApproved bool `json:"deployment_approved"`

	// ReasonCodes lists the machine-readable outcome codes, primary first.
	ReasonCodes []string `json:"reason_codes"`
	// FailedGates lists every hard gate that rejected the candidate.
	FailedGates []string `json:"failed_gates,omitempty"`
	// MissingEvidence lists metrics that were absent or unsupported.
	MissingEvidence []string `json:"missing_evidence,omitempty"`
	// InvalidEvidence lists metrics that were present but unusable.
	InvalidEvidence []string `json:"invalid_evidence,omitempty"`

	// Relative improvements. Meaningful only when the gain gates were
	// evaluable; otherwise all three are zero and GainsEvaluable is false.
	GainsEvaluable         bool    `json:"gains_evaluable"`
	DownloadImprovement    float64 `json:"download_improvement"`
	UploadImprovement      float64 `json:"upload_improvement"`
	MeanGoodputImprovement float64 `json:"mean_goodput_improvement"`
	P95LatencyChange       float64 `json:"p95_latency_change"`

	// Ranking carries the weighted score when every ranking metric was usable.
	Ranking Ranking `json:"ranking"`

	// Comparability reports whether the two observations may be compared.
	Comparability Comparability `json:"comparability"`

	BaselineSamples  int `json:"baseline_samples"`
	CandidateSamples int `json:"candidate_samples"`

	// PolicyVersion identifies the gate and ranking semantics used.
	PolicyVersion string `json:"policy_version"`
	// EvaluatedAt is the reference instant used for staleness checks.
	EvaluatedAt time.Time `json:"evaluated_at"`

	// Caveats records standing limitations that apply to every result.
	Caveats []string `json:"caveats,omitempty"`
}

// standingCaveats are attached to every result so a stored decision cannot be
// mistaken for production readiness evidence.
func standingCaveats(p Policy) []string {
	return []string{
		fmt.Sprintf("review eligibility is not deployment authorization; %d samples are a minimum gate, not proof of production readiness", p.MinSamples),
		"configuration read-back and offline evaluation do not prove real-world ISP performance",
		"caller must independently establish sample provenance, independence and workload equivalence",
	}
}

// decisionID derives a deterministic identifier from the evaluation inputs.
func decisionID(baseline, candidate Measurement, p Policy) string {
	payload := struct {
		V         string      `json:"v"`
		Baseline  Measurement `json:"baseline"`
		Candidate Measurement `json:"candidate"`
		Policy    Policy      `json:"policy"`
	}{PolicyVersion, baseline, candidate, p}
	raw, err := json.Marshal(payload)
	if err != nil {
		// Measurement and Policy contain only JSON-encodable types, so this
		// cannot fail; fall back to a stable marker rather than panicking.
		return "sha256:unavailable"
	}
	sum := sha256.Sum256(raw)
	return "sha256:" + hex.EncodeToString(sum[:16])
}

// Evaluate compares two paired benchmark observations against the policy.
//
// Evaluate is pure: it performs no I/O, holds no state, and cannot reach MCP
// tools, DNS, credentials, the kernel, a shell or any configuration writer.
// The caller must establish sample provenance and independence; this function
// only applies the documented gates and ranking.
//
// now is injected so staleness and pairing checks are deterministic.
func Evaluate(baseline, candidate Measurement, p Policy, now time.Time) Result {
	gates := evaluateGates(baseline, candidate, p, now)
	return buildResult(decisionID(baseline, candidate, p), baseline, candidate, p, now, gates, standingCaveats(p))
}

func buildResult(id string, baseline, candidate Measurement, p Policy, now time.Time, gates gateOutcome, caveats []string) Result {
	res := Result{
		DecisionID:         id,
		ReviewEligible:     len(gates.failedGates) == 0,
		DeploymentApproved: false,
		FailedGates:        gates.failedGates,
		MissingEvidence:    gates.missing,
		InvalidEvidence:    gates.invalid,
		GainsEvaluable:     gates.gains.valid,
		Comparability:      gates.comparability,
		BaselineSamples:    gates.baselineSample,
		CandidateSamples:   gates.candidateSample,
		PolicyVersion:      PolicyVersion,
		EvaluatedAt:        now,
		Caveats:            caveats,
	}
	if gates.gains.valid {
		res.DownloadImprovement = gates.gains.download
		res.UploadImprovement = gates.gains.upload
		res.MeanGoodputImprovement = gates.gains.mean
		res.P95LatencyChange = gates.gains.p95
	}

	// Reason codes: the primary outcome first, then every failed gate.
	res.ReasonCodes = append(res.ReasonCodes, gates.reason)
	for _, g := range gates.failedGates {
		if g != gates.reason {
			res.ReasonCodes = append(res.ReasonCodes, g)
		}
	}
	if !res.ReviewEligible {
		res.ReasonCodes = append(res.ReasonCodes, "deployment_not_authorized")
	}

	// Ranking is informational only and can never change gate outcomes. An
	// invalid policy produces no score at all rather than a misleading one.
	if err := p.Valid(); err != nil {
		res.Ranking = Ranking{Reason: ReasonPolicyInvalid, MissingComponents: []string{err.Error()}}
	} else {
		res.Ranking = Rank(baseline, candidate, p)
	}
	if !res.Ranking.Available && res.Ranking.Reason != "" {
		res.ReasonCodes = append(res.ReasonCodes, res.Ranking.Reason)
	}
	return res
}

// Summary renders a compact one-line outcome for logs and reports.
func (r Result) Summary() string {
	var b strings.Builder
	fmt.Fprintf(&b, "%s eligible=%v approved=%v reasons=%s",
		r.DecisionID, r.ReviewEligible, r.DeploymentApproved, strings.Join(r.ReasonCodes, ","))
	if r.GainsEvaluable {
		fmt.Fprintf(&b, " dl=%+.4f ul=%+.4f mean=%+.4f p95=%+.4f",
			r.DownloadImprovement, r.UploadImprovement, r.MeanGoodputImprovement, r.P95LatencyChange)
	}
	if r.Ranking.Available {
		fmt.Fprintf(&b, " score=%.4f", r.Ranking.Score)
	}
	return b.String()
}
