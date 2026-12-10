package automation

import (
	"fmt"
	"math"
	"sort"
	"strings"
	"time"

	"clivpn/internal/benchmark/aggregate"
	"clivpn/internal/optimizer"
)

// Verification scope kinds. Laboratory evidence is never field evidence.
const (
	VerificationScopeLab   = "lab"
	VerificationScopeField = "field"
)

// Verification verdicts. Only a field verdict with fresh, representative,
// in-scope measurements may ever be presented as a verified improvement.
const (
	VerdictVerifiedFieldImprovement = "verified_field_improvement"
	VerdictVerifiedLabImprovement   = "verified_lab_improvement"
	VerdictUnverified               = "unverified"
	VerdictRegressed                = "regressed"
	VerdictInconclusive             = "inconclusive"
	VerdictBlocked                  = "blocked"
)

// VerificationPolicy bounds what a verification run may do. It never limits
// production traffic; it only bounds the test traffic the verifier itself adds.
type VerificationPolicy struct {
	MinSamplesPerWindow     int
	MinIndependentAgents    int
	MinIndependentWindows   int
	MaxEvidenceAge          time.Duration
	MinImprovementPct       float64
	MinAbsoluteMbps         float64
	MaxRegressionPct        float64
	MaxTestMbps             float64
	MaxTestDuration         time.Duration
	MaxConcurrentProbes     int
	RequireApprovedEndpoint bool
}

// DefaultVerificationPolicy is conservative: small bounded probes, strict
// evidence, and no claim from a single sample.
func DefaultVerificationPolicy() VerificationPolicy {
	return VerificationPolicy{
		MinSamplesPerWindow:     3,
		MinIndependentAgents:    1,
		MinIndependentWindows:   2,
		MaxEvidenceAge:          24 * time.Hour,
		MinImprovementPct:       10,
		MinAbsoluteMbps:         5,
		MaxRegressionPct:        10,
		MaxTestMbps:             100,
		MaxTestDuration:         10 * time.Minute,
		MaxConcurrentProbes:     2,
		RequireApprovedEndpoint: true,
	}
}

// VerificationScope declares exactly what is measured. An empty or ambiguous
// scope blocks verification instead of widening it silently.
type VerificationScope struct {
	Kind             string // lab | field
	NodeID           string
	InboundID        int
	ISPFamily        string
	EndpointID       string
	WorkloadID       string
	ConfigRevision   string
	ApprovedEndpoint bool
	MaxTestMbps      float64
	MaxDuration      time.Duration
	MaxConcurrent    int
}

// VerificationSample is one measured observation. Unmeasured metrics carry a
// Measured=false flag; they are never serialized as zero.
type VerificationSample struct {
	At               time.Time
	Source           string // active_benchmark | lab | passive
	AgentID          string
	EndpointID       string
	ISPFamily        string
	WorkloadID       string
	ConfigRevision   string
	SuccessRate      float64
	SuccessMeasured  bool
	DownloadMbps     float64
	DownloadMeasured bool
	UploadMbps       float64
	UploadMeasured   bool
	RTTP95Ms         float64
	RTTMeasured      bool
	LossRate         float64
	LossMeasured     bool
	Isolated         bool // lab isolation backend confirmed
}

// MetricDelta is one explicitly-measured comparison.
type MetricDelta struct {
	Metric        string  `json:"metric"`
	Unit          string  `json:"unit"`
	PreMedian     float64 `json:"pre_median"`
	PostMedian    float64 `json:"post_median"`
	AbsoluteDelta float64 `json:"absolute_delta"`
	ChangePct     float64 `json:"change_pct"`
	PctDefined    bool    `json:"change_pct_defined"`
	PreSamples    int     `json:"pre_samples"`
	PostSamples   int     `json:"post_samples"`
}

// VerificationVerdict is the complete, auditable outcome.
type VerificationVerdict struct {
	Verdict         string        `json:"verdict"`
	ScopeKind       string        `json:"scope_kind"`
	LabEvidence     bool          `json:"lab_evidence"`
	FieldEvidence   bool          `json:"field_evidence"`
	Fresh           bool          `json:"fresh"`
	Representative  bool          `json:"representative"`
	TrafficBounded  bool          `json:"traffic_bounded"`
	OverloadSafe    bool          `json:"overload_safe"`
	Deltas          []MetricDelta `json:"deltas,omitempty"`
	Reasons         []string      `json:"reasons,omitempty"`
	Blockers        []string      `json:"blockers,omitempty"`
	MissingEvidence []string      `json:"missing_evidence,omitempty"`
	EvaluatedAt     time.Time     `json:"evaluated_at"`
}

// VerificationEvidence is everything one verification may consider.
type VerificationEvidence struct {
	Scope          VerificationScope
	Pre            []VerificationSample
	Post           []VerificationSample
	HostOverloaded bool
	HostReason     string
	Now            time.Time
}

// VerifyPerformanceImprovement decides whether a change improved performance.
// It never runs a test, never mutates anything, and never turns lab evidence
// into field evidence.
func VerifyPerformanceImprovement(ev VerificationEvidence, policy VerificationPolicy) VerificationVerdict {
	now := ev.Now.UTC()
	if now.IsZero() {
		now = time.Now().UTC()
	}
	if policy.MinSamplesPerWindow <= 0 {
		policy = DefaultVerificationPolicy()
	}
	v := VerificationVerdict{
		ScopeKind:   strings.ToLower(strings.TrimSpace(ev.Scope.Kind)),
		EvaluatedAt: now,
	}
	block := func(reason string) {
		v.Blockers = append(v.Blockers, reason)
	}
	// --- Scope must be explicit before anything is measured -----------------
	switch v.ScopeKind {
	case VerificationScopeLab:
		v.LabEvidence = true
	case VerificationScopeField:
		v.FieldEvidence = true
	default:
		block("test_scope_not_declared: expected lab or field")
	}
	if strings.TrimSpace(ev.Scope.NodeID) == "" || ev.Scope.InboundID <= 0 {
		block("test_scope_incomplete: node and inbound are required")
	}
	if strings.TrimSpace(ev.Scope.WorkloadID) == "" {
		block("test_scope_incomplete: workload id is required so pre/post samples are comparable")
	}
	if strings.TrimSpace(ev.Scope.EndpointID) == "" {
		block("test_scope_incomplete: approved test endpoint is required")
	} else if policy.RequireApprovedEndpoint && !ev.Scope.ApprovedEndpoint {
		block("test_endpoint_not_approved")
	}
	// --- Bounded test traffic, never a production limit ---------------------
	v.TrafficBounded = ev.Scope.MaxTestMbps > 0 && ev.Scope.MaxDuration > 0 && ev.Scope.MaxConcurrent > 0
	if !v.TrafficBounded {
		block("test_scope_unbounded: set max_test_mbps, max_duration and max_concurrent before verifying")
	} else {
		if policy.MaxTestMbps > 0 && ev.Scope.MaxTestMbps > policy.MaxTestMbps {
			block(fmt.Sprintf("test_traffic_exceeds_policy: %.0f Mbps > %.0f Mbps", ev.Scope.MaxTestMbps, policy.MaxTestMbps))
		}
		if policy.MaxTestDuration > 0 && ev.Scope.MaxDuration > policy.MaxTestDuration {
			block(fmt.Sprintf("test_duration_exceeds_policy: %s > %s", ev.Scope.MaxDuration, policy.MaxTestDuration))
		}
		if policy.MaxConcurrentProbes > 0 && ev.Scope.MaxConcurrent > policy.MaxConcurrentProbes {
			block(fmt.Sprintf("test_concurrency_exceeds_policy: %d > %d", ev.Scope.MaxConcurrent, policy.MaxConcurrentProbes))
		}
	}
	// --- Overload protection: a saturated host invalidates the test --------
	if policyRequiresCalmHost(policy) && ev.HostOverloaded {
		v.OverloadSafe = false
		block("host_overloaded: verification refused while the host is saturated (" + strings.TrimSpace(ev.HostReason) + ")")
	} else {
		v.OverloadSafe = true
	}

	// --- Scope-consistency of every sample ---------------------------------
	pre := scopeConsistentSamples(ev.Pre, ev.Scope, v.ScopeKind, &v, now, policy)
	post := scopeConsistentSamples(ev.Post, ev.Scope, v.ScopeKind, &v, now, policy)
	if len(blockersContain(v.Blockers, "stale")) == 0 {
		v.Fresh = len(pre) > 0 && len(post) > 0
	}
	if len(pre) < policy.MinSamplesPerWindow || len(post) < policy.MinSamplesPerWindow {
		v.MissingEvidence = append(v.MissingEvidence,
			fmt.Sprintf("insufficient_samples: pre=%d post=%d (need %d each)", len(pre), len(post), policy.MinSamplesPerWindow))
	}
	if v.FieldEvidence {
		if countDistinctAgents(pre)+countDistinctAgents(post) < policy.MinIndependentAgents*2 {
			v.MissingEvidence = append(v.MissingEvidence, fmt.Sprintf("insufficient_independent_agents: need %d pre and %d post", policy.MinIndependentAgents, policy.MinIndependentAgents))
		}
		if countDistinctWindows(pre) < policy.MinIndependentWindows || countDistinctWindows(post) < policy.MinIndependentWindows {
			v.MissingEvidence = append(v.MissingEvidence, fmt.Sprintf("insufficient_independent_windows: need %d pre and %d post", policy.MinIndependentWindows, policy.MinIndependentWindows))
		}
	}
	if v.LabEvidence {
		for _, s := range append(append([]VerificationSample(nil), pre...), post...) {
			if !s.Isolated {
				v.MissingEvidence = append(v.MissingEvidence, "lab_isolation_not_confirmed: runtime isolation evidence missing")
				break
			}
		}
	}
	v.Representative = len(v.MissingEvidence) == 0 && len(v.Blockers) == 0
	if len(v.Blockers) > 0 {
		v.Verdict = VerdictBlocked
		v.Reasons = append(v.Reasons, "scope, traffic bounds, or overload protection failed")
		return dedupeVerification(v)
	}
	if len(v.MissingEvidence) > 0 {
		v.Verdict = VerdictInconclusive
		v.Reasons = append(v.Reasons, "evidence is incomplete; no improvement is claimed")
		return dedupeVerification(v)
	}

	v.Deltas = compareVerificationMetrics(pre, post)
	improved, regressed := false, false
	for _, d := range v.Deltas {
		switch d.Metric {
		case "download_mbps", "success_rate":
			if d.AbsoluteDelta > 0 && ((d.PctDefined && d.ChangePct >= policy.MinImprovementPct) ||
				(d.Metric == "download_mbps" && d.AbsoluteDelta >= policy.MinAbsoluteMbps)) {
				improved = true
			}
			if d.PctDefined && d.ChangePct <= -policy.MaxRegressionPct {
				regressed = true
			}
		case "rtt_p95_ms", "loss_rate":
			if d.PctDefined && d.ChangePct >= policy.MaxRegressionPct {
				regressed = true
			}
		}
	}
	switch {
	case regressed:
		v.Verdict = VerdictRegressed
		v.Reasons = append(v.Reasons, "at least one independent metric regressed beyond policy")
	case improved && v.LabEvidence:
		v.Verdict = VerdictVerifiedLabImprovement
		v.Reasons = append(v.Reasons,
			"isolated laboratory improvement only; it is NOT proof of field or end-user improvement")
	case improved && v.FieldEvidence:
		v.Verdict = VerdictVerifiedFieldImprovement
		v.Reasons = append(v.Reasons, "fresh, representative, in-scope field evidence improved")
	case improved:
		v.Verdict = VerdictUnverified
		v.Reasons = append(v.Reasons, "improvement observed without a declared comparable scope")
	default:
		v.Verdict = VerdictUnverified
		v.Reasons = append(v.Reasons, "no metric improved beyond the significance policy")
	}
	return dedupeVerification(v)
}

func policyRequiresCalmHost(VerificationPolicy) bool { return true }

// VerificationSampleFromAggregate adapts the existing benchmark aggregate
// evidence into one verification sample. A metric that is unsupported, stale,
// or missing stays unmeasured: it is never serialized as a zero.
func VerificationSampleFromAggregate(a aggregate.Aggregate, at time.Time) VerificationSample {
	if at.IsZero() {
		at = a.LastMeasuredAt
	}
	measured := func(m aggregate.MetricSummary) (float64, bool) {
		if m.State != optimizer.MetricMeasured {
			return 0, false
		}
		return m.Median, true
	}
	s := VerificationSample{
		At:             at,
		Source:         string(a.Key.EvidenceSource),
		EndpointID:     fmt.Sprintf("%s|%d", a.Key.NodeID, a.Key.InboundID),
		ISPFamily:      a.Key.ISPFamily,
		ConfigRevision: a.Key.ConfigRevision,
	}
	if a.AuthoritativeSuccessRate.Usable() {
		s.SuccessRate, s.SuccessMeasured = a.AuthoritativeSuccessRate.Value, true
	}
	s.DownloadMbps, s.DownloadMeasured = measured(a.DownloadMbps)
	s.UploadMbps, s.UploadMeasured = measured(a.UploadMbps)
	s.RTTP95Ms, s.RTTMeasured = measured(a.RTTP95Ms)
	s.LossRate, s.LossMeasured = measured(a.PacketLossRate)
	return s
}

// scopeConsistentSamples keeps only samples matching the declared scope and
// rejects samples that are stale, future-dated, or from the wrong evidence
// class instead of silently mixing them.
func scopeConsistentSamples(samples []VerificationSample, scope VerificationScope, kind string, v *VerificationVerdict, now time.Time, policy VerificationPolicy) []VerificationSample {
	var out []VerificationSample
	sawStale := false
	for _, s := range samples {
		if s.At.IsZero() || s.At.After(now.Add(time.Minute)) {
			continue
		}
		if policy.MaxEvidenceAge > 0 && now.Sub(s.At) > policy.MaxEvidenceAge {
			sawStale = true
			continue
		}
		if s.EndpointID != "" && scope.EndpointID != "" && s.EndpointID != scope.EndpointID {
			continue
		}
		if s.ISPFamily != "" && scope.ISPFamily != "" && !strings.EqualFold(s.ISPFamily, scope.ISPFamily) {
			continue
		}
		if s.WorkloadID != "" && scope.WorkloadID != "" && s.WorkloadID != scope.WorkloadID {
			continue
		}
		if kind == VerificationScopeLab && s.Source != "lab" {
			continue
		}
		if kind == VerificationScopeField && s.Source == "lab" {
			continue
		}
		out = append(out, s)
	}
	if sawStale && len(out) == 0 {
		v.Blockers = append(v.Blockers, "stale: all samples exceed max evidence age")
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].At.Before(out[j].At) })
	return out
}

func blockersContain(blockers []string, prefix string) []string {
	var out []string
	for _, b := range blockers {
		if strings.HasPrefix(b, prefix) {
			out = append(out, b)
		}
	}
	return out
}

func countDistinctAgents(samples []VerificationSample) int {
	seen := map[string]bool{}
	for _, s := range samples {
		if id := strings.TrimSpace(s.AgentID); id != "" {
			seen[id] = true
		}
	}
	return len(seen)
}

func countDistinctWindows(samples []VerificationSample) int {
	seen := map[int64]bool{}
	for _, s := range samples {
		if !s.At.IsZero() {
			seen[s.At.Truncate(5*time.Minute).Unix()] = true
		}
	}
	return len(seen)
}

// compareVerificationMetrics compares only metrics measured in both windows.
func compareVerificationMetrics(pre, post []VerificationSample) []MetricDelta {
	type spec struct {
		name string
		unit string
		get  func(VerificationSample) (float64, bool)
	}
	specs := []spec{
		{"download_mbps", "Mbps", func(s VerificationSample) (float64, bool) { return s.DownloadMbps, s.DownloadMeasured }},
		{"upload_mbps", "Mbps", func(s VerificationSample) (float64, bool) { return s.UploadMbps, s.UploadMeasured }},
		{"success_rate", "fraction", func(s VerificationSample) (float64, bool) { return s.SuccessRate, s.SuccessMeasured }},
		{"rtt_p95_ms", "ms", func(s VerificationSample) (float64, bool) { return s.RTTP95Ms, s.RTTMeasured }},
		{"loss_rate", "fraction", func(s VerificationSample) (float64, bool) { return s.LossRate, s.LossMeasured }},
	}
	var out []MetricDelta
	for _, sp := range specs {
		var a, b []float64
		for _, s := range pre {
			if v, ok := sp.get(s); ok && !math.IsNaN(v) && !math.IsInf(v, 0) {
				a = append(a, v)
			}
		}
		for _, s := range post {
			if v, ok := sp.get(s); ok && !math.IsNaN(v) && !math.IsInf(v, 0) {
				b = append(b, v)
			}
		}
		if len(a) == 0 || len(b) == 0 {
			continue
		}
		preMed, postMed := medianFloat(a), medianFloat(b)
		d := MetricDelta{
			Metric: sp.name, Unit: sp.unit, PreMedian: preMed, PostMedian: postMed,
			AbsoluteDelta: postMed - preMed, PreSamples: len(a), PostSamples: len(b),
		}
		if preMed != 0 {
			d.ChangePct = (postMed/preMed - 1) * 100
			d.PctDefined = true
		}
		out = append(out, d)
	}
	return out
}

func dedupeVerification(v VerificationVerdict) VerificationVerdict {
	seen := map[string]bool{}
	var reasons []string
	for _, r := range v.Reasons {
		if !seen[r] {
			seen[r] = true
			reasons = append(reasons, r)
		}
	}
	v.Reasons = reasons
	seen = map[string]bool{}
	var blockers []string
	for _, b := range v.Blockers {
		if !seen[b] {
			seen[b] = true
			blockers = append(blockers, b)
		}
	}
	v.Blockers = blockers
	seen = map[string]bool{}
	var missing []string
	for _, m := range v.MissingEvidence {
		if !seen[m] {
			seen[m] = true
			missing = append(missing, m)
		}
	}
	v.MissingEvidence = missing
	return v
}
