package optimizer

import (
	"math"
	"testing"
	"time"
)

// refNow is the fixed evaluation instant used by the deterministic tests.
var refNow = time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)

// validBaseline is a fully populated, structurally valid synthetic baseline.
func validBaseline() Measurement {
	return Measurement{
		NodeID:              "node-a",
		InboundID:           7,
		ConfigRevision:      "rev-1",
		Protocol:            "vless",
		Transport:           "tcp",
		Security:            "reality",
		Source:              "bench-agent",
		WorkloadID:          "workload-v1",
		ASN:                 197207,
		ISP:                 "isp",
		Province:            "province",
		MeasuredAt:          refNow.Add(-30 * time.Minute),
		ObservationDuration: 5 * time.Minute,
		Attempts:            100,
		Successes:           Measured(99),
		Failures:            Measured(1),
		SuccessRate:         Measured(0.99),
		DownloadMbps:        Measured(40),
		UploadMbps:          Measured(20),
		P50Millis:           Measured(60),
		P95Millis:           Measured(100),
		JitterMillis:        Measured(8),
		RetransmissionRate:  Measured(0.01),
	}
}

func evaluateWith(t *testing.T, baseline, candidate Measurement, p Policy) Result {
	t.Helper()
	return Evaluate(baseline, candidate, p, refNow)
}

func TestEvaluateBalancedImprovementIsReviewEligible(t *testing.T) {
	b := validBaseline()
	c := b
	c.DownloadMbps = Measured(48)
	c.UploadMbps = Measured(24)
	got := evaluateWith(t, b, c, DefaultPolicy())
	if !got.ReviewEligible {
		t.Fatalf("expected review eligibility, got %+v", got)
	}
	if got.DeploymentApproved {
		t.Fatal("evaluation engine must never grant deployment approval")
	}
	if len(got.FailedGates) != 0 {
		t.Fatalf("expected no failed gates, got %v", got.FailedGates)
	}
	if got.ReasonCodes[0] != ReasonReviewCandidate {
		t.Fatalf("primary reason = %q", got.ReasonCodes[0])
	}
	if !got.GainsEvaluable {
		t.Fatal("gains must be evaluable")
	}
	if math.Abs(got.DownloadImprovement-0.2) > 1e-9 || math.Abs(got.UploadImprovement-0.2) > 1e-9 {
		t.Fatalf("gains = %+v", got)
	}
	if math.Abs(got.MeanGoodputImprovement-0.2) > 1e-9 {
		t.Fatalf("mean gain = %v", got.MeanGoodputImprovement)
	}
}

func TestEvaluateNeverApprovesDeployment(t *testing.T) {
	b := validBaseline()
	c := b
	c.DownloadMbps = Measured(400)
	c.UploadMbps = Measured(200)
	got := evaluateWith(t, b, c, DefaultPolicy())
	if got.DeploymentApproved {
		t.Fatal("DeploymentApproved must always be false")
	}
	if !got.ReviewEligible {
		t.Fatalf("expected review eligibility, got %+v", got)
	}
}

func TestEvaluateDownloadGainHidingUploadRegression(t *testing.T) {
	b := validBaseline()
	c := b
	c.DownloadMbps = Measured(80)
	c.UploadMbps = Measured(12)
	got := evaluateWith(t, b, c, DefaultPolicy())
	if got.ReviewEligible {
		t.Fatal("upload regression must block eligibility")
	}
	if !containsString(got.FailedGates, ReasonDirectionRegress) {
		t.Fatalf("expected direction regression gate, got %v", got.FailedGates)
	}
	// The mean gain is still large; the direction gate must win.
	if got.MeanGoodputImprovement < DefaultPolicy().MinMeanGoodputGain {
		t.Fatalf("test fixture should have a passing mean gain, got %v", got.MeanGoodputImprovement)
	}
}

func TestEvaluateUploadGainHidingDownloadRegression(t *testing.T) {
	b := validBaseline()
	c := b
	c.DownloadMbps = Measured(12)
	c.UploadMbps = Measured(80)
	got := evaluateWith(t, b, c, DefaultPolicy())
	if got.ReviewEligible {
		t.Fatal("download regression must block eligibility")
	}
	if !containsString(got.FailedGates, ReasonDirectionRegress) {
		t.Fatalf("expected direction regression gate, got %v", got.FailedGates)
	}
}

func TestEvaluateInsufficientSamples(t *testing.T) {
	b := validBaseline()
	c := b
	c.Attempts = 29
	c.Successes = Measured(29)
	c.Failures = Measured(0)
	c.SuccessRate = Measured(1)
	c.DownloadMbps = Measured(48)
	c.UploadMbps = Measured(24)
	got := evaluateWith(t, b, c, DefaultPolicy())
	if got.ReviewEligible {
		t.Fatal("insufficient samples must block eligibility")
	}
	if !containsString(got.FailedGates, ReasonInsufficient) {
		t.Fatalf("expected insufficient samples gate, got %v", got.FailedGates)
	}
	if got.CandidateSamples != 29 {
		t.Fatalf("candidate samples = %d", got.CandidateSamples)
	}
}

func TestEvaluateBaselineInsufficientSamples(t *testing.T) {
	b := validBaseline()
	b.Attempts = 10
	c := validBaseline()
	c.DownloadMbps = Measured(48)
	c.UploadMbps = Measured(24)
	got := evaluateWith(t, b, c, DefaultPolicy())
	if got.ReviewEligible || !containsString(got.FailedGates, ReasonInsufficient) {
		t.Fatalf("baseline sample gate not enforced: %+v", got)
	}
}

func TestEvaluateMissingJitterAndRetransmissionBlocksRankingOnly(t *testing.T) {
	b := validBaseline()
	c := b
	c.DownloadMbps = Measured(48)
	c.UploadMbps = Measured(24)
	c.JitterMillis = Missing("not_reported")
	c.RetransmissionRate = Unsupported("not_measurable")
	got := evaluateWith(t, b, c, DefaultPolicy())
	if !got.ReviewEligible {
		t.Fatalf("missing ranking metrics must not fail hard gates: %+v", got)
	}
	if got.Ranking.Available {
		t.Fatal("ranking must be unavailable when ranking metrics are missing")
	}
	if got.Ranking.Reason != ReasonInsufficientRanking {
		t.Fatalf("ranking reason = %q", got.Ranking.Reason)
	}
	if len(got.Ranking.MissingComponents) != 2 {
		t.Fatalf("missing components = %v", got.Ranking.MissingComponents)
	}
	// Weights must never be silently redistributed.
	if got.Ranking.Score != 0 {
		t.Fatalf("score must not be invented, got %v", got.Ranking.Score)
	}
}

func TestEvaluateMissingRequiredEvidenceIsRejected(t *testing.T) {
	b := validBaseline()
	c := b
	c.UploadMbps = Missing("agent_did_not_measure")
	got := evaluateWith(t, b, c, DefaultPolicy())
	if got.ReviewEligible {
		t.Fatal("missing required evidence must block eligibility")
	}
	if !containsString(got.FailedGates, ReasonMissingEvidence) {
		t.Fatalf("expected missing evidence gate, got %v", got.FailedGates)
	}
	if len(got.MissingEvidence) == 0 {
		t.Fatal("missing evidence must be reported")
	}
}

func TestEvaluateInvalidPercentageRanges(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*Measurement)
	}{
		{"success_rate_above_one", func(m *Measurement) { m.SuccessRate = Measured(1.5) }},
		{"success_rate_negative", func(m *Measurement) { m.SuccessRate = Measured(-0.1) }},
		{"retransmission_above_one", func(m *Measurement) { m.RetransmissionRate = Measured(1.2) }},
		{"retransmission_negative", func(m *Measurement) { m.RetransmissionRate = Measured(-0.01) }},
		{"negative_download", func(m *Measurement) { m.DownloadMbps = Measured(-1) }},
		{"p95_below_p50", func(m *Measurement) { m.P95Millis = Measured(10) }},
		{"negative_attempts", func(m *Measurement) { m.Attempts = -5 }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			b := validBaseline()
			c := b
			c.DownloadMbps = Measured(48)
			c.UploadMbps = Measured(24)
			tc.mutate(&c)
			got := evaluateWith(t, b, c, DefaultPolicy())
			if got.ReviewEligible {
				t.Fatal("invalid evidence must block eligibility")
			}
			if !containsString(got.FailedGates, ReasonInvalidEvidence) {
				t.Fatalf("expected invalid evidence gate, got %v", got.FailedGates)
			}
			if len(got.InvalidEvidence) == 0 {
				t.Fatal("invalid evidence must be reported")
			}
		})
	}
}

func TestEvaluateRejectsNaNAndInfinity(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*Measurement)
	}{
		{"nan_download", func(m *Measurement) { m.DownloadMbps = Measured(math.NaN()) }},
		{"inf_upload", func(m *Measurement) { m.UploadMbps = Measured(math.Inf(1)) }},
		{"neg_inf_p95", func(m *Measurement) { m.P95Millis = Measured(math.Inf(-1)) }},
		{"nan_success_rate", func(m *Measurement) { m.SuccessRate = Measured(math.NaN()) }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			b := validBaseline()
			c := b
			tc.mutate(&c)
			got := evaluateWith(t, b, c, DefaultPolicy())
			if got.ReviewEligible {
				t.Fatal("NaN/Inf must block eligibility")
			}
			if !containsString(got.FailedGates, ReasonInvalidEvidence) {
				t.Fatalf("expected invalid evidence gate, got %v", got.FailedGates)
			}
		})
	}
}

func TestEvaluateZeroDenominatorIsRejectedWithoutDividingByZero(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mutate func(*Measurement)
	}{
		{"zero_baseline_download", func(m *Measurement) { m.DownloadMbps = Measured(0) }},
		{"zero_baseline_upload", func(m *Measurement) { m.UploadMbps = Measured(0) }},
		{"zero_baseline_p95", func(m *Measurement) { m.P95Millis = Measured(0) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := validBaseline()
			tc.mutate(&b)
			c := validBaseline()
			c.DownloadMbps = Measured(48)
			c.UploadMbps = Measured(24)
			got := evaluateWith(t, b, c, DefaultPolicy())
			if got.ReviewEligible {
				t.Fatal("zero denominator must block eligibility")
			}
			if !containsString(got.FailedGates, ReasonZeroDenominator) {
				t.Fatalf("expected zero denominator gate, got %v", got.FailedGates)
			}
			if got.GainsEvaluable {
				t.Fatal("gains must not be reported as evaluable")
			}
			if math.IsNaN(got.DownloadImprovement) || math.IsInf(got.DownloadImprovement, 0) {
				t.Fatalf("gain must never be NaN/Inf: %v", got.DownloadImprovement)
			}
		})
	}
}

func TestEvaluateMeasuredZeroIsNotTreatedAsMissing(t *testing.T) {
	b := validBaseline()
	c := b
	c.JitterMillis = Measured(0)
	got := evaluateWith(t, b, c, DefaultPolicy())
	// A measured zero jitter is a real observation and must normalize.
	if !got.Ranking.Available {
		t.Fatalf("measured zero jitter must remain usable for ranking: %+v", got.Ranking)
	}
	if v, ok := got.Ranking.Components[ComponentJitter]; !ok || v != 1 {
		t.Fatalf("measured zero jitter should score best (1), got %v (ok=%v)", v, ok)
	}
	// A missing jitter is not usable.
	c.JitterMillis = Missing("absent")
	got = evaluateWith(t, b, c, DefaultPolicy())
	if got.Ranking.Available {
		t.Fatal("missing jitter must not be treated as zero")
	}
}

func TestEvaluateLatencyRegression(t *testing.T) {
	b := validBaseline()
	c := b
	c.DownloadMbps = Measured(48)
	c.UploadMbps = Measured(24)
	c.P95Millis = Measured(150)
	got := evaluateWith(t, b, c, DefaultPolicy())
	if got.ReviewEligible {
		t.Fatal("latency regression must block eligibility")
	}
	if !containsString(got.FailedGates, ReasonLatencyRegress) {
		t.Fatalf("expected latency regression gate, got %v", got.FailedGates)
	}
	if math.Abs(got.P95LatencyChange-0.5) > 1e-9 {
		t.Fatalf("p95 change = %v", got.P95LatencyChange)
	}
}

func TestEvaluateExactThresholdBoundaries(t *testing.T) {
	p := DefaultPolicy()
	cases := []struct {
		name     string
		mutate   func(b, c *Measurement)
		eligible bool
		gate     string
	}{
		{
			name: "mean_gain_exactly_at_minimum_passes",
			mutate: func(b, c *Measurement) {
				c.DownloadMbps = Measured(44)
				c.UploadMbps = Measured(22)
			},
			eligible: true,
		},
		{
			name: "mean_gain_just_below_minimum_fails",
			mutate: func(b, c *Measurement) {
				c.DownloadMbps = Measured(43.9)
				c.UploadMbps = Measured(21.9)
			},
			eligible: false,
			gate:     ReasonInsufficientGain,
		},
		{
			name: "direction_regression_exactly_at_limit_passes",
			mutate: func(b, c *Measurement) {
				c.DownloadMbps = Measured(38)
				c.UploadMbps = Measured(30)
			},
			eligible: true,
		},
		{
			name: "direction_regression_just_beyond_limit_fails",
			mutate: func(b, c *Measurement) {
				c.DownloadMbps = Measured(37.9)
				c.UploadMbps = Measured(30)
			},
			eligible: false,
			gate:     ReasonDirectionRegress,
		},
		{
			name: "p95_regression_exactly_at_limit_passes",
			mutate: func(b, c *Measurement) {
				c.DownloadMbps = Measured(48)
				c.UploadMbps = Measured(24)
				c.P95Millis = Measured(115)
			},
			eligible: true,
		},
		{
			name: "p95_regression_just_beyond_limit_fails",
			mutate: func(b, c *Measurement) {
				c.DownloadMbps = Measured(48)
				c.UploadMbps = Measured(24)
				c.P95Millis = Measured(115.1)
			},
			eligible: false,
			gate:     ReasonLatencyRegress,
		},
		{
			name: "success_rate_exactly_at_floor_passes",
			mutate: func(b, c *Measurement) {
				c.DownloadMbps = Measured(48)
				c.UploadMbps = Measured(24)
				c.SuccessRate = Measured(0.98)
			},
			eligible: true,
		},
		{
			name: "success_rate_just_below_floor_fails",
			mutate: func(b, c *Measurement) {
				c.DownloadMbps = Measured(48)
				c.UploadMbps = Measured(24)
				c.SuccessRate = Measured(0.9799)
			},
			eligible: false,
			gate:     ReasonSuccessFloor,
		},
		{
			name: "success_regression_exactly_at_limit_passes",
			mutate: func(b, c *Measurement) {
				b.SuccessRate = Measured(0.995)
				c.DownloadMbps = Measured(48)
				c.UploadMbps = Measured(24)
				c.SuccessRate = Measured(0.985)
			},
			eligible: true,
		},
		{
			name: "success_regression_just_beyond_limit_fails",
			mutate: func(b, c *Measurement) {
				b.SuccessRate = Measured(0.995)
				c.DownloadMbps = Measured(48)
				c.UploadMbps = Measured(24)
				c.SuccessRate = Measured(0.984)
			},
			eligible: false,
			gate:     ReasonSuccessRegress,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			b := validBaseline()
			c := validBaseline()
			tc.mutate(&b, &c)
			got := Evaluate(b, c, p, refNow)
			if got.ReviewEligible != tc.eligible {
				t.Fatalf("eligible = %v, want %v (gates=%v)", got.ReviewEligible, tc.eligible, got.FailedGates)
			}
			if tc.gate != "" && !containsString(got.FailedGates, tc.gate) {
				t.Fatalf("expected gate %q, got %v", tc.gate, got.FailedGates)
			}
		})
	}
}

func TestEvaluateStaleAndMismatchedContexts(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(b, c *Measurement, p *Policy)
		gate   string
	}{
		{
			name: "stale_candidate",
			mutate: func(b, c *Measurement, p *Policy) {
				c.MeasuredAt = refNow.Add(-25 * time.Hour)
			},
			gate: ReasonStaleEvidence,
		},
		{
			name: "stale_baseline",
			mutate: func(b, c *Measurement, p *Policy) {
				b.MeasuredAt = refNow.Add(-25 * time.Hour)
			},
			gate: ReasonStaleEvidence,
		},
		{
			name: "future_measurement",
			mutate: func(b, c *Measurement, p *Policy) {
				c.MeasuredAt = refNow.Add(time.Hour)
			},
			gate: ReasonStaleEvidence,
		},
		{
			name: "workload_mismatch",
			mutate: func(b, c *Measurement, p *Policy) {
				c.WorkloadID = "workload-v2"
			},
			gate: ReasonIncompatible,
		},
		{
			name: "asn_mismatch",
			mutate: func(b, c *Measurement, p *Policy) {
				c.ASN = 44244
			},
			gate: ReasonIncompatible,
		},
		{
			name: "source_mismatch",
			mutate: func(b, c *Measurement, p *Policy) {
				c.Source = "other-agent"
			},
			gate: ReasonIncompatible,
		},
		{
			name: "target_mismatch",
			mutate: func(b, c *Measurement, p *Policy) {
				c.InboundID = 8
			},
			gate: ReasonIncompatible,
		},
		{
			name: "config_revision_mismatch",
			mutate: func(b, c *Measurement, p *Policy) {
				c.ConfigRevision = "rev-2"
			},
			gate: ReasonIncompatible,
		},
		{
			name: "pairing_skew_exceeded",
			mutate: func(b, c *Measurement, p *Policy) {
				c.MeasuredAt = refNow.Add(-7 * time.Hour)
			},
			gate: ReasonIncompatible,
		},
		{
			name: "absent_workload_id",
			mutate: func(b, c *Measurement, p *Policy) {
				b.WorkloadID = ""
				c.WorkloadID = ""
			},
			gate: ReasonIncompatible,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			b := validBaseline()
			c := validBaseline()
			c.DownloadMbps = Measured(48)
			c.UploadMbps = Measured(24)
			p := DefaultPolicy()
			tc.mutate(&b, &c, &p)
			got := Evaluate(b, c, p, refNow)
			if got.ReviewEligible {
				t.Fatal("stale or incompatible evidence must block eligibility")
			}
			if !containsString(got.FailedGates, tc.gate) {
				t.Fatalf("expected gate %q, got %v", tc.gate, got.FailedGates)
			}
			if got.Comparability.Comparable && tc.gate == ReasonIncompatible {
				t.Fatal("comparability must be reported as false")
			}
		})
	}
}

func TestEvaluateInvalidPolicy(t *testing.T) {
	b := validBaseline()
	c := validBaseline()
	c.DownloadMbps = Measured(48)
	c.UploadMbps = Measured(24)

	cases := []struct {
		name   string
		mutate func(*Policy)
	}{
		{"zero_min_samples", func(p *Policy) { p.MinSamples = 0 }},
		{"negative_min_samples", func(p *Policy) { p.MinSamples = -1 }},
		{"success_floor_out_of_range", func(p *Policy) { p.MinSuccessRate = 1.2 }},
		{"negative_success_floor", func(p *Policy) { p.MinSuccessRate = -0.1 }},
		{"regression_out_of_range", func(p *Policy) { p.MaxSuccessRegression = 1.5 }},
		{"direction_regression_out_of_range", func(p *Policy) { p.MaxDirectionRegression = 2 }},
		{"latency_regression_out_of_range", func(p *Policy) { p.MaxP95RTTRegression = -1 }},
		{"non_positive_gain", func(p *Policy) { p.MinMeanGoodputGain = 0 }},
		{"nan_gain", func(p *Policy) { p.MinMeanGoodputGain = math.NaN() }},
		{"weights_do_not_sum_to_one", func(p *Policy) { p.Weights.Download = 0.5 }},
		{"negative_weight", func(p *Policy) { p.Weights.Download = -0.1; p.Weights.Upload = 1.1 }},
		{"nan_weight", func(p *Policy) { p.Weights.Jitter = math.NaN() }},
		{"non_positive_age", func(p *Policy) { p.MaxMeasurementAge = 0 }},
		{"non_positive_skew", func(p *Policy) { p.MaxPairingSkew = 0 }},
		{"non_positive_scale", func(p *Policy) { p.RankingScale = 0 }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := DefaultPolicy()
			tc.mutate(&p)
			got := Evaluate(b, c, p, refNow)
			if got.ReviewEligible {
				t.Fatal("invalid policy must block eligibility")
			}
			if got.ReasonCodes[0] != ReasonPolicyInvalid {
				t.Fatalf("primary reason = %q", got.ReasonCodes[0])
			}
			if got.Ranking.Available {
				t.Fatal("invalid policy must not produce a ranking score")
			}
		})
	}
}

func TestEvaluateIsDeterministic(t *testing.T) {
	b := validBaseline()
	c := validBaseline()
	c.DownloadMbps = Measured(48)
	c.UploadMbps = Measured(24)
	first := Evaluate(b, c, DefaultPolicy(), refNow)
	for i := 0; i < 25; i++ {
		again := Evaluate(b, c, DefaultPolicy(), refNow)
		if again.DecisionID != first.DecisionID {
			t.Fatalf("decision ID is not deterministic: %s != %s", again.DecisionID, first.DecisionID)
		}
		if again.Ranking.Score != first.Ranking.Score {
			t.Fatalf("score is not deterministic: %v != %v", again.Ranking.Score, first.Ranking.Score)
		}
		if again.Summary() != first.Summary() {
			t.Fatalf("summary is not deterministic:\n%s\n%s", again.Summary(), first.Summary())
		}
	}
	// A different input must produce a different decision ID.
	other := c
	other.DownloadMbps = Measured(49)
	if Evaluate(b, other, DefaultPolicy(), refNow).DecisionID == first.DecisionID {
		t.Fatal("different inputs must produce different decision IDs")
	}
}

func TestHardGateRejectionDespiteHighWeightedScore(t *testing.T) {
	b := validBaseline()
	c := b
	// Enormous throughput gains: the ranking score saturates near 1.
	c.DownloadMbps = Measured(400)
	c.UploadMbps = Measured(200)
	c.P95Millis = Measured(20)
	c.JitterMillis = Measured(1)
	c.RetransmissionRate = Measured(0)
	// ...but reliability collapses, which is a hard gate.
	c.SuccessRate = Measured(0.50)

	got := evaluateWith(t, b, c, DefaultPolicy())
	if got.ReviewEligible {
		t.Fatal("weighted score must never override a hard gate")
	}
	if !got.Ranking.Available {
		t.Fatalf("ranking should still be computed for reporting: %+v", got.Ranking)
	}
	if got.Ranking.Score < 0.8 {
		t.Fatalf("fixture should produce a high score, got %v", got.Ranking.Score)
	}
	if !containsString(got.FailedGates, ReasonSuccessFloor) {
		t.Fatalf("expected success floor gate, got %v", got.FailedGates)
	}
	if got.DeploymentApproved {
		t.Fatal("deployment approval must never be granted")
	}
}

func TestEvaluateRecordsPolicyVersionAndCaveats(t *testing.T) {
	b := validBaseline()
	c := b
	got := evaluateWith(t, b, c, DefaultPolicy())
	if got.PolicyVersion != PolicyVersion {
		t.Fatalf("policy version = %q", got.PolicyVersion)
	}
	if !got.EvaluatedAt.Equal(refNow) {
		t.Fatalf("evaluated at = %v", got.EvaluatedAt)
	}
	if len(got.Caveats) == 0 {
		t.Fatal("standing caveats must always be recorded")
	}
}

func TestEvaluateReportsSampleCounts(t *testing.T) {
	b := validBaseline()
	b.Attempts = 55
	c := validBaseline()
	c.Attempts = 77
	got := evaluateWith(t, b, c, DefaultPolicy())
	if got.BaselineSamples != 55 || got.CandidateSamples != 77 {
		t.Fatalf("sample counts = %d/%d", got.BaselineSamples, got.CandidateSamples)
	}
}

func containsString(list []string, want string) bool {
	for _, v := range list {
		if v == want {
			return true
		}
	}
	return false
}
