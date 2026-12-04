package optimizer

import (
	"math"
	"testing"
)

func TestWeightsValidation(t *testing.T) {
	if err := DefaultWeights().validate(); err != nil {
		t.Fatalf("default weights must be valid: %v", err)
	}
	if math.Abs(DefaultWeights().Sum()-1) > weightSumTolerance {
		t.Fatalf("default weights must sum to 1, got %v", DefaultWeights().Sum())
	}
	bad := DefaultWeights()
	bad.Download = 0.4
	if err := bad.validate(); err == nil {
		t.Fatal("weights not summing to one must be rejected")
	}
	neg := DefaultWeights()
	neg.Jitter = -0.05
	neg.Latency = 0.10
	if err := neg.validate(); err == nil {
		t.Fatal("negative weight must be rejected")
	}
	nan := DefaultWeights()
	nan.Jitter = math.NaN()
	if err := nan.validate(); err == nil {
		t.Fatal("non-finite weight must be rejected")
	}
}

func TestRankComponentsAreBoundedAndDirectional(t *testing.T) {
	b := validBaseline()
	c := b
	c.DownloadMbps = Measured(80)      // +100%
	c.UploadMbps = Measured(10)        // -50%
	c.SuccessRate = Measured(1.0)      // better
	c.P95Millis = Measured(50)         // better
	c.JitterMillis = Measured(4)       // better
	c.RetransmissionRate = Measured(0) // better

	r := Rank(b, c, DefaultPolicy())
	if !r.Available {
		t.Fatalf("ranking should be available: %+v", r)
	}
	for name, v := range r.Components {
		if v < 0 || v > 1 {
			t.Fatalf("component %s out of [0,1]: %v", name, v)
		}
	}
	if r.Components[ComponentDownload] != 1 {
		t.Fatalf("a +100%% download gain at scale 0.5 must saturate at 1, got %v", r.Components[ComponentDownload])
	}
	if r.Components[ComponentUpload] != 0 {
		t.Fatalf("a -50%% upload regression at scale 0.5 must saturate at 0, got %v", r.Components[ComponentUpload])
	}
	if r.Components[ComponentLatency] != 1 {
		t.Fatalf("halving P95 must saturate the latency component at 1, got %v", r.Components[ComponentLatency])
	}
	if math.Abs(r.Components[ComponentStability]-0.55) > 1e-12 {
		t.Fatalf("a 1 percentage-point success gain at rate scale 0.10 must score 0.55, got %v", r.Components[ComponentStability])
	}
	if r.Score < 0 || r.Score > 1 {
		t.Fatalf("score out of [0,1]: %v", r.Score)
	}
}

func TestRankRateComponentsSaturateAtScale(t *testing.T) {
	b := validBaseline()
	b.SuccessRate = Measured(0.90)
	b.RetransmissionRate = Measured(0.10)
	c := b
	c.SuccessRate = Measured(1.0)
	c.RetransmissionRate = Measured(0)
	r := Rank(b, c, DefaultPolicy())
	if !r.Available {
		t.Fatalf("ranking should be available: %+v", r)
	}
	if math.Abs(r.Components[ComponentStability]-1) > 1e-12 {
		t.Fatalf("stability must saturate at 1, got %v", r.Components[ComponentStability])
	}
	if math.Abs(r.Components[ComponentRetransmission]-1) > 1e-12 {
		t.Fatalf("retransmission must saturate at 1, got %v", r.Components[ComponentRetransmission])
	}
}

func TestRankNoChangeScoresExactlyHalf(t *testing.T) {
	b := validBaseline()
	r := Rank(b, b, DefaultPolicy())
	if !r.Available {
		t.Fatalf("identical measurements must rank: %+v", r)
	}
	for name, v := range r.Components {
		if math.Abs(v-0.5) > 1e-12 {
			t.Fatalf("component %s = %v, want 0.5 for no change", name, v)
		}
	}
	if math.Abs(r.Score-0.5) > 1e-12 {
		t.Fatalf("score = %v, want 0.5", r.Score)
	}
}

func TestRankRejectsIncompleteMetricSetWithoutRedistribution(t *testing.T) {
	// A missing or unsupported metric makes a component unavailable on either
	// side of the comparison.
	missingCases := []struct {
		name   string
		mutate func(*Measurement)
		want   string
	}{
		{"missing_jitter", func(m *Measurement) { m.JitterMillis = Missing("x") }, ComponentJitter},
		{"unsupported_retransmission", func(m *Measurement) { m.RetransmissionRate = Unsupported("x") }, ComponentRetransmission},
		{"missing_latency", func(m *Measurement) { m.P95Millis = Missing("x") }, ComponentLatency},
		{"missing_stability", func(m *Measurement) { m.SuccessRate = Missing("x") }, ComponentStability},
		{"missing_download", func(m *Measurement) { m.DownloadMbps = Missing("x") }, ComponentDownload},
		{"missing_upload", func(m *Measurement) { m.UploadMbps = Missing("x") }, ComponentUpload},
	}
	// A non-positive baseline has no defined ratio normalization. A measured
	// zero on the candidate side is a real observation and stays rankable.
	zeroBaselineCases := []struct {
		name   string
		mutate func(*Measurement)
		want   string
	}{
		{"zero_baseline_download", func(m *Measurement) { m.DownloadMbps = Measured(0) }, ComponentDownload},
		{"zero_baseline_upload", func(m *Measurement) { m.UploadMbps = Measured(0) }, ComponentUpload},
		{"zero_baseline_latency", func(m *Measurement) { m.P95Millis = Measured(0) }, ComponentLatency},
		{"zero_baseline_jitter", func(m *Measurement) { m.JitterMillis = Measured(0) }, ComponentJitter},
	}
	check := func(t *testing.T, mutate func(*Measurement), side, want string) {
		t.Helper()
		b := validBaseline()
		c := validBaseline()
		if side == "baseline" {
			mutate(&b)
		} else {
			mutate(&c)
		}
		r := Rank(b, c, DefaultPolicy())
		if r.Available {
			t.Fatalf("ranking must be unavailable: %+v", r)
		}
		if r.Reason != ReasonInsufficientRanking {
			t.Fatalf("reason = %q", r.Reason)
		}
		if len(r.MissingComponents) != 1 || r.MissingComponents[0] != want {
			t.Fatalf("missing components = %v, want [%s]", r.MissingComponents, want)
		}
		if r.Score != 0 || r.Components != nil {
			t.Fatal("no score or components may be invented")
		}
	}
	for _, side := range []string{"baseline", "candidate"} {
		for _, tc := range missingCases {
			t.Run(side+"/"+tc.name, func(t *testing.T) { check(t, tc.mutate, side, tc.want) })
		}
	}
	for _, tc := range zeroBaselineCases {
		t.Run("baseline/"+tc.name, func(t *testing.T) { check(t, tc.mutate, "baseline", tc.want) })
	}
}

func TestRankCandidateZeroIsAScoredObservationNotMissing(t *testing.T) {
	b := validBaseline()
	c := b
	c.DownloadMbps = Measured(0)
	r := Rank(b, c, DefaultPolicy())
	if !r.Available {
		t.Fatalf("a measured zero must remain rankable: %+v", r)
	}
	if r.Components[ComponentDownload] != 0 {
		t.Fatalf("a total download collapse must score 0, got %v", r.Components[ComponentDownload])
	}
}

func TestRankIsDeterministicAndPure(t *testing.T) {
	b := validBaseline()
	c := b
	c.DownloadMbps = Measured(52)
	c.UploadMbps = Measured(23)
	first := Rank(b, c, DefaultPolicy())
	for i := 0; i < 20; i++ {
		if got := Rank(b, c, DefaultPolicy()); got.Score != first.Score {
			t.Fatalf("score not deterministic: %v != %v", got.Score, first.Score)
		}
	}
	// Inputs must not be mutated by ranking.
	if b.DownloadMbps.Value != 40 || c.DownloadMbps.Value != 52 {
		t.Fatal("Rank must not mutate its inputs")
	}
}

func TestRankRejectsInvalidWeights(t *testing.T) {
	b := validBaseline()
	p := DefaultPolicy()
	p.Weights.Download = 0.9
	r := Rank(b, b, p)
	if r.Available {
		t.Fatal("invalid weights must not produce a score")
	}
	if r.Reason != ReasonPolicyInvalid {
		t.Fatalf("reason = %q", r.Reason)
	}
}

func TestRankExplainIsDeterministic(t *testing.T) {
	b := validBaseline()
	c := b
	c.DownloadMbps = Measured(48)
	r := Rank(b, c, DefaultPolicy())
	if r.Explain() != Rank(b, c, DefaultPolicy()).Explain() {
		t.Fatal("Explain must be deterministic")
	}
	missing := validBaseline()
	missing.JitterMillis = Missing("x")
	if got := Rank(b, missing, DefaultPolicy()).Explain(); got == "" {
		t.Fatal("Explain must describe unavailable rankings")
	}
}

func TestNormalizeHelpersStayBounded(t *testing.T) {
	if v, ok := normalizeRatio(0, 10, 0.5, true); ok {
		t.Fatalf("zero baseline must not normalize, got %v", v)
	}
	if v, ok := normalizeRatio(math.NaN(), 10, 0.5, true); ok {
		t.Fatalf("NaN baseline must not normalize, got %v", v)
	}
	for _, v := range []float64{1e9, -1e9, math.Inf(1), math.Inf(-1)} {
		if got := clamp01(v); got < 0 || got > 1 || math.IsNaN(got) {
			t.Fatalf("clamp01(%v) = %v", v, got)
		}
	}
	if v, ok := normalizeRate(math.NaN(), 0.5, 0.1, true); ok {
		t.Fatalf("NaN rate must not normalize, got %v", v)
	}
}
