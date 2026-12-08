package learning

import (
	"strings"
	"testing"
	"time"

	"clivpn/internal/storage"
)

func testScope() Scope {
	return Scope{
		ResourceKey: "node-1|1", NodeID: "node-1", InboundID: 1, ASN: 44244,
		ISPFamily: "MCI", Objective: "speed", WorkloadID: "wl-1",
		Protocol: "vless", Transport: "tcp", Security: "reality", ConfigRevision: "rev-1",
	}
}

func testWindow(at time.Time, success int, dl, ul, retrans float64) Window {
	w := Window{
		Start: at.Add(-5 * time.Minute), End: at,
		ISPFamily: "MCI", Objective: "speed", WorkloadID: "wl-1", ConfigRevision: "rev-1",
		Attempts: 100, Successes: success, DownloadMbps: dl, UploadMbps: ul,
		P95RTTMs: 100, RetransmissionRate: retrans, Sources: 2, IndependentWindows: 3,
	}
	return w
}

func TestCompareWindowsRejectsInvalidComparisons(t *testing.T) {
	now := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	base := testWindow(now.Add(-2*time.Hour), 100, 100, 50, 0.01)
	cand := testWindow(now.Add(-time.Hour), 100, 110, 52, 0.01)

	other := testScope()
	other.ConfigRevision = "rev-2"
	res := CompareWindows(base, cand, CompareOptions{BaselineScope: testScope(), CandidateScope: other, Now: now})
	if res.Verdict != VerdictInvalid || !strings.Contains(strings.Join(res.Reasons, "|"), "not_comparable") {
		t.Fatalf("outdated configuration revision must be rejected: %+v", res)
	}

	otherISP := testScope()
	otherISP.ISPFamily = "Irancell"
	res = CompareWindows(base, cand, CompareOptions{BaselineScope: testScope(), CandidateScope: otherISP, Now: now})
	if res.Verdict != VerdictInvalid {
		t.Fatalf("different ISP cohort must be rejected: %+v", res)
	}

	old := base
	old.End = now.Add(-48 * time.Hour)
	res = CompareWindows(old, cand, CompareOptions{BaselineScope: testScope(), CandidateScope: testScope(), Now: now, MaxAge: time.Hour})
	if res.Verdict != VerdictInvalid || !strings.Contains(strings.Join(res.Reasons, "|"), "stale") {
		t.Fatalf("stale evidence must be rejected: %+v", res)
	}
}

func TestCompareWindowsNoisyMeasurementsStayInconclusive(t *testing.T) {
	now := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	base := testWindow(now.Add(-2*time.Hour), 100, 100, 50, 0.01)
	cand := testWindow(now.Add(-time.Hour), 100, 100, 50, 0.01)
	sub := []Window{
		testWindow(now.Add(-50*time.Minute), 100, 20, 10, 0.01),
		testWindow(now.Add(-40*time.Minute), 100, 180, 90, 0.01),
		testWindow(now.Add(-30*time.Minute), 100, 40, 20, 0.01),
		testWindow(now.Add(-20*time.Minute), 100, 160, 80, 0.01),
	}
	res := CompareWindows(base, cand, CompareOptions{BaselineScope: testScope(), CandidateScope: testScope(), Now: now, SubWindows: sub})
	if res.Verdict != VerdictNoisy {
		t.Fatalf("expected noisy verdict, got %+v", res)
	}
}

func TestCompareWindowsMisleadingPeakCannotHideReliabilityLoss(t *testing.T) {
	now := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	base := testWindow(now.Add(-2*time.Hour), 99, 50, 25, 0.01)
	peak := testWindow(now.Add(-time.Hour), 80, 500, 25, 0.10)
	res := CompareWindows(base, peak, CompareOptions{BaselineScope: testScope(), CandidateScope: testScope(), Now: now})
	if res.Verdict != VerdictRegressed || !res.ReliabilityRegression {
		t.Fatalf("a huge peak with lower success and higher retransmission must be a regression: %+v", res)
	}
}

func TestCompareWindowsDirectionRegressionBlocksSpeedGain(t *testing.T) {
	now := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	base := testWindow(now.Add(-2*time.Hour), 100, 100, 50, 0.01)
	cand := testWindow(now.Add(-time.Hour), 100, 160, 35, 0.01)
	res := CompareWindows(base, cand, CompareOptions{BaselineScope: testScope(), CandidateScope: testScope(), Now: now})
	if res.Verdict != VerdictRegressed {
		t.Fatalf("download gain hiding upload regression must not be improved: %+v", res)
	}
}

func TestAnalyzeWindowSeriesDetectsDeteriorationWithoutCausation(t *testing.T) {
	start := time.Date(2026, 12, 8, 0, 0, 0, 0, time.UTC)
	var ws []Window
	for i := 0; i < 6; i++ {
		w := testWindow(start.Add(time.Duration(i)*10*time.Minute), 100, 100-float64(i)*10, 50, 0.01)
		ws = append(ws, w)
	}
	rep := AnalyzeWindowSeries(ws, TrendOptions{})
	if rep.Causality != CausalityNotEstablished {
		t.Fatalf("trends must never claim causation: %+v", rep)
	}
	var declining bool
	for _, m := range rep.Metrics {
		if m.Metric == "download_mbps" && m.Direction == DirectionDeclining {
			declining = true
		}
	}
	if !declining {
		t.Fatalf("expected a declining download trend, got %+v", rep.Metrics)
	}

	// A configuration revision change splits the series and is reported as an observed shift.
	for i := 6; i < 10; i++ {
		w := testWindow(start.Add(time.Duration(i)*10*time.Minute), 100, float64(100-i*10), 50, 0.01)
		w.ConfigRevision = "rev-2"
		ws = append(ws, w)
	}
	rep = AnalyzeWindowSeries(ws, TrendOptions{})
	if rep.Segments != 2 || len(rep.Shifts) == 0 {
		t.Fatalf("expected two revision segments and a shift, got %+v", rep)
	}
}

func TestRecurringIssuesSeparateNoiseFromPatterns(t *testing.T) {
	base := time.Date(2026, 12, 8, 10, 0, 0, 0, time.UTC)
	burst := []FaultEvent{
		{Category: "dns_inconsistency", ResourceKey: "svc-1", At: base},
		{Category: "dns_inconsistency", ResourceKey: "svc-1", At: base.Add(time.Minute)},
		{Category: "dns_inconsistency", ResourceKey: "svc-1", At: base.Add(2 * time.Minute)},
	}
	got := DetectRecurringIssues(burst, RecurrenceOptions{})
	if len(got) != 1 || got[0].Recurring {
		t.Fatalf("a single burst must stay temporary noise: %+v", got)
	}
	spread := []FaultEvent{
		{Category: "dns_inconsistency", ResourceKey: "svc-1", At: base},
		{Category: "dns_inconsistency", ResourceKey: "svc-1", At: base.Add(24 * time.Hour)},
		{Category: "dns_inconsistency", ResourceKey: "svc-1", At: base.Add(48 * time.Hour)},
	}
	got = DetectRecurringIssues(spread, RecurrenceOptions{})
	if len(got) != 1 || !got[0].Recurring || got[0].DistinctDays != 3 {
		t.Fatalf("a multi-day pattern must be recurring: %+v", got)
	}
}

func TestForecastCapacityIsBoundedAndDocumented(t *testing.T) {
	short := ForecastCapacity([]CapacityPoint{{At: time.Now(), Observed: 10}}, CapacityOptions{})
	if short.Verdict != ForecastInconclusive || len(short.MissingEvidence) == 0 {
		t.Fatalf("too little history must be inconclusive: %+v", short)
	}
	start := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	var pts []CapacityPoint
	for i := 0; i < 6; i++ {
		pts = append(pts, CapacityPoint{At: start.AddDate(0, 0, i), Observed: 20 + float64(i)*4, Capacity: 100})
	}
	f := ForecastCapacity(pts, CapacityOptions{ThresholdPct: 80, MaxHorizonDays: 60})
	if f.Verdict != ForecastGrowing || f.DaysToThreshold <= 0 || len(f.Assumptions) == 0 {
		t.Fatalf("expected a bounded growing forecast, got %+v", f)
	}
	if f.Causality != CausalityNotEstablished {
		t.Fatalf("forecast must not claim causation: %+v", f)
	}
	for i := range pts {
		pts[i].Observed = 60 - float64(i)*4
	}
	if f := ForecastCapacity(pts, CapacityOptions{}); f.Verdict != ForecastStable {
		t.Fatalf("a decreasing series is not a growing-capacity risk: %+v", f)
	}
}

func TestOptimizationBoundariesNeverAuthorizeDeployment(t *testing.T) {
	good := OptimizationProposal{
		ResourceKey: "node-1|1", ConfigRevision: "rev-1", Action: "dns_failover",
		ReliabilityPreserved: true, BoundedExperiment: true, ExperimentBudgetMinutes: 30,
		LabEvidenceRef: "lab-run-1", EvidenceRefs: []string{"ev-1"},
	}
	b := ReviewOptimizationProposal(good)
	if !b.LabEligible || b.DeploymentAuthorized || !b.RequiresOperatorAuthorization || b.ExecutionPath != "remediate.Engine" {
		t.Fatalf("unexpected boundary verdict: %+v", b)
	}
	cases := []struct {
		name   string
		mutate func(*OptimizationProposal)
		want   string
	}{
		{"reliability", func(p *OptimizationProposal) { p.ReliabilityPreserved = false }, "reliability"},
		{"bandwidth limit", func(p *OptimizationProposal) { p.SyntheticBandwidthLimit = true }, "bandwidth"},
		{"unbounded", func(p *OptimizationProposal) { p.ExperimentBudgetMinutes = 1000 }, "unbounded"},
		{"protected", func(p *OptimizationProposal) { p.ProtectedResource = true }, "protected"},
		{"policy change", func(p *OptimizationProposal) { p.PolicyChange = true }, "policy"},
		{"no evidence", func(p *OptimizationProposal) { p.EvidenceRefs = nil }, "evidence"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := good
			p.EvidenceRefs = append([]string(nil), good.EvidenceRefs...)
			tc.mutate(&p)
			got := ReviewOptimizationProposal(p)
			if got.LabEligible || got.DeploymentAuthorized {
				t.Fatalf("expected a blocked proposal, got %+v", got)
			}
			if !strings.Contains(strings.Join(got.BlockedReasons, "|"), tc.want) {
				t.Fatalf("expected reason %q, got %+v", tc.want, got.BlockedReasons)
			}
		})
	}
	noLab := good
	noLab.LabEvidenceRef = ""
	if b := ReviewOptimizationProposal(noLab); !strings.Contains(strings.Join(b.BlockedReasons, "|"), "lab_evidence_required") {
		t.Fatalf("missing lab evidence must block promotion: %+v", b)
	}
}

func TestAnalyzeDecisionMemoryEffectiveness(t *testing.T) {
	now := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	records := []storage.DecisionMemoryRecord{
		{DecisionID: "d1", ResourceKey: "r1", ISPFamily: "MCI", Objective: "speed", ProposedChange: "dns_failover", OperatorDecision: "rejected", DecidedAt: now},
		{DecisionID: "d2", ResourceKey: "r1", ISPFamily: "MCI", Objective: "speed", ProposedChange: "dns_failover", OperatorDecision: "rejected", DecidedAt: now},
		{DecisionID: "d3", ResourceKey: "r2", ISPFamily: "Irancell", Objective: "speed", ProposedChange: "dns_failover", ExecutionOutcome: storage.AutoStateRecovered, PostChangeJSON: `{"dns_readback_ok":true,"service_health_ok":true}`, DecidedAt: now},
		{DecisionID: "d4", ResourceKey: "r3", ISPFamily: "MCI", Objective: "gaming", ProposedChange: "rotate_listener_port", RollbackOutcome: "verified_rollback", ExecutionOutcome: "failed", DecidedAt: now},
		{DecisionID: "d5", ResourceKey: "r4", ISPFamily: "MCI", Objective: "speed", ProposedChange: "dns_restore", ExecutionOutcome: storage.AutoStateConflictDetected, ReliabilityImpact: "rollback_required", DecidedAt: now},
		{DecisionID: "d6", ResourceKey: "r5", ISPFamily: "TCI", Objective: "speed", ProposedChange: "dns_failover", OperatorDecision: "pending"},
	}
	st := AnalyzeDecisionMemory(records)
	if st.Total != 6 || st.Pending != 1 || st.Rejected != 2 || st.ImprovedVerified != 1 || st.RolledBack != 1 || st.Ineffective != 1 {
		t.Fatalf("unexpected decision stats: %+v", st)
	}
	if st.RepeatedlyRejected != 1 || st.VerifiedRollbacks != 1 || st.RollbackFrequencyPct <= 0 {
		t.Fatalf("unexpected rejection/rollback stats: %+v", st)
	}
	if len(st.Cohorts) == 0 || len(st.Actions) == 0 {
		t.Fatalf("expected cohort and action aggregation: %+v", st)
	}
}
