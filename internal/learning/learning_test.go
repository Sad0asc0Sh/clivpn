package learning

import (
	"fmt"
	"path/filepath"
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
		ResourceKey: "node-1|1", NodeID: "node-1", InboundID: 1, InboundCount: 1,
		RevisionSource: RevisionSourceHistory,
		Attempts:       100, Successes: success, DownloadMbps: dl, UploadMbps: ul,
		P95RTTMs: 100, RetransmissionRate: retrans, Sources: 2, IndependentWindows: 3,
	}
	return w
}

func TestPassiveWindowsKeepInboundIdentitiesSeparate(t *testing.T) {
	start := time.Date(2026, 12, 8, 10, 0, 0, 0, time.UTC)
	rows := []storage.PassiveRouteWindow{
		{WindowStart: start, NodeID: "node-1", InboundID: 1, ISP: "MCI", ASN: 44244, Attempts: 10, OK: 9, GoodputKBps: 100},
		{WindowStart: start, NodeID: "node-1", InboundID: 2, ISP: "MCI", ASN: 44244, Attempts: 20, OK: 18, GoodputKBps: 200},
	}
	ws, winCov := WindowsFromPassive(rows, nil)
	if winCov.Kept != 2 || winCov.OmittedBySampleLimit != 0 {
		t.Fatalf("unexpected window coverage: %+v", winCov)
	}
	if len(ws) != 2 {
		t.Fatalf("distinct inbound identities must stay separate, got %+v", ws)
	}
	for _, w := range ws {
		if w.InboundCount != 1 || w.ResourceKey == "" || w.NodeID == "" || w.InboundID == 0 {
			t.Fatalf("unexpected resource window: %+v", w)
		}
		if w.RevisionSource != RevisionSourceUnknown || w.ConfigRevision != "" {
			t.Fatalf("historical revision must stay unknown without evidence: %+v", w)
		}
		if w.Objective != "" {
			t.Fatalf("passive learning must not assume an objective: %+v", w)
		}
	}
	agg := AggregateWindows(ws)
	if len(agg) != 1 || agg[0].InboundCount != 2 {
		t.Fatalf("aggregate must record composition, got %+v", agg)
	}
	if agg[0].RevisionSource != RevisionSourceUnknown {
		t.Fatalf("aggregate without shared revision must be unknown, got %+v", agg[0])
	}
}

func TestCompositionChangeIsNotConfigurationDrift(t *testing.T) {
	start := time.Date(2026, 12, 8, 0, 0, 0, 0, time.UTC)
	var ws []Window
	for i := 0; i < 6; i++ {
		w := testWindow(start.Add(time.Duration(i)*10*time.Minute), 100, 100, 50, 0.01)
		w.InboundCount = 1
		if i >= 3 {
			w.InboundCount = 2
		}
		w.RevisionSource = RevisionSourceMixedComposition
		ws = append(ws, w)
	}
	rep := AnalyzeWindowSeries(ws, TrendOptions{})
	var sawComposition, sawRevision bool
	for _, sh := range rep.Shifts {
		if sh.Kind == "sample_composition_changed" {
			sawComposition = true
		}
		if sh.Kind == "config_revision_changed" {
			sawRevision = true
		}
	}
	if !sawComposition || sawRevision {
		t.Fatalf("composition change must be reported separately, got %+v", rep.Shifts)
	}
	if len(rep.Uncertainty) == 0 {
		t.Fatalf("mixed revision must produce explicit uncertainty: %+v", rep)
	}
}

func TestRevisionResolverUsesOnlyMeasurementTimeHistory(t *testing.T) {
	st, err := storage.Open(filepath.Join(t.TempDir(), "rev.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	t0 := time.Date(2026, 12, 8, 8, 0, 0, 0, time.UTC)
	twinA := storage.InboundDigitalTwinRecord{
		TwinKey: "p1:node-1:1", PanelID: "p1", NodeID: "node-1", InboundID: 1,
		Enable: true, PresentUpstream: true, ListenerPort: 443, Protocol: "vless",
		Transport: "tcp", Security: "reality", ConfigRevision: "rev-A",
	}
	if _, err := st.ReconcileInboundTwinsSnapshot("p1", true, []storage.InboundDigitalTwinRecord{twinA}, t0); err != nil {
		t.Fatal(err)
	}
	twinB := twinA
	twinB.ListenerPort = 8443
	twinB.ConfigRevision = "rev-B"
	if _, err := st.ReconcileInboundTwinsSnapshot("p1", true, []storage.InboundDigitalTwinRecord{twinB}, t0.Add(2*time.Hour)); err != nil {
		t.Fatal(err)
	}
	twins, _ := st.ListInboundDigitalTwins(storage.InboundTwinFilter{IncludeStale: true})
	resolver := NewRevisionResolver(st, twins, 200)
	if rev, ok := resolver("node-1", 1, t0.Add(-time.Hour)); ok || rev != "" {
		t.Fatalf("no revision evidence exists before the first observation: %q %v", rev, ok)
	}
	if rev, ok := resolver("node-1", 1, t0.Add(time.Hour)); !ok || rev != "rev-A" {
		t.Fatalf("expected measurement-time revision rev-A, got %q %v", rev, ok)
	}
	if rev, ok := resolver("node-1", 1, t0.Add(3*time.Hour)); !ok || rev != "rev-B" {
		t.Fatalf("expected rev-B after the second observation, got %q %v", rev, ok)
	}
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

func TestCohortPaginationIsDeterministicAndAccountsForOmissions(t *testing.T) {
	start := time.Date(2026, 12, 8, 0, 0, 0, 0, time.UTC)
	var ws []Window
	for i := 0; i < 10; i++ {
		for j := 0; j < 5; j++ {
			w := testWindow(start.Add(time.Duration(j)*10*time.Minute), 100, 100, 50, 0.01)
			w.ISPFamily = fmt.Sprintf("ISP%02d", i)
			w.ResourceKey = fmt.Sprintf("node-%02d|1", i)
			ws = append(ws, w)
		}
	}
	now := start.Add(time.Hour)
	page0 := BuildSummary(nil, SummaryOptions{Windows: ws, Now: now})
	if page0.CohortCoverage.Total != 10 || page0.CohortCoverage.Included != 8 || page0.CohortCoverage.Omitted != 2 {
		t.Fatalf("unexpected page 0 coverage: %+v", page0.CohortCoverage)
	}
	if len(page0.Trends) != 8 {
		t.Fatalf("expected the bounded page size, got %d trends", len(page0.Trends))
	}
	for _, m := range page0.MissingEvidence {
		if m == "measurement_windows_empty" {
			t.Fatalf("omitted cohorts must not be reported as missing measurements: %+v", page0.MissingEvidence)
		}
	}
	page1 := BuildSummary(nil, SummaryOptions{Windows: ws, CohortPage: 1, Now: now})
	if page1.CohortCoverage.Included != 2 || page1.CohortCoverage.Omitted != 8 {
		t.Fatalf("unexpected page 1 coverage: %+v", page1.CohortCoverage)
	}
	again := BuildSummary(nil, SummaryOptions{Windows: ws, Now: now})
	seen := map[string]bool{}
	for i := range page0.Trends {
		if page0.Trends[i].ResourceKey != again.Trends[i].ResourceKey {
			t.Fatalf("pagination must be deterministic: %s != %s", page0.Trends[i].ResourceKey, again.Trends[i].ResourceKey)
		}
	}
	for _, tr := range append(append([]TrendReport(nil), page0.Trends...), page1.Trends...) {
		if seen[tr.ResourceKey] {
			t.Fatalf("pages overlap: %s", tr.ResourceKey)
		}
		seen[tr.ResourceKey] = true
	}
	if len(seen) != 10 {
		t.Fatalf("pages must cover every cohort exactly once, got %d", len(seen))
	}
}

func TestSummaryKeepsISPcohortsSeparate(t *testing.T) {
	start := time.Date(2026, 12, 8, 0, 0, 0, 0, time.UTC)
	var ws []Window
	for _, isp := range []string{"MCI", "Irancell"} {
		for i := 0; i < 5; i++ {
			w := testWindow(start.Add(time.Duration(i)*10*time.Minute), 100, 100, 50, 0.01)
			w.ISPFamily = isp
			w.ResourceKey = "node-1|1" // same inbound observed through two ISPs
			ws = append(ws, w)
		}
	}
	sum := BuildSummary(nil, SummaryOptions{Windows: ws, Now: start.Add(time.Hour)})
	if len(sum.Trends) != 2 {
		t.Fatalf("the same inbound in two ISP cohorts must produce two series, got %d: %+v", len(sum.Trends), sum.Trends)
	}
	for _, tr := range sum.Trends {
		if !strings.Contains(tr.ResourceKey, "MCI") && !strings.Contains(tr.ResourceKey, "IRANCELL") {
			t.Fatalf("series lost its cohort identity: %s", tr.ResourceKey)
		}
		for _, sh := range tr.Shifts {
			if sh.Kind == "measurement_scope_changed" {
				t.Fatalf("unrelated cohorts were compared in one series: %+v", tr)
			}
		}
	}
}

func TestSummaryKeepsEvidenceSourcesDistinct(t *testing.T) {
	start := time.Date(2026, 12, 8, 0, 0, 0, 0, time.UTC)
	var windows []Window
	for i := 0; i < 5; i++ {
		windows = append(windows, testWindow(start.Add(time.Duration(i)*10*time.Minute), 100, 100, 50, 0.01))
	}
	sum := BuildSummary(nil, SummaryOptions{
		Windows:       windows,
		CapacityState: CapacityUnreadable,
		Now:           start.Add(time.Hour),
	})
	if sum.EvidenceFreshness != "missing" {
		t.Fatalf("empty decision memory must report missing decision evidence, got %q", sum.EvidenceFreshness)
	}
	joined := strings.Join(sum.MissingEvidence, "|")
	if !strings.Contains(joined, "decision_memory_empty") {
		t.Fatalf("expected explicit empty decision history: %v", sum.MissingEvidence)
	}
	if strings.Contains(joined, "measurement_windows_empty") {
		t.Fatalf("fresh telemetry must not be reported as missing: %v", sum.MissingEvidence)
	}
	if !strings.Contains(joined, "capacity_history_unreadable") {
		t.Fatalf("unreadable capacity evidence must be distinct from empty: %v", sum.MissingEvidence)
	}
	if len(sum.Trends) == 0 {
		t.Fatal("fresh windows must still be analyzed when decision memory is empty")
	}
}

func TestCapacitySeriesStaySeparatePerNodeAndMetric(t *testing.T) {
	at := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	f := func(v float64) *float64 { return &v }
	samples := []storage.NodeCapacitySample{
		{NodeID: "node-a", ObservedAt: at, CPUUtilPct: f(10), AvailableCapacityPct: f(80)},
		{NodeID: "node-a", ObservedAt: at.Add(time.Minute), CPUUtilPct: f(20)},
		{NodeID: "node-b", ObservedAt: at, CPUUtilPct: f(90), AvailableCapacityPct: f(10)},
		{NodeID: "node-b", ObservedAt: at.Add(time.Minute), CPUUtilPct: f(95)},
		{NodeID: "node-b", ObservedAt: at.Add(2 * time.Minute), CPUUtilPct: f(99)},
	}
	series := CapacitySeriesFromSamples(samples)
	for _, s := range series {
		if s.Metric == MetricHostCPUUtilization {
			for _, p := range s.Points {
				if s.NodeID == "node-a" && p.Observed > 50 {
					t.Fatalf("node histories were mixed: %+v", s)
				}
				if s.NodeID == "node-b" && p.Observed < 50 {
					t.Fatalf("node histories were mixed: %+v", s)
				}
			}
		}
		if s.Metric == MetricObservedDemandMbps && s.Points[0].Capacity != 0 {
			t.Fatalf("observed demand must not invent a capacity limit: %+v", s)
		}
	}
	// Only node-b CPU has three comparable points, so only it may be forecast.
	sum := BuildSummary(nil, SummaryOptions{CapacitySeries: series, Now: at.Add(time.Hour)})
	if len(sum.Forecasts) != 1 || sum.Forecasts[0].ResourceID != "node-b" || sum.Forecasts[0].Metric != MetricHostCPUUtilization {
		t.Fatalf("expected one bounded node-b CPU forecast, got %+v", sum.Forecasts)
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

func TestForecastRejectsInsufficientTimeCoverage(t *testing.T) {
	start := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	var pts []CapacityPoint
	for i := 0; i < 5; i++ {
		pts = append(pts, CapacityPoint{At: start.Add(time.Duration(i) * time.Minute), Observed: 10 + float64(i)*5, Capacity: 100})
	}
	f := ForecastCapacity(pts, CapacityOptions{})
	if f.Verdict != ForecastInconclusive || f.DaysToThreshold != 0 {
		t.Fatalf("short history must not yield a forecast: %+v", f)
	}
}

func TestForecastRangeContainsCentralEstimate(t *testing.T) {
	start := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	values := []float64{20, 23, 31, 34, 45, 52}
	var pts []CapacityPoint
	for i, v := range values {
		pts = append(pts, CapacityPoint{At: start.AddDate(0, 0, i), Observed: v, Capacity: 100})
	}
	f := ForecastCapacity(pts, CapacityOptions{})
	if f.Verdict != ForecastGrowing {
		t.Fatalf("expected a growing forecast: %+v", f)
	}
	if f.RangeDays[0] > f.DaysToThreshold || f.RangeDays[1] < f.DaysToThreshold {
		t.Fatalf("range does not contain the central estimate: %+v", f)
	}
}

func TestObservedDemandNeverBecomesCapacityForecast(t *testing.T) {
	start := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	var pts []CapacityPoint
	for i := 0; i < 5; i++ {
		pts = append(pts, CapacityPoint{At: start.AddDate(0, 0, i), Observed: 100 + float64(i)*10})
	}
	f := ForecastCapacity(pts, CapacityOptions{Metric: MetricObservedDemandMbps})
	if f.Verdict != ForecastInconclusive {
		t.Fatalf("observed demand must not become a capacity forecast: %+v", f)
	}
	var marked bool
	for _, m := range f.MissingEvidence {
		if m == "capacity_limit_unknown" {
			marked = true
		}
	}
	if !marked {
		t.Fatalf("expected capacity_limit_unknown, got %+v", f.MissingEvidence)
	}
}

func TestAggregateSeriesAreSeparatedByISP(t *testing.T) {
	start := time.Date(2026, 12, 8, 0, 0, 0, 0, time.UTC)
	var agg []Window
	for _, isp := range []string{"MCI", "Irancell"} {
		for i := 0; i < 5; i++ {
			w := testWindow(start.Add(time.Duration(i)*10*time.Minute), 100, 100, 50, 0.01)
			w.ISPFamily = isp
			w.ResourceKey = "aggregate|" + isp
			w.InboundCount = 1
			agg = append(agg, w)
		}
	}
	sum := BuildSummary(nil, SummaryOptions{AggregateWindows: agg, Now: start.Add(time.Hour)})
	seen := map[string]bool{}
	for _, tr := range sum.Trends {
		if !strings.HasPrefix(tr.ResourceKey, "aggregate|") {
			t.Fatalf("unexpected aggregate identity: %s", tr.ResourceKey)
		}
		seen[tr.ResourceKey] = true
	}
	if len(seen) != 2 {
		t.Fatalf("ISP aggregate series were combined: %+v", seen)
	}
}

func TestZeroBaselineReportsUndefinedRelativeChange(t *testing.T) {
	start := time.Date(2026, 12, 8, 0, 0, 0, 0, time.UTC)
	successes := []int{0, 0, 0, 90, 100}
	var ws []Window
	for i, ok := range successes {
		ws = append(ws, testWindow(start.Add(time.Duration(i)*10*time.Minute), ok, 100, 50, 0.01))
	}
	rep := AnalyzeWindowSeries(ws, TrendOptions{})
	var found bool
	for _, m := range rep.Metrics {
		if m.Metric != "success_rate" {
			continue
		}
		found = true
		if m.ChangePctDefined {
			t.Fatalf("relative change from a zero baseline must be undefined: %+v", m)
		}
		if m.AbsoluteChange != 1.0 {
			t.Fatalf("absolute change must be reported: %+v", m)
		}
		if m.Direction != DirectionImproving {
			t.Fatalf("zero-baseline movement must still classify direction: %+v", m)
		}
		if !strings.Contains(m.Uncertainty, "zero baseline") {
			t.Fatalf("undefined relative change must be explicit: %+v", m)
		}
	}
	if !found {
		t.Fatalf("success-rate trend missing: %+v", rep.Metrics)
	}
}

func TestCapacityEvidenceStatesRemainDistinct(t *testing.T) {
	cases := []struct{ state, want string }{
		{CapacityUnreadable, "capacity_history_unreadable"},
		{CapacityLimitUnknown, "capacity_limit_unknown"},
		{CapacityHistoryMissing, "capacity_history_empty"},
	}
	contains := func(xs []string, want string) bool {
		for _, x := range xs {
			if x == want {
				return true
			}
		}
		return false
	}
	for _, tc := range cases {
		sum := BuildSummary(nil, SummaryOptions{CapacityState: tc.state})
		if !contains(sum.MissingEvidence, tc.want) {
			t.Fatalf("state %s not reported distinctly: %+v", tc.state, sum.MissingEvidence)
		}
	}
	at := time.Date(2026, 12, 8, 0, 0, 0, 0, time.UTC)
	sum := BuildSummary(nil, SummaryOptions{CapacitySeries: []CapacitySeries{{
		NodeID: "n", Metric: MetricHostCPUUtilization,
		Points: []CapacityPoint{{At: at, Observed: 10, Capacity: 100}, {At: at.Add(time.Minute), Observed: 20, Capacity: 100}},
	}}})
	if !contains(sum.MissingEvidence, "capacity_series_insufficient") {
		t.Fatalf("insufficient series must be distinct from missing history: %+v", sum.MissingEvidence)
	}
}

func TestZeroBaselineBelowThresholdIsInconclusive(t *testing.T) {
	start := time.Date(2026, 12, 8, 0, 0, 0, 0, time.UTC)
	successes := []int{0, 0, 0, 1, 1}
	var ws []Window
	for i, ok := range successes {
		ws = append(ws, testWindow(start.Add(time.Duration(i)*10*time.Minute), ok, 100, 50, 0.01))
	}
	rep := AnalyzeWindowSeries(ws, TrendOptions{})
	for _, m := range rep.Metrics {
		if m.Metric != "success_rate" {
			continue
		}
		if m.ChangePctDefined {
			t.Fatalf("relative change must stay undefined: %+v", m)
		}
		if m.Direction != DirectionInconclusive {
			t.Fatalf("sub-threshold absolute change must be inconclusive: %+v", m)
		}
		if !strings.Contains(m.Uncertainty, "significance threshold") {
			t.Fatalf("threshold reasoning must be visible: %+v", m)
		}
		return
	}
	t.Fatal("success-rate trend missing")
}
