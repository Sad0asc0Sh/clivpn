package experiment

import (
	"testing"
	"time"

	"clivpn/internal/benchmark"
	"clivpn/internal/optimizer"
)

func makeArmSub(agentID, expID, arm, rev, wlID, wlVer, epID, proto string, dl, ul, p95, sr float64, measuredAt time.Time) benchmark.ResultSubmission {
	return benchmark.ResultSubmission{
		SchemaVersion:   benchmark.ResultSchemaVersion,
		AgentID:         agentID,
		EndpointID:      epID,
		EvidenceSource:  benchmark.SourceActiveBenchmark,
		WorkloadID:      wlID,
		WorkloadVersion: wlVer,
		ConfigRevision:  rev,
		Protocol:        proto,
		Transport:       "xhttp",
		Security:        "reality",
		CoreVersion:     "xray-25.1",
		ClientVersion:   "v1.5.0",
		AccessType:      benchmark.AccessFixedBroadband,
		Parallelism:     1,
		ExperimentID:    expID,
		ExperimentArm:   arm,
		MeasuredAt:      measuredAt,
		DLGoodputMbps:   optimizer.Measured(dl),
		ULGoodputMbps:   optimizer.Measured(ul),
		RTTP95Ms:        optimizer.Measured(p95),
		SuccessRate:     optimizer.Measured(sr),
	}
}

func makeAggMeas(rev, wlID string, dl, ul, p95, sr float64, at time.Time) optimizer.Measurement {
	return optimizer.Measurement{
		NodeID:             "node-1",
		InboundID:          10,
		ConfigRevision:     rev,
		Protocol:           "vless",
		Transport:          "xhttp",
		Security:           "reality",
		Source:             string(benchmark.SourceActiveBenchmark),
		WorkloadID:         wlID,
		ASN:                44244,
		ISP:                benchmark.ISPIrancell,
		MeasuredAt:         at,
		Attempts:           40,
		Successes:          optimizer.Measured(39.6),
		Failures:           optimizer.Measured(0.4),
		SuccessRate:        optimizer.Measured(sr),
		DownloadMbps:       optimizer.Measured(dl),
		UploadMbps:         optimizer.Measured(ul),
		P50Millis:          optimizer.Measured(p95 * 0.7),
		P95Millis:          optimizer.Measured(p95),
		JitterMillis:       optimizer.Measured(5),
		RetransmissionRate: optimizer.Unsupported("http_benchmark"),
	}
}

func TestControlledExperimentPairedAnalysisAndComparability(t *testing.T) {
	now := time.Date(2026, 7, 1, 12, 0, 0, 0, time.UTC)
	def := Definition{
		ExperimentID:      "exp-01",
		Name:              "TLS Buffer Tuning Shadow Trial",
		BaselineArm:       "arm_a",
		CandidateArm:      "arm_b",
		BaselineRevision:  "rev-a",
		CandidateRevision: "rev-b",
		WorkloadID:        "wl-speed",
		WorkloadVersion:   benchmark.DefaultWorkloadVersion,
		EndpointID:        "ep-de-1",
		PolicyVersion:     optimizer.PolicyVersion,
		Authenticated:     true,
		Context: MeasurementContext{
			AccessType:     benchmark.AccessFixedBroadband,
			CoreVersion:    "xray-25.1",
			ClientVersion:  "v1.5.0",
			MaxPairingSkew: 30 * time.Minute,
		},
	}

	var pairs []PairedObservation
	for i := 0; i < 6; i++ {
		at := now.Add(-time.Duration(6-i) * 15 * time.Minute)
		b := makeArmSub("ag-1", "exp-01", "arm_a", "rev-a", "wl-speed", benchmark.DefaultWorkloadVersion, "ep-de-1", "vless", 40+float64(i), 20, 100, 0.99, at)
		c := makeArmSub("ag-1", "exp-01", "arm_b", "rev-b", "wl-speed", benchmark.DefaultWorkloadVersion, "ep-de-1", "vless", 55+float64(i), 28, 95, 0.99, at.Add(2*time.Minute))
		pairs = append(pairs, PairedObservation{PairID: "p-" + string(rune('a'+i)), ObservedAt: at, Baseline: b, Candidate: c})
	}

	bAgg := makeAggMeas("rev-a", "wl-speed", 42.5, 20.0, 100.0, 0.99, now.Add(-10*time.Minute))
	cAgg := makeAggMeas("rev-b", "wl-speed", 57.5, 28.0, 95.0, 0.99, now.Add(-8*time.Minute))
	sum := Evaluate(def, pairs, bAgg, cAgg, optimizer.DefaultPolicy(), now)

	if !sum.Comparable || len(sum.ComparabilityIssues) != 0 {
		t.Fatalf("expected comparable experiment, got issues=%v", sum.ComparabilityIssues)
	}
	if sum.DeploymentApproved || sum.OptimizerResult.DeploymentApproved {
		t.Fatal("DeploymentApproved must always be false")
	}
	if !sum.OptimizerResult.ReviewEligible {
		t.Fatalf("expected ReviewEligible=true, got %+v", sum.OptimizerResult)
	}
	if !sum.DownloadDelta.CIAvailable || sum.DownloadDelta.Pairs != 6 || sum.DownloadDelta.MeanDelta < 14.9 {
		t.Fatalf("expected valid Student-t 95%% CI for n=6, got %+v", sum.DownloadDelta)
	}

	// Fewer than 5 pairs must disable CI instead of fabricating confidence %.
	shortSum := Evaluate(def, pairs[:3], bAgg, cAgg, optimizer.DefaultPolicy(), now)
	if shortSum.DownloadDelta.CIAvailable || shortSum.DownloadDelta.Note != "insufficient_pairs_for_ci_min_5" {
		t.Fatalf("expected CIAvailable=false for n=3, got %+v", shortSum.DownloadDelta)
	}

	// Accidental difference (different endpoint on candidate arm) must reject comparability.
	badPairs := append([]PairedObservation(nil), pairs...)
	badPairs[2].Candidate.EndpointID = "ep-other"
	badSum := Evaluate(def, badPairs, bAgg, cAgg, optimizer.DefaultPolicy(), now)
	if badSum.Comparable || badSum.OptimizerResult.ReviewEligible || badSum.DeploymentApproved {
		t.Fatalf("expected comparability rejection for mismatched endpoint: %+v", badSum)
	}

	// Synthetic evidence inside experiment must reject comparability.
	synthPairs := append([]PairedObservation(nil), pairs...)
	synthPairs[0].Baseline.EvidenceSource = benchmark.SourceSyntheticDemo
	synthSum := Evaluate(def, synthPairs, bAgg, cAgg, optimizer.DefaultPolicy(), now)
	if synthSum.Comparable || synthSum.OptimizerResult.ReviewEligible {
		t.Fatalf("expected synthetic source rejection inside experiment: %+v", synthSum)
	}
}
