package experiment

import (
	"testing"
	"time"

	"clivpn/internal/benchmark"
	"clivpn/internal/optimizer"
)

func TestRegressionM4_SmokeSeparationFreshnessAndTrustIsolation(t *testing.T) {
	now := time.Date(2026, 12, 4, 18, 0, 0, 0, time.UTC)
	def := Definition{
		ExperimentID:      "exp-m4-reg",
		Name:              "M4 Regression Check",
		BaselineArm:       "a",
		CandidateArm:      "b",
		BaselineRevision:  "rev-a",
		CandidateRevision: "rev-b",
		WorkloadID:        "wl-1",
		WorkloadVersion:   benchmark.DefaultWorkloadVersion,
		EndpointID:        "ep-1",
		PolicyVersion:     optimizer.PolicyVersion,
		AllowLabEvidence:  true,
		Authenticated:     true,
		Context: MeasurementContext{
			AccessType:     benchmark.AccessDatacenterVPS,
			CoreVersion:    "26.11.9",
			ClientVersion:  "v1.7.0",
			MaxPairingSkew: 10 * time.Minute,
			MaxEvidenceAge: 2 * time.Hour,
		},
	}

	bAgg := makeAggMeas("rev-a", "wl-1", 50, 25, 10, 1.0, now)
	cAgg := makeAggMeas("rev-b", "wl-1", 60, 30, 9, 1.0, now)
	bAgg.Source = string(benchmark.SourceLabValidation)
	cAgg.Source = string(benchmark.SourceLabValidation)

	makeLabPair := func(at time.Time) PairedObservation {
		b := makeArmSub("lab", def.ExperimentID, "a", "rev-a", "wl-1", benchmark.DefaultWorkloadVersion, "ep-1", "vless", 50, 25, 10, 1.0, at)
		c := makeArmSub("lab", def.ExperimentID, "b", "rev-b", "wl-1", benchmark.DefaultWorkloadVersion, "ep-1", "vless", 60, 30, 9, 1.0, at.Add(time.Minute))
		for _, s := range []*benchmark.ResultSubmission{&b, &c} {
			s.EvidenceSource = benchmark.SourceLabValidation
			s.PathClassification = benchmark.PathControlledLab
			s.CoreVersion = "26.11.9"
			s.ClientVersion = "v1.7.0"
			s.AccessType = benchmark.AccessDatacenterVPS
			s.ConnectionContext = "container_network_none_loopback_tunnel"
			s.GoodputKind = benchmark.GoodputApplication
		}
		return PairedObservation{PairID: "p-1", ObservedAt: at, Baseline: b, Candidate: c}
	}

	// 1. Short functional smoke test MUST be rejected by default.
	smokePair := makeLabPair(now)
	smokePair.Baseline.DLTransferredBytes = 64 << 10
	smokePair.Baseline.DLDurationMs = 10
	smokePair.Candidate.DLTransferredBytes = 64 << 10
	smokePair.Candidate.DLDurationMs = 10
	smokeRes := Evaluate(def, []PairedObservation{smokePair}, bAgg, cAgg, optimizer.DefaultPolicy(), now)
	if smokeRes.Comparable || smokeRes.OptimizerResult.ReviewEligible {
		t.Fatalf("short smoke tests must be rejected by default: %+v", smokeRes)
	}

	// 2. Expired pair (> MaxEvidenceAge) MUST fail comparability.
	stalePair := makeLabPair(now.Add(-5 * time.Hour))
	staleRes := Evaluate(def, []PairedObservation{stalePair}, bAgg, cAgg, optimizer.DefaultPolicy(), now)
	if staleRes.Comparable {
		t.Fatalf("expired pair must fail comparability: %+v", staleRes)
	}

	// 3. Asymmetric ConnectionContext (one set, one empty) MUST fail comparability.
	asymPair := makeLabPair(now)
	asymPair.Candidate.ConnectionContext = ""
	if issues := CheckPairComparability(def, asymPair); len(issues) == 0 {
		t.Fatal("asymmetric ConnectionContext must be rejected")
	}

	// 4. Endpoint-authenticated-only path MUST be rejected in operational experiments even if InboundID==0.
	opDef := def
	opDef.AllowLabEvidence = false
	opPair := makeLabPair(now)
	opPair.Baseline.EvidenceSource = benchmark.SourceActiveBenchmark
	opPair.Candidate.EvidenceSource = benchmark.SourceActiveBenchmark
	opPair.Baseline.PathClassification = benchmark.PathEndpointAuthenticated
	opPair.Candidate.PathClassification = benchmark.PathEndpointAuthenticated
	opPair.Baseline.InboundID = 0
	opPair.Candidate.InboundID = 0
	if issues := CheckPairComparability(opDef, opPair); len(issues) == 0 {
		t.Fatal("endpoint_authenticated_only must be rejected in operational experiments")
	}
}
