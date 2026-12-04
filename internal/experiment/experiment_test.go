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

func TestLabVsOperationalExperimentIsolation(t *testing.T) {
	now := time.Date(2026, 7, 1, 12, 0, 0, 0, time.UTC)
	defLab := Definition{
		ExperimentID:      "exp-lab-01",
		Name:              "Lab Loopback Arm Trial",
		BaselineArm:       "arm_a",
		CandidateArm:      "arm_b",
		BaselineRevision:  "prof@r1",
		CandidateRevision: "prof@r2",
		WorkloadID:        "lab-wl",
		WorkloadVersion:   benchmark.DefaultWorkloadVersion,
		EndpointID:        "ep-lab",
		PolicyVersion:     optimizer.PolicyVersion,
		AllowLabEvidence:  true,
		Authenticated:     true,
		Context: MeasurementContext{
			AccessType:     benchmark.AccessDatacenterVPS,
			CoreVersion:    "xray-25.1",
			ClientVersion:  "v1.6.0",
			MaxPairingSkew: 30 * time.Minute,
		},
	}

	var labPairs []PairedObservation
	for i := 0; i < 6; i++ {
		at := now.Add(-time.Duration(6-i) * 15 * time.Minute)
		b := makeArmSub("lab-runner", "exp-lab-01", "arm_a", "prof@r1", "lab-wl", benchmark.DefaultWorkloadVersion, "ep-lab", "vless", 40, 20, 90, 0.99, at)
		c := makeArmSub("lab-runner", "exp-lab-01", "arm_b", "prof@r2", "lab-wl", benchmark.DefaultWorkloadVersion, "ep-lab", "vless", 55, 28, 85, 0.99, at.Add(time.Minute))
		b.EvidenceSource = benchmark.SourceLabValidation
		c.EvidenceSource = benchmark.SourceLabValidation
		b.PathClassification = benchmark.PathControlledLab
		c.PathClassification = benchmark.PathControlledLab
		b.ClientVersion = "v1.6.0"
		c.ClientVersion = "v1.6.0"
		b.AccessType = benchmark.AccessDatacenterVPS
		c.AccessType = benchmark.AccessDatacenterVPS
		labPairs = append(labPairs, PairedObservation{PairID: "lp-" + string(rune('a'+i)), ObservedAt: at, Baseline: b, Candidate: c})
	}
	bAgg := makeAggMeas("prof@r1", "lab-wl", 40, 20, 90, 0.99, now.Add(-10*time.Minute))
	cAgg := makeAggMeas("prof@r2", "lab-wl", 55, 28, 85, 0.99, now.Add(-8*time.Minute))
	bAgg.Source = string(benchmark.SourceLabValidation)
	cAgg.Source = string(benchmark.SourceLabValidation)

	labRes := Evaluate(defLab, labPairs, bAgg, cAgg, optimizer.DefaultPolicy(), now)
	if !labRes.Comparable || labRes.DeploymentApproved {
		t.Fatalf("expected comparable lab experiment with DeploymentApproved=false, got %+v", labRes)
	}
	hasLabCaveat := false
	for _, cav := range labRes.OptimizerResult.Caveats {
		if cav == "laboratory_evidence_not_iranian_isp_field_evidence" {
			hasLabCaveat = true
		}
	}
	if !hasLabCaveat {
		t.Fatalf("expected explicit lab caveat in optimizer result: %v", labRes.OptimizerResult.Caveats)
	}

	// Mixing lab arm with operational active_benchmark arm MUST fail closed.
	mixed := append([]PairedObservation(nil), labPairs...)
	mixed[0].Candidate.EvidenceSource = benchmark.SourceActiveBenchmark
	mixed[0].Candidate.PathClassification = benchmark.PathIndependentlyCorroborated
	mixRes := Evaluate(defLab, mixed, bAgg, cAgg, optimizer.DefaultPolicy(), now)
	if mixRes.Comparable || mixRes.OptimizerResult.ReviewEligible {
		t.Fatalf("expected mixed source rejection: %+v", mixRes)
	}

	// Operational experiment MUST reject lab_validation / controlled_lab_path AND unverified inbound path.
	defOp := defLab
	defOp.ExperimentID = "exp-op-01"
	defOp.AllowLabEvidence = false
	opRejectLab := Evaluate(defOp, labPairs, bAgg, cAgg, optimizer.DefaultPolicy(), now)
	if opRejectLab.Comparable || opRejectLab.OptimizerResult.ReviewEligible {
		t.Fatalf("operational experiment must reject lab evidence: %+v", opRejectLab)
	}

	// Unverified path on InboundID > 0 must fail closed; corroborated path passes.
	var opPairs []PairedObservation
	for i := 0; i < 6; i++ {
		at := now.Add(-time.Duration(6-i) * 15 * time.Minute)
		b := makeArmSub("ag-1", "exp-op-01", "arm_a", "prof@r1", "lab-wl", benchmark.DefaultWorkloadVersion, "ep-lab", "vless", 40, 20, 90, 0.99, at)
		c := makeArmSub("ag-1", "exp-op-01", "arm_b", "prof@r2", "lab-wl", benchmark.DefaultWorkloadVersion, "ep-lab", "vless", 55, 28, 85, 0.99, at.Add(time.Minute))
		b.InboundID = 7
		c.InboundID = 7
		b.AccessType = benchmark.AccessDatacenterVPS
		c.AccessType = benchmark.AccessDatacenterVPS
		b.PathClassification = benchmark.PathUnverified
		c.PathClassification = benchmark.PathUnverified
		opPairs = append(opPairs, PairedObservation{PairID: "op-" + string(rune('a'+i)), ObservedAt: at, Baseline: b, Candidate: c})
	}
	bOpAgg := makeAggMeas("prof@r1", "lab-wl", 40, 20, 90, 0.99, now.Add(-10*time.Minute))
	cOpAgg := makeAggMeas("prof@r2", "lab-wl", 55, 28, 85, 0.99, now.Add(-8*time.Minute))
	unvRes := Evaluate(defOp, opPairs, bOpAgg, cOpAgg, optimizer.DefaultPolicy(), now)
	if unvRes.Comparable || unvRes.OptimizerResult.ReviewEligible {
		t.Fatalf("inbound operational experiment must reject path_unverified: %+v", unvRes)
	}

	for i := range opPairs {
		opPairs[i].Baseline.ClientVersion = "v1.6.0"
		opPairs[i].Candidate.ClientVersion = "v1.6.0"
		opPairs[i].Baseline.PathClassification = benchmark.PathIndependentlyCorroborated
		opPairs[i].Candidate.PathClassification = benchmark.PathIndependentlyCorroborated
	}
	okOpRes := Evaluate(defOp, opPairs, bOpAgg, cOpAgg, optimizer.DefaultPolicy(), now)
	if !okOpRes.Comparable || okOpRes.DeploymentApproved {
		t.Fatalf("corroborated inbound operational experiment should be comparable, got issues=%v", okOpRes.ComparabilityIssues)
	}
}

func TestExperimentRejectsArtifactDigestOrIsolationMismatchAndPreservesFailedPairs(t *testing.T) {
	now := time.Date(2026, 12, 4, 15, 0, 0, 0, time.UTC)
	defLab := Definition{
		ExperimentID:      "exp-m4-lab-1",
		Name:              "M4 Lab Research Comparability",
		BaselineArm:       "arm_a",
		CandidateArm:      "arm_b",
		BaselineRevision:  "prof@r1",
		CandidateRevision: "prof@r2",
		WorkloadID:        "lab-wl",
		WorkloadVersion:   benchmark.DefaultWorkloadVersion,
		EndpointID:        "ep-lab",
		PolicyVersion:     optimizer.PolicyVersion,
		AllowLabEvidence:  true,
		Authenticated:     true,
		Context: MeasurementContext{
			AccessType:     benchmark.AccessDatacenterVPS,
			CoreVersion:    "26.11.9",
			ClientVersion:  "v1.7.0",
			MaxPairingSkew: 30 * time.Minute,
		},
	}

	bAgg := makeAggMeas("prof@r1", "lab-wl", 50, 25, 10, 1.0, now)
	cAgg := makeAggMeas("prof@r2", "lab-wl", 55, 28, 9, 1.0, now)
	bAgg.Source = string(benchmark.SourceLabValidation)
	cAgg.Source = string(benchmark.SourceLabValidation)

	b := makeArmSub("lab-docker-probe", "exp-m4-lab-1", "arm_a", "prof@r1", "lab-wl", benchmark.DefaultWorkloadVersion, "ep-lab", "vless", 50, 25, 10, 1.0, now)
	c := makeArmSub("lab-docker-probe", "exp-m4-lab-1", "arm_b", "prof@r2", "lab-wl", benchmark.DefaultWorkloadVersion, "ep-lab", "vless", 55, 28, 9, 1.0, now.Add(time.Minute))
	for _, s := range []*benchmark.ResultSubmission{&b, &c} {
		s.EvidenceSource = benchmark.SourceLabValidation
		s.PathClassification = benchmark.PathControlledLab
		s.CoreVersion = "26.11.9"
		s.ClientVersion = "v1.7.0"
		s.AccessType = benchmark.AccessDatacenterVPS
		s.CoreBinarySHA256 = "aaaa1111"
		s.ConnectionContext = "container_network_none_loopback_tunnel"
		s.Successes = 10
	}

	// Differing binary SHA-256 across arms MUST make experiment non-comparable!
	cDiffSHA := c
	cDiffSHA.CoreBinarySHA256 = "bbbb2222"
	diffRes := Evaluate(defLab, []PairedObservation{{PairID: "p-sha", ObservedAt: now, Baseline: b, Candidate: cDiffSHA}}, bAgg, cAgg, optimizer.DefaultPolicy(), now)
	if diffRes.Comparable || diffRes.OptimizerResult.ReviewEligible {
		t.Fatalf("differing core binary SHA-256 across arms must fail comparability: %+v", diffRes)
	}

	// Mixing synthetic loopback with real container isolation MUST fail comparability!
	cSynth := c
	cSynth.ConnectionContext = "isolated_laboratory_loopback"
	mixIsoRes := Evaluate(defLab, []PairedObservation{{PairID: "p-iso", ObservedAt: now, Baseline: b, Candidate: cSynth}}, bAgg, cAgg, optimizer.DefaultPolicy(), now)
	if mixIsoRes.Comparable || mixIsoRes.OptimizerResult.ReviewEligible {
		t.Fatalf("mixing synthetic and real container isolation must fail comparability: %+v", mixIsoRes)
	}

	// Failed pairs MUST be preserved in PairCount & Caveats rather than dropped silently!
	cFail := c
	cFail.Successes = 0
	cFail.SuccessRate = optimizer.Measured(0)
	cFail.DLGoodputMbps = optimizer.Missing("failed")
	cFail.CancelReason = "timeout"
	failRes := Evaluate(defLab, []PairedObservation{
		{PairID: "p-1", ObservedAt: now, Baseline: b, Candidate: c},
		{PairID: "p-2", ObservedAt: now.Add(2 * time.Minute), Baseline: b, Candidate: cFail},
	}, bAgg, cAgg, optimizer.DefaultPolicy(), now)
	if failRes.PairCount != 2 {
		t.Fatalf("expected failed pair preserved in PairCount=2, got %d", failRes.PairCount)
	}
	foundPreserved := false
	for _, cav := range failRes.Caveats {
		if len(cav) >= 22 && cav[:22] == "failed_pairs_preserved" {
			foundPreserved = true
		}
	}
	if !foundPreserved {
		t.Fatalf("expected failed_pairs_preserved caveat, got %v", failRes.Caveats)
	}
}
