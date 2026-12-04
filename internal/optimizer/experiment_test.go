package optimizer

import "testing"

func TestEvaluateStillRejectsDifferentRevisionsOutsideExperiment(t *testing.T) {
	b := validBaseline()
	c := b
	c.ConfigRevision = "rev-2"
	c.DownloadMbps = Measured(80)
	c.UploadMbps = Measured(40)

	got := evaluateWith(t, b, c, DefaultPolicy())
	if got.ReviewEligible || got.DeploymentApproved {
		t.Fatalf("ordinary Evaluate must reject distinct config revisions: %+v", got)
	}
	if !containsString(got.FailedGates, ReasonIncompatible) {
		t.Fatalf("expected %s, got %v", ReasonIncompatible, got.FailedGates)
	}
}

func TestEvaluateExperimentPermitsDeclaredDistinctRevisions(t *testing.T) {
	b := validBaseline()
	c := b
	c.ConfigRevision = "rev-2"
	c.DownloadMbps = Measured(55)
	c.UploadMbps = Measured(28)

	contract := ExperimentContract{
		ExperimentID:      "exp-1",
		BaselineArm:       "arm_a",
		CandidateArm:      "arm_b",
		BaselineRevision:  "rev-1",
		CandidateRevision: "rev-2",
		WorkloadID:        "workload-v1",
		PairID:            "pair-1",
		PolicyVersion:     PolicyVersion,
		Authenticated:     true,
	}

	got := EvaluateExperiment(contract, b, c, DefaultPolicy(), refNow)
	if !got.ReviewEligible || got.DeploymentApproved {
		t.Fatalf("expected ReviewEligible=true and DeploymentApproved=false, got %+v", got)
	}

	// Unauthenticated contract must fail closed.
	unauth := contract
	unauth.Authenticated = false
	bad := EvaluateExperiment(unauth, b, c, DefaultPolicy(), refNow)
	if bad.ReviewEligible || !containsString(bad.FailedGates, ReasonIncompatible) {
		t.Fatalf("expected rejection for unauthenticated experiment: %+v", bad)
	}

	// Unexpected revision outside contract must fail closed.
	cWrongRev := c
	cWrongRev.ConfigRevision = "rev-99"
	badRev := EvaluateExperiment(contract, b, cWrongRev, DefaultPolicy(), refNow)
	if badRev.ReviewEligible || !containsString(badRev.FailedGates, ReasonIncompatible) {
		t.Fatalf("expected rejection for unexpected candidate revision: %+v", badRev)
	}

	// Accidental protocol change without AllowProtocolDiff must fail closed.
	cProto := c
	cProto.Transport = "xhttp"
	badProto := EvaluateExperiment(contract, b, cProto, DefaultPolicy(), refNow)
	if badProto.ReviewEligible || !containsString(badProto.FailedGates, ReasonIncompatible) {
		t.Fatalf("expected rejection for undeclared transport change: %+v", badProto)
	}

	// AllowProtocolDiff explicitly permits testing a transport switch within the contract.
	allowProto := contract
	allowProto.AllowProtocolDiff = true
	okProto := EvaluateExperiment(allowProto, b, cProto, DefaultPolicy(), refNow)
	if !okProto.ReviewEligible || okProto.DeploymentApproved {
		t.Fatalf("expected ReviewEligible=true when AllowProtocolDiff is declared, got %+v", okProto)
	}

	// Lab validation source emits explicit caveat and stays non-deployable.
	bLab := b
	cLab := c
	bLab.Source = "lab_validation"
	cLab.Source = "lab_validation"
	labOut := EvaluateExperiment(contract, bLab, cLab, DefaultPolicy(), refNow)
	if labOut.DeploymentApproved || !containsString(labOut.Caveats, "laboratory_evidence_not_iranian_isp_field_evidence") {
		t.Fatalf("expected lab caveat and DeploymentApproved=false, got %+v", labOut)
	}
}
