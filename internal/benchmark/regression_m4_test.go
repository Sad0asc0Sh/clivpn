package benchmark

import (
	"testing"
	"time"

	"clivpn/internal/optimizer"
)

func TestRegressionM4_EndpointAuthNotMistakenForInboundTraversal(t *testing.T) {
	now := time.Date(2026, 12, 4, 18, 0, 0, 0, time.UTC)
	sub, agent, job := validFixture(now)
	job.ExpectedPathClass = string(PathIndependentlyCorroborated)
	sub.PathClassification = PathIndependentlyCorroborated
	sub.EndpointInstanceID = "ep-inst-01"
	sub.CorroborationToken = ComputeCorroborationProof(job.JobID, job.LeaseToken, sub.EndpointInstanceID, "ep-secret")

	opts := DefaultValidateOptions()
	opts.AuthoritativeSource = SourceActiveBenchmark
	opts.AuthoritativeEndpointInstanceID = "ep-inst-01"
	opts.CorroborationSecret = "ep-secret"
	opts.InboundTraversalSecret = "trav-secret"

	// Endpoint HMAC without inbound traversal proof MUST downgrade to PathEndpointAuthenticated.
	epOnlyRep := ValidateSubmission(sub, agent, job, opts, now)
	if !epOnlyRep.Valid || epOnlyRep.Status != ValidationFlagged {
		t.Fatalf("expected flagged valid result on endpoint-auth-only, got %+v", epOnlyRep)
	}
	if epOnlyRep.SanitizedSubmission.PathClassification != PathEndpointAuthenticated {
		t.Fatalf("endpoint auth without traversal proof must downgrade to %q, got %q",
			PathEndpointAuthenticated, epOnlyRep.SanitizedSubmission.PathClassification)
	}
	if epOnlyRep.SanitizedSubmission.TrustLevel != TrustLevelEndpointAuthenticated {
		t.Fatalf("expected trust level %q, got %q", TrustLevelEndpointAuthenticated, epOnlyRep.SanitizedSubmission.TrustLevel)
	}
	if epOnlyRep.SanitizedSubmission.PathClassification.EligibleForInboundOperational() {
		t.Fatal("endpoint_authenticated_only must NOT be eligible for inbound operational evaluation")
	}

	// Supplying valid inbound traversal proof promotes back to PathIndependentlyCorroborated.
	sub.ObservedEgressHash = "egress-hash-1"
	sub.TraversalProofToken = ComputeInboundTraversalProof(
		job.JobID, job.LeaseToken, job.NodeID, job.InboundID, sub.EndpointInstanceID, sub.ObservedEgressHash, opts.InboundTraversalSecret,
	)
	fullRep := ValidateSubmission(sub, agent, job, opts, now)
	if !fullRep.Valid || fullRep.Status != ValidationValid {
		t.Fatalf("expected valid full traversal submission, got %+v", fullRep)
	}
	if fullRep.SanitizedSubmission.PathClassification != PathIndependentlyCorroborated ||
		fullRep.SanitizedSubmission.TrustLevel != TrustLevelIndependentlyVerified {
		t.Fatalf("unexpected classification/trust after traversal proof: path=%q trust=%q",
			fullRep.SanitizedSubmission.PathClassification, fullRep.SanitizedSubmission.TrustLevel)
	}
}

func TestRegressionM4_TrustLevelsSmokeClassAndStaleLabReadiness(t *testing.T) {
	now := time.Date(2026, 12, 4, 18, 0, 0, 0, time.UTC)

	if got := DeriveTrustLevel(SourceActiveBenchmark, PathDirect); got != TrustLevelDirect {
		t.Fatalf("expected TrustLevelDirect, got %q", got)
	}
	if got := DeriveTrustLevel(SourceLabValidation, PathControlledLab); got != TrustLevelLaboratory {
		t.Fatalf("expected TrustLevelLaboratory, got %q", got)
	}
	if got := DeriveTrustLevel(SourceActiveBenchmark, PathOperatorAttested); got != TrustLevelDeclared {
		t.Fatalf("expected TrustLevelDeclared, got %q", got)
	}
	if got := DeriveTrustLevel(SourceActiveBenchmark, PathIndependentlyCorroborated); got != TrustLevelIndependentlyVerified {
		t.Fatalf("expected TrustLevelIndependentlyVerified, got %q", got)
	}

	// Claiming sustained_benchmark for a tiny short transfer MUST downgrade to functional_smoke.
	sub, agent, job := validFixture(now)
	sub.WarmupMs = 0
	sub.DLAttemptedBytes = 64 << 10
	sub.DLTransferredBytes = 64 << 10
	sub.DLDurationMs = 50
	sub.DLGoodputMbps = optimizer.Measured((float64(sub.DLTransferredBytes) * 8.0) / (50.0 * 1000.0))
	sub.ULAttemptedBytes = 32 << 10
	sub.ULTransferredBytes = 32 << 10
	sub.ULDurationMs = 50
	sub.ULGoodputMbps = optimizer.Measured((float64(sub.ULTransferredBytes) * 8.0) / (50.0 * 1000.0))
	sub.MeasurementClass = ClassSustainedBenchmark

	rep := ValidateSubmission(sub, agent, job, DefaultValidateOptions(), now)
	if rep.SanitizedSubmission.MeasurementClass != ClassFunctionalSmoke {
		t.Fatalf("expected downgrade to functional_smoke, got %q", rep.SanitizedSubmission.MeasurementClass)
	}
	if rep.Status != ValidationFlagged {
		t.Fatalf("expected flagged downgrade for overstated sustained benchmark claim, got %+v", rep)
	}

	// Stale lab runs (> MaxLabEvidenceAge) must NOT set RealRuntimeVerified=true.
	staleRep := BuildFieldReadinessReport(LabRuntimeEvidenceSummary{
		LabRunCount:          1,
		RealRuntimePassCount: 1,
		LatestLabRunAt:       now.Add(-20 * 24 * time.Hour),
		MaxLabEvidenceAge:    DefaultMaxLabEvidenceAge,
	}, nil, now)
	if staleRep.LabSummary.RealRuntimeVerified {
		t.Fatalf("stale lab run must not confer RealRuntimeVerified=true: %+v", staleRep)
	}
}
