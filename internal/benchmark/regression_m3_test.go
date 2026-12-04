package benchmark

import (
	"testing"
	"time"

	"clivpn/internal/optimizer"
	"clivpn/internal/storage"
)

func TestRegressionM3_SelfAssertedPathAndStaticInstanceNotTrusted(t *testing.T) {
	now := time.Date(2026, 10, 1, 12, 0, 0, 0, time.UTC)
	ag := storage.BenchmarkAgent{
		AgentID:            "ag-m3-1",
		EnrollmentStatus:   "enrolled",
		ExpectedISP:        ISPIrancell,
		ExpectedASN:        44244,
		ObservedISP:        ISPIrancell,
		ObservedASN:        44244,
		ObservedCountry:    "IR",
		ObservedRegion:     "Tehran",
		AccessType:         string(AccessMobile),
		AccessTypeVerified: true,
	}

	// Case 1: Panel job did NOT authorize operator_attested_path (ExpectedPathClass == ""),
	// yet agent tries to claim PathOperatorAttested for InboundID=9. Must downgrade to path_unverified!
	jobNoAuth := storage.BenchmarkJob{
		JobID: "j-unauth-path", AgentID: "ag-m3-1", EndpointID: "ep-1",
		NodeID: "node-de", InboundID: 9, ConfigRevision: "rev-1",
		Protocol: "vless", Transport: "xhttp", Security: "reality",
		WorkloadID: "wl-1", WorkloadVersion: DefaultWorkloadVersion,
		State: "running", LeaseToken: "lease-1",
	}
	sub := ResultSubmission{
		SchemaVersion: ResultSchemaVersion, ResultID: "res-self-att", JobID: "j-unauth-path",
		LeaseToken: "lease-1", AgentID: "ag-m3-1", EndpointID: "ep-1",
		EvidenceSource: SourceActiveBenchmark, GoodputKind: GoodputApplication,
		PathClassification: PathOperatorAttested,
		NodeID:             "node-de", InboundID: 9, ConfigRevision: "rev-1",
		Protocol: "vless", Transport: "xhttp", Security: "reality",
		WorkloadID: "wl-1", WorkloadVersion: DefaultWorkloadVersion,
		MeasuredAt: now, WindowStart: now.Add(-time.Minute), WindowEnd: now,
		DurationMs: 1000, Parallelism: 1, Attempts: 10, Successes: 10, Completed: 10,
		SuccessRate:   optimizer.Measured(1.0),
		ConnectMs:     optimizer.Measured(20),
		RTTP50Ms:      optimizer.Measured(30),
		RTTP95Ms:      optimizer.Measured(40),
		RTTP99Ms:      optimizer.Missing("samples<20"),
		LoadedRTTMs:   optimizer.Missing("not_tested"),
		JitterMs:      optimizer.Measured(2),
		DLGoodputMbps: optimizer.Missing("rtt_only"),
		ULGoodputMbps: optimizer.Missing("rtt_only"),
	}
	rep1 := ValidateSubmission(sub, ag, jobNoAuth, DefaultValidateOptions(), now)
	if rep1.SanitizedSubmission.PathClassification != PathUnverified {
		t.Fatalf("unverified agent self-claim PathOperatorAttested was trusted without ExpectedPathClass: got %s", rep1.SanitizedSubmission.PathClassification)
	}

	// Case 2: Agent self-claims PathIndependentlyCorroborated with a self-chosen static EndpointInstanceID
	// while ValidateOptions provides NO server-known AuthoritativeEndpointInstanceID or mismatched instance.
	subCorr := sub
	subCorr.ResultID = "res-self-corr"
	subCorr.PathClassification = PathIndependentlyCorroborated
	subCorr.EndpointInstanceID = "agent-forged-static-id"
	subCorr.CorroborationToken = "self-declared"
	rep2 := ValidateSubmission(subCorr, ag, jobNoAuth, DefaultValidateOptions(), now)
	if rep2.SanitizedSubmission.PathClassification != PathUnverified {
		t.Fatalf("forged static EndpointInstanceID was accepted as PathIndependentlyCorroborated: got %s", rep2.SanitizedSubmission.PathClassification)
	}
}
