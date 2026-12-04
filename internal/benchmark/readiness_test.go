package benchmark

import (
	"testing"
	"time"
)

func TestBuildFieldReadinessReportHonestSeparation(t *testing.T) {
	now := time.Date(2026, 12, 4, 16, 0, 0, 0, time.UTC)

	// 1. Even with RealRuntimePassCount > 0 in lab, zero active ISP field measurements MUST remain INSUFFICIENT_EVIDENCE.
	labOnly := BuildFieldReadinessReport(LabRuntimeEvidenceSummary{
		LabRunCount:          2,
		RealRuntimePassCount: 2,
		VerifiedProfiles:     []string{"vless-ws-tls@r1"},
	}, nil, now)

	if labOnly.ProductionAutoApply || labOnly.AnyISPFieldVerified || !labOnly.LabSummary.RealRuntimeVerified {
		t.Fatalf("unexpected readiness flags: %+v", labOnly)
	}
	if len(labOnly.ISPs) != 4 {
		t.Fatalf("expected all 4 Iranian target ISPs in report, got %d", len(labOnly.ISPs))
	}
	for _, isp := range labOnly.ISPs {
		if isp.ReadinessStatus != ReadinessLabOnlyInsufficientField || isp.LiveFieldVerified || isp.DeploymentAuthorized || isp.CoverageStatus != CoverageInsufficient {
			t.Fatalf("lab-validated profile must NEVER promote ISP %s to verified field status: %+v", isp.ISPFamily, isp)
		}
	}

	// 2. Partial active single-agent ISP evidence alongside verified lab keeps LiveFieldVerified=false.
	partial := BuildFieldReadinessReport(LabRuntimeEvidenceSummary{
		LabRunCount:          1,
		RealRuntimePassCount: 1,
	}, []ISPFieldSnapshot{{
		ISPFamily:          ISPIrancell,
		CoverageStatus:     CoverageSingleAgentLimited,
		EvidenceQuality:    "LIMITED_SINGLE_AGENT",
		VerifiedAgents:     1,
		IndependentWindows: 2,
	}}, now)
	if partial.ISPs[1].ReadinessStatus != ReadinessPartialFieldEvidence || partial.ISPs[1].LiveFieldVerified || partial.AnyISPFieldVerified {
		t.Fatalf("single-agent Irancell must stay PARTIAL_FIELD_EVIDENCE: %+v", partial.ISPs[1])
	}
}
