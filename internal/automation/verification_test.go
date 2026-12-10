package automation

import (
	"testing"
	"time"

	"clivpn/internal/benchmark"
	"clivpn/internal/benchmark/aggregate"
	"clivpn/internal/optimizer"
)

func verScope(kind string) VerificationScope {
	return VerificationScope{
		Kind: kind, NodeID: "master", InboundID: 10, ISPFamily: "MCI",
		EndpointID: "ep-mci", WorkloadID: "wl-1", ApprovedEndpoint: true,
		MaxTestMbps: 50, MaxDuration: 5 * time.Minute, MaxConcurrent: 1,
	}
}

func verSample(at time.Time, source, agent string, dl float64) VerificationSample {
	return VerificationSample{
		At: at, Source: source, AgentID: agent, EndpointID: "ep-mci", ISPFamily: "MCI",
		WorkloadID: "wl-1", DownloadMbps: dl, DownloadMeasured: true,
		SuccessRate: 0.99, SuccessMeasured: true, RTTP95Ms: 80, RTTMeasured: true,
		Isolated: true,
	}
}

func verWindows(now time.Time, source string, base float64) (pre, post []VerificationSample) {
	for i := 0; i < 4; i++ {
		pre = append(pre, verSample(now.Add(-time.Duration(60-i*5)*time.Minute), source, "agent-1", base))
		post = append(post, verSample(now.Add(-time.Duration(30-i*5)*time.Minute), source, "agent-1", base*1.5))
	}
	return pre, post
}

func TestPhase11_3_FieldImprovementRequiresRepresentativeEvidence(t *testing.T) {
	now := relNow()
	pre, post := verWindows(now, "active_benchmark", 40)
	v := VerifyPerformanceImprovement(VerificationEvidence{
		Scope: verScope(VerificationScopeField), Pre: pre, Post: post, Now: now,
	}, DefaultVerificationPolicy())
	if v.Verdict != VerdictVerifiedFieldImprovement {
		t.Fatalf("expected verified field improvement, got %+v", v)
	}
	if !v.FieldEvidence || v.LabEvidence {
		t.Fatalf("field evidence must not be labeled lab: %+v", v)
	}
	// The same numbers from the lab can never claim field improvement.
	labPre, labPost := verWindows(now, "lab", 40)
	lv := VerifyPerformanceImprovement(VerificationEvidence{
		Scope: verScope(VerificationScopeLab), Pre: labPre, Post: labPost, Now: now,
	}, DefaultVerificationPolicy())
	if lv.Verdict != VerdictVerifiedLabImprovement || !lv.LabEvidence || lv.FieldEvidence {
		t.Fatalf("lab evidence must stay lab-only: %+v", lv)
	}
	for _, r := range lv.Reasons {
		if r == "fresh, representative, in-scope field evidence improved" {
			t.Fatalf("lab verdict must not reuse the field claim: %+v", lv)
		}
	}
}

func TestPhase11_3_UnboundedOrOverloadedTestsAreBlocked(t *testing.T) {
	now := relNow()
	pre, post := verWindows(now, "active_benchmark", 40)
	sc := verScope(VerificationScopeField)
	sc.MaxTestMbps = 0 // unbounded test traffic
	v := VerifyPerformanceImprovement(VerificationEvidence{Scope: sc, Pre: pre, Post: post, Now: now}, DefaultVerificationPolicy())
	if v.Verdict != VerdictBlocked || v.TrafficBounded {
		t.Fatalf("unbounded test scope must block, got %+v", v)
	}
	sc = verScope(VerificationScopeField)
	sc.MaxTestMbps = 10000 // exceeds verifier test budget, but is not a production limit
	v = VerifyPerformanceImprovement(VerificationEvidence{Scope: sc, Pre: pre, Post: post, Now: now}, DefaultVerificationPolicy())
	if v.Verdict != VerdictBlocked {
		t.Fatalf("test traffic above budget must block, got %+v", v)
	}
	sc = verScope(VerificationScopeField)
	v = VerifyPerformanceImprovement(VerificationEvidence{Scope: sc, Pre: pre, Post: post, Now: now, HostOverloaded: true, HostReason: "cpu 97%"}, DefaultVerificationPolicy())
	if v.Verdict != VerdictBlocked || v.OverloadSafe {
		t.Fatalf("overloaded host must block verification, got %+v", v)
	}
}

func TestPhase11_3_StaleAndIncompleteEvidenceNeverClaimsImprovement(t *testing.T) {
	now := relNow()
	pre, post := verWindows(now, "active_benchmark", 40)
	// Stale evidence: everything older than MaxEvidenceAge.
	for i := range pre {
		pre[i].At = pre[i].At.Add(-48 * time.Hour)
	}
	v := VerifyPerformanceImprovement(VerificationEvidence{Scope: verScope(VerificationScopeField), Pre: pre, Post: post, Now: now}, DefaultVerificationPolicy())
	if v.Verdict == VerdictVerifiedFieldImprovement || v.Verdict == VerdictVerifiedLabImprovement {
		t.Fatalf("stale evidence must never verify an improvement: %+v", v)
	}
	// Unmeasured download is not a zero: it must be absent, not compared.
	pre2, post2 := verWindows(now, "active_benchmark", 40)
	for i := range post2 {
		post2[i].DownloadMeasured = false
	}
	v = VerifyPerformanceImprovement(VerificationEvidence{Scope: verScope(VerificationScopeField), Pre: pre2, Post: post2, Now: now}, DefaultVerificationPolicy())
	if v.Verdict == VerdictVerifiedFieldImprovement {
		t.Fatalf("unmeasured metrics must not produce an improvement: %+v", v)
	}
	for _, d := range v.Deltas {
		if d.Metric == "download_mbps" {
			t.Fatalf("unmeasured download must not be compared as zero: %+v", d)
		}
	}
}

func TestPhase11_3_AggregateAdapterKeepsUnmeasuredMetricsAbsent(t *testing.T) {
	now := relNow()
	agg := aggregate.Aggregate{
		Key:                      aggregate.PartitionKey{EvidenceSource: benchmark.SourceActiveBenchmark, ISPFamily: "MCI", NodeID: "master", InboundID: 10, ConfigRevision: "rev-1"},
		LastMeasuredAt:           now,
		AuthoritativeSuccessRate: optimizer.Measured(0.99),
		DownloadMbps:             aggregate.MetricSummary{State: optimizer.MetricMeasured, Median: 55},
		UploadMbps:               aggregate.MetricSummary{State: optimizer.MetricUnsupported},
		RTTP95Ms:                 aggregate.MetricSummary{State: optimizer.MetricMissing},
		PacketLossRate:           aggregate.MetricSummary{State: optimizer.MetricUnsupported},
	}
	s := VerificationSampleFromAggregate(agg, now)
	if !s.SuccessMeasured || !s.DownloadMeasured || s.DownloadMbps != 55 {
		t.Fatalf("measured metrics must be carried: %+v", s)
	}
	if s.UploadMeasured || s.RTTMeasured || s.LossMeasured {
		t.Fatalf("unsupported/missing metrics must stay unmeasured, never zero: %+v", s)
	}
}

func TestPhase11_3_RegressionIsReported(t *testing.T) {
	now := relNow()
	pre, post := verWindows(now, "active_benchmark", 100)
	for i := range post {
		post[i].DownloadMbps = 40
	}
	v := VerifyPerformanceImprovement(VerificationEvidence{Scope: verScope(VerificationScopeField), Pre: pre, Post: post, Now: now}, DefaultVerificationPolicy())
	if v.Verdict != VerdictRegressed {
		t.Fatalf("expected regression verdict, got %+v", v)
	}
}
