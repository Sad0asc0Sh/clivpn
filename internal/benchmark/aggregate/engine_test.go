package aggregate

import (
	"fmt"
	"testing"
	"time"

	"clivpn/internal/benchmark"
	"clivpn/internal/optimizer"
	"clivpn/internal/storage"
)

func makeResultRow(id, agentID, src, isp string, asn uint, rev, ep string, dl, ul, p95, jitter float64, at time.Time) storage.BenchmarkResultRecord {
	return storage.BenchmarkResultRecord{
		ResultID:           id,
		JobID:              "job-" + id,
		AgentID:            agentID,
		EndpointID:         ep,
		SchemaVersion:      benchmark.ResultSchemaVersion,
		EvidenceSource:     src,
		PathClassification: string(benchmark.PathOperatorAttested),
		NodeID:             "node-1",
		InboundID:          7,
		ConfigRevision:     rev,
		Protocol:           "vless",
		Transport:          "xhttp",
		Security:           "reality",
		WorkloadID:         "wl-speed",
		WorkloadVersion:    benchmark.DefaultWorkloadVersion,
		ISPFamily:          isp,
		ASN:                asn,
		Region:             "Tehran",
		AccessType:         string(benchmark.AccessMobile),
		MeasuredAt:         at,
		WindowStart:        at,
		WindowEnd:          at.Add(time.Minute),
		Parallelism:        1,
		Attempts:           12,
		Successes:          11,
		Failures:           1,
		DLGoodputMbps:      dl,
		DLGoodputState:     string(optimizer.MetricMeasured),
		ULGoodputMbps:      ul,
		ULGoodputState:     string(optimizer.MetricMeasured),
		ConnectMs:          40,
		ConnectState:       string(optimizer.MetricMeasured),
		RTTP50Ms:           80,
		RTTP50State:        string(optimizer.MetricMeasured),
		RTTP95Ms:           p95,
		RTTP95State:        string(optimizer.MetricMeasured),
		JitterMs:           jitter,
		JitterState:        string(optimizer.MetricMeasured),
		PacketLossState:    string(optimizer.MetricUnsupported),
		RetransState:       string(optimizer.MetricUnsupported),
		ValidationStatus:   benchmark.ValidationValid,
		ValidationFlags:    nil,
		AccessTypeVerified: true,
	}
}

func TestComputeStrictlyPartitionsSourcesAndCountsIndependence(t *testing.T) {
	now := time.Date(2026, 8, 1, 12, 0, 0, 0, time.UTC)

	// 4 results for Irancell across 2 independent agents and 4 distinct 15m windows (48 attempts total).
	rows := []storage.BenchmarkResultRecord{
		makeResultRow("r1", "ag-1", string(benchmark.SourceActiveBenchmark), benchmark.ISPIrancell, 44244, "rev-1", "ep-1", 60, 25, 110, 5, now.Add(-60*time.Minute)),
		makeResultRow("r2", "ag-1", string(benchmark.SourceActiveBenchmark), benchmark.ISPIrancell, 44244, "rev-1", "ep-1", 64, 27, 105, 4, now.Add(-45*time.Minute)),
		makeResultRow("r3", "ag-2", string(benchmark.SourceActiveBenchmark), benchmark.ISPIrancell, 44244, "rev-1", "ep-1", 58, 24, 115, 6, now.Add(-30*time.Minute)),
		makeResultRow("r4", "ag-2", string(benchmark.SourceActiveBenchmark), benchmark.ISPIrancell, 44244, "rev-1", "ep-1", 2, 1, 800, 90, now.Add(-15*time.Minute)), // slow outlier preserved!
		// Burst from 1 single agent inside the SAME 15m window for MCI: must NOT become VERIFIED_COVERAGE.
		makeResultRow("m1", "ag-mci-only", string(benchmark.SourceActiveBenchmark), benchmark.ISPMCI, 197207, "rev-1", "ep-1", 50, 20, 90, 4, now.Add(-10*time.Minute)),
		makeResultRow("m2", "ag-mci-only", string(benchmark.SourceActiveBenchmark), benchmark.ISPMCI, 197207, "rev-1", "ep-1", 51, 21, 91, 4, now.Add(-9*time.Minute)),
		makeResultRow("m3", "ag-mci-only", string(benchmark.SourceActiveBenchmark), benchmark.ISPMCI, 197207, "rev-1", "ep-1", 52, 22, 92, 4, now.Add(-8*time.Minute)),
		// Synthetic fixture for Shatel must NEVER become operationally eligible.
		makeResultRow("s1", "ag-s", string(benchmark.SourceSyntheticDemo), benchmark.ISPShatel, 31549, "rev-1", "ep-1", 900, 900, 10, 1, now.Add(-5*time.Minute)),
	}
	// Make TCI stale (> 24h old).
	rows = append(rows, makeResultRow("t1", "ag-t", string(benchmark.SourceActiveBenchmark), benchmark.ISPTCI, 58224, "rev-1", "ep-1", 30, 10, 120, 8, now.Add(-30*time.Hour)))

	aggs := Compute(rows, DefaultOptions(), now)
	if len(aggs) != 4 {
		t.Fatalf("expected 4 distinct partitions, got %d", len(aggs))
	}

	covs := BuildISPCoverage(aggs, now)
	if len(covs) != 4 {
		t.Fatalf("expected 4 target ISP coverage reports, got %d", len(covs))
	}

	byISP := map[string]ISPCoverageReport{}
	for _, c := range covs {
		if c.DeploymentAuthorized {
			t.Fatalf("DeploymentAuthorized must always be false: %+v", c)
		}
		byISP[c.ISPFamily] = c
	}

	ir := byISP[benchmark.ISPIrancell]
	if ir.CoverageStatus != benchmark.CoverageVerified || ir.EvidenceQuality != QualityVerifiedOperational ||
		ir.VerifiedAgents != 2 || ir.IndependentWindows != 4 || ir.LatestAggregate == nil {
		t.Fatalf("unexpected Irancell coverage: %+v", ir)
	}
	if ir.LatestAggregate.TotalFailures != 4 || ir.LatestAggregate.DownloadMbps.Count != 4 || ir.LatestAggregate.DownloadMbps.OutlierCount == 0 {
		t.Fatalf("slow/failed samples must be preserved & outlier flagged: %+v", ir.LatestAggregate.DownloadMbps)
	}
	if ir.LatestAggregate.DownloadMbps.P99Available {
		t.Fatalf("P99 must not be reported at n=4")
	}
	if ir.LatestAggregate.PacketLossRate.State != optimizer.MetricUnsupported {
		t.Fatalf("expected unsupported packet loss, got %+v", ir.LatestAggregate.PacketLossRate)
	}

	mci := byISP[benchmark.ISPMCI]
	if mci.CoverageStatus == benchmark.CoverageVerified || mci.IndependentWindows != 1 || mci.VerifiedAgents != 1 {
		t.Fatalf("single-agent same-window burst must not be verified: %+v", mci)
	}

	sh := byISP[benchmark.ISPShatel]
	if sh.CoverageStatus != benchmark.CoverageInsufficient || sh.EvidenceQuality != QualityInsufficientEvidence {
		t.Fatalf("synthetic Shatel data must remain INSUFFICIENT_EVIDENCE: %+v", sh)
	}

	tci := byISP[benchmark.ISPTCI]
	if tci.CoverageStatus != benchmark.CoverageInsufficient || tci.EvidenceQuality != QualityStale {
		t.Fatalf("stale TCI evidence must be marked STALE/INSUFFICIENT_EVIDENCE: %+v", tci)
	}
}

func TestAggregateP99AndStudentTConfidenceThreshold(t *testing.T) {
	now := time.Date(2026, 8, 2, 12, 0, 0, 0, time.UTC)
	var rows []storage.BenchmarkResultRecord
	for i := 0; i < 20; i++ {
		ag := "ag-1"
		if i%2 == 1 {
			ag = "ag-2"
		}
		rec := makeResultRow(
			fmt.Sprintf("r-%d", i), ag, string(benchmark.SourceActiveBenchmark),
			benchmark.ISPIrancell, 44244, "rev-1", "ep-1",
			50+float64((i*7)%11), 20+float64((i*5)%9)*0.5, 90+float64((i*3)%7), 5, now.Add(-time.Duration(i)*20*time.Minute),
		)
		rec.AgentNetworkIdentity = "net-" + ag
		rows = append(rows, rec)
	}
	aggs := Compute(rows, DefaultOptions(), now)
	if len(aggs) != 1 {
		t.Fatalf("expected 1 aggregate, got %d", len(aggs))
	}
	a := aggs[0]
	if !a.DownloadMbps.CIAvailable || !a.DownloadMbps.P99Available {
		t.Fatalf("expected CI and P99 available at n=20, got %+v", a.DownloadMbps)
	}
	if a.DownloadMbps.CI95Low >= a.DownloadMbps.Mean || a.DownloadMbps.CI95High <= a.DownloadMbps.Mean {
		t.Fatalf("invalid Student-t CI bounds: %+v", a.DownloadMbps)
	}
}
