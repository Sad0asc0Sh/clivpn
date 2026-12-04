package aggregate

import (
	"fmt"
	"testing"
	"time"

	"clivpn/internal/benchmark"
	"clivpn/internal/storage"
)

func TestRegression_FreshnessPreFilterStatsIndependenceAndCohortIsolation(t *testing.T) {
	now := time.Date(2026, 8, 1, 12, 0, 0, 0, time.UTC)

	t.Run("stale_observation_not_refreshed_by_fresh_sample", func(t *testing.T) {
		rows := []storage.BenchmarkResultRecord{
			// 48h old stale sample MUST be excluded BEFORE cohort aggregation.
			makeResultRow("old-1", "ag-old", string(benchmark.SourceActiveBenchmark), benchmark.ISPIrancell, 44244, "rev-1", "ep-1", 10, 5, 250, 20, now.Add(-48*time.Hour)),
			makeResultRow("new-1", "ag-1", string(benchmark.SourceActiveBenchmark), benchmark.ISPIrancell, 44244, "rev-1", "ep-1", 60, 25, 100, 4, now.Add(-50*time.Minute)),
			makeResultRow("new-2", "ag-1", string(benchmark.SourceActiveBenchmark), benchmark.ISPIrancell, 44244, "rev-1", "ep-1", 62, 26, 102, 4, now.Add(-30*time.Minute)),
			makeResultRow("new-3", "ag-2", string(benchmark.SourceActiveBenchmark), benchmark.ISPIrancell, 44244, "rev-1", "ep-1", 64, 27, 104, 4, now.Add(-10*time.Minute)),
		}
		rep := ComputeDetailed(rows, DefaultOptions(), now)
		aggs := rep.Aggregates
		if len(aggs) != 1 {
			t.Fatalf("expected 1 aggregate, got %d", len(aggs))
		}
		if aggs[0].DownloadMbps.Count != 3 {
			t.Fatalf("stale 48h row contaminated cohort stats: count=%d, want 3", aggs[0].DownloadMbps.Count)
		}
		if rep.ExcludedByReason["stale_observation"] != 1 {
			t.Fatalf("expected 1 stale_observation in exclusion audit, got %+v", rep.ExcludedByReason)
		}
	})

	t.Run("flagged_and_future_observations_excluded_from_verified_evidence", func(t *testing.T) {
		rows := []storage.BenchmarkResultRecord{
			makeResultRow("r1", "ag-1", string(benchmark.SourceActiveBenchmark), benchmark.ISPIrancell, 44244, "rev-1", "ep-1", 60, 25, 100, 4, now.Add(-50*time.Minute)),
			makeResultRow("r2", "ag-1", string(benchmark.SourceActiveBenchmark), benchmark.ISPIrancell, 44244, "rev-1", "ep-1", 62, 26, 102, 4, now.Add(-30*time.Minute)),
			makeResultRow("r3", "ag-2", string(benchmark.SourceActiveBenchmark), benchmark.ISPIrancell, 44244, "rev-1", "ep-1", 64, 27, 104, 4, now.Add(-10*time.Minute)),
		}
		flagged := makeResultRow("r-flagged", "ag-2", string(benchmark.SourceActiveBenchmark), benchmark.ISPIrancell, 44244, "rev-1", "ep-1", 500, 500, 10, 0, now.Add(-5*time.Minute))
		flagged.ValidationStatus = benchmark.ValidationFlagged
		flagged.ValidationFlags = []string{"suspicious_zero_jitter"}
		future := makeResultRow("r-future", "ag-2", string(benchmark.SourceActiveBenchmark), benchmark.ISPIrancell, 44244, "rev-1", "ep-1", 400, 400, 10, 1, now.Add(2*time.Hour))
		rows = append(rows, flagged, future)

		rep := ComputeDetailed(rows, DefaultOptions(), now)
		aggs := rep.Aggregates
		if len(aggs) != 1 {
			t.Fatalf("expected 1 aggregate, got %d", len(aggs))
		}
		if aggs[0].DownloadMbps.Count != 3 {
			t.Fatalf("flagged or future-dated sample polluted aggregate stats: count=%d, want 3", aggs[0].DownloadMbps.Count)
		}
		if rep.ExcludedByReason["validation_flagged"] != 1 || rep.ExcludedByReason["future_dated"] != 1 {
			t.Fatalf("expected validation_flagged=1 and future_dated=1 in audit, got %+v", rep.ExcludedByReason)
		}
	})

	t.Run("failed_workloads_not_counted_as_completed", func(t *testing.T) {
		var rows []storage.BenchmarkResultRecord
		for i := 0; i < 3; i++ {
			ag := "ag-1"
			if i%2 == 1 {
				ag = "ag-2"
			}
			r := makeResultRow(fmt.Sprintf("fail-%d", i), ag, string(benchmark.SourceActiveBenchmark), benchmark.ISPIrancell, 44244, "rev-1", "ep-1", 0, 0, 0, 0, now.Add(-time.Duration(i+1)*20*time.Minute))
			r.Attempts = 12
			r.Successes = 0
			r.Failures = 12
			r.Completed = 0
			r.CancelReason = "timeout"
			rows = append(rows, r)
		}
		aggs := Compute(rows, DefaultOptions(), now)
		if len(aggs) != 1 {
			t.Fatalf("expected 1 aggregate, got %d", len(aggs))
		}
		if aggs[0].CompletedWorkloads != 0 {
			t.Fatalf("failed/cancelled runs must NOT count as CompletedWorkloads, got %d", aggs[0].CompletedWorkloads)
		}
	})

	t.Run("cohort_isolation_by_region_access_type_and_versions", func(t *testing.T) {
		r1 := makeResultRow("r1", "ag-1", string(benchmark.SourceActiveBenchmark), benchmark.ISPIrancell, 44244, "rev-1", "ep-1", 60, 25, 100, 4, now.Add(-30*time.Minute))
		r1.Region = "Tehran"
		r1.CoreVersion = "1.8.24"
		r1.ClientVersion = "1.5.0"

		r2 := r1
		r2.ResultID = "r2"
		r2.JobID = "job-r2"
		r2.Region = "Shiraz" // different region

		r3 := r1
		r3.ResultID = "r3"
		r3.JobID = "job-r3"
		r3.AccessType = string(benchmark.AccessFixedBroadband) // different access type

		r4 := r1
		r4.ResultID = "r4"
		r4.JobID = "job-r4"
		r4.CoreVersion = "1.8.0" // different core version

		aggs := Compute([]storage.BenchmarkResultRecord{r1, r2, r3, r4}, DefaultOptions(), now)
		if len(aggs) != 4 {
			t.Fatalf("expected 4 isolated partitions across region/access_type/core_version, got %d", len(aggs))
		}
	})

	t.Run("confidence_interval_requires_independence", func(t *testing.T) {
		var rows []storage.BenchmarkResultRecord
		// 6 results from ONE agent in ONE 15m window -> NOT independent!
		for i := 0; i < 6; i++ {
			rows = append(rows, makeResultRow(
				fmt.Sprintf("same-win-%d", i), "ag-single", string(benchmark.SourceActiveBenchmark),
				benchmark.ISPIrancell, 44244, "rev-1", "ep-1",
				50+float64(i), 20+float64(i), 90, 4, now.Add(-time.Duration(i+1)*time.Minute),
			))
		}
		aggs := Compute(rows, DefaultOptions(), now)
		if len(aggs) != 1 {
			t.Fatalf("expected 1 aggregate, got %d", len(aggs))
		}
		if aggs[0].DownloadMbps.CIAvailable {
			t.Fatalf("single-agent same-window repeated burst must NOT claim Student-t 95%% CI availability")
		}
		if aggs[0].DownloadMbps.DistributionScope != "per_job_summary_distribution" {
			t.Fatalf("expected DistributionScope=per_job_summary_distribution, got %q", aggs[0].DownloadMbps.DistributionScope)
		}
	})

	t.Run("lab_evidence_never_enters_iranian_isp_operational_coverage", func(t *testing.T) {
		var rows []storage.BenchmarkResultRecord
		for i := 0; i < 6; i++ {
			ag := "ag-lab-1"
			if i%2 == 1 {
				ag = "ag-lab-2"
			}
			r := makeResultRow(
				fmt.Sprintf("lab-%d", i), ag, string(benchmark.SourceLabValidation),
				benchmark.ISPIrancell, 44244, "rev-lab-1", "ep-lab",
				200, 100, 15, 1, now.Add(-time.Duration(i+1)*20*time.Minute),
			)
			r.PathClassification = string(benchmark.PathControlledLab)
			r.LabRunID = fmt.Sprintf("labrun-%d", i)
			r.ProfileID = "prof-vless-xhttp"
			r.ProfileRevision = 1
			rows = append(rows, r)
		}
		aggs := Compute(rows, DefaultOptions(), now)
		if len(aggs) != 1 {
			t.Fatalf("expected 1 lab aggregate, got %d", len(aggs))
		}
		if aggs[0].OperationalEligible || aggs[0].EvidenceQuality != QualityNonOperationalSource {
			t.Fatalf("lab evidence must never be operationally eligible: %+v", aggs[0])
		}
		covs := BuildISPCoverage(aggs, now)
		for _, c := range covs {
			if c.CoverageStatus != benchmark.CoverageInsufficient {
				t.Fatalf("lab evidence leaked into Iranian ISP coverage %s: %+v", c.ISPFamily, c)
			}
		}
	})
}
