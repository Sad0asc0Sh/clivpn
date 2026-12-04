package aggregate

import (
	"fmt"
	"testing"
	"time"

	"clivpn/internal/benchmark"
	"clivpn/internal/storage"
)

func TestRegressionM3_SingleAgentOrCorrelatedSharedSamplesFailIndependence(t *testing.T) {
	now := time.Date(2026, 10, 1, 12, 0, 0, 0, time.UTC)

	t.Run("single_agent_across_three_windows_cannot_get_CI", func(t *testing.T) {
		var rows []storage.BenchmarkResultRecord
		for i := 0; i < 6; i++ {
			r := makeResultRow(
				fmt.Sprintf("sa-w-%d", i), "ag-single", string(benchmark.SourceActiveBenchmark),
				benchmark.ISPIrancell, 44244, "rev-1", "ep-1",
				55+float64(i%3), 22+float64(i%2), 85, 4, now.Add(-time.Duration(i+1)*20*time.Minute),
			)
			r.AgentNetworkIdentity = "asn44244:tehran:line-a"
			rows = append(rows, r)
		}
		aggs := Compute(rows, DefaultOptions(), now)
		if len(aggs) != 1 {
			t.Fatalf("expected 1 aggregate, got %d", len(aggs))
		}
		if aggs[0].DownloadMbps.CIAvailable || aggs[0].DownloadMbps.IndependenceMet {
			t.Fatalf("single agent across windows must NOT obtain statistical independence CI: %+v", aggs[0].DownloadMbps)
		}
	})

	t.Run("shared_environment_or_dominant_agent_or_autocorrelation_blocks_independence", func(t *testing.T) {
		var rows []storage.BenchmarkResultRecord
		// Two agent IDs sharing the exact same AgentNetworkIdentity AND linear monotonic drift (high lag-1 autocorrelation)
		for i := 0; i < 10; i++ {
			ag := "ag-1"
			if i == 9 {
				ag = "ag-2" // ag-1 dominates 90% of samples (> 75%)
			}
			r := makeResultRow(
				fmt.Sprintf("corr-%d", i), ag, string(benchmark.SourceActiveBenchmark),
				benchmark.ISPIrancell, 44244, "rev-1", "ep-1",
				20+float64(i)*10, 10+float64(i)*5, 80, 4, now.Add(-time.Duration(10-i)*20*time.Minute),
			)
			r.AgentNetworkIdentity = "shared-nat-host-line"
			rows = append(rows, r)
		}
		aggs := Compute(rows, DefaultOptions(), now)
		if len(aggs) != 1 {
			t.Fatalf("expected 1 aggregate, got %d", len(aggs))
		}
		if aggs[0].DownloadMbps.CIAvailable || aggs[0].OperationalEligible {
			t.Fatalf("dominated/shared/autocorrelated samples must NOT be marked independent/verified: ci=%v elig=%v",
				aggs[0].DownloadMbps.CIAvailable, aggs[0].OperationalEligible)
		}
	})
}
