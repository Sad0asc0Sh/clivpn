package scheduler

import (
	"context"
	"fmt"
	"math"
	"sync"
	"testing"
	"time"

	"clivpn/internal/benchmark"
	"clivpn/internal/config"
	"clivpn/internal/storage"
)

func TestRegression_SchedulerFailedBytesPendingReservationsOverflowAndDispatchConcurrency(t *testing.T) {
	now := time.Date(2026, 9, 1, 12, 0, 0, 0, time.UTC)

	t.Run("failed_job_bytes_and_pending_reservations_counted_in_usage", func(t *testing.T) {
		st := openSchedTestStore(t, now)
		s := New(st, config.BenchmarkSchedulerConfig{
			Enabled:                  true,
			MaxConcurrentPerAgent:    2,
			MaxConcurrentPerEndpoint: 4,
			MaxConcurrentGlobal:      4,
			PerAgentDailyMB:          2, // 2 MiB
			PerNodeDailyMB:           4,
			GlobalDailyMB:            4,
			JobTimeoutSeconds:        60,
			MaxRetries:               0,
		}, func() time.Time { return now })

		ctx := context.Background()
		j1, err := s.Enqueue(ctx, storage.BenchmarkJob{
			JobID: "j-pend-1", AgentID: "ag-1", EndpointID: "ep-1", NodeID: "n-1",
			JobKind: string(benchmark.JobDownload), WorkloadID: "wl-1", ByteBudget: 1 << 20,
		})
		if err != nil {
			t.Fatalf("Enqueue j1: %v", err)
		}
		usedPend, err := st.BenchmarkBytesUsedSince("ag-1", "", now.Add(-time.Hour))
		if err != nil {
			t.Fatalf("BenchmarkBytesUsedSince: %v", err)
		}
		if usedPend < 1<<20 {
			t.Fatalf("pending reserved budget not counted in BenchmarkBytesUsedSince: got %d, want >= %d", usedPend, 1<<20)
		}

		if _, err := s.DispatchNext(ctx, "ag-1"); err != nil {
			t.Fatalf("DispatchNext: %v", err)
		}
		// Job fails after consuming 1.5 MiB without submitting a benchmark_results row.
		if err := s.MarkFailed(j1.JobID, 1536<<10, "interrupted_transfer", false); err != nil {
			t.Fatalf("MarkFailed: %v", err)
		}
		// Trying to enqueue another 1 MiB must exceed the 2 MiB daily limit (1.5 + 1.0 > 2.0 MiB)!
		if _, err := s.Enqueue(ctx, storage.BenchmarkJob{
			JobID: "j-over-after-fail", AgentID: "ag-1", EndpointID: "ep-1", NodeID: "n-1",
			JobKind: string(benchmark.JobDownload), WorkloadID: "wl-1", ByteBudget: 1 << 20,
		}); err == nil {
			t.Fatalf("failed job consumed 1.5 MiB without result row, yet another 1 MiB job bypassed 2 MiB daily budget")
		}
	})

	t.Run("huge_daily_mb_does_not_overflow_int64", func(t *testing.T) {
		st := openSchedTestStore(t, now)
		s := New(st, config.BenchmarkSchedulerConfig{
			Enabled:                  true,
			MaxConcurrentPerAgent:    1,
			MaxConcurrentPerEndpoint: 1,
			MaxConcurrentGlobal:      1,
			PerAgentDailyMB:          math.MaxInt / (1 << 10), // would overflow if blindly << 20
			PerNodeDailyMB:           math.MaxInt / (1 << 10),
			GlobalDailyMB:            math.MaxInt / (1 << 10),
			JobTimeoutSeconds:        60,
		}, func() time.Time { return now })

		if _, err := s.Enqueue(context.Background(), storage.BenchmarkJob{
			JobID: "j-safe-cap", AgentID: "ag-1", EndpointID: "ep-1", NodeID: "n-1",
			JobKind: string(benchmark.JobRTT), WorkloadID: "wl-1", ByteBudget: 1024,
		}); err != nil {
			t.Fatalf("overflow in MB->bytes calculation rejected valid 1KB job: %v", err)
		}
	})

	t.Run("concurrent_dispatch_respects_max_concurrent_global", func(t *testing.T) {
		st := openSchedTestStore(t, now)
		s := New(st, config.BenchmarkSchedulerConfig{
			Enabled:                  true,
			MaxConcurrentPerAgent:    2,
			MaxConcurrentPerEndpoint: 4,
			MaxConcurrentGlobal:      1,
			PerAgentDailyMB:          64,
			PerNodeDailyMB:           64,
			GlobalDailyMB:            64,
			JobTimeoutSeconds:        60,
		}, func() time.Time { return now })

		ctx := context.Background()
		for _, ag := range []string{"ag-1", "ag-2"} {
			for i := 0; i < 3; i++ {
				if _, err := s.Enqueue(ctx, storage.BenchmarkJob{
					JobID:      fmt.Sprintf("conc-%s-%d", ag, i),
					AgentID:    ag,
					EndpointID: "ep-1",
					NodeID:     "n-1",
					JobKind:    string(benchmark.JobRTT),
					WorkloadID: "wl-1",
					ByteBudget: 1024,
				}); err != nil {
					t.Fatalf("Enqueue %s-%d: %v", ag, i, err)
				}
			}
		}

		for round := 0; round < 3; round++ {
			var wg sync.WaitGroup
			for _, ag := range []string{"ag-1", "ag-2"} {
				agID := ag
				wg.Add(1)
				go func() {
					defer wg.Done()
					_, _ = s.DispatchNext(ctx, agID)
				}()
			}
			wg.Wait()

			active, err := st.ActiveBenchmarkJobs()
			if err != nil {
				t.Fatalf("ActiveBenchmarkJobs: %v", err)
			}
			running := 0
			for _, j := range active {
				if j.State == "leased" || j.State == "running" {
					running++
				}
			}
			if running > 1 {
				t.Fatalf("round %d: MaxConcurrentGlobal=1 violated under concurrent dispatch (running=%d)", round, running)
			}
			// Complete leased job before next round.
			for _, j := range active {
				if j.State == "leased" || j.State == "running" {
					_ = s.MarkCompleted(j.JobID, 512)
				}
			}
		}
	})
}
