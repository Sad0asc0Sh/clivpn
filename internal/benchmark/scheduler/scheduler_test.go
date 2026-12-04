package scheduler

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"clivpn/internal/benchmark"
	"clivpn/internal/config"
	"clivpn/internal/storage"
)

func openSchedTestStore(t *testing.T, now time.Time) *storage.Store {
	t.Helper()
	st, err := storage.Open(filepath.Join(t.TempDir(), "sched.db"))
	if err != nil {
		t.Fatalf("storage.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	h1 := sha256.Sum256([]byte("tok-1"))
	h2 := sha256.Sum256([]byte("tok-2"))
	for i, id := range []string{"ag-1", "ag-2"} {
		h := h1
		if i == 1 {
			h = h2
		}
		if err := st.UpsertBenchmarkAgent(storage.BenchmarkAgent{
			AgentID:          id,
			Name:             id,
			TokenHash:        hex.EncodeToString(h[:]),
			EnrollmentStatus: "enrolled",
			ExpectedISP:      benchmark.ISPIrancell,
			CreatedAt:        now,
			UpdatedAt:        now,
		}); err != nil {
			t.Fatalf("seed agent %s: %v", id, err)
		}
	}
	if err := st.UpsertBenchmarkEndpoint(storage.BenchmarkEndpoint{
		EndpointID: "ep-1", BaseURL: "https://bench.example.com", Purpose: "both",
		Enabled: true, MaxConcurrency: 4, MaxDownloadMB: 64, MaxUploadMB: 64, DailyBudgetMB: 1024,
		CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("seed endpoint: %v", err)
	}
	return st
}

func TestSchedulerDisabledByDefaultAndSafeShutdown(t *testing.T) {
	now := time.Date(2026, 9, 1, 12, 0, 0, 0, time.UTC)
	st := openSchedTestStore(t, now)
	s := New(st, config.Default().Benchmark.Scheduler, func() time.Time { return now })
	if s.Enabled() {
		t.Fatal("default benchmark scheduler must be disabled")
	}
	_, err := s.Enqueue(context.Background(), storage.BenchmarkJob{
		AgentID: "ag-1", EndpointID: "ep-1", JobKind: string(benchmark.JobRTT), WorkloadID: "wl-1", ByteBudget: 1024,
	})
	if !errors.Is(err, ErrSchedulerDisabled) {
		t.Fatalf("expected ErrSchedulerDisabled, got %v", err)
	}
	if err := s.Run(context.Background()); err != nil {
		t.Fatalf("disabled Run should return cleanly: %v", err)
	}
}

func TestSchedulerConcurrencyBudgetsDedupePauseAndRecovery(t *testing.T) {
	now := time.Date(2026, 9, 1, 12, 0, 0, 0, time.UTC)
	cur := now
	st := openSchedTestStore(t, now)

	s := New(st, config.BenchmarkSchedulerConfig{
		Enabled:                  true,
		MaxConcurrentPerAgent:    1,
		MaxConcurrentPerEndpoint: 2,
		MaxConcurrentGlobal:      2,
		PerAgentDailyMB:          2,
		PerNodeDailyMB:           3,
		GlobalDailyMB:            3,
		JobTimeoutSeconds:        60,
		MaxRetries:               1,
	}, func() time.Time { return cur })

	ctx := context.Background()
	j1, err := s.Enqueue(ctx, storage.BenchmarkJob{
		JobID: "job-1", DedupeKey: "dk-1", AgentID: "ag-1", EndpointID: "ep-1", NodeID: "node-1",
		JobKind: string(benchmark.JobCombinedSpeed), WorkloadID: "wl-1", ByteBudget: 1 << 20,
	})
	if err != nil {
		t.Fatalf("Enqueue job-1: %v", err)
	}

	// Duplicate dedupe_key while job-1 active must be rejected.
	if _, err := s.Enqueue(ctx, storage.BenchmarkJob{
		JobID: "job-dup", DedupeKey: "dk-1", AgentID: "ag-1", EndpointID: "ep-1", NodeID: "node-1",
		JobKind: string(benchmark.JobCombinedSpeed), WorkloadID: "wl-1", ByteBudget: 512 << 10,
	}); !errors.Is(err, storage.ErrConflict) {
		t.Fatalf("expected ErrConflict on duplicate dedupe_key, got %v", err)
	}

	// Enqueue 2nd 1MB job for ag-1 fits 2MB per-agent budget; 3rd exceeds per-agent budget.
	if _, err := s.Enqueue(ctx, storage.BenchmarkJob{
		JobID: "job-2", AgentID: "ag-1", EndpointID: "ep-1", NodeID: "node-1",
		JobKind: string(benchmark.JobRTT), WorkloadID: "wl-1", ByteBudget: 1 << 20,
	}); err != nil {
		t.Fatalf("Enqueue job-2: %v", err)
	}
	if _, err := s.Enqueue(ctx, storage.BenchmarkJob{
		JobID: "job-over-agent", AgentID: "ag-1", EndpointID: "ep-1", NodeID: "node-1",
		JobKind: string(benchmark.JobRTT), WorkloadID: "wl-1", ByteBudget: 512 << 10,
	}); !errors.Is(err, ErrBudgetExhausted) {
		t.Fatalf("expected ErrBudgetExhausted, got %v", err)
	}

	// Dispatch job-1; MaxConcurrentPerAgent=1 prevents dispatching job-2 concurrently.
	d1, err := s.DispatchNext(ctx, "ag-1")
	if err != nil || d1 == nil || d1.JobID != j1.JobID {
		t.Fatalf("expected job-1 dispatched, got %+v err=%v", d1, err)
	}
	d2, err := s.DispatchNext(ctx, "ag-1")
	if err != nil || d2 != nil {
		t.Fatalf("expected nil dispatch while per-agent concurrency full, got %+v err=%v", d2, err)
	}

	// Simulate panel restart after timeout (>60s): Recover requeues job-1 because MaxRetries=1.
	cur = cur.Add(2 * time.Minute)
	nRec, err := s.Recover(ctx)
	if err != nil || nRec != 1 {
		t.Fatalf("expected Recover to requeue 1 expired lease, got %d err=%v", nRec, err)
	}
	gotJ1, _ := st.BenchmarkJobByID("job-1")
	if gotJ1.State != "pending" || gotJ1.RetryCount != 1 {
		t.Fatalf("expected job-1 pending retry=1, got %+v", gotJ1)
	}

	// Dispatch again -> let it expire again -> hits MaxRetries limit and moves to expired.
	d1b, err := s.DispatchNext(ctx, "ag-1")
	if err != nil || d1b == nil || d1b.JobID != "job-1" {
		t.Fatalf("expected job-1 redispatched, got %+v err=%v", d1b, err)
	}
	cur = cur.Add(2 * time.Minute)
	nExp, err := s.Recover(ctx)
	if err != nil || nExp != 1 {
		t.Fatalf("expected Recover to expire 1 job after max retries, got %d err=%v", nExp, err)
	}
	gotJ1, _ = st.BenchmarkJobByID("job-1")
	if gotJ1.State != "expired" {
		t.Fatalf("expected job-1 expired, got %s", gotJ1.State)
	}

	// Overload backoff blocks dispatch during cooldown, then StopActiveJobs pauses & cancels job-2.
	s.RecordEndpointOverload("ep-1")
	if _, err := s.DispatchNext(ctx, "ag-1"); !errors.Is(err, ErrEndpointBackoff) {
		t.Fatalf("expected ErrEndpointBackoff, got %v", err)
	}
	s.RecordEndpointSuccess("ep-1")

	stopped, err := s.StopActiveJobs("op-admin", "manual stop test")
	if err != nil || stopped != 1 {
		t.Fatalf("expected StopActiveJobs to cancel 1 pending job, got %d err=%v", stopped, err)
	}
	paused, _ := s.IsPaused()
	if !paused {
		t.Fatal("expected persistent paused=true")
	}

	m := s.Metrics()
	if m.JobsEnqueued != 2 || m.JobsDispatched != 2 || m.JobsExpired != 1 || m.JobsCancelled != 1 ||
		m.JobsRejectedBudget < 1 || m.JobsRejectedConcurrency < 1 || m.JobsRejectedDedupe != 1 {
		t.Fatalf("unexpected scheduler overhead metrics: %+v", m)
	}

	// Verify Run + Shutdown cleanly terminate background goroutine.
	runCtx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- s.Run(runCtx) }()
	time.Sleep(20 * time.Millisecond)
	cancel()
	s.Shutdown()
	if err := <-done; err != nil {
		t.Fatalf("Run shutdown error: %v", err)
	}
}
