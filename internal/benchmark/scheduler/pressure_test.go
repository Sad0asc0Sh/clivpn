package scheduler

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"clivpn/internal/benchmark"
	"clivpn/internal/storage"
)

func makeNodeWithHostHealth(nodeID string, now time.Time, cpu, steal, mem, fdRatio, netUtil *float64) storage.Node {
	hm := benchmark.NodeHostMetrics{
		CollectedAt:     now,
		Source:          "linux_procfs",
		OS:              "linux/amd64",
		CPUPercent:      cpu,
		CPUStealPercent: steal,
		MemoryPercent:   mem,
		FDUsageRatio:    fdRatio,
		NetUtilPercent:  netUtil,
	}
	raw, _ := json.Marshal(map[string]any{"host_metrics": hm})
	return storage.Node{
		ID:                 nodeID,
		Name:               nodeID,
		Online:             true,
		LastHeartbeat:      now,
		LastAgentHeartbeat: now,
		HealthJSON:         string(raw),
	}
}

func ptrF(v float64) *float64 { return &v }

func TestSchedulerSuspendsActiveTestsOnProductionResourcePressure(t *testing.T) {
	st, err := storage.Open(filepath.Join(t.TempDir(), "sched-pressure.db"))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer st.Close()

	now := time.Date(2026, 4, 1, 14, 0, 0, 0, time.UTC)
	if err := st.UpsertBenchmarkAgent(storage.BenchmarkAgent{
		AgentID:          "agent-1",
		Name:             "Agent One",
		TokenHash:        "hash1",
		EnrollmentStatus: "enrolled",
		ExpectedISP:      benchmark.ISPIrancell,
		AccessType:       string(benchmark.AccessFixedBroadband),
	}); err != nil {
		t.Fatalf("register agent: %v", err)
	}
	if err := st.UpsertBenchmarkEndpoint(storage.BenchmarkEndpoint{
		EndpointID:    "ep-1",
		BaseURL:       "https://bench.example.com",
		Purpose:       "both",
		NodeID:        "prod-overloaded",
		Enabled:       true,
		DailyBudgetMB: 1024,
	}); err != nil {
		t.Fatalf("upsert endpoint: %v", err)
	}

	// Start with healthy nodes ("prod-overloaded" & "prod-healthy").
	_ = st.UpsertNode(makeNodeWithHostHealth("prod-overloaded", now, ptrF(22), ptrF(0.5), ptrF(40), ptrF(0.20), ptrF(15)))
	_ = st.UpsertNode(makeNodeWithHostHealth("prod-healthy", now, ptrF(18), ptrF(0.2), ptrF(35), ptrF(0.15), ptrF(10)))

	cfg := benchmark.DefaultConfig().Scheduler
	cfg.Enabled = true
	sched := New(st, cfg, func() time.Time { return now })

	// Enqueue and lease a job targeting prod-overloaded while it is still healthy.
	ctx := context.Background()
	j1, err := sched.Enqueue(ctx, storage.BenchmarkJob{
		JobID:      "job-active-1",
		AgentID:    "agent-1",
		EndpointID: "ep-1",
		NodeID:     "prod-overloaded",
		InboundID:  1,
		JobKind:    string(benchmark.JobCombinedSpeed),
		WorkloadID: "wl-speed",
		ByteBudget: 16 << 20,
	})
	if err != nil {
		t.Fatalf("enqueue job1: %v", err)
	}
	leased, err := sched.DispatchNext(ctx, "agent-1")
	if err != nil || leased == nil || leased.JobID != j1.JobID {
		t.Fatalf("expected job1 leased while node healthy, got job=%v err=%v", leased, err)
	}

	// Now production resource pressure hits prod-overloaded (CPU=92%, CPU Steal=24%).
	_ = st.UpsertNode(makeNodeWithHostHealth("prod-overloaded", now, ptrF(92), ptrF(24), ptrF(70), ptrF(0.50), ptrF(40)))

	// New Enqueue targeting prod-overloaded MUST be rejected with ErrResourcePressure.
	_, err = sched.Enqueue(ctx, storage.BenchmarkJob{
		JobID:      "job-blocked-2",
		AgentID:    "agent-1",
		EndpointID: "ep-1",
		NodeID:     "prod-overloaded",
		InboundID:  1,
		JobKind:    string(benchmark.JobCombinedSpeed),
		WorkloadID: "wl-speed",
		ByteBudget: 16 << 20,
	})
	if !errors.Is(err, ErrResourcePressure) {
		t.Fatalf("expected ErrResourcePressure on enqueue to overloaded node, got %v", err)
	}

	// Recover() automatically cancels the in-flight leased synthetic test on the overloaded node!
	if _, err := sched.Recover(ctx); err != nil {
		t.Fatalf("recover: %v", err)
	}
	gotJ1, err := st.BenchmarkJobByID("job-active-1")
	if err != nil {
		t.Fatalf("lookup job1: %v", err)
	}
	if gotJ1.State != "cancelled" {
		t.Fatalf("expected in-flight benchmark job cancelled on production overload, got state=%q", gotJ1.State)
	}

	// Healthy sibling node remains schedulable (isolated protection, not blind global breakage).
	jHealthy, err := sched.Enqueue(ctx, storage.BenchmarkJob{
		JobID:      "job-healthy-3",
		AgentID:    "agent-1",
		EndpointID: "ep-1",
		NodeID:     "prod-healthy",
		InboundID:  2,
		JobKind:    string(benchmark.JobRTT),
		WorkloadID: "wl-rtt",
		ByteBudget: 2 << 20,
	})
	if err != nil || jHealthy == nil {
		t.Fatalf("healthy node should remain schedulable, got err=%v", err)
	}
	leasedH, err := sched.DispatchNext(ctx, "agent-1")
	if err != nil || leasedH == nil || leasedH.JobID != "job-healthy-3" {
		t.Fatalf("expected healthy node job dispatched, got job=%v err=%v", leasedH, err)
	}
	if sched.Metrics().JobsStoppedPressure == 0 || sched.Metrics().JobsRejectedPressure == 0 {
		t.Fatalf("expected pressure counters incremented, got %+v", sched.Metrics())
	}
}
