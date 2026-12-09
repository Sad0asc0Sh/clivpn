package daemon

import (
	"path/filepath"
	"testing"
	"time"

	"clivpn/internal/benchmark/perf"
	"clivpn/internal/storage"
	xuisync "clivpn/internal/sync"
)

func TestRecordCapacityHistoryReportsFailuresAndPrunes(t *testing.T) {
	now := time.Date(2026, 12, 9, 10, 0, 0, 0, time.UTC)
	origSnapshot := localHostSnapshot
	localHostSnapshot = func(at time.Time) xuisync.HostMetricsSnapshot {
		cpu, mem := 10.0, 20.0
		return xuisync.HostMetricsSnapshot{CollectedAt: at, CPUPercent: &cpu, MemoryPercent: &mem, Source: "test"}
	}
	defer func() { localHostSnapshot = origSnapshot }()
	st, err := storage.Open(filepath.Join(t.TempDir(), "capacity.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	old := 42.0
	if err := st.RecordNodeCapacitySamples([]storage.NodeCapacitySample{{
		NodeID: "node-1", ObservedAt: now.Add(-40 * 24 * time.Hour), CPUUtilPct: &old,
	}}); err != nil {
		t.Fatal(err)
	}
	diag := recordCapacityHistory(st, now, "master")
	if !diag.Stale {
		t.Fatalf("old capacity history must be reported stale: %+v", diag)
	}
	if diag.PruneError != "" {
		t.Fatalf("unexpected prune error: %+v", diag)
	}
	if diag.Pruned != 1 {
		t.Fatalf("old history must be pruned, got %+v", diag)
	}
	if latest, _ := st.LatestNodeCapacitySampleAt(); latest.IsZero() || now.Sub(latest) > time.Minute {
		t.Fatalf("expected a fresh local sample after pruning old history, got %v", latest)
	}

	// A closed database surfaces report/persist/prune failures instead of silence.
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	broken := recordCapacityHistory(st, now, "master")
	if !broken.HasProblems() {
		t.Fatalf("closed database must produce a problem diagnostic: %+v", broken)
	}
	if broken.ReportError == "" && broken.PersistError == "" && broken.PruneError == "" {
		t.Fatalf("expected at least one concrete database error: %+v", broken)
	}
}

func TestCountIncompleteCapacityDistinguishesMissingMetrics(t *testing.T) {
	v := 10.0
	measured := perf.MetricEnvelope{State: perf.StateMeasured, Value: &v}
	missing := perf.MetricEnvelope{State: perf.StateMissing}
	nodes := []perf.NodeCapacityView{
		{NodeID: "complete", CPUUtilization: measured, MemoryPressure: measured, NetworkUtilization: measured, AvailableCapacity: measured},
		{NodeID: "partial", CPUUtilization: measured, MemoryPressure: missing, NetworkUtilization: measured, AvailableCapacity: measured},
	}
	if got := countIncompleteCapacity(nodes); got != 1 {
		t.Fatalf("expected one incomplete node, got %d", got)
	}
}
