package storage

import (
	"path/filepath"
	"testing"
	"time"
)

func TestCapacityHistoryPreservesMissingVersusMeasuredZero(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "capacity.db")
	at := time.Date(2026, 12, 8, 22, 0, 0, 0, time.UTC)
	zero := 0.0
	cpu := 12.5

	st, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.RecordNodeCapacitySamples([]NodeCapacitySample{
		{NodeID: "node-1", ObservedAt: at, CPUUtilPct: &cpu, AvailableCapacityPct: &zero, Severity: "ok"},
		{NodeID: "node-1", ObservedAt: at.Add(time.Minute), MemoryPressurePct: &cpu},
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}

	// Restart: history survives and NULL stays distinct from a measured zero.
	st2, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer st2.Close()
	list, err := st2.ListNodeCapacitySamples(at.Add(-time.Hour), "", 10)
	if err != nil || len(list) != 2 {
		t.Fatalf("capacity history did not survive restart: %+v err=%v", list, err)
	}
	if list[0].AvailableCapacityPct == nil || *list[0].AvailableCapacityPct != 0 {
		t.Fatalf("measured zero must not become missing: %+v", list[0])
	}
	if list[1].CPUUtilPct != nil {
		t.Fatalf("missing metric must stay nil: %+v", list[1])
	}
	if list[1].MemoryPressurePct == nil || *list[1].MemoryPressurePct != cpu {
		t.Fatalf("measured metric lost: %+v", list[1])
	}

	if n, err := st2.PruneCapacityHistory(at.Add(30 * time.Second)); err != nil || n != 1 {
		t.Fatalf("prune: n=%d err=%v", n, err)
	}
	if list, _ := st2.ListNodeCapacitySamples(at.Add(-time.Hour), "", 10); len(list) != 1 {
		t.Fatalf("expected one retained sample, got %+v", list)
	}

	// A bounded query keeps the newest evidence and still returns it oldest-first.
	third, fourth := 3.0, 4.0
	if err := st2.RecordNodeCapacitySamples([]NodeCapacitySample{
		{NodeID: "node-2", ObservedAt: at.Add(10 * time.Minute), CPUUtilPct: &third},
		{NodeID: "node-2", ObservedAt: at.Add(11 * time.Minute), CPUUtilPct: &fourth},
	}); err != nil {
		t.Fatal(err)
	}
	list, _ = st2.ListNodeCapacitySamples(at.Add(-time.Hour), "node-2", 1)
	if len(list) != 1 || !list[0].ObservedAt.Equal(at.Add(11*time.Minute)) {
		t.Fatalf("bounded query must keep the newest sample, got %+v", list)
	}
}

func TestCapacityDeduplicationUsesSourceAndObservationTime(t *testing.T) {
	st, err := Open(filepath.Join(t.TempDir(), "dedupe.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	at := time.Date(2026, 12, 9, 11, 0, 0, 0, time.UTC)
	v := 10.0
	record := func(s NodeCapacitySample) CapacityRecordResult {
		t.Helper()
		res, err := st.RecordNodeCapacitySamplesCounted([]NodeCapacitySample{s})
		if err != nil {
			t.Fatal(err)
		}
		return res
	}

	// A constant healthy workload observed at distinct times is independent evidence.
	record(NodeCapacitySample{NodeID: "n", SourceKey: "agent", ObservedAt: at, CPUUtilPct: &v})
	res := record(NodeCapacitySample{NodeID: "n", SourceKey: "agent", ObservedAt: at.Add(10 * time.Minute), CPUUtilPct: &v})
	if res.Persisted != 1 {
		t.Fatalf("independent observation with identical values was dropped: %+v", res)
	}
	if list, _ := st.ListNodeCapacitySamples(at.Add(-time.Hour), "n", 10); len(list) != 2 {
		t.Fatalf("expected two observations, got %+v", list)
	}

	// Repeated retrieval of the same observation is deduplicated by source+timestamp.
	res = record(NodeCapacitySample{NodeID: "n", SourceKey: "agent", ObservedAt: at, CPUUtilPct: &v})
	if res.Skipped != 1 || res.Persisted != 0 {
		t.Fatalf("same observation was not deduplicated: %+v", res)
	}
	// Same timestamp from a different source is a distinct observation.
	res = record(NodeCapacitySample{NodeID: "n", SourceKey: "local_host", ObservedAt: at, CPUUtilPct: &v})
	if res.Persisted != 1 {
		t.Fatalf("different source was wrongly deduplicated: %+v", res)
	}
	if list, _ := st.ListNodeCapacitySamples(at.Add(-time.Hour), "n", 10); len(list) != 3 {
		t.Fatalf("expected three observations, got %+v", list)
	}

	// Missing timestamps: only an immediately repeated identical reading is deduped.
	record(NodeCapacitySample{NodeID: "n2", SourceKey: "agent", CPUUtilPct: &v})
	res = record(NodeCapacitySample{NodeID: "n2", SourceKey: "agent", CPUUtilPct: &v})
	if res.Skipped != 1 {
		t.Fatalf("repeated timestamp-less reading was not deduplicated: %+v", res)
	}
	v2 := 11.0
	record(NodeCapacitySample{NodeID: "n2", SourceKey: "agent", CPUUtilPct: &v2})
	list, _ := st.ListNodeCapacitySamples(time.Unix(0, 0), "n2", 10)
	if len(list) != 2 {
		t.Fatalf("changed timestamp-less reading was lost: %+v", list)
	}
	for _, s := range list {
		if !s.ObservedAt.IsZero() {
			t.Fatalf("a missing timestamp must not be fabricated: %+v", s)
		}
	}

	// Stale observations are preserved until explicit pruning.
	old := 5.0
	record(NodeCapacitySample{NodeID: "n3", SourceKey: "agent", ObservedAt: at.Add(-40 * 24 * time.Hour), CPUUtilPct: &old})
	if list, _ := st.ListNodeCapacitySamples(at.Add(-41*24*time.Hour), "n3", 10); len(list) != 1 {
		t.Fatalf("stale observation was discarded before pruning: %+v", list)
	}
	if n, err := st.PruneCapacityHistory(at.Add(-30 * 24 * time.Hour)); err != nil || n != 1 {
		t.Fatalf("prune: n=%d err=%v", n, err)
	}
}
