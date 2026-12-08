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

	if err := st2.PruneCapacityHistory(at.Add(30 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if list, _ := st2.ListNodeCapacitySamples(at.Add(-time.Hour), "", 10); len(list) != 1 {
		t.Fatalf("expected one retained sample, got %+v", list)
	}
}
