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

func TestRepeatedCapacityReadingsAreNotIndependentEvidence(t *testing.T) {
	st, err := Open(filepath.Join(t.TempDir(), "dedupe.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	at := time.Date(2026, 12, 9, 11, 0, 0, 0, time.UTC)
	v := 10.0
	if err := st.RecordNodeCapacitySamples([]NodeCapacitySample{{NodeID: "n", ObservedAt: at, CPUUtilPct: &v}}); err != nil {
		t.Fatal(err)
	}
	// Same values read again: not a new independent observation, timestamp unchanged.
	if err := st.RecordNodeCapacitySamples([]NodeCapacitySample{{NodeID: "n", ObservedAt: at.Add(10 * time.Minute), CPUUtilPct: &v}}); err != nil {
		t.Fatal(err)
	}
	list, _ := st.ListNodeCapacitySamples(at.Add(-time.Hour), "n", 10)
	if len(list) != 1 || !list[0].ObservedAt.Equal(at) {
		t.Fatalf("duplicate reading became fresh evidence: %+v", list)
	}
	// A changed value is a new observation.
	v2 := 11.0
	if err := st.RecordNodeCapacitySamples([]NodeCapacitySample{{NodeID: "n", ObservedAt: at.Add(20 * time.Minute), CPUUtilPct: &v2}}); err != nil {
		t.Fatal(err)
	}
	if list, _ := st.ListNodeCapacitySamples(at.Add(-time.Hour), "n", 10); len(list) != 2 {
		t.Fatalf("changed reading was not stored: %+v", list)
	}
}
