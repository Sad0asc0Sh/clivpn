package storage

import (
	"path/filepath"
	"testing"
	"time"
)

func TestRouteAttributionSurvivesStorageAndNeverUpgrades(t *testing.T) {
	st, err := Open(filepath.Join(t.TempDir(), "attribution.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	now := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)
	merge := func(attribution string, attempts int) {
		t.Helper()
		if err := st.MergeBuckets([]Bucket{{
			NodeID: "master", InboundID: 1, Port: 443, Protocol: "vless", Transport: "tcp",
			ASN: 44244, ISP: "MCI", Province: "Tehran", WindowStart: now,
			Attempts: attempts, OK: attempts, Attribution: attribution,
		}}); err != nil {
			t.Fatal(err)
		}
	}
	merge("unresolved_attribution", 5)
	// A later measured observation must not overwrite the unresolved evidence.
	merge("measured_local", 5)
	merge("mixed", 1)

	cells, err := st.Cells(now.Add(-time.Minute))
	if err != nil || len(cells) != 1 {
		t.Fatalf("cells: %+v err=%v", cells, err)
	}
	if cells[0].Attribution != "unresolved_attribution" {
		t.Fatalf("attribution was upgraded: %+v", cells[0])
	}
	if cells[0].Attempts != 11 {
		t.Fatalf("traffic counters must still accumulate, got %+v", cells[0])
	}

	rows, err := st.ListPassiveRouteWindows(now.Add(-time.Minute), now.Add(time.Minute), "", 0)
	if err != nil || len(rows) != 1 || rows[0].Attribution != "unresolved_attribution" {
		t.Fatalf("passive history lost attribution: %+v err=%v", rows, err)
	}
}
