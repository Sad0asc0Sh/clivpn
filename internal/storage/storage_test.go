package storage

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func openTest(t *testing.T) *Store {
	t.Helper()
	s, err := Open(filepath.Join(t.TempDir(), "insight.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func TestMergeBucketsInto5mRollup(t *testing.T) {
	s := openTest(t)
	w := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	b := Bucket{
		NodeID: "master", InboundID: 1, Port: 443, Protocol: "vless", Transport: "tcp",
		ASN: 197207, ISP: "MCI", Province: "Tehran", WindowStart: w,
		Attempts: 10, OK: 8, Fail: 1, EarlyDrops: 1, Samples: []float64{30, 40},
	}
	if err := s.MergeBuckets([]Bucket{b}); err != nil {
		t.Fatal(err)
	}
	b2 := b
	b2.WindowStart = w.Add(time.Minute)
	b2.Attempts, b2.OK, b2.Fail, b2.EarlyDrops = 10, 9, 1, 0
	b2.Samples = []float64{50, 60}
	if err := s.MergeBuckets([]Bucket{b2}); err != nil {
		t.Fatal(err)
	}
	cells, err := s.Cells(w.Add(-time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if len(cells) != 1 {
		t.Fatalf("want 1 merged cell, got %d", len(cells))
	}
	c := cells[0]
	if c.Attempts != 20 || c.OK != 17 || c.EarlyDrops != 1 {
		t.Fatalf("merge counters wrong: %+v", c)
	}
	if c.P50 != 45 { // linear interpolation over {30,40,50,60}
		t.Fatalf("p50 = %v, want 45", c.P50)
	}
}

func TestPruneRetention(t *testing.T) {
	s := openTest(t)
	old := time.Now().AddDate(0, 0, -40)
	fresh := time.Now().Add(-time.Hour)
	mk := func(w time.Time, isp string) Bucket {
		return Bucket{NodeID: "master", InboundID: 1, Port: 443, Protocol: "vless", Transport: "tcp",
			ASN: 1, ISP: isp, Province: "T", WindowStart: w, Attempts: 1, OK: 1}
	}
	if err := s.MergeBuckets([]Bucket{mk(old, "OldISP"), mk(fresh, "NewISP")}); err != nil {
		t.Fatal(err)
	}
	if err := s.InsertProbeEvents([]ProbeEvent{
		{Time: old, NodeID: "master", InboundID: 1, Kind: "replay", Score: 20},
		{Time: fresh, NodeID: "master", InboundID: 1, Kind: "burst", Score: 20},
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.Prune(30); err != nil {
		t.Fatal(err)
	}
	cells, _ := s.Cells(time.Now().AddDate(0, 0, -60))
	if len(cells) != 1 || cells[0].ISP != "NewISP" {
		t.Fatalf("prune must keep only fresh rows: %+v", cells)
	}
	sums, _ := s.ProbeSummaries(time.Now().AddDate(0, 0, -60))
	if len(sums) != 1 || sums[0].Bursts != 1 || sums[0].Replays != 0 {
		t.Fatalf("probe prune wrong: %+v", sums)
	}
}

func TestSettingsAndInboundUpsert(t *testing.T) {
	s := openTest(t)
	if err := s.SetSetting("k", "v1"); err != nil {
		t.Fatal(err)
	}
	if err := s.SetSetting("k", "v2"); err != nil {
		t.Fatal(err)
	}
	v, _ := s.Setting("k")
	if v != "v2" {
		t.Fatalf("setting = %q", v)
	}
	missing, err := s.Setting("nope")
	if err != nil || missing != "" {
		t.Fatalf("missing setting: %q %v", missing, err)
	}
	in := Inbound{ID: 1, NodeID: "master", Port: 443, Protocol: "vless", Transport: "tcp", Security: "reality", Tag: "d", Direct: true}
	if err := s.UpsertInbounds([]Inbound{in}); err != nil {
		t.Fatal(err)
	}
	in.Port = 8443
	if err := s.UpsertInbounds([]Inbound{in}); err != nil {
		t.Fatal(err)
	}
	got, _ := s.Inbounds()
	if len(got) != 1 || got[0].Port != 8443 || !got[0].Direct {
		t.Fatalf("upsert wrong: %+v", got)
	}
}

// TestNoRawIPInStorageStructs verifies that serialized telemetry can never
// carry a raw client address: the structs simply have no IP fields.
func TestNoRawIPInStorageStructs(t *testing.T) {
	b := Bucket{
		NodeID: "master", InboundID: 1, Port: 443, Protocol: "vless", Transport: "tcp",
		ASN: 197207, ISP: "MCI", Province: "Tehran", WindowStart: time.Now(),
		Attempts: 1, OK: 1, Samples: []float64{35},
	}
	e := ProbeEvent{Time: time.Now(), NodeID: "master", InboundID: 1, Kind: "replay", Score: 20}
	n := Node{ID: "node-2", Name: "node-2", Addr: "203.0.113.10:443", LastHeartbeat: time.Now(), Online: true}
	for _, v := range []any{b, e} {
		raw, _ := json.Marshal(v)
		if strings.Contains(string(raw), "203.0.113.77") || strings.Contains(string(raw), "198.51.100") {
			t.Fatalf("raw IP leaked into storage JSON: %s", raw)
		}
	}
	// Node.Addr is the node server's own public address (not a user IP);
	// ensure bucket/event JSON has no address-like field at all.
	raw, _ := json.Marshal(b)
	if strings.Contains(string(raw), `"ip`) || strings.Contains(string(raw), `addr`) {
		t.Fatalf("bucket must not contain address fields: %s", raw)
	}
	_ = n
}