package storage

import (
	"database/sql"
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

func TestPhase5ToPhase6SchemaMigration(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "phase5.db")
	rawDB, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	phase5DDL := `
	CREATE TABLE nodes (
		id TEXT PRIMARY KEY, name TEXT, addr TEXT,
		last_heartbeat INTEGER, online INTEGER,
		ports_observed INTEGER, pps REAL, collector_status TEXT
	);
	CREATE TABLE route_metrics_5m (
		window_start INTEGER, node_id TEXT, inbound_id INTEGER, port INTEGER,
		protocol TEXT, transport TEXT, asn INTEGER, isp TEXT, province TEXT,
		attempts INTEGER, handshake_ok INTEGER, handshake_fail INTEGER, early_drops INTEGER,
		rtt_samples TEXT, rtt_p50 REAL, rtt_p95 REAL,
		PRIMARY KEY (window_start, node_id, inbound_id, port, protocol, transport, asn, isp, province)
	);`
	if _, err := rawDB.Exec(phase5DDL); err != nil {
		t.Fatal(err)
	}
	w := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	w5 := w.Truncate(5 * time.Minute).Unix()
	if _, err := rawDB.Exec(`INSERT INTO nodes (id,name,addr,last_heartbeat,online,ports_observed,pps,collector_status) VALUES ('master','master','local',?,1,2,5.5,'running')`, w.Unix()); err != nil {
		t.Fatal(err)
	}
	if _, err := rawDB.Exec(`INSERT INTO route_metrics_5m VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		w5, "master", 1, 443, "vless", "tcp", 44244, "Irancell", "Tehran", 20, 19, 1, 0, "[40,50]", 45, 49.5); err != nil {
		t.Fatal(err)
	}
	rawDB.Close()

	// Open twice to confirm startup migration is automatic and idempotent.
	s, err := Open(dbPath)
	if err != nil {
		t.Fatalf("first Open migration failed: %v", err)
	}
	s.Close()
	s, err = Open(dbPath)
	if err != nil {
		t.Fatalf("second Open idempotent check failed: %v", err)
	}
	defer s.Close()

	// Pre-existing Phase 5 row must survive intact.
	cells, err := s.Cells(w.Add(-time.Hour))
	if err != nil || len(cells) != 1 || cells[0].Attempts != 20 || cells[0].OK != 19 {
		t.Fatalf("pre-migration row lost/corrupted: %+v err=%v", cells, err)
	}
	nodes, err := s.Nodes()
	if err != nil || len(nodes) != 1 || nodes[0].ID != "master" || nodes[0].ScannerPacketsFiltered != 0 {
		t.Fatalf("pre-migration node wrong: %+v err=%v", nodes, err)
	}

	// Merging Phase 6 bucket & updating node stores all new fields cleanly.
	if err := s.MergeBuckets([]Bucket{{
		NodeID: "master", InboundID: 44, Port: 2053, Protocol: "vless", Transport: "xhttp", Security: "reality",
		ASN: 197207, ISP: "MCI (همراه اول)", Province: "Tehran", WindowStart: w.Add(10 * time.Minute),
		Attempts: 25, OK: 25, Samples: []float64{30, 50},
		DataPkts: 200, RetransPkts: 2, ActiveFlows: 10, ThrottledFlows: 1, GoodputKBps: 450,
	}}); err != nil {
		t.Fatal(err)
	}
	if err := s.UpsertNode(Node{
		ID: "master", Name: "master", Addr: "local", LastHeartbeat: w, Online: true,
		PortsObserved: 3, PPS: 12.0, CollectorStatus: "running", ScannerPacketsFiltered: 321,
	}); err != nil {
		t.Fatal(err)
	}
	cells2, _ := s.Cells(w.Add(-time.Hour))
	if len(cells2) != 2 {
		t.Fatalf("expected 2 cells after Phase 6 merge, got %d", len(cells2))
	}
	var found bool
	for _, c := range cells2 {
		if c.InboundID == 44 {
			found = true
			if c.Security != "reality" || c.DataPkts != 200 || c.RetransPkts != 2 || c.ActiveFlows != 10 || c.ThrottledFlows != 1 || c.GoodputKBps != 450 {
				t.Fatalf("Phase 6 cell fields wrong: %+v", c)
			}
		}
	}
	if !found {
		t.Fatal("Phase 6 cell not found")
	}
	nodes2, _ := s.Nodes()
	if len(nodes2) != 1 || nodes2[0].ScannerPacketsFiltered != 321 {
		t.Fatalf("node scanner_packets_filtered not saved: %+v", nodes2)
	}
}

func TestDeleteUnknownISPMetrics(t *testing.T) {
	s := openTest(t)
	w := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	if err := s.MergeBuckets([]Bucket{
		{NodeID: "node-2", InboundID: 1, Port: 443, Protocol: "vless", Transport: "tcp", ASN: 0, ISP: "unknown", Province: "unknown", WindowStart: w, Attempts: 10, OK: 10},
		{NodeID: "node-2", InboundID: 2, Port: 8443, Protocol: "vless", Transport: "ws", ASN: 0, ISP: "Unknown", Province: "", WindowStart: w, Attempts: 5, OK: 5},
		{NodeID: "node-2", InboundID: 3, Port: 2053, Protocol: "vless", Transport: "xhttp", ASN: 0, ISP: "", Province: "", WindowStart: w, Attempts: 3, OK: 3},
		{NodeID: "master", InboundID: 44, Port: 2053, Protocol: "vless", Transport: "xhttp", Security: "reality", ASN: 197207, ISP: "MCI (همراه اول)", Province: "Tehran", WindowStart: w, Attempts: 20, OK: 20},
	}); err != nil {
		t.Fatal(err)
	}
	deleted, err := s.DeleteUnknownISPMetrics()
	if err != nil {
		t.Fatal(err)
	}
	if deleted != 3 {
		t.Fatalf("deleted = %d, want 3", deleted)
	}
	cells, err := s.Cells(w.Add(-time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if len(cells) != 1 || cells[0].ISP != "MCI (همراه اول)" {
		t.Fatalf("expected only real ISP row to remain, got: %+v", cells)
	}
}

func TestV130UploadColumnsMigrationAndCellsRange(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "v117.db")
	rawDB, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	v117DDL := `
	CREATE TABLE nodes (
		id TEXT PRIMARY KEY, name TEXT, addr TEXT,
		last_heartbeat INTEGER, online INTEGER,
		ports_observed INTEGER, pps REAL, collector_status TEXT,
		scanner_packets_filtered INTEGER NOT NULL DEFAULT 0
	);
	CREATE TABLE route_metrics_5m (
		window_start INTEGER, node_id TEXT, inbound_id INTEGER, port INTEGER,
		protocol TEXT, transport TEXT, asn INTEGER, isp TEXT, province TEXT,
		attempts INTEGER, handshake_ok INTEGER, handshake_fail INTEGER, early_drops INTEGER,
		rtt_samples TEXT, rtt_p50 REAL, rtt_p95 REAL,
		security TEXT NOT NULL DEFAULT '',
		data_pkts INTEGER NOT NULL DEFAULT 0,
		retrans_pkts INTEGER NOT NULL DEFAULT 0,
		active_flows INTEGER NOT NULL DEFAULT 0,
		throttled_flows INTEGER NOT NULL DEFAULT 0,
		goodput_kbps REAL NOT NULL DEFAULT 0,
		PRIMARY KEY (window_start, node_id, inbound_id, port, protocol, transport, asn, isp, province)
	);`
	if _, err := rawDB.Exec(v117DDL); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	baseWS := now.Add(-6 * time.Hour).Truncate(5 * time.Minute)
	if _, err := rawDB.Exec(`INSERT INTO route_metrics_5m VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		baseWS.Unix(), "master", 44, 2053, "vless", "xhttp", 197207, "MCI (همراه اول)", "Tehran",
		20, 20, 0, 0, "[40]", 40, 40, "reality", 100, 1, 4, 0, 400); err != nil {
		t.Fatal(err)
	}
	rawDB.Close()

	// Idempotent startup migration.
	s, err := Open(dbPath)
	if err != nil {
		t.Fatalf("first Open migration failed: %v", err)
	}
	s.Close()
	s, err = Open(dbPath)
	if err != nil {
		t.Fatalf("second Open migration failed: %v", err)
	}
	defer s.Close()

	recentWS := now.Add(-15 * time.Minute).Truncate(5 * time.Minute)
	if err := s.MergeBuckets([]Bucket{
		{
			NodeID: "master", InboundID: 44, Port: 2053, Protocol: "vless", Transport: "xhttp", Security: "reality",
			ASN: 197207, ISP: "MCI (همراه اول)", Province: "Tehran", WindowStart: recentWS,
			Attempts: 30, OK: 30, Samples: []float64{35, 45},
			DataPkts: 200, RetransPkts: 2, ActiveFlows: 6, ThrottledFlows: 0, GoodputKBps: 500,
			UpDataPkts: 150, UpRetransPkts: 15, UpThrottledFlows: 3, UpGoodputKBps: 140,
		},
		{
			NodeID: "master", InboundID: 44, Port: 2053, Protocol: "vless", Transport: "xhttp", Security: "reality",
			ASN: 197207, ISP: "MCI (همراه اول)", Province: "Tehran", WindowStart: recentWS.Add(time.Minute),
			Attempts: 10, OK: 10, Samples: []float64{45},
			DataPkts: 100, RetransPkts: 0, ActiveFlows: 2, ThrottledFlows: 0, GoodputKBps: 520,
			UpDataPkts: 50, UpRetransPkts: 5, UpThrottledFlows: 1, UpGoodputKBps: 160,
		},
	}); err != nil {
		t.Fatal(err)
	}

	recentCells, err := s.Cells(now.Add(-time.Hour))
	if err != nil || len(recentCells) != 1 {
		t.Fatalf("recent cells wrong: %+v err=%v", recentCells, err)
	}
	rc := recentCells[0]
	if rc.UpDataPkts != 200 || rc.UpRetransPkts != 20 || rc.UpThrottledFlows != 4 || rc.UpGoodputKBps < 144 || rc.UpGoodputKBps > 146 {
		t.Fatalf("upload metrics merge wrong: %+v", rc)
	}

	baseCells, err := s.CellsRange(now.Add(-25*time.Hour), now.Add(-time.Hour))
	if err != nil || len(baseCells) != 1 || baseCells[0].Attempts != 20 || baseCells[0].UpDataPkts != 0 {
		t.Fatalf("CellsRange baseline wrong: %+v err=%v", baseCells, err)
	}

	rw, err := s.RouteWindowsAt(recentWS.Truncate(5 * time.Minute))
	if err != nil || len(rw) != 1 || rw[0].UpDataPkts != 200 || rw[0].UpRetransPkts != 20 || rw[0].UpThrottledFlows != 4 {
		t.Fatalf("RouteWindowsAt upload fields wrong: %+v err=%v", rw, err)
	}
}
