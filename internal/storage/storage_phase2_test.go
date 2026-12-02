package storage

import (
	"path/filepath"
	"testing"
	"time"
)

func openTest2(t *testing.T) *Store {
	t.Helper()
	s, err := Open(filepath.Join(t.TempDir(), "p2.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func TestRankingsTTL(t *testing.T) {
	s := openTest2(t)
	now := time.Now()
	fresh := Ranking{ASN: 197207, Province: "Tehran", NodeID: "master", InboundID: 1, Score: 84.5, UpdatedAt: now, ExpiresAt: now.Add(6 * time.Hour)}
	expired := Ranking{ASN: 197207, Province: "Tehran", NodeID: "master", InboundID: 2, Score: 99, UpdatedAt: now.Add(-7 * time.Hour), ExpiresAt: now.Add(-time.Hour)}
	if err := s.UpsertRankings([]Ranking{fresh, expired}); err != nil {
		t.Fatal(err)
	}
	rs, err := s.Rankings(197207, "Tehran", now)
	if err != nil {
		t.Fatal(err)
	}
	if len(rs) != 1 || rs[0].InboundID != 1 {
		t.Fatalf("expired ranking must be excluded: %+v", rs)
	}
	all, _ := s.AllRankings(now)
	if len(all) != 1 {
		t.Fatalf("AllRankings TTL wrong: %+v", all)
	}
	// Upsert refreshes expiry.
	fresh.Score = 90
	if err := s.UpsertRankings([]Ranking{fresh}); err != nil {
		t.Fatal(err)
	}
	rs, _ = s.Rankings(197207, "Tehran", now)
	if len(rs) != 1 || rs[0].Score != 90 {
		t.Fatalf("upsert must update score: %+v", rs)
	}
}

func TestAlertsLog(t *testing.T) {
	s := openTest2(t)
	now := time.Now()
	for i, kind := range []string{"ROUTE_DISRUPTED", "NETWORK_OUTAGE", "RECOVERED"} {
		if err := s.InsertAlert(AlertRecord{
			Time: now.Add(time.Duration(i) * time.Minute), Kind: kind,
			NodeID: "master", InboundID: 1, ASN: 197207, Province: "Tehran",
			Message: "msg " + kind, Alternatives: []string{"alt A", "alt B"},
		}); err != nil {
			t.Fatal(err)
		}
	}
	recs, err := s.Alerts(2)
	if err != nil {
		t.Fatal(err)
	}
	if len(recs) != 2 || recs[0].Kind != "RECOVERED" {
		t.Fatalf("alerts must be newest-first with limit: %+v", recs)
	}
	if len(recs[0].Alternatives) != 2 || recs[0].Alternatives[0] != "alt A" {
		t.Fatalf("alternatives roundtrip broken: %+v", recs[0].Alternatives)
	}
}

func TestAlertCountSince(t *testing.T) {
	s := openTest2(t)
	now := time.Now()
	for _, at := range []time.Time{now.Add(-25 * time.Hour), now.Add(-2 * time.Hour), now.Add(-time.Hour)} {
		if err := s.InsertAlert(AlertRecord{Time: at, Kind: "ROUTE_DISRUPTED"}); err != nil {
			t.Fatal(err)
		}
	}
	count, err := s.AlertCountSince(now.Add(-24 * time.Hour))
	if err != nil || count != 2 {
		t.Fatalf("24h alert count = %d, err=%v; want 2", count, err)
	}
}

func TestRouteWindowsAndHistory(t *testing.T) {
	s := openTest2(t)
	w := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	mk := func(ws time.Time, attempts, ok int, samples []float64) Bucket {
		return Bucket{NodeID: "master", InboundID: 1, Port: 443, Protocol: "vless", Transport: "tcp",
			ASN: 197207, ISP: "MCI", Province: "Tehran", WindowStart: ws, Attempts: attempts, OK: ok, Samples: samples}
	}
	if err := s.MergeBuckets([]Bucket{
		mk(w, 10, 9, []float64{30}),
		mk(w.Add(time.Minute), 10, 8, []float64{50}),
		mk(w.Add(10*time.Minute), 20, 19, []float64{40}),
	}); err != nil {
		t.Fatal(err)
	}
	latest, err := s.LatestWindowStart()
	if err != nil || !latest.Equal(w.Add(10*time.Minute).Truncate(5*time.Minute)) {
		t.Fatalf("latest window = %v (%v)", latest, err)
	}
	ws, err := s.RouteWindowsAt(w)
	if err != nil || len(ws) != 1 {
		t.Fatalf("RouteWindowsAt: %+v %v", ws, err)
	}
	if ws[0].Attempts != 20 || ws[0].OK != 17 || ws[0].P50 != 40 {
		t.Fatalf("window aggregate wrong: %+v", ws[0])
	}
	hist, err := s.RouteHistory("master", 1, 197207, "Tehran", w.Add(-time.Hour))
	if err != nil || len(hist) != 2 {
		t.Fatalf("history windows: %+v %v", hist, err)
	}
}
