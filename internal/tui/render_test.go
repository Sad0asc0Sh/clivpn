package tui

import (
	"strings"
	"testing"
	"time"

	"clivpn/internal/storage"
)

func TestMatrixRendering(t *testing.T) {
	out := Matrix(DemoCells())
	t.Logf("sample `clivpn matrix` output:\n%s", out)
	if strings.Contains(out, "(unknown)") {
		t.Fatalf("matrix must not display (unknown):\n%s", out)
	}
	for _, want := range []string{
		"MCI (همراه اول) — Tehran",
		"Irancell (ایرانسل) — Tehran",
		"TCI (مخابرات)",
		"master/44 (vless+xhttp+reality)",
		"master/1 (vless+tcp+reality)",
		"master/2 (vless+ws+tls)",
		"node-2/3 (trojan+tcp+tls)",
		"Retrans%",
		"Throttle%",
		"Goodput",
		"480 KB/s",
		"24 KB/s",
		"🟢 عالی",
		"🔴 مختل",
		Green, Red,
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("matrix missing %q:\n%s", want, out)
		}
	}
}

func TestMatrixEmpty(t *testing.T) {
	if !strings.Contains(Matrix(nil), "No telemetry yet") {
		t.Fatal("empty matrix message missing")
	}
}

func TestSpeedRankingPicksBestDirectPerISP(t *testing.T) {
	rows := BuildSpeedRows(DemoCells(), DemoInbounds())
	out := SpeedRanking(rows)
	t.Logf("sample `clivpn speed` output:\n%s", out)
	if len(rows) != 3 {
		t.Fatalf("want 3 ISP rows, got %d", len(rows))
	}
	if strings.Contains(out, "(unknown)") {
		t.Fatalf("speed ranking must not contain (unknown):\n%s", out)
	}
	if rows[0].ISP != "MCI (همراه اول)" || rows[0].InboundID != 44 {
		t.Fatalf("MCI best must be master/44: %+v", rows[0])
	}
	// Irancell: healthy master/2 (ws+tls) must beat throttled master/1 (tcp+reality).
	var iranBest SpeedRow
	for _, r := range rows {
		if r.ISP == "Irancell (ایرانسل)" {
			iranBest = r
		}
	}
	if iranBest.InboundID != 2 || iranBest.Security != "tls" {
		t.Fatalf("Irancell best must be master/2 (vless+ws+tls): %+v", iranBest)
	}
	// node-2/3 is not Direct and must be excluded.
	if strings.Contains(out, "trojan") {
		t.Fatal("non-direct inbound must not appear in speed ranking")
	}
}

func TestProbesWatchlist(t *testing.T) {
	out := Probes(DemoProbes(), DemoInbounds())
	t.Logf("sample `clivpn probes` output:\n%s", out)
	for _, want := range []string{
		"master/1 (vless+tcp+reality)", "60", "WARN: rotate Port/SNI/REALITY target",
		"master/2 (vless+ws+tls)", "20", "watch",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("probes missing %q", want)
		}
	}
}

func TestNodesOverview(t *testing.T) {
	now := time.Now()
	out := Nodes(DemoNodes(), now.Unix())
	t.Logf("sample `clivpn nodes` output:\n%s", out)
	if !strings.Contains(out, "online") || !strings.Contains(out, "node-2") || !strings.Contains(out, "14.2") || !strings.Contains(out, "1420") {
		t.Fatal("nodes overview incomplete")
	}
	stale := DemoNodes()
	stale[1].LastHeartbeat = now.Add(-10 * time.Minute)
	out2 := Nodes(stale, now.Unix())
	if !strings.Contains(out2, "offline") {
		t.Fatal("stale heartbeat must show offline")
	}
}

func TestMatrixAndSpeedHideUnknownAndZeroGoodputShowsDash(t *testing.T) {
	cells := append(DemoCells(), storage.Cell{
		ASN: 0, ISP: "unknown", Province: "unknown", NodeID: "node-2", InboundID: 1,
		Protocol: "vless", Transport: "tcp", Security: "reality",
		Attempts: 10, OK: 10, ActiveFlows: 1, GoodputKBps: 0, P50: 40,
	}, storage.Cell{
		ASN: 43754, ISP: "Asiatech (آسیاتک)", Province: "", NodeID: "master", InboundID: 44,
		Protocol: "vless", Transport: "xhttp", Security: "reality",
		Attempts: 10, OK: 10, ActiveFlows: 1, GoodputKBps: 0, P50: 40,
	})
	mat := Matrix(cells)
	if strings.Contains(mat, "unknown") {
		t.Fatalf("Matrix must hide unknown ISP when real ISPs exist:\n%s", mat)
	}
	if strings.Contains(mat, " 0 KB/s ") {
		t.Fatalf("Matrix must display '-' instead of '0 KB/s':\n%s", mat)
	}
	spd := SpeedRanking(BuildSpeedRows(cells, DemoInbounds()))
	if strings.Contains(spd, "unknown") || strings.Contains(spd, " 0 KB/s ") {
		t.Fatalf("SpeedRanking must hide unknown ISP and show '-' for zero goodput:\n%s", spd)
	}
}
