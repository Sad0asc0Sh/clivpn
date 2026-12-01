package tui

import (
	"strings"
	"testing"
	"time"
)

func TestMatrixRendering(t *testing.T) {
	out := Matrix(DemoCells())
	t.Logf("sample `xui-insight matrix` output:\n%s", out)
	for _, want := range []string{
		"MCI (Tehran)", "Irancell (Tehran)",
		"master/1 (vless+tcp)", "master/2 (vless+ws)", "node-2/3 (trojan+tcp)",
		"92%|35ms|2%",  // green cell
		"55%|120ms|18%", // red cell
		"71%|80ms|6%",  // yellow cell
		Green, Yellow, Red,
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("matrix missing %q", want)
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
	t.Logf("sample `xui-insight speed` output:\n%s", out)
	if len(rows) != 2 {
		t.Fatalf("want 2 ISP rows, got %d", len(rows))
	}
	// MCI: master/1 (92 - 3.5 - 4 = 84.5) beats master/2 (71 - 8 - 12 = 51).
	if rows[0].ISP != "MCI" || rows[0].InboundID != 1 {
		t.Fatalf("MCI best must be master/1: %+v", rows[0])
	}
	// Irancell: master/2 (88 - 6 - 6 = 76) beats master/1 (55 - 12 - 36 = 7).
	if rows[1].ISP != "Irancell" || rows[1].InboundID != 2 {
		t.Fatalf("Irancell best must be master/2: %+v", rows[1])
	}
	// node-2/3 is not Direct and must be excluded.
	if strings.Contains(out, "trojan") {
		t.Fatal("non-direct inbound must not appear in speed ranking")
	}
}

func TestProbesWatchlist(t *testing.T) {
	out := Probes(DemoProbes(), DemoInbounds())
	t.Logf("sample `xui-insight probes` output:\n%s", out)
	for _, want := range []string{
		"master/1 (vless+tcp)", "60", "WARN: rotate Port/SNI/REALITY target",
		"master/2 (vless+ws)", "20", "watch",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("probes missing %q", want)
		}
	}
}

func TestNodesOverview(t *testing.T) {
	now := time.Now()
	out := Nodes(DemoNodes(), now.Unix())
	t.Logf("sample `xui-insight nodes` output:\n%s", out)
	if !strings.Contains(out, "online") || !strings.Contains(out, "node-2") || !strings.Contains(out, "14.2") {
		t.Fatal("nodes overview incomplete")
	}
	stale := DemoNodes()
	stale[1].LastHeartbeat = now.Add(-10 * time.Minute)
	out2 := Nodes(stale, now.Unix())
	if !strings.Contains(out2, "offline") {
		t.Fatal("stale heartbeat must show offline")
	}
}