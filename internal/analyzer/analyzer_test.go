package analyzer

import (
	"testing"
	"time"

	"xui-insight/internal/storage"
)

var t0 = time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)

func win(node string, ib int, asn uint, prov string, attempts, ok, early int, p50 float64, ws time.Time) storage.RouteWindow {
	return storage.RouteWindow{
		NodeID: node, InboundID: ib, ASN: asn, Province: prov,
		WindowStart: ws, Attempts: attempts, OK: ok, EarlyDrops: early, P50: p50,
	}
}

func testInbounds() []InboundInfo {
	return []InboundInfo{
		{NodeID: "master", InboundID: 1, Direct: true, Tag: "direct-reality"},
		{NodeID: "master", InboundID: 2, Direct: true, Tag: "direct-ws"},
		{NodeID: "node-2", InboundID: 3, Direct: true, Tag: "direct-trojan"},
		{NodeID: "node-2", InboundID: 4, Direct: false, Tag: "relay-tunnel"},
	}
}

func zeroBaseline(RouteKey, time.Time) Baseline { return Baseline{} }

func countKind(alerts []Alert, kind string) int {
	n := 0
	for _, a := range alerts {
		if a.Kind == kind {
			n++
		}
	}
	return n
}

func TestTwoConsecutiveWindowConfirmation(t *testing.T) {
	a := New(DefaultConfig(), zeroBaseline)
	bad := win("master", 1, 197207, "Tehran", 20, 8, 1, 40, t0) // 40% success < 60
	healthy := win("master", 2, 197207, "Tehran", 20, 19, 0, 50, t0)

	alerts, _ := a.Evaluate([]storage.RouteWindow{bad, healthy}, testInbounds(), nil, t0)
	if countKind(alerts, KindRouteDisrupted) != 0 {
		t.Fatalf("1 bad window must NOT alert: %+v", alerts)
	}
	bad2, healthy2 := bad, healthy
	bad2.WindowStart = t0.Add(5 * time.Minute)
	healthy2.WindowStart = t0.Add(5 * time.Minute)
	alerts, _ = a.Evaluate([]storage.RouteWindow{bad2, healthy2}, testInbounds(), nil, t0.Add(5*time.Minute))
	if countKind(alerts, KindRouteDisrupted) != 1 {
		t.Fatalf("2 consecutive bad windows must alert once: %+v", alerts)
	}
	for _, al := range alerts {
		if al.Kind == KindRouteDisrupted {
			if al.NodeID != "master" || al.InboundID != 1 {
				t.Fatalf("wrong route: %+v", al)
			}
			if len(al.Alternatives) == 0 || al.Alternatives[0].InboundID != 2 {
				t.Fatalf("healthy alternative master/2 must be attached: %+v", al.Alternatives)
			}
		}
	}
}

func TestRecoveryAfterTwoGoodWindows(t *testing.T) {
	a := New(DefaultConfig(), zeroBaseline)
	mk := func(ws time.Time, ok int) []storage.RouteWindow {
		return []storage.RouteWindow{win("master", 1, 197207, "Tehran", 20, ok, 0, 40, ws)}
	}
	a.Evaluate(mk(t0, 5), testInbounds(), nil, t0)
	alerts, _ := a.Evaluate(mk(t0.Add(5*time.Minute), 5), testInbounds(), nil, t0.Add(5*time.Minute))
	if countKind(alerts, KindRouteDisrupted) != 1 {
		t.Fatal("setup: expected disruption")
	}
	// One good window: not recovered yet.
	alerts, _ = a.Evaluate(mk(t0.Add(10*time.Minute), 19), testInbounds(), nil, t0.Add(10*time.Minute))
	if countKind(alerts, KindRecovered) != 0 {
		t.Fatal("1 good window must not recover")
	}
	alerts, _ = a.Evaluate(mk(t0.Add(15*time.Minute), 19), testInbounds(), nil, t0.Add(15*time.Minute))
	if countKind(alerts, KindRecovered) != 1 {
		t.Fatalf("2 good windows must recover: %+v", alerts)
	}
}

func TestMinSamplesGate(t *testing.T) {
	a := New(DefaultConfig(), zeroBaseline)
	mk := func(ws time.Time) []storage.RouteWindow {
		return []storage.RouteWindow{win("master", 1, 197207, "Tehran", 5, 0, 2, 40, ws)} // 5 < 10 attempts
	}
	a.Evaluate(mk(t0), testInbounds(), nil, t0)
	alerts, _ := a.Evaluate(mk(t0.Add(5*time.Minute)), testInbounds(), nil, t0.Add(5*time.Minute))
	if len(alerts) != 0 {
		t.Fatalf("below min_samples must never alert: %+v", alerts)
	}
}

func TestMassOutageAcrossTwoNodes(t *testing.T) {
	a := New(DefaultConfig(), zeroBaseline)
	mk := func(ws time.Time) []storage.RouteWindow {
		return []storage.RouteWindow{
			win("master", 1, 197207, "Tehran", 20, 5, 2, 40, ws),
			win("node-2", 3, 197207, "Tehran", 20, 4, 3, 40, ws),
		}
	}
	a.Evaluate(mk(t0), testInbounds(), nil, t0)
	alerts, _ := a.Evaluate(mk(t0.Add(5*time.Minute)), testInbounds(), nil, t0.Add(5*time.Minute))
	if countKind(alerts, KindNetworkOutage) != 1 {
		t.Fatalf("all routes bad across 2 nodes = ONE outage alert: %+v", alerts)
	}
	if countKind(alerts, KindRouteDisrupted) != 0 {
		t.Fatalf("outage must suppress per-route alerts: %+v", alerts)
	}
	for _, al := range alerts {
		if al.Kind == KindNetworkOutage && al.Nodes != 2 {
			t.Fatalf("outage nodes = %d, want 2", al.Nodes)
		}
	}
}

func TestSingleNodeDisruptionIsNotOutage(t *testing.T) {
	a := New(DefaultConfig(), zeroBaseline)
	mk := func(ws time.Time) []storage.RouteWindow {
		return []storage.RouteWindow{
			win("master", 1, 197207, "Tehran", 20, 5, 2, 40, ws),
			win("master", 2, 197207, "Tehran", 20, 19, 0, 50, ws), // healthy
		}
	}
	a.Evaluate(mk(t0), testInbounds(), nil, t0)
	alerts, _ := a.Evaluate(mk(t0.Add(5*time.Minute)), testInbounds(), nil, t0.Add(5*time.Minute))
	if countKind(alerts, KindNetworkOutage) != 0 {
		t.Fatal("single-node partial degradation must not be an outage")
	}
	if countKind(alerts, KindRouteDisrupted) != 1 {
		t.Fatalf("want per-route alert: %+v", alerts)
	}
}

func TestTunnelLinkDownAcrossISPs(t *testing.T) {
	a := New(DefaultConfig(), zeroBaseline)
	mk := func(ws time.Time) []storage.RouteWindow {
		return []storage.RouteWindow{
			win("node-2", 4, 197207, "Tehran", 20, 2, 4, 40, ws),
			win("node-2", 4, 44244, "Tehran", 20, 2, 4, 40, ws),
		}
	}
	a.Evaluate(mk(t0), testInbounds(), nil, t0)
	alerts, _ := a.Evaluate(mk(t0.Add(5*time.Minute)), testInbounds(), nil, t0.Add(5*time.Minute))
	if countKind(alerts, KindTunnelDown) != 1 {
		t.Fatalf("relay failing on all ISPs = ONE tunnel alert: %+v", alerts)
	}
	if countKind(alerts, KindRouteDisrupted) != 0 {
		t.Fatalf("tunnel classification must suppress per-ISP spam: %+v", alerts)
	}
}

func TestBaselineRelativeRTTCheck(t *testing.T) {
	base := func(RouteKey, time.Time) Baseline {
		return Baseline{Success: 95, P50: 40, Early: 1, Slots: 5}
	}
	a := New(DefaultConfig(), base)
	mk := func(ws time.Time) []storage.RouteWindow {
		// success 95% fine, early 0 fine, but p50 150 > 2.5x40 = 100
		return []storage.RouteWindow{win("master", 1, 197207, "Tehran", 20, 19, 0, 150, ws)}
	}
	a.Evaluate(mk(t0), testInbounds(), nil, t0)
	alerts, _ := a.Evaluate(mk(t0.Add(5*time.Minute)), testInbounds(), nil, t0.Add(5*time.Minute))
	if countKind(alerts, KindRouteDisrupted) != 1 {
		t.Fatalf("RTT > 2.5x baseline must alert after confirmation: %+v", alerts)
	}
}

func TestRankingsPublicationAndTTL(t *testing.T) {
	a := New(DefaultConfig(), zeroBaseline)
	windows := []storage.RouteWindow{
		win("master", 1, 197207, "Tehran", 20, 19, 0, 35, t0),
		win("master", 2, 197207, "Tehran", 20, 18, 1, 60, t0),
		win("master", 1, 44244, "Tehran", 20, 19, 0, 35, t0), // only 1 inbound for this ISP
	}
	_, rankings := a.Evaluate(windows, testInbounds(), nil, t0)
	var prov197207, asnFallback, prov44244 int
	for _, r := range rankings {
		if !r.ExpiresAt.Equal(t0.Add(6 * time.Hour)) {
			t.Fatalf("ranking TTL must be 6h: %+v", r)
		}
		switch {
		case r.ASN == 197207 && r.Province == "Tehran":
			prov197207++
		case r.ASN == 197207 && r.Province == "":
			asnFallback++
		case r.ASN == 44244 && r.Province == "Tehran":
			prov44244++
		}
	}
	if prov197207 != 2 {
		t.Fatalf("ISP with 2 inbounds must publish 2 rankings, got %d", prov197207)
	}
	if asnFallback != 2 {
		t.Fatalf("ASN-level fallback rankings expected, got %d", asnFallback)
	}
	if prov44244 != 0 {
		t.Fatalf("ISP observed on <2 inbounds must keep default order, got %d", prov44244)
	}
}

func TestQualityScoreProbePenalty(t *testing.T) {
	clean := QualityScore(90, 2, 40, 0)
	probed := QualityScore(90, 2, 40, 40)
	if clean-probed != 25 {
		t.Fatalf("probe score >= 40 must penalize 25 points: %v vs %v", clean, probed)
	}
	if QualityScore(0, 100, 5000, 80) != 0 {
		t.Fatal("score must clamp at 0")
	}
	if QualityScore(100, 0, 0, 0) != 100 {
		t.Fatal("perfect route must score 100")
	}
}

func TestProbingWarningAlert(t *testing.T) {
	a := New(DefaultConfig(), zeroBaseline)
	windows := []storage.RouteWindow{win("master", 1, 197207, "Tehran", 20, 19, 0, 35, t0)}
	alerts, _ := a.Evaluate(windows, testInbounds(), map[string]int{"master|1": 60}, t0)
	if countKind(alerts, KindProbingWarning) != 1 {
		t.Fatalf("probe score 60 must emit warning: %+v", alerts)
	}
}