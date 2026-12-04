package analyzer

import (
	"testing"
	"time"

	"clivpn/internal/storage"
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
		{NodeID: "master", InboundID: 1, Direct: true, Tag: "direct-reality", Protocol: "vless", Transport: "tcp", Security: "reality"},
		{NodeID: "master", InboundID: 2, Direct: true, Tag: "direct-ws", Protocol: "vless", Transport: "ws", Security: "tls"},
		{NodeID: "master", InboundID: 44, Direct: true, Tag: "direct-xhttp", Protocol: "vless", Transport: "xhttp", Security: "reality"},
		{NodeID: "node-2", InboundID: 3, Direct: true, Tag: "direct-trojan", Protocol: "trojan", Transport: "tcp", Security: "tls"},
		{NodeID: "node-2", InboundID: 4, Direct: false, Tag: "relay-tunnel", Protocol: "vless", Transport: "tcp", Security: "tls"},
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

func TestQualityScoreProbeAndPhase6Penalties(t *testing.T) {
	clean := QualityScore(90, 2, 0, 0, 40, 40, 0)
	probed := QualityScore(90, 2, 0, 0, 40, 40, 40)
	if clean-probed != 25 {
		t.Fatalf("probe score >= 40 must penalize 25 points: %v vs %v", clean, probed)
	}
	if QualityScore(0, 100, 20, 50, 5000, 6000, 80) != 0 {
		t.Fatal("score must clamp at 0")
	}
	// Unmeasured RTT (0ms) must NOT award a fake 100.0 speed bonus.
	unmeasured := QualityScore(100, 0, 0, 0, 0, 0, 0)
	if unmeasured >= 99.0 || unmeasured != 100-NeutralUnknownRTTPenalty {
		t.Fatalf("0ms unmeasured RTT got %v, want %v (no artificial bonus)", unmeasured, 100-NeutralUnknownRTTPenalty)
	}
	// Check exact symmetric weights:
	// 100 - 2.5*4 (downRetrans) - 3.0*5 (upRetrans) - 1.2*10 (downThrottle) - 1.5*20 (upThrottle) - 2*1 (early) - 0.08*50 (p50) - 0.05*(150-50) (jitter)
	// = 100 - 10 - 15 - 12 - 30 - 2 - 4 - 5 = 22.0.
	got := ScoreRoute(QualityInput{
		SuccessPct: 100, EarlyDropPct: 1,
		RetransPct: 4, UpRetransPct: 5,
		ThrottlePct: 10, UpThrottlePct: 20,
		P50RTT: 50, P95RTT: 150, ProbeScore: 0,
	})
	if got < 21.99 || got > 22.01 {
		t.Fatalf("ScoreRoute = %v, want 22.0", got)
	}
}

func TestClassifyRouteHealthyProbedNotMislabeled(t *testing.T) {
	level, probed := ClassifyRoute(QualityInput{
		SuccessPct: 99, EarlyDropPct: 0,
		RetransPct: 0.4, UpRetransPct: 0.2,
		ThrottlePct: 0, UpThrottlePct: 0,
		P50RTT: 55, P95RTT: 80, ProbeScore: 100,
	})
	if level != StatusExcellent || !probed {
		t.Fatalf("healthy route with probe_score=100 must stay StatusExcellent + probed=true, got level=%v probed=%v", level, probed)
	}
	// Pure upload throttle (download healthy) -> StatusUploadThrottled.
	upLevel, upProbed := ClassifyRoute(QualityInput{
		SuccessPct: 100, RetransPct: 0.5, UpRetransPct: 11.0,
		ThrottlePct: 0, UpThrottlePct: 40, P50RTT: 45, P95RTT: 60,
	})
	if upLevel != StatusUploadThrottled || upProbed {
		t.Fatalf("pure upload throttling got level=%v probed=%v", upLevel, upProbed)
	}
}

func TestUploadThrottledAlertAndRecovery(t *testing.T) {
	a := New(DefaultConfig(), zeroBaseline)
	mk := func(ws time.Time, upRetrans, upThrottled int) []storage.RouteWindow {
		return []storage.RouteWindow{
			{
				NodeID: "master", InboundID: 1, ASN: 58224, ISP: "TCI (مخابرات)", Province: "Tehran",
				Security: "reality", WindowStart: ws, Attempts: 20, OK: 20, EarlyDrops: 0, P50: 48, P95: 90,
				DataPkts: 200, RetransPkts: 1, ActiveFlows: 10, ThrottledFlows: 0, GoodputKBps: 420,
				UpDataPkts: 100, UpRetransPkts: upRetrans, UpThrottledFlows: upThrottled, UpGoodputKBps: 18,
			},
			{
				NodeID: "master", InboundID: 44, ASN: 58224, ISP: "TCI (مخابرات)", Province: "Tehran",
				Security: "reality", WindowStart: ws, Attempts: 20, OK: 20, EarlyDrops: 0, P50: 42, P95: 65,
				DataPkts: 200, RetransPkts: 1, ActiveFlows: 10, ThrottledFlows: 0, GoodputKBps: 480,
				UpDataPkts: 150, UpRetransPkts: 1, UpThrottledFlows: 0, UpGoodputKBps: 260,
			},
		}
	}

	alerts, _ := a.Evaluate(mk(t0, 12, 4), testInbounds(), nil, t0)
	if countKind(alerts, KindUploadThrottled) != 0 {
		t.Fatalf("1 upload-throttled window must not alert: %+v", alerts)
	}
	alerts, _ = a.Evaluate(mk(t0.Add(5*time.Minute), 12, 4), testInbounds(), nil, t0.Add(5*time.Minute))
	if countKind(alerts, KindDPIThrottling) != 0 || countKind(alerts, KindRouteDisrupted) != 0 {
		t.Fatalf("pure upload throttling must emit UPLOAD_THROTTLED only: %+v", alerts)
	}
	if countKind(alerts, KindUploadThrottled) != 1 {
		t.Fatalf("want 1 UPLOAD_THROTTLED alert, got %+v", alerts)
	}
	for _, al := range alerts {
		if al.Kind == KindUploadThrottled {
			if al.UpRetransPct != 12 || al.UpThrottlePct != 40 || al.UpGoodputKBps != 18 {
				t.Fatalf("UPLOAD_THROTTLED metrics wrong: %+v", al)
			}
			if len(al.Alternatives) != 1 || al.Alternatives[0].InboundID != 44 {
				t.Fatalf("UPLOAD_THROTTLED must attach healthy Direct alternative master/44: %+v", al.Alternatives)
			}
		}
	}

	a.Evaluate(mk(t0.Add(10*time.Minute), 1, 0), testInbounds(), nil, t0.Add(10*time.Minute))
	alerts, _ = a.Evaluate(mk(t0.Add(15*time.Minute), 1, 0), testInbounds(), nil, t0.Add(15*time.Minute))
	if countKind(alerts, KindRecovered) != 1 {
		t.Fatalf("want 1 RECOVERED alert after upload throttling clears: %+v", alerts)
	}
}

func TestDPIThrottlingTwoWindowAlertAndRecovery(t *testing.T) {
	a := New(DefaultConfig(), zeroBaseline)
	mk := func(ws time.Time, retrans, throttled int) []storage.RouteWindow {
		return []storage.RouteWindow{
			{
				NodeID: "master", InboundID: 1, ASN: 44244, ISP: "Irancell (ایرانسل)", Province: "Tehran",
				Security: "reality", WindowStart: ws, Attempts: 20, OK: 20, EarlyDrops: 0, P50: 48, P95: 180,
				DataPkts: 100, RetransPkts: retrans, ActiveFlows: 10, ThrottledFlows: throttled, GoodputKBps: 24,
			},
			{
				NodeID: "master", InboundID: 2, ASN: 44244, ISP: "Irancell (ایرانسل)", Province: "Tehran",
				Security: "tls", WindowStart: ws, Attempts: 20, OK: 20, EarlyDrops: 0, P50: 60, P95: 100,
				DataPkts: 50, RetransPkts: 1, ActiveFlows: 5, ThrottledFlows: throttled, GoodputKBps: 35,
			},
			{
				NodeID: "master", InboundID: 44, ASN: 44244, ISP: "Irancell (ایرانسل)", Province: "Tehran",
				Security: "reality", WindowStart: ws, Attempts: 20, OK: 20, EarlyDrops: 0, P50: 42, P95: 70,
				DataPkts: 200, RetransPkts: 1, ActiveFlows: 10, ThrottledFlows: 0, GoodputKBps: 480,
			},
		}
	}

	// Window 1: 100% handshake success, 12% retransmission + 40% throttle -> must wait for 2nd consecutive window.
	alerts, _ := a.Evaluate(mk(t0, 12, 4), testInbounds(), nil, t0)
	if countKind(alerts, KindDPIThrottling) != 0 {
		t.Fatalf("1 throttled window must not alert: %+v", alerts)
	}

	// Window 2: 2nd consecutive throttled window -> DPI_THROTTLING fires even though handshake is 100%!
	alerts, _ = a.Evaluate(mk(t0.Add(5*time.Minute), 12, 4), testInbounds(), nil, t0.Add(5*time.Minute))
	if countKind(alerts, KindRouteDisrupted) != 0 {
		t.Fatalf("100%% handshake success must not emit ROUTE_DISRUPTED: %+v", alerts)
	}
	if countKind(alerts, KindDPIThrottling) != 2 {
		t.Fatalf("want 2 DPI_THROTTLING alerts (master/1 and master/2), got %+v", alerts)
	}
	var m1Alert Alert
	for _, al := range alerts {
		if al.Kind == KindDPIThrottling && al.InboundID == 1 {
			m1Alert = al
		}
	}
	if m1Alert.Success != 100 || m1Alert.RetransPct != 12 || m1Alert.ThrottlePct != 40 || m1Alert.Security != "reality" {
		t.Fatalf("DPI_THROTTLING alert fields wrong: %+v", m1Alert)
	}
	if len(m1Alert.Alternatives) != 1 || m1Alert.Alternatives[0].InboundID != 44 || m1Alert.Alternatives[0].Security != "reality" {
		t.Fatalf("alternatives must include only healthy non-throttled master/44: %+v", m1Alert.Alternatives)
	}

	// Windows 3 & 4 clean -> RECOVERED.
	a.Evaluate(mk(t0.Add(10*time.Minute), 1, 0), testInbounds(), nil, t0.Add(10*time.Minute))
	alerts, _ = a.Evaluate(mk(t0.Add(15*time.Minute), 1, 0), testInbounds(), nil, t0.Add(15*time.Minute))
	if countKind(alerts, KindRecovered) != 2 {
		t.Fatalf("want 2 RECOVERED alerts after throttling clears: %+v", alerts)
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
