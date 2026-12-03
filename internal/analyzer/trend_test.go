package analyzer

import (
	"strings"
	"testing"

	"clivpn/internal/storage"
)

func TestSummarizeCellsAnd24hTrends(t *testing.T) {
	baseline := []storage.Cell{
		{
			NodeID: "master", InboundID: 44, ASN: 197207, ISP: "MCI (همراه اول)", Province: "Tehran",
			Attempts: 100, OK: 80, P50: 80, P95: 140,
			DataPkts: 200, RetransPkts: 10, ActiveFlows: 10, ThrottledFlows: 1, GoodputKBps: 200,
			UpDataPkts: 100, UpRetransPkts: 5, UpGoodputKBps: 100,
		},
		{
			NodeID: "1", InboundID: 27, ASN: 197207, ISP: "MCI (همراه اول)", Province: "Tehran",
			Attempts: 100, OK: 98, P50: 50, P95: 70,
			DataPkts: 200, RetransPkts: 1, ActiveFlows: 10, ThrottledFlows: 0, GoodputKBps: 400,
			UpDataPkts: 100, UpRetransPkts: 1, UpGoodputKBps: 200,
		},
	}
	recent := []storage.Cell{
		{
			NodeID: "master", InboundID: 44, ASN: 197207, ISP: "MCI (همراه اول)", Province: "Tehran",
			Attempts: 100, OK: 100, P50: 40, P95: 60,
			DataPkts: 200, RetransPkts: 1, ActiveFlows: 10, ThrottledFlows: 0, GoodputKBps: 480,
			UpDataPkts: 100, UpRetransPkts: 0, UpGoodputKBps: 240,
		},
		{
			NodeID: "1", InboundID: 27, ASN: 197207, ISP: "MCI (همراه اول)", Province: "Tehran",
			Attempts: 100, OK: 65, P50: 150, P95: 250,
			DataPkts: 200, RetransPkts: 15, ActiveFlows: 10, ThrottledFlows: 3, GoodputKBps: 120,
			UpDataPkts: 100, UpRetransPkts: 12, UpThrottledFlows: 3, UpGoodputKBps: 40,
		},
	}

	nodeTrends := ComputeNodeTrends(recent, baseline)
	if !nodeTrends["master"].HasBaseline || nodeTrends["master"].ScorePct <= 10 {
		t.Fatalf("master improved strongly vs 24h baseline, got %+v", nodeTrends["master"])
	}
	if badge := FormatTrendBadge(nodeTrends["master"], "fa"); !strings.HasPrefix(badge, "📈") {
		t.Fatalf("expected upward trend badge, got %q", badge)
	}
	if !nodeTrends["1"].HasBaseline || nodeTrends["1"].ScorePct >= -20 {
		t.Fatalf("node 1 degraded sharply vs 24h baseline, got %+v", nodeTrends["1"])
	}
	if badge := FormatTrendBadge(nodeTrends["1"], "fa"); !strings.HasPrefix(badge, "📉") {
		t.Fatalf("expected downward trend badge, got %q", badge)
	}

	stable := FormatTrendBadge(TrendDelta{HasBaseline: true, ScorePct: 2.1}, "fa")
	if stable != "➖ پایدار" {
		t.Fatalf("stable FA badge = %q", stable)
	}
	if empty := FormatTrendBadge(TrendDelta{HasBaseline: false}, "fa"); empty != "" {
		t.Fatalf("missing baseline must format empty, got %q", empty)
	}
}
