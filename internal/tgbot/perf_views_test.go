package tgbot

import (
	"context"
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"clivpn/internal/benchmark"
	"clivpn/internal/config"
	"clivpn/internal/storage"
)

func TestTelegramPerfQualityAndNodeCapacityViews(t *testing.T) {
	st, err := storage.Open(filepath.Join(t.TempDir(), "tgbot-perf.db"))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer st.Close()

	now := time.Now().UTC()
	cpu, steal, mem, fd := 42.5, 1.2, 51.0, 0.25
	hm := benchmark.NodeHostMetrics{
		CollectedAt:     now,
		Source:          "linux_procfs",
		OS:              "linux/amd64",
		CPUPercent:      &cpu,
		CPUStealPercent: &steal,
		MemoryPercent:   &mem,
		FDUsageRatio:    &fd,
		ConcurrentFlows: 14,
		ConcurrentKnown: true,
	}
	rawHealth, _ := json.Marshal(map[string]any{"host_metrics": hm})
	_ = st.UpsertNode(storage.Node{
		ID: "eu-1", Name: "eu-1", Online: true,
		LastHeartbeat: now, LastAgentHeartbeat: now, HealthJSON: string(rawHealth),
	})

	_, _ = st.ReconcileInboundTwinsSnapshot("panel-1", true, []storage.InboundDigitalTwinRecord{
		{
			TwinKey:         "p1:eu-1:3",
			PanelID:         "panel-1",
			NodeID:          "eu-1",
			InboundID:       3,
			OriginalRemark:  "G1 Gaming <unsafe>&uuid=550e8400-e29b-41d4-a716-446655440000",
			DisplayName:     "G1 Gaming <unsafe>&uuid=550e8400-e29b-41d4-a716-446655440000",
			Enable:          true,
			PresentUpstream: true,
			ListenerPort:    8443,
			Protocol:        "vless",
			Transport:       "tcp",
			Security:        "reality",
			ConfigRevision:  "rev-3",
			ObjectiveClass:  "gaming",
		},
	}, now)

	_ = st.RecordServiceProbeSamples([]storage.ServiceProbeSample{{
		ServiceID: "svc-g1", NodeID: "eu-1", InboundID: 3, RecordName: "g1.dgkkala1.ir", DNSZone: "dgkkala1.ir",
		SourceID: "panel", ObservedAt: now, ProbeInfraHealthy: true,
		DNSResolvedOK: true, DNSConsistent: true, DNSLatencyMs: 7.5, DNSLatencyMeasured: true,
		TLSHandshakeOK: true, TLSCertValid: true, TLSCertExpiresAt: now.Add(45 * 24 * time.Hour),
	}})

	conns := 6
	_ = st.MergeBuckets([]storage.Bucket{{
		NodeID: "eu-1", InboundID: 3, Port: 8443, Protocol: "vless", Transport: "tcp", Security: "reality",
		ASN: 44244, ISP: "Irancell", Province: "Tehran", WindowStart: now.Add(-4 * time.Minute),
		Attempts: 20, OK: 19, Fail: 1, Samples: []float64{38, 41, 44},
		HandshakeSamples: []float64{22, 25}, PeakConcurrentConns: &conns,
		DataPkts: 80, RetransPkts: 1, ActiveFlows: 3, GoodputKBps: 1800,
	}})

	for _, lang := range []string{"fa", "en"} {
		cfg := config.Default()
		bot, err := New(Config{
			Token: "TG_PHASE4_TEST_SECRET", Language: lang, Version: "v1.10.0",
			AdminChatIDs: []int64{42},
		}, Dependencies{
			Store:  st,
			Config: cfg,
		})
		if err != nil {
			t.Fatalf("[%s] New bot error: %v", lang, err)
		}

		listText, listKB, err := bot.perfListViewPage(context.Background(), 0)
		if err != nil {
			t.Fatalf("[%s] perfListViewPage error: %v", lang, err)
		}
		if len(listText) >= 4096 || strings.Contains(listText, "550e8400") || !strings.Contains(listText, "&lt;unsafe&gt;") {
			t.Fatalf("[%s] unsafe or secret text in perf list: %s", lang, listText)
		}
		if listKB == nil || len(listKB.InlineKeyboard) == 0 {
			t.Fatalf("[%s] expected keyboard in perfListViewPage", lang)
		}

		ref := shortInfraRef("p1:eu-1:3")
		detText, detKB, err := bot.perfDetailByRefView(context.Background(), ref, 0)
		if err != nil {
			t.Fatalf("[%s] perfDetailByRefView error: %v", lang, err)
		}
		if !strings.Contains(detText, "eu-1#3") || !strings.Contains(detText, "DNS Latency") {
			t.Fatalf("[%s] missing expected inbound/DNS lines in detail view: %s", lang, detText)
		}
		if len(detText) >= 4096 || strings.Contains(detText, "550e8400") || detKB == nil {
			t.Fatalf("[%s] invalid perf detail output", lang)
		}

		// Verify perf:inb direct route as well.
		inbText, _, err := bot.perfInboundDetailView(context.Background(), "eu-1", 3, 0)
		if err != nil || !strings.Contains(inbText, "Irancell") {
			t.Fatalf("[%s] perfInboundDetailView unexpected: err=%v text=%s", lang, err, inbText)
		}

		nodesText, nodesKB, err := bot.perfNodesView(context.Background())
		if err != nil || !strings.Contains(nodesText, "eu-1") || nodesKB == nil {
			t.Fatalf("[%s] perfNodesView unexpected: err=%v text=%s", lang, err, nodesText)
		}

		// Verify perf: callback buttons appear on ux:quality & bench:menu.
		_, qualKB, err := bot.uxQualityView(context.Background())
		if err != nil || qualKB == nil {
			t.Fatalf("[%s] uxQualityView failed: %v", lang, err)
		}
		kbJSON, _ := json.Marshal(qualKB)
		if !strings.Contains(string(kbJSON), fmt.Sprintf("%q", "perf:list:0")) {
			t.Fatalf("[%s] uxQualityView missing perf:list:0 button: %s", lang, string(kbJSON))
		}
		_, benchKB, err := bot.benchMenuView(context.Background())
		if err != nil || benchKB == nil {
			t.Fatalf("[%s] benchMenuView failed: %v", lang, err)
		}
		bkbJSON, _ := json.Marshal(benchKB)
		if !strings.Contains(string(bkbJSON), `"perf:list:0"`) {
			t.Fatalf("[%s] benchMenuView missing perf:list:0 button: %s", lang, string(bkbJSON))
		}
	}
}
