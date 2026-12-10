package automation

import (
	"encoding/json"
	"net"
	"path/filepath"
	"testing"
	"time"

	"clivpn/internal/ai"
	"clivpn/internal/benchmark"
	"clivpn/internal/benchmark/perf"
	"clivpn/internal/collector"
	"clivpn/internal/config"
	"clivpn/internal/geoip"
	"clivpn/internal/learning"
	"clivpn/internal/optimizer"
	"clivpn/internal/storage"
)

func TestPhase11_1_UnifiedEvidenceAndReportingIntegrity(t *testing.T) {
	st, err := storage.Open(filepath.Join(t.TempDir(), "phase11_1.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)

	// Local Panel host with measured capacity & remote node with stale metrics.
	cpu, mem, fd, netUtil, netMbps := 35.0, 42.0, 0.25, 18.0, 180.0
	localHealth, _ := json.Marshal(map[string]any{
		"host_metrics": benchmark.NodeHostMetrics{
			CollectedAt:     now.Add(-time.Minute),
			Source:          "linux_procfs",
			OS:              "linux/amd64",
			CPUPercent:      &cpu,
			MemoryPercent:   &mem,
			FDUsageRatio:    &fd,
			NetUtilPercent:  &netUtil,
			NetTotalMbps:    &netMbps,
			ConcurrentFlows: 14,
			ConcurrentKnown: true,
		},
	})
	if err := st.UpsertNode(storage.Node{
		ID: "master", Name: "Panel Host", Addr: "local", Online: true,
		LastHeartbeat: now.Add(-30 * time.Second), HealthJSON: string(localHealth),
	}); err != nil {
		t.Fatal(err)
	}
	staleCPU := 20.0
	staleHealth, _ := json.Marshal(map[string]any{
		"host_metrics": benchmark.NodeHostMetrics{
			CollectedAt: now.Add(-20 * time.Minute), Source: "linux_procfs", CPUPercent: &staleCPU,
		},
	})
	if err := st.UpsertNode(storage.Node{
		ID: "node-remote", Name: "Remote Node", Addr: "198.51.100.40", Online: true,
		EnrolledAt: now.Add(-24 * time.Hour), AgentVersion: "v1.12.5",
		LastAgentHeartbeat: now.Add(-20 * time.Minute), HealthJSON: string(staleHealth),
	}); err != nil {
		t.Fatal(err)
	}

	// Reconcile two twins:
	// 1. Unresolved twin with objective "unknown" (must NEVER become "speed" or invent ownership).
	// 2. Resolved UDP/QUIC inbound on node-remote with objective "gaming".
	if _, err := st.ReconcileInboundTwinsSnapshot("panel-1", true, []storage.InboundDigitalTwinRecord{
		{
			TwinKey: "panel-1:unresolved:10", IdentityKey: "panel-1|10", PanelID: "panel-1",
			NodeID: storage.NodeUnresolved, InboundID: 10, Enable: true, PresentUpstream: true,
			ListenerPort: 443, Protocol: "vless", Transport: "tcp", Security: "reality",
			ConfigRevision: "rev-unres-1", ObjectiveClass: "unknown",
			NodeAttribution: storage.NodeAttributionUnresolved, NodeAttributionSource: "panel_metadata_missing",
		},
		{
			TwinKey: "panel-1:node-remote:20", IdentityKey: "panel-1|20", PanelID: "panel-1",
			NodeID: "node-remote", InboundID: 20, Enable: true, PresentUpstream: true,
			ListenerPort: 8443, Protocol: "hysteria2", Transport: "quic", Security: "tls",
			ConfigRevision: "rev-udp-1", ObjectiveClass: "gaming",
			NodeAttribution: storage.NodeAttributionResolved, NodeAttributionSource: "panel_metadata_remote",
		},
	}, now); err != nil {
		t.Fatal(err)
	}

	// Feed collector FlowTracker for a pure UDP/QUIC flow + a TCP flow with early disconnects
	// and verify bucket snapshots keep TCP vs UDP and missing goodput distinct.
	ft := collector.NewFlowTracker([]collector.InboundMeta{
		{NodeID: "master", InboundID: 10, Port: 443, Protocol: "vless", Transport: "tcp", Security: "tls", Attribution: "unresolved_attribution"},
		{NodeID: "node-remote", InboundID: 20, Port: 8443, Protocol: "hysteria2", Transport: "quic", Security: "tls", Attribution: "measured_local"},
	}, func(string) geoip.Info {
		return geoip.Info{ASN: 44244, ISP: "MCI", Province: "Tehran", Country: "IR"}
	}, collector.NewProbeDetector("master"))
	t0 := now.Add(-4 * time.Minute)
	_, _ = ft.Flush(t0)
	cIP := net.ParseIP("198.51.100.0")
	sIP := net.ParseIP("203.0.113.0")
	// TCP flow on port 443: SYN -> SYN/ACK -> ACK -> AppData -> RST early drop.
	ft.HandlePacket(&collector.Packet{Time: t0, Src: cIP, Dst: sIP, SrcPort: 50001, DstPort: 443, Proto: collector.ProtoTCP, Flags: collector.SYN})
	ft.HandlePacket(&collector.Packet{Time: t0.Add(20 * time.Millisecond), Src: sIP, Dst: cIP, SrcPort: 443, DstPort: 50001, Proto: collector.ProtoTCP, Flags: collector.SYN | collector.ACK})
	ft.HandlePacket(&collector.Packet{Time: t0.Add(40 * time.Millisecond), Src: cIP, Dst: sIP, SrcPort: 50001, DstPort: 443, Proto: collector.ProtoTCP, Flags: collector.ACK})
	ft.HandlePacket(&collector.Packet{Time: t0.Add(50 * time.Millisecond), Src: sIP, Dst: cIP, SrcPort: 443, DstPort: 50001, Proto: collector.ProtoTCP, TLSContentType: 23, PayloadLen: 120, Seq: 1})
	ft.HandlePacket(&collector.Packet{Time: t0.Add(200 * time.Millisecond), Src: sIP, Dst: cIP, SrcPort: 443, DstPort: 50001, Proto: collector.ProtoTCP, Flags: collector.RST})
	// UDP QUIC flow on port 8443: C->S initial -> S->C reply -> C->S ACK (no TCP pkts!).
	ft.HandlePacket(&collector.Packet{Time: t0, Src: cIP, Dst: sIP, SrcPort: 51001, DstPort: 8443, Proto: collector.ProtoUDP, QUICInitial: true, QUICLongHeader: true, PayloadLen: 1200})
	ft.HandlePacket(&collector.Packet{Time: t0.Add(30 * time.Millisecond), Src: sIP, Dst: cIP, SrcPort: 8443, DstPort: 51001, Proto: collector.ProtoUDP, PayloadLen: 1100})
	ft.HandlePacket(&collector.Packet{Time: t0.Add(60 * time.Millisecond), Src: cIP, Dst: sIP, SrcPort: 51001, DstPort: 8443, Proto: collector.ProtoUDP, PayloadLen: 300})
	snaps, _ := ft.Flush(t0.Add(2 * time.Minute))
	if len(snaps) != 2 {
		t.Fatalf("expected 2 bucket snapshots (TCP + UDP), got %d", len(snaps))
	}

	// Persist multi-window sanitized passive telemetry including zero-baseline transition.
	for i := 0; i < 4; i++ {
		ws := now.Add(time.Duration(-45+i*10) * time.Minute).Truncate(5 * time.Minute)
		okCnt := 0
		if i >= 2 {
			okCnt = 18
		}
		if err := st.MergeBuckets([]storage.Bucket{
			{
				NodeID: "master", InboundID: 10, Port: 443, Protocol: "vless", Transport: "tcp", Security: "reality",
				Attribution: "unresolved_attribution", ASN: 44244, ISP: "MCI", Province: "Tehran", WindowStart: ws,
				Attempts: 20, OK: okCnt, EarlyDrops: 5, Samples: []float64{45, 55},
				DataPkts: 100, RetransPkts: 0, // genuine measured 0 TCP retransmissions
				ActiveFlows: 2,
			},
			{
				NodeID: "node-remote", InboundID: 20, Port: 8443, Protocol: "hysteria2", Transport: "quic", Security: "tls",
				Attribution: "measured_local", ASN: 44244, ISP: "MCI", Province: "Tehran", WindowStart: ws,
				Attempts: 12, OK: 11, EarlyDrops: 1, Samples: []float64{38, 44},
				UDPAttempts: 12, UDPOK: 11, UDPEarlyDrops: 1, QUICInitialPkts: 12,
				// DataPkts=0, GoodputSamples=0 -> missing/unsupported, NEVER 0.0 measured!
			},
		}); err != nil {
			t.Fatal(err)
		}
	}

	// 1. Performance Intelligence verifies:
	// - unresolved twin preserves local collector telemetry WITHOUT inventing node ownership
	// - unknown objective stays "unknown"
	// - passive throughput never claims max speed
	// - missing goodput stays StateMissing, UDP marks TCP retrans StateUnsupported, TCP 0/100 stays StateMeasured
	// - early disconnects factored into objective/caveats
	// - per-node/per-metric freshness distinguishes fresh local panel from stale remote node
	rep, err := perf.BuildClusterPerformanceReport(st, perf.DefaultOptions(), now)
	if err != nil {
		t.Fatal(err)
	}
	byInb := map[int]perf.InboundQualityReport{}
	for _, r := range rep.InboundReports {
		byInb[r.InboundID] = r
	}
	r10 := byInb[10]
	if r10.NodeID != storage.NodeUnresolved || r10.OwnershipVerified || r10.ObservedCollectorNodeID != "master" ||
		r10.ObservationProvenance != storage.ObsProvenanceObservedLocalUnattributed {
		t.Fatalf("unresolved twin must preserve local collector observations without inventing ownership: %+v", r10)
	}
	if r10.ObjectiveClass != "unknown" || r10.Objective.Objective != "unknown" {
		t.Fatalf("unknown objective must remain unknown (never coerced to speed): class=%s obj=%s", r10.ObjectiveClass, r10.Objective.Objective)
	}
	if r10.PassiveOverall == nil || r10.PassiveOverall.MaxSpeedClaimed || r10.PassiveOverall.ThroughputKind != "observed_passive_demand" {
		t.Fatalf("passive throughput must explicitly disclaim max speed: %+v", r10.PassiveOverall)
	}
	if r10.PassiveOverall.DLGoodput.State != perf.StateMissing || r10.PassiveOverall.DLGoodput.Value != nil {
		t.Fatalf("missing passive goodput must stay StateMissing, never 0: %+v", r10.PassiveOverall.DLGoodput)
	}
	if r10.PassiveOverall.DLRetransmissionRate.State != perf.StateMeasured || *r10.PassiveOverall.DLRetransmissionRate.Value != 0 {
		t.Fatalf("genuine 0/100 TCP retrans must remain StateMeasured 0: %+v", r10.PassiveOverall.DLRetransmissionRate)
	}
	if r10.PassiveOverall.EarlyDropRate.State != perf.StateMeasured || *r10.PassiveOverall.EarlyDropRate.Value < 0.20 {
		t.Fatalf("early disconnects must be measured: %+v", r10.PassiveOverall.EarlyDropRate)
	}
	if r10.Objective.Confidence != "passive_degraded_early_disconnects" {
		t.Fatalf("early disconnects must affect reliability assessment: %+v", r10.Objective)
	}

	r20 := byInb[20]
	if r20.PassiveOverall == nil || r20.PassiveOverall.UDPQuality == nil || r20.PassiveOverall.UDPQuality.QUICInitialPkts == 0 {
		t.Fatalf("expected UDP quality telemetry on QUIC inbound: %+v", r20.PassiveOverall)
	}
	if r20.PassiveOverall.DLRetransmissionRate.State != perf.StateUnsupported || r20.PassiveOverall.DLRetransmissionRate.Value != nil {
		t.Fatalf("pure UDP flow must mark TCP retransmission StateUnsupported: %+v", r20.PassiveOverall.DLRetransmissionRate)
	}
	if r20.NodeCapacity.MetricFreshness["cpu_utilization"] != "stale" {
		t.Fatalf("expected per-node stale capacity freshness on node-remote, got %+v", r20.NodeCapacity.MetricFreshness)
	}
	if r10.ObservedCollectorCapacity == nil || r10.ObservedCollectorCapacity.MetricFreshness["cpu_utilization"] != "fresh" {
		t.Fatalf("expected fresh local collector capacity attached without ownership claim, got %+v", r10.ObservedCollectorCapacity)
	}

	// Incomplete / unresolved measurements must NEVER yield verified_best.
	verdict := perf.CompareInboundsForObjectiveWithVerdict(rep.InboundReports, "speed", "MCI", "")
	if verdict.Verdict == "verified_best" {
		t.Fatalf("incomplete/unknown measurements must not produce verified_best: %+v", verdict)
	}

	// 2. AI Input + Decision Memory trends preserve zero-baseline absolute deltas even when decision_memory is empty.
	cfg := config.Default()
	cfg.Panel.NodeID = "master"
	in := BuildAIInputWithPolicyAt(st, cfg, time.Hour, "speed", now)
	if len(in.Routes) != 2 {
		t.Fatalf("expected 2 routes in AI input, got %+v", in.Routes)
	}
	routeByInb := map[int]ai.RouteSummary{}
	for _, rt := range in.Routes {
		routeByInb[rt.InboundID] = rt
	}
	if routeByInb[10].GoodputState != "missing" || routeByInb[10].RetransState != "measured" {
		t.Fatalf("unexpected TCP route metric states: %+v", routeByInb[10])
	}
	if routeByInb[20].RetransState != "unsupported" || !routeByInb[20].UDPOnly {
		t.Fatalf("unexpected UDP route metric states: %+v", routeByInb[20])
	}
	if in.Supervision == nil || in.Supervision.DecisionMemory == nil || len(in.Supervision.DecisionMemory.Trends) == 0 {
		t.Fatalf("expected learning trends exposed to AI even with empty decision_memory: %+v", in.Supervision)
	}
	var sawZeroBaselineSuccess bool
	for _, tr := range in.Supervision.DecisionMemory.Trends {
		if tr.Metric != "success_rate" {
			continue
		}
		if tr.FirstValue == 0 {
			sawZeroBaselineSuccess = true
			if tr.ChangePctDefined {
				t.Fatalf("zero-baseline trend must not claim a defined relative change: %+v", tr)
			}
			if tr.AbsoluteChange <= 0 || tr.AbsoluteThreshold <= 0 {
				t.Fatalf("zero-baseline trend must include absolute change & threshold: %+v", tr)
			}
		} else if !tr.ChangePctDefined {
			t.Fatalf("non-zero-baseline trend must define relative change: %+v", tr)
		}
	}
	if !sawZeroBaselineSuccess {
		t.Fatalf("expected a zero-baseline success_rate trend in %+v", in.Supervision.DecisionMemory.Trends)
	}

	// 3. Internal graph reconciliation drift is distinct from manual operator changes.
	prevEdges := []storage.InfraDependencyEdgeRecord{{EdgeKey: "e1", EdgeKind: "inbound_to_listener", VerificationStatus: "graph_verified"}}
	nextEdges := []storage.InfraDependencyEdgeRecord{{EdgeKey: "e1", EdgeKind: "inbound_to_listener", VerificationStatus: "verified"}}
	drifts := detectGraphDrift("run-1", prevEdges, nextEdges, now)
	if len(drifts) != 1 || drifts[0].ManualChangeSuspected || drifts[0].ChangeOrigin != storage.DriftOriginInternalReconcile {
		t.Fatalf("internal graph reconciliation must never be flagged as manual operator change: %+v", drifts)
	}

	// 4. Learning DetectInfrastructureShift catches >=50% download drops as well as spikes.
	shifts := learning.DetectInfrastructureShift([]learning.Window{
		{Start: now.Add(-20 * time.Minute), End: now.Add(-15 * time.Minute), ISPFamily: "MCI", InboundCount: 1, DownloadMbps: 100},
		{Start: now.Add(-10 * time.Minute), End: now.Add(-5 * time.Minute), ISPFamily: "MCI", InboundCount: 1, DownloadMbps: 40},
	})
	if len(shifts) == 0 || shifts[0].Kind != "download_step" {
		t.Fatalf("expected download drop shift >=50%% to be detected: %+v", shifts)
	}

	// 5. optimizer.PreviewPurposeEvidence preserves Objective=Unknown without coercing to Speed.
	pg := optimizer.PreviewPurposeEvidence("MCL", []optimizer.PurposeEvidence{{
		ID: "unk-1", Title: "Germany", Objective: optimizer.Unknown, ISPCode: "MCL",
		EvidenceSource: "active_benchmark", Verified: true, Fresh: true, Attempts: 40,
		SuccessRate: optimizer.Measured(0.99), DownloadMbps: optimizer.Measured(100), UploadMbps: optimizer.Measured(80),
	}}, optimizer.DefaultPurposeEvidencePolicy())
	if len(pg.Speed) != 0 || len(pg.Unknown) != 1 || pg.Unknown[0].Reason != "objective_unknown" {
		t.Fatalf("unknown objective must stay in Unknown group and never coerce to Speed: %+v", pg)
	}
}
