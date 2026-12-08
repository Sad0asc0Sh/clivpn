package perf

import (
	"encoding/json"
	"fmt"
	"math"
	"path/filepath"
	"testing"
	"time"

	"clivpn/internal/benchmark"
	"clivpn/internal/optimizer"
	"clivpn/internal/storage"
)

func nodeHealthNode(nodeID string, ts time.Time, cpu, steal, mem, fdRatio, netUtil, netMbps *float64, concFlows int) storage.Node {
	hm := benchmark.NodeHostMetrics{
		CollectedAt:     ts,
		Source:          "linux_procfs",
		OS:              "linux/amd64",
		CPUPercent:      cpu,
		CPUStealPercent: steal,
		MemoryPercent:   mem,
		FDUsageRatio:    fdRatio,
		NetUtilPercent:  netUtil,
		NetTotalMbps:    netMbps,
		ConcurrentFlows: concFlows,
		ConcurrentKnown: true,
	}
	raw, _ := json.Marshal(map[string]any{"host_metrics": hm})
	return storage.Node{
		ID:                 nodeID,
		Name:               nodeID,
		Online:             true,
		LastHeartbeat:      ts,
		LastAgentHeartbeat: ts,
		HealthJSON:         string(raw),
	}
}

func makeVerifiedActiveResult(id, agentID, netID, epID, nodeID string, inbID int, rev, ispFam string, asn uint, ts time.Time, dl, ul, p50, p95, p99, jitter float64) storage.BenchmarkResultRecord {
	rec := storage.BenchmarkResultRecord{
		ResultID:             id,
		JobID:                "job-" + id,
		AgentID:              agentID,
		EndpointID:           epID,
		SchemaVersion:        1,
		PayloadSHA256:        "sha-" + id,
		EvidenceSource:       string(benchmark.SourceActiveBenchmark),
		PathClassification:   string(benchmark.PathIndependentlyCorroborated),
		AgentNetworkIdentity: netID,
		NodeID:               nodeID,
		InboundID:            inbID,
		ConfigRevision:       rev,
		Protocol:             "vless",
		Transport:            "xhttp",
		Security:             "reality",
		CoreVersion:          "xray-1.8.24",
		ClientVersion:        "clivpn-agent-v1.10",
		WorkloadID:           "wl-speed-v1",
		WorkloadVersion:      "1",
		ISPFamily:            ispFam,
		ASN:                  asn,
		Region:               "Tehran",
		AccessType:           string(benchmark.AccessFixedBroadband),
		AccessTypeVerified:   true,
		MeasuredAt:           ts,
		ReceivedAt:           ts,
		WindowStart:          ts.Truncate(15 * time.Minute),
		WindowEnd:            ts.Truncate(15 * time.Minute).Add(10 * time.Minute),
		DurationMs:           12000,
		Parallelism:          2,
		Attempts:             15,
		Successes:            15,
		Completed:            15,
		DLGoodputMbps:        dl,
		DLGoodputState:       string(optimizer.MetricMeasured),
		ULGoodputMbps:        ul,
		ULGoodputState:       string(optimizer.MetricMeasured),
		ConnectMs:            p50 * 0.6,
		ConnectState:         string(optimizer.MetricMeasured),
		RTTP50Ms:             p50,
		RTTP50State:          string(optimizer.MetricMeasured),
		RTTP95Ms:             p95,
		RTTP95State:          string(optimizer.MetricMeasured),
		RTTP99Ms:             p99,
		RTTP99State:          string(optimizer.MetricMeasured),
		LoadedRTTMs:          p95 * 1.2,
		LoadedRTTState:       string(optimizer.MetricMeasured),
		JitterMs:             jitter,
		JitterState:          string(optimizer.MetricMeasured),
		PacketLossState:      string(optimizer.MetricUnsupported),
		RetransState:         string(optimizer.MetricUnsupported),
		ValidationStatus:     benchmark.ValidationValid,
	}
	return rec
}

func mustInsertResult(t *testing.T, st *storage.Store, r storage.BenchmarkResultRecord) {
	t.Helper()
	if err := st.CreateBenchmarkJob(storage.BenchmarkJob{
		JobID:      r.JobID,
		AgentID:    r.AgentID,
		EndpointID: r.EndpointID,
		NodeID:     r.NodeID,
		InboundID:  r.InboundID,
		JobKind:    string(benchmark.JobCombinedSpeed),
		WorkloadID: r.WorkloadID,
		State:      "completed",
		ByteBudget: 16 << 20,
		CreatedAt:  r.MeasuredAt,
	}); err != nil {
		t.Fatalf("CreateBenchmarkJob(%s): %v", r.JobID, err)
	}
	if _, conflict, err := st.InsertBenchmarkResult(r, nil); err != nil || conflict {
		t.Fatalf("InsertBenchmarkResult(%s): conflict=%v err=%v", r.ResultID, conflict, err)
	}
}

func TestPhase4ComprehensiveAcceptanceScenarios(t *testing.T) {
	st, err := storage.Open(filepath.Join(t.TempDir(), "perf-phase4.db"))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer st.Close()

	now := time.Date(2026, 4, 2, 15, 0, 0, 0, time.UTC)

	// 1. Register benchmark agents + endpoints: 2 healthy operational, 1 revoked failure, 1 stale agent.
	if err := st.UpsertBenchmarkEndpoint(storage.BenchmarkEndpoint{EndpointID: "ep-speed", BaseURL: "https://speed.example.com", Purpose: "speed", Enabled: true, DailyBudgetMB: 2048}); err != nil {
		t.Fatalf("ep-speed: %v", err)
	}
	if err := st.UpsertBenchmarkEndpoint(storage.BenchmarkEndpoint{EndpointID: "ep-gaming-fra", BaseURL: "https://fra.example.com", Purpose: "gaming", Enabled: true, DailyBudgetMB: 2048}); err != nil {
		t.Fatalf("ep-gaming-fra: %v", err)
	}
	if err := st.UpsertBenchmarkEndpoint(storage.BenchmarkEndpoint{EndpointID: "ep-gaming-uk", BaseURL: "https://uk.example.com", Purpose: "gaming", Enabled: true, DailyBudgetMB: 2048}); err != nil {
		t.Fatalf("ep-gaming-uk: %v", err)
	}
	_ = st.UpsertBenchmarkAgent(storage.BenchmarkAgent{AgentID: "ag-1", Name: "IR-A1", TokenHash: "h1", EnrollmentStatus: "enrolled", ExpectedISP: benchmark.ISPIrancell, ObservedISP: benchmark.ISPIrancell, ObservedASN: 44244, LastHeartbeat: now.Add(-1 * time.Minute)})
	_ = st.UpsertBenchmarkAgent(storage.BenchmarkAgent{AgentID: "ag-2", Name: "IR-A2", TokenHash: "h2", EnrollmentStatus: "enrolled", ExpectedISP: benchmark.ISPIrancell, ObservedISP: benchmark.ISPIrancell, ObservedASN: 44244, LastHeartbeat: now.Add(-2 * time.Minute)})
	_ = st.UpsertBenchmarkAgent(storage.BenchmarkAgent{AgentID: "ag-revoked", Name: "Revoked", TokenHash: "h3", EnrollmentStatus: "revoked", RevokedAt: now.Add(-1 * time.Hour), RevokedReason: "compromised_key"})
	_ = st.UpsertBenchmarkAgent(storage.BenchmarkAgent{AgentID: "ag-stale", Name: "Dead", TokenHash: "h4", EnrollmentStatus: "enrolled", LastHeartbeat: now.Add(-2 * time.Hour)})
	if err := st.CreateBenchmarkJob(storage.BenchmarkJob{
		JobID: "j-fail-1", AgentID: "ag-stale", EndpointID: "ep-speed", NodeID: "eu-distant", InboundID: 1,
		JobKind: string(benchmark.JobCombinedSpeed), WorkloadID: "wl", State: "failed", ByteBudget: 1024, CreatedAt: now.Add(-1 * time.Hour),
	}); err != nil {
		t.Fatalf("CreateBenchmarkJob j-fail-1: %v", err)
	}

	// 2. Register 3 nodes:
	// - "eu-distant": healthy distant server with high capacity headroom (CPU=20%, Mem=30%, FD=0.10, Steal=0%)
	// - "de-near": healthy nearby server (CPU=25%, Mem=35%, FD=0.15, Steal=1%)
	// - "vps-overload": simultaneous resource exhaustion (CPU=93%, Steal=22%, FD=0.92)
	_ = st.UpsertNode(nodeHealthNode("eu-distant", now, floatPtr(20), floatPtr(0.5), floatPtr(30), floatPtr(0.10), floatPtr(15), floatPtr(150), 12))
	_ = st.UpsertNode(nodeHealthNode("de-near", now, floatPtr(25), floatPtr(1.0), floatPtr(35), floatPtr(0.15), nil, floatPtr(200), 8))
	_ = st.UpsertNode(nodeHealthNode("vps-overload", now, floatPtr(93), floatPtr(22), floatPtr(82), floatPtr(0.92), floatPtr(70), floatPtr(700), 95))

	// 3. Reconcile inbound digital twins covering Speed (distant vs near + overloaded) & Gaming & missing/stale telemetry.
	_, err = st.ReconcileInboundTwinsSnapshot("panel-1", true, []storage.InboundDigitalTwinRecord{
		{TwinKey: "p1:eu-distant:1", PanelID: "panel-1", NodeID: "eu-distant", InboundID: 1, OriginalRemark: "EU Fast Node", DisplayName: "EU Fast Node", Enable: true, PresentUpstream: true, ListenerPort: 443, Protocol: "vless", Transport: "xhttp", Security: "reality", PublicHostnames: []string{"fast.dgkkala.ir"}, ConfigRevision: "rev-fast-1", ObjectiveClass: "speed"},
		{TwinKey: "p1:de-near:1", PanelID: "panel-1", NodeID: "de-near", InboundID: 1, OriginalRemark: "DE Asymmetric Node", DisplayName: "DE Asymmetric Node", Enable: true, PresentUpstream: true, ListenerPort: 443, Protocol: "vless", Transport: "ws", Security: "tls", ConfigRevision: "rev-de-1", ObjectiveClass: "speed"},
		{TwinKey: "p1:de-near:2", PanelID: "panel-1", NodeID: "de-near", InboundID: 2, OriginalRemark: "G1 Gaming Route", DisplayName: "G1 Gaming Route", Enable: true, PresentUpstream: true, ListenerPort: 8443, Protocol: "vless", Transport: "tcp", Security: "reality", ConfigRevision: "rev-gam-1", ObjectiveClass: "gaming"},
		{TwinKey: "p1:eu-distant:2", PanelID: "panel-1", NodeID: "eu-distant", InboundID: 2, OriginalRemark: "G2 Gaming Distant", DisplayName: "G2 Gaming Distant", Enable: true, PresentUpstream: true, ListenerPort: 8444, Protocol: "vless", Transport: "tcp", Security: "reality", ConfigRevision: "rev-gam-2", ObjectiveClass: "gaming"},
		{TwinKey: "p1:vps-overload:1", PanelID: "panel-1", NodeID: "vps-overload", InboundID: 1, OriginalRemark: "Overload A", DisplayName: "Overload A", Enable: true, PresentUpstream: true, ListenerPort: 443, Protocol: "vless", Transport: "tcp", Security: "tls", ConfigRevision: "rev-ov-1", ObjectiveClass: "speed"},
		{TwinKey: "p1:vps-overload:2", PanelID: "panel-1", NodeID: "vps-overload", InboundID: 2, OriginalRemark: "G3 Overload B", DisplayName: "G3 Overload B", Enable: true, PresentUpstream: true, ListenerPort: 2053, Protocol: "vless", Transport: "tcp", Security: "tls", ConfigRevision: "rev-ov-2", ObjectiveClass: "gaming"},
		{TwinKey: "p1:eu-distant:99", PanelID: "panel-1", NodeID: "eu-distant", InboundID: 99, OriginalRemark: "Untested Legacy", DisplayName: "Untested Legacy", Enable: true, PresentUpstream: true, ListenerPort: 9000, Protocol: "trojan", Transport: "tcp", Security: "tls", ConfigRevision: "rev-empty", ObjectiveClass: "speed"},
	}, now)
	if err != nil {
		t.Fatalf("reconcile twins: %v", err)
	}

	// 4. Seed active benchmark runs:
	// - eu-distant#1 (Speed): 3 independent windows, 2 independent agents, high RTT (210ms!) + HIGH DL/UL goodput (110 / 95 Mbps) -> NO geographic RTT penalty!
	// - de-near#1 (Speed): low RTT (45ms) + SEVERE asymmetric DL/UL (120 / 2 Mbps) -> lower Speed geometric score than eu-distant#1 despite closer location!
	// - de-near#2 (Gaming, ep-gaming-fra): P95=48ms, P99=55ms, IPDV jitter=2.1ms
	// - eu-distant#2 (Gaming, different ep-gaming-uk): verifies Gaming endpoint comparability separation!
	// - stale active sample on eu-distant#99 (30h old -> excluded as stale!) + flagged/malformed active submission.
	wins := []time.Duration{-3 * time.Hour, -2 * time.Hour, -1 * time.Hour, -30 * time.Minute}
	for i, off := range wins {
		ag := "ag-1"
		nid := "net-ir-1"
		if i%2 == 1 {
			ag = "ag-2"
			nid = "net-ir-2"
		}
		ts := now.Add(off)
		mustInsertResult(t, st, makeVerifiedActiveResult(fmt.Sprintf("eu-spd-%d", i), ag, nid, "ep-speed", "eu-distant", 1, "rev-fast-1", benchmark.ISPIrancell, 44244, ts, 110, 95, 195, 210, 225, 3.0))
		mustInsertResult(t, st, makeVerifiedActiveResult(fmt.Sprintf("de-asym-%d", i), ag, nid, "ep-speed", "de-near", 1, "rev-de-1", benchmark.ISPIrancell, 44244, ts, 120, 2.0, 40, 45, 50, 1.5))
		mustInsertResult(t, st, makeVerifiedActiveResult(fmt.Sprintf("de-gam-%d", i), ag, nid, "ep-gaming-fra", "de-near", 2, "rev-gam-1", benchmark.ISPIrancell, 44244, ts, 45, 40, 42, 48, 55, 2.1))
		mustInsertResult(t, st, makeVerifiedActiveResult(fmt.Sprintf("eu-gam-%d", i), ag, nid, "ep-gaming-uk", "eu-distant", 2, "rev-gam-2", benchmark.ISPIrancell, 44244, ts, 50, 45, 70, 82, 95, 4.0))
		// Also bind active evidence to vps-overload#1 so we verify Simultaneous Server Overload overrides eligibility!
		mustInsertResult(t, st, makeVerifiedActiveResult(fmt.Sprintf("ov-spd-%d", i), ag, nid, "ep-speed", "vps-overload", 1, "rev-ov-1", benchmark.ISPIrancell, 44244, ts, 90, 80, 60, 70, 80, 2.5))
	}
	// Stale & flagged submissions on eu-distant#99.
	staleRec := makeVerifiedActiveResult("stale-99", "ag-1", "net-ir-1", "ep-speed", "eu-distant", 99, "rev-empty", benchmark.ISPIrancell, 44244, now.Add(-48*time.Hour), 50, 50, 40, 45, 50, 1.0)
	mustInsertResult(t, st, staleRec)
	badRec := makeVerifiedActiveResult("flagged-99", "ag-1", "net-ir-1", "ep-speed", "eu-distant", 99, "rev-empty", benchmark.ISPIrancell, 44244, now.Add(-10*time.Minute), 50, 50, 40, 45, 50, 1.0)
	badRec.ValidationStatus = benchmark.ValidationRejected
	mustInsertResult(t, st, badRec)

	// 5. Passive telemetry windows:
	// - Outliers + Misleading average on eu-distant#1 passive DL goodput: 4 normal ~2000 KB/s (16.38 Mbps) + 1 spike 25000 KB/s (204.8 Mbps) -> Mean >> Median!
	// - Stale passive window & Malformed negative goodput window on eu-distant#99
	for i := 0; i < 5; i++ {
		gp := 2000.0
		if i == 4 {
			gp = 25000.0 // outlier spike skewing arithmetic mean!
		}
		conns := 4
		_ = st.MergeBuckets([]storage.Bucket{{
			NodeID: "eu-distant", InboundID: 1, Port: 443, Protocol: "vless", Transport: "xhttp", Security: "reality",
			ASN: 44244, ISP: "Irancell", Province: "Tehran", WindowStart: now.Add(-time.Duration(10+i*5) * time.Minute),
			Attempts: 20, OK: 19, Fail: 1, EarlyDrops: 1, Samples: []float64{190, 195, 200, 205, 210},
			HandshakeSamples: []float64{40, 44, 48}, SessionDurations: []float64{120, 180},
			PeakConcurrentConns: &conns, DataPkts: 200, RetransPkts: 2, ActiveFlows: 5, GoodputKBps: gp,
			UpDataPkts: 100, UpRetransPkts: 0, UpGoodputKBps: 1500.0,
		}})
	}
	// Stale passive (25m ago > 15m fresh window) & malformed row on eu-distant#99.
	_ = st.MergeBuckets([]storage.Bucket{{
		NodeID: "eu-distant", InboundID: 99, Port: 9000, Protocol: "trojan", Transport: "tcp", Security: "tls",
		ASN: 58224, ISP: "TCI", Province: "Tehran", WindowStart: now.Add(-25 * time.Minute),
		Attempts: 10, OK: 5, GoodputKBps: -50.0, // malformed negative goodput
	}})

	// 6. Service DNS/TLS probe samples for fast.dgkkala.ir -> eu-distant#1.
	_ = st.RecordServiceProbeSamples([]storage.ServiceProbeSample{{
		ServiceID: "svc-fast", NodeID: "eu-distant", InboundID: 1, RecordName: "fast.dgkkala.ir", DNSZone: "dgkkala.ir",
		SourceID: "panel-direct-probe", ObservedAt: now.Add(-2 * time.Minute), ProbeInfraHealthy: true,
		DNSResolvedOK: true, DNSConsistent: true, DNSLatencyMs: 8.5, DNSLatencyMeasured: true,
		TLSHandshakeOK: true, TLSCertValid: true, TLSCertExpiresAt: now.Add(60 * 24 * time.Hour),
		TLSHandshakeMs: 28.0, TLSHandshakeMeasured: true, HTTPHealthOK: true, HTTPStatus: 200,
	}})

	// Execute BuildClusterPerformanceReport.
	rep, err := BuildClusterPerformanceReport(st, DefaultOptions(), now)
	if err != nil {
		t.Fatalf("BuildClusterPerformanceReport: %v", err)
	}

	byKey := map[string]InboundQualityReport{}
	for _, r := range rep.InboundReports {
		byKey[fmt.Sprintf("%s#%d", r.NodeID, r.InboundID)] = r
	}

	// Check 1: Metric Envelope Contract on eu-distant#1 + Misleading Average + Outlier + No Geographic RTT Penalty + Unsupported Loss.
	fast := byKey["eu-distant#1"]
	if fast.ActiveOverall == nil {
		t.Fatal("expected active benchmark view on eu-distant#1")
	}
	if fast.ActiveOverall.DLGoodput.Source != string(benchmark.SourceActiveBenchmark) || fast.ActiveOverall.DLGoodput.Unit != "Mbps" ||
		fast.ActiveOverall.DLGoodput.SampleCount == 0 || fast.ActiveOverall.DLGoodput.Timestamp.IsZero() ||
		!fast.ActiveOverall.DLGoodput.Fresh || fast.ActiveOverall.DLGoodput.Scope == "" || fast.ActiveOverall.DLGoodput.State != StateMeasured {
		t.Fatalf("incomplete MetricEnvelope metadata: %+v", fast.ActiveOverall.DLGoodput)
	}
	if fast.ActiveOverall.PacketLossRate.State != StateUnsupported || fast.ActiveOverall.PacketLossRate.Value != nil {
		t.Fatalf("expected unsupported loss rate with nil value, got %+v", fast.ActiveOverall.PacketLossRate)
	}
	if !fast.Objective.Eligible || !fast.Objective.NoGeographicRTTPenalty || fast.Objective.Score == nil {
		t.Fatalf("healthy distant Speed node must stay eligible without geographic RTT penalty: %+v", fast.Objective)
	}
	if fast.ServiceProbe.DNSResolutionMs.State != StateMeasured || *fast.ServiceProbe.DNSResolutionMs.Value != 8.5 {
		t.Fatalf("expected DNS latency 8.5ms correlated, got %+v", fast.ServiceProbe.DNSResolutionMs)
	}
	if fast.PassiveOverall == nil || !fast.PassiveOverall.MisleadingAverageDetected || fast.PassiveOverall.DLGoodput.OutlierCount == 0 {
		t.Fatalf("expected misleading average & outlier flagged on passive DL spike, got %+v", fast.PassiveOverall)
	}
	if math.Abs(*fast.PassiveOverall.DLGoodput.Value-(2000.0*1024*8/1e6)) > 0.2 {
		t.Fatalf("expected median passive DL ~16.38 Mbps immune to spike outlier, got %v", *fast.PassiveOverall.DLGoodput.Value)
	}
	// Passive UL had zero measured retransmissions across 100 packets -> genuine 0.0 measured (NOT missing!).
	if fast.PassiveOverall.ULRetransmissionRate.State != StateMeasured || *fast.PassiveOverall.ULRetransmissionRate.Value != 0 {
		t.Fatalf("expected measured zero UL retransmission on 0/100 pkts, got %+v", fast.PassiveOverall.ULRetransmissionRate)
	}
	if fast.NodeCapacity.NetworkUtilization.State != StateMeasured || fast.NodeCapacity.AvailableCapacity.State != StateMeasured {
		t.Fatalf("expected measured capacity headroom & net util on eu-distant, got %+v", fast.NodeCapacity)
	}

	// Check 2: Speed comparison puts distant balanced 110/95 Mbps ahead of nearby asymmetric 120/2 Mbps!
	rankedSpeed := CompareInboundsForObjective(rep.InboundReports, "speed", benchmark.ISPIrancell, "")
	if len(rankedSpeed) < 2 || rankedSpeed[0].NodeID != "eu-distant" || rankedSpeed[0].InboundID != 1 {
		t.Fatalf("expected balanced eu-distant#1 to rank #1 in Speed over asymmetric de-near#1, got %+v", rankedSpeed)
	}
	deAsym := byKey["de-near#1"]
	if deAsym.ActiveOverall == nil || !deAsym.ActiveOverall.AsymmetricDLUL {
		t.Fatalf("expected asymmetric DL/UL flag on de-near#1, got %+v", deAsym.ActiveOverall)
	}
	if deAsym.NodeCapacity.NetworkUtilization.State != StateUnsupported {
		t.Fatalf("expected unsupported NetworkUtilization when NIC link speed is unknown on de-near, got %+v", deAsym.NodeCapacity.NetworkUtilization)
	}

	// Check 3: Gaming comparison respects TargetEndpointID isolation!
	rankedGaming := CompareInboundsForObjective(rep.InboundReports, "gaming", benchmark.ISPIrancell, "ep-gaming-fra")
	if len(rankedGaming) == 0 || rankedGaming[0].NodeID != "de-near" || rankedGaming[0].InboundID != 2 {
		t.Fatalf("expected de-near#2 first for ep-gaming-fra, got %+v", rankedGaming)
	}
	// eu-distant#2 tested ep-gaming-uk, so when filtering ep-gaming-fra it must NOT appear eligible.
	for _, gr := range rankedGaming {
		if gr.NodeID == "eu-distant" && gr.InboundID == 2 && len(gr.ActiveISPs) > 0 && gr.Objective.Eligible && gr.Objective.ComparableEndpointID == "ep-gaming-fra" {
			t.Fatalf("incomparable gaming endpoint unexpectedly marked comparable")
		}
	}

	// Check 4: Simultaneous Server Overload affects BOTH vps-overload#1 (Speed) and vps-overload#2 (Gaming) AND suppresses eligibility!
	ov1 := byKey["vps-overload#1"]
	ov2 := byKey["vps-overload#2"]
	if !ov1.ServerOverloadDetected || !ov2.ServerOverloadDetected {
		t.Fatalf("expected simultaneous ServerOverloadDetected on both vps-overload inbounds: ov1=%v ov2=%v", ov1.ServerOverloadDetected, ov2.ServerOverloadDetected)
	}
	if ov1.Objective.Eligible {
		t.Fatalf("overloaded production node inbound must not remain eligible, got %+v", ov1.Objective)
	}
	// AvailableCapacity reflects tiny ~7-8% headroom due to 93% CPU / 0.92 FD (NEVER inflated by 700 Mbps demand!).
	if ov1.NodeCapacity.AvailableCapacity.Value == nil || *ov1.NodeCapacity.AvailableCapacity.Value > 0.15 {
		t.Fatalf("expected low available capacity headroom (<15%%) on overloaded node, got %+v", ov1.NodeCapacity.AvailableCapacity)
	}

	// Check 5: Stale, missing & malformed on eu-distant#99.
	empty := byKey["eu-distant#99"]
	if empty.ActiveOverall == nil || empty.ActiveOverall.Fresh || empty.ActiveOverall.EvidenceQuality != "STALE" ||
		empty.ActiveOverall.DLGoodput.State != StateStale || empty.ActiveOverall.DLGoodput.Value != nil ||
		empty.Objective.Eligible || len(empty.Caveats) == 0 {
		t.Fatalf("expected stale/rejected submissions cleanly represented as STALE and ineligible on eu-distant#99: active=%+v obj=%+v caveats=%v", empty.ActiveOverall, empty.Objective, empty.Caveats)
	}
	if empty.PassiveOverall == nil || empty.PassiveOverall.Fresh || empty.PassiveOverall.DLGoodput.State != StateStale || empty.PassiveOverall.DLGoodput.Value != nil {
		t.Fatalf("expected stale passive DL with nil value, got %+v", empty.PassiveOverall)
	}

	// Check 6: Benchmark agent failures surfaced truthfully.
	if rep.AgentHealth.RevokedAgents != 1 || rep.AgentHealth.StaleAgents != 1 || rep.AgentHealth.RecentFailedJobs != 1 || len(rep.AgentHealth.Alerts) == 0 {
		t.Fatalf("expected agent failures surfaced truthfully, got %+v", rep.AgentHealth)
	}
}

func TestPhase4MalformedMetricsAndInvalidHostTelemetry(t *testing.T) {
	now := time.Now().UTC()
	badCPU := 155.0
	badMem := 40.0
	n := nodeHealthNode("corrupt-node", now, &badCPU, nil, &badMem, nil, nil, nil, 0)
	nc := buildNodeCapacityView(n, DefaultOptions(), now)
	if nc.AvailableCapacity.State != StateInvalid || !nc.Overloaded || len(nc.OverloadReasons) == 0 {
		t.Fatalf("expected malformed host metric >100%% marked invalid + protective overload, got %+v", nc)
	}

	// Verify malformed passive counts (OK > Attempts, negative RTT, RetransPkts > DataPkts) produce StateInvalid.
	tw := storage.InboundDigitalTwinRecord{TwinKey: "p:c:1", NodeID: "corrupt-node", InboundID: 1}
	pv := buildPassiveISPView(tw, benchmark.ISPTCI, []storage.PassiveRouteWindow{
		{
			WindowStart:   now.Add(-2 * time.Minute),
			NodeID:        "corrupt-node",
			InboundID:     1,
			Attempts:      10,
			OK:            12, // invalid OK > Attempts
			RTTSamples:    []float64{-5.0, math.NaN()},
			GoodputKBps:   -100,
			UpGoodputKBps: math.Inf(1),
		},
	}, DefaultOptions(), now)
	if pv.SuccessRate.State != StateInvalid || pv.RTTP50.State != StateInvalid || pv.DLGoodput.State != StateInvalid || pv.ULGoodput.State != StateInvalid {
		t.Fatalf("expected StateInvalid across malformed passive metrics, got sr=%s rtt=%s dl=%s ul=%s",
			pv.SuccessRate.State, pv.RTTP50.State, pv.DLGoodput.State, pv.ULGoodput.State)
	}
}
