package automation

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"clivpn/internal/ai"
	"clivpn/internal/benchmark"
	"clivpn/internal/storage"
)

func TestBuildAIInputIncludesSanitizedPhase4QualityAndPressure(t *testing.T) {
	st, err := storage.Open(filepath.Join(t.TempDir(), "ai-perf.db"))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer st.Close()

	now := time.Now().UTC()
	cpu, mem, fd := 91.5, 84.0, 0.89
	hm := benchmark.NodeHostMetrics{
		CollectedAt:     now,
		Source:          "linux_procfs",
		OS:              "linux/amd64",
		CPUPercent:      &cpu,
		MemoryPercent:   &mem,
		FDUsageRatio:    &fd,
		ConcurrentFlows: 42,
		ConcurrentKnown: true,
	}
	rawHealth, _ := json.Marshal(map[string]any{"host_metrics": hm})
	_ = st.UpsertNode(storage.Node{
		ID: "node-1", Name: "node-1", Online: true,
		LastHeartbeat: now, LastAgentHeartbeat: now, HealthJSON: string(rawHealth),
	})

	_, _ = st.ReconcileInboundTwinsSnapshot("panel-1", true, []storage.InboundDigitalTwinRecord{
		{
			TwinKey:         "p1:node-1:1",
			PanelID:         "panel-1",
			NodeID:          "node-1",
			InboundID:       1,
			OriginalRemark:  "Fast IR 1.2.3.4",
			DisplayName:     "Fast IR 1.2.3.4",
			Enable:          true,
			PresentUpstream: true,
			ListenerPort:    443,
			Protocol:        "vless",
			Transport:       "xhttp",
			Security:        "reality",
			ConfigRevision:  "rev-1",
			ObjectiveClass:  "speed",
		},
	}, now)

	_ = st.RecordServiceProbeSamples([]storage.ServiceProbeSample{{
		ServiceID: "svc-1", NodeID: "node-1", InboundID: 1, RecordName: "edge.dgkkala.ir", DNSZone: "dgkkala.ir",
		SourceID: "panel", ObservedAt: now, ProbeInfraHealthy: true,
		DNSResolvedOK: true, DNSConsistent: true, DNSLatencyMs: 11.2, DNSLatencyMeasured: true,
		TLSHandshakeOK: true, TLSCertValid: true, TLSCertExpiresAt: now.Add(30 * 24 * time.Hour),
	}})

	conns := 7
	_ = st.MergeBuckets([]storage.Bucket{{
		NodeID: "node-1", InboundID: 1, Port: 443, Protocol: "vless", Transport: "xhttp", Security: "reality",
		ASN: 44244, ISP: "Irancell", Province: "Tehran", WindowStart: now.Add(-5 * time.Minute),
		Attempts: 25, OK: 24, EarlyDrops: 1, Samples: []float64{55, 62},
		HandshakeSamples: []float64{30, 34}, SessionDurations: []float64{95},
		PeakConcurrentConns: &conns, DataPkts: 100, RetransPkts: 2, ActiveFlows: 4, GoodputKBps: 2500,
	}})

	in := BuildAIInput(st, time.Hour, "speed")
	if in.ResourcePressure == nil || in.ResourcePressure.OverloadedNodes != 1 || len(in.ResourcePressure.Nodes) != 1 {
		t.Fatalf("expected ResourcePressure with overloaded node-1, got %+v", in.ResourcePressure)
	}
	if in.ResourcePressure.ObservedDemandNote == "" {
		t.Fatalf("expected non-empty ObservedDemandNote separating user demand from max capacity")
	}
	if len(in.InboundQualities) != 1 {
		t.Fatalf("expected 1 sanitized InboundQualityDigest, got %d", len(in.InboundQualities))
	}
	iq := in.InboundQualities[0]
	if strings.Contains(iq.DisplayName, "1.2.3.4") {
		t.Fatalf("expected IP scrubbed by ai.Sanitize in DisplayName, got %q", iq.DisplayName)
	}
	if !iq.ServerOverloaded || iq.DNSLatencyMs == nil || *iq.DNSLatencyMs != 11.2 || !iq.TLSCertValid {
		t.Fatalf("expected overload/DNS/TLS fields populated, got %+v", iq)
	}
	if iq.DeploymentAuthorized {
		t.Fatal("DeploymentAuthorized must always be false")
	}
	if rawJSON, merr := json.Marshal(in); merr != nil {
		t.Fatalf("marshal ai.Input: %v", merr)
	} else {
		_ = ai.Input{}
		if strings.Contains(string(rawJSON), "1.2.3.4") {
			t.Fatalf("raw IP leaked into serialized ai.Input: %s", string(rawJSON))
		}
	}
}
