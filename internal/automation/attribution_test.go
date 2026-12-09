package automation

import (
	"path/filepath"
	"testing"
	"time"

	"clivpn/internal/ai"
	"clivpn/internal/storage"
)

// TestUnresolvedAttributionIsNotConvertedToOwnership proves the full path from a route
// observation to the AI payload: the route keeps the unresolved label while the local
// collector node remains a measured local fact, and the inbound resource identity comes
// from the unresolved twin, never from the route's node label.
func TestUnresolvedAttributionIsNotConvertedToOwnership(t *testing.T) {
	st, err := storage.Open(filepath.Join(t.TempDir(), "attrib.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	now := time.Now().UTC()
	if _, err := st.ReconcileInboundTwinsSnapshot("panel-1", true, []storage.InboundDigitalTwinRecord{{
		TwinKey: "panel-1:unresolved:1", IdentityKey: "panel-1|1", PanelID: "panel-1",
		NodeID: storage.NodeUnresolved, InboundID: 1, Enable: true, PresentUpstream: true,
		ListenerPort: 443, Protocol: "vless", Transport: "tcp", Security: "reality",
		ConfigRevision: "rev-1", ObjectiveClass: "unknown",
		NodeAttribution: storage.NodeAttributionUnresolved, NodeAttributionSource: "panel_metadata_missing",
	}}, now); err != nil {
		t.Fatal(err)
	}
	if err := st.MergeBuckets([]storage.Bucket{{
		NodeID: "master", InboundID: 1, Port: 443, Protocol: "vless", Transport: "tcp",
		ASN: 44244, ISP: "MCI", Province: "Tehran", WindowStart: now,
		Attempts: 10, OK: 9, Attribution: "unresolved_attribution",
	}}); err != nil {
		t.Fatal(err)
	}
	in := BuildAIInput(st, time.Hour, "speed")
	if len(in.Routes) != 1 || in.Routes[0].Attribution != "unresolved_attribution" {
		t.Fatalf("route attribution lost: %+v", in.Routes)
	}
	if in.Routes[0].NodeID != "master" {
		t.Fatalf("the local collector identity must remain a measured fact: %+v", in.Routes[0])
	}
	if in.Supervision == nil {
		t.Fatal("expected supervision context")
	}
	known := map[string]bool{}
	for _, r := range in.Supervision.Resources {
		known[r.ID] = true
	}
	if !known[ai.InboundResourceID(storage.NodeUnresolved, 1)] {
		t.Fatalf("expected unresolved inbound resource identity, got %+v", in.Supervision.Resources)
	}
	if known[ai.InboundResourceID("master", 1)] {
		t.Fatalf("route node label was converted into inbound ownership: %+v", in.Supervision.Resources)
	}
}
