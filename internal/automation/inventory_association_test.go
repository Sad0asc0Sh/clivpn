package automation

import (
	"path/filepath"
	"testing"
	"time"

	"clivpn/internal/config"
	"clivpn/internal/storage"
)

func TestOperatorReviewedAssociationIsInventoryEvidenceOnly(t *testing.T) {
	st, err := storage.Open(filepath.Join(t.TempDir(), "assoc.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	now := time.Date(2026, 12, 8, 21, 0, 0, 0, time.UTC)

	twin := storage.InboundDigitalTwinRecord{
		TwinKey: "panel-1:node-1:1", IdentityKey: "panel-1|1", PanelID: "panel-1", NodeID: "node-1", InboundID: 1,
		Enable: true, PresentUpstream: true, ListenerPort: 443, Protocol: "vless", Transport: "tcp",
		Security: "reality", ConfigRevision: "rev-1", ObjectiveClass: "speed",
		NodeAttribution: storage.NodeAttributionResolved, NodeAttributionSource: "panel_metadata",
	}
	if _, err := st.ReconcileInboundTwinsSnapshot("panel-1", true, []storage.InboundDigitalTwinRecord{twin}, now); err != nil {
		t.Fatal(err)
	}
	if err := st.SaveZoneDiscoverySnapshot(storage.DNSZoneDiscoveryStatusRecord{
		ZoneKey: "mock|example.com", Provider: "mock", Zone: "example.com", Status: storage.DNSZoneDiscoveryOK,
		Complete: true, ProviderAvailable: true, TotalRecords: 2, ACount: 1, OtherCount: 1, LastSuccessAt: now, UpdatedAt: now,
	}, []storage.DiscoveredDNSRecord{
		{
			InventoryKey: "inv-1", Provider: "mock", Zone: "example.com", ProviderRecordID: "rec-1",
			Name: "edge.example.com", RecordType: "A", RecordClass: "A", Content: "192.0.2.10",
			RevisionHash: "h-1", DiscoveredAt: now, LastSeenAt: now, InventoryState: storage.DNSInventoryUnmatched,
			UpdatedAt: now,
		},
		{
			InventoryKey: "inv-txt", Provider: "mock", Zone: "example.com", ProviderRecordID: "rec-txt",
			Name: "_verification.example.com", RecordType: "TXT", RecordClass: "OTHER", Content: "v=verify",
			RevisionHash: "h-txt", DiscoveredAt: now, LastSeenAt: now, InventoryState: storage.DNSInventoryUnmatched,
			UpdatedAt: now,
		},
	}); err != nil {
		t.Fatal(err)
	}
	ep := storage.ServiceEndpointRecord{
		ServiceID: "svc-1", NodeID: "node-1", InboundID: 1, DNSZone: "example.com",
		RecordName: "edge.example.com", RecordType: "A", CurrentDestination: "192.0.2.10",
		ApprovedBackups: []string{"192.0.2.20"}, CertCompatible: true, CertValidUntil: now.Add(time.Hour),
		OwnershipVerified: true, Authorized: false, UpdatedAt: now,
	}
	if err := st.UpsertServiceEndpoint(ep); err != nil {
		t.Fatal(err)
	}
	assoc, err := st.UpsertInventoryAssociation(storage.InventoryAssociation{
		DNSRecordKey: "inv-1", TwinKey: twin.TwinKey, ServiceID: "svc-1",
		Reason: "operator manually confirmed the mapping", ReviewedBy: "admin",
	})
	if err != nil {
		t.Fatal(err)
	}
	// Idempotent: the same pair updates one row.
	if again, err := st.UpsertInventoryAssociation(storage.InventoryAssociation{
		DNSRecordKey: "inv-1", TwinKey: twin.TwinKey, ServiceID: "svc-1", Reason: "re-reviewed",
	}); err != nil || again.AssociationID != assoc.AssociationID {
		t.Fatalf("association upsert must be idempotent: %+v err=%v", again, err)
	}
	if list, _ := st.ListInventoryAssociations(); len(list) != 1 {
		t.Fatalf("expected one association, got %+v", list)
	}

	edges, err := RebuildDependencyGraph(st, now)
	if err != nil {
		t.Fatal(err)
	}
	var sawOperatorEdge bool
	for _, e := range edges {
		if e.EvidenceSource == "operator_reviewed_association" && e.VerificationStatus == "operator_attested" {
			sawOperatorEdge = true
		}
		if e.EdgeKind == "unmatched_inbound" && e.TwinKey == twin.TwinKey {
			t.Fatalf("an associated inbound must not stay unmatched: %+v", e)
		}
	}
	if !sawOperatorEdge {
		t.Fatalf("expected operator-reviewed graph edges, got %d edges", len(edges))
	}

	// Diagnostics explain the remaining uncertainty (no explicit public endpoint configured).
	rep, err := BuildInfraInventoryReport(st, now)
	if err != nil {
		t.Fatal(err)
	}
	var sawNoPublic bool
	for _, d := range rep.Diagnostics {
		if d.Reason == "no_explicit_public_endpoint" {
			sawNoPublic = true
		}
	}
	if !sawNoPublic {
		t.Fatalf("expected a no_explicit_public_endpoint diagnostic, got %+v", rep.Diagnostics)
	}
	if rep.DiagnosticCounts["non_inbound"] < 1 {
		t.Fatalf("a TXT record must be classified as non-inbound, not a failed VPN mapping: %+v", rep.DiagnosticCounts)
	}
	for _, d := range rep.Diagnostics {
		if d.EntityRef == "_verification.example.com TXT" && d.Classification != "non_inbound" {
			t.Fatalf("TXT record misclassified: %+v", d)
		}
	}

	// The association is not authorization: policy still refuses the unauthorized endpoint.
	inc := storage.ServiceIncidentRecord{
		IncidentID: "inc-1", ServiceID: "svc-1", Category: CatEndpointUnavailable,
		Severity: "critical", Status: "open", LastObservedAt: now,
	}
	plan := BuildRecoveryPlanWithProtection(config.AutomationConfig{Mode: ModeShadow}, config.DNSManagerConfig{
		AllowedZones: []string{"example.com"},
	}, ep, inc, now, false, "")
	if plan.PolicyEligible {
		t.Fatalf("operator association must never grant mutation authorization: %+v", plan)
	}

	if err := st.DeleteInventoryAssociation(assoc.AssociationID); err != nil {
		t.Fatal(err)
	}
	if list, _ := st.ListInventoryAssociations(); len(list) != 0 {
		t.Fatalf("association was not deleted: %+v", list)
	}
}
