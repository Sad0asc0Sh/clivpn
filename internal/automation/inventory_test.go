package automation

import (
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"clivpn/internal/ai"
	"clivpn/internal/storage"
	"clivpn/internal/xui"
)

func TestPhase2MultiNodeGraphObjectiveSeparationAndAIRedaction(t *testing.T) {
	st, err := storage.Open(filepath.Join(t.TempDir(), "phase2-auto.db"))
	if err != nil {
		t.Fatalf("storage.Open: %v", err)
	}
	defer st.Close()

	now := time.Date(2026, 12, 8, 14, 0, 0, 0, time.UTC)

	// Seed nodes including two sharing IP 198.51.100.99 (shared server must never guess a unique inbound).
	for _, n := range []storage.Node{
		{ID: "master", Name: "Master", Addr: "198.51.100.10:2053", Online: true},
		{ID: "node-2", Name: "Node 2", Addr: "198.51.100.20:2053", Online: true},
		{ID: "shared-a", Name: "Shared A", Addr: "198.51.100.99:2053", Online: true},
		{ID: "shared-b", Name: "Shared B", Addr: "198.51.100.99:2054", Online: true},
	} {
		if err := st.UpsertNode(n); err != nil {
			t.Fatalf("UpsertNode %s: %v", n.ID, err)
		}
	}

	// Preserve operator protection & freeze + explicit ServiceEndpoint on game1.dgkkala.ir -> node-2/1.
	if err := st.UpsertInboundProtection(storage.InboundProtection{
		ID: "prot-master-1", NodeID: "master", InboundID: 1, Reason: "keep master edge stable", Actor: "ops", CreatedAt: now,
	}); err != nil {
		t.Fatalf("UpsertInboundProtection: %v", err)
	}
	if err := st.UpsertServiceEndpoint(storage.ServiceEndpointRecord{
		ServiceID:          "svc-game1",
		DisplayName:        "Gaming Route 1",
		DNSZone:            "dgkkala.ir",
		RecordName:         "game1.dgkkala.ir",
		RecordType:         "A",
		NodeID:             "node-2",
		InboundID:          1,
		CurrentDestination: "198.51.100.20",
		Frozen:             true,
		OwnershipVerified:  true,
		Authorized:         true,
		UpdatedAt:          now,
	}); err != nil {
		t.Fatalf("UpsertServiceEndpoint: %v", err)
	}
	// Endpoint WITHOUT explicit NodeID/InboundID pointing to shared IP must become ambiguous_association.
	if err := st.UpsertServiceEndpoint(storage.ServiceEndpointRecord{
		ServiceID:          "svc-shared-no-inb",
		DisplayName:        "Shared Binding Missing Inbound",
		DNSZone:            "dgkkala.ir",
		RecordName:         "shared-ep-unpinned.dgkkala.ir",
		RecordType:         "A",
		CurrentDestination: "198.51.100.99",
		OwnershipVerified:  true,
		Authorized:         true,
		UpdatedAt:          now,
	}); err != nil {
		t.Fatalf("UpsertServiceEndpoint shared-no-inb: %v", err)
	}

	// Seed discovered DNS records across dgkkala.ir and dgkkala1.ir (including A+AAAA dual-stack, CNAME, duplicate hostname, shared IP, cert-only, unmatched).
	seedZone := func(zone string, recs []storage.DiscoveredDNSRecord) {
		for i := range recs {
			recs[i].DiscoveredAt = now
			recs[i].LastSeenAt = now
			recs[i].UpdatedAt = now
			recs[i].Provider = "cloudflare"
			recs[i].Zone = zone
			recs[i].InventoryKey = "cloudflare|" + zone + "|" + recs[i].ProviderRecordID
		}
		err := st.SaveZoneDiscoverySnapshot(storage.DNSZoneDiscoveryStatusRecord{
			Provider:          "cloudflare",
			Zone:              zone,
			Status:            storage.DNSZoneDiscoveryOK,
			Complete:          true,
			ProviderAvailable: true,
			TotalRecords:      len(recs),
			LastAttemptAt:     now,
			LastSuccessAt:     now,
		}, recs)
		if err != nil {
			t.Fatalf("SaveZoneDiscoverySnapshot(%s): %v", zone, err)
		}
	}

	seedZone("dgkkala.ir", []storage.DiscoveredDNSRecord{
		{ProviderRecordID: "r-edge1-v4", Name: "edge1.dgkkala.ir", RecordType: "A", RecordClass: "A", Content: "198.51.100.10", OwnershipVerified: true},
		{ProviderRecordID: "r-edge1-v6", Name: "edge1.dgkkala.ir", RecordType: "AAAA", RecordClass: "AAAA", Content: "2001:db8::10", OwnershipVerified: true},
		{ProviderRecordID: "r-cname", Name: "cdn.dgkkala.ir", RecordType: "CNAME", RecordClass: "CNAME", Content: "edge1.dgkkala.ir", OwnershipVerified: true},
		{ProviderRecordID: "r-game1-a", Name: "game1.dgkkala.ir", RecordType: "A", RecordClass: "A", Content: "198.51.100.20", OwnershipVerified: true},
		{ProviderRecordID: "r-multi-dom", Name: "multi-inb.dgkkala.ir", RecordType: "A", RecordClass: "A", Content: "198.51.100.99", OwnershipVerified: true},
		{ProviderRecordID: "r-rr-1", Name: "rr.dgkkala.ir", RecordType: "A", RecordClass: "A", Content: "192.0.2.1"},
		{ProviderRecordID: "r-rr-2", Name: "rr.dgkkala.ir", RecordType: "A", RecordClass: "A", Content: "192.0.2.2"},
		{ProviderRecordID: "r-shared-ip", Name: "sharedip.dgkkala.ir", RecordType: "A", RecordClass: "A", Content: "198.51.100.99"},
		{ProviderRecordID: "r-shared-unpin", Name: "shared-ep-unpinned.dgkkala.ir", RecordType: "A", RecordClass: "A", Content: "198.51.100.99", OwnershipVerified: true},
		{ProviderRecordID: "r-cert-only", Name: "certonly.dgkkala.ir", RecordType: "A", RecordClass: "A", Content: "203.0.113.55"},
	})
	seedZone("dgkkala1.ir", []storage.DiscoveredDNSRecord{
		{ProviderRecordID: "r-edge2-a", Name: "edge2.dgkkala1.ir", RecordType: "A", RecordClass: "A", Content: "198.51.100.10", OwnershipVerified: true},
		{ProviderRecordID: "r-unmatched", Name: "orphan.dgkkala1.ir", RecordType: "A", RecordClass: "A", Content: "203.0.113.99"},
	})

	// Build multi-node digital twins (intentionally includes secret strings inside remark/SNI check via redaction on DisplayName & AI).
	const leakedUUID = "11111111-2222-3333-4444-555555555555"
	const leakedSubURL = "https://sub.dgkkala.ir/sub/tok-secret-sub-999"
	const leakedToken = "tok-secret-cf-8888"

	inMaster1 := BuildInboundDigitalTwin("panel-1", "master", "Master", xui.Inbound{
		ID: 1, Port: 2053, AdvertisedPort: 8443, Listen: "0.0.0.0", Protocol: "vless", Transport: "ws", Security: "tls",
		Remark: "Master Speed https://sub.dgkkala.ir/sub/tok-secret-sub-999", Enable: true,
		PublicHostnames: []string{"edge1.dgkkala.ir", "edge2.dgkkala1.ir"},
		ExternalEndpoints: []xui.ExternalProxyEndpoint{
			{Dest: "edge1.dgkkala.ir", Port: 8443},
			{Dest: "edge2.dgkkala1.ir", Port: 443},
		},
		CertSNI: "certonly.dgkkala.ir", ClientCount: 4, ActiveClientCount: 3, ClientCountKnown: true,
	})
	// Note: Node 2 ALSO uses InboundID=1, classified as Gaming!
	inNode2_1 := BuildInboundDigitalTwin("panel-1", "node-2", "Node 2", xui.Inbound{
		ID: 1, Port: 8444, Listen: "::", Protocol: "vless", Transport: "xhttp", Security: "reality",
		Remark: "G1 Gaming Route " + leakedUUID, Enable: true,
		RealityTarget: "www.google.com:443", PublicHostnames: []string{"game1.dgkkala.ir"},
		ExternalEndpoints: []xui.ExternalProxyEndpoint{{Dest: "game1.dgkkala.ir", Port: 443}},
		CertSNI:           "certonly.dgkkala.ir",
	})
	// Multiple inbounds claiming the same public endpoint multi-inb.dgkkala.ir:443 -> ambiguous.
	inSharedA5 := BuildInboundDigitalTwin("panel-1", "shared-a", "Shared A", xui.Inbound{
		ID: 5, Port: 443, Protocol: "vless", Transport: "tcp", Security: "tls", Remark: "Shared Speed A " + leakedToken, Enable: true,
		PublicHostnames:   []string{"multi-inb.dgkkala.ir"},
		ExternalEndpoints: []xui.ExternalProxyEndpoint{{Dest: "multi-inb.dgkkala.ir", Port: 443}},
	})
	inSharedB5 := BuildInboundDigitalTwin("panel-1", "shared-b", "Shared B", xui.Inbound{
		ID: 5, Port: 443, Protocol: "vless", Transport: "tcp", Security: "tls", Remark: "Shared Speed B", Enable: true,
		PublicHostnames:   []string{"multi-inb.dgkkala.ir"},
		ExternalEndpoints: []xui.ExternalProxyEndpoint{{Dest: "multi-inb.dgkkala.ir", Port: 443}},
	})
	// Unmatched disabled inbound.
	inOrphan := BuildInboundDigitalTwin("panel-1", "master", "Master", xui.Inbound{
		ID: 99, Port: 9999, Protocol: "vmess", Transport: "tcp", Security: "none", Remark: "Orphan Disabled", Enable: false,
	})

	rep, err := SyncMultiNodeXUIInventory(st, "panel-1", []storage.InboundDigitalTwinRecord{
		inMaster1, inNode2_1, inSharedA5, inSharedB5, inOrphan,
	}, true, now)
	if err != nil {
		t.Fatalf("SyncMultiNodeXUIInventory: %v", err)
	}

	if rep.InboundCount != 5 || rep.EnabledCount != 4 || rep.DisabledCount != 1 {
		t.Fatalf("unexpected inbound counts: %+v", rep)
	}
	// Only the explicit G marker is Gaming; unrecognized titles are Unknown, never Speed.
	if rep.SpeedInbounds != 0 || rep.GamingInbounds != 1 || rep.UnknownObjectiveCnt != 4 {
		t.Fatalf("objective split mismatch: speed=%d gaming=%d unknown=%d",
			rep.SpeedInbounds, rep.GamingInbounds, rep.UnknownObjectiveCnt)
	}
	if rep.ProtectedInbounds != 1 || rep.FrozenInbounds != 1 {
		t.Fatalf("operator protection/freeze mismatch: prot=%d frozen=%d", rep.ProtectedInbounds, rep.FrozenInbounds)
	}

	// Verify IPv4 & IPv6 separate edges for edge1.dgkkala.ir, plus CNAME alias edge.
	var sawV4, sawV6, sawCNAME, sawEdge2, sawMultiInbAmb, sawSharedIPUnmatched, sawCertAmb, sawUnpinnedAmb bool
	for _, e := range rep.Edges {
		if e.EdgeKind == "dns_to_endpoint" && e.FQDN == "edge1.dgkkala.ir" && e.IPFamily == "ipv4" && e.VerificationStatus == "verified" {
			sawV4 = true
		}
		if e.EdgeKind == "dns_to_endpoint" && e.FQDN == "edge1.dgkkala.ir" && e.IPFamily == "ipv6" && e.VerificationStatus == "verified" {
			sawV6 = true
		}
		if e.EdgeKind == "dns_to_cname_target" && e.FQDN == "cdn.dgkkala.ir" {
			sawCNAME = true
		}
		if e.EdgeKind == "dns_to_endpoint" && e.FQDN == "edge2.dgkkala1.ir" && e.VerificationStatus == "verified" {
			sawEdge2 = true
		}
		if e.EdgeKind == "endpoint_to_inbound" && e.FQDN == "multi-inb.dgkkala.ir" && e.Ambiguous {
			sawMultiInbAmb = true
		}
		if e.EdgeKind == "unmatched_dns" && e.FQDN == "sharedip.dgkkala.ir" && e.MatchReason == "shared_ip_requires_explicit_inbound_binding" {
			sawSharedIPUnmatched = true
		}
		if e.EdgeKind == "ambiguous_association" && e.FQDN == "certonly.dgkkala.ir" && e.MatchReason == "shared_cert_sni_ambiguous" {
			sawCertAmb = true
		}
		if e.EdgeKind == "ambiguous_association" && e.FQDN == "shared-ep-unpinned.dgkkala.ir" && e.MatchReason == "shared_destination_no_inbound_id" {
			sawUnpinnedAmb = true
		}
	}
	if !sawV4 || !sawV6 || !sawCNAME || !sawEdge2 {
		t.Fatalf("missing multi-domain/dual-stack/CNAME edges: v4=%v v6=%v cname=%v edge2=%v", sawV4, sawV6, sawCNAME, sawEdge2)
	}
	if !sawMultiInbAmb || !sawSharedIPUnmatched || !sawCertAmb || !sawUnpinnedAmb {
		t.Fatalf("missing ambiguity/shared-IP guards: multiInb=%v sharedIP=%v certAmb=%v unpinned=%v",
			sawMultiInbAmb, sawSharedIPUnmatched, sawCertAmb, sawUnpinnedAmb)
	}
	if len(rep.UnmatchedDNSRecords) < 2 || len(rep.UnmatchedInbounds) != 1 || rep.UnmatchedInbounds[0].InboundID != 99 {
		t.Fatalf("unexpected unmatched slices: dns=%d inbounds=%v", len(rep.UnmatchedDNSRecords), rep.UnmatchedInbounds)
	}

	// Verify AI Input exposes sanitized digital twin inventory without UUIDs, tokens, full sub URLs, or IPs.
	aiIn := BuildAIInput(st, time.Hour, "speed")
	if aiIn.Inventory == nil || aiIn.Inventory.InboundCount != 5 || len(aiIn.Inventory.Edges) == 0 {
		t.Fatalf("expected populated AI inventory summary, got %+v", aiIn.Inventory)
	}
	payloadBytes, err := ai.BuildPayload(aiIn)
	if err != nil {
		t.Fatalf("ai.BuildPayload: %v", err)
	}
	payload := string(payloadBytes)
	for _, secret := range []string{leakedUUID, leakedSubURL, leakedToken, "198.51.100.10", "198.51.100.99"} {
		if strings.Contains(payload, secret) {
			t.Fatalf("secret or raw IP %q leaked into AI payload:\n%s", secret, payload)
		}
	}
}

func TestInfraInventoryCountsSeparateStaleAndDuplicateNames(t *testing.T) {
	st, err := storage.Open(filepath.Join(t.TempDir(), "counts.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	now := time.Date(2026, 12, 8, 18, 0, 0, 0, time.UTC)

	// 20 identities, only 14 distinct display names: ids 15..20 repeat 1..6.
	// Among the 15 current: 7 disabled, 3 excluded from subscription, 5 eligible.
	var all []storage.InboundDigitalTwinRecord
	for id := 1; id <= 20; id++ {
		enable := true
		exclude := false
		if id <= 7 {
			enable = false
		} else if id <= 10 {
			exclude = true
		}
		all = append(all, BuildInboundDigitalTwin("panel-counts", "master", "Master", xui.Inbound{
			ID: id, Port: uint16(20000 + id), Protocol: "vless", Transport: "tcp", Security: "tls",
			Remark: fmt.Sprintf("🌐 Edge %d", ((id-1)%14)+1), Enable: enable,
			ExcludeFromSub: exclude, ExcludeFromSubKnown: true,
			ClientCount: 2, ClientCountKnown: true,
		}))
	}
	if _, err := SyncMultiNodeXUIInventory(st, "panel-counts", all, true, now); err != nil {
		t.Fatal(err)
	}
	// Upstream now exposes only 15: the other 5 become tombstones.
	rep, err := SyncMultiNodeXUIInventory(st, "panel-counts", all[:15], true, now.Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if rep.InboundCount != 15 || rep.StaleInbounds != 5 || rep.TotalInboundRecords != 20 {
		t.Fatalf("identity counts = current:%d stale:%d total:%d, want 15/5/20",
			rep.InboundCount, rep.StaleInbounds, rep.TotalInboundRecords)
	}
	if rep.EnabledCount != 8 || rep.DisabledCount != 7 {
		t.Fatalf("enabled/disabled = %d/%d, want 8/7", rep.EnabledCount, rep.DisabledCount)
	}
	if rep.SubEligibleInbounds != 5 || rep.SubExcludedInbounds != 3 || rep.SubEligibilityUnknown != 0 {
		t.Fatalf("subscription split = eligible:%d excluded:%d unknown:%d, want 5/3/0",
			rep.SubEligibleInbounds, rep.SubExcludedInbounds, rep.SubEligibilityUnknown)
	}
	if rep.ClientAttachments != 30 || rep.ClientAttachmentsKnown != 15 {
		t.Fatalf("client attachments = %d in %d inbounds, want 30 in 15", rep.ClientAttachments, rep.ClientAttachmentsKnown)
	}
	if rep.UniqueInboundNames != 14 {
		t.Fatalf("unique display names = %d, want 14", rep.UniqueInboundNames)
	}
	if rep.DuplicateInboundRows != 2 {
		t.Fatalf("duplicate-name rows = %d, want 2", rep.DuplicateInboundRows)
	}
	// 14 is a name count, never an identity count: the current identity count is 15.
	if rep.InboundCount == rep.UniqueInboundNames {
		t.Fatalf("identity count %d must not collapse into the distinct-name count", rep.InboundCount)
	}
	if rep.UnmatchedInboundCnt != 15 || rep.StaleUnmatchedInboundCnt != 5 {
		t.Fatalf("unmatched split = current:%d stale:%d, want 15/5",
			rep.UnmatchedInboundCnt, rep.StaleUnmatchedInboundCnt)
	}
}

func TestSubEligibilityIsUnknownWhenPanelFlagIsAbsent(t *testing.T) {
	tw := BuildInboundDigitalTwin("panel-u", "master", "Master", xui.Inbound{
		ID: 1, Port: 443, Protocol: "vless", Remark: "Unknown flag", Enable: true,
	})
	if tw.SubEligible || tw.SubExclusionReason != storage.SubExclusionUnknown {
		t.Fatalf("absent exclude_from_sub must be explicit unknown, got eligible=%v reason=%q",
			tw.SubEligible, tw.SubExclusionReason)
	}
	disabled := BuildInboundDigitalTwin("panel-u", "master", "Master", xui.Inbound{
		ID: 2, Port: 8443, Protocol: "vless", Remark: "Disabled", Enable: false,
		ExcludeFromSubKnown: false,
	})
	if disabled.SubEligible || disabled.SubExclusionReason != storage.SubExclusionDisabled {
		t.Fatalf("disabled inbound must be reported disabled regardless of exclusion metadata: %+v", disabled)
	}
}
