package automation

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"clivpn/internal/ai"
	"clivpn/internal/config"
	"clivpn/internal/dnsmanager"
	"clivpn/internal/storage"
)

// TestPhase9EndToEndDiscoveryAssociationAndRestart covers the cross-subsystem acceptance
// path: empty endpoint registry, populated mock zones on both authorized domains, full
// discovery, record-to-inbound association (including a shared hostname), sanitized AI
// input, and a database restart with an idempotent re-sync.
func TestPhase9EndToEndDiscoveryAssociationAndRestart(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "phase9.db")
	st, err := storage.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 8, 19, 0, 0, 0, time.UTC)
	nowFn := func() time.Time { return now }

	const leakedUUID = "99999999-1111-2222-3333-444444444444"
	const panelToken = "tok-phase9-secret"
	pState := &phase3MockPanelState{
		nodes: []map[string]any{{"id": "master", "name": "Master", "address": "198.51.100.10", "online": true}},
		inbounds: []map[string]any{
			{
				"id": 1, "port": 2053, "listen": "0.0.0.0", "protocol": "vless", "remark": "Edge One", "enable": true,
				"settings": map[string]any{"clients": []map[string]any{{"id": leakedUUID, "enable": true}}},
				"streamSettings": map[string]any{
					"network": "ws", "security": "tls",
					"externalProxy": []map[string]any{{"dest": "edge.dgkkala.ir", "port": 8443}},
					"wsSettings":    map[string]any{"path": "/ws"},
				},
			},
			{
				"id": 2, "port": 8444, "listen": "0.0.0.0", "protocol": "vless", "remark": "Edge Two", "enable": true,
				"streamSettings": map[string]any{
					"network": "tcp", "security": "reality",
					"externalProxy": []map[string]any{{"dest": "edge.dgkkala.ir", "port": 8443}},
				},
			},
			{
				"id": 3, "port": 443, "listen": "0.0.0.0", "protocol": "vless", "remark": "Edge Three", "enable": true,
				"streamSettings": map[string]any{
					"network": "tcp", "security": "tls",
					"externalProxy": []map[string]any{{"dest": "edge2.dgkkala1.ir", "port": 443}},
				},
			},
		},
	}
	pSrv := newPhase3MockPanel(t, pState)
	defer pSrv.Close()

	mp := dnsmanager.NewMockProvider([]string{"dgkkala.ir", "dgkkala1.ir"})
	mp.SeedRecord(dnsmanager.DNSRecord{ID: "r1", Zone: "dgkkala.ir", Name: "edge.dgkkala.ir", Type: "A", Content: "198.51.100.10", TTL: 60, OwnerTag: "clivpn-managed"})
	mp.SeedRecord(dnsmanager.DNSRecord{ID: "r2", Zone: "dgkkala.ir", Name: "unmatched.dgkkala.ir", Type: "A", Content: "198.51.100.99", TTL: 60})
	mp.SeedRecord(dnsmanager.DNSRecord{ID: "r3", Zone: "dgkkala1.ir", Name: "edge2.dgkkala1.ir", Type: "A", Content: "198.51.100.20", TTL: 60, OwnerTag: "clivpn-managed"})

	buildCoordinator := func(st *storage.Store) *SyncCoordinator {
		dnsEng := dnsmanager.NewEngine(st, mp, nil, nil, nil, dnsmanager.EngineConfig{
			Enabled: true, ProviderName: "mock",
			AllowedZones: []string{"dgkkala.ir", "dgkkala1.ir"}, ManagedRecordOwner: "clivpn-managed",
		}, nowFn)
		cfg := config.Default()
		cfg.Panel.XUIURL = pSrv.URL
		cfg.Panel.APIToken = panelToken
		cfg.Panel.SyncMaxRetries = 1
		cfg.Automation.SyncConcurrency = 2
		cfg.DNSManager.Enabled = true
		cfg.DNSManager.Provider = "mock"
		cfg.DNSManager.AllowedZones = []string{"dgkkala.ir", "dgkkala1.ir"}
		return NewSyncCoordinator(cfg, st, dnsEng, nil, &stubPhase3Prober{certValid: true}, nowFn)
	}

	// 1. Empty local registry while both mock DNS zones already contain records.
	if eps, _ := st.ListServiceEndpoints(); len(eps) != 0 {
		t.Fatalf("expected an empty endpoint registry, got %d", len(eps))
	}
	if _, err := buildCoordinator(st).SyncAll(context.Background(), SyncOptions{Trigger: "startup"}); err != nil {
		t.Fatalf("startup SyncAll: %v", err)
	}

	// 2-3. Both zones discovered completely, with record-to-inbound associations.
	zones, err := st.ListZoneDiscoveryStatuses("mock")
	if err != nil {
		t.Fatal(err)
	}
	seenZone := map[string]bool{}
	for _, z := range zones {
		if z.Status == storage.DNSZoneDiscoveryOK && z.Complete {
			seenZone[z.Zone] = true
		}
	}
	if !seenZone["dgkkala.ir"] || !seenZone["dgkkala1.ir"] {
		t.Fatalf("expected complete discovery of both authorized zones, got %+v", zones)
	}
	edges, err := st.ListInfraDependencyEdges(storage.InfraEdgeFilter{})
	if err != nil {
		t.Fatal(err)
	}
	var verifiedEdge2, sharedAmbiguous bool
	for _, e := range edges {
		if e.EdgeKind == "endpoint_to_inbound" && e.FQDN == "edge2.dgkkala1.ir" && e.VerificationStatus == "verified" && e.InboundID == 3 {
			verifiedEdge2 = true
		}
		if e.EdgeKind == "endpoint_to_inbound" && e.FQDN == "edge.dgkkala.ir" && e.Ambiguous {
			sharedAmbiguous = true
		}
	}
	if !verifiedEdge2 || !sharedAmbiguous {
		t.Fatalf("expected unique association and shared-hostname ambiguity, got verifiedEdge2=%v sharedAmbiguous=%v edges=%d",
			verifiedEdge2, sharedAmbiguous, len(edges))
	}
	// Listener and advertised ports must survive normalization distinctly.
	twins, _ := st.ListInboundDigitalTwins(storage.InboundTwinFilter{IncludeStale: true})
	var sawPort bool
	for _, tw := range twins {
		if tw.InboundID == 3 && tw.ListenerPort == 443 && tw.AdvertisedPort == 443 {
			sawPort = true
		}
	}
	if !sawPort {
		t.Fatalf("expected inbound 3 listener/advertised port 443 in %+v", twins)
	}

	// 4. Sanitized AI input: no client UUID, panel token, or raw IP.
	in := BuildAIInput(st, time.Hour, "speed")
	payload, err := ai.BuildPayload(in)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{leakedUUID, panelToken, "198.51.100.10", "198.51.100.99", "198.51.100.20"} {
		if strings.Contains(string(payload), secret) {
			t.Fatalf("AI payload leaked %q", secret)
		}
	}

	// 5. SQLite restart: reopen and re-sync without duplicating twins or edges.
	twinsBefore, _ := st.ListInboundDigitalTwins(storage.InboundTwinFilter{IncludeStale: true})
	edgesBefore := len(edges)
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	st2, err := storage.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer st2.Close()
	if _, err := buildCoordinator(st2).SyncAll(context.Background(), SyncOptions{Trigger: "startup"}); err != nil {
		t.Fatalf("post-restart SyncAll: %v", err)
	}
	twinsAfter, _ := st2.ListInboundDigitalTwins(storage.InboundTwinFilter{IncludeStale: true})
	edgesAfter, _ := st2.ListInfraDependencyEdges(storage.InfraEdgeFilter{})
	if len(twinsAfter) != len(twinsBefore) || len(edgesAfter) != edgesBefore {
		t.Fatalf("restart must be idempotent: twins %d->%d edges %d->%d",
			len(twinsBefore), len(twinsAfter), edgesBefore, len(edgesAfter))
	}
}
