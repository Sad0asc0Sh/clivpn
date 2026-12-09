package automation

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"clivpn/internal/config"
	"clivpn/internal/dnsmanager"
	"clivpn/internal/storage"
)

func attributionFixture(t *testing.T, panelState *phase3MockPanelState, now *time.Time) (*storage.Store, string, func(*storage.Store) *SyncCoordinator) {
	t.Helper()
	dbPath := filepath.Join(t.TempDir(), "attribution.db")
	st, err := storage.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	pSrv := newPhase3MockPanel(t, panelState)
	t.Cleanup(pSrv.Close)
	mp := dnsmanager.NewMockProvider([]string{"dgkkala.ir"})
	build := func(target *storage.Store) *SyncCoordinator {
		nowFn := func() time.Time { return *now }
		dnsEng := dnsmanager.NewEngine(target, mp, nil, nil, nil, dnsmanager.EngineConfig{
			Enabled: true, ProviderName: "mock", AllowedZones: []string{"dgkkala.ir"},
		}, nowFn)
		cfg := config.Default()
		cfg.Panel.XUIURL = pSrv.URL
		cfg.Panel.APIToken = "tok"
		cfg.Panel.SyncMaxRetries = 0
		cfg.Automation.SyncConcurrency = 2
		cfg.DNSManager.Enabled = true
		cfg.DNSManager.Provider = "mock"
		cfg.DNSManager.AllowedZones = []string{"dgkkala.ir"}
		return NewSyncCoordinator(cfg, target, dnsEng, nil, &stubPhase3Prober{certValid: true}, nowFn)
	}
	return st, dbPath, build
}

func TestNodeAttributionUnresolvedWhenOnlyFleetNodesExist(t *testing.T) {
	now := time.Date(2026, 12, 8, 20, 30, 0, 0, time.UTC)
	panelState := &phase3MockPanelState{
		inbounds: []map[string]any{
			{"id": 1, "port": 443, "listen": "0.0.0.0", "protocol": "vless", "remark": "Fast", "enable": true},
		},
	}
	st, _, build := attributionFixture(t, panelState, &now)
	defer st.Close()
	// A registered fleet node exists even though the panel exposes no node list.
	if err := st.UpsertPanelDiscoveredNode("node-9", "Node Nine", "198.51.100.90", true, now); err != nil {
		t.Fatal(err)
	}
	if _, err := build(st).SyncAll(context.Background(), SyncOptions{Trigger: "startup"}); err != nil {
		t.Fatalf("sync: %v", err)
	}
	twins, _ := st.ListInboundDigitalTwins(storage.InboundTwinFilter{IncludeStale: true})
	if len(twins) != 1 || twins[0].NodeID != storage.NodeUnresolved || twins[0].NodeAttribution != storage.NodeAttributionUnresolved {
		t.Fatalf("master must not be assumed when a fleet node exists: %+v", twins)
	}
}

func TestInboundSnapshotCompletenessFollowsPanelObservation(t *testing.T) {
	now := time.Date(2026, 12, 8, 21, 0, 0, 0, time.UTC)
	panelState := &phase3MockPanelState{
		nodes: []map[string]any{
			{"id": "node-2", "name": "Node Two", "address": "198.51.100.20", "online": true},
		},
		inbounds: []map[string]any{
			{"id": 1, "port": 443, "listen": "0.0.0.0", "protocol": "vless", "remark": "Fast", "enable": true, "nodeId": "node-2"},
		},
	}
	st, _, build := attributionFixture(t, panelState, &now)
	defer st.Close()
	if _, err := build(st).SyncAll(context.Background(), SyncOptions{Trigger: "startup"}); err != nil {
		t.Fatalf("startup sync: %v", err)
	}
	if inbs, _ := st.Inbounds(); len(inbs) != 1 {
		t.Fatalf("expected one inbound, got %+v", inbs)
	}

	// Node goes offline and the inbound disappears from the list: partial observation.
	now = now.Add(5 * time.Minute)
	panelState.mu.Lock()
	panelState.nodes[0]["online"] = false
	panelState.inbounds = nil
	panelState.mu.Unlock()
	if _, err := build(st).SyncAll(context.Background(), SyncOptions{Trigger: "periodic"}); err != nil {
		t.Fatalf("partial sync: %v", err)
	}
	if inbs, _ := st.Inbounds(); len(inbs) != 1 {
		t.Fatalf("partial observation must not retire rows: %+v", inbs)
	}
	if tws, _ := st.ListInboundDigitalTwins(storage.InboundTwinFilter{IncludeStale: true}); len(tws) != 1 || !tws[0].PresentUpstream || tws[0].Stale {
		t.Fatalf("partial observation must not mark twins missing upstream: %+v", tws)
	}

	// Node back online with a complete (empty) list: the claim is retired.
	now = now.Add(5 * time.Minute)
	panelState.mu.Lock()
	panelState.nodes[0]["online"] = true
	panelState.mu.Unlock()
	if _, err := build(st).SyncAll(context.Background(), SyncOptions{Trigger: "periodic"}); err != nil {
		t.Fatalf("complete sync: %v", err)
	}
	if inbs, _ := st.Inbounds(); len(inbs) != 0 {
		t.Fatalf("complete observation must retire absent rows: %+v", inbs)
	}
	if tws, _ := st.ListInboundDigitalTwins(storage.InboundTwinFilter{IncludeStale: true}); len(tws) != 1 || tws[0].PresentUpstream {
		t.Fatalf("a complete observation must mark the removed inbound stale: %+v", tws)
	}
}

func TestOperatorAssociationResolvesNodeWithoutGuessing(t *testing.T) {
	now := time.Date(2026, 12, 8, 20, 50, 0, 0, time.UTC)
	panelState := &phase3MockPanelState{
		nodes: []map[string]any{
			{"id": "node-2", "name": "Node Two", "address": "198.51.100.20", "online": true},
		},
		inbounds: []map[string]any{
			{"id": 1, "port": 443, "listen": "0.0.0.0", "protocol": "vless", "remark": "Fast", "enable": true},
		},
	}
	st, _, build := attributionFixture(t, panelState, &now)
	defer st.Close()
	if _, err := build(st).SyncAll(context.Background(), SyncOptions{Trigger: "startup"}); err != nil {
		t.Fatalf("startup sync: %v", err)
	}
	twins, _ := st.ListInboundDigitalTwins(storage.InboundTwinFilter{IncludeStale: true})
	if len(twins) != 1 || twins[0].NodeAttribution != storage.NodeAttributionUnresolved {
		t.Fatalf("expected unresolved attribution first: %+v", twins)
	}
	twinKey := twins[0].TwinKey
	if _, err := st.UpsertInventoryAssociation(storage.InventoryAssociation{
		DNSRecordKey: "inv-review", TwinKey: twinKey, NodeID: "node-2", ReviewedBy: "admin", Reason: "manual review",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := build(st).SyncAll(context.Background(), SyncOptions{Trigger: "periodic"}); err != nil {
		t.Fatalf("assisted sync: %v", err)
	}
	twins, _ = st.ListInboundDigitalTwins(storage.InboundTwinFilter{IncludeStale: true})
	if len(twins) != 1 || twins[0].NodeID != "node-2" || twins[0].NodeAttributionSource != "operator_association" {
		t.Fatalf("operator association must resolve attribution explicitly: %+v", twins)
	}
	if twins[0].TwinKey != twinKey {
		t.Fatalf("identity must be preserved: %s -> %s", twinKey, twins[0].TwinKey)
	}
}

func TestNodeAttributionNullIsLocalOnlyWhenIdentityIsSingular(t *testing.T) {
	now := time.Date(2026, 12, 8, 20, 45, 0, 0, time.UTC)
	panelState := &phase3MockPanelState{
		inbounds: []map[string]any{
			{"id": 1, "port": 443, "listen": "0.0.0.0", "protocol": "vless", "remark": "Fast", "enable": true, "nodeId": nil},
		},
	}
	st, _, build := attributionFixture(t, panelState, &now)
	defer st.Close()
	if _, err := build(st).SyncAll(context.Background(), SyncOptions{Trigger: "startup"}); err != nil {
		t.Fatalf("sync: %v", err)
	}
	twins, _ := st.ListInboundDigitalTwins(storage.InboundTwinFilter{IncludeStale: true})
	if len(twins) != 1 || twins[0].NodeID != "master" || twins[0].NodeAttributionSource != "panel_metadata_null_single_node" {
		t.Fatalf("null with a single possible identity resolves to the local node: %+v", twins)
	}
}

func TestNodeAttributionMultiNodeUnresolvedReassignmentAndRestart(t *testing.T) {
	now := time.Date(2026, 12, 8, 20, 0, 0, 0, time.UTC)
	panelState := &phase3MockPanelState{
		nodes: []map[string]any{
			{"id": "node-2", "name": "Node Two", "address": "198.51.100.20", "online": true},
			{"id": "node-3", "name": "Node Three", "address": "198.51.100.30", "online": true},
		},
		inbounds: []map[string]any{
			{"id": 1, "port": 443, "listen": "0.0.0.0", "protocol": "vless", "remark": "Fast One", "enable": true, "nodeId": "node-2"},
			{"id": 2, "port": 443, "listen": "0.0.0.0", "protocol": "vless", "remark": "Fast Two", "enable": true, "nodeId": "node-3"},
			{"id": 3, "port": 443, "listen": "0.0.0.0", "protocol": "vless", "remark": "Fast Three", "enable": true},
			{"id": 4, "port": 443, "listen": "0.0.0.0", "protocol": "vless", "remark": "Fast Four", "enable": true, "nodeId": nil},
		},
	}
	st, dbPath, build := attributionFixture(t, panelState, &now)
	if _, err := build(st).SyncAll(context.Background(), SyncOptions{Trigger: "startup"}); err != nil {
		t.Fatalf("startup sync: %v", err)
	}
	twins, _ := st.ListInboundDigitalTwins(storage.InboundTwinFilter{IncludeStale: true})
	byID := map[int]storage.InboundDigitalTwinRecord{}
	for _, tw := range twins {
		byID[tw.InboundID] = tw
	}
	if got := byID[1]; got.NodeID != "node-2" || got.NodeAttribution != storage.NodeAttributionResolved || got.NodeAttributionSource != "panel_metadata_remote" {
		t.Fatalf("inbound 1 attribution: %+v", got)
	}
	if got := byID[2]; got.NodeID != "node-3" || got.NodeAttribution != storage.NodeAttributionResolved {
		t.Fatalf("inbound 2 attribution: %+v", got)
	}
	if got := byID[3]; got.NodeID != storage.NodeUnresolved || got.NodeAttribution != storage.NodeAttributionUnresolved || got.NodeAttributionSource != "panel_metadata_missing" {
		t.Fatalf("missing metadata must be explicitly unresolved: %+v", got)
	}
	if got := byID[4]; got.NodeID != storage.NodeUnresolved || got.NodeAttributionSource != "panel_metadata_null" {
		t.Fatalf("explicit null must stay distinct from missing and unresolved: %+v", got)
	}
	if byID[1].ListenerPort != byID[2].ListenerPort {
		t.Fatal("fixture must exercise the same port on different nodes")
	}
	oldTwinKey, oldIdentity := byID[1].TwinKey, byID[1].IdentityKey
	if oldIdentity == "" {
		t.Fatal("identity key must be persisted")
	}

	// Reassign inbound 1 to node-3: identity and revision history must survive.
	now = now.Add(10 * time.Minute)
	panelState.mu.Lock()
	panelState.inbounds[0]["nodeId"] = "node-3"
	panelState.mu.Unlock()
	if _, err := build(st).SyncAll(context.Background(), SyncOptions{Trigger: "periodic"}); err != nil {
		t.Fatalf("reassignment sync: %v", err)
	}
	twins, _ = st.ListInboundDigitalTwins(storage.InboundTwinFilter{IncludeStale: true})
	var reassigned storage.InboundDigitalTwinRecord
	for _, tw := range twins {
		if tw.InboundID == 1 {
			reassigned = tw
		}
	}
	if reassigned.TwinKey != oldTwinKey || reassigned.IdentityKey != oldIdentity {
		t.Fatalf("node reassignment must preserve stable identity: before=%s/%s after=%s/%s",
			oldTwinKey, oldIdentity, reassigned.TwinKey, reassigned.IdentityKey)
	}
	if reassigned.NodeID != "node-3" {
		t.Fatalf("node attribution was not updated: %+v", reassigned)
	}
	hist, _ := st.ListInboundRevisionHistory(oldTwinKey, 20)
	var sawReassign bool
	for _, h := range hist {
		if h.ChangeKind == "node_reassigned" {
			sawReassign = true
		}
	}
	if !sawReassign {
		t.Fatalf("expected a node_reassigned revision entry, got %+v", hist)
	}

	// Restart: reopen the database and sync again; no duplicate twins.
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	st2, err := storage.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer st2.Close()
	now = now.Add(10 * time.Minute)
	if _, err := build(st2).SyncAll(context.Background(), SyncOptions{Trigger: "startup"}); err != nil {
		t.Fatalf("post-restart sync: %v", err)
	}
	after, _ := st2.ListInboundDigitalTwins(storage.InboundTwinFilter{IncludeStale: true})
	if len(after) != len(twins) {
		t.Fatalf("restart must be idempotent: %d -> %d", len(twins), len(after))
	}
}
