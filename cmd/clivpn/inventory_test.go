package main

import (
	"bytes"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"clivpn/internal/automation"
	"clivpn/internal/storage"
	"clivpn/internal/xui"
)

func TestPhase2CLIInventoryCommands(t *testing.T) {
	tmp := t.TempDir()
	dbPath := filepath.Join(tmp, "phase2-cli.db")
	const tokEnv = "CLIVPN_PHASE2_CF_TEST_TOKEN"
	t.Setenv(tokEnv, "cf-phase2-secret-tok")

	cfMock := newCLICFMock(t, "cf-phase2-secret-tok")
	defer cfMock.srv.Close()
	cfgPath := writeCLIDNSTestConfig(t, tmp, dbPath, cfMock.srv.URL, tokEnv, []string{"dgkkala.ir", "dgkkala1.ir"})

	// 1. Before any sync or discovery, inventory status reports clearly that nothing persisted yet.
	var out bytes.Buffer
	if err := runInventoryCLI(&out, []string{"status", "--config", cfgPath, "--json"}); err != nil {
		t.Fatalf("inventory status empty: %v", err)
	}
	var emptySt map[string]any
	if err := json.Unmarshal(out.Bytes(), &emptySt); err != nil {
		t.Fatalf("decode empty status json: %v", err)
	}
	if emptySt["discovery_executed"] != false || emptySt["twin_sync_executed"] != false {
		t.Fatalf("expected discovery_executed=false, twin_sync_executed=false before sync, got %v", emptySt)
	}

	// Seed DNS + multi-node twins directly into the configured SQLite DB (read-only CLI never triggers writes).
	_, st, err := loadAIOConfigAndStore(cfgPath)
	if err != nil {
		t.Fatalf("loadAIOConfigAndStore: %v", err)
	}
	now := time.Date(2026, 12, 8, 16, 0, 0, 0, time.UTC)
	_ = st.UpsertNode(storage.Node{ID: "master", Name: "Master", Addr: "198.51.100.10:2053", Online: true})
	_ = st.UpsertNode(storage.Node{ID: "node-2", Name: "Node-2", Addr: "198.51.100.20:2053", Online: true})
	_ = st.SaveZoneDiscoverySnapshot(storage.DNSZoneDiscoveryStatusRecord{
		Provider: "cloudflare", Zone: "dgkkala.ir", Status: storage.DNSZoneDiscoveryOK, Complete: true, ProviderAvailable: true,
		TotalRecords: 3, LastAttemptAt: now, LastSuccessAt: now,
	}, []storage.DiscoveredDNSRecord{
		{InventoryKey: "cloudflare|dgkkala.ir|r1", Provider: "cloudflare", Zone: "dgkkala.ir", ProviderRecordID: "r1", Name: "edge.dgkkala.ir", RecordType: "A", RecordClass: "A", Content: "198.51.100.10", OwnershipVerified: true, DiscoveredAt: now, LastSeenAt: now, UpdatedAt: now},
		{InventoryKey: "cloudflare|dgkkala.ir|r2", Provider: "cloudflare", Zone: "dgkkala.ir", ProviderRecordID: "r2", Name: "edge.dgkkala.ir", RecordType: "AAAA", RecordClass: "AAAA", Content: "2001:db8::10", OwnershipVerified: true, DiscoveredAt: now, LastSeenAt: now, UpdatedAt: now},
		{InventoryKey: "cloudflare|dgkkala.ir|r3", Provider: "cloudflare", Zone: "dgkkala.ir", ProviderRecordID: "r3", Name: "unmatched.dgkkala.ir", RecordType: "A", RecordClass: "A", Content: "198.51.100.99", DiscoveredAt: now, LastSeenAt: now, UpdatedAt: now},
	})
	_ = st.UpsertInboundProtection(storage.InboundProtection{
		ID: "prot-cli-1", NodeID: "master", InboundID: 1, Reason: "keep stable", Actor: "ops", CreatedAt: now,
	})

	tw1 := automation.BuildInboundDigitalTwin("panel-cli", "master", "Master", xui.Inbound{
		ID: 1, Port: 2053, AdvertisedPort: 443, Protocol: "vless", Transport: "ws", Security: "tls",
		Remark: "Speed Edge", Enable: true, PublicHostnames: []string{"edge.dgkkala.ir"},
		ExternalEndpoints: []xui.ExternalProxyEndpoint{{Dest: "edge.dgkkala.ir", Port: 443}},
		CertSNI:           "cert.dgkkala.ir",
	})
	tw2 := automation.BuildInboundDigitalTwin("panel-cli", "node-2", "Node-2", xui.Inbound{
		ID: 1, Port: 8443, Protocol: "vless", Transport: "tcp", Security: "reality",
		Remark: "DE G1", Enable: true, RealityTarget: "www.google.com:443",
	})
	if _, err := automation.SyncMultiNodeXUIInventory(st, "panel-cli", []storage.InboundDigitalTwinRecord{tw1, tw2}, true, now); err != nil {
		t.Fatalf("SyncMultiNodeXUIInventory: %v", err)
	}
	_ = st.Close()

	// 2. status text + inbounds text
	out.Reset()
	if err := runInventoryCLI(&out, []string{"status", "--config", cfgPath}); err != nil {
		t.Fatalf("inventory status: %v", err)
	}
	if !strings.Contains(out.String(), "Inbound Twins:        current=2 total=2") || !strings.Contains(out.String(), "speed=0 gaming=1 unknown=1") ||
		!strings.Contains(out.String(), "Graph Association:") || !strings.Contains(out.String(), "Registry Reconciliation:") {
		t.Fatalf("unexpected inventory status text:\n%s", out.String())
	}

	out.Reset()
	if err := runInventoryCLI(&out, []string{"inbounds", "--config", cfgPath, "--objective", "gaming"}); err != nil {
		t.Fatalf("inventory inbounds --objective gaming: %v", err)
	}
	if !strings.Contains(out.String(), "node-2") || strings.Contains(out.String(), "Speed Edge") {
		t.Fatalf("objective filter output mismatch:\n%s", out.String())
	}

	// 3. inbound --node NODE --id ID & ambiguity guard when omitting --node for repeated id=1
	out.Reset()
	if err := runInventoryCLI(&out, []string{"inbound", "--config", cfgPath, "--id", "1"}); err == nil {
		t.Fatal("expected missing --node with repeated id=1 to return clear disambiguation error")
	}
	out.Reset()
	if err := runInventoryCLI(&out, []string{"inbound", "--config", cfgPath, "--node", "master", "--id", "1"}); err != nil {
		t.Fatalf("inventory inbound --node master --id 1: %v", err)
	}
	if !strings.Contains(out.String(), "edge.dgkkala.ir") || !strings.Contains(out.String(), "advertised_port=443") || !strings.Contains(out.String(), "protected=true") {
		t.Fatalf("unexpected inbound detail output:\n%s", out.String())
	}

	// 4. graph --json
	out.Reset()
	if err := runInventoryCLI(&out, []string{"graph", "--config", cfgPath, "--json"}); err != nil {
		t.Fatalf("inventory graph --json: %v", err)
	}
	var graphOut struct {
		EdgeCount         int                                 `json:"edge_count"`
		UnmatchedDNSCount int                                 `json:"unmatched_dns_count"`
		Edges             []storage.InfraDependencyEdgeRecord `json:"edges"`
	}
	if err := json.Unmarshal(out.Bytes(), &graphOut); err != nil {
		t.Fatalf("decode graph json: %v\n%s", err, out.String())
	}
	if graphOut.EdgeCount == 0 || graphOut.UnmatchedDNSCount != 1 {
		t.Fatalf("unexpected graph counts: %+v", graphOut)
	}

	// 5. unmatched
	out.Reset()
	if err := runInventoryCLI(&out, []string{"unmatched", "--config", cfgPath}); err != nil {
		t.Fatalf("inventory unmatched: %v", err)
	}
	if !strings.Contains(out.String(), "unmatched.dgkkala.ir") || !strings.Contains(out.String(), "DE G1") {
		t.Fatalf("unexpected unmatched output:\n%s", out.String())
	}

	// 6. inventory sync --scope dns & inventory drift --json (zero upstream DNS writes)
	cfMock.zoneIDs["dgkkala.ir"] = "zid-dgk1"
	cfMock.zoneIDs["dgkkala1.ir"] = "zid-dgk2"
	cfMock.zones["dgkkala.ir"] = []map[string]any{
		{"id": "r1", "zone_id": "zid-dgk1", "zone_name": "dgkkala.ir", "name": "edge.dgkkala.ir", "type": "A", "content": "198.51.100.77", "ttl": 300, "proxied": true, "comment": "clivpn-owner=clivpn-managed"},
		{"id": "r2", "zone_id": "zid-dgk1", "zone_name": "dgkkala.ir", "name": "edge.dgkkala.ir", "type": "AAAA", "content": "2001:db8::10", "ttl": 60, "proxied": false, "comment": "clivpn-owner=clivpn-managed"},
	}
	cfMock.zones["dgkkala1.ir"] = []map[string]any{}

	out.Reset()
	if err := runInventoryCLI(&out, []string{"sync", "--config", cfgPath, "--scope", "dns", "--json"}); err != nil {
		t.Fatalf("inventory sync --scope dns: %v", err)
	}
	var syncOut struct {
		Status          string `json:"status"`
		RecordsObserved int    `json:"records_observed"`
		DriftDetected   int    `json:"drift_detected"`
	}
	if err := json.Unmarshal(out.Bytes(), &syncOut); err != nil {
		t.Fatalf("decode sync json: %v\n%s", err, out.String())
	}
	if syncOut.Status != storage.InfraSyncStatusOK || syncOut.RecordsObserved != 2 || syncOut.DriftDetected < 3 {
		t.Fatalf("unexpected CLI sync outcome (expected destination/ttl/proxy drift): %+v", syncOut)
	}

	out.Reset()
	if err := runInventoryCLI(&out, []string{"drift", "--config", cfgPath, "--json"}); err != nil {
		t.Fatalf("inventory drift --json: %v", err)
	}
	var driftOut struct {
		Count       int                             `json:"count"`
		DriftEvents []storage.InfraDriftEventRecord `json:"drift_events"`
	}
	if err := json.Unmarshal(out.Bytes(), &driftOut); err != nil {
		t.Fatalf("decode drift json: %v\n%s", err, out.String())
	}
	if driftOut.Count < 3 {
		t.Fatalf("expected recorded DNS drift events via CLI, got %+v", driftOut)
	}

	if cfMock.writes.Load() != 0 {
		t.Fatalf("expected zero DNS write requests during CLI inventory reads/sync, got %d", cfMock.writes.Load())
	}
}
