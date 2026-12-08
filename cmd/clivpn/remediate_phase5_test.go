package main

import (
	"bytes"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"clivpn/internal/config"
	"clivpn/internal/storage"
)

func TestPhase5CLIRemediatePreflightAndHistory(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "cli-phase5.db")
	cfgPath := filepath.Join(dir, "config.yaml")

	cfg := config.Default()
	cfg.Storage.DBPath = dbPath
	cfg.Panel.XUIURL = ""
	cfg.Remediation.AutoApply = false
	cfg.Remediation.PortCandidates = []uint16{443, 8443, 2087}
	if err := config.Save(cfgPath, cfg); err != nil {
		t.Fatal(err)
	}

	store, err := storage.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	if err := store.UpsertInbounds([]storage.Inbound{{
		ID: 1, NodeID: "master", Port: 443, Protocol: "vless", Transport: "tcp", Security: "reality", Direct: true,
	}}); err != nil {
		t.Fatal(err)
	}
	if _, err := store.ReconcileInboundTwinsSnapshot("panel-1", true, []storage.InboundDigitalTwinRecord{{
		TwinKey: "panel-1|master|1", PanelID: "panel-1", NodeID: "master", InboundID: 1,
		Enable: true, Direct: true, ListenerPort: 443, AdvertisedPort: 2096,
		Protocol: "vless", Transport: "tcp", Security: "reality",
		PublicHostnames: []string{"api.dgkkala.ir"}, ClientCount: 3, ActiveClientCount: 1,
		PresentUpstream: true,
	}}, now); err != nil {
		t.Fatal(err)
	}
	if err := store.SaveZoneDiscoverySnapshot(storage.DNSZoneDiscoveryStatusRecord{
		ZoneKey: "cloudflare|dgkkala.ir", Provider: "cloudflare", Zone: "dgkkala.ir", Status: "complete", Complete: true, ProviderAvailable: true,
	}, []storage.DiscoveredDNSRecord{{
		InventoryKey: "cloudflare|dgkkala.ir|r1", Provider: "cloudflare", Zone: "dgkkala.ir",
		ProviderRecordID: "r1", Name: "api.dgkkala.ir", RecordType: "A", RecordClass: "A",
		Content: "198.51.100.1", Proxied: false, DiscoveredAt: now, LastSeenAt: now,
	}}); err != nil {
		t.Fatal(err)
	}
	if err := store.InsertProbeEvents([]storage.ProbeEvent{{
		Time: now, NodeID: "master", InboundID: 1, Kind: "burst", Score: 65,
	}}); err != nil {
		t.Fatal(err)
	}
	store.Close()

	var out bytes.Buffer
	if err := runRemediate(&out, []string{"preflight", "1", "--config", cfgPath}, cfgPath); err != nil {
		t.Fatalf("runRemediate preflight: %v\noutput:\n%s", err, out.String())
	}
	rendered := out.String()
	for _, want := range []string{
		"Preflight",
		"Listener:  port 443 ->",
		"Public:    advertised port 2096",
		"api.dgkkala.ir [A]",
		"contains_port=false",
		"Explicit Operator Approval Required",
	} {
		if !strings.Contains(rendered, want) {
			t.Fatalf("preflight CLI output missing %q:\n%s", want, rendered)
		}
	}
}
