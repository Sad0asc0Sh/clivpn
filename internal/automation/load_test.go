package automation

import (
	"context"
	"fmt"
	"path/filepath"
	"testing"
	"time"

	"clivpn/internal/config"
	"clivpn/internal/dnsmanager"
	"clivpn/internal/learning"
	"clivpn/internal/storage"
)

// Load benchmarks use synthetic local inventories only. They never touch a live
// panel, DNS provider, Telegram API, or production user traffic, so the numbers
// describe management-plane overhead in isolation from the data plane.

func openLoadStore(b *testing.B) *storage.Store {
	b.Helper()
	st, err := storage.Open(filepath.Join(b.TempDir(), "load.db"))
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() { _ = st.Close() })
	return st
}

func seedLoadInventory(b *testing.B, st *storage.Store, twins, dnsRecords int, now time.Time) {
	b.Helper()
	var inboundTwins []storage.InboundDigitalTwinRecord
	for i := 0; i < twins; i++ {
		node := fmt.Sprintf("node-%d", i%10)
		inboundTwins = append(inboundTwins, storage.InboundDigitalTwinRecord{
			TwinKey:         fmt.Sprintf("panel-1:%s:%d", node, i),
			PanelID:         "panel-1",
			NodeID:          node,
			InboundID:       i + 1,
			DisplayName:     fmt.Sprintf("edge-%d", i),
			Enable:          true,
			PresentUpstream: true,
			ListenerPort:    uint16(10000 + (i % 50000)),
			Protocol:        "vless",
			Transport:       "tcp",
			Security:        "reality",
			ConfigRevision:  fmt.Sprintf("rev-%d", i%7),
			ObjectiveClass:  "speed",
			LastSyncedAt:    now,
			UpdatedAt:       now,
		})
	}
	if _, err := st.ReconcileInboundTwinsSnapshot("panel-1", true, inboundTwins, now); err != nil {
		b.Fatal(err)
	}
	var records []storage.DiscoveredDNSRecord
	for i := 0; i < dnsRecords; i++ {
		records = append(records, storage.DiscoveredDNSRecord{
			InventoryKey:      fmt.Sprintf("inv-%d", i),
			Provider:          "mock",
			Zone:              "example.com",
			ProviderRecordID:  fmt.Sprintf("rec-%d", i),
			Name:              fmt.Sprintf("edge-%d.example.com", i),
			RecordType:        "A",
			RecordClass:       "A",
			Content:           fmt.Sprintf("192.0.2.%d", i%250+1),
			RevisionHash:      fmt.Sprintf("h-%d", i),
			DiscoveredAt:      now,
			LastSeenAt:        now,
			InventoryState:    storage.DNSInventoryMatched,
			OwnershipVerified: true,
			Authorized:        true,
			UpdatedAt:         now,
		})
	}
	if err := st.SaveZoneDiscoverySnapshot(storage.DNSZoneDiscoveryStatusRecord{
		ZoneKey: "mock|example.com", Provider: "mock", Zone: "example.com",
		Status: storage.DNSZoneDiscoveryOK, Complete: true, ProviderAvailable: true,
		TotalRecords: len(records), ACount: len(records), LastSuccessAt: now, UpdatedAt: now,
	}, records); err != nil {
		b.Fatal(err)
	}
	if _, err := RebuildDependencyGraph(st, now); err != nil {
		b.Fatal(err)
	}
}

func BenchmarkInfrastructureScale(b *testing.B) {
	for _, size := range []int{50, 200, 800} {
		b.Run(fmt.Sprintf("inventory_report/%d_twins", size), func(b *testing.B) {
			st := openLoadStore(b)
			now := time.Now().UTC()
			seedLoadInventory(b, st, size, size, now)
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				if _, err := BuildInfraInventoryReport(st, now); err != nil {
					b.Fatal(err)
				}
			}
		})
		b.Run(fmt.Sprintf("dependency_graph/%d_twins", size), func(b *testing.B) {
			st := openLoadStore(b)
			now := time.Now().UTC()
			seedLoadInventory(b, st, size, size, now)
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				if _, err := RebuildDependencyGraph(st, now); err != nil {
					b.Fatal(err)
				}
			}
		})
		b.Run(fmt.Sprintf("ai_input/%d_twins", size), func(b *testing.B) {
			st := openLoadStore(b)
			now := time.Now().UTC()
			seedLoadInventory(b, st, size, size, now)
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				_ = BuildAIInput(st, time.Hour, "speed")
			}
		})
	}
}

// BenchmarkDiscoveryCompletion measures the full read-only discovery path
// (panel list -> twin reconciliation -> DNS discovery -> dependency graph) at
// increasing synthetic sizes.
func BenchmarkDiscoveryCompletion(b *testing.B) {
	for _, size := range []int{50, 200, 800} {
		b.Run(fmt.Sprintf("panel_and_dns/%d_records", size), func(b *testing.B) {
			st := openLoadStore(b)
			now := time.Now().UTC()
			inbounds := make([]map[string]any, 0, size)
			for i := 0; i < size; i++ {
				inbounds = append(inbounds, map[string]any{
					"id": i + 1, "port": 20000 + i, "listen": "0.0.0.0", "protocol": "vless",
					"remark": fmt.Sprintf("Edge %d", i), "enable": true,
					"streamSettings": map[string]any{
						"network": "tcp", "security": "reality",
						"externalProxy": []map[string]any{{"dest": fmt.Sprintf("edge-%d.dgkkala.ir", i), "port": 443}},
					},
				})
			}
			state := &phase3MockPanelState{
				nodes:    []map[string]any{{"id": "master", "name": "Master", "address": "198.51.100.10", "online": true}},
				inbounds: inbounds,
			}
			srv := newPhase3MockPanel(b, state)
			defer srv.Close()
			mp := dnsmanager.NewMockProvider([]string{"dgkkala.ir"})
			for i := 0; i < size; i++ {
				mp.SeedRecord(dnsmanager.DNSRecord{
					ID: fmt.Sprintf("r-%d", i), Zone: "dgkkala.ir", Name: fmt.Sprintf("edge-%d.dgkkala.ir", i),
					Type: "A", Content: fmt.Sprintf("198.51.100.%d", i%250+1), TTL: 60,
				})
			}
			dnsEng := dnsmanager.NewEngine(st, mp, nil, nil, nil, dnsmanager.EngineConfig{
				Enabled: true, ProviderName: "mock", AllowedZones: []string{"dgkkala.ir"}, ManagedRecordOwner: "clivpn-managed",
			}, func() time.Time { return now })
			cfg := config.Default()
			cfg.Panel.XUIURL = srv.URL
			cfg.Panel.APIToken = "load-token"
			cfg.Panel.SyncMaxRetries = 0
			cfg.Automation.SyncConcurrency = 2
			cfg.DNSManager.Enabled = true
			cfg.DNSManager.Provider = "mock"
			cfg.DNSManager.AllowedZones = []string{"dgkkala.ir"}
			coord := NewSyncCoordinator(cfg, st, dnsEng, nil, &stubPhase3Prober{certValid: true}, func() time.Time { return now })
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				if _, err := coord.SyncAll(context.Background(), SyncOptions{Trigger: "periodic"}); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func BenchmarkIncidentClassification(b *testing.B) {
	now := time.Now().UTC()
	obs := make([]Observation, 0, 1000)
	for i := 0; i < 1000; i++ {
		ok := i%10 != 0
		obs = append(obs, Observation{
			SourceID: fmt.Sprintf("source-%d", i%8), ISP: "MCI", ObservedAt: now.Add(-time.Duration(i) * time.Second),
			ProbeInfraHealthy: true, NodeOnline: true, DNSResolvedOK: ok, DNSConsistent: ok,
			TLSHandshakeOK: ok, TLSCertValid: ok, TCPConnectOK: ok, HTTPHealthOK: ok,
		})
	}
	cfg := config.AutomationConfig{ConfirmWindows: 2, MinIndependentObservations: 2, MaxEvidenceAgeSeconds: 300}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = ClassifyIncident(cfg, IncidentInput{
			Endpoint:     storage.ServiceEndpointRecord{ServiceID: "svc-load", RecordName: "edge.example.com"},
			Observations: obs,
			Now:          now,
		})
	}
}

func BenchmarkDecisionMemory(b *testing.B) {
	b.Run("sync_500_plans", func(b *testing.B) {
		st := openLoadStore(b)
		now := time.Now().UTC()
		for i := 0; i < 500; i++ {
			id := fmt.Sprintf("plan-%d", i)
			if err := st.UpsertRecoveryPlan(storage.RecoveryPlanRecord{
				PlanID: id, IncidentID: fmt.Sprintf("inc-%d", i), ServiceID: "svc-load",
				RootCause: "endpoint_unavailable", ProposedAction: "failover_dns", PolicyEligible: true,
				RiskLevel: "low", Status: "proposed", AutomationMode: "shadow",
				CreatedAt: now.Add(-time.Duration(i) * time.Minute), ExpiresAt: now.Add(time.Hour),
			}); err != nil {
				b.Fatal(err)
			}
		}
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			if _, err := learning.SyncDecisionMemory(st, "speed", now); err != nil {
				b.Fatal(err)
			}
		}
	})
	b.Run("query_5000_rows", func(b *testing.B) {
		st := openLoadStore(b)
		now := time.Now().UTC()
		for i := 0; i < 5000; i++ {
			if err := st.UpsertDecisionMemory(storage.DecisionMemoryRecord{
				DecisionID: fmt.Sprintf("dec-%d", i), Source: storage.DecisionSourceAutomationPlan,
				ResourceKey: fmt.Sprintf("node-%d|%d", i%10, i), ISPFamily: "MCI", Objective: "speed",
				ProposedChange: "failover_dns", OperatorDecision: storage.DecisionOperatorApproved,
				DecidedAt: now.Add(-time.Duration(i) * time.Minute), CreatedAt: now, UpdatedAt: now,
			}); err != nil {
				b.Fatal(err)
			}
		}
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			if _, err := st.ListDecisionMemory(storage.DecisionMemoryFilter{Limit: 200}); err != nil {
				b.Fatal(err)
			}
		}
	})
}
