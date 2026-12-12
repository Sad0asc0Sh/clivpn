package tgbot

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"clivpn/internal/automation"
	"clivpn/internal/config"
	"clivpn/internal/storage"
	"clivpn/internal/xui"
)

func TestAutoInventoryViewSeparatesNamesStaleAndSubCounts(t *testing.T) {
	st := testStore(t)
	now := time.Date(2026, 12, 8, 20, 0, 0, 0, time.UTC)
	var twins []storage.InboundDigitalTwinRecord
	for id := 1; id <= 20; id++ {
		enable := true
		exclude := false
		if id <= 7 {
			enable = false
		} else if id <= 10 {
			exclude = true
		}
		twins = append(twins, automation.BuildInboundDigitalTwin("panel-ui", "master", "Master", xui.Inbound{
			ID: id, Port: uint16(20000 + id), Protocol: "vless", Transport: "tcp", Security: "tls",
			Remark: fmt.Sprintf("Edge %d", ((id-1)%14)+1), Enable: enable,
			ExcludeFromSub: exclude, ExcludeFromSubKnown: true,
			ClientCount: 2, ClientCountKnown: true,
		}))
	}
	if _, err := automation.SyncMultiNodeXUIInventory(st, "panel-ui", twins, true, now); err != nil {
		t.Fatal(err)
	}
	if _, err := automation.SyncMultiNodeXUIInventory(st, "panel-ui", twins[:15], true, now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	b := &Bot{cfg: Config{Language: "en"}, deps: Dependencies{Store: st}}
	text, _, err := b.autoInventoryView(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"current=<b>15</b>", "stale=5", "total records=20", "unique names=14",
		"sub_eligible=5", "sub_excluded=3", "sub_unknown=0",
		"client_attachments=30 in 15 inbounds",
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("inventory view missing %q:\n%s", want, text)
		}
	}
}

func TestPhase3TelegramInfraDashboardPaginationAuthAndRedaction(t *testing.T) {
	mock := newMockTelegram(t)
	st := testStore(t)
	now := time.Date(2026, 12, 8, 19, 0, 0, 0, time.UTC)

	cfg := config.Default()
	cfg.DNSManager.Enabled = true
	cfg.DNSManager.Provider = "cloudflare"
	cfg.DNSManager.AllowedZones = []string{"dgkkala.ir", "dgkkala1.ir"}

	var infraSyncCalls int
	bot, err := New(Config{
		Token: "TG_PHASE3_SECRET_TOKEN", APIBaseURL: mock.srv.URL, AdminChatIDs: []int64{42},
		Language: "fa", Version: "v1.10.0",
	}, Dependencies{
		Store:            st,
		Config:           cfg,
		AutomationConfig: cfg.Automation,
		DNSConfig:        cfg.DNSManager,
		N8NConfig:        cfg.N8N,
		InfraSync: func(_ context.Context) (automation.SyncAllResult, error) {
			infraSyncCalls++
			return automation.SyncAllResult{
				SyncRunID:     "sync-tg-test",
				GraphEdges:    5,
				PanelOutcome:  &automation.SyncTargetOutcome{ProviderName: "3x-ui", SyncMode: "polling_fallback", Status: storage.InfraSyncStatusOK, RecordsObserved: 7},
				DNSOutcome:    &automation.SyncTargetOutcome{ProviderName: "cloudflare", SyncMode: "polling_fallback", Status: storage.InfraSyncStatusOK, RecordsObserved: 10},
				HealthOutcome: &automation.SyncTargetOutcome{ProviderName: "service-prober", SyncMode: "telegram", Status: storage.InfraSyncStatusOK, RecordsObserved: 2},
			}, nil
		},
	})
	if err != nil {
		t.Fatalf("tgbot.New: %v", err)
	}

	// 1. Unauthorized user blocked cleanly with zero Bot API calls.
	for _, cb := range []string{"infra:sync:now", "infra:zones:0", "infra:inbounds:0", "infra:ai"} {
		unauth := Update{UpdateID: 1, CallbackQuery: &CallbackQuery{
			ID: "unauth", Data: cb, Message: &Message{MessageID: 1, Chat: Chat{ID: 7777}},
		}}
		if err := bot.HandleUpdate(context.Background(), unauth); err != nil {
			t.Fatal(err)
		}
	}
	if mock.hit.Load() != 0 {
		t.Fatalf("unauthorized user triggered %d Bot API calls", mock.hit.Load())
	}

	// 2. Before sync: auto:inventory & infra:zones:0 distinguish unexecuted discovery cleanly (never zero conflation).
	if err := bot.HandleUpdate(context.Background(), callback("auto:inventory")); err != nil {
		t.Fatalf("auto:inventory pre-sync failed: %v", err)
	}
	preReqs := mock.requests()
	preTxt := fmt.Sprint(preReqs[len(preReqs)-1].body["text"])
	if !strings.Contains(preTxt, "هنوز اجرا نشده") {
		t.Fatalf("pre-sync view should explain discovery hasn't run yet:\n%s", preTxt)
	}

	// 3. Seed realistic multi-zone, multi-node, paginated, drift, ambiguous & unmatched fixtures with secrets inside remarks.
	const rawUUID = "11111111-2222-3333-4444-555555555555"
	const rawSubURL = "https://sub.dgkkala.ir/sub/verysecret999"

	_ = st.UpsertNode(storage.Node{ID: "master", Name: "Master", Addr: "198.51.100.10:2053", Online: true, LastHeartbeat: now})
	_ = st.UpsertNode(storage.Node{ID: "node-2", Name: "Node-2", Addr: "198.51.100.20:2053", Online: true, LastHeartbeat: now})
	_ = st.UpsertInboundProtection(storage.InboundProtection{
		ID: "prot-m1", NodeID: "master", InboundID: 1, Reason: "ops lock", Actor: "admin", CreatedAt: now,
	})
	_ = st.UpsertServiceEndpoint(storage.ServiceEndpointRecord{
		ServiceID: "svc-m1", DisplayName: "Edge 1", NodeID: "master", InboundID: 1,
		DNSZone: "dgkkala.ir", RecordID: "r01", RecordName: "edge1.dgkkala.ir", RecordType: "A",
		CurrentDestination: "198.51.100.10", OwnershipVerified: true, Authorized: true, CertCompatible: true, UpdatedAt: now,
	})

	// Seed 9 DNS records in dgkkala.ir + 2 in dgkkala1.ir to test zone & record pagination cleanly.
	var z1Recs []storage.DiscoveredDNSRecord
	for i := 0; i < 9; i++ {
		recName := fmt.Sprintf("r%02d.dgkkala.ir", i+1)
		state := storage.DNSInventoryUnmatched
		auth := false
		own := false
		if i == 0 {
			recName = "edge1.dgkkala.ir"
			state = storage.DNSInventoryMatched
			auth = true
			own = true
		}
		z1Recs = append(z1Recs, storage.DiscoveredDNSRecord{
			InventoryKey: fmt.Sprintf("cloudflare|dgkkala.ir|r%02d", i+1), Provider: "cloudflare", Zone: "dgkkala.ir",
			ProviderRecordID: fmt.Sprintf("r%02d", i+1), Name: recName, RecordType: "A", RecordClass: "A",
			Content: fmt.Sprintf("198.51.100.%d", 10+i), TTL: 60, OwnershipVerified: own, Authorized: auth,
			InventoryState: state, DiscoveredAt: now, LastSeenAt: now, UpdatedAt: now,
		})
	}
	_ = st.SaveZoneDiscoverySnapshot(storage.DNSZoneDiscoveryStatusRecord{
		Provider: "cloudflare", Zone: "dgkkala.ir", Status: storage.DNSZoneDiscoveryOK, Complete: true, ProviderAvailable: true,
		TotalRecords: len(z1Recs), ACount: len(z1Recs), MatchedCount: 1, UnmatchedCount: 8, LastAttemptAt: now, LastSuccessAt: now,
	}, z1Recs)
	_ = st.SaveZoneDiscoverySnapshot(storage.DNSZoneDiscoveryStatusRecord{
		Provider: "cloudflare", Zone: "dgkkala1.ir", Status: storage.DNSZoneDiscoveryOK, Complete: true, ProviderAvailable: true,
		TotalRecords: 2, ACount: 2, UnmatchedCount: 2, LastAttemptAt: now, LastSuccessAt: now,
	}, []storage.DiscoveredDNSRecord{
		{InventoryKey: "cloudflare|dgkkala1.ir|x1", Provider: "cloudflare", Zone: "dgkkala1.ir", ProviderRecordID: "x1", Name: "dup.dgkkala1.ir", RecordType: "A", RecordClass: "A", Content: "198.51.100.90", DiscoveredAt: now, LastSeenAt: now, UpdatedAt: now},
		{InventoryKey: "cloudflare|dgkkala1.ir|x2", Provider: "cloudflare", Zone: "dgkkala1.ir", ProviderRecordID: "x2", Name: "dup.dgkkala1.ir", RecordType: "A", RecordClass: "A", Content: "198.51.100.91", DiscoveredAt: now, LastSeenAt: now, UpdatedAt: now},
	})

	// Seed 7 inbound twins across 2 nodes (page size 5 -> forces inbound pagination + detail ref test).
	var twins []storage.InboundDigitalTwinRecord
	for i := 1; i <= 7; i++ {
		nid := "master"
		rem := fmt.Sprintf("Speed Edge %d %s %s", i, rawUUID, rawSubURL)
		var pub []string
		var ext []xui.ExternalProxyEndpoint
		if i == 1 {
			pub = []string{"edge1.dgkkala.ir"}
			ext = []xui.ExternalProxyEndpoint{{Dest: "edge1.dgkkala.ir", Port: 443}}
		}
		if i == 7 {
			nid = "node-2"
			rem = "DE G1 Gaming"
		}
		twins = append(twins, automation.BuildInboundDigitalTwin("panel-tg3", nid, nid, xui.Inbound{
			ID: i, Port: uint16(2050 + i), AdvertisedPort: 443, Protocol: "vless", Transport: "ws", Security: "tls",
			Remark: rem, Enable: true, PublicHostnames: pub, ExternalEndpoints: ext,
		}))
	}
	if _, err := automation.SyncMultiNodeXUIInventory(st, "panel-tg3", twins, true, now); err != nil {
		t.Fatalf("SyncMultiNodeXUIInventory: %v", err)
	}
	_ = st.FinishInfraSyncSuccess(storage.InfraSyncStatusRecord{
		TargetKey: "panel:panel-tg3", TargetType: storage.InfraSyncTargetPanel, ProviderName: "3x-ui",
		SyncMode: "polling_fallback", Status: storage.InfraSyncStatusOK, RecordsObserved: 7, LastSuccessAt: now, LastAttemptAt: now, UpdatedAt: now,
	})
	_ = st.RecordInfraDriftEvents([]storage.InfraDriftEventRecord{
		{
			DriftID: "drift-tg-1", EntityType: "inbound", EntityKey: twins[0].TwinKey,
			EntityLabel: "master/1", NodeID: "master", InboundID: 1,
			ChangeKind: "inbound_port_changed", ChangedFields: []string{"port"},
			BeforeRevision: "rev-a", AfterRevision: "rev-b",
			ManualChangeSuspected: true, AutoReverted: false, ObservedAt: now,
		},
	})

	// 4. Exercise EVERY required navigation path and verify pagination, callback length <= 64 bytes, UTF-8 validity, and zero secrets!
	firstTwinRef := shortInfraRef(twins[0].TwinKey)
	zoneRef := shortInfraRef("dgkkala.ir")
	callbacks := []struct {
		data     string
		mustHave string
	}{
		{"auto:dns", "dgkkala.ir"},
		{"auto:inventory", "موجودی همزاد دیجیتال"},
		{"ux:infra", "اینباندها، سرورها و قفل‌های حفاظتی"},
		{"infra:sync:now", "همگام‌سازی زنده"},
		{"infra:zones:0", "dgkkala.ir"},
		{fmt.Sprintf("infra:zr:%s:0", zoneRef), "edge1.dgkkala.ir"},
		{"infra:records:0", "صفحه 1/2"},
		{"infra:records:1", "صفحه 2/2"},
		{"infra:inbounds:0", "صفحه 1/2"},
		{"infra:inbounds:1", "صفحه 2/2"},
		{fmt.Sprintf("infra:d:%s:0", firstTwinRef), "edge1.dgkkala.ir"},
		{"infra:unmatched:0", "منابع تطبیق‌نیافته"},
		{"infra:ambiguous:0", "dup.dgkkala1.ir"},
		{"infra:history:0", "inbound_port_changed"},
		{"infra:ai", "خلاصه تشخیصی هوشمند"},
	}

	for _, tc := range callbacks {
		if err := bot.HandleUpdate(context.Background(), callback(tc.data)); err != nil {
			t.Fatalf("callback %s failed: %v", tc.data, err)
		}
		reqs := mock.requests()
		last := reqs[len(reqs)-1]
		txt := fmt.Sprint(last.body["text"])
		if !utf8.ValidString(txt) || len(txt) > MaxMessageBytes {
			t.Fatalf("callback %s produced invalid or oversized message (%d bytes)", tc.data, len(txt))
		}
		if !strings.Contains(txt, tc.mustHave) {
			t.Fatalf("callback %s missing %q in:\n%s", tc.data, tc.mustHave, txt)
		}
		for _, secret := range []string{rawUUID, rawSubURL, "TG_PHASE3_SECRET_TOKEN"} {
			if strings.Contains(txt, secret) {
				t.Fatalf("secret %q leaked in callback %s:\n%s", secret, tc.data, txt)
			}
		}
		if rm, ok := last.body["reply_markup"].(map[string]any); ok {
			if rows, ok := rm["inline_keyboard"].([]any); ok {
				for _, row := range rows {
					if btns, ok := row.([]any); ok {
						for _, btn := range btns {
							if bm, ok := btn.(map[string]any); ok {
								cbd := fmt.Sprint(bm["callback_data"])
								if len(cbd) > 64 {
									t.Fatalf("callback_data %q exceeds Telegram 64-byte limit (%d)", cbd, len(cbd))
								}
							}
						}
					}
				}
			}
		}
	}
	if infraSyncCalls != 1 {
		t.Fatalf("expected Synchronize Now callback to invoke InfraSync once, got %d", infraSyncCalls)
	}
}
