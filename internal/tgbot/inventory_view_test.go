package tgbot

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"clivpn/internal/automation"
	"clivpn/internal/config"
	"clivpn/internal/storage"
	"clivpn/internal/xui"
)

func TestAutoInventoryTelegramViewAndSecretRedaction(t *testing.T) {
	mock := newMockTelegram(t)
	st := testStore(t)
	now := time.Date(2026, 12, 8, 15, 0, 0, 0, time.UTC)

	_ = st.UpsertNode(storage.Node{ID: "master", Name: "Master", Addr: "198.51.100.10:2053", Online: true})
	_ = st.UpsertInboundProtection(storage.InboundProtection{
		ID: "prot-tg-1", NodeID: "master", InboundID: 1, Reason: "ops lock", Actor: "admin", CreatedAt: now,
	})
	const rawUUID = "11111111-2222-3333-4444-555555555555"
	const rawSubURL = "https://sub.dgkkala.ir/sub/verysecret123"
	tw := automation.BuildInboundDigitalTwin("panel-tg", "master", "Master", xui.Inbound{
		ID: 1, Port: 2053, AdvertisedPort: 443, Listen: "0.0.0.0", Protocol: "vless", Transport: "ws", Security: "tls",
		Remark:          "Speed <Edge> " + rawUUID + " " + rawSubURL,
		Enable:          true,
		PublicHostnames: []string{"edge.dgkkala.ir"},
		ExternalEndpoints: []xui.ExternalProxyEndpoint{
			{Dest: "edge.dgkkala.ir", Port: 443},
		},
		ClientCount: 7, ActiveClientCount: 4, ClientCountKnown: true,
	})
	if _, err := automation.SyncMultiNodeXUIInventory(st, "panel-tg", []storage.InboundDigitalTwinRecord{tw}, true, now); err != nil {
		t.Fatalf("SyncMultiNodeXUIInventory: %v", err)
	}

	cfg := config.Default()
	bot, err := New(Config{
		Token: "TG_SECRET_TOKEN", APIBaseURL: mock.srv.URL, AdminChatIDs: []int64{42},
		Language: "en", Version: "v1.10.0",
	}, Dependencies{
		Store:            st,
		AutomationConfig: cfg.Automation,
		DNSConfig:        cfg.DNSManager,
		N8NConfig:        cfg.N8N,
	})
	if err != nil {
		t.Fatalf("tgbot.New: %v", err)
	}

	if err := bot.HandleUpdate(context.Background(), callback("auto:inventory")); err != nil {
		t.Fatalf("HandleUpdate auto:inventory: %v", err)
	}
	reqs := mock.requests()
	if len(reqs) == 0 {
		t.Fatal("expected bot API call for auto:inventory")
	}
	txt := fmt.Sprint(reqs[len(reqs)-1].body["text"])
	if !strings.Contains(txt, "Sanitized Infrastructure Inventory") || !strings.Contains(txt, "edge.dgkkala.ir") {
		t.Fatalf("unexpected auto:inventory response:\n%s", txt)
	}
	for _, secret := range []string{rawUUID, rawSubURL, "TG_SECRET_TOKEN", "198.51.100.10"} {
		if strings.Contains(txt, secret) {
			t.Fatalf("secret %q leaked into Telegram auto:inventory:\n%s", secret, txt)
		}
	}
}
