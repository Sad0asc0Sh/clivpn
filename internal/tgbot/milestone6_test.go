package tgbot

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"clivpn/internal/automation"
	"clivpn/internal/config"
	"clivpn/internal/dashboard"
	"clivpn/internal/storage"
)

func TestMilestone6SixSectionUXEmergencyStopLocksAndAuth(t *testing.T) {
	mock := newMockTelegram(t)
	st := testStore(t)
	now := time.Now().UTC()

	cfg := config.Default()
	cfg.Automation.Enabled = true
	cfg.Automation.Mode = automation.ModeApproval
	cfg.DNSManager.Enabled = true
	cfg.DNSManager.Provider = "mock"
	cfg.DNSManager.AllowedZones = []string{"example.com"}

	_ = st.UpsertNode(storage.Node{ID: "node-1", Name: "Master", Addr: "198.51.100.1", Online: true, LastHeartbeat: now})
	_ = st.UpsertInbounds([]storage.Inbound{{ID: 44, NodeID: "node-1", Port: 2053, Protocol: "vless", Transport: "xhttp", Security: "reality", Direct: true}})
	_ = st.UpsertServiceEndpoint(storage.ServiceEndpointRecord{
		ServiceID: "svc-1", NodeID: "node-1", InboundID: 44, DNSZone: "example.com",
		RecordName: "edge.example.com", CurrentDestination: "203.0.113.10", HealthStatus: "healthy",
		CertCompatible: true, OwnershipVerified: true, Authorized: true, UpdatedAt: now,
	})

	rt, err := automation.NewRuntime(cfg, st)
	if err != nil {
		t.Fatal(err)
	}
	defer rt.Close()

	cfg.AI.APIKey = "sk-secret-api-key-9999"
	cfg.N8N.SigningSecret = "n8n-signing-secret-must-never-leak-32bytes"

	bot, err := New(Config{
		Token: "TEST", APIBaseURL: mock.srv.URL,
		AdminChatIDs: []int64{42}, Language: "fa", Version: "v1.9.0",
	}, Dependencies{
		Store:            st,
		Automation:       rt.Orchestrator,
		AutomationConfig: cfg.Automation,
		DNSConfig:        cfg.DNSManager,
		N8NConfig:        cfg.N8N,
		N8NHealth:        rt.N8NHealth,
		AIConfig:         cfg.AI,
		Dashboard:        func(ctx context.Context) dashboard.Model { return rt.BuildDashboard(ctx, "v1.9.2") },
		MCPStatus:        func(context.Context) string { return "enabled" },
	})
	if err != nil {
		t.Fatal(err)
	}

	// 1. Unauthorized chats are strictly ignored across all new commands & callbacks.
	for _, upd := range []Update{
		{UpdateID: 1, Message: &Message{MessageID: 1, Chat: Chat{ID: 99999}, Text: "/settings"}},
		{UpdateID: 2, Message: &Message{MessageID: 2, Chat: Chat{ID: 99999}, Text: "/emergency"}},
		{UpdateID: 3, CallbackQuery: &CallbackQuery{ID: "c1", Message: &Message{MessageID: 3, Chat: Chat{ID: 99999}}, Data: "ux:estop:engage"}},
		{UpdateID: 4, CallbackQuery: &CallbackQuery{ID: "c2", Message: &Message{MessageID: 4, Chat: Chat{ID: 99999}}, Data: "ux:protect:node-1:44"}},
	} {
		if err := bot.HandleUpdate(context.Background(), upd); err != nil {
			t.Fatal(err)
		}
	}
	if mock.hit.Load() != 0 {
		t.Fatalf("unauthorized requests caused %d Telegram calls, want 0", mock.hit.Load())
	}

	// 2. Main dashboard renders ONLY the 4 primary menu sections + persistent Emergency Stop.
	if err := bot.HandleUpdate(context.Background(), Update{
		UpdateID: 10, Message: &Message{MessageID: 10, Chat: Chat{ID: 42}, Text: "/start"},
	}); err != nil {
		t.Fatal(err)
	}
	reqs := mock.requests()
	last := reqs[len(reqs)-1]
	kbBytes, _ := json.Marshal(last.body["reply_markup"])
	kbStr := string(kbBytes)
	for _, wantLabel := range []string{"اتوپایلت هوشمند", "کیفیت و سلامت", "اینباندها و سرورها", "تنظیمات", "توقف اضطراری"} {
		if !strings.Contains(kbStr, wantLabel) {
			t.Fatalf("main keyboard missing primary section %q: %s", wantLabel, kbStr)
		}
	}
	for _, oldPrimary := range []string{`"callback_data":"matrix"`, `"callback_data":"locations"`, `"callback_data":"kernel"`, `"callback_data":"bench:menu"`} {
		if strings.Contains(kbStr, oldPrimary) {
			t.Fatalf("cluttered legacy primary button %s still present on main menu: %s", oldPrimary, kbStr)
		}
	}

	// 3. Every one of the 4 primary sections + secondary sub-views work cleanly without leaking secrets or raw internal codes.
	views := []struct {
		cb   string
		want string
	}{
		{"ux:dash", "متصل / فعال"},
		{"ux:autopilot", "اتوپایلت هوشمند و بازیابی سرویس"},
		{"ux:infra", "اینباندها، سرورها و قفل‌های حفاظتی"},
		{"ux:quality", "کیفیت و سلامت شبکه"},
		{"ux:ops", "گزارش یکپارچه عملیات و رویدادها"},
		{"ux:settings", "تنظیمات ساده اپراتور"},
		{"ux:subproxy", "اشتراک هوشمند"},
		{"ux:integrations", "وضعیت و راهنمای یکپارچه‌سازی‌ها"},
		{"ux:notifications", "تنظیمات اعلان و گزارش‌ها"},
		{"ux:advanced", "نمای پیشرفته و ابزارهای عیب‌یابی فنی"},
	}
	for _, v := range views {
		if err := bot.HandleUpdate(context.Background(), callback(v.cb)); err != nil {
			t.Fatalf("callback %s: %v", v.cb, err)
		}
		allReqs := mock.requests()
		txt := fmt.Sprint(allReqs[len(allReqs)-1].body["text"])
		if !strings.Contains(txt, v.want) {
			t.Fatalf("view %s missing %q in:\n%s", v.cb, v.want, txt)
		}
		if strings.Contains(txt, "INSUFFICIENT_EVIDENCE") || strings.Contains(txt, "RuntimeUnavailable") || strings.Contains(txt, "ValidationRejected") {
			t.Fatalf("view %s leaked raw internal identifier:\n%s", v.cb, txt)
		}
		if strings.Contains(txt, "sk-secret-api-key") || strings.Contains(txt, "n8n-signing-secret") || strings.Contains(txt, "198.51.100.1") {
			t.Fatalf("view %s leaked secret or node IP:\n%s", v.cb, txt)
		}
	}

	// 4. Objective switching, manual inbound protection, and persistent Emergency Stop roundtrip.
	if err := bot.HandleUpdate(context.Background(), callback("ux:obj:gaming")); err != nil {
		t.Fatal(err)
	}
	if got := bot.currentObjective(); got != "gaming" {
		t.Fatalf("objective = %q, want gaming", got)
	}

	if err := bot.HandleUpdate(context.Background(), callback("ux:protect:node-1:44")); err != nil {
		t.Fatal(err)
	}
	if ok, _ := st.IsInboundProtected("node-1", 44); !ok {
		t.Fatal("inbound 44 must be protected after ux:protect callback")
	}

	if err := bot.HandleUpdate(context.Background(), callback("ux:estop:engage")); err != nil {
		t.Fatal(err)
	}
	if es, _ := rt.Orchestrator.EmergencyStopState(); !es.Engaged {
		t.Fatal("emergency stop must be engaged after ux:estop:engage")
	}
	// While stopped, main keyboard must display Release Emergency Stop.
	afterStop := mock.requests()
	stopKB, _ := json.Marshal(afterStop[len(afterStop)-1].body["reply_markup"])
	if !strings.Contains(string(stopKB), `"callback_data":"ux:estop:release_confirm"`) {
		t.Fatalf("stopped dashboard must show release emergency stop button: %s", stopKB)
	}

	if err := bot.HandleUpdate(context.Background(), callback("ux:estop:release")); err != nil {
		t.Fatal(err)
	}
	if es, _ := rt.Orchestrator.EmergencyStopState(); es.Engaged {
		t.Fatal("emergency stop must be released after ux:estop:release")
	}

	// 5. Ordinary message containing a secret token receives warning and never echoes the secret.
	secretInput := "my api key sk-supersecret1234567890"
	if err := bot.HandleUpdate(context.Background(), Update{
		UpdateID: 88, Message: &Message{MessageID: 88, Chat: Chat{ID: 42}, Text: secretInput},
	}); err != nil {
		t.Fatal(err)
	}
	secReqs := mock.requests()
	secResp := fmt.Sprint(secReqs[len(secReqs)-1].body["text"])
	if !strings.Contains(secResp, "هشدار امنیتی") || strings.Contains(secResp, "sk-supersecret1234567890") {
		t.Fatalf("expected secret chat warning without echoing token, got:\n%s", secResp)
	}
}
