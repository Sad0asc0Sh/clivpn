package tgbot

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"

	"clivpn/internal/ai"
	"clivpn/internal/automation"
	"clivpn/internal/config"
	"clivpn/internal/dashboard"
	"clivpn/internal/storage"
)

type countingAdvisor struct {
	calls atomic.Int32
	reply string
}

func (c *countingAdvisor) Analyze(_ context.Context, _ ai.Input) (string, error) {
	c.calls.Add(1)
	return c.reply, nil
}

func TestV110TelegramOperationalViewsFleetAIAndRepair(t *testing.T) {
	mock := newMockTelegram(t)
	st := testStore(t)
	now := time.Now().UTC()

	cfg := config.Default()
	cfg.Mode = "panel"
	cfg.Panel.XUIURL = "http://127.0.0.1:2053"
	cfg.Automation.Enabled = true
	cfg.Automation.Mode = automation.ModeApproval
	cfg.DNSManager.Enabled = true
	cfg.DNSManager.Provider = "mock"
	cfg.DNSManager.AllowedZones = []string{"example.com"}
	cfg.AI.Enabled = true
	cfg.AI.APIKey = "sk-secret-api-key-9999"
	cfg.N8N.SigningSecret = "n8n-signing-secret-must-never-leak-32bytes"

	// Seed 7 fleet nodes to verify pagination + lifecycle status rendering.
	for i := 1; i <= 7; i++ {
		id := fmt.Sprintf("node-%d", i)
		hb := now.Add(-time.Duration(i*10) * time.Second)
		stVal := storage.NodeStatusOnline
		online := true
		reason := ""
		if i == 7 {
			stVal = storage.NodeStatusStale
			online = false
			reason = "heartbeat stale from 198.51.100.77 bearer secret_abc1234567890"
		}
		if err := st.RecordNodeAgentHeartbeat(storage.NodeAgentHeartbeat{
			ID:             id,
			Name:           fmt.Sprintf("Server %d", i),
			Addr:           fmt.Sprintf("198.51.100.%d", i),
			AgentVersion:   "v1.10.0",
			DesiredVersion: "v1.10.0",
			UpgradeState:   "verified",
			Status:         stVal,
			StatusReason:   reason,
			Online:         online,
			HeartbeatAt:    hb,
			EnrolledAt:     hb.Add(-time.Hour),
		}); err != nil {
			t.Fatal(err)
		}
	}

	_ = st.UpsertSetupRun(storage.SetupRunRecord{
		RunID:      "run-v110-1",
		Mode:       "panel",
		State:      "operational",
		Version:    "v1.10.0",
		StagesJSON: `[{"id":"preflight","state":"ok"},{"id":"verify","state":"ok"}]`,
		StartedAt:  now.Add(-2 * time.Minute),
		UpdatedAt:  now.Add(-time.Minute),
	})
	_ = st.InsertAIReport(storage.AIReportRecord{
		Timestamp:          now.Add(-30 * time.Minute),
		Kind:               "daily_digest",
		Source:             "deterministic_fallback",
		FallbackReason:     ai.FallbackDisabled,
		SummaryFA:          "خلاصه روزانه سامانه روی 198.51.100.1 بدون خطای بحرانی است.",
		ReportJSON:         `{"confidence":"low"}`,
		EvidenceConfidence: "low",
	})

	rt, err := automation.NewRuntime(cfg, st)
	if err != nil {
		t.Fatal(err)
	}
	defer rt.Close()

	adv := &countingAdvisor{reply: "تحلیل جدید هوش مصنوعی: مسیرهای Direct پایدار هستند."}
	var repairCalls []string

	bot, err := New(Config{
		Token: "TEST", APIBaseURL: mock.srv.URL,
		AdminChatIDs: []int64{42}, Language: "fa", Version: "v1.10.0",
	}, Dependencies{
		Config:           cfg,
		Store:            st,
		Advisor:          adv,
		Automation:       rt.Orchestrator,
		AutomationConfig: cfg.Automation,
		DNSConfig:        cfg.DNSManager,
		N8NConfig:        cfg.N8N,
		N8NHealth:        rt.N8NHealth,
		AIConfig:         cfg.AI,
		Dashboard:        func(ctx context.Context) dashboard.Model { return rt.BuildDashboard(ctx, "v1.10.0") },
		MCPStatus:        func(context.Context) string { return "enabled" },
		Repair: func(_ context.Context, action string) (string, error) {
			repairCalls = append(repairCalls, action)
			return "repaired:" + action, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	// 1. Main keyboard remains strictly 3 rows (4 primary menus + Emergency Stop).
	if err := bot.HandleUpdate(context.Background(), Update{
		UpdateID: 1, Message: &Message{MessageID: 1, Chat: Chat{ID: 42}, Text: "/start"},
	}); err != nil {
		t.Fatal(err)
	}
	reqs := mock.requests()
	var markup struct {
		InlineKeyboard [][]InlineKeyboardButton `json:"inline_keyboard"`
	}
	rawKB, _ := json.Marshal(reqs[len(reqs)-1].body["reply_markup"])
	if err := json.Unmarshal(rawKB, &markup); err != nil {
		t.Fatal(err)
	}
	if len(markup.InlineKeyboard) != 3 {
		t.Fatalf("main keyboard rows = %d, want 3", len(markup.InlineKeyboard))
	}

	// 2. ux:ai and ux:reports:daily must read persisted reports without invoking the AI provider.
	for _, cb := range []struct {
		data string
		want string
	}{
		{"ux:ai", "تحلیل ذخیره‌شده هوش مصنوعی"},
		{"ux:reports:daily", "گزارش‌های روزانه ذخیره‌شده"},
		{"ux:setup", "وضعیت نصب و چرخه عمر"},
		{"ux:prereqs", "پیش‌نیازها و آمادگی سنجش"},
		{"ux:health:components", "وضعیت سلامت تک‌تک اجزا"},
		{"ux:fleet", "ناوگان سرورها"},
		{"ux:fleet:page:1", "صفحه: 2/2"},
		{"ux:repair", "مرکز تعمیر و تطبیق"},
		{"ux:repair:confirm:verify_setup", "تایید اجرای تعمیر"},
	} {
		if err := bot.HandleUpdate(context.Background(), callback(cb.data)); err != nil {
			t.Fatalf("callback %s: %v", cb.data, err)
		}
		all := mock.requests()
		txt := fmt.Sprint(all[len(all)-1].body["text"])
		if !utf8.ValidString(txt) || len(txt) > MaxMessageBytes {
			t.Fatalf("view %s invalid UTF-8 or exceeded %d bytes (len=%d)", cb.data, MaxMessageBytes, len(txt))
		}
		if !strings.Contains(txt, cb.want) {
			t.Fatalf("view %s missing %q in:\n%s", cb.data, cb.want, txt)
		}
		for _, forbidden := range []string{"INSUFFICIENT_EVIDENCE", "sk-secret-api-key", "n8n-signing-secret", "198.51.100.", "secret_abc1234567890"} {
			if strings.Contains(txt, forbidden) {
				t.Fatalf("view %s leaked forbidden string %q in:\n%s", cb.data, forbidden, txt)
			}
		}
	}
	if adv.calls.Load() != 0 {
		t.Fatalf("read-only AI views triggered %d AI API call(s), want 0", adv.calls.Load())
	}

	// 3. Confirmation screen must NOT execute repair; confirmed run MUST execute, log maintenance event, and render in ux:ops.
	if len(repairCalls) != 0 {
		t.Fatalf("confirm view unexpectedly ran repair: %v", repairCalls)
	}
	if err := bot.HandleUpdate(context.Background(), callback("ux:repair:run:verify_setup")); err != nil {
		t.Fatal(err)
	}
	if len(repairCalls) != 1 || repairCalls[0] != "verify_setup" {
		t.Fatalf("repairCalls = %v, want [verify_setup]", repairCalls)
	}
	mev, err := st.ListMaintenanceEvents(5)
	if err != nil || len(mev) == 0 {
		t.Fatalf("expected recorded maintenance event, err=%v len=%d", err, len(mev))
	}
	if err := bot.HandleUpdate(context.Background(), callback("ux:ops")); err != nil {
		t.Fatal(err)
	}
	opsTxt := fmt.Sprint(mock.requests()[len(mock.requests())-1].body["text"])
	if !strings.Contains(opsTxt, "tg_repair") || !strings.Contains(opsTxt, "repaired:verify_setup") {
		t.Fatalf("ux:ops missing maintenance event summary:\n%s", opsTxt)
	}

	// 4. Emergency Stop must block repair execution.
	if err := bot.HandleUpdate(context.Background(), callback("ux:estop:engage")); err != nil {
		t.Fatal(err)
	}
	if err := bot.HandleUpdate(context.Background(), callback("ux:repair:run:reconcile_n8n")); err != nil {
		t.Fatal(err)
	}
	if len(repairCalls) != 1 {
		t.Fatalf("repair ran while Emergency Stop engaged: %v", repairCalls)
	}
	estopTxt := fmt.Sprint(mock.requests()[len(mock.requests())-1].body["text"])
	if !strings.Contains(estopTxt, "عملیات ناموفق بود") {
		t.Fatalf("expected error reply during Emergency Stop, got:\n%s", estopTxt)
	}

	// 5. On-demand /ai command persists report to ai_reports and shows source/confidence.
	if err := bot.HandleUpdate(context.Background(), Update{
		UpdateID: 55, Message: &Message{MessageID: 55, Chat: Chat{ID: 42}, Text: "/ai"},
	}); err != nil {
		t.Fatal(err)
	}
	if adv.calls.Load() != 1 {
		t.Fatalf("on-demand /ai advisor calls = %d, want 1", adv.calls.Load())
	}
	latestOD, err := st.LatestAIReport("on_demand")
	if err != nil || latestOD.Source != "ai" {
		t.Fatalf("expected persisted on_demand AI report, got %+v err=%v", latestOD, err)
	}
}
