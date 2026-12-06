package tgbot

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"clivpn/internal/automation"
	"clivpn/internal/config"
	"clivpn/internal/dashboard"
	"clivpn/internal/orchestration"
	"clivpn/internal/storage"

	_ "modernc.org/sqlite"
)

func setupAutopilotBotFixture(t *testing.T, authBy string, mode string) (*mockTelegram, *storage.Store, *config.Config, *automation.Runtime, *Bot) {
	t.Helper()
	mock := newMockTelegram(t)
	dir := t.TempDir()
	now := time.Date(2026, 12, 6, 10, 0, 0, 0, time.UTC)

	cfg := config.Default()
	cfg.Storage.DBPath = filepath.Join(dir, "bot.db")
	cfg.Automation.Enabled = true
	cfg.Automation.Mode = mode
	cfg.Automation.ControlledAutoAuthorizedBy = authBy
	cfg.Automation.SnapshotKeyPath = filepath.Join(dir, "dns_snapshot.key")
	cfg.DNSManager.Enabled = true
	cfg.DNSManager.Provider = "mock"
	cfg.DNSManager.AllowedZones = []string{"example.com"}

	st, err := storage.Open(cfg.Storage.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })

	_ = st.UpsertNode(storage.Node{ID: "node-1", Name: "Master", Addr: "198.51.100.1", Online: true, LastHeartbeat: now})
	_ = st.UpsertServiceEndpoint(storage.ServiceEndpointRecord{
		ServiceID: "svc-1", NodeID: "node-1", InboundID: 44, DNSZone: "example.com",
		RecordName: "edge.example.com", RecordType: "A", CurrentDestination: "203.0.113.10",
		ApprovedBackups: []string{"203.0.113.20"}, CertSNI: "*.example.com",
		CertValidUntil: now.Add(30 * 24 * time.Hour), CertCompatible: true,
		OwnershipVerified: true, Authorized: true, HealthStatus: "healthy", UpdatedAt: now,
	})

	rt, err := automation.NewRuntime(cfg, st)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = rt.Close() })
	cfg.AI.APIKey = "sk-secret-api-key-9999"
	cfg.N8N.SigningSecret = "n8n-signing-secret-32-bytes-long!"
	cfgPath := filepath.Join(dir, "config.yaml")
	rt.SetConfigPath(cfgPath)

	bot, err := New(Config{
		Token: "TEST", APIBaseURL: mock.srv.URL,
		AdminChatIDs: []int64{42}, Language: "fa", Version: "v1.9.1",
	}, Dependencies{
		Store:            st,
		Automation:       rt.Orchestrator,
		AutomationConfig: cfg.Automation,
		DNSConfig:        cfg.DNSManager,
		N8NConfig:        cfg.N8N,
		N8NHealth:        rt.N8NHealth,
		Readiness:        rt.Readiness,
		ConfigPath:       cfgPath,
		AIConfig:         cfg.AI,
		Dashboard:        func(ctx context.Context) dashboard.Model { return rt.BuildDashboard(ctx, "v1.9.1") },
	})
	if err != nil {
		t.Fatal(err)
	}
	return mock, st, cfg, rt, bot
}

func lastTelegramResponse(t *testing.T, mock *mockTelegram) (string, string) {
	t.Helper()
	reqs := mock.requests()
	if len(reqs) == 0 {
		t.Fatal("expected at least one Telegram API request")
	}
	last := reqs[len(reqs)-1]
	txt := fmt.Sprint(last.body["text"])
	kbBytes, _ := json.Marshal(last.body["reply_markup"])
	return txt, string(kbBytes)
}

func TestAutopilotControlledAutoUXReproducesDefectAndFixesInPersian(t *testing.T) {
	// 1. Missing administrative authorization: reproduces the v1.9.0 defect scenario cleanly.
	mock, st, _, rt, bot := setupAutopilotBotFixture(t, "", automation.ModeApproval)

	// Unauthorized user MUST receive zero Bot API calls across all autopilot mode callbacks.
	for _, cb := range []string{"auto:mode", "auto:modeinfo:controlled_auto", "auto:confirmmode:controlled_auto", "auto:setmode:controlled_auto"} {
		if err := bot.HandleUpdate(context.Background(), Update{
			UpdateID: 1,
			CallbackQuery: &CallbackQuery{
				ID: "unauth-1", Data: cb, Message: &Message{MessageID: 9, Chat: Chat{ID: 88888}},
			},
		}); err != nil {
			t.Fatal(err)
		}
	}
	if mock.hit.Load() != 0 {
		t.Fatalf("unauthorized Telegram user caused %d API calls", mock.hit.Load())
	}

	// Opening auto:mode must NOT display controlled_auto as ready; its button must route to modeinfo.
	if err := bot.HandleUpdate(context.Background(), callback("auto:mode")); err != nil {
		t.Fatal(err)
	}
	modeTxt, modeKB := lastTelegramResponse(t, mock)
	if !strings.Contains(modeKB, `"callback_data":"auto:modeinfo:controlled_auto"`) {
		t.Fatalf("ineligible controlled_auto must expose info callback instead of direct activation: %s", modeKB)
	}
	if strings.Contains(modeKB, `"callback_data":"auto:setmode:controlled_auto"`) || strings.Contains(modeKB, `"callback_data":"auto:confirmmode:controlled_auto"`) {
		t.Fatalf("ineligible controlled_auto must never offer activation button: %s", modeKB)
	}
	if !strings.Contains(modeTxt, "غیرفعال") || !strings.Contains(modeTxt, "controlled_auto_authorized_by") {
		t.Fatalf("expected Persian readiness explanation and config guidance in auto:mode, got:\n%s", modeTxt)
	}

	// Clicking modeinfo OR forcing auto:setmode:controlled_auto MUST NOT return raw English error,
	// must explain missing prerequisites + config guidance in Persian, and keep user inside Autopilot.
	for _, cb := range []string{"auto:modeinfo:controlled_auto", "auto:setmode:controlled_auto"} {
		if err := bot.HandleUpdate(context.Background(), callback(cb)); err != nil {
			t.Fatalf("%s error: %v", cb, err)
		}
		txt, kb := lastTelegramResponse(t, mock)
		if strings.Contains(txt, "controlled_auto requires non-empty automation.controlled_auto_authorized_by in config") {
			t.Fatalf("%s leaked raw English config error:\n%s", cb, txt)
		}
		if !strings.Contains(txt, "controlled_auto") || !strings.Contains(txt, "controlled_auto_authorized_by") || !strings.Contains(txt, "config.yaml") {
			t.Fatalf("%s missing Persian guidance and config reference:\n%s", cb, txt)
		}
		if !strings.Contains(kb, `"callback_data":"ux:autopilot"`) {
			t.Fatalf("%s ejected admin out of Autopilot navigation: %s", cb, kb)
		}
		if got := rt.Orchestrator.CurrentMode(); got != automation.ModeApproval {
			t.Fatalf("failed controlled_auto attempt mutated mode to %q", got)
		}
	}

	// 2. Authorized configuration with optional n8n & AI unavailable: eligible & confirmation works.
	deadSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {}))
	deadURL := deadSrv.URL
	deadSrv.Close()

	mock2, st2, cfg2, rt2, bot2 := setupAutopilotBotFixture(t, "admin:42", automation.ModeApproval)
	cfg2.N8N.Enabled = true
	cfg2.N8N.BaseURL = deadURL
	cfg2.N8N.AllowInsecureLoopback = true
	cfg2.AI.Enabled = true
	cfg2.AI.APIBaseURL = deadURL
	bot2.deps.N8NHealth = func(context.Context) orchestration.OrchestrationHealth {
		return orchestration.OrchestrationHealth{Enabled: true, BaseURL: deadURL, Reachable: false, CheckedAt: time.Now().UTC(), Error: "connection refused"}
	}

	if err := bot2.HandleUpdate(context.Background(), callback("auto:mode")); err != nil {
		t.Fatal(err)
	}
	_, kbReady := lastTelegramResponse(t, mock2)
	if !strings.Contains(kbReady, `"callback_data":"auto:confirmmode:controlled_auto"`) {
		t.Fatalf("authorized setup should offer confirmation callback even when optional n8n/AI are unavailable: %s", kbReady)
	}

	if err := bot2.HandleUpdate(context.Background(), callback("auto:confirmmode:controlled_auto")); err != nil {
		t.Fatal(err)
	}
	confTxt, confKB := lastTelegramResponse(t, mock2)
	if !strings.Contains(confTxt, "تایید فعال‌سازی") || !strings.Contains(confKB, `"callback_data":"auto:setmode:controlled_auto"`) {
		t.Fatalf("confirmation view missing expected prompt/button: %s | %s", confTxt, confKB)
	}

	if err := bot2.HandleUpdate(context.Background(), callback("auto:setmode:controlled_auto")); err != nil {
		t.Fatal(err)
	}
	doneTxt, _ := lastTelegramResponse(t, mock2)
	if !strings.Contains(doneTxt, "تغییر یافت") || rt2.Orchestrator.CurrentMode() != automation.ModeControlledAuto {
		t.Fatalf("expected controlled_auto activated and persisted, mode=%q text=\n%s", rt2.Orchestrator.CurrentMode(), doneTxt)
	}
	if persisted, _ := st2.Setting(automation.SettingAutomationMode); persisted != automation.ModeControlledAuto {
		t.Fatalf("expected persisted mode controlled_auto, got %q", persisted)
	}
	_ = st
}

func TestAutopilotTelegramHandlesEmergencyMismatchPersistenceAndCycleErrors(t *testing.T) {
	mock, st, cfg, rt, bot := setupAutopilotBotFixture(t, "admin:42", automation.ModeShadow)

	// Mode mismatch: persisted approval while config says shadow.
	if err := rt.Orchestrator.SetMode(automation.ModeApproval, "tg-admin:42"); err != nil {
		t.Fatal(err)
	}
	if err := bot.HandleUpdate(context.Background(), callback("ux:autopilot")); err != nil {
		t.Fatal(err)
	}
	autoTxt, _ := lastTelegramResponse(t, mock)
	if !strings.Contains(autoTxt, "متفاوت") && !strings.Contains(autoTxt, "هشدار") {
		t.Fatalf("expected mismatch notice in ux:autopilot, got:\n%s", autoTxt)
	}

	// Emergency stop blocks controlled_auto with clear Persian explanation.
	if err := rt.Orchestrator.EngageEmergencyStop("tg-admin:42", "maintenance"); err != nil {
		t.Fatal(err)
	}
	if err := bot.HandleUpdate(context.Background(), callback("auto:setmode:controlled_auto")); err != nil {
		t.Fatal(err)
	}
	stopTxt, _ := lastTelegramResponse(t, mock)
	if !strings.Contains(stopTxt, "توقف اضطراری") {
		t.Fatalf("expected Persian emergency stop notice, got:\n%s", stopTxt)
	}
	_ = rt.Orchestrator.ReleaseEmergencyStop("tg-admin:42", true)

	// Persistence failure shows Persian failure notice and keeps mode unchanged.
	rawDB, err := sql.Open("sqlite", cfg.Storage.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	defer rawDB.Close()
	if _, err := rawDB.Exec(`CREATE TRIGGER deny_tg_mode BEFORE UPDATE ON settings WHEN NEW.key='automation_mode' BEGIN SELECT RAISE(ABORT, 'sqlite readonly'); END;`); err != nil {
		t.Fatal(err)
	}
	if err := bot.HandleUpdate(context.Background(), callback("auto:setmode:controlled_auto")); err != nil {
		t.Fatal(err)
	}
	failTxt, _ := lastTelegramResponse(t, mock)
	if !strings.Contains(failTxt, "ذخیره") && !strings.Contains(failTxt, "ناموفق") {
		t.Fatalf("expected Persian persistence error notice, got:\n%s", failTxt)
	}
	if rt.Orchestrator.CurrentMode() != automation.ModeApproval {
		t.Fatalf("expected mode preserved at approval on persistence error, got %q", rt.Orchestrator.CurrentMode())
	}

	// Revoked authorization across restart + RunCycle diagnostic both surface cleanly in Telegram Persian UX.
	if _, derr := rawDB.Exec(`DROP TRIGGER deny_tg_mode;`); derr != nil {
		t.Fatal(derr)
	}
	if serr := st.SetSetting(automation.SettingAutomationMode, automation.ModeControlledAuto); serr != nil {
		t.Fatal(serr)
	}
	if serr := st.SetSetting(automation.SettingLastCycleDiagnostic, `{"at":"2026-12-06T10:00:00Z","failed":1,"total":2,"service_id":"svc-1","summary_en":"1/2 failed","summary_fa":"خطا در ارزیابی ۱ از ۲ سرویس"}`); serr != nil {
		t.Fatal(serr)
	}
	cfg.Automation.ControlledAutoAuthorizedBy = ""
	rtRevoked, err := automation.NewRuntime(cfg, st)
	if err != nil {
		t.Fatal(err)
	}
	defer rtRevoked.Close()
	rtRevoked.SetConfigPath(filepath.Join(filepath.Dir(cfg.Storage.DBPath), "config.yaml"))
	bot.deps.Automation = rtRevoked.Orchestrator
	bot.deps.Readiness = rtRevoked.Readiness
	bot.deps.AutomationConfig = cfg.Automation
	bot.deps.Dashboard = func(ctx context.Context) dashboard.Model { return rtRevoked.BuildDashboard(ctx, "v1.9.1") }

	if err := bot.HandleUpdate(context.Background(), callback("ux:autopilot")); err != nil {
		t.Fatal(err)
	}
	revTxt, _ := lastTelegramResponse(t, mock)
	if !strings.Contains(revTxt, "تنزل یافت") || !strings.Contains(revTxt, "خطای آخرین چرخه پایش") {
		t.Fatalf("expected revoked authorization & cycle diagnostic notice in ux:autopilot, got:\n%s", revTxt)
	}

	// Dashboard surfaces separated monitoring, app health, freshness, trust, and readiness without leaking secrets.
	if err := bot.HandleUpdate(context.Background(), callback("ux:dash")); err != nil {
		t.Fatal(err)
	}
	dashTxt, dashKB := lastTelegramResponse(t, mock)
	for _, want := range []string{"زیرساخت پایش", "سلامت واقعی سرویس/اپ", "تازگی شواهد", "آمادگی اتوپایلت"} {
		if !strings.Contains(dashTxt, want) {
			t.Fatalf("dashboard missing %q in:\n%s", want, dashTxt)
		}
	}
	if strings.Contains(dashTxt, "sk-secret-api-key") || strings.Contains(dashTxt, "n8n-signing-secret") || strings.Contains(dashTxt, "198.51.100.1") {
		t.Fatalf("dashboard leaked secret or IP:\n%s", dashTxt)
	}
	// Primary menu check remains intact on /start.
	if err := bot.HandleUpdate(context.Background(), Update{
		UpdateID: 77, Message: &Message{MessageID: 77, Chat: Chat{ID: 42}, Text: "/start"},
	}); err != nil {
		t.Fatal(err)
	}
	_, startKB := lastTelegramResponse(t, mock)
	for _, sec := range []string{"داشبورد", "اتوپایلت هوشمند", "اینباندها و سرورها", "کیفیت اپراتورها", "گزارش عملیات", "تنظیمات", "توقف اضطراری"} {
		if !strings.Contains(startKB, sec) {
			t.Fatalf("start keyboard missing primary button %q: %s", sec, startKB)
		}
	}
	_ = dashKB
	_ = st
}
