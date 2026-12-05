package tgbot

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"clivpn/internal/ai"
	"clivpn/internal/automation"
	"clivpn/internal/config"
	"clivpn/internal/dnsmanager"
	"clivpn/internal/orchestration"
	"clivpn/internal/storage"
)

func TestMilestone5TelegramAutomationCenterAdminAndSafety(t *testing.T) {
	mock := newMockTelegram(t)
	st := testStore(t)
	now := time.Date(2026, 12, 5, 17, 0, 0, 0, time.UTC)

	cfg := config.Default()
	cfg.Automation.Enabled = true
	cfg.Automation.Mode = automation.ModeApproval
	cfg.Automation.ConfirmWindows = 2
	cfg.Automation.MinIndependentObservations = 2
	cfg.Automation.MaxEvidenceAgeSeconds = 600
	cfg.Automation.PlanTTLSeconds = 900
	cfg.Automation.SnapshotKeyPath = t.TempDir() + "/snap.key"
	cfg.DNSManager.Enabled = true
	cfg.DNSManager.Provider = "mock"
	cfg.DNSManager.AllowedZones = []string{"example.com"}

	ep := storage.ServiceEndpointRecord{
		ServiceID: "svc-tg-1", DNSZone: "example.com", RecordID: "rec-tg", RecordName: "tg.example.com",
		RecordType: "A", CurrentDestination: "203.0.113.10", ApprovedBackups: []string{"203.0.113.20"},
		CertSNI: "*.example.com", CertValidUntil: now.Add(30 * 24 * time.Hour), CertCompatible: true,
		OwnershipVerified: true, Authorized: true, UpdatedAt: now,
	}
	_ = st.UpsertServiceEndpoint(ep)

	mp := dnsmanager.NewMockProvider([]string{"example.com"})
	mp.SeedRecord(dnsmanager.DNSRecord{
		ID: "rec-tg", Zone: "example.com", Name: "tg.example.com", Type: "A",
		Content: "203.0.113.10", TTL: 60, OwnerTag: "clivpn-managed",
	})
	dnsEng := dnsmanager.NewEngine(st, mp, nil, stubDNSHealth{}, func() (bool, string, error) {
		p, _ := st.Setting(automation.SettingDNSPaused)
		return p == "true", "paused", nil
	}, dnsmanager.EngineConfig{
		Enabled:            true,
		AllowedZones:       []string{"example.com"},
		ManagedRecordOwner: "clivpn-managed",
		SnapshotKeyPath:    cfg.Automation.SnapshotKeyPath,
	}, func() time.Time { return now })

	orch := automation.NewOrchestrator(cfg, st, dnsEng, nil, ai.New(ai.Config{Enabled: false, Language: "fa"}, nil), nil, func() time.Time { return now })
	res, err := orch.EvaluateObservations(context.Background(), ep, []automation.Observation{
		{SourceID: "s1", ObservedAt: now.Add(-10 * time.Second), ProbeInfraHealthy: true, NodeOnline: true, DNSResolvedOK: true, DNSConsistent: true, TCPConnectOK: false},
		{SourceID: "s2", ObservedAt: now.Add(-5 * time.Second), ProbeInfraHealthy: true, NodeOnline: true, DNSResolvedOK: true, DNSConsistent: true, TCPConnectOK: false},
	}, nil)
	if err != nil || !res.Detected || res.Plan == nil {
		t.Fatalf("expected incident+plan fixture, got res=%+v err=%v", res, err)
	}

	bot, err := New(Config{
		Token: "TEST_TOKEN", APIBaseURL: mock.srv.URL, AdminChatIDs: []int64{42},
		Language: "fa", Version: "v1.9.0",
	}, Dependencies{
		Store:            st,
		Automation:       orch,
		AutomationConfig: cfg.Automation,
		DNSConfig:        cfg.DNSManager,
		N8NConfig:        cfg.N8N,
		N8NHealth: func(_ context.Context) orchestration.OrchestrationHealth {
			return orchestration.OrchestrationHealth{Enabled: false, Reachable: false}
		},
	})
	if err != nil {
		t.Fatalf("tgbot.New: %v", err)
	}

	views := []struct {
		cb   string
		want string
	}{
		{"auto:menu", "مرکز اتوماسیون، بازیابی سرویس و DNS"},
		{"auto:incidents", "حوادث شناسایی‌شده سرویس‌ها"},
		{"auto:plans", "طرح‌های بازیابی و صف تایید"},
		{"auto:dns", "وضعیت سرویس‌ها و رکوردهای مدیریت‌شده DNS"},
		{"auto:n8n", "وضعیت یکپارچه‌سازی n8n خودمیزبان"},
		{"auto:mode", "حالت سیاست اتوماسیون"},
		{"auto:audit", "عملیات تراکنشی DNS و گزارش‌های ممیزی"},
		{"auto:ai:" + res.Incident.IncidentID, "گزارش تشخیصی هوش مصنوعی"},
	}

	// Non-admin chat IDs MUST receive zero API calls across all M5 actions/views.
	for _, cbData := range []string{"auto:menu", "auto:pause:global", "auto:approve:" + res.Plan.PlanID} {
		unauth := Update{UpdateID: 100, CallbackQuery: &CallbackQuery{
			ID: "cb-unauth", Data: cbData, Message: &Message{MessageID: 1, Chat: Chat{ID: 9999}},
		}}
		if err := bot.HandleUpdate(context.Background(), unauth); err != nil {
			t.Fatal(err)
		}
	}
	if mock.hit.Load() != 0 {
		t.Fatalf("unauthorized user triggered %d Bot API calls", mock.hit.Load())
	}

	for _, v := range views {
		if err := bot.HandleUpdate(context.Background(), callback(v.cb)); err != nil {
			t.Fatalf("callback %s failed: %v", v.cb, err)
		}
		reqs := mock.requests()
		txt := fmt.Sprint(reqs[len(reqs)-1].body["text"])
		if !strings.Contains(txt, v.want) {
			t.Fatalf("view %s missing %q in:\n%s", v.cb, v.want, txt)
		}
		if strings.Contains(txt, "TEST_TOKEN") {
			t.Fatalf("telegram output leaked bot token: %s", txt)
		}
	}

	// Pause global -> approve executes blocked, resume -> approve+execute succeeds -> rollback succeeds!
	_ = bot.HandleUpdate(context.Background(), callback("auto:pause:global"))
	_ = bot.HandleUpdate(context.Background(), callback("auto:resume:global"))
	if err := bot.HandleUpdate(context.Background(), callback("auto:approve:"+res.Plan.PlanID)); err != nil {
		t.Fatal(err)
	}
	reqs := mock.requests()
	approveTxt := fmt.Sprint(reqs[len(reqs)-1].body["text"])
	if !strings.Contains(approveTxt, "طرح بازیابی تایید و اجرا شد") {
		t.Fatalf("expected approval execution confirmation, got:\n%s", approveTxt)
	}

	ops, _ := st.ListAutomationOperations("svc-tg-1", 5)
	if len(ops) == 0 || ops[0].Status != storage.AutoStateRecovered {
		t.Fatalf("expected recovered op in DB, got %+v", ops)
	}
	if err := bot.HandleUpdate(context.Background(), callback("auto:rollback:"+ops[0].OperationID)); err != nil {
		t.Fatal(err)
	}
	opsAfter, _ := st.ListAutomationOperations("svc-tg-1", 5)
	if opsAfter[0].Status != storage.AutoStateRolledBack {
		t.Fatalf("expected rolled_back after telegram rollback callback, got %+v", opsAfter[0])
	}
}

type stubDNSHealth struct{}

func (stubDNSHealth) CheckServiceHealth(_ context.Context, _ storage.ServiceEndpointRecord, host, dest string) dnsmanager.HealthCheckResult {
	return dnsmanager.HealthCheckResult{Healthy: true, TargetHost: host, TargetDest: dest, TLSCertValid: true, HTTPStatus: 200}
}
