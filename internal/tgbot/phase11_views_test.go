package tgbot

import (
	"context"
	"strings"
	"testing"

	"clivpn/internal/config"
)

func TestPhase11_7_ControlCenterReportsAvailabilityHonestly(t *testing.T) {
	mock := newMockTelegram(t)
	st := testStore(t)
	cfg := config.Default()

	bot, err := New(Config{
		Token: "TEST_TOKEN", APIBaseURL: mock.srv.URL, AdminChatIDs: []int64{42},
		Language: "fa", Version: "v1.12.5",
	}, Dependencies{
		Store:            st,
		AutomationConfig: cfg.Automation,
		DNSConfig:        cfg.DNSManager,
		AIConfig:         cfg.AI,
		LabConfig:        cfg.Lab,
	})
	if err != nil {
		t.Fatalf("tgbot.New: %v", err)
	}
	if err := bot.HandleUpdate(context.Background(), callback("auto:phase11")); err != nil {
		t.Fatalf("auto:phase11: %v", err)
	}
	var text string
	for _, r := range mock.requests() {
		if strings.HasSuffix(r.method, "sendMessage") || strings.HasSuffix(r.method, "editMessageText") {
			if s, ok := r.body["text"].(string); ok {
				text = s
			}
		}
	}
	if text == "" {
		t.Fatal("expected a Telegram message")
	}
	for _, want := range []string{
		"مرکز کنترل پیوسته اتوپایلوت",
		"پایش پیوسته",
		"حوادث فعال",
		"کیفیت و تازگی شواهد",
		"گزارش کارایی",
		"تشخیص‌های ساختاریافته AI",
		"دامنه منابع مجاز",
		"طرح‌های بازیابی در انتظار",
		"اعتبارسنجی آزمایشگاهی و میدانی",
		"تاریخچه اجرا و بازگشت",
		"حافظه تصمیم",
		"توقف اضطراری",
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("control center missing %q:\n%s", want, text)
		}
	}
	// Unavailable functions must be labeled, not presented as operational.
	if !strings.Contains(text, "BLOCKED") {
		t.Fatalf("missing field evidence must be shown as BLOCKED, not operational:\n%s", text)
	}
	if !strings.Contains(text, "هنوز اجرا نشده") {
		t.Fatalf("missing reliability snapshot must be reported as not-yet-run:\n%s", text)
	}
	if !strings.Contains(text, "shadow") || !strings.Contains(text, "auto_apply=false") {
		t.Fatalf("safety posture must be visible:\n%s", text)
	}
}
