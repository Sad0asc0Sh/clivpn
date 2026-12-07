package tgbot

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"clivpn/internal/config"
	"clivpn/internal/storage"
)

func TestMilestone3ViewsRequireAdminAndRenderEightPersianViewsWithoutMutation(t *testing.T) {
	mock := newMockTelegram(t)
	st := testStore(t)

	now := time.Now().UTC()
	_ = st.UpsertCoreInventory(storage.CoreInventoryRecord{
		InventoryID: "core_binary:xray-core", ComponentKind: "core_binary", CoreFamily: "xray-core",
		ComponentName: "xray", Version: "1.8.24", BinarySHA256: "abcdef1234567890", DigestVerified: true,
		EvidenceSource: "local_binary_inspection", Available: false, UnavailableReason: "binary_not_found",
		DiscoveredAt: now, ExpiresAt: now.Add(24 * time.Hour),
	})
	_ = st.CreateLabProfileRevision(storage.LabProfileRevisionRecord{
		ProfileID: "prof-tg-1", Revision: 1, Label: "Lab XHTTP", CoreFamily: "xray-core",
		CoreVersion: "1.8.24", Protocol: "VLESS", Transport: "XHTTP", SchemaVersion: "lab-profile/v1",
		ConfigDigest: "sha256:testdigest", LabEnvironment: "isolated-local",
		CreatedAt: now, CreatedSource: "cli", Status: "SCHEMA_VALIDATED", PayloadJSON: `{}`,
	})
	_ = st.SaveLabRun(storage.LabRunRecord{
		LabRunID: "run-tg-1", ProfileID: "prof-tg-1", ProfileRevision: 1, ConfigDigest: "sha256:testdigest",
		Status: "UNAVAILABLE", ExecutionKind: "runtime_unavailable", CoreFamily: "xray-core",
		CleanupVerified: true, StartedAt: now, CompletedAt: now,
	})

	bot, err := New(Config{
		Token: "TEST", APIBaseURL: mock.srv.URL, AdminChatIDs: []int64{42},
		Language: "fa", Version: "v1.6.0",
	}, Dependencies{
		Store:            st,
		CapabilityConfig: config.Default().Capability,
		LabConfig:        config.Default().Lab,
	})
	if err != nil {
		t.Fatalf("tgbot.New: %v", err)
	}

	views := []struct {
		cb   string
		want string
	}{
		{"m3:menu", "هوش پروتکل، قابلیت‌ها و آزمایشگاه ایزوله"},
		{"m3:inventory", "موجودی هسته و پنل"},
		{"m3:caps", "خلاصه فهرست قابلیت‌های پروتکل"},
		{"m3:matrix", "ماتریس پشتیبانی پروتکل/ترنسپورت"},
		{"m3:mtu", "هیچ تنظیم سراسری MTU"},
		{"m3:profiles", "پروفایل‌های تغییرناپذیر آزمایشگاه"},
		{"m3:lab", "وضعیت آزمایشگاه ایزوله و ۷ مرحله اعتبارسنجی"},
		{"m3:provenance", "اصالت و طبقه‌بندی مسیر اندازه‌گیری"},
		{"m3:readiness", "آمادگی و پوشش واقعی ISPهای ایران"},
	}

	// Non-admin callbacks MUST be ignored with zero Bot API calls.
	for _, v := range views {
		unauth := Update{UpdateID: 20, CallbackQuery: &CallbackQuery{
			ID: "cb-unauth-" + v.cb, Data: v.cb, Message: &Message{MessageID: 1, Chat: Chat{ID: 999}},
		}}
		if err := bot.HandleUpdate(context.Background(), unauth); err != nil {
			t.Fatalf("HandleUpdate unauth %s: %v", v.cb, err)
		}
	}
	if mock.hit.Load() != 0 {
		t.Fatalf("expected 0 Bot API calls for unauthorized user, got %d", mock.hit.Load())
	}

	// Admin callbacks MUST render Persian read-only views with ZERO production mutation callbacks.
	for _, v := range views {
		if err := bot.HandleUpdate(context.Background(), callback(v.cb)); err != nil {
			t.Fatalf("callback %s error: %v", v.cb, err)
		}
		reqs := mock.requests()
		last := reqs[len(reqs)-1]
		txt := fmt.Sprint(last.body["text"])
		if !strings.Contains(txt, v.want) {
			t.Fatalf("callback %s missing %q in:\n%s", v.cb, v.want, txt)
		}
		rawKB, _ := json.Marshal(last.body["reply_markup"])
		for _, forbidden := range []string{`"apply:`, `"diff:`, `"rollback:`, `"reconcile"`, `"pause"`, `"resume"`} {
			if strings.Contains(string(rawKB), forbidden) {
				t.Fatalf("milestone 3 view %s leaked mutation callback %s: %s", v.cb, forbidden, string(rawKB))
			}
		}
	}
}
