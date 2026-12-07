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

func TestMilestone4TelegramViewsRequireAdminAndNeverMutateProduction(t *testing.T) {
	mock := newMockTelegram(t)
	st := testStore(t)
	now := time.Now().UTC()

	_ = st.UpsertLabRuntimeArtifact(storage.LabRuntimeArtifactRecord{
		ArtifactID: "art_m4_xray", CoreFamily: "xray-core", Version: "26.11.9", Platform: "linux", Arch: "amd64",
		SourceType: "approved_upstream", SHA256: strings.Repeat("a", 64), ExpectedSHA256: strings.Repeat("a", 64),
		Verified: true, VerifiedAt: now,
	})
	_ = st.SaveLabRun(storage.LabRunRecord{
		LabRunID: "run-m4-tg", ProfileID: "prof-tg-m4", ProfileRevision: 1, ConfigDigest: "dig-1",
		Status: "PASSED", ExecutionKind: "real_core_runtime", CoreFamily: "xray-core", CoreVersion: "26.11.9",
		RealRuntimeValidated: true, CleanupVerified: true, StartedAt: now, CompletedAt: now,
	})
	_ = st.SaveLabKnowledge(storage.LabKnowledgeRecord{
		KnowledgeID: "kn-run-m4-tg", LabRunID: "run-m4-tg", ProfileID: "prof-tg-m4", ProfileRevision: 1,
		CoreFamily: "xray-core", CoreVersion: "26.11.9", IsolationBackend: "docker", RealRuntimeValidated: true,
		Verdict: "PASSED", MTUVerdict: "MTU_COMPATIBLE", DLGoodputMbps: 210.5, ULGoodputMbps: 145.2, RTTP50Ms: 1.8, JitterMs: 0.2, ObservedAt: now,
	})
	_ = st.SaveLabMTUAssessment(storage.LabMTUAssessmentRecord{
		AssessmentID: "mtu-m4-tg", LabRunID: "run-m4-tg", CoreFamily: "xray-core", Protocol: "VLESS", Transport: "WebSocket",
		RecommendedCeiling: 1420, Verdict: "MTU_COMPATIBLE", ProbeVerified: true, AssessedAt: now,
	})

	bot, err := New(Config{
		Token: "TEST", APIBaseURL: mock.srv.URL, AdminChatIDs: []int64{42},
		Language: "fa", Version: "v1.7.0",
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
		{"m4:menu", "آزمایشگاه اعتبارسنجی واقعی و پژوهش ایزوله"},
		{"m4:runtimes", "باینری‌های هسته آزمایشگاهی"},
		{"m4:knowledge", "دانش آزمایشگاه پژوهش پروفایل‌ها"},
		{"m4:mtu", "ارزیابی سازگاری MTU در آزمایشگاه"},
		{"m4:readiness", "بدون اندازه‌گیری واقعی اپراتور"},
	}

	// Non-admin must receive zero responses.
	for _, v := range views {
		unauth := Update{UpdateID: 30, CallbackQuery: &CallbackQuery{
			ID: "cb-m4-unauth-" + v.cb, Data: v.cb, Message: &Message{MessageID: 1, Chat: Chat{ID: 777}},
		}}
		if err := bot.HandleUpdate(context.Background(), unauth); err != nil {
			t.Fatalf("HandleUpdate unauth %s: %v", v.cb, err)
		}
	}
	if mock.hit.Load() != 0 {
		t.Fatalf("unauthorized user triggered %d Bot API calls", mock.hit.Load())
	}

	for _, v := range views {
		if err := bot.HandleUpdate(context.Background(), callback(v.cb)); err != nil {
			t.Fatalf("callback %s error: %v", v.cb, err)
		}
		reqs := mock.requests()
		last := reqs[len(reqs)-1]
		txt := fmt.Sprint(last.body["text"])
		if !strings.Contains(txt, v.want) {
			t.Fatalf("view %s missing %q in:\n%s", v.cb, v.want, txt)
		}
		rawKB, _ := json.Marshal(last.body["reply_markup"])
		for _, forbidden := range []string{`"apply:`, `"diff:`, `"rollback:`, `"reconcile"`, `"pause"`, `"resume"`} {
			if strings.Contains(string(rawKB), forbidden) {
				t.Fatalf("milestone 4 view %s leaked mutation callback %s: %s", v.cb, forbidden, string(rawKB))
			}
		}
	}
}
