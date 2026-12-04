package tgbot

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"clivpn/internal/benchmark"
	"clivpn/internal/config"
	"clivpn/internal/optimizer"
	"clivpn/internal/storage"
)

func seedBenchmarkTGData(t *testing.T, st *storage.Store) {
	t.Helper()
	now := time.Now().UTC()
	for i, id := range []string{"ag-tg-1", "ag-tg-2"} {
		sum := sha256.Sum256([]byte(id + "-secret"))
		if err := st.UpsertBenchmarkAgent(storage.BenchmarkAgent{
			AgentID:            id,
			Name:               "Irancell Agent " + string(rune('1'+i)),
			TokenHash:          hex.EncodeToString(sum[:]),
			EnrollmentStatus:   "enrolled",
			ExpectedISP:        benchmark.ISPIrancell,
			ObservedISP:        benchmark.ISPIrancell,
			ObservedASN:        44244,
			Region:             "Tehran",
			AccessType:         string(benchmark.AccessMobile),
			AccessTypeVerified: true,
			LastHeartbeat:      now,
			CreatedAt:          now,
			UpdatedAt:          now,
		}); err != nil {
			t.Fatalf("seed agent: %v", err)
		}
	}
	if err := st.UpsertBenchmarkEndpoint(storage.BenchmarkEndpoint{
		EndpointID: "ep-de", BaseURL: "https://bench.example.com", Purpose: "both", Enabled: true,
		MaxConcurrency: 2, MaxDownloadMB: 16, MaxUploadMB: 16, DailyBudgetMB: 512, CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("seed endpoint: %v", err)
	}
	if err := st.CreateBenchmarkJob(storage.BenchmarkJob{
		JobID: "job-tg-active", AgentID: "ag-tg-1", EndpointID: "ep-de",
		NodeID: "node-de", InboundID: 1, JobKind: string(benchmark.JobCombinedSpeed),
		WorkloadID: "wl-1", WorkloadVersion: benchmark.DefaultWorkloadVersion,
		State: "pending", ByteBudget: 1 << 20, CreatedAt: now,
	}); err != nil {
		t.Fatalf("seed job: %v", err)
	}
	if err := st.CreateBenchmarkJob(storage.BenchmarkJob{
		JobID: "job-tg-done", AgentID: "ag-tg-1", EndpointID: "ep-de",
		NodeID: "node-de", InboundID: 1, ConfigRevision: "rev-1",
		Protocol: "vless", Transport: "xhttp", Security: "reality",
		JobKind: string(benchmark.JobCombinedSpeed), WorkloadID: "wl-1", WorkloadVersion: benchmark.DefaultWorkloadVersion,
		State: "completed", ByteBudget: 2 << 20, BytesUsed: 1 << 20, CreatedAt: now.Add(-time.Hour),
	}); err != nil {
		t.Fatalf("seed done job: %v", err)
	}
	_, _, err := st.InsertBenchmarkResult(storage.BenchmarkResultRecord{
		ResultID: "res-tg-1", JobID: "job-tg-done", AgentID: "ag-tg-1", EndpointID: "ep-de",
		SchemaVersion: benchmark.ResultSchemaVersion, PayloadSHA256: "sha1",
		EvidenceSource: string(benchmark.SourceActiveBenchmark),
		NodeID:         "node-de", InboundID: 1, ConfigRevision: "rev-1",
		Protocol: "vless", Transport: "xhttp", Security: "reality",
		WorkloadID: "wl-1", WorkloadVersion: benchmark.DefaultWorkloadVersion,
		ISPFamily: benchmark.ISPIrancell, ASN: 44244, Region: "Tehran", AccessType: string(benchmark.AccessMobile),
		MeasuredAt: now.Add(-5 * time.Minute), ReceivedAt: now.Add(-5 * time.Minute),
		WindowStart: now.Add(-6 * time.Minute), WindowEnd: now.Add(-5 * time.Minute),
		Parallelism: 1, Attempts: 15, Successes: 15, Completed: 15,
		DLGoodputMbps: 65, DLGoodputState: string(optimizer.MetricMeasured),
		ULGoodputMbps: 28, ULGoodputState: string(optimizer.MetricMeasured),
		RTTP50Ms: 80, RTTP50State: string(optimizer.MetricMeasured),
		RTTP95Ms: 110, RTTP95State: string(optimizer.MetricMeasured),
		JitterMs: 5, JitterState: string(optimizer.MetricMeasured),
		PacketLossState: string(optimizer.MetricUnsupported), RetransState: string(optimizer.MetricUnsupported),
		ValidationStatus: benchmark.ValidationValid,
	}, nil)
	if err != nil {
		t.Fatalf("seed result: %v", err)
	}
}

func TestBenchmarkViewsRequireAdminAndRenderEightPersianViewsWithoutMutation(t *testing.T) {
	mock := newMockTelegram(t)
	st := testStore(t)
	seedBenchmarkTGData(t, st)

	bCfg := config.Default().Benchmark
	bot, err := New(Config{
		Token: "TEST", APIBaseURL: mock.srv.URL, AdminChatIDs: []int64{42},
		Language: "fa", Version: "v1.5.0",
	}, Dependencies{
		Store:           st,
		Remediation:     nil, // proves no remediation write API is required or touched
		BenchmarkConfig: bCfg,
	})
	if err != nil {
		t.Fatalf("tgbot.New: %v", err)
	}

	// Non-admin chat ID must receive zero Bot API responses on every bench callback including stop.
	for _, data := range []string{"bench:menu", "bench:agents", "bench:stop_exec"} {
		unauth := Update{UpdateID: 10, CallbackQuery: &CallbackQuery{
			ID: "cb-unauth", Data: data, Message: &Message{MessageID: 1, Chat: Chat{ID: 999}},
		}}
		if err := bot.HandleUpdate(context.Background(), unauth); err != nil {
			t.Fatal(err)
		}
	}
	if mock.hit.Load() != 0 {
		t.Fatalf("expected 0 Bot API calls for unauthorized user, got %d", mock.hit.Load())
	}

	views := []struct {
		cb   string
		want string
	}{
		{"bench:menu", "سامانه اندازه‌گیری هوشمند AIO"},
		{"bench:agents", "وضعیت آزمایشگرها"},
		{"bench:coverage", "پوشش اندازه‌گیری اپراتورها"},
		{"bench:speed", "کیفیت دانلود و آپلود"},
		{"bench:gaming", "کیفیت Gaming"},
		{"bench:validity", "اعتبار داده‌ها"},
		{"bench:history", "تاریخچه آزمایش‌ها"},
		{"bench:resources", "مصرف منابع آزمایش‌ها"},
		{"bench:stop_confirm", "توقف آزمایش‌های فعال"},
		{"bench:stop_exec", "توقف آزمایش‌های فعال انجام شد"},
	}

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
		// Ensure NO production mutation callbacks appear anywhere in benchmark keyboards.
		rawKB, _ := json.Marshal(last.body["reply_markup"])
		for _, forbidden := range []string{`"apply:`, `"diff:`, `"rollback:`} {
			if strings.Contains(string(rawKB), forbidden) {
				t.Fatalf("benchmark view %s leaked mutation callback %s: %s", v.cb, forbidden, string(rawKB))
			}
		}
	}

	// Verify bench:stop_exec paused scheduler and cancelled pending job without touching production.
	paused, _ := st.Setting("benchmark_paused")
	if paused != "1" {
		t.Fatalf("expected benchmark_paused=1 after stop_exec, got %q", paused)
	}
	j, _ := st.BenchmarkJobByID("job-tg-active")
	if j.State != "cancelled" {
		t.Fatalf("expected job-tg-active cancelled, got %s", j.State)
	}
}
