package tgbot

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"clivpn/internal/automation"
	"clivpn/internal/config"
	"clivpn/internal/orchestration"
	"clivpn/internal/storage"
)

func TestPhase6TelegramN8NStatusRequeueAndVersionMismatch(t *testing.T) {
	mock := newMockTelegram(t)
	st := testStore(t)
	now := time.Date(2026, 12, 8, 11, 0, 0, 0, time.UTC)

	cfg := config.Default()
	cfg.N8N.Enabled = true
	cfg.N8N.BaseURL = "https://n8n.dgkkala.ir:5678"

	_, _, err := st.CreateWorkflowExecutionIdempotent(storage.WorkflowExecutionRecord{
		ExecutionID:     "wfexec-tg-1",
		OperationID:     "op-tg-1",
		WorkflowName:    orchestration.WorkflowIncidentNotification,
		IdempotencyKey:  "tg-idemp-1",
		EventID:         "evt-tg-1",
		EventType:       orchestration.EventServiceQualityMonitored,
		SchemaVersion:   orchestration.EventSchemaVersion,
		WorkflowVersion: orchestration.BundledWorkflowVersion,
		Status:          "failed",
		DeadLetteredAt:  now,
		CreatedAt:       now,
		UpdatedAt:       now,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := st.EnqueueOrCoalesceOutbox(storage.AutomationOutboxRecord{
		OutboxID:        "obx-tg-dl",
		OperationID:     "op-tg-1",
		ExecutionID:     "wfexec-tg-1",
		WorkflowName:    orchestration.WorkflowIncidentNotification,
		EventType:       orchestration.EventServiceQualityMonitored,
		IdempotencyKey:  "tg-idemp-1",
		PayloadJSON:     "{}",
		Status:          "dead_letter",
		Priority:        1,
		CoalescedCount:  3,
		RetryCount:      3,
		MaxRetries:      3,
		WorkflowVersion: orchestration.BundledWorkflowVersion,
		NextAttemptAt:   now,
		LastError:       "n8n temporarily unreachable",
		CreatedAt:       now,
		UpdatedAt:       now,
	}, 0, 50); err != nil {
		t.Fatal(err)
	}

	requeueCalled := false
	flushCalled := false
	bot, err := New(Config{
		Token:        "TEST_TOKEN",
		APIBaseURL:   mock.srv.URL,
		AdminChatIDs: []int64{42},
		Language:     "en",
		Version:      "v2.0.0",
	}, Dependencies{
		Store:     st,
		N8NConfig: cfg.N8N,
		N8NHealth: func(_ context.Context) orchestration.OrchestrationHealth {
			stats, _ := st.OutboxStats()
			return orchestration.OrchestrationHealth{
				Enabled:                   true,
				Reachable:                 false,
				BaseURL:                   cfg.N8N.BaseURL,
				SchemaVersion:             orchestration.EventSchemaVersion,
				BundledWorkflowVersion:    orchestration.BundledWorkflowVersion,
				OutboxQueued:              stats.Queued,
				OutboxPriorityQueued:      stats.PriorityQueued,
				OutboxCoalescedTotal:      stats.CoalescedTotal,
				OutboxDeadLetter:          stats.DeadLetter,
				WorkflowVersionMismatches: 1,
			}
		},
		N8NRequeue: func(_ context.Context, actor string) (int, error) {
			requeueCalled = true
			return st.RequeueAllDeadLetters(50, "", now)
		},
		N8NFlush: func(_ context.Context) (int, int, int, error) {
			flushCalled = true
			return 1, 0, 0, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	_ = automation.SettingN8NPaused

	// Unauthorized user must receive zero Bot API replies.
	unauth := Update{UpdateID: 1, CallbackQuery: &CallbackQuery{
		ID: "unauth-n8n", Data: "auto:n8n:requeue", Message: &Message{MessageID: 1, Chat: Chat{ID: 777}},
	}}
	if err := bot.HandleUpdate(context.Background(), unauth); err != nil {
		t.Fatal(err)
	}
	if requeueCalled || mock.hit.Load() != 0 {
		t.Fatalf("unauthorized user mutated or received response: called=%v hits=%d", requeueCalled, mock.hit.Load())
	}

	cb := func(data string) Update {
		return Update{UpdateID: 2, CallbackQuery: &CallbackQuery{
			ID: "cb-" + data, Data: data, Message: &Message{MessageID: 1, Chat: Chat{ID: 42}},
		}}
	}

	// View status first: must display contract versions, coalesced count, dead-letter, mismatch alert, and event type.
	if err := bot.HandleUpdate(context.Background(), cb("auto:n8n")); err != nil {
		t.Fatal(err)
	}
	reqs := mock.requests()
	txt := fmt.Sprint(reqs[len(reqs)-1].body["text"])
	for _, want := range []string{"aii/v1", "2.0.0", "coalesced: <b>2</b>", "dead-letter: <b>1</b>", "Version mismatch", "service.quality_monitored"} {
		if !strings.Contains(txt, want) {
			t.Fatalf("auto:n8n view missing %q in:\n%s", want, txt)
		}
	}

	// Requeue dead-letter items from Telegram inline button.
	if err := bot.HandleUpdate(context.Background(), cb("auto:n8n:requeue")); err != nil {
		t.Fatal(err)
	}
	if !requeueCalled {
		t.Fatal("expected N8NRequeue hook to run on auto:n8n:requeue")
	}
	reqs = mock.requests()
	reqTxt := fmt.Sprint(reqs[len(reqs)-1].body["text"])
	if !strings.Contains(reqTxt, "Requeued <b>1</b>") {
		t.Fatalf("expected requeue confirmation notice, got:\n%s", reqTxt)
	}

	// Flush queue from Telegram inline button.
	if err := bot.HandleUpdate(context.Background(), cb("auto:n8n:flush")); err != nil {
		t.Fatal(err)
	}
	if !flushCalled {
		t.Fatal("expected N8NFlush hook to run on auto:n8n:flush")
	}
}
