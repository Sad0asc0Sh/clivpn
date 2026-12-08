package storage

import (
	"errors"
	"path/filepath"
	"testing"
	"time"
)

func TestOrchestrationPhase6MigrationIdempotent(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "phase6_upgrade.db")
	seedV130Database(t, dbPath)

	st, err := Open(dbPath)
	if err != nil {
		t.Fatalf("first Open upgrade failed: %v", err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}

	// Reopening an already-migrated database must stay completely idempotent.
	st2, err := Open(dbPath)
	if err != nil {
		t.Fatalf("second Open failed: %v", err)
	}
	defer st2.Close()

	checkCols := map[string][]string{
		"workflow_executions":     {"event_id", "event_type", "schema_version", "workflow_version", "correlation_id", "last_sequence", "last_event_at", "dead_lettered_at"},
		"automation_outbox":       {"priority", "event_id", "event_type", "coalesce_key", "coalesced_count", "correlation_id", "workflow_version"},
		"n8n_installed_workflows": {"workflow_version"},
	}
	for tbl, want := range checkCols {
		colSet, err := tableColumns(t, st2, tbl)
		if err != nil {
			t.Fatalf("tableColumns(%s): %v", tbl, err)
		}
		for _, w := range want {
			if !colSet[w] {
				t.Fatalf("table %s missing Phase 6 column %q (have %v)", tbl, w, colSet)
			}
		}
	}
}

func TestOutboxPriorityOrderingCoalescingAndBackpressure(t *testing.T) {
	st := openTest(t)
	now := time.Date(2026, 12, 8, 9, 0, 0, 0, time.UTC)

	// 1. Enqueue repetitive routine telemetry -> coalesces within 60s window.
	r1 := AutomationOutboxRecord{
		OutboxID:        "obx-perf-1",
		OperationID:     "op-perf-1",
		ExecutionID:     "exec-perf-1",
		WorkflowName:    "incident_notification",
		EventType:       "performance.analysis_report",
		IdempotencyKey:  "perf-k1",
		CoalesceKey:     "perf.analysis:cluster:cluster",
		PayloadJSON:     `{"seq":1}`,
		Priority:        3,
		WorkflowVersion: "2.0.0",
		MaxRetries:      3,
		NextAttemptAt:   now,
		CreatedAt:       now,
		UpdatedAt:       now,
	}
	dedup, coal, err := st.EnqueueOrCoalesceOutbox(r1, 60*time.Second, 10)
	if err != nil || dedup || coal {
		t.Fatalf("r1 enqueue got dedup=%v coal=%v err=%v", dedup, coal, err)
	}

	r2 := r1
	r2.OutboxID = "obx-perf-2"
	r2.IdempotencyKey = "perf-k2"
	r2.PayloadJSON = `{"seq":2}`
	r2.CreatedAt = now.Add(15 * time.Second)
	r2.UpdatedAt = now.Add(15 * time.Second)
	dedup, coal, err = st.EnqueueOrCoalesceOutbox(r2, 60*time.Second, 10)
	if err != nil || dedup || !coal {
		t.Fatalf("r2 expected coalesced=true, got dedup=%v coal=%v err=%v", dedup, coal, err)
	}

	// Same idempotency key is deduplicated cleanly.
	dedup, _, err = st.EnqueueOrCoalesceOutbox(r1, 60*time.Second, 10)
	if err != nil || !dedup {
		t.Fatalf("duplicate key must deduplicate, got dedup=%v err=%v", dedup, err)
	}

	// Enqueue an urgent (priority=1) service health event and assert it claims FIRST.
	u1 := AutomationOutboxRecord{
		OutboxID:        "obx-urgent-1",
		OperationID:     "op-urg-1",
		ExecutionID:     "exec-urg-1",
		WorkflowName:    "incident_notification",
		EventType:       "service.quality_monitored",
		IdempotencyKey:  "health-urg-1",
		PayloadJSON:     `{"urgent":true}`,
		Priority:        1,
		WorkflowVersion: "2.0.0",
		MaxRetries:      3,
		NextAttemptAt:   now.Add(10 * time.Second),
		CreatedAt:       now.Add(10 * time.Second),
		UpdatedAt:       now.Add(10 * time.Second),
	}
	if _, _, err := st.EnqueueOrCoalesceOutbox(u1, 60*time.Second, 10); err != nil {
		t.Fatalf("u1 enqueue: %v", err)
	}

	stats, err := st.OutboxStats()
	if err != nil {
		t.Fatal(err)
	}
	if stats.Queued != 2 || stats.PriorityQueued != 1 || stats.CoalescedTotal != 1 {
		t.Fatalf("unexpected OutboxStats: %+v", stats)
	}

	claimed, err := st.ClaimDueOutbox(now.Add(30*time.Second), 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(claimed) != 2 {
		t.Fatalf("expected 2 claimed items, got %d", len(claimed))
	}
	if claimed[0].OutboxID != "obx-urgent-1" || claimed[1].OutboxID != "obx-perf-1" {
		t.Fatalf("expected urgent priority=1 item claimed first, got %s then %s", claimed[0].OutboxID, claimed[1].OutboxID)
	}
	if claimed[1].CoalescedCount != 2 || claimed[1].PayloadJSON != `{"seq":2}` {
		t.Fatalf("expected coalesced count 2 and latest payload, got count=%d payload=%s", claimed[1].CoalescedCount, claimed[1].PayloadJSON)
	}

	// Mark claimed items sent so queue starts clean for bounded backpressure test.
	_ = st.UpdateOutboxStatus("obx-urgent-1", "sent", 0, now, "", now)
	_ = st.UpdateOutboxStatus("obx-perf-1", "sent", 0, now, "", now)

	for i := 1; i <= 3; i++ {
		rec := AutomationOutboxRecord{
			OutboxID:       "obx-bp-" + string(rune('0'+i)),
			OperationID:    "op-bp",
			ExecutionID:    "exec-bp-" + string(rune('0'+i)),
			WorkflowName:   "incident_notification",
			EventType:      "daily.summary",
			IdempotencyKey: "bp-" + string(rune('0'+i)),
			PayloadJSON:    "{}",
			Priority:       3,
			MaxRetries:     3,
			NextAttemptAt:  now.Add(time.Duration(i) * time.Second),
			CreatedAt:      now.Add(time.Duration(i) * time.Second),
			UpdatedAt:      now.Add(time.Duration(i) * time.Second),
		}
		if _, _, err := st.EnqueueOrCoalesceOutbox(rec, 0, 3); err != nil {
			t.Fatalf("seed backpressure item %d: %v", i, err)
		}
	}
	// 4th routine item rejects with ErrQueueBackpressure.
	_, _, err = st.EnqueueOrCoalesceOutbox(AutomationOutboxRecord{
		OutboxID:       "obx-bp-4",
		OperationID:    "op-bp",
		ExecutionID:    "exec-bp-4",
		WorkflowName:   "incident_notification",
		EventType:      "daily.summary",
		IdempotencyKey: "bp-4",
		PayloadJSON:    "{}",
		Priority:       3,
		NextAttemptAt:  now,
		CreatedAt:      now,
		UpdatedAt:      now,
	}, 0, 3)
	if !errors.Is(err, ErrQueueBackpressure) {
		t.Fatalf("expected ErrQueueBackpressure for routine item over maxDepth, got %v", err)
	}

	// Urgent (priority=1) service-health alert MUST evict oldest routine item cleanly instead of dropping.
	if _, _, err := st.EnqueueOrCoalesceOutbox(AutomationOutboxRecord{
		OutboxID:       "obx-bp-urg",
		OperationID:    "op-urg",
		ExecutionID:    "exec-bp-urg",
		WorkflowName:   "incident_notification",
		EventType:      "incident.critical_escalated",
		IdempotencyKey: "bp-urg",
		PayloadJSON:    `{"critical":true}`,
		Priority:       1,
		NextAttemptAt:  now,
		CreatedAt:      now.Add(10 * time.Second),
		UpdatedAt:      now.Add(10 * time.Second),
	}, 0, 3); err != nil {
		t.Fatalf("urgent item must preempt oldest routine item under backpressure, got %v", err)
	}
}

func TestOutboxDeadLetterAndRequeuePersistence(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "requeue_restart.db")
	st, err := Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 8, 9, 30, 0, 0, time.UTC)

	_, _, err = st.CreateWorkflowExecutionIdempotent(WorkflowExecutionRecord{
		ExecutionID:     "wfexec-dl-1",
		OperationID:     "op-dl-1",
		WorkflowName:    "recovery_failure_report",
		IdempotencyKey:  "dl-key-1",
		EventID:         "evt-dl-1",
		EventType:       "change.rollback_reported",
		SchemaVersion:   "aii/v1",
		WorkflowVersion: "2.0.0",
		Status:          "failed",
		DeadLetteredAt:  now,
		CreatedAt:       now,
		UpdatedAt:       now,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := st.EnqueueOrCoalesceOutbox(AutomationOutboxRecord{
		OutboxID:       "obx-dl-1",
		OperationID:    "op-dl-1",
		ExecutionID:    "wfexec-dl-1",
		WorkflowName:   "recovery_failure_report",
		EventType:      "change.rollback_reported",
		IdempotencyKey: "dl-key-1",
		PayloadJSON:    `{"schema_version":"aii/v1"}`,
		Status:         "dead_letter",
		Priority:       1,
		RetryCount:     3,
		MaxRetries:     3,
		NextAttemptAt:  now,
		LastError:      "n8n offline",
		CreatedAt:      now,
		UpdatedAt:      now,
	}, 0, 50); err != nil {
		t.Fatal(err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}

	// Simulate process restart and verify dead-letter recovery.
	stReopen, err := Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer stReopen.Close()

	requeued, err := stReopen.RequeueAllDeadLetters(20, "recovery_failure_report", now.Add(time.Minute))
	if err != nil || requeued != 1 {
		t.Fatalf("RequeueAllDeadLetters = (%d, %v), want (1, nil)", requeued, err)
	}
	items, err := stReopen.ListOutbox(10)
	if err != nil || len(items) != 1 || items[0].Status != "queued" || items[0].RetryCount != 0 {
		t.Fatalf("unexpected outbox item after requeue: %+v err=%v", items, err)
	}
	wfRec, err := stReopen.GetWorkflowExecution("wfexec-dl-1")
	if err != nil || wfRec.Status != "pending" || !wfRec.DeadLetteredAt.IsZero() {
		t.Fatalf("expected workflow execution reset to pending after requeue, got %+v err=%v", wfRec, err)
	}
}
