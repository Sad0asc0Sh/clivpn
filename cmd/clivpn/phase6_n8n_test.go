package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"clivpn/internal/orchestration"
	"clivpn/internal/storage"
)

func TestPhase6CLIN8NStatusOutboxRequeueAndFlush(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/healthz":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"ok":true}`))
		default:
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"executionId":"n8n-cli-1"}`))
		}
	}))
	defer srv.Close()

	dir := t.TempDir()
	dbPath := filepath.Join(dir, "cli-p6.db")
	cfgPath := filepath.Join(dir, "config.yaml")
	cfgText := fmt.Sprintf(`mode: panel
storage:
  db_path: %q
automation:
  enabled: true
  mode: shadow
dns_manager:
  enabled: true
  provider: mock
  allowed_zones:
    - dgkkala.ir
n8n:
  enabled: true
  base_url: %q
  allow_insecure_loopback: true
  signing_secret: "cli-phase6-test-signing-secret-0123456789"
  expected_workflow_version: %q
`, dbPath, srv.URL, orchestration.BundledWorkflowVersion)
	if err := os.WriteFile(cfgPath, []byte(cfgText), 0o600); err != nil {
		t.Fatal(err)
	}

	st, err := storage.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	_, _, err = st.CreateWorkflowExecutionIdempotent(storage.WorkflowExecutionRecord{
		ExecutionID:     "wfexec-cli-1",
		OperationID:     "op-cli-1",
		WorkflowName:    orchestration.WorkflowIncidentNotification,
		IdempotencyKey:  "cli-idemp-1",
		EventID:         "evt-cli-1",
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
	payloadRaw, _ := json.Marshal(orchestration.WorkflowDispatchRequest{
		ExecutionID:     "wfexec-cli-1",
		OperationID:     "op-cli-1",
		WorkflowName:    orchestration.WorkflowIncidentNotification,
		EventType:       orchestration.EventServiceQualityMonitored,
		SchemaVersion:   orchestration.EventSchemaVersion,
		WorkflowVersion: orchestration.BundledWorkflowVersion,
		Priority:        orchestration.PriorityUrgent,
		IdempotencyKey:  "cli-idemp-1",
		Payload:         map[string]any{"event_type": orchestration.EventServiceQualityMonitored},
	})
	if _, _, err := st.EnqueueOrCoalesceOutbox(storage.AutomationOutboxRecord{
		OutboxID:        "obx-cli-dl",
		OperationID:     "op-cli-1",
		ExecutionID:     "wfexec-cli-1",
		WorkflowName:    orchestration.WorkflowIncidentNotification,
		EventType:       orchestration.EventServiceQualityMonitored,
		IdempotencyKey:  "cli-idemp-1",
		PayloadJSON:     string(payloadRaw),
		Status:          "dead_letter",
		Priority:        orchestration.PriorityUrgent,
		WorkflowVersion: orchestration.BundledWorkflowVersion,
		RetryCount:      3,
		MaxRetries:      3,
		NextAttemptAt:   now,
		LastError:       "previous outage",
		CreatedAt:       now,
		UpdatedAt:       now,
	}, 0, 50); err != nil {
		t.Fatal(err)
	}
	_ = st.Close()

	var out bytes.Buffer
	if err := runN8NCLI(&out, []string{"status", "--config", cfgPath, "--json"}); err != nil {
		t.Fatalf("n8n status: %v", err)
	}
	if !strings.Contains(out.String(), `"schema_version": "aii/v1"`) || !strings.Contains(out.String(), `"outbox_dead_letter": 1`) {
		t.Fatalf("unexpected n8n status output:\n%s", out.String())
	}
	if strings.Contains(out.String(), "cli-phase6-test-signing-secret") {
		t.Fatalf("status leaked signing secret: %s", out.String())
	}

	out.Reset()
	if err := runN8NCLI(&out, []string{"outbox", "--config", cfgPath}); err != nil {
		t.Fatalf("n8n outbox: %v", err)
	}
	if !strings.Contains(out.String(), "obx-cli-dl") || !strings.Contains(out.String(), "prio=1") {
		t.Fatalf("unexpected outbox output:\n%s", out.String())
	}

	out.Reset()
	if err := runN8NCLI(&out, []string{"requeue", "--all", "--flush", "--config", cfgPath, "--json"}); err != nil {
		t.Fatalf("n8n requeue --all --flush: %v", err)
	}
	if !strings.Contains(out.String(), `"requeued": 1`) || !strings.Contains(out.String(), `"sent": 1`) {
		t.Fatalf("unexpected requeue+flush output:\n%s", out.String())
	}
}
