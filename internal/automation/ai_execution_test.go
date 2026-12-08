package automation

import (
	"fmt"
	"path/filepath"
	"testing"
	"time"

	"clivpn/internal/storage"
)

func TestAIInputReportsExecutionOutcomesNotJustTotals(t *testing.T) {
	st, err := storage.Open(filepath.Join(t.TempDir(), "ai-exec.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	now := time.Now().UTC()
	if err := st.UpsertN8NInstalledWorkflow(storage.N8NInstalledWorkflow{
		Name: "incident_notification", WorkflowVersion: "2.0.0", Published: true, LastVerifiedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	for i, status := range []string{"succeeded", "failed", "running", "succeeded"} {
		if _, _, err := st.CreateWorkflowExecutionIdempotent(storage.WorkflowExecutionRecord{
			ExecutionID:    fmt.Sprintf("exec-%d", i),
			OperationID:    "op-1",
			WorkflowName:   "incident_notification",
			IdempotencyKey: fmt.Sprintf("idem-%d", i),
			Status:         status,
			CreatedAt:      now,
			UpdatedAt:      now,
		}); err != nil {
			t.Fatal(err)
		}
	}
	in := BuildAIInput(st, time.Hour, "speed")
	if in.WorkflowHealth == nil {
		t.Fatal("expected workflow health")
	}
	wh := in.WorkflowHealth
	if wh.ExecutionsTotal != 4 || wh.ExecutionsSucceeded != 2 || wh.ExecutionsFailed != 1 || wh.ExecutionsRunning != 1 {
		t.Fatalf("execution outcomes must be reported separately, got %+v", wh)
	}
}
