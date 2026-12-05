package orchestration

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"clivpn/internal/config"
	"clivpn/internal/storage"
)

func openTestStore(t *testing.T) *storage.Store {
	t.Helper()
	st, err := storage.Open(filepath.Join(t.TempDir(), "clivpn.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st
}

func TestValidateWorkflowTemplatesRealRepo(t *testing.T) {
	// The files on disk and the copy embedded in the binary must be the same reviewed set.
	reports, err := ValidateWorkflowTemplates(filepath.Join("..", "..", "deploy", "n8n"))
	if err != nil {
		t.Fatalf("expected all deploy/n8n templates to validate cleanly, got %v (%+v)", err, reports)
	}
	if len(reports) != 4 {
		t.Fatalf("expected 4 workflow reports, got %d", len(reports))
	}
	embedded, err := ValidateWorkflowTemplates("")
	if err != nil || len(embedded) != len(reports) {
		t.Fatalf("embedded templates must validate and match the on-disk set: %v (%d)", err, len(embedded))
	}
	for i, r := range reports {
		if r.Active {
			t.Fatalf("workflow %s must have active=false by default", r.File)
		}
		if !r.Valid {
			t.Fatalf("workflow %s invalid: %v", r.File, r.Issues)
		}
		// Deterministic ids are what make repeated imports idempotent on n8n.
		if err := ValidateRemoteWorkflowID(r.ID); err != nil {
			t.Fatalf("workflow %s: %v", r.File, err)
		}
		if r.WebhookPath == "" {
			t.Fatalf("workflow %s must declare its webhook path", r.File)
		}
		if embedded[i].ID != r.ID || embedded[i].WebhookPath != r.WebhookPath {
			t.Fatalf("embedded template %s differs from the on-disk copy", r.File)
		}
	}
}

func TestValidateWorkflowTemplatesRejectsWebhookWithoutWebhookID(t *testing.T) {
	dir := t.TempDir()
	// Verified against n8n 3.4.4: this definition imports and publishes cleanly, but the
	// production webhook is never registered because the node carries no webhookId.
	bad := `{
		"id": "ClivpnProbe00001",
		"name": "Probe",
		"active": false,
		"nodes": [
			{"id":"1","name":"W","type":"n8n-nodes-base.webhook","typeVersion":2,"parameters":{"path":"x"}}
		],
		"connections": {},
		"settings": {"executionOrder":"v1"}
	}`
	for _, fn := range templateFiles() {
		_ = os.WriteFile(filepath.Join(dir, fn), []byte(bad), 0o600)
	}
	_, err := ValidateWorkflowTemplates(dir)
	if err == nil {
		t.Fatal("expected the validator to reject a webhook node without webhookId")
	}
}

func TestValidateWorkflowTemplatesRejectsActiveOrDangerousNode(t *testing.T) {
	dir := t.TempDir()
	// Copy valid structure then corrupt one to active=true with executeCommand
	bad := `{
		"name": "Bad",
		"active": true,
		"nodes": [
			{"id":"1","name":"W","type":"n8n-nodes-base.webhook","typeVersion":2,"parameters":{"path":"x"}},
			{"id":"2","name":"S","type":"n8n-nodes-base.executeCommand","typeVersion":1,"parameters":{"command":"rm -rf /"}}
		],
		"connections": {"W":{"main":[[{"node":"S","type":"main","index":0}]]}},
		"settings": {"executionOrder":"v1"}
	}`
	for _, fn := range templateFiles() {
		_ = os.WriteFile(filepath.Join(dir, fn), []byte(bad), 0o600)
	}
	_, err := ValidateWorkflowTemplates(dir)
	if err == nil {
		t.Fatal("expected template validator to reject active=true and executeCommand")
	}
}

func TestOrchestrationSecuritySigningAllowlistIdempotencyOutboxAndCallbacks(t *testing.T) {
	st := openTestStore(t)
	now := time.Date(2026, 12, 5, 15, 0, 0, 0, time.UTC)
	nowFn := func() time.Time { return now }
	const secret = "test-signing-secret-32bytes-minimum!!"

	// Non-loopback plain HTTP MUST fail closed.
	_, err := NewClient(config.N8NConfig{
		Enabled:               true,
		BaseURL:               "http://n8n.example.org:5678",
		AllowInsecureLoopback: true,
	}, st, nowFn)
	if !errors.Is(err, ErrInsecureTransport) {
		t.Fatalf("expected ErrInsecureTransport for non-loopback HTTP, got %v", err)
	}

	var calls atomic.Int32
	var rejectNext atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/healthz" {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"status":"ok"}`))
			return
		}
		if rejectNext.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte(`{"error":"temporary overload"}`))
			return
		}
		body, _ := io.ReadAll(r.Body)
		if _, verr := VerifySignedPayload(secret, r.Header.Get(HeaderTimestamp), r.Header.Get(HeaderNonce), r.Header.Get(HeaderSignature), body, nowFn(), 5*time.Minute); verr != nil {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = fmt.Fprintf(w, `{"error":%q}`, verr.Error())
			return
		}
		calls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"n8n_execution_id":"n8n-exec-%d","api_token":"cf_secret_should_be_redacted"}`, calls.Load())
	}))
	defer srv.Close()

	client, err := NewClient(config.N8NConfig{
		Enabled:               true,
		BaseURL:               srv.URL,
		AllowInsecureLoopback: true,
		SigningSecret:         secret,
		AllowedWorkflows: []string{
			WorkflowIncidentNotification,
			WorkflowAuthorizedDNSRecovery,
			WorkflowRecoveryVerification,
			WorkflowRecoveryFailureReport,
		},
		MaxRetries:            2,
		RequestTimeoutSeconds: 5,
		MaxResponseBytes:      32 * 1024,
		CallbackMaxBytes:      16 * 1024,
		MaxClockSkewSeconds:   300,
	}, st, nowFn)
	if err != nil {
		t.Fatal(err)
	}

	// Non-allowlisted workflow MUST fail closed.
	_, err = client.DispatchWorkflow(context.Background(), WorkflowDispatchRequest{
		OperationID:    "op-1",
		WorkflowName:   "arbitrary_shell_runner",
		IdempotencyKey: "idk-bad",
	})
	if !errors.Is(err, ErrWorkflowNotAllowlisted) {
		t.Fatalf("expected ErrWorkflowNotAllowlisted, got %v", err)
	}

	// Authenticated idempotent dispatch + secret redaction.
	req := WorkflowDispatchRequest{
		OperationID:    "op-1",
		WorkflowName:   WorkflowIncidentNotification,
		IdempotencyKey: "idk-inc-1",
		IncidentID:     "inc-1",
		ServiceID:      "svc-edge",
		Payload: map[string]any{
			"cloudflare_token": "raw-token-abc12345",
			"proxy_uri":        "vless://11111111-1111-1111-1111-111111111111@1.2.3.4:443?type=grpc",
			"message":          "edge probe failed",
		},
	}
	res1, err := client.DispatchWorkflow(context.Background(), req)
	if err != nil || !res1.Accepted || res1.N8NExecutionID != "n8n-exec-1" {
		t.Fatalf("expected successful dispatch, got res=%+v err=%v", res1, err)
	}
	if strings.Contains(res1.RedactedResponse, "cf_secret_should_be_redacted") {
		t.Fatalf("response failed to redact sensitive token: %s", res1.RedactedResponse)
	}
	storedExec, err := st.GetWorkflowExecution(res1.ExecutionID)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(storedExec.RequestRedactedJSON, "raw-token-abc12345") || strings.Contains(storedExec.RequestRedactedJSON, "vless://") {
		t.Fatalf("stored request leaked sensitive fields: %s", storedExec.RequestRedactedJSON)
	}

	// Duplicate idempotency key MUST deduplicate without calling n8n a second time.
	res2, err := client.DispatchWorkflow(context.Background(), req)
	if err != nil || !res2.Deduplicated || calls.Load() != 1 {
		t.Fatalf("expected idempotent dedupe with calls=1, got res=%+v calls=%d err=%v", res2, calls.Load(), err)
	}

	// Pause separation: automation_paused blocks authorized_dns_recovery ONLY, keeps notifications alive.
	_ = st.SetSetting("automation_paused", "true")
	_, err = client.DispatchWorkflow(context.Background(), WorkflowDispatchRequest{
		OperationID:    "op-dns-1",
		WorkflowName:   WorkflowAuthorizedDNSRecovery,
		IdempotencyKey: "idk-dns-blocked",
	})
	if !errors.Is(err, ErrOrchestrationPaused) {
		t.Fatalf("expected ErrOrchestrationPaused for DNS recovery during automation pause, got %v", err)
	}
	if _, err := client.DispatchWorkflow(context.Background(), WorkflowDispatchRequest{
		OperationID:    "op-rep-1",
		WorkflowName:   WorkflowRecoveryFailureReport,
		IdempotencyKey: "idk-rep-ok",
	}); err != nil {
		t.Fatalf("read-only failure report should still work during automation_paused: %v", err)
	}
	// n8n_paused stops ALL workflows.
	_ = st.SetSetting(SettingN8NPaused, "true")
	if _, err := client.DispatchWorkflow(context.Background(), WorkflowDispatchRequest{
		OperationID:    "op-rep-2",
		WorkflowName:   WorkflowRecoveryFailureReport,
		IdempotencyKey: "idk-rep-blocked",
	}); !errors.Is(err, ErrOrchestrationPaused) {
		t.Fatalf("expected ErrOrchestrationPaused when n8n_paused=true, got %v", err)
	}
	_ = st.SetSetting("automation_paused", "false")
	_ = st.SetSetting(SettingN8NPaused, "false")

	// Outbox retry + dead-letter when n8n is unreachable/503.
	rejectNext.Store(true)
	execQueued, err := client.EnqueueWorkflow(WorkflowDispatchRequest{
		OperationID:    "op-obx-1",
		WorkflowName:   WorkflowRecoveryVerification,
		IdempotencyKey: "idk-obx-1",
	})
	if err != nil || execQueued == "" {
		t.Fatalf("enqueue failed: %v", err)
	}
	_, def1, dl1, _ := client.ProcessOutboxOnce(context.Background(), 10)
	if def1 != 1 || dl1 != 0 {
		t.Fatalf("expected 1 deferred after attempt 1, got def=%d dl=%d", def1, dl1)
	}
	now = now.Add(2 * time.Minute)
	_, _, dl2, _ := client.ProcessOutboxOnce(context.Background(), 10)
	if dl2 != 1 {
		t.Fatalf("expected dead_letter after MaxRetries=2, got dl=%d", dl2)
	}
	wfe, _ := st.GetWorkflowExecution(execQueued)
	if wfe.Status != "failed" {
		t.Fatalf("expected workflow execution marked failed after outbox dead-letter, got %s", wfe.Status)
	}
	obxItems, _ := st.ListOutbox(10)
	if len(obxItems) == 0 || obxItems[0].Status != "dead_letter" {
		t.Fatalf("expected outbox item dead_letter, got %+v", obxItems)
	}

	// Callback security: signature, skew, oversized payload, replay nonce protection.
	var sinkCalled atomic.Int32
	cbHandler := NewCallbackHandler(client.cfg, st, client, func(_ context.Context, p WorkflowCallbackPayload) error {
		sinkCalled.Add(1)
		return nil
	}, nowFn)

	cbBody, _ := json.Marshal(WorkflowCallbackPayload{
		ExecutionID:    res1.ExecutionID,
		OperationID:    "op-1",
		WorkflowName:   WorkflowIncidentNotification,
		N8NExecutionID: "n8n-exec-1",
		IdempotencyKey: "idk-inc-1",
		Status:         "succeeded",
		Summary:        "delivered to operator channel",
	})
	cbTS := fmt.Sprintf("%d", now.Unix())
	cbNonce := "cb-nonce-1"
	cbSig := ComputeSignature(secret, cbTS, cbNonce, cbBody)

	// Valid callback passes once.
	rr := httptest.NewRecorder()
	httpReq := httptest.NewRequest(http.MethodPost, "/api/v1/n8n/callback", bytes.NewReader(cbBody))
	httpReq.Header.Set(HeaderTimestamp, cbTS)
	httpReq.Header.Set(HeaderNonce, cbNonce)
	httpReq.Header.Set(HeaderSignature, cbSig)
	cbHandler.ServeHTTP(rr, httpReq)
	if rr.Code != http.StatusOK || sinkCalled.Load() != 1 {
		t.Fatalf("expected 200 OK callback, got code=%d body=%s", rr.Code, rr.Body.String())
	}

	// Exact replay of same signed callback MUST be rejected with 409 Conflict!
	rrReplay := httptest.NewRecorder()
	reqReplay := httptest.NewRequest(http.MethodPost, "/api/v1/n8n/callback", bytes.NewReader(cbBody))
	reqReplay.Header.Set(HeaderTimestamp, cbTS)
	reqReplay.Header.Set(HeaderNonce, cbNonce)
	reqReplay.Header.Set(HeaderSignature, cbSig)
	cbHandler.ServeHTTP(rrReplay, reqReplay)
	if rrReplay.Code != http.StatusConflict {
		t.Fatalf("expected 409 replay rejection, got %d (%s)", rrReplay.Code, rrReplay.Body.String())
	}

	// Bad signature rejected with 401.
	rrBadSig := httptest.NewRecorder()
	reqBadSig := httptest.NewRequest(http.MethodPost, "/api/v1/n8n/callback", bytes.NewReader(cbBody))
	reqBadSig.Header.Set(HeaderTimestamp, cbTS)
	reqBadSig.Header.Set(HeaderNonce, "cb-nonce-fresh")
	reqBadSig.Header.Set(HeaderSignature, "sha256="+strings.Repeat("0", 64))
	cbHandler.ServeHTTP(rrBadSig, reqBadSig)
	if rrBadSig.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 bad signature, got %d", rrBadSig.Code)
	}

	// Expired timestamp rejected with 401.
	oldTS := fmt.Sprintf("%d", now.Add(-15*time.Minute).Unix())
	rrSkew := httptest.NewRecorder()
	reqSkew := httptest.NewRequest(http.MethodPost, "/api/v1/n8n/callback", bytes.NewReader(cbBody))
	reqSkew.Header.Set(HeaderTimestamp, oldTS)
	reqSkew.Header.Set(HeaderNonce, "cb-nonce-old")
	reqSkew.Header.Set(HeaderSignature, ComputeSignature(secret, oldTS, "cb-nonce-old", cbBody))
	cbHandler.ServeHTTP(rrSkew, reqSkew)
	if rrSkew.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 expired timestamp, got %d", rrSkew.Code)
	}

	// Oversized payload rejected with 413.
	bigBody := bytes.Repeat([]byte("A"), 20*1024)
	rrBig := httptest.NewRecorder()
	reqBig := httptest.NewRequest(http.MethodPost, "/api/v1/n8n/callback", bytes.NewReader(bigBody))
	cbHandler.ServeHTTP(rrBig, reqBig)
	if rrBig.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413 oversized payload rejection, got %d", rrBig.Code)
	}
}
