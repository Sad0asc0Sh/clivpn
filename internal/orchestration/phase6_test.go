package orchestration

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"clivpn/internal/config"
	"clivpn/internal/storage"
)

func phase6Config(baseURL string) config.N8NConfig {
	return config.N8NConfig{
		Enabled:               true,
		BaseURL:               baseURL,
		AllowInsecureLoopback: true,
		SigningSecret:         "phase6-test-signing-secret-abcdef0123456789",
		AllowedWorkflows: []string{
			WorkflowIncidentNotification,
			WorkflowAuthorizedDNSRecovery,
			WorkflowRecoveryVerification,
			WorkflowRecoveryFailureReport,
		},
		MaxClockSkewSeconds:     300,
		RequestTimeoutSeconds:   5,
		MaxResponseBytes:        64 * 1024,
		CallbackMaxBytes:        256 * 1024,
		CallbackTimeoutSeconds:  1,
		MaxRetries:              2,
		OutboxPollSeconds:       5,
		MaxQueueDepth:           50,
		CoalesceWindowSeconds:   60,
		ExpectedWorkflowVersion: BundledWorkflowVersion,
	}
}

func TestPhase6AllCanonicalEventContractsRoutingAndRedaction(t *testing.T) {
	now := time.Date(2026, 12, 8, 10, 0, 0, 0, time.UTC)

	expectedRoutes := map[string]string{
		EventInfraDiscoveryReport:      WorkflowIncidentNotification,
		EventDNSInventorySynced:        WorkflowIncidentNotification,
		EventInboundInventorySynced:    WorkflowIncidentNotification,
		EventConfigDriftDetected:       WorkflowIncidentNotification,
		EventServiceQualityMonitored:   WorkflowIncidentNotification,
		EventPerformanceAnalysisReport: WorkflowIncidentNotification,
		EventIncidentClassified:        WorkflowIncidentNotification,
		EventAIDiagnosticRequested:     WorkflowIncidentNotification,
		EventServerCapacityAlert:       WorkflowIncidentNotification,
		EventDailyIntelligenceSummary:  WorkflowIncidentNotification,
		EventCriticalIncidentEscalated: WorkflowIncidentNotification,
		EventDNSRecoveryAuthorized:     WorkflowAuthorizedDNSRecovery,
		EventChangeAuthorized:          WorkflowAuthorizedDNSRecovery,
		EventRecoveryVerified:          WorkflowRecoveryVerification,
		EventPostChangeVerified:        WorkflowRecoveryVerification,
		EventRecoveryFailed:            WorkflowRecoveryFailureReport,
		EventRollbackReported:          WorkflowRecoveryFailureReport,
	}

	gotTypes := CanonicalEventTypes()
	if len(gotTypes) != len(expectedRoutes) {
		t.Fatalf("CanonicalEventTypes count=%d want=%d", len(gotTypes), len(expectedRoutes))
	}

	for _, evType := range gotTypes {
		env := EventEnvelope{
			SchemaVersion:   EventSchemaVersion,
			WorkflowVersion: BundledWorkflowVersion,
			EventID:         "evt-" + evType,
			CorrelationID:   "corr-" + evType,
			OperationID:     "op-" + evType,
			EventType:       evType,
			Source:          "phase6-test",
			Timestamp:       now,
			Scope:           ResourceScope{Kind: "inbound", NodeID: "edge-1", InboundID: 443, Zone: "dgkkala.ir", ISP: "MCI", Objective: "speed"},
			ConfigRevision:  "rev-42",
			EvidenceRefs:    []string{"probe-1", "vless://550e8400-e29b-41d4-a716-446655440000@1.2.3.4:443"},
			Severity:        "warning",
			Payload: map[string]any{
				"bearer_token": "Bearer secret-jwt-value-xyz",
				"client_uri":   "vmess://eyJhZGQiOiIxLjIuMy40In0=",
				"api_key":      "super-secret-cf-key",
				"zone":         "dgkkala.ir",
			},
			IdempotencyKey: "idemp-" + evType,
		}
		req, err := BuildEventDispatch(env)
		if err != nil {
			t.Fatalf("BuildEventDispatch(%s): %v", evType, err)
		}
		if req.WorkflowName != expectedRoutes[evType] {
			t.Fatalf("event %s routed to %q, want %q", evType, req.WorkflowName, expectedRoutes[evType])
		}
		if req.SchemaVersion != EventSchemaVersion || req.WorkflowVersion != BundledWorkflowVersion {
			t.Fatalf("event %s version mismatch: %+v", evType, req)
		}
		raw, _ := json.Marshal(req)
		if strings.Contains(string(raw), "secret-jwt-value") || strings.Contains(string(raw), "super-secret-cf-key") || strings.Contains(string(raw), "550e8400") || strings.Contains(string(raw), "vmess://") {
			t.Fatalf("event %s leaked sensitive material: %s", evType, raw)
		}
	}

	// Reject unsupported schema_version cleanly.
	badEnv := EventEnvelope{
		SchemaVersion:  "aii/v0",
		EventID:        "evt-bad",
		CorrelationID:  "corr-bad",
		EventType:      EventDNSInventorySynced,
		Source:         "test",
		Timestamp:      now,
		Scope:          ResourceScope{Kind: "zone", Zone: "dgkkala.ir"},
		Severity:       "info",
		IdempotencyKey: "k-bad",
	}
	if _, err := BuildEventDispatch(badEnv); !errors.Is(err, ErrUnsupportedSchemaVersion) {
		t.Fatalf("expected ErrUnsupportedSchemaVersion, got %v", err)
	}
}

func TestPhase6OfflineDegradationPriorityCoalesceRestartAndDeadLetterRecovery(t *testing.T) {
	st := openTestStore(t)
	now := time.Date(2026, 12, 8, 10, 15, 0, 0, time.UTC)

	// Start with n8n completely offline.
	deadSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	offlineURL := deadSrv.URL
	deadSrv.Close()

	cfg := phase6Config(offlineURL)
	cfg.MaxRetries = 1
	client, err := NewClient(cfg, st, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}

	// Repetitive routine discovery events coalesce while offline, never blocking caller.
	for i := 1; i <= 3; i++ {
		if _, derr := client.DispatchEvent(context.Background(), EventEnvelope{
			SchemaVersion:  EventSchemaVersion,
			EventID:        fmt.Sprintf("evt-disc-%d", i),
			CorrelationID:  "corr-disc",
			EventType:      EventInfraDiscoveryReport,
			Source:         "sync_coordinator",
			Timestamp:      now.Add(time.Duration(i) * time.Second),
			Scope:          ResourceScope{Kind: "cluster"},
			Severity:       "info",
			Priority:       PriorityRoutine,
			IdempotencyKey: fmt.Sprintf("disc-%d", i),
			Payload:        map[string]any{"seq": i},
		}); derr != nil {
			t.Fatalf("offline DispatchEvent must queue cleanly, got err=%v", derr)
		}
	}

	// Urgent escalation event jumps to Priority 1.
	if _, derr := client.DispatchEvent(context.Background(), EventEnvelope{
		SchemaVersion:  EventSchemaVersion,
		EventID:        "evt-crit-1",
		CorrelationID:  "corr-crit",
		OperationID:    "op-crit-1",
		EventType:      EventCriticalIncidentEscalated,
		Source:         "orchestrator",
		Timestamp:      now.Add(5 * time.Second),
		Scope:          ResourceScope{Kind: "service_endpoint", ServiceID: "svc-edge-1", Zone: "dgkkala.ir"},
		Severity:       "critical",
		Priority:       PriorityUrgent,
		IdempotencyKey: "crit-1",
		Payload:        map[string]any{"urgent": true},
	}); derr != nil {
		t.Fatalf("urgent offline DispatchEvent: %v", derr)
	}

	healthOff := client.HealthCheck(context.Background())
	if healthOff.Reachable || healthOff.OutboxQueued != 2 || healthOff.OutboxPriorityQueued != 1 || healthOff.OutboxCoalescedTotal != 2 {
		t.Fatalf("unexpected offline HealthCheck stats: %+v", healthOff)
	}

	// While offline, ProcessOutboxOnce degrades cleanly: urgent probe hits retry cap -> dead_letter=1,
	// while low-priority routine report stays queued without burning retries (deferred=1).
	sent, deferred, dead, perr := client.ProcessOutboxOnce(context.Background(), 10)
	if perr != nil || sent != 0 || deferred != 1 || dead != 1 {
		t.Fatalf("expected degraded single urgent dead-letter + deferred routine (sent=0 deferred=1 dead=1), got sent=%d deferred=%d dead=%d err=%v", sent, deferred, dead, perr)
	}
	obxItems, _ := st.ListOutbox(10)
	for _, it := range obxItems {
		if it.EventType == EventInfraDiscoveryReport && (it.Status != "queued" || it.RetryCount != 0) {
			t.Fatalf("routine item must preserve retry budget during outage, got %+v", it)
		}
	}

	// Simulate an interrupted `sending` record left over from an abrupt process crash.
	if err := st.UpdateOutboxStatus("missing-id", "queued", 0, now, "", now); err != nil {
		t.Fatal(err)
	}
	_, _ = client.EnqueueWorkflow(WorkflowDispatchRequest{
		OperationID:    "op-crash",
		WorkflowName:   WorkflowRecoveryVerification,
		EventType:      EventRecoveryVerified,
		SchemaVersion:  EventSchemaVersion,
		IdempotencyKey: "crash-key-1",
		Priority:       PriorityUrgent,
	})
	claimed, _ := st.ClaimDueOutbox(now.Add(time.Minute), 1)
	if len(claimed) == 0 {
		t.Fatal("expected claimed item to simulate crash-stuck sending row")
	}
	if _, err := st.RecoverStuckOutbox(now.Add(5*time.Minute), 2*time.Minute); err != nil {
		t.Fatal(err)
	}

	// Now n8n comes back online on loopback. Requeue dead-letters + verify delivery order & idempotency!
	var mu sync.Mutex
	var receivedEvents []string
	var hits atomic.Int32
	liveSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/healthz":
			_, _ = w.Write([]byte(`{"ok":true}`))
		default:
			hits.Add(1)
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			mu.Lock()
			receivedEvents = append(receivedEvents, fmt.Sprint(body["event_type"]))
			mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"executionId":"n8n-exec-live"}`))
		}
	}))
	defer liveSrv.Close()

	liveCfg := phase6Config(liveSrv.URL)
	liveClient, err := NewClient(liveCfg, st, func() time.Time { return now.Add(6 * time.Minute) })
	if err != nil {
		t.Fatal(err)
	}

	requeued, err := liveClient.RequeueAllDeadLetters(20, "", "cli-operator")
	if err != nil || requeued != 1 {
		t.Fatalf("RequeueAllDeadLetters = (%d, %v), want (1, nil)", requeued, err)
	}

	// Flush all queued items now that n8n is reachable.
	sent, deferred, dead, perr = liveClient.ProcessOutboxOnce(context.Background(), 20)
	if perr != nil || sent != 3 || deferred != 0 || dead != 0 {
		t.Fatalf("expected 3 recovered items delivered cleanly, got sent=%d deferred=%d dead=%d err=%v", sent, deferred, dead, perr)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(receivedEvents) != 3 {
		t.Fatalf("expected 3 webhook calls, got %v", receivedEvents)
	}
	if receivedEvents[0] != EventCriticalIncidentEscalated && receivedEvents[0] != EventRecoveryVerified {
		t.Fatalf("expected urgent events dispatched before routine discovery report, got order %v", receivedEvents)
	}
	if receivedEvents[len(receivedEvents)-1] != EventInfraDiscoveryReport {
		t.Fatalf("expected routine coalesced discovery report dispatched last, got order %v", receivedEvents)
	}

	// Duplicate idempotency_key must suppress duplicate remote webhook call cleanly.
	dupRes, err := liveClient.DispatchEvent(context.Background(), EventEnvelope{
		SchemaVersion:  EventSchemaVersion,
		EventID:        "evt-crit-dup",
		CorrelationID:  "corr-crit",
		OperationID:    "op-crit-1",
		EventType:      EventCriticalIncidentEscalated,
		Source:         "orchestrator",
		Timestamp:      now,
		Scope:          ResourceScope{Kind: "service_endpoint", ServiceID: "svc-edge-1", Zone: "dgkkala.ir"},
		Severity:       "critical",
		Priority:       PriorityUrgent,
		IdempotencyKey: "crit-1",
	})
	if err != nil || !dupRes.Deduplicated || hits.Load() != 3 {
		t.Fatalf("expected duplicate suppression without extra HTTP post, got res=%+v hits=%d err=%v", dupRes, hits.Load(), err)
	}
}

func TestPhase6CallbackSecurityOutOfOrderSlowSinkAndVersionMismatch(t *testing.T) {
	st := openTestStore(t)
	now := time.Date(2026, 12, 8, 10, 30, 0, 0, time.UTC)
	cfg := phase6Config("https://n8n.example.internal:5678")
	cfg.CallbackTimeoutSeconds = 1

	client, err := NewClient(cfg, st, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}

	// Seed a tracked execution expecting workflow v2.0.0.
	_, _, err = st.CreateWorkflowExecutionIdempotent(storage.WorkflowExecutionRecord{
		ExecutionID:     "wfexec-cb-1",
		OperationID:     "op-cb-1",
		WorkflowName:    WorkflowAuthorizedDNSRecovery,
		IdempotencyKey:  "cb-idemp-1",
		EventID:         "evt-cb-1",
		EventType:       EventDNSRecoveryAuthorized,
		SchemaVersion:   EventSchemaVersion,
		WorkflowVersion: BundledWorkflowVersion,
		Status:          "dispatched",
		CreatedAt:       now,
		UpdatedAt:       now,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Also seed a version-mismatched installed workflow record to verify HealthCheck detection.
	_ = st.UpsertN8NInstalledWorkflow(storage.N8NInstalledWorkflow{
		Name:            WorkflowAuthorizedDNSRecovery,
		RemoteID:        "wf-1",
		Checksum:        "abc",
		WorkflowVersion: "1.0.0",
		Published:       true,
		InstalledBy:     "setup-test",
		InstalledAt:     now,
		LastVerifiedAt:  now,
	})
	if h := client.HealthCheck(context.Background()); h.WorkflowVersionMismatches != 1 {
		t.Fatalf("expected WorkflowVersionMismatches=1, got %+v", h)
	}

	var slowMode atomic.Bool
	handler := NewCallbackHandler(cfg, st, client, func(ctx context.Context, _ WorkflowCallbackPayload) error {
		if slowMode.Load() {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(3 * time.Second):
			}
		}
		return nil
	}, func() time.Time { return now })

	sendSigned := func(nonce, rawBody string, sigOverride ...string) *httptest.ResponseRecorder {
		ts := fmt.Sprintf("%d", now.Unix())
		sig := ComputeSignature(cfg.SigningSecret, ts, nonce, []byte(rawBody))
		if len(sigOverride) > 0 && sigOverride[0] != "" {
			sig = sigOverride[0]
		}
		req := httptest.NewRequest(http.MethodPost, "/api/v1/n8n/callback", bytes.NewBufferString(rawBody))
		req.Header.Set(HeaderTimestamp, ts)
		req.Header.Set(HeaderNonce, nonce)
		req.Header.Set(HeaderSignature, sig)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec
	}

	// 1. Invalid HMAC signature -> 401.
	if r := sendSigned("n-bad-sig", `{"execution_id":"wfexec-cb-1","workflow_name":"authorized_dns_recovery","status":"running"}`, "sha256=deadbeef"); r.Code != http.StatusUnauthorized {
		t.Fatalf("invalid signature expected 401, got %d (%s)", r.Code, r.Body.String())
	}

	// 2. Mutation-authority claim inside callback -> 403 ErrUnauthorizedMutationClaim + audit record.
	if r := sendSigned("n-auth-claim", `{
		"version":"aii/v1","workflow_version":"2.0.0","execution_id":"wfexec-cb-1","operation_id":"op-cb-1",
		"workflow_name":"authorized_dns_recovery","status":"succeeded","details":{"grant_mutation":true}
	}`); r.Code != http.StatusForbidden {
		t.Fatalf("mutation claim callback expected 403, got %d (%s)", r.Code, r.Body.String())
	}

	// 3. Workflow version mismatch -> 409 ErrWorkflowVersionMismatch.
	if r := sendSigned("n-wf-ver", `{
		"version":"aii/v1","workflow_version":"9.9.9","execution_id":"wfexec-cb-1","operation_id":"op-cb-1",
		"workflow_name":"authorized_dns_recovery","status":"succeeded"
	}`); r.Code != http.StatusConflict {
		t.Fatalf("workflow version mismatch expected 409, got %d (%s)", r.Code, r.Body.String())
	}

	// 4. Slow sink exceeding CallbackTimeoutSeconds -> 504 Gateway Timeout (without consuming execution irreversibly).
	slowMode.Store(true)
	if r := sendSigned("n-slow-1", `{
		"version":"aii/v1","workflow_version":"2.0.0","execution_id":"wfexec-cb-1","operation_id":"op-cb-1",
		"workflow_name":"authorized_dns_recovery","status":"running","sequence":1
	}`); r.Code != http.StatusGatewayTimeout {
		t.Fatalf("slow callback sink expected 504, got %d (%s)", r.Code, r.Body.String())
	}
	slowMode.Store(false)

	// 5. Valid terminal callback (sequence=5) succeeds, AND replay nonce is rejected 409.
	validCB := `{
		"version":"aii/v1","workflow_version":"2.0.0","event_type":"dns.recovery_authorized",
		"execution_id":"wfexec-cb-1","operation_id":"op-cb-1","workflow_name":"authorized_dns_recovery",
		"status":"succeeded","sequence":5,"timestamp":"` + fmt.Sprintf("%d", now.Unix()) + `"
	}`
	if r := sendSigned("n-valid-5", validCB); r.Code != http.StatusOK {
		t.Fatalf("valid terminal callback expected 200, got %d (%s)", r.Code, r.Body.String())
	}
	if r := sendSigned("n-valid-5", validCB); r.Code != http.StatusConflict {
		t.Fatalf("replay nonce expected 409, got %d (%s)", r.Code, r.Body.String())
	}

	// 6. Out-of-order / stale callback (sequence=2 or failed after succeeded) -> 409 ErrOutOfOrderCallback, state remains succeeded!
	if r := sendSigned("n-stale-2", `{
		"version":"aii/v1","workflow_version":"2.0.0","event_type":"dns.recovery_authorized",
		"execution_id":"wfexec-cb-1","operation_id":"op-cb-1","workflow_name":"authorized_dns_recovery",
		"status":"failed","sequence":2
	}`); r.Code != http.StatusConflict {
		t.Fatalf("out-of-order stale callback expected 409, got %d (%s)", r.Code, r.Body.String())
	}
	wfRec, err := st.GetWorkflowExecution("wfexec-cb-1")
	if err != nil || wfRec.Status != "succeeded" || wfRec.LastSequence != 5 {
		t.Fatalf("expected preserved terminal state succeeded@seq=5, got %+v err=%v", wfRec, err)
	}
}
