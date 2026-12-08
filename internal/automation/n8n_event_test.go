package automation

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"clivpn/internal/config"
	"clivpn/internal/orchestration"
)

// TestAuthorizedRecoveryEventCarriesPlanMetadata pins the event contract the bundled
// authorized-dns-recovery workflow validates: payload.authorized must be true and a typed
// action must be present. It captures the real dispatch body instead of trusting docs.
func TestAuthorizedRecoveryEventCarriesPlanMetadata(t *testing.T) {
	st, _, _, orch, cfg, ep, now := setupOrchestratorFixture(t, ModeControlledAuto)
	cfg.Automation.ControlledAutoAuthorizedBy = "admin:1"

	var mu sync.Mutex
	var bodies []map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		body["__path"] = r.URL.Path
		mu.Lock()
		bodies = append(bodies, body)
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"accepted":true,"execution_id":"exec-test"}`))
	}))
	defer srv.Close()

	cfg.N8N = config.N8NConfig{
		Enabled:               true,
		BaseURL:               srv.URL,
		AllowInsecureLoopback: true,
		SigningSecret:         strings.Repeat("s", 32),
		AuthBearerToken:       "test-token",
		AllowedWorkflows: []string{
			orchestration.WorkflowIncidentNotification,
			orchestration.WorkflowAuthorizedDNSRecovery,
			orchestration.WorkflowRecoveryVerification,
			orchestration.WorkflowRecoveryFailureReport,
		},
	}
	client, err := orchestration.NewClient(cfg.N8N, st, func() time.Time { return *now })
	if err != nil {
		t.Fatal(err)
	}
	orch.n8n = client

	res, err := orch.EvaluateObservations(context.Background(), ep, downObservations(*now), nil)
	if err != nil || res.Operation == nil {
		t.Fatalf("expected an executed recovery, got res=%+v err=%v", res, err)
	}

	mu.Lock()
	defer mu.Unlock()
	var found bool
	for _, b := range bodies {
		if b["event_type"] != orchestration.EventDNSRecoveryAuthorized {
			continue
		}
		found = true
		payload, _ := b["payload"].(map[string]any)
		if payload == nil {
			t.Fatalf("authorized event has no payload object: %+v", b)
		}
		if payload["authorized"] != true {
			t.Fatalf("authorized event must carry authorized=true, got %+v", payload)
		}
		if s, _ := payload["proposed_action"].(string); strings.TrimSpace(s) == "" {
			t.Fatalf("authorized event must carry a typed proposed_action, got %+v", payload)
		}
	}
	if !found {
		t.Fatalf("no dns.recovery_authorized event was dispatched (%d bodies)", len(bodies))
	}
}
