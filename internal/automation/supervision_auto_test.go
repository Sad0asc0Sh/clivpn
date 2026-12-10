package automation

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"clivpn/internal/ai"
)

func TestPhase11_4_AutoSupervisionIsDeduplicatedAndBudgeted(t *testing.T) {
	st, _, _, orch, cfg, ep, now := setupOrchestratorFixture(t, ModeShadow)
	res, err := orch.EvaluateObservations(context.Background(), ep, downObservations(*now), nil)
	if err != nil || res.Incident == nil {
		t.Fatalf("fixture incident failed: %+v err=%v", res, err)
	}
	inc := *res.Incident

	var requests atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		// Malformed structured output: the supervisor must degrade to the
		// deterministic diagnosis instead of trusting it.
		_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"not-a-structured-diagnosis"}}]}`))
	}))
	defer srv.Close()
	advisor := ai.New(ai.Config{Enabled: true, APIBaseURL: srv.URL, Model: "stub", Language: "en"}, nil)
	advisor.SetLedger(st)
	orch.advisor = advisor
	cfg.AI.AutoSupervise = true

	orch.maybeAutoSupervise(context.Background(), inc, ep)
	orch.maybeAutoSupervise(context.Background(), inc, ep) // same diagID: deduplicated
	if n := requests.Load(); n != 1 {
		t.Fatalf("expected exactly one provider request per diagnosis identity, got %d", n)
	}
	reports, err := st.ListAIReports(AIReportKindIncidentSupervision, 10)
	if err != nil || len(reports) != 1 {
		t.Fatalf("expected one persisted supervision report, got %+v err=%v", reports, err)
	}
	rep, err := orch.latestSupervisionReport(inc.IncidentID)
	if err != nil {
		t.Fatal(err)
	}
	if rep.AI.CanAuthorizeMutation || !rep.AI.AdvisoryOnly || rep.AI.Source != "deterministic_fallback" {
		t.Fatalf("AI must stay advisory and fall back deterministically: %+v", rep.AI)
	}
	if rep.Policy.AutoExecutionEligible {
		t.Fatalf("AI supervision must never become auto-eligible by itself: %+v", rep.Policy)
	}

	// Per-episode budget is enforced from persisted reports, not memory.
	cfg.AI.MaxIncidentReportsPerEpisode = 1
	if orch.supervisionEpisodeBudgetAvailable(inc) {
		t.Fatal("episode budget must be exhausted after the persisted report")
	}
}

func TestPhase11_4_AutoSupervisionRequiresExplicitOptIn(t *testing.T) {
	st, _, _, orch, cfg, ep, now := setupOrchestratorFixture(t, ModeShadow)
	res, err := orch.EvaluateObservations(context.Background(), ep, downObservations(*now), nil)
	if err != nil || res.Incident == nil {
		t.Fatalf("fixture incident failed: %+v err=%v", res, err)
	}
	var requests atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		_, _ = w.Write([]byte(`{}`))
	}))
	defer srv.Close()
	advisor := ai.New(ai.Config{Enabled: true, APIBaseURL: srv.URL, Model: "stub", Language: "en"}, nil)
	advisor.SetLedger(st)
	orch.advisor = advisor
	cfg.AI.AutoSupervise = false
	orch.maybeAutoSupervise(context.Background(), *res.Incident, ep)
	if requests.Load() != 0 {
		t.Fatalf("auto supervision must be opt-in, got %d requests", requests.Load())
	}
}
