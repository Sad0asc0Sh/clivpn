package ai

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"clivpn/internal/storage"
)

// stubProvider counts provider calls and records the last request body.
type stubProvider struct {
	calls atomic.Int32
	last  atomic.Value // []byte
	srv   *httptest.Server
}

func newStubProvider(t *testing.T) *stubProvider {
	t.Helper()
	p := &stubProvider{}
	p.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p.calls.Add(1)
		body, _ := io.ReadAll(io.LimitReader(r.Body, 64*1024))
		p.last.Store(body)
		_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"{\"summary\":\"brief advisory text\"}"}}]}`))
	}))
	t.Cleanup(p.srv.Close)
	return p
}

func (p *stubProvider) advisor(budget Budget) *Advisor {
	return New(Config{
		Enabled: true, APIBaseURL: p.srv.URL, Model: "stub-model", Language: "en",
		MaxRequestsPerDay: budget.MaxRequestsPerDay, MaxIncidentReportsPerEpisode: budget.MaxIncidentReportsPerEpisode,
	}, nil)
}

func sampleIncident() IncidentReportInput {
	return IncidentReportInput{
		IncidentID: "inc-svc-1-endpoint_unavailable-ab12", ServiceID: "svc-1", Category: "endpoint_unavailable",
		Severity: "critical", Summary: "tcp dial timeout", ObservationCount: 4, IndependentSources: 2,
	}
}

func TestAutomaticIncidentReportsAreCadenceLimitedButManualReportsAreAnswered(t *testing.T) {
	p := newStubProvider(t)
	av := p.advisor(Budget{MaxRequestsPerDay: 50, MaxIncidentReportsPerEpisode: 2})

	for i := 0; i < 2; i++ {
		rep := av.SummarizeIncident(context.Background(), sampleIncident())
		if rep.Source != "ai" || rep.FallbackReason != "" || rep.Summary != "brief advisory text" {
			t.Fatalf("call %d must reach the provider: %+v", i, rep)
		}
	}
	third := av.SummarizeIncident(context.Background(), sampleIncident())
	if third.Source != "deterministic_fallback" || third.FallbackReason != "episode_report_limit" {
		t.Fatalf("third automatic report must stay offline: %+v", third)
	}
	if n := p.calls.Load(); n != 2 {
		t.Fatalf("cadence limit must stop provider calls, got %d", n)
	}

	manual := av.SummarizeIncidentManual(context.Background(), sampleIncident())
	if manual.Source != "ai" || p.calls.Load() != 3 {
		t.Fatalf("an explicit operator request must still be answered: %+v calls=%d", manual, p.calls.Load())
	}
	if !manual.AdvisoryOnly || manual.CanAuthorizeMutation {
		t.Fatal("AI output must stay strictly advisory")
	}
}

func TestDailyRequestBudgetIsSharedAcrossKindsAndSurvivesRestart(t *testing.T) {
	st, err := storage.Open(filepath.Join(t.TempDir(), "budget.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	day := time.Date(2026, 12, 5, 8, 0, 0, 0, time.UTC)
	p := newStubProvider(t)

	build := func() *Advisor {
		av := p.advisor(Budget{MaxRequestsPerDay: 3, MaxIncidentReportsPerEpisode: 10})
		av.SetLedger(st)
		av.SetClock(func() time.Time { return day })
		return av
	}
	av := build()
	for i := 0; i < 3; i++ {
		rep := av.SummarizeIncidentManual(context.Background(), sampleIncident())
		if rep.Source != "ai" {
			t.Fatalf("request %d inside the budget must reach the provider: %+v", i, rep)
		}
	}
	over := av.SummarizeIncident(context.Background(), sampleIncident())
	if over.FallbackReason != "budget_exhausted" || over.Source != "deterministic_fallback" {
		t.Fatalf("exhausted budget must yield the deterministic brief: %+v", over)
	}
	if _, err := av.Analyze(context.Background(), sampleInput()); !errors.Is(err, ErrBudgetExhausted) {
		t.Fatalf("analysis must report the exhausted budget, got %v", err)
	}
	if n := p.calls.Load(); n != 3 {
		t.Fatalf("no provider call may happen once the budget is spent, got %d calls", n)
	}

	// A restart keeps the ledger: the budget is a durable operator limit, not a per-process counter.
	restarted := build()
	if rep := restarted.SummarizeIncidentManual(context.Background(), sampleIncident()); rep.FallbackReason != "budget_exhausted" {
		t.Fatalf("budget must survive a restart: %+v", rep)
	}
	status := restarted.BudgetStatus()
	if !status.Enabled || status.UsedToday != 3 || status.MaxRequestsPerDay != 3 {
		t.Fatalf("unexpected budget status: %+v", status)
	}

	// The next UTC day opens a fresh budget.
	nextDay := time.Date(2026, 12, 6, 8, 0, 0, 0, time.UTC)
	restarted.SetClock(func() time.Time { return nextDay })
	if rep := restarted.SummarizeIncidentManual(context.Background(), sampleIncident()); rep.Source != "ai" || p.calls.Load() != 4 {
		t.Fatalf("a new day must restore provider access: %+v calls=%d", rep, p.calls.Load())
	}
}

func TestUnreadableLedgerFailsClosedWithoutProviderCall(t *testing.T) {
	p := newStubProvider(t)
	av := p.advisor(Budget{})
	av.SetLedger(brokenLedger{})
	rep := av.SummarizeIncident(context.Background(), sampleIncident())
	if rep.FallbackReason != "budget_unreadable" || rep.Source != "deterministic_fallback" {
		t.Fatalf("an unreadable budget must fail closed: %+v", rep)
	}
	if _, err := av.Analyze(context.Background(), sampleInput()); err == nil {
		t.Fatal("analysis must refuse to call the provider when the budget cannot be read")
	}
	if n := p.calls.Load(); n != 0 {
		t.Fatalf("provider must not be called with an unreadable budget, got %d calls", n)
	}
}

type brokenLedger struct{}

func (brokenLedger) RecordAIRequest(storage.AIRequestRecord) error { return errors.New("ledger down") }
func (brokenLedger) CountAIRequests(string, time.Time) (int, error) {
	return 0, errors.New("ledger down")
}
func (brokenLedger) CountAIRequestsForIncident(string, string, time.Time) (int, error) {
	return 0, errors.New("ledger down")
}

func TestAdvisorNeverRequestsToolsOrMutationAuthority(t *testing.T) {
	p := newStubProvider(t)
	av := p.advisor(Budget{})
	if rep := av.SummarizeIncident(context.Background(), sampleIncident()); !rep.AdvisoryOnly || rep.CanAuthorizeMutation {
		t.Fatalf("incident brief must never carry mutation authority: %+v", rep)
	}
	if _, err := av.Analyze(context.Background(), sampleInput()); err != nil {
		t.Fatal(err)
	}
	raw, _ := p.last.Load().([]byte)
	var body map[string]any
	if err := json.Unmarshal(raw, &body); err != nil {
		t.Fatalf("request body must be plain JSON: %v (%s)", err, string(raw))
	}
	for _, forbidden := range []string{"tools", "functions", "function_call", "tool_choice", "mcp"} {
		if _, ok := body[forbidden]; ok {
			t.Fatalf("advisor request must not expose %q capabilities: %s", forbidden, string(raw))
		}
	}
	for _, allowed := range []string{"model", "messages", "temperature"} {
		if _, ok := body[allowed]; !ok {
			t.Fatalf("advisor request must carry %q: %s", allowed, string(raw))
		}
	}
	if len(body) != 3 {
		t.Fatalf("advisor request must contain only model/messages/temperature, got keys %v", body)
	}
}

func TestProviderOutageYieldsDeterministicBrief(t *testing.T) {
	down := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusBadGateway)
	}))
	defer down.Close()
	av := New(Config{Enabled: true, APIBaseURL: down.URL, Model: "m", Language: "fa"}, nil)
	rep := av.SummarizeIncident(context.Background(), sampleIncident())
	if rep.Source != "deterministic_fallback" || rep.FallbackReason != "provider_unavailable" || !rep.AdvisoryOnly {
		t.Fatalf("provider outage must degrade to the deterministic brief: %+v", rep)
	}
	if !strings.Contains(rep.Summary, "endpoint_unavailable") {
		t.Fatalf("deterministic brief must still explain the incident: %q", rep.Summary)
	}
}

func TestSanitizeAndDeterministicAnalysisFallback(t *testing.T) {
	in := Input{
		GeneratedAt: time.Now().UTC(),
		Objective:   "gaming",
		ServiceHealth: &ServiceHealthSummary{
			TotalServers:      2,
			OnlineServers:     1,
			Endpoints:         2,
			Healthy:           1,
			FrozenServices:    1,
			ProtectedInbounds: 1,
			DegradedReasons:   []string{"server 198.51.100.77 timed out with Bearer secret-abc-12345"},
		},
		OpenIncidents: []IncidentDigest{{
			IncidentID:  "inc-1",
			ServiceID:   "svc-1",
			Category:    "endpoint_unavailable",
			Severity:    "high",
			Occurrences: 3,
		}},
		RecurringFaults: []RecurringFaultSummary{{
			ServiceID: "svc-1",
			Category:  "endpoint_unavailable",
			Count:     4,
		}},
		Recoveries: []RecoveryOutcomeSummary{{
			OperationID:      "op-9",
			ServiceID:        "svc-1",
			Action:           "failover_dns",
			Status:           "recovered",
			RollbackVerified: true,
		}},
		ISPCoverage: []ISPCoverageSummary{{
			ISPFamily:      "MCI",
			DisplayCode:    "MCI",
			CoverageStatus: "INSUFFICIENT_EVIDENCE",
		}},
		MissingEvidence: []string{"recent_route_telemetry_missing"},
	}

	raw, _ := BuildPayload(in)
	if strings.Contains(string(raw), "198.51.100.77") || strings.Contains(string(raw), "secret-abc-12345") {
		t.Fatalf("Sanitize leaked IP or bearer token into payload: %s", string(raw))
	}

	disabled := New(Config{Enabled: false, Language: "fa"}, nil)
	res := disabled.AnalyzeOrFallback(context.Background(), in)
	if res.Source != "deterministic_fallback" || res.FallbackReason != FallbackDisabled || !res.AdvisoryOnly || res.CanAuthorizeMutation {
		t.Fatalf("unexpected disabled fallback result: %+v", res)
	}
	if !strings.Contains(res.Text, "svc-1") || !strings.Contains(res.Text, "INSUFFICIENT_EVIDENCE") || !strings.Contains(res.Text, "op-9") {
		t.Fatalf("deterministic Persian report missing expected incident/evidence/recovery summary: %s", res.Text)
	}

	exhausted := New(Config{Enabled: true, APIBaseURL: "https://example.invalid", Language: "en", MaxRequestsPerDay: 1}, nil)
	exhausted.memDay = exhausted.dayKeyLocked()
	exhausted.memByKind[RequestKindRouteAnalysis] = 1
	resEN := exhausted.AnalyzeOrFallback(context.Background(), in)
	if resEN.Source != "deterministic_fallback" || resEN.FallbackReason != FallbackBudgetExhausted {
		t.Fatalf("unexpected exhausted budget fallback: %+v", resEN)
	}
	if !strings.Contains(resEN.Text, "svc-1") || !strings.Contains(resEN.Text, "op-9") {
		t.Fatalf("deterministic English report missing incident/recovery summary: %s", resEN.Text)
	}
}
