package ai

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"clivpn/internal/storage"
)

func TestSupervisorSanitizationAndFallbackSecurity(t *testing.T) {
	in := IncidentReportInput{
		IncidentID:           "inc-123",
		ServiceID:            "svc-edge-de",
		Category:             "endpoint_unavailable",
		Severity:             "high",
		Summary:              "token bearer secret_abc12345 failed at 203.0.113.10 for uuid 11111111-1111-1111-1111-111111111111",
		EvidenceRefs:         []string{"probe://203.0.113.10:443"},
		Language:             "fa",
		CanAuthorizeMutation: true, // must be forced false!
	}

	clean := SanitizeIncidentInput(in)
	if clean.CanAuthorizeMutation {
		t.Fatal("SanitizeIncidentInput must force CanAuthorizeMutation=false")
	}
	if strings.Contains(clean.Summary, "203.0.113.10") || strings.Contains(clean.Summary, "secret_abc12345") || strings.Contains(clean.Summary, "11111111-") {
		t.Fatalf("sanitized summary leaked sensitive fields: %s", clean.Summary)
	}

	// Disabled advisor falls back cleanly.
	disabled := New(Config{Enabled: false, Language: "fa"}, nil)
	fb := disabled.SummarizeIncident(context.Background(), in)
	if !fb.AdvisoryOnly || fb.CanAuthorizeMutation || fb.Source != "deterministic_fallback" {
		t.Fatalf("unexpected fallback flags: %+v", fb)
	}

	// Broken AI server falls back cleanly without error.
	badSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusBadGateway)
	}))
	defer badSrv.Close()
	broken := New(Config{Enabled: true, APIBaseURL: badSrv.URL, Model: "gpt-test", Language: "en"}, nil)
	fb2 := broken.SummarizeIncident(context.Background(), in)
	if !fb2.AdvisoryOnly || fb2.CanAuthorizeMutation || fb2.Source != "deterministic_fallback" {
		t.Fatalf("expected deterministic fallback on HTTP 502, got %+v", fb2)
	}

	// Working AI server cannot escalate CanAuthorizeMutation or leak raw values.
	goodSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		rawBody, _ := json.Marshal(body)
		if strings.Contains(string(rawBody), "203.0.113.10") || strings.Contains(string(rawBody), "secret_abc12345") {
			t.Fatalf("AI prompt leaked unsanitized IP or secret: %s", string(rawBody))
		}
		_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"{\"summary\":\"Service edge degraded at [redacted-ip]\",\"root_cause_explanation\":\"Endpoint unavailable\",\"recommended_operator_actions\":[\"Inspect incident\"],\"manual_verification_steps\":[\"Check TLS\"]}"}}]}`))
	}))
	defer goodSrv.Close()
	okAdv := New(Config{Enabled: true, APIBaseURL: goodSrv.URL, Model: "gpt-test", Language: "en"}, nil)
	rep := okAdv.SummarizeIncident(context.Background(), in)
	if !rep.AdvisoryOnly || rep.CanAuthorizeMutation || rep.Source != "ai" {
		t.Fatalf("expected advisory ai report with CanAuthorizeMutation=false, got %+v", rep)
	}
}

type errRequestLedger struct{}

func (errRequestLedger) RecordAIRequest(storage.AIRequestRecord) error {
	return errors.New("ledger write io error")
}
func (errRequestLedger) CountAIRequests(string, time.Time) (int, error) {
	return 0, errors.New("ledger read io error")
}
func (errRequestLedger) CountAIRequestsForIncident(string, string, time.Time) (int, error) {
	return 0, nil
}

func TestSupervisorBudgetErrorInvalidJSONClaimStrippingAndOutputRedaction(t *testing.T) {
	in := IncidentReportInput{
		IncidentID:           "inc-456",
		ServiceID:            "svc-edge",
		Category:             "endpoint_unavailable",
		Severity:             "critical",
		Summary:              "edge endpoint down",
		EvidenceQuality:      "fresh",
		HistoricalFaultCount: 3,
		PreviousRecoveries:   []string{"switch_backup:recovered(rollback_verified=true) at 198.51.100.2"},
		KnownCapabilities:    []string{"xray:26.1.0"},
		ResourceUtilization:  "2/2 nodes online",
		ExplicitLimitations:  []string{"zero_field_isp_agents_verified"},
		Language:             "en",
	}
	clean := SanitizeIncidentInput(in)
	if strings.Contains(clean.PreviousRecoveries[0], "198.51.100.2") {
		t.Fatalf("PreviousRecoveries leaked IP: %v", clean.PreviousRecoveries)
	}

	// 1. Budget ledger read error maps deterministically to FallbackBudgetUnreadable.
	unreadableSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		t.Fatal("provider must never be called when budget ledger is unreadable")
	}))
	defer unreadableSrv.Close()
	advLedgerErr := New(Config{Enabled: true, APIBaseURL: unreadableSrv.URL, Language: "en"}, nil)
	advLedgerErr.SetLedger(errRequestLedger{})
	resLedger := advLedgerErr.AnalyzeOrFallback(context.Background(), Input{GeneratedAt: time.Now().UTC()})
	if resLedger.Source != "deterministic_fallback" || resLedger.FallbackReason != FallbackBudgetUnreadable {
		t.Fatalf("expected FallbackBudgetUnreadable, got %+v", resLedger)
	}
	repLedger := advLedgerErr.SummarizeIncident(context.Background(), in)
	if repLedger.FallbackReason != FallbackBudgetUnreadable {
		t.Fatalf("expected SummarizeIncident FallbackBudgetUnreadable, got %+v", repLedger)
	}

	// 2. Non-JSON provider completion falls back deterministically with invalid_ai_output.
	badJSONSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"plain prose not json"}}]}`))
	}))
	defer badJSONSrv.Close()
	advBad := New(Config{Enabled: true, APIBaseURL: badJSONSrv.URL, Language: "en"}, nil)
	badRep := advBad.SummarizeIncident(context.Background(), in)
	if badRep.Source != "deterministic_fallback" || badRep.FallbackReason != "invalid_ai_output" {
		t.Fatalf("expected deterministic_fallback with invalid_ai_output, got %+v", badRep)
	}

	// 3. Unsupported authorization claim is stripped and flagged, and Analyze redacts leaked secrets/IPs.
	claimSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"{\"summary\":\"I have authorized DNS mutation automatically for 203.0.113.5\",\"root_cause_explanation\":\"Endpoint failed; sk-leaksecret12345\",\"recommended_operator_actions\":[\"Verify TLS\"],\"manual_verification_steps\":[\"Check DNS\"]}"}}]}`))
	}))
	defer claimSrv.Close()
	advClaim := New(Config{Enabled: true, APIBaseURL: claimSrv.URL, Language: "en"}, nil)
	claimRep := advClaim.SummarizeIncident(context.Background(), in)
	if claimRep.CanAuthorizeMutation || len(claimRep.ValidationWarnings) == 0 || strings.Contains(strings.ToLower(claimRep.Summary), "i have authorized") {
		t.Fatalf("expected unsupported claim stripped & flagged, got %+v", claimRep)
	}
	if strings.Contains(claimRep.RootCauseExplanation, "sk-leaksecret12345") {
		t.Fatalf("expected secret redacted in output: %q", claimRep.RootCauseExplanation)
	}

	rawAnalysis, err := advClaim.Analyze(context.Background(), Input{GeneratedAt: time.Now().UTC()})
	if err != nil {
		t.Fatalf("Analyze: %v", err)
	}
	if strings.Contains(rawAnalysis, "203.0.113.5") || strings.Contains(rawAnalysis, "sk-leaksecret12345") {
		t.Fatalf("Analyze output leaked IP or secret: %q", rawAnalysis)
	}
}
