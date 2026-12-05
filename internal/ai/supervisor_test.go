package ai

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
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
