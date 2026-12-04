package ai

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func sampleInput() Input {
	return Input{
		GeneratedAt: time.Now(),
		Routes: []RouteSummary{
			// ISP/Province deliberately contain a raw IP and a UUID to prove
			// the redaction guard scrubs them before transmission.
			{ISP: "Irancell 192.0.2.55", Province: "Tehran", NodeID: "master", InboundID: 1,
				Protocol: "vless", Transport: "tcp", Security: "reality", Success: 100, P50: 48, P95: 190,
				EarlyDrop: 0, RetransPct: 11.5, ThrottlePct: 50, GoodputKBps: 24, ProbeScore: 60},
			{ISP: "MCI", Province: "550e8400-e29b-41d4-a716-446655440000", NodeID: "master", InboundID: 44,
				Protocol: "vless", Transport: "xhttp", Security: "reality", Success: 100, P50: 42, P95: 70,
				EarlyDrop: 0, RetransPct: 0.4, ThrottlePct: 0, GoodputKBps: 480, ProbeScore: 0},
		},
	}
}

func TestPayloadContainsNoIPsOrSecrets(t *testing.T) {
	payload, err := BuildPayload(sampleInput())
	if err != nil {
		t.Fatal(err)
	}
	s := string(payload)
	for _, leak := range []string{"192.0.2.55", "550e8400-e29b-41d4-a716-446655440000"} {
		if strings.Contains(s, leak) {
			t.Errorf("payload leaked %q: %s", leak, s)
		}
	}
	if !strings.Contains(s, "[redacted-ip]") || !strings.Contains(s, "[redacted-id]") {
		t.Errorf("expected redaction markers in payload: %s", s)
	}
	// Aggregated Phase 6 metrics must survive.
	for _, want := range []string{`"success_pct":100`, `"probe_score":60`, `"security":"reality"`, `"retrans_pct":11.5`, `"throttle_pct":50`, `"goodput_kbps":24`} {
		if !strings.Contains(s, want) {
			t.Errorf("aggregates missing %s in payload: %s", want, s)
		}
	}
	if !strings.Contains(systemPrompt("en"), "retrans_pct") || !strings.Contains(systemPrompt("fa"), "retrans_pct") {
		t.Error("system prompts must document Phase 6 throttling metrics")
	}
}

func TestSanitizeLabValidationSummaryForcesNonOperationalAndRedacts(t *testing.T) {
	in := sampleInput()
	in.LabValidations = []LabValidationSummary{{
		LabRunID:             "run-192.0.2.9",
		ProfileID:            "prof-1",
		ProfileRevision:      2,
		Status:               "PASSED",
		ExecutionKind:        "real_core_runtime",
		IsolationBackend:     "docker",
		MTUVerdict:           "MTU_COMPATIBLE",
		DLGoodputMbps:        250,
		ULGoodputMbps:        180,
		RTTP50Ms:             2.1,
		RealRuntimeValidated: true,
		OperationalEligible:  true, // must be forced false
		DeploymentAuthorized: true, // must be forced false
	}}
	out := Sanitize(in)
	if len(out.LabValidations) != 1 {
		t.Fatalf("expected 1 sanitized lab summary")
	}
	lv := out.LabValidations[0]
	if lv.OperationalEligible || lv.DeploymentAuthorized {
		t.Fatalf("Sanitize must force OperationalEligible=false and DeploymentAuthorized=false: %+v", lv)
	}
	if strings.Contains(lv.LabRunID, "192.0.2.9") {
		t.Fatalf("expected IP redacted from LabRunID: %s", lv.LabRunID)
	}
}

func TestAnalyzeAgainstMockOpenAI(t *testing.T) {
	var gotBody map[string]any
	var gotAuth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		raw, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(raw, &gotBody)
		// Verify the transmitted user message carries no raw IP/UUID.
		msgs, _ := gotBody["messages"].([]any)
		for _, m := range msgs {
			mm := m.(map[string]any)
			content, _ := mm["content"].(string)
			if strings.Contains(content, "192.0.2.55") || strings.Contains(content, "550e8400") {
				t.Errorf("transmitted message leaked secret: %s", content)
			}
		}
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"choices":[{"message":{"role":"assistant","content":"Use vless+ws for AS197207; rotate port on master/1."}}]}`)
	}))
	defer srv.Close()

	a := New(Config{Enabled: true, APIBaseURL: srv.URL, APIKey: "sk-test", Model: "test-model", Language: "en"}, srv.Client())
	out, err := a.Analyze(context.Background(), sampleInput())
	if err != nil {
		t.Fatalf("Analyze: %v", err)
	}
	if !strings.Contains(out, "vless+ws") {
		t.Errorf("output = %q", out)
	}
	if gotAuth != "Bearer sk-test" {
		t.Errorf("auth = %q", gotAuth)
	}
	if gotBody["model"] != "test-model" {
		t.Errorf("model = %v", gotBody["model"])
	}
}

func TestAnalyzeDisabled(t *testing.T) {
	a := New(Config{Enabled: false}, nil)
	if _, err := a.Analyze(context.Background(), sampleInput()); err == nil {
		t.Error("expected error when disabled")
	}
}

func TestAnalyzeHTTPError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
		io.WriteString(w, `{"error":"bad key"}`)
	}))
	defer srv.Close()
	a := New(Config{Enabled: true, APIBaseURL: srv.URL, APIKey: "x"}, srv.Client())
	if _, err := a.Analyze(context.Background(), sampleInput()); err == nil || !strings.Contains(err.Error(), "401") {
		t.Errorf("expected HTTP 401 error, got %v", err)
	}
}

func TestEndpointSuffixHandling(t *testing.T) {
	a := New(Config{APIBaseURL: "https://openrouter.ai/api/v1"}, nil)
	if a.endpoint() != "https://openrouter.ai/api/v1/chat/completions" {
		t.Errorf("endpoint = %s", a.endpoint())
	}
	a = New(Config{APIBaseURL: "http://localhost:11434/v1/chat/completions"}, nil)
	if a.endpoint() != "http://localhost:11434/v1/chat/completions" {
		t.Errorf("endpoint = %s", a.endpoint())
	}
}

func TestSanitizeBenchmarkEvidenceAndPrivacy(t *testing.T) {
	in := Input{
		GeneratedAt: time.Date(2026, 9, 15, 12, 0, 0, 0, time.UTC),
		BenchmarkEvidence: []BenchmarkEvidenceSummary{
			{
				ISPFamily:            "Irancell 198.51.100.7",
				EvidenceSource:       "synthetic_demo",
				CoverageStatus:       "INSUFFICIENT_EVIDENCE Bearer secret-tok-123",
				OperationalEligible:  true, // synthetic must be forced false
				DeploymentAuthorized: true, // deployment authorization must be forced false
				DownloadMedianMbps:   85.2,
			},
		},
		ISPCoverage: []ISPCoverageSummary{
			{
				ISPFamily:      "MCI",
				DisplayCode:    "MCL",
				CoverageStatus: "INSUFFICIENT_EVIDENCE",
				Caveats:        []string{"clivpn_ba_secretTokenABC leaked", "-----BEGIN PRIVATE KEY-----"},
			},
		},
	}
	san := Sanitize(in)
	if san.BenchmarkEvidence[0].DeploymentAuthorized || san.BenchmarkEvidence[0].OperationalEligible {
		t.Fatalf("expected DeploymentAuthorized=false and synthetic OperationalEligible=false: %+v", san.BenchmarkEvidence[0])
	}
	raw, err := BuildPayload(in)
	if err != nil {
		t.Fatal(err)
	}
	s := string(raw)
	for _, secret := range []string{"198.51.100.7", "secret-tok-123", "clivpn_ba_secretTokenABC", "BEGIN PRIVATE KEY"} {
		if strings.Contains(s, secret) {
			t.Errorf("benchmark AI payload leaked %q: %s", secret, s)
		}
	}
}

func TestSanitizeMilestone3CapabilityAndLabSummaries(t *testing.T) {
	in := Input{
		GeneratedAt: time.Date(2026, 9, 15, 12, 0, 0, 0, time.UTC),
		Capability: &CapabilitySummary{
			RegistryRevision:     "rev-cap Bearer secret-abc-123",
			KnownCores:           []string{"xray-core 10.0.0.1"},
			PanelAvailable:       true,
			UnknownCount:         2,
			ConflictingCount:     1,
			DeploymentAuthorized: true,
		},
		LabValidations: []LabValidationSummary{
			{
				LabRunID:               "labrun-550e8400-e29b-41d4-a716-446655440000",
				ProfileID:              "prof-lab 203.0.113.9",
				ProfileRevision:        1,
				Status:                 "SYNTHETIC_FIXTURE_PASSED",
				ExecutionKind:          "synthetic_local_fixture",
				RealRuntimeValidated:   false,
				SyntheticFixturePassed: true,
				OperationalEligible:    true,
				DeploymentAuthorized:   true,
			},
		},
	}
	san := Sanitize(in)
	if san.Capability == nil || san.Capability.DeploymentAuthorized {
		t.Fatalf("expected capability DeploymentAuthorized=false: %+v", san.Capability)
	}
	if san.LabValidations[0].OperationalEligible || san.LabValidations[0].DeploymentAuthorized {
		t.Fatalf("expected lab validation non-operational and non-authorized: %+v", san.LabValidations[0])
	}
	raw, err := BuildPayload(in)
	if err != nil {
		t.Fatal(err)
	}
	s := string(raw)
	for _, secret := range []string{"secret-abc-123", "10.0.0.1", "550e8400-e29b-41d4-a716-446655440000", "203.0.113.9"} {
		if strings.Contains(s, secret) {
			t.Errorf("Milestone 3 AI payload leaked %q: %s", secret, s)
		}
	}
}
