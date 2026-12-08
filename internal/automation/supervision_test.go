package automation

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"clivpn/internal/ai"
	"clivpn/internal/storage"
)

func TestBuildAIInputWithPolicyIncludesPhase7SupervisionContext(t *testing.T) {
	st, _, _, _, cfg, ep, now := setupOrchestratorFixture(t, ModeShadow)
	if err := st.UpsertInboundProtection(storage.InboundProtection{
		NodeID: "node-de-1", InboundID: 10, Reason: "operator maintenance", Actor: "admin:1", CreatedAt: *now,
	}); err != nil {
		t.Fatal(err)
	}
	zone := storage.DNSZoneDiscoveryStatusRecord{
		ZoneKey: "mock|example.com", Provider: "mock", Zone: "example.com",
		Status: storage.DNSZoneDiscoveryOK, Complete: true, ProviderAvailable: true,
		TotalRecords: 1, ACount: 1, MatchedCount: 1, LastSuccessAt: *now, UpdatedAt: *now,
	}
	rec := storage.DiscoveredDNSRecord{
		InventoryKey: "inv-1", Provider: "mock", Zone: "example.com", ProviderRecordID: "rec-edge",
		Name: "edge.example.com", RecordType: "A", RecordClass: "A", Content: "203.0.113.10",
		RevisionHash: "h1", DiscoveredAt: *now, LastSeenAt: *now, InventoryState: storage.DNSInventoryMatched,
		OwnershipVerified: true, Authorized: true, UpdatedAt: *now,
	}
	if err := st.SaveZoneDiscoverySnapshot(zone, []storage.DiscoveredDNSRecord{rec}); err != nil {
		t.Fatal(err)
	}

	in := BuildAIInputWithPolicy(st, cfg, time.Hour, "speed")
	if in.Supervision == nil {
		t.Fatal("expected Phase 7 supervision context")
	}
	if in.Supervision.DNSInventory == nil || in.Supervision.DNSInventory.ZoneCount < 1 {
		t.Fatalf("expected DNS inventory summary, got %+v", in.Supervision.DNSInventory)
	}
	if in.Supervision.OperatorPolicy == nil || in.Supervision.OperatorPolicy.Mode != ModeShadow {
		t.Fatalf("expected operator policy context, got %+v", in.Supervision.OperatorPolicy)
	}
	var sawProtection bool
	for _, p := range in.Supervision.ProtectionStatus {
		if p.Active && p.ResourceID == ai.InboundResourceID("node-de-1", 10) {
			sawProtection = true
		}
	}
	if !sawProtection {
		t.Fatalf("expected protection status for the inbound, got %+v", in.Supervision.ProtectionStatus)
	}
	known := map[string]bool{}
	for _, r := range in.Supervision.Resources {
		known[r.ID] = true
	}
	if !known[ai.EndpointResourceID(ep.ServiceID)] {
		t.Fatal("expected the incident endpoint identity in the resource catalog")
	}
	payload, err := ai.BuildPayload(in)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(payload), "203.0.113.10") {
		t.Fatalf("raw IP leaked into the supervision payload: %s", payload)
	}
}

func TestSuperviseIncidentPersistsAdvisoryReportAndStaysNonAuthorizing(t *testing.T) {
	st, _, _, orch, cfg, ep, now := setupOrchestratorFixture(t, ModeShadow)
	res, err := orch.EvaluateObservations(context.Background(), ep, downObservations(*now), nil)
	if err != nil || res.Incident == nil {
		t.Fatalf("fixture incident failed: %+v err=%v", res, err)
	}
	rep, err := orch.SuperviseIncident(context.Background(), res.Incident.IncidentID)
	if err != nil {
		t.Fatal(err)
	}
	if !rep.Offline || rep.AI.Source != "deterministic_fallback" {
		t.Fatalf("disabled AI must degrade to the deterministic report, got %+v", rep.AI)
	}
	if rep.AI.CanAuthorizeMutation || !rep.AI.AdvisoryOnly {
		t.Fatalf("advisory invariants violated: %+v", rep.AI)
	}
	if rep.Policy.AutoExecutionEligible || rep.Policy.Decision == SupervisionDecisionOptInAuto {
		t.Fatalf("AI advice must never become auto-eligible on its own: %+v", rep.Policy)
	}
	reports, err := st.ListAIReports(AIReportKindIncidentSupervision, 5)
	if err != nil || len(reports) != 1 || reports[0].IncidentID != res.Incident.IncidentID {
		t.Fatalf("expected one persisted supervision report, got %+v err=%v", reports, err)
	}
	text := RenderSupervisionFA(rep)
	for _, want := range []string{"چه اتفاقی افتاده", "منابع تحت تأثیر", "شواهد موجود", "ناشناخته", "اقدام پیشنهادی", "امن یا مسدود", "آخرین نتیجه تغییر/بازگشت"} {
		if !strings.Contains(text, want) {
			t.Fatalf("Persian report missing %q:\n%s", want, text)
		}
	}

	// The supervision call refreshed decision memory and the AI input carries the compact
	// historical summary plus opaque decision evidence.
	in := BuildAIInputWithPolicy(st, cfg, time.Hour, cfg.Objective())
	if in.Supervision == nil || in.Supervision.DecisionMemory == nil || in.Supervision.DecisionMemory.TotalDecisions < 1 {
		t.Fatalf("expected decision memory in the AI input, got %+v", in.Supervision)
	}
	var sawDecisionEvidence bool
	for _, e := range in.Supervision.Evidence {
		if e.Kind == ai.EvidenceKindDecision {
			sawDecisionEvidence = true
		}
	}
	if !sawDecisionEvidence {
		t.Fatal("expected opaque decision evidence in the supervision catalog")
	}
}

func TestSuperviseIncidentRejectsFabricatedAIOutput(t *testing.T) {
	_, _, _, orch, _, ep, now := setupOrchestratorFixture(t, ModeShadow)
	res, err := orch.EvaluateObservations(context.Background(), ep, downObservations(*now), nil)
	if err != nil || res.Incident == nil {
		t.Fatalf("fixture incident failed: %+v err=%v", res, err)
	}
	expectedID := supervisionDiagnosisID(*res.Incident, ep)
	fake := ai.StructuredDiagnosis{
		SchemaVersion:           ai.DiagnosisSchemaVersion,
		DiagnosisID:             expectedID,
		IncidentCategory:        ai.CategoryServiceUnavailable,
		AffectedResourceIDs:     []string{"res-ghost-9999"},
		EvidenceReferences:      []string{"ev-ghost-9999"},
		AlternativeExplanations: []string{"توضیح جایگزین"},
		Confidence:              ai.ConfidenceLow,
		ProposedActionType:      ai.ProposedActionDiagnosticOnly,
		ExpectedBenefit:         "بررسی بیشتر",
		PotentialImpact:         "بدون تغییر",
		RiskClassification:      ai.RiskLow,
		RequiredVerification:    []string{ai.VerifyIndependentProbe},
		ExplanationFA:           "این خروجی ساختگی باید رد شود.",
	}
	raw, _ := json.Marshal(fake)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		enc, _ := json.Marshal(string(raw))
		_, _ = w.Write([]byte(`{"choices":[{"message":{"content":` + string(enc) + `}}]}`))
	}))
	defer srv.Close()
	orch.advisor = ai.New(ai.Config{Enabled: true, APIBaseURL: srv.URL, Model: "stub", Language: "fa"}, srv.Client())

	rep, err := orch.SuperviseIncident(context.Background(), res.Incident.IncidentID)
	if err != nil {
		t.Fatal(err)
	}
	if !rep.Offline || rep.AI.FallbackReason != "invalid_ai_output" {
		t.Fatalf("fabricated AI output must be rejected: %+v", rep.AI)
	}
	joined := strings.Join(rep.AI.Rejections, "|")
	if !strings.Contains(joined, "fabricated_resource_id") || !strings.Contains(joined, "fabricated_evidence_reference") {
		t.Fatalf("expected fabrication rejections, got %s", joined)
	}
	if rep.AI.CanAuthorizeMutation {
		t.Fatal("rejected AI output must never authorize mutation")
	}
}

// TestSuperviseIncidentConcurrentWithModeChange is a regression guard for the shared
// configuration pointer: supervision must copy configuration under the orchestrator lock
// instead of reading fields from a struct another goroutine is mutating. Run with -race on
// Linux CI to exercise the detector.
func TestSuperviseIncidentConcurrentWithModeChange(t *testing.T) {
	_, _, _, orch, _, ep, now := setupOrchestratorFixture(t, ModeShadow)
	res, err := orch.EvaluateObservations(context.Background(), ep, downObservations(*now), nil)
	if err != nil || res.Incident == nil {
		t.Fatalf("fixture incident failed: %+v err=%v", res, err)
	}
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for i := 0; i < 5; i++ {
			_ = orch.SetMode(ModeShadow, "admin:1")
		}
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < 5; i++ {
			if _, serr := orch.SuperviseIncident(context.Background(), res.Incident.IncidentID); serr != nil {
				t.Errorf("SuperviseIncident: %v", serr)
			}
		}
	}()
	wg.Wait()
}

func TestSupervisionMarksUnreadableDecisionMemory(t *testing.T) {
	st, err := storage.Open(filepath.Join(t.TempDir(), "closed.db"))
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	in := ai.Input{}
	enrichAIWithSupervisionContext(st, nil, &in, time.Now().UTC())
	if in.Supervision == nil || in.Supervision.DecisionMemory == nil {
		t.Fatalf("expected a decision memory digest, got %+v", in.Supervision)
	}
	var marked bool
	for _, m := range in.Supervision.DecisionMemory.MissingEvidence {
		if m == "decision_memory_unreadable" {
			marked = true
		}
	}
	if !marked {
		t.Fatalf("unreadable history must not be reported as empty: %+v", in.Supervision.DecisionMemory.MissingEvidence)
	}
}

func TestEvaluateAIActionPolicyNeverWidensDeterministicPolicy(t *testing.T) {
	_, _, _, orch, cfg, ep, now := setupOrchestratorFixture(t, ModeShadow)
	res, err := orch.EvaluateObservations(context.Background(), ep, downObservations(*now), nil)
	if err != nil || res.Incident == nil {
		t.Fatalf("fixture incident failed: %+v err=%v", res, err)
	}
	inc := *res.Incident
	diag := ai.StructuredDiagnosis{
		SchemaVersion:      ai.DiagnosisSchemaVersion,
		DiagnosisID:        "diag-test0001",
		IncidentCategory:   ai.CategoryServiceUnavailable,
		ProposedActionType: ai.ProposedActionDNSFailover,
	}
	dec := EvaluateAIActionPolicy(cfg.Automation, cfg.DNSManager, ep, inc, diag, *now, SafetyState{}, false, "", false)
	if dec.AutoExecutionEligible || dec.Decision != SupervisionDecisionOperatorApprove || !dec.RequiresOperatorApproval {
		t.Fatalf("shadow mode must require approval, got %+v", dec)
	}
	if !dec.DeterministicEligible {
		t.Fatalf("expected the deterministic plan to be eligible in the fixture: %+v", dec)
	}

	cfg.Automation.AuthorizedServers = []string{"node-other"}
	unauthorized := EvaluateAIActionPolicy(cfg.Automation, cfg.DNSManager, ep, inc, diag, *now, SafetyState{}, false, "", false)
	if unauthorized.Allowed || unauthorized.Decision != SupervisionDecisionBlocked {
		t.Fatalf("operator resource lists must restrict AI-proposed recovery: %+v", unauthorized)
	}
	cfg.Automation.AuthorizedServers = nil

	blocked := EvaluateAIActionPolicy(cfg.Automation, cfg.DNSManager, ep, inc, diag, *now, SafetyState{EmergencyStop: true}, false, "", true)
	if blocked.Allowed || blocked.Decision != SupervisionDecisionBlocked || blocked.AutoExecutionEligible {
		t.Fatalf("emergency stop must block AI-proposed recovery: %+v", blocked)
	}
	protected := EvaluateAIActionPolicy(cfg.Automation, cfg.DNSManager, ep, inc, diag, *now, SafetyState{}, true, "operator protection", false)
	if protected.Allowed || protected.Decision != SupervisionDecisionBlocked {
		t.Fatalf("manual protection must block AI-proposed recovery: %+v", protected)
	}

	cfg.Automation.Mode = ModeControlledAuto
	cfg.Automation.ControlledAutoAuthorizedBy = "admin:1"
	cfg.Automation.AIAutoRecoveryOptIn = true
	optIn := EvaluateAIActionPolicy(cfg.Automation, cfg.DNSManager, ep, inc, diag, *now, SafetyState{}, false, "", false)
	if optIn.Decision != SupervisionDecisionOptInAuto || !optIn.AutoExecutionEligible {
		t.Fatalf("explicit opt-in plus valid controlled_auto should be eligible: %+v", optIn)
	}
	cfg.Automation.AIAutoRecoveryOptIn = false
	noOptIn := EvaluateAIActionPolicy(cfg.Automation, cfg.DNSManager, ep, inc, diag, *now, SafetyState{}, false, "", false)
	if noOptIn.Decision != SupervisionDecisionOperatorApprove || noOptIn.AutoExecutionEligible {
		t.Fatalf("without the operator opt-in only approval is allowed: %+v", noOptIn)
	}

	restore := diag
	restore.ProposedActionType = ai.ProposedActionDNSRestore
	mismatch := EvaluateAIActionPolicy(cfg.Automation, cfg.DNSManager, ep, inc, restore, *now, SafetyState{}, false, "", false)
	if mismatch.Allowed || mismatch.Decision != SupervisionDecisionBlocked {
		t.Fatalf("AI action must match the deterministic plan action: %+v", mismatch)
	}

	perf := diag
	perf.IncidentCategory = ai.CategoryPerformanceRegression
	perf.ProposedActionType = ai.ProposedActionDNSFailover
	perfDecision := EvaluateAIActionPolicy(cfg.Automation, cfg.DNSManager, ep, inc, perf, *now, SafetyState{}, false, "", false)
	if perfDecision.Allowed || perfDecision.Decision != SupervisionDecisionBlocked {
		t.Fatalf("performance regression alone must never authorize infrastructure change: %+v", perfDecision)
	}
}
