package automation

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"clivpn/internal/ai"
	"clivpn/internal/config"
	"clivpn/internal/orchestration"
	"clivpn/internal/storage"
)

// stubProber returns fixed observations so a full coordination cycle runs without a network.
type stubProber struct {
	obs func() []Observation
}

func (s stubProber) Observe(context.Context, storage.ServiceEndpointRecord) ([]Observation, error) {
	return s.obs(), nil
}

func healthyObservations(now time.Time) []Observation {
	obs := downObservations(now)
	for i := range obs {
		obs[i].TCPConnectOK, obs[i].TLSHandshakeOK, obs[i].TLSCertValid, obs[i].HTTPHealthOK = true, true, true, true
		obs[i].AppError = ""
	}
	return obs
}

func auditCount(t *testing.T, st *storage.Store, eventType string) int {
	t.Helper()
	events, err := st.ListAutomationAuditEvents(500)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, ev := range events {
		if ev.EventType == eventType {
			n++
		}
	}
	return n
}

func TestPersistingFaultKeepsOneEpisodeAndOneNotification(t *testing.T) {
	st, _, _, orch, _, ep, now := setupOrchestratorFixture(t, ModeShadow)

	var notifications atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == orchestration.DefaultWorkflowPaths[orchestration.WorkflowIncidentNotification] {
			notifications.Add(1)
		}
		_, _ = w.Write([]byte(`{"accepted":true}`))
	}))
	defer srv.Close()
	orch.cfg.N8N = config.N8NConfig{
		Enabled: true, BaseURL: srv.URL, AllowInsecureLoopback: true,
		SigningSecret: "secret-test-key-32-chars-min!!!!!!", RequestTimeoutSeconds: 2,
	}
	client, err := orchestration.NewClient(orch.cfg.N8N, st, func() time.Time { return *now })
	if err != nil {
		t.Fatal(err)
	}
	orch.n8n = client

	var incidentID, planID string
	for i := 0; i < 5; i++ {
		*now = now.Add(time.Minute) // one probe interval per cycle
		res, err := orch.EvaluateObservations(context.Background(), ep, downObservations(*now), nil)
		if err != nil || !res.Detected || res.Incident == nil || res.Plan == nil {
			t.Fatalf("cycle %d failed: %+v err=%v", i, res, err)
		}
		if incidentID == "" {
			incidentID, planID = res.Incident.IncidentID, res.Plan.PlanID
		}
		if res.Incident.IncidentID != incidentID || res.Plan.PlanID != planID {
			t.Fatalf("cycle %d minted a new identity: incident=%s plan=%s (want %s / %s)",
				i, res.Incident.IncidentID, res.Plan.PlanID, incidentID, planID)
		}
	}
	incs, _ := st.ListServiceIncidents("", 50)
	if len(incs) != 1 {
		t.Fatalf("one persisting fault must be one incident, got %d", len(incs))
	}
	plans, _ := st.ListRecoveryPlans("", 50)
	if len(plans) != 1 {
		t.Fatalf("one persisting fault must produce one plan, got %d", len(plans))
	}
	if n := notifications.Load(); n != 1 {
		t.Fatalf("a persisting fault must be notified once, got %d notifications", n)
	}
	if n := auditCount(t, st, "incident_opened"); n != 1 {
		t.Fatalf("the episode must be opened exactly once in the unified audit, got %d", n)
	}
}

func TestServiceObservedHealthyAgainClosesItsEpisode(t *testing.T) {
	st, _, _, orch, _, ep, now := setupOrchestratorFixture(t, ModeShadow)
	res, err := orch.EvaluateObservations(context.Background(), ep, downObservations(*now), nil)
	if err != nil || !res.Detected {
		t.Fatalf("initial evaluation failed: %+v err=%v", res, err)
	}
	firstID := res.Incident.IncidentID

	// Missing evidence never resolves anything.
	*now = now.Add(30 * time.Minute)
	if res, _ = orch.EvaluateObservations(context.Background(), ep, nil, nil); res.Detected {
		t.Fatal("no observations must not raise an incident")
	}
	inc, _ := st.GetServiceIncident(firstID)
	if inc.Status != "open" || !inc.ResolvedAt.IsZero() {
		t.Fatalf("an incident must stay open without evidence: %+v", inc)
	}
	// A failing measurement source is itself an incident, never a recovery signal.
	orch.EvaluateObservations(context.Background(), ep, []Observation{
		{SourceID: "s1", ObservedAt: *now, ProbeInfraHealthy: false, NodeOnline: false, DNSResolvedOK: false},
	}, nil)
	if inc, _ = st.GetServiceIncident(firstID); inc.Status != "open" {
		t.Fatalf("a failing probe must not resolve the endpoint episode: %+v", inc)
	}

	// Fresh healthy evidence from independent sources resolves it.
	*now = now.Add(time.Minute)
	res, err = orch.EvaluateObservations(context.Background(), ep, healthyObservations(*now), nil)
	if err != nil || res.Detected {
		t.Fatalf("healthy observations must not raise an incident: %+v err=%v", res, err)
	}
	if inc, _ = st.GetServiceIncident(firstID); inc.Status != "resolved" || inc.ResolvedAt.IsZero() {
		t.Fatalf("a recovered service must close its episode: %+v", inc)
	}
	if n := auditCount(t, st, "incident_resolved"); n != 1 {
		t.Fatalf("the resolution must be audited once, got %d", n)
	}

	// A later fault is a new episode with its own durable identity.
	*now = now.Add(time.Minute)
	res, err = orch.EvaluateObservations(context.Background(), ep, downObservations(*now), nil)
	if err != nil || res.Incident.IncidentID == firstID {
		t.Fatalf("a new fault must open a new episode: %+v err=%v", res.Incident, err)
	}
}

func TestApprovalQueueShowsOneDecisionPerEpisodeAndHonorsRejection(t *testing.T) {
	st, _, _, orch, cfg, ep, now := setupOrchestratorFixture(t, ModeApproval)
	var last storage.RecoveryPlanRecord
	for i := 0; i < 4; i++ {
		*now = now.Add(time.Minute)
		res, err := orch.EvaluateObservations(context.Background(), ep, downObservations(*now), nil)
		if err != nil || res.Plan == nil {
			t.Fatalf("cycle %d failed: %+v err=%v", i, res, err)
		}
		last = *res.Plan
	}
	if pending, _ := st.ListRecoveryPlans("awaiting_approval", 20); len(pending) != 1 || pending[0].PlanID != last.PlanID {
		t.Fatalf("one episode must show one pending decision, got %+v", pending)
	}

	// The operator declines this exact decision: it is not re-proposed on later cycles.
	if _, err := orch.RejectPlan(last.PlanID, "admin:9", "not this destination"); err != nil {
		t.Fatal(err)
	}
	*now = now.Add(time.Minute)
	res, err := orch.EvaluateObservations(context.Background(), ep, downObservations(*now), nil)
	if err != nil || res.Plan == nil || res.Plan.Status != "rejected" || res.Plan.PlanID != last.PlanID || res.Operation != nil {
		t.Fatalf("a rejected decision must not be re-proposed: %+v err=%v", res, err)
	}
	if pending, _ := st.ListRecoveryPlans("awaiting_approval", 20); len(pending) != 0 {
		t.Fatalf("nothing may be pending after a rejection: %+v", pending)
	}
	if all, _ := st.ListRecoveryPlans("", 20); len(all) != 1 {
		t.Fatalf("no plan may be minted for a declined decision, got %+v", all)
	}

	// A different decision (another approved backup) is a new plan.
	ep2 := ep
	ep2.ApprovedBackups = []string{"203.0.113.30"}
	if err := st.UpsertServiceEndpoint(ep2); err != nil {
		t.Fatal(err)
	}
	*now = now.Add(time.Minute)
	res, err = orch.EvaluateObservations(context.Background(), ep2, downObservations(*now), nil)
	if err != nil || res.Plan == nil || res.Plan.Status != "awaiting_approval" || res.Plan.PlanID == last.PlanID {
		t.Fatalf("a changed decision must be proposed as a new plan: %+v err=%v", res, err)
	}
	secondID := res.Plan.PlanID

	// Once past its time box the plan is closed and replaced; it never stays approvable.
	*now = now.Add(time.Duration(cfg.Automation.PlanTTLSeconds+60) * time.Second)
	res, err = orch.EvaluateObservations(context.Background(), ep2, downObservations(*now), nil)
	if err != nil || res.Plan == nil || res.Plan.PlanID == secondID || res.Plan.PlanID == last.PlanID {
		t.Fatalf("an expired plan must be replaced by a fresh plan: %+v err=%v", res, err)
	}
	if fresh, _ := st.GetRecoveryPlan(res.Plan.PlanID); fresh.Status != "awaiting_approval" {
		t.Fatalf("the fresh plan must await approval: %+v", fresh)
	}
	if expired, _ := st.GetRecoveryPlan(secondID); expired.Status != "expired" {
		t.Fatalf("the plan past its time box must be closed: %+v", expired)
	}
	if rejected, _ := st.GetRecoveryPlan(last.PlanID); rejected.Status != "rejected" {
		t.Fatalf("the rejected plan must stay rejected: %+v", rejected)
	}
	if pending, _ := st.ListRecoveryPlans("awaiting_approval", 20); len(pending) != 1 || pending[0].PlanID != res.Plan.PlanID {
		t.Fatalf("only the fresh plan may be pending: %+v", pending)
	}
}

func TestSingleWriterLeasePreventsDuplicateCoordinatorExecution(t *testing.T) {
	st, mp, _, daemon, cfg, _, now := setupOrchestratorFixture(t, ModeControlledAuto)
	cfg.Automation.ControlledAutoAuthorizedBy = "admin:1"
	prober := stubProber{obs: func() []Observation { return downObservations(*now) }}
	daemon.prober = prober
	daemon.SetCoordinatorHolder("panel-daemon")

	// A second coordinator (a CLI evaluation) on the same database and the same engine.
	cli := NewOrchestrator(cfg, st, daemon.dns, nil, daemon.advisor, prober, func() time.Time { return *now })
	cli.SetCoordinatorHolder("cli-eval")

	results, err := daemon.RunCycle(context.Background())
	if err != nil || len(results) != 1 || results[0].Operation == nil || results[0].Operation.Status != storage.AutoStateRecovered {
		t.Fatalf("the lease holder must run its cycle: %+v err=%v", results, err)
	}
	if _, err := cli.RunCycle(context.Background()); !errors.Is(err, ErrLeaseHeld) || !strings.Contains(err.Error(), "panel-daemon") {
		t.Fatalf("a second coordinator must be refused while the lease is held, got %v", err)
	}
	if ops, _ := st.ListAutomationOperations("", 10); len(ops) != 1 {
		t.Fatalf("the incident must be acted on exactly once, got %d operations", len(ops))
	}
	if rec, _ := mp.GetRecord(context.Background(), "example.com", "edge.example.com", "A"); rec.Content != "203.0.113.20" {
		t.Fatalf("DNS must be changed once, got %s", rec.Content)
	}

	// The holder renews its own lease on every cycle.
	if _, err := daemon.RunCycle(context.Background()); err != nil {
		t.Fatalf("the holder must renew its lease: %v", err)
	}
	if state, _ := daemon.Status(); state.Coordinator != "panel-daemon" {
		t.Fatalf("status must name the coordinator, got %q", state.Coordinator)
	}

	// Shutdown releases the lease and the other coordinator takes over.
	if err := daemon.ReleaseCoordination(); err != nil {
		t.Fatal(err)
	}
	if _, err := cli.RunCycle(context.Background()); err != nil {
		t.Fatalf("the released lease must be claimable: %v", err)
	}

	// A coordinator that died without releasing is replaced once its lease expires.
	*now = now.Add(10 * time.Minute)
	if _, err := daemon.RunCycle(context.Background()); err != nil {
		t.Fatalf("an expired lease must be claimable: %v", err)
	}
}

// fakeComponent stands for a component with its own pause gate (remediation, benchmark).
type fakeComponent struct {
	mu     sync.Mutex
	paused bool
	calls  []string
}

func (c *fakeComponent) hook() PauseHook {
	return PauseHook{
		Name:   "component",
		Paused: func() (bool, error) { c.mu.Lock(); defer c.mu.Unlock(); return c.paused, nil },
		Pause: func(actor, _ string) error {
			c.mu.Lock()
			defer c.mu.Unlock()
			c.paused = true
			c.calls = append(c.calls, "pause:"+actor)
			return nil
		},
		Resume: func(actor string) error {
			c.mu.Lock()
			defer c.mu.Unlock()
			c.paused = false
			c.calls = append(c.calls, "resume:"+actor)
			return nil
		},
	}
}

func TestEmergencyStopStopsEveryGateAndRestoresOperatorState(t *testing.T) {
	st, _, _, orch, cfg, ep, now := setupOrchestratorFixture(t, ModeControlledAuto)
	cfg.Automation.ControlledAutoAuthorizedBy = "admin:1"
	component := &fakeComponent{}
	if err := orch.RegisterPauseHook(component.hook()); err != nil {
		t.Fatal(err)
	}
	if err := orch.RegisterPauseHook(component.hook()); err == nil {
		t.Fatal("a pause hook must be registered once")
	}
	if err := orch.RegisterPauseHook(PauseHook{Name: " "}); err == nil {
		t.Fatal("a pause hook needs a name")
	}

	// The operator had paused n8n herself before the emergency; nothing else was paused.
	if err := orch.PauseN8N("admin:7", "maintenance window"); err != nil {
		t.Fatal(err)
	}

	// Engage: every existing gate closes through its own control.
	if err := orch.EngageEmergencyStop("admin:7", "suspected account compromise"); err != nil {
		t.Fatal(err)
	}
	if err := orch.EngageEmergencyStop("admin:7", "again"); !errors.Is(err, ErrEmergencyStop) {
		t.Fatalf("engaging twice must be refused: %v", err)
	}
	state, err := orch.Status()
	if err != nil || !state.EmergencyStop || !state.GlobalPaused || !state.DNSPaused || !state.N8NPaused {
		t.Fatalf("every pause control must be engaged: %+v err=%v", state, err)
	}
	if state.EmergencyStopBy != "admin:7" || state.EmergencyStopWhy != "suspected account compromise" || state.EmergencyStopAt.IsZero() {
		t.Fatalf("the stop must record who, when, and why: %+v", state)
	}
	if !state.ComponentPaused["component"] {
		t.Fatalf("registered component gates must be engaged: %+v", state.ComponentPaused)
	}

	// The stop is durable: it still blocks after a restart and after the individual
	// pause flags are cleared underneath it.
	_ = st.SetSetting(SettingAutomationPaused, "false")
	_ = st.SetSetting(SettingDNSPaused, "false")
	restarted := NewOrchestrator(cfg, st, orch.dns, nil, orch.advisor, nil, func() time.Time { return *now })
	if state, _ = restarted.Status(); !state.EmergencyStop {
		t.Fatal("the emergency stop must survive a restart")
	}
	*now = now.Add(time.Minute)
	res, err := restarted.EvaluateObservations(context.Background(), ep, downObservations(*now), nil)
	if err != nil || res.Operation != nil || !strings.Contains(res.SkippedReason, "emergency stop") {
		t.Fatalf("no recovery may execute under the emergency stop: %+v err=%v", res, err)
	}
	paused, reason := orch.dns.Paused()
	if !paused || reason != "emergency stop engaged" {
		t.Fatalf("the DNS engine must honor the emergency stop: %v %q", paused, reason)
	}

	// Individual resumes cannot bypass the stop; the stop has one deliberate exit.
	for name, resume := range map[string]func() error{
		"global": func() error { return orch.ResumeGlobal("admin:7") },
		"dns":    func() error { return orch.ResumeDNS("admin:7") },
		"n8n":    func() error { return orch.ResumeN8N("admin:7") },
	} {
		if err := resume(); !errors.Is(err, ErrEmergencyStop) {
			t.Fatalf("%s resume must be refused under the emergency stop, got %v", name, err)
		}
	}
	if err := orch.SetMode(ModeControlledAuto, "admin:7"); !errors.Is(err, ErrEmergencyStop) {
		t.Fatalf("autonomous recovery must not be re-armed under the emergency stop, got %v", err)
	}

	// Monitoring and read-only inspection keep working while stopped.
	if res, err := orch.EvaluateObservations(context.Background(), ep, downObservations(*now), nil); err != nil || !res.Detected {
		t.Fatalf("monitoring must stay active during the emergency stop: %+v err=%v", res, err)
	}

	// Release needs an explicit acknowledgment and restores the operator's own prior pauses.
	if err := orch.ReleaseEmergencyStop("admin:7", false); !errors.Is(err, ErrEmergencyAck) {
		t.Fatalf("release without acknowledgment must be refused: %v", err)
	}
	if es, _ := orch.EmergencyStopState(); !es.Engaged {
		t.Fatal("an unacknowledged release must leave the stop engaged")
	}
	if err := orch.ReleaseEmergencyStop("admin:7", true); err != nil {
		t.Fatal(err)
	}
	state, err = orch.Status()
	if err != nil || state.EmergencyStop || state.GlobalPaused || state.DNSPaused {
		t.Fatalf("the stop and its pauses must be lifted: %+v err=%v", state, err)
	}
	if !state.N8NPaused {
		t.Fatal("the n8n pause the operator set before the stop must be restored")
	}
	if component.paused {
		t.Fatal("a component that was running before the stop must run again")
	}
	if err := orch.ReleaseEmergencyStop("admin:7", true); err == nil {
		t.Fatal("releasing when not engaged must be reported")
	}
	for _, want := range []string{"emergency_stop_engaged", "emergency_stop_released"} {
		if auditCount(t, st, want) != 1 {
			t.Fatalf("the unified audit must contain %q exactly once", want)
		}
	}
}

func TestVerifiedRollbackStaysAvailableDuringEmergencyStop(t *testing.T) {
	_, mp, _, orch, cfg, ep, now := setupOrchestratorFixture(t, ModeControlledAuto)
	cfg.Automation.ControlledAutoAuthorizedBy = "admin:1"
	res, err := orch.EvaluateObservations(context.Background(), ep, downObservations(*now), nil)
	if err != nil || res.Operation == nil || res.Operation.Status != storage.AutoStateRecovered {
		t.Fatalf("failover failed: %+v err=%v", res, err)
	}
	if err := orch.EngageEmergencyStop("admin:1", "operator stop"); err != nil {
		t.Fatal(err)
	}
	rb, err := orch.RollbackOperation(context.Background(), res.Operation.OperationID, "admin:1")
	if err != nil || rb.Status != storage.AutoStateRolledBack || !rb.RollbackVerified {
		t.Fatalf("a verified rollback must remain available during the emergency stop: %+v err=%v", rb, err)
	}
	if rec, _ := mp.GetRecord(context.Background(), "example.com", "edge.example.com", "A"); rec.Content != "203.0.113.10" {
		t.Fatalf("rollback must restore the original destination, got %s", rec.Content)
	}
	if state, _ := orch.Status(); !state.EmergencyStop {
		t.Fatal("a rollback must not lift the emergency stop")
	}
}

func TestManualInboundProtectionIsAuditedAndReported(t *testing.T) {
	st, _, _, orch, _, _, _ := setupOrchestratorFixture(t, ModeShadow)
	if err := orch.ProtectInbound("node-de-1", 10, "operator override in progress", "admin:3"); err != nil {
		t.Fatal(err)
	}
	if state, _ := orch.Status(); state.ProtectedInbounds != 1 {
		t.Fatalf("status must report manual protections, got %d", state.ProtectedInbounds)
	}
	protections, err := orch.ListInboundProtections()
	if err != nil || len(protections) != 1 || protections[0].Reason != "operator override in progress" || protections[0].Actor != "admin:3" {
		t.Fatalf("unexpected protections: %+v err=%v", protections, err)
	}
	if err := orch.UnprotectInbound("node-de-1", 10, "admin:3"); err != nil {
		t.Fatal(err)
	}
	if protections, _ := orch.ListInboundProtections(); len(protections) != 0 {
		t.Fatalf("the protection must be lifted: %+v", protections)
	}
	if auditCount(t, st, "inbound_protected") != 1 || auditCount(t, st, "inbound_unprotected") != 1 {
		t.Fatal("protection changes must land in the unified audit")
	}
}

func TestAIProviderIsConsultedOncePerEpisode(t *testing.T) {
	st, _, _, orch, _, ep, now := setupOrchestratorFixture(t, ModeShadow)
	var requests atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"{\"summary\":\"provider brief\"}"}}]}`))
	}))
	defer srv.Close()
	advisor := ai.New(ai.Config{Enabled: true, APIBaseURL: srv.URL, Model: "stub", Language: "en"}, nil)
	advisor.SetLedger(st)
	orch.advisor = advisor

	var incidentID string
	for i := 0; i < 4; i++ {
		*now = now.Add(time.Minute)
		res, err := orch.EvaluateObservations(context.Background(), ep, downObservations(*now), nil)
		if err != nil || res.AdvisoryReport == nil {
			t.Fatalf("cycle %d failed: %+v err=%v", i, res, err)
		}
		incidentID = res.Incident.IncidentID
		if i == 0 {
			if res.AdvisoryReport.Source != "ai" || res.AdvisoryReport.Summary != "provider brief" {
				t.Fatalf("a new episode must get a provider brief: %+v", res.AdvisoryReport)
			}
		} else if res.AdvisoryReport.FallbackReason != ai.FallbackNotRequested || res.AdvisoryReport.Summary != "provider brief" {
			t.Fatalf("a steady episode must reuse its brief without a provider call: %+v", res.AdvisoryReport)
		}
	}
	if n := requests.Load(); n != 1 {
		t.Fatalf("routine health checks must not call the AI provider, got %d requests", n)
	}

	// An explicit operator request is answered again.
	report, err := orch.SummarizeIncidentReport(context.Background(), incidentID)
	if err != nil || report.Source != "ai" || requests.Load() != 2 {
		t.Fatalf("an operator-requested brief must reach the provider: %+v err=%v requests=%d", report, err, requests.Load())
	}
	if n := auditCount(t, st, "ai_incident_brief"); n != 1 {
		t.Fatalf("provider briefs must be audited once per consultation, got %d", n)
	}
}

func TestRecoveryIsRestrictedToOperatorApprovedResources(t *testing.T) {
	_, _, _, orch, cfg, ep, now := setupOrchestratorFixture(t, ModeShadow)
	check := func(endpoint storage.ServiceEndpointRecord) storage.RecoveryPlanRecord {
		t.Helper()
		res, err := orch.EvaluateObservations(context.Background(), endpoint, downObservations(*now), nil)
		if err != nil || res.Plan == nil {
			t.Fatalf("evaluation failed: %+v err=%v", res, err)
		}
		return *res.Plan
	}
	cfg.Automation.AuthorizedServers = []string{"node-other"}
	if plan := check(ep); plan.PolicyEligible || !strings.Contains(plan.RejectionReason, "authorized servers") {
		t.Fatalf("a server outside the operator list must be refused: %+v", plan)
	}
	cfg.Automation.AuthorizedServers = []string{"node-de-1"}
	cfg.Automation.AuthorizedServices = []string{"svc-other"}
	if plan := check(ep); plan.PolicyEligible || !strings.Contains(plan.RejectionReason, "authorized services") {
		t.Fatalf("a service outside the operator list must be refused: %+v", plan)
	}
	cfg.Automation.AuthorizedServices = []string{"svc-edge-de"}
	if plan := check(ep); !plan.PolicyEligible {
		t.Fatalf("an approved server and service must stay eligible: %+v", plan)
	}
	// The lists only narrow: ownership and authorization are still required on the endpoint.
	unauthorized := ep
	unauthorized.Authorized = false
	if err := orch.store.UpsertServiceEndpoint(unauthorized); err != nil {
		t.Fatal(err)
	}
	if plan := check(unauthorized); plan.PolicyEligible {
		t.Fatalf("operator lists must never widen endpoint authorization: %+v", plan)
	}
}

func TestRuntimeSharesOneEngineClientAdvisorAndPauseReader(t *testing.T) {
	cfg := baseTestConfig(t.TempDir(), ModeApproval)
	st, err := storage.Open(cfg.Storage.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	rt, err := NewRuntime(cfg, st)
	if err != nil {
		t.Fatal(err)
	}
	defer rt.Close()
	if rt.DNS == nil || rt.N8N == nil || rt.Advisor == nil || rt.Orchestrator == nil || len(rt.Warnings) != 0 {
		t.Fatalf("runtime must assemble every control-plane component: %+v", rt.Warnings)
	}
	if bs := rt.Advisor.BudgetStatus(); bs.MaxRequestsPerDay != 50 || bs.MaxIncidentReportsPerEpisode != 3 {
		t.Fatalf("the shared advisor must carry validated budgets: %+v", bs)
	}

	// One pause decision drives the orchestrator, the DNS engine, and the n8n client alike.
	if paused, _ := rt.DNS.Paused(); paused {
		t.Fatal("nothing is paused initially")
	}
	if err := rt.Orchestrator.PauseDNS("admin:1", "maintenance"); err != nil {
		t.Fatal(err)
	}
	if paused, reason := rt.DNS.Paused(); !paused || reason == "" {
		t.Fatalf("the DNS engine must see the DNS pause through the shared reader: %v %q", paused, reason)
	}
	if !rt.N8N.IsPausedForWorkflow(orchestration.WorkflowAuthorizedDNSRecovery) {
		t.Fatal("the n8n client must pause DNS recovery orchestration through the shared reader")
	}
	if rt.N8N.IsPausedForWorkflow(orchestration.WorkflowIncidentNotification) {
		t.Fatal("a DNS pause must preserve incident notifications")
	}
	if err := rt.Orchestrator.ResumeDNS("admin:1"); err != nil {
		t.Fatal(err)
	}
	if paused, _ := rt.DNS.Paused(); paused {
		t.Fatal("the DNS engine must see the resume through the shared reader")
	}
}

func TestRuntimeReportsProviderFailureWithoutBreakingHealthyServices(t *testing.T) {
	cfg := baseTestConfig(t.TempDir(), ModeShadow)
	// A Cloudflare provider without any usable credentials must not abort assembly.
	cfg.DNSManager.Provider = "cloudflare"
	cfg.DNSManager.APIToken = ""
	cfg.DNSManager.APITokenEnv = ""
	cfg.DNSManager.APITokenFile = filepath.Join(t.TempDir(), "missing.token")
	st, err := storage.Open(cfg.Storage.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	rt, err := NewRuntime(cfg, st)
	if err != nil {
		t.Fatalf("a broken optional provider must never fail assembly: %v", err)
	}
	defer rt.Close()
	if rt.DNS != nil || len(rt.Warnings) == 0 || !strings.Contains(rt.Warnings[0], "cloudflare") {
		t.Fatalf("the provider failure must be reported as a warning: dns=%v warnings=%v", rt.DNS != nil, rt.Warnings)
	}
	if rt.Orchestrator == nil || rt.Advisor == nil {
		t.Fatal("every other component must keep working")
	}
	if h := rt.N8NHealth(context.Background()); h.Enabled {
		t.Fatal("n8n is disabled in this configuration")
	}
}

func TestProtectedInboundRefusesAutomatedDNSRecoveryAndKeepsRollback(t *testing.T) {
	st, mp, _, orch, cfg, ep, now := setupOrchestratorFixture(t, ModeControlledAuto)
	cfg.Automation.ControlledAutoAuthorizedBy = "admin:1"

	if err := orch.ProtectInbound(ep.NodeID, ep.InboundID, "manual override active", "admin:3"); err != nil {
		t.Fatal(err)
	}
	res, err := orch.EvaluateObservations(context.Background(), ep, downObservations(*now), nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.Plan == nil || res.Plan.PolicyEligible || res.Operation != nil {
		t.Fatalf("protected inbound must refuse automated DNS planning/execution: %+v", res)
	}
	if !strings.Contains(res.Plan.RejectionReason, "manual operator protection") {
		t.Fatalf("expected manual protection rejection reason, got %q", res.Plan.RejectionReason)
	}
	if rec, _ := mp.GetRecord(context.Background(), "example.com", "edge.example.com", "A"); rec.Content != "203.0.113.10" {
		t.Fatalf("protected inbound DNS record changed unexpectedly to %s", rec.Content)
	}

	// Even if an approved plan already exists, protecting the inbound afterwards must block ExecutePlan.
	if err := orch.UnprotectInbound(ep.NodeID, ep.InboundID, "admin:3"); err != nil {
		t.Fatal(err)
	}
	*now = now.Add(time.Minute)
	res, err = orch.EvaluateObservations(context.Background(), ep, downObservations(*now), nil)
	if err != nil || res.Plan == nil || !res.Plan.PolicyEligible {
		t.Fatalf("expected eligible plan once unprotected: %+v err=%v", res, err)
	}
	// Rollback first if controlled_auto executed, or seed a separate approved plan scenario in approval mode.
	if res.Operation != nil {
		if err := orch.ProtectInbound(ep.NodeID, ep.InboundID, "protect after apply", "admin:3"); err != nil {
			t.Fatal(err)
		}
		rb, err := orch.RollbackOperation(context.Background(), res.Operation.OperationID, "admin:3")
		if err != nil || rb.Status != storage.AutoStateRolledBack || !rb.RollbackVerified {
			t.Fatalf("rollback must still work on a protected inbound: %+v err=%v", rb, err)
		}
		// Force re-execution under protection via an approved plan: must be refused by CheckExecutionGuard.
		plan := *res.Plan
		plan.Status = "approved"
		plan.ApprovedBy = "admin:1"
		plan.ExpiresAt = now.Add(30 * time.Minute)
		_ = st.UpsertRecoveryPlan(plan)
		*now = now.Add(time.Minute)
		if _, err := orch.ExecutePlan(context.Background(), plan.PlanID, "admin:1"); err == nil || !errors.Is(err, ErrGuardFrozen) {
			t.Fatalf("ExecutePlan must fail with ErrGuardFrozen when inbound is protected, got %v", err)
		}
	}
}

func TestRuntimeEmergencyStopPausesRemediationAndBenchmarkThroughSharedHooks(t *testing.T) {
	cfg := baseTestConfig(t.TempDir(), ModeControlledAuto)
	st, err := storage.Open(cfg.Storage.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	rt, err := NewRuntime(cfg, st)
	if err != nil {
		t.Fatal(err)
	}
	defer rt.Close()

	if err := rt.Orchestrator.EngageEmergencyStop("cli-admin", "panic"); err != nil {
		t.Fatal(err)
	}
	if v, _ := st.Setting("remediation_paused"); v != "true" {
		t.Fatalf("expected remediation_paused=true under emergency stop, got %q", v)
	}
	if v, _ := st.Setting("benchmark_paused"); v != "1" {
		t.Fatalf("expected benchmark_paused=1 under emergency stop, got %q", v)
	}
	if err := rt.Orchestrator.ReleaseEmergencyStop("cli-admin", true); err != nil {
		t.Fatal(err)
	}
	if v, _ := st.Setting("remediation_paused"); v != "false" {
		t.Fatalf("expected remediation_paused restored to false, got %q", v)
	}
	if v, _ := st.Setting("benchmark_paused"); v != "0" {
		t.Fatalf("expected benchmark_paused restored to 0, got %q", v)
	}
}

func TestRuntimeBuildDashboardSurfacesRealControlPlaneFacts(t *testing.T) {
	cfg := baseTestConfig(t.TempDir(), ModeApproval)
	st, err := storage.Open(cfg.Storage.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	rt, err := NewRuntime(cfg, st)
	if err != nil {
		t.Fatal(err)
	}
	defer rt.Close()
	_ = rt.Orchestrator.ProtectInbound("node-1", 443, "operator test", "admin:1")
	_ = rt.Orchestrator.EngageEmergencyStop("admin:1", "maintenance")

	m := rt.BuildDashboard(context.Background(), "v1.9.0")
	if m.Version != "v1.9.0" || m.Autopilot.State != "stopped" || !m.AutopilotFacts.EmergencyStop {
		t.Fatalf("unexpected dashboard autopilot state: %+v / %+v", m.Autopilot, m.AutopilotFacts)
	}
	if m.AutopilotFacts.ProtectedInbounds != 1 || m.Locks.State != "paused" {
		t.Fatalf("expected 1 protected inbound lock, got %+v / %+v", m.AutopilotFacts.ProtectedInbounds, m.Locks)
	}
	if len(m.ISPCoverage) != 4 {
		t.Fatalf("expected 4 ISPs on dashboard, got %d", len(m.ISPCoverage))
	}
}
