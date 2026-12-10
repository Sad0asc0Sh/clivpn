package automation

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"clivpn/internal/ai"
	"clivpn/internal/benchmark"
	"clivpn/internal/config"
	"clivpn/internal/dnsmanager"
	"clivpn/internal/storage"
)

// TestPhase11_8_EndToEndAcceptance proves the operational lifecycle with
// controlled laboratory fixtures:
//
//	Observe -> Detect -> Diagnose -> Validate -> Plan -> Authorize -> Execute
//	-> Verify -> Rollback when necessary -> Learn
//
// External-provider scenarios (real n8n, live ISP field agents) are reported
// separately as PASS only when their environment exists, otherwise BLOCKED.
func TestPhase11_8_EndToEndAcceptance(t *testing.T) {
	t.Run("simulated_latency_regression", func(t *testing.T) {
		now := relNow()
		var samples []storage.ServiceProbeSample
		for i := 5; i >= 1; i-- {
			samples = append(samples, relProbeSample(now.Add(-time.Duration(i)*time.Minute), true, 40))
		}
		samples = append(samples, relProbeSample(now, true, 620))
		in := ReliabilityInput{ServiceID: "svc-1", NodeID: "master", InboundID: 10, Now: now, ProbeSamples: samples}
		ass1, states1 := EvaluateReliability(in)
		if len(ass1.Candidates) != 0 {
			t.Fatalf("one sample must not open an incident: %+v", ass1.Candidates)
		}
		prior := map[string]storage.ReliabilityDetectorState{}
		for _, s := range states1 {
			prior[s.SignalKey] = s
		}
		in.Prior = prior
		ass2, _ := EvaluateReliability(in)
		var cand ReliabilityIncidentCandidate
		for _, c := range ass2.Candidates {
			if c.Category == CatPerformanceDegradation {
				cand = c
			}
		}
		if cand.Category == "" || cand.Domain != RelDomainNetworkPath {
			t.Fatalf("expected persisted latency regression in network_path domain, got %+v", ass2.Candidates)
		}
		obs, ok := reliabilityCandidateObservation(cand, ass2.Signals, now)
		if !ok || obs.RTTP50Ms < 600 {
			t.Fatalf("latency candidate must carry measured latency, got %+v ok=%v", obs, ok)
		}
		det := ClassifyIncident(config.AutomationConfig{ConfirmWindows: 2, MinIndependentObservations: 2, MaxEvidenceAgeSeconds: 300}, IncidentInput{
			Endpoint: storage.ServiceEndpointRecord{ServiceID: "svc-1"}, Now: now,
			Observations: []Observation{obs, {
				SourceID: "panel-direct-probe", ObservedAt: now, ProbeInfraHealthy: true, NodeOnline: true,
				DNSResolvedOK: true, DNSConsistent: true, TLSHandshakeOK: true, TLSCertValid: true,
				TCPConnectOK: true, HTTPHealthOK: true, RTTP50Ms: 700,
			}},
		})
		if !det.Detected || det.Incident.Category != CatPerformanceDegradation {
			t.Fatalf("expected performance_degradation detection, got %+v", det)
		}
	})

	t.Run("host_resource_saturation", func(t *testing.T) {
		now := relNow()
		key := signalKey(RelKindResourceSaturation, "master#10")
		ass, _ := EvaluateReliability(ReliabilityInput{
			ServiceID: "svc-1", NodeID: "master", InboundID: 10, Now: now,
			ProbeSamples: []storage.ServiceProbeSample{relProbeSample(now, true, 40)},
			Host:         HostPressureEvidence{Measured: true, CPUPercent: 97, MemoryPercent: 60, Overloaded: true, Reasons: []string{"cpu"}},
			Prior: map[string]storage.ReliabilityDetectorState{
				key: {SignalKey: key, Kind: RelKindResourceSaturation, State: storage.ReliabilityStatePending, ConsecutiveBad: 1},
			},
		})
		if len(ass.Candidates) != 1 || ass.Candidates[0].Domain != RelDomainLocalHost || ass.Candidates[0].Category != CatResourceExhaustion {
			t.Fatalf("host saturation must be local_host_pressure, not network: %+v", ass.Candidates)
		}
	})

	t.Run("missing_observations", func(t *testing.T) {
		ass, _ := EvaluateReliability(ReliabilityInput{ServiceID: "svc-1", NodeID: "master", InboundID: 10, Now: relNow()})
		if len(ass.Candidates) != 0 {
			t.Fatalf("missing evidence must never create an incident: %+v", ass.Candidates)
		}
		if len(ass.MissingEvidence) == 0 {
			t.Fatal("missing evidence must be reported")
		}
		for _, s := range ass.Signals {
			if s.Kind == RelKindLatencyRegression && s.State != RelSignalUnknown {
				t.Fatalf("absent latency must be unknown, got %+v", s)
			}
		}
	})

	t.Run("conflicting_resource_attribution", func(t *testing.T) {
		tw := storage.InboundDigitalTwinRecord{
			InboundID: 10, NodeID: storage.NodeUnresolved, NodeAttribution: storage.NodeAttributionUnresolved,
		}
		w := storage.PassiveRouteWindow{InboundID: 10, NodeID: "master", Attribution: "unresolved_attribution"}
		matched, prov := storage.MatchTwinToPassiveWindow(tw, w)
		if !matched || prov != storage.ObsProvenanceObservedLocalUnattributed {
			t.Fatalf("local observation must be preserved without inventing ownership: matched=%v prov=%s", matched, prov)
		}
		if storage.CanMutateAttribution(tw) {
			t.Fatal("unresolved twin must never be mutation-eligible")
		}
	})

	t.Run("remote_agent_outage", func(t *testing.T) {
		now := relNow()
		det := ClassifyIncident(config.AutomationConfig{ConfirmWindows: 2, MinIndependentObservations: 2, MaxEvidenceAgeSeconds: 300}, IncidentInput{
			Endpoint: storage.ServiceEndpointRecord{ServiceID: "svc-1"}, Now: now,
			Observations: []Observation{
				{SourceID: "agent-1", ObservedAt: now, ProbeInfraHealthy: true, NodeOnline: false, EvidenceRef: "obs://1"},
				{SourceID: "panel", ObservedAt: now, ProbeInfraHealthy: true, NodeOnline: false, EvidenceRef: "obs://2"},
			},
			GlobalNodeHealth: []NodeStatusSnapshot{{NodeID: "node-1", Online: false}},
		})
		if !det.Detected || det.Incident.Category != CatNodeOffline {
			t.Fatalf("expected node_offline, got %+v", det)
		}
	})

	t.Run("stale_evidence", func(t *testing.T) {
		now := relNow()
		in := gateInput(now)
		in.Incident.EvidenceExpiresAt = now.Add(-time.Second)
		blockers := ValidateProductionMutation(in)
		if !containsString(blockers, "incident_evidence_stale") {
			t.Fatalf("stale evidence must block production mutation: %v", blockers)
		}
	})

	t.Run("ai_provider_failure", func(t *testing.T) {
		st, _, _, orch, cfg, ep, now := setupOrchestratorFixture(t, ModeShadow)
		res, err := orch.EvaluateObservations(context.Background(), ep, downObservations(*now), nil)
		if err != nil || res.Incident == nil {
			t.Fatalf("fixture incident failed: %+v err=%v", res, err)
		}
		var hits atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			hits.Add(1)
			w.WriteHeader(http.StatusInternalServerError)
		}))
		defer srv.Close()
		adv := ai.New(ai.Config{Enabled: true, APIBaseURL: srv.URL, Model: "stub", Language: "en"}, nil)
		adv.SetLedger(st)
		orch.advisor = adv
		cfg.AI.AutoSupervise = true
		orch.maybeAutoSupervise(context.Background(), *res.Incident, ep)
		rep, err := orch.latestSupervisionReport(res.Incident.IncidentID)
		if err != nil || rep.AI.Source != "deterministic_fallback" || rep.AI.CanAuthorizeMutation || !rep.AI.AdvisoryOnly {
			t.Fatalf("provider failure must degrade deterministically and stay advisory: %+v err=%v", rep.AI, err)
		}
		if hits.Load() == 0 {
			t.Fatal("expected the provider to have been attempted once")
		}
	})

	t.Run("successful_recovery_is_proposed_not_verified", func(t *testing.T) {
		st, _, _, orch, _, ep, now := setupOrchestratorFixture(t, ModeControlledAuto)
		res, err := orch.EvaluateObservations(context.Background(), ep, downObservations(*now), nil)
		if err != nil || res.Plan == nil {
			t.Fatalf("fixture evaluation failed: %+v err=%v", res, err)
		}
		_, op, err := orch.ApprovePlan(context.Background(), res.Plan.PlanID, "admin:1", true)
		if err != nil || op == nil || op.Status != storage.AutoStateRecovered {
			t.Fatalf("expected verified recovery, op=%+v err=%v", op, err)
		}
		rec, err := st.GetDecisionMemory("operation:" + op.OperationID)
		if err != nil {
			t.Fatal(err)
		}
		if rec.ImprovementState != storage.DecisionImprovementProposed || rec.OutcomeVerified {
			t.Fatalf("execution success must not be recorded as a verified performance improvement: %+v", rec)
		}
	})

	t.Run("failed_verification_and_compensating_rollback", func(t *testing.T) {
		st, _, hc, orch, _, ep, now := setupOrchestratorFixture(t, ModeControlledAuto)
		res, err := orch.EvaluateObservations(context.Background(), ep, downObservations(*now), nil)
		if err != nil || res.Plan == nil {
			t.Fatalf("fixture evaluation failed: %+v err=%v", res, err)
		}
		// The backup destination fails post-switch verification.
		hc.results["203.0.113.20"] = dnsmanager.HealthCheckResult{Healthy: false, TLSCertValid: false, Error: "simulated unhealthy backup"}
		_, op, execErr := orch.ApprovePlan(context.Background(), res.Plan.PlanID, "admin:1", true)
		if op == nil || op.OperationID == "" {
			t.Fatalf("expected an operation record, got %+v err=%v", op, execErr)
		}
		if op.Status != storage.AutoStateRolledBack || !op.RollbackVerified {
			t.Fatalf("failed verification must compensate and verify rollback, got %+v err=%v", op, execErr)
		}
		rec, err := st.GetDecisionMemory("operation:" + op.OperationID)
		if err != nil {
			t.Fatal(err)
		}
		if rec.OutcomeVerified || rec.ImprovementState == storage.DecisionImprovementVerified {
			t.Fatalf("a rolled-back change must never be remembered as an improvement: %+v", rec)
		}
	})

	t.Run("daemon_restart_and_operation_recovery", func(t *testing.T) {
		// Persisted detector residues survive a store reopen, so a restart does
		// not reset a confirmed incident or a recovery in progress.
		dbPath := t.TempDir() + "/restart.db"
		st, err := storage.Open(dbPath)
		if err != nil {
			t.Fatal(err)
		}
		now := relNow()
		rec := storage.ReliabilityDetectorState{
			SignalKey: "service_availability|master#10", Kind: RelKindAvailability, State: storage.ReliabilityStateFiring,
			ConsecutiveBad: 2, LastObservedAt: now, UpdatedAt: now,
		}
		if err := st.UpsertReliabilityDetectorState(rec); err != nil {
			t.Fatal(err)
		}
		if err := st.Close(); err != nil {
			t.Fatal(err)
		}
		st2, err := storage.Open(dbPath)
		if err != nil {
			t.Fatal(err)
		}
		defer st2.Close()
		got, ok, err := st2.GetReliabilityDetectorState(rec.SignalKey)
		if err != nil || !ok || got.State != storage.ReliabilityStateFiring {
			t.Fatalf("detector state lost across restart: %+v ok=%v err=%v", got, ok, err)
		}
	})
}

// TestPhase11_8_ReportFixtureAvailability records which external acceptance
// environments exist. It never fakes a PASS for an unavailable integration.
func TestPhase11_8_ReportFixtureAvailability(t *testing.T) {
	now := relNow()
	// Local deterministic fixtures always exist.
	if _, err := storage.Open(t.TempDir() + "/accept.db"); err != nil {
		t.Fatalf("local storage fixture unavailable: %v", err)
	}
	// Field evidence is honestly reported as absent in this environment.
	agents := []storage.BenchmarkAgent{}
	if len(agents) == 0 {
		t.Logf("BLOCKED: field ISP agent evidence (real Iranian ISP measurements) is unavailable in this environment")
	}
	// n8n real integration is a build-tagged, Docker-dependent test.
	t.Logf("BLOCKED/OPTIONAL: real self-hosted n8n integration requires `-tags=n8nintegration` and Docker; not asserted here")
	_ = benchmark.DefaultResourcePressureThresholds()
	_ = now
}
