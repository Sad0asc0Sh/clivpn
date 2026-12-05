package automation

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"clivpn/internal/ai"
	"clivpn/internal/benchmark"
	"clivpn/internal/config"
	"clivpn/internal/dnsmanager"
	"clivpn/internal/orchestration"
	"clivpn/internal/storage"
)

type stubDNSHealthChecker struct {
	results map[string]dnsmanager.HealthCheckResult
}

func (s *stubDNSHealthChecker) CheckServiceHealth(_ context.Context, ep storage.ServiceEndpointRecord, host, dest string) dnsmanager.HealthCheckResult {
	if r, ok := s.results[dest]; ok {
		r.TargetHost = host
		r.TargetDest = dest
		return r
	}
	return dnsmanager.HealthCheckResult{
		Healthy:      true,
		TargetHost:   host,
		TargetDest:   dest,
		TLSCertValid: true,
		HTTPStatus:   200,
	}
}

func baseTestConfig(dir string, mode string) *config.Config {
	return &config.Config{
		Storage: config.StorageConfig{DBPath: filepath.Join(dir, "clivpn.db")},
		Automation: config.AutomationConfig{
			Enabled:                    true,
			Mode:                       mode,
			ConfirmWindows:             2,
			MinIndependentObservations: 2,
			MaxEvidenceAgeSeconds:      300,
			RecoveryCheckWindows:       1,
			PlanTTLSeconds:             900,
			CooldownSeconds:            0,
			OscillationWindowSeconds:   3600,
			MaxActionsPerWindow:        5,
			MaxRetriesPerIncident:      3,
			MaxConcurrentOperations:    2,
			AllowlistedActions:         []string{ActionFailoverDNS, ActionRestoreDNS, ActionDiagnosticOnly},
			MaxApprovedAlternates:      2,
			SnapshotKeyPath:            filepath.Join(dir, "dns_snapshot.key"),
		},
		DNSManager: config.DNSManagerConfig{
			Enabled:              true,
			Provider:             "mock",
			AllowedZones:         []string{"example.com"},
			ManagedRecordOwner:   "clivpn-managed",
			DefaultTTL:           60,
			LockLeaseSeconds:     120,
			VerifyTimeoutSeconds: 5,
		},
		N8N: config.N8NConfig{
			Enabled: false,
		},
		AI: config.AIConfig{Enabled: false, Language: "en"},
	}
}

func setupOrchestratorFixture(t *testing.T, mode string) (*storage.Store, *dnsmanager.MockProvider, *stubDNSHealthChecker, *Orchestrator, *config.Config, storage.ServiceEndpointRecord, *time.Time) {
	t.Helper()
	dir := t.TempDir()
	now := time.Date(2026, 12, 5, 16, 0, 0, 0, time.UTC)
	nowFn := func() time.Time { return now }

	cfg := baseTestConfig(dir, mode)
	st, err := storage.Open(cfg.Storage.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })

	ep := storage.ServiceEndpointRecord{
		ServiceID:          "svc-edge-de",
		DisplayName:        "Germany Edge",
		NodeID:             "node-de-1",
		InboundID:          10,
		DNSZone:            "example.com",
		RecordID:           "rec-edge",
		RecordName:         "edge.example.com",
		RecordType:         "A",
		CurrentDestination: "203.0.113.10",
		ApprovedBackups:    []string{"203.0.113.20"},
		ApprovedAlternates: []string{"alt.example.com"},
		CertSNI:            "*.example.com",
		CertValidUntil:     now.Add(60 * 24 * time.Hour),
		CertCompatible:     true,
		HealthStatus:       "healthy",
		ConfigRevision:     "rev-1",
		OwnershipVerified:  true,
		Authorized:         true,
		SubscriptionURL:    "https://sub.example.com/u/tok1",
		UpdatedAt:          now,
	}
	if err := st.UpsertServiceEndpoint(ep); err != nil {
		t.Fatal(err)
	}

	mp := dnsmanager.NewMockProvider([]string{"example.com"})
	mp.SeedRecord(dnsmanager.DNSRecord{
		ID: "rec-edge", Zone: "example.com", Name: "edge.example.com", Type: "A",
		Content: "203.0.113.10", TTL: 60, OwnerTag: "clivpn-managed",
	})
	hc := &stubDNSHealthChecker{results: map[string]dnsmanager.HealthCheckResult{
		"203.0.113.20": {Healthy: true, TLSCertValid: true, HTTPStatus: 200},
	}}
	av := &dnsmanager.NetAuthoritativeVerifier{
		LookupIP: func(_ context.Context, _ string) ([]string, error) {
			rec, err := mp.GetRecord(context.Background(), "example.com", "edge.example.com", "A")
			if err != nil {
				return nil, err
			}
			return []string{rec.Content}, nil
		},
	}
	dnsEng := dnsmanager.NewEngine(st, mp, av, hc, func() (bool, string, error) {
		p1, _ := st.Setting(SettingAutomationPaused)
		p2, _ := st.Setting(SettingDNSPaused)
		return p1 == "true" || p2 == "true", "paused", nil
	}, dnsmanager.EngineConfig{
		Enabled:            true,
		AllowedZones:       []string{"example.com"},
		ManagedRecordOwner: "clivpn-managed",
		SnapshotKeyPath:    cfg.Automation.SnapshotKeyPath,
	}, nowFn)

	advisor := ai.New(ai.Config{
		Enabled: cfg.AI.Enabled, APIBaseURL: cfg.AI.APIBaseURL, APIKey: cfg.AI.APIKey,
		Model: cfg.AI.Model, Language: cfg.AI.Language, DailyDigest: cfg.AI.DailyDigest, ProxyURL: cfg.AI.ProxyURL,
	}, nil)
	orch := NewOrchestrator(cfg, st, dnsEng, nil, advisor, nil, nowFn)
	return st, mp, hc, orch, cfg, ep, &now
}

func downObservations(now time.Time) []Observation {
	return []Observation{
		{
			SourceID: "agent-tehran-mci", ISP: "MCI", ObservedAt: now.Add(-15 * time.Second),
			ProbeInfraHealthy: true, NodeOnline: true, DNSResolvedOK: true, DNSConsistent: true,
			TCPConnectOK: false, TLSHandshakeOK: false, TLSCertValid: false, HTTPHealthOK: false,
			AppError: "tcp dial timeout", EvidenceRef: "obs://mci-1",
		},
		{
			SourceID: "panel-direct", ISP: "Irancell", ObservedAt: now.Add(-5 * time.Second),
			ProbeInfraHealthy: true, NodeOnline: true, DNSResolvedOK: true, DNSConsistent: true,
			TCPConnectOK: false, TLSHandshakeOK: false, TLSCertValid: false, HTTPHealthOK: false,
			AppError: "tcp connection refused", EvidenceRef: "obs://ir-2",
		},
	}
}

func TestClassifyAll12IncidentCategories(t *testing.T) {
	now := time.Date(2026, 12, 5, 16, 0, 0, 0, time.UTC)
	cfg := config.AutomationConfig{ConfirmWindows: 2, MinIndependentObservations: 2, MaxEvidenceAgeSeconds: 300}
	ep := storage.ServiceEndpointRecord{ServiceID: "svc-1", RecordName: "edge.example.com"}

	baseGood := func(src string) Observation {
		return Observation{
			SourceID: src, ObservedAt: now.Add(-10 * time.Second), ProbeInfraHealthy: true,
			NodeOnline: true, DNSResolvedOK: true, DNSConsistent: true,
			TLSHandshakeOK: true, TLSCertValid: true, TCPConnectOK: true, HTTPHealthOK: true,
		}
	}

	cases := []struct {
		name string
		in   IncidentInput
		want string
	}{
		{
			name: "dns_resolution_failure",
			in: IncidentInput{Endpoint: ep, Now: now, Observations: func() []Observation {
				a, b := baseGood("s1"), baseGood("s2")
				a.DNSResolvedOK, b.DNSResolvedOK = false, false
				return []Observation{a, b}
			}()},
			want: CatDNSResolutionFailure,
		},
		{
			name: "dns_record_inconsistency",
			in: IncidentInput{Endpoint: ep, Now: now, Observations: func() []Observation {
				a, b := baseGood("s1"), baseGood("s2")
				a.DNSConsistent, b.DNSConsistent = false, false
				return []Observation{a, b}
			}()},
			want: CatDNSRecordInconsistency,
		},
		{
			name: "tls_certificate_failure",
			in: IncidentInput{Endpoint: ep, Now: now, Observations: func() []Observation {
				a, b := baseGood("s1"), baseGood("s2")
				a.TLSCertValid, b.TLSCertValid = false, false
				a.TLSError, b.TLSError = "x509 expired", "x509 expired"
				return []Observation{a, b}
			}()},
			want: CatTLSCertFailure,
		},
		{
			name: "endpoint_unavailable",
			in:   IncidentInput{Endpoint: ep, Now: now, Observations: downObservations(now)},
			want: CatEndpointUnavailable,
		},
		{
			name: "application_health_failure",
			in: IncidentInput{Endpoint: ep, Now: now, Observations: func() []Observation {
				a, b := baseGood("s1"), baseGood("s2")
				a.HTTPHealthOK, b.HTTPHealthOK = false, false
				return []Observation{a, b}
			}()},
			want: CatAppHealthFailure,
		},
		{
			name: "node_offline",
			in: IncidentInput{Endpoint: ep, Now: now, Observations: func() []Observation {
				a, b := baseGood("s1"), baseGood("s2")
				a.NodeOnline, b.NodeOnline = false, false
				return []Observation{a, b}
			}()},
			want: CatNodeOffline,
		},
		{
			name: "resource_exhaustion",
			in: IncidentInput{Endpoint: ep, Now: now, Observations: func() []Observation {
				a, b := baseGood("s1"), baseGood("s2")
				a.CPUPercent, b.MemoryPercent = 98, 97
				return []Observation{a, b}
			}()},
			want: CatResourceExhaustion,
		},
		{
			name: "performance_degradation",
			in: IncidentInput{Endpoint: ep, Now: now, Observations: func() []Observation {
				a, b := baseGood("s1"), baseGood("s2")
				a.BaselineGoodputMbps, a.GoodputMbps = 100, 10
				b.BaselineGoodputMbps, b.GoodputMbps = 100, 15
				return []Observation{a, b}
			}()},
			want: CatPerformanceDegradation,
		},
		{
			name: "measurement_infrastructure_failure",
			in: IncidentInput{Endpoint: ep, Now: now, Observations: func() []Observation {
				a, b := baseGood("s1"), baseGood("s2")
				a.ProbeInfraHealthy, b.ProbeInfraHealthy = false, false
				return []Observation{a, b}
			}()},
			want: CatMeasurementInfraFailure,
		},
		{
			name: "widespread_network_incident",
			in: IncidentInput{
				Endpoint: ep, Now: now, Observations: downObservations(now),
				GlobalNodeHealth: []NodeStatusSnapshot{
					{NodeID: "n1", ISP: "MCI", Online: false},
					{NodeID: "n2", ISP: "Irancell", Degraded: true, PacketLossPct: 60},
				},
			},
			want: CatWidespreadNetworkIncident,
		},
		{
			name: "insufficient_evidence_single_source",
			in: IncidentInput{Endpoint: ep, Now: now, Observations: []Observation{
				downObservations(now)[0],
			}},
			want: CatInsufficientEvidence,
		},
		{
			name: "unknown_root_cause_conflicting",
			in: IncidentInput{Endpoint: ep, Now: now, Observations: []Observation{
				baseGood("s1"), baseGood("s2"), downObservations(now)[0], downObservations(now)[1],
			}},
			want: CatUnknownRootCause,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			det := ClassifyIncident(cfg, tc.in)
			if !det.Detected || det.Incident.Category != tc.want {
				t.Fatalf("expected category %s, got detected=%v cat=%s (%s)", tc.want, det.Detected, det.Incident.Category, det.Incident.Summary)
			}
		})
	}
}

func TestAutomationModesICMPPolicyGuardsFailoverAndPauses(t *testing.T) {
	t.Run("icmp_loss_alone_never_authorizes_dns_mutation", func(t *testing.T) {
		_, mp, _, orch, _, ep, now := setupOrchestratorFixture(t, ModeControlledAuto)
		orch.cfg.Automation.ControlledAutoAuthorizedBy = "admin:1"
		pingFail := false
		res, err := orch.EvaluateObservations(context.Background(), ep, []Observation{
			{
				SourceID: "s1", ObservedAt: now.Add(-10 * time.Second), ProbeInfraHealthy: true,
				ICMPReachable: &pingFail, NodeOnline: true, DNSResolvedOK: true, DNSConsistent: true,
				TLSHandshakeOK: true, TLSCertValid: true, TCPConnectOK: true, HTTPHealthOK: true,
			},
			{
				SourceID: "s2", ObservedAt: now.Add(-5 * time.Second), ProbeInfraHealthy: true,
				ICMPReachable: &pingFail, NodeOnline: true, DNSResolvedOK: true, DNSConsistent: true,
				TLSHandshakeOK: true, TLSCertValid: true, TCPConnectOK: true, HTTPHealthOK: true,
			},
		}, nil)
		if err != nil {
			t.Fatal(err)
		}
		if res.Plan == nil || res.Plan.PolicyEligible || res.Plan.ProposedAction != ActionDiagnosticOnly {
			t.Fatalf("ICMP failure must only produce diagnostic_only plan, got %+v", res.Plan)
		}
		rec, _ := mp.GetRecord(context.Background(), "example.com", "edge.example.com", "A")
		if rec.Content != "203.0.113.10" {
			t.Fatalf("DNS MUST NOT mutate on ICMP failure; got %s", rec.Content)
		}
	})

	t.Run("shadow_and_approval_vs_controlled_auto", func(t *testing.T) {
		st, mp, _, orch, _, ep, now := setupOrchestratorFixture(t, ModeShadow)
		fr := benchmark.BuildFieldReadinessReport(benchmark.LabRuntimeEvidenceSummary{}, nil, *now)

		// Default shadow mode creates 11-field plan in shadow_recorded, never mutates DNS.
		resShadow, err := orch.EvaluateObservations(context.Background(), ep, downObservations(*now), &fr)
		if err != nil || !resShadow.Detected || resShadow.Plan == nil {
			t.Fatalf("shadow evaluation failed: %+v err=%v", resShadow, err)
		}
		if resShadow.Plan.Status != "proposed" || resShadow.Plan.AutomationMode != ModeShadow || !resShadow.Plan.PolicyEligible || resShadow.Operation != nil {
			t.Fatalf("expected shadow proposed plan without execution, got %+v op=%+v", resShadow.Plan, resShadow.Operation)
		}
		if len(resShadow.Plan.VerificationReqs) == 0 || len(resShadow.Plan.RollbackReqs) == 0 || resShadow.Plan.ExpiresAt.IsZero() {
			t.Fatalf("plan missing mandatory verification/rollback/expiry fields: %+v", resShadow.Plan)
		}

		// Controlled_auto without ControlledAutoAuthorizedBy MUST downgrade to awaiting_approval.
		orch.cfg.Automation.ControlledAutoAuthorizedBy = ""
		_ = st.SetSetting("automation_mode", ModeControlledAuto)
		resNoAuth, _ := orch.EvaluateObservations(context.Background(), ep, downObservations(*now), &fr)
		if resNoAuth.Plan.Status != "awaiting_approval" || resNoAuth.Operation != nil {
			t.Fatalf("expected awaiting_approval without ControlledAutoAuthorizedBy, got %+v", resNoAuth.Plan)
		}

		// Approval flow: admin approves and executes.
		approvedPlan, op, err := orch.ApprovePlan(context.Background(), resNoAuth.Plan.PlanID, "admin:42", true)
		if err != nil || approvedPlan.Status != "approved" || op == nil || op.Status != storage.AutoStateRecovered {
			t.Fatalf("expected approved execution -> recovered, got plan=%+v op=%+v err=%v", approvedPlan, op, err)
		}
		rec, _ := mp.GetRecord(context.Background(), "example.com", "edge.example.com", "A")
		if rec.Content != "203.0.113.20" {
			t.Fatalf("expected failover to 203.0.113.20, got %s", rec.Content)
		}

		// Pause automation, confirm monitoring STILL detects incidents & manual rollback STILL works!
		_ = orch.PauseGlobal("admin:42", "maintenance")
		resPaused, err := orch.EvaluateObservations(context.Background(), ep, downObservations(*now), &fr)
		if err != nil || !resPaused.Detected {
			t.Fatalf("monitoring must stay active while paused, got res=%+v err=%v", resPaused, err)
		}
		rbOp, err := orch.RollbackOperation(context.Background(), op.OperationID, "admin:42")
		if err != nil || rbOp.Status != storage.AutoStateRolledBack || !rbOp.RollbackVerified {
			t.Fatalf("manual rollback while paused failed: op=%+v err=%v", rbOp, err)
		}
		recAfterRB, _ := mp.GetRecord(context.Background(), "example.com", "edge.example.com", "A")
		if recAfterRB.Content != "203.0.113.10" {
			t.Fatalf("expected restored IP 203.0.113.10 after rollback, got %s", recAfterRB.Content)
		}
	})

	t.Run("controlled_auto_cooldown_oscillation_stale_freeze_and_n8n_outage", func(t *testing.T) {
		st, mp, _, orch, _, ep, now := setupOrchestratorFixture(t, ModeControlledAuto)
		orch.cfg.Automation.ControlledAutoAuthorizedBy = "admin:1"
		orch.cfg.Automation.CooldownSeconds = 600
		orch.cfg.Automation.MaxActionsPerWindow = 1

		// Point n8n to dead unreachable port -> outage MUST NOT crash failover or service monitoring!
		deadSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {}))
		deadURL := deadSrv.URL
		deadSrv.Close()
		orch.cfg.N8N = config.N8NConfig{
			Enabled:               true,
			BaseURL:               deadURL,
			AllowInsecureLoopback: true,
			SigningSecret:         "secret-test-key-32-chars-min!!!!!!",
			AllowedWorkflows:      []string{orchestration.WorkflowIncidentNotification, orchestration.WorkflowAuthorizedDNSRecovery, orchestration.WorkflowRecoveryVerification, orchestration.WorkflowRecoveryFailureReport},
			RequestTimeoutSeconds: 1,
			MaxRetries:            2,
		}
		n8nClient, err := orchestration.NewClient(orch.cfg.N8N, st, func() time.Time { return *now })
		if err != nil {
			t.Fatal(err)
		}
		orch.n8n = n8nClient

		res1, err := orch.EvaluateObservations(context.Background(), ep, downObservations(*now), nil)
		if err != nil || res1.Operation == nil || res1.Operation.Status != storage.AutoStateRecovered {
			t.Fatalf("controlled_auto failover failed despite n8n outage: res=%+v err=%v", res1, err)
		}
		rec, _ := mp.GetRecord(context.Background(), "example.com", "edge.example.com", "A")
		if rec.Content != "203.0.113.20" {
			t.Fatalf("expected 203.0.113.20 after controlled_auto, got %s", rec.Content)
		}

		// Verify n8n outage queued notification cleanly in outbox.
		obx, _ := st.ListOutbox(10)
		if len(obx) == 0 {
			t.Fatal("expected failed n8n notification queued in outbox")
		}

		// Immediately re-evaluating MUST hit cooldown / oscillation guard!
		ep2, _ := st.GetServiceEndpoint("svc-edge-de")
		ep2.ApprovedBackups = []string{"203.0.113.21"}
		_ = st.UpsertServiceEndpoint(ep2)
		res2, err := orch.EvaluateObservations(context.Background(), ep2, downObservations(*now), nil)
		if err != nil || res2.Operation != nil || res2.SkippedReason == "" {
			t.Fatalf("expected second immediate action blocked by cooldown/oscillation, got res=%+v err=%v", res2, err)
		}

		// Per-service freeze blocks execution even after cooldown reset.
		orch.cfg.Automation.CooldownSeconds = 0
		orch.cfg.Automation.MaxActionsPerWindow = 10
		if err := orch.FreezeService("svc-edge-de", "admin:42", "manual freeze"); err != nil {
			t.Fatal(err)
		}
		epFrozen, _ := st.GetServiceEndpoint("svc-edge-de")
		resFrozen, _ := orch.EvaluateObservations(context.Background(), epFrozen, downObservations(*now), nil)
		if resFrozen.Operation != nil || resFrozen.Plan.PolicyEligible {
			t.Fatalf("frozen service must block plan eligibility/execution, got %+v", resFrozen.Plan)
		}
		_ = orch.UnfreezeService("svc-edge-de", "admin:42")

		// Stale evidence blocks plan execution.
		staleTime := now.Add(-20 * time.Minute)
		resStale, err := orch.EvaluateObservations(context.Background(), ep2, []Observation{
			{SourceID: "s1", ObservedAt: staleTime, ProbeInfraHealthy: true, TCPConnectOK: false},
			{SourceID: "s2", ObservedAt: staleTime, ProbeInfraHealthy: true, TCPConnectOK: false},
		}, nil)
		if err != nil || resStale.Incident.Category != CatInsufficientEvidence || resStale.Operation != nil {
			t.Fatalf("stale evidence must classify insufficient_evidence and never execute, got %+v", resStale)
		}
	})

	_ = errors.New
}
