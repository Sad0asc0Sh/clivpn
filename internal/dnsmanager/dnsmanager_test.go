package dnsmanager

import (
	"context"
	"errors"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"clivpn/internal/storage"
)

type stubHealthChecker struct {
	mu      sync.Mutex
	results map[string]HealthCheckResult
}

func (s *stubHealthChecker) CheckServiceHealth(_ context.Context, _ storage.ServiceEndpointRecord, host, dest string) HealthCheckResult {
	s.mu.Lock()
	defer s.mu.Unlock()
	if res, ok := s.results[dest]; ok {
		return res
	}
	return HealthCheckResult{Healthy: true, TargetHost: host, TargetDest: dest, TLSCertValid: true, HTTPStatus: 200}
}

func setupDNSFixture(t *testing.T, now time.Time) (*storage.Store, *MockProvider, *stubHealthChecker, *Engine, storage.ServiceEndpointRecord) {
	t.Helper()
	dir := t.TempDir()
	st, err := storage.Open(filepath.Join(dir, "dns.db"))
	if err != nil {
		t.Fatalf("storage.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	ep := storage.ServiceEndpointRecord{
		ServiceID:          "svc-edge-de",
		DisplayName:        "Germany Edge",
		NodeID:             "node-de",
		InboundID:          44,
		DNSZone:            "example.com",
		RecordID:           "rec-edge",
		RecordName:         "edge.example.com",
		RecordType:         "A",
		CurrentDestination: "203.0.113.10",
		ApprovedBackups:    []string{"203.0.113.20"},
		ApprovedAlternates: []string{"alt.example.com"},
		CertSNI:            "*.example.com",
		CertValidUntil:     now.Add(30 * 24 * time.Hour),
		CertCompatible:     true,
		HealthStatus:       "degraded",
		ConfigRevision:     "rev-1",
		OwnershipVerified:  true,
		Authorized:         true,
		SubscriptionURL:    "https://sub.example.com/u/abc",
		UpdatedAt:          now,
	}
	if err := st.UpsertServiceEndpoint(ep); err != nil {
		t.Fatalf("UpsertServiceEndpoint: %v", err)
	}

	mp := NewMockProvider([]string{"example.com"})
	mp.SeedRecord(DNSRecord{
		ID: "rec-edge", Zone: "example.com", Name: "edge.example.com", Type: "A",
		Content: "203.0.113.10", TTL: 60, OwnerTag: "clivpn-managed",
	})
	hc := &stubHealthChecker{results: map[string]HealthCheckResult{
		"203.0.113.20": {Healthy: true, TargetHost: "edge.example.com", TargetDest: "203.0.113.20", TLSCertValid: true, HTTPStatus: 200},
	}}
	av := &NetAuthoritativeVerifier{
		LookupIP: func(_ context.Context, _ string) ([]string, error) {
			rec, err := mp.GetRecord(context.Background(), "example.com", "edge.example.com", "A")
			if err != nil {
				return nil, err
			}
			return []string{rec.Content}, nil
		},
	}
	eng := NewEngine(st, mp, av, hc, func() (bool, string, error) {
		v, _ := st.Setting("dns_paused")
		return v == "true", "operator pause", nil
	}, EngineConfig{
		Enabled:            true,
		AllowedZones:       []string{"example.com"},
		ManagedRecordOwner: "clivpn-managed",
		SnapshotKeyPath:    filepath.Join(dir, "snapshot.key"),
		LockLeaseDuration:  2 * time.Minute,
		LockAcquireTimeout: 5 * time.Second,
		VerifyTimeout:      5 * time.Second,
	}, func() time.Time { return now })
	return st, mp, hc, eng, ep
}

func validDNSPlan(id string, now time.Time) storage.RecoveryPlanRecord {
	return storage.RecoveryPlanRecord{
		PlanID: id, IncidentID: "inc-" + id, ServiceID: "svc-edge-de",
		RootCause: "endpoint_unavailable", AuthorizedScope: "example.com/edge.example.com",
		ProposedAction: ActionFailoverDNS, TargetDestination: "203.0.113.20",
		ExpectedResult: "backup healthy", RiskLevel: "low", AutomationMode: "controlled_auto",
		PolicyEligible: true, Status: "approved", CreatedAt: now, ExpiresAt: now.Add(15 * time.Minute),
	}
}

func TestDNSManagerSafetyAndFailureScenarios(t *testing.T) {
	now := time.Date(2026, 12, 5, 14, 0, 0, 0, time.UTC)

	t.Run("unauthorized_zone", func(t *testing.T) {
		st, _, _, eng, ep := setupDNSFixture(t, now)
		ep.DNSZone = "unauthorized.org"
		_ = st.UpsertServiceEndpoint(ep)
		_, err := eng.ExecuteRecoveryPlan(context.Background(), validDNSPlan("p-unauth", now), "admin")
		if !errors.Is(err, ErrZoneUnauthorized) {
			t.Fatalf("expected ErrZoneUnauthorized, got %v", err)
		}
	})

	t.Run("expired_and_unapproved_plan", func(t *testing.T) {
		_, _, _, eng, _ := setupDNSFixture(t, now)
		expired := validDNSPlan("p-exp", now)
		expired.ExpiresAt = now.Add(-time.Second)
		if _, err := eng.ExecuteRecoveryPlan(context.Background(), expired, "admin"); !errors.Is(err, ErrPlanInvalidOrExpired) {
			t.Fatalf("expected ErrPlanInvalidOrExpired, got %v", err)
		}
		unapproved := validDNSPlan("p-unapp", now)
		unapproved.Status = "proposed"
		if _, err := eng.ExecuteRecoveryPlan(context.Background(), unapproved, "admin"); !errors.Is(err, ErrPlanInvalidOrExpired) {
			t.Fatalf("expected ErrPlanInvalidOrExpired for unapproved plan, got %v", err)
		}
	})

	t.Run("incorrect_record_ownership", func(t *testing.T) {
		_, mp, _, eng, _ := setupDNSFixture(t, now)
		mp.SimulateExternalDrift("example.com", "edge.example.com", "A", "203.0.113.10", "external-manual-owner")
		op, err := eng.ExecuteRecoveryPlan(context.Background(), validDNSPlan("p-owner", now), "admin")
		if !errors.Is(err, ErrRecordOwnershipMismatch) || op.Status != storage.AutoStateAborted {
			t.Fatalf("expected ErrRecordOwnershipMismatch + aborted, got op=%+v err=%v", op, err)
		}
	})

	t.Run("external_administrative_drift_quarantines", func(t *testing.T) {
		st, mp, _, eng, _ := setupDNSFixture(t, now)
		mp.SimulateExternalDrift("example.com", "edge.example.com", "A", "198.51.100.77", "clivpn-managed")
		op, err := eng.ExecuteRecoveryPlan(context.Background(), validDNSPlan("p-drift", now), "admin")
		if !errors.Is(err, ErrDriftDetected) || op.Status != storage.AutoStateConflictDetected {
			t.Fatalf("expected ErrDriftDetected + conflict_detected, got op=%+v err=%v", op, err)
		}
		ep, _ := st.GetServiceEndpoint("svc-edge-de")
		if !ep.Frozen {
			t.Fatal("drift conflict must freeze/quarantine service")
		}
	})

	t.Run("expired_certificate_rejected", func(t *testing.T) {
		st, _, _, eng, ep := setupDNSFixture(t, now)
		ep.CertValidUntil = now.Add(-time.Hour)
		_ = st.UpsertServiceEndpoint(ep)
		if _, err := eng.ExecuteRecoveryPlan(context.Background(), validDNSPlan("p-cert", now), "admin"); !errors.Is(err, ErrCompatibilityFailed) {
			t.Fatalf("expected ErrCompatibilityFailed on expired cert, got %v", err)
		}
	})

	t.Run("api_timeout_ambiguous_applied_reconciles_to_recovered", func(t *testing.T) {
		_, mp, _, eng, _ := setupDNSFixture(t, now)
		mp.SimulateTimeoutNextUpdate(true)
		op, err := eng.ExecuteRecoveryPlan(context.Background(), validDNSPlan("p-to-ok", now), "admin")
		if err != nil || op.Status != storage.AutoStateRecovered || !op.DNSReadbackOK || !op.ServiceHealthOK {
			t.Fatalf("expected reconciled recovery on timeout-but-applied, got op=%+v err=%v", op, err)
		}
	})

	t.Run("api_timeout_not_applied_aborts_without_overwrite", func(t *testing.T) {
		_, mp, _, eng, _ := setupDNSFixture(t, now)
		mp.SimulateTimeoutNextUpdate(false)
		op, err := eng.ExecuteRecoveryPlan(context.Background(), validDNSPlan("p-to-no", now), "admin")
		if err != nil || op.Status != storage.AutoStateAborted {
			t.Fatalf("expected clean abort when timed-out update did not apply, got op=%+v err=%v", op, err)
		}
	})

	t.Run("failed_dns_readback_triggers_verified_rollback", func(t *testing.T) {
		_, mp, _, eng, _ := setupDNSFixture(t, now)
		mp.SimulateReadbackMismatch("203.0.113.10")
		op, err := eng.ExecuteRecoveryPlan(context.Background(), validDNSPlan("p-rb-mismatch", now), "admin")
		if err == nil || op.Status != storage.AutoStateRolledBack || !op.RollbackVerified {
			t.Fatalf("expected rolled_back on readback mismatch, got op=%+v err=%v", op, err)
		}
	})

	t.Run("unhealthy_backup_triggers_verified_rollback_and_manual_rollback_works_paused", func(t *testing.T) {
		st, mp, hc, eng, _ := setupDNSFixture(t, now)
		hc.results["203.0.113.20"] = HealthCheckResult{Healthy: false, Error: "503 unavailable"}
		op, err := eng.ExecuteRecoveryPlan(context.Background(), validDNSPlan("p-health-fail", now), "admin")
		if !errors.Is(err, ErrHealthCheckFailed) || op.Status != storage.AutoStateRolledBack || !op.RollbackVerified {
			t.Fatalf("expected verified rollback when backup unhealthy, got op=%+v err=%v", op, err)
		}
		rec, _ := mp.GetRecord(context.Background(), "example.com", "edge.example.com", "A")
		if rec.Content != "203.0.113.10" {
			t.Fatalf("expected restored primary IP 203.0.113.10, got %s", rec.Content)
		}

		// Now succeed on healthy failover, pause automation, and confirm manual rollback STILL succeeds!
		hc.results["203.0.113.20"] = HealthCheckResult{Healthy: true, TLSCertValid: true, HTTPStatus: 200}
		op2, err := eng.ExecuteRecoveryPlan(context.Background(), validDNSPlan("p-ok-then-rb", now), "admin")
		if err != nil || op2.Status != storage.AutoStateRecovered {
			t.Fatalf("expected recovered op2, got op=%+v err=%v", op2, err)
		}
		// Duplicate plan execution is idempotent.
		op2Dup, err := eng.ExecuteRecoveryPlan(context.Background(), validDNSPlan("p-ok-then-rb", now), "admin")
		if err != nil || op2Dup.OperationID != op2.OperationID {
			t.Fatalf("expected idempotent duplicate return, got %+v vs %+v err=%v", op2Dup, op2, err)
		}

		_ = st.SetSetting("dns_paused", "true")
		if _, err := eng.ExecuteRecoveryPlan(context.Background(), validDNSPlan("p-blocked-paused", now), "admin"); !errors.Is(err, ErrPaused) {
			t.Fatalf("expected ErrPaused while paused, got %v", err)
		}
		rbOp, err := eng.RollbackOperation(context.Background(), op2.OperationID, "admin:42")
		if err != nil || rbOp.Status != storage.AutoStateRolledBack || !rbOp.RollbackVerified {
			t.Fatalf("manual rollback MUST succeed while paused: op=%+v err=%v", rbOp, err)
		}
	})

	t.Run("failed_rollback_quarantines_service", func(t *testing.T) {
		st, mp, hc, eng, _ := setupDNSFixture(t, now)
		hc.results["203.0.113.20"] = HealthCheckResult{Healthy: false, Error: "503"}
		mp.SimulateFailRestore(errors.New("provider 500 on restore"))
		op, err := eng.ExecuteRecoveryPlan(context.Background(), validDNSPlan("p-rb-fail", now), "admin")
		if !errors.Is(err, ErrRollbackFailed) || op.Status != storage.AutoStateManualInterventionReq {
			t.Fatalf("expected manual_intervention_required on failed rollback, got op=%+v err=%v", op, err)
		}
		ep, _ := st.GetServiceEndpoint("svc-edge-de")
		if !ep.Frozen {
			t.Fatal("failed rollback must quarantine/freeze service")
		}
	})

	t.Run("restart_recovery_reconciles_interrupted_operation", func(t *testing.T) {
		st, _, _, eng, _ := setupDNSFixture(t, now)
		kr, err := eng.keyRing()
		if err != nil {
			t.Fatal(err)
		}
		beforeRec := DNSRecord{
			ID: "rec-edge", Zone: "example.com", Name: "edge.example.com", Type: "A",
			Content: "203.0.113.10", TTL: 60, OwnerTag: "clivpn-managed",
		}
		snap, err := ProtectDNSSnapshot(kr, "op-crashed", "mock|example.com|edge.example.com|A", "before", "mock", beforeRec, now)
		if err != nil {
			t.Fatal(err)
		}
		_ = st.SaveDNSSnapshot(snap)
		_ = st.UpsertRecoveryPlan(validDNSPlan("plan-crashed", now))
		_ = st.InsertAutomationOperation(storage.AutomationOperationRecord{
			OperationID: "op-crashed", IncidentID: "inc-plan-crashed", PlanID: "plan-crashed",
			ServiceID: "svc-edge-de", RecordKey: "mock|example.com|edge.example.com|A",
			Action: ActionFailoverDNS, AutomationMode: "controlled_auto", Status: storage.AutoStateExecuting,
			BeforeSnapshotID: snap.SnapshotID, BeforeRevision: snap.RevisionHash,
			CreatedAt: now, UpdatedAt: now,
		})
		if err := eng.Reconcile(context.Background()); err != nil {
			t.Fatalf("Reconcile: %v", err)
		}
		reconciled, err := st.GetAutomationOperation("op-crashed")
		if err != nil || reconciled.Status != storage.AutoStateAborted {
			t.Fatalf("expected crashed unapplied op aborted on startup recovery, got %+v err=%v", reconciled, err)
		}
	})
}
