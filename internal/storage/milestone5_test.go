package storage

import (
	"errors"
	"path/filepath"
	"testing"
	"time"
)

func TestMilestone5StorageCRUDLockingTransitionsOutboxAndPruning(t *testing.T) {
	now := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)
	s, err := Open(filepath.Join(t.TempDir(), "m5.db"))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer s.Close()

	// 1. Service endpoint + freeze toggle.
	ep := ServiceEndpointRecord{
		ServiceID:          "svc-de-edge",
		DisplayName:        "Germany Primary Edge",
		NodeID:             "node-de-1",
		InboundID:          44,
		DNSZone:            "example.com",
		RecordID:           "rec-1",
		RecordName:         "edge.example.com",
		RecordType:         "A",
		CurrentDestination: "203.0.113.10",
		ApprovedBackups:    []string{"203.0.113.20"},
		ApprovedAlternates: []string{"alt-edge.example.com"},
		CertSNI:            "edge.example.com",
		CertValidUntil:     now.Add(60 * 24 * time.Hour),
		CertCompatible:     true,
		HealthStatus:       "healthy",
		ConfigRevision:     "rev-1",
		LastVerifiedAt:     now,
		OwnershipVerified:  true,
		Authorized:         true,
		UpdatedAt:          now,
	}
	if err := s.UpsertServiceEndpoint(ep); err != nil {
		t.Fatalf("UpsertServiceEndpoint: %v", err)
	}
	if n, err := s.SetServiceFrozen("svc-de-edge", true, "admin:42", "maintenance", now); err != nil || n != 1 {
		t.Fatalf("SetServiceFrozen: n=%d err=%v", n, err)
	}
	gotEP, err := s.GetServiceEndpoint("svc-de-edge")
	if err != nil || !gotEP.Frozen || gotEP.FrozenBy != "admin:42" || len(gotEP.ApprovedBackups) != 1 {
		t.Fatalf("unexpected endpoint after freeze: %+v err=%v", gotEP, err)
	}

	// 2. Managed DNS record + Incident + Recovery Plan.
	if err := s.UpsertManagedDNSRecord(ManagedDNSRecord{
		RecordKey: "mock|example.com|edge.example.com|A", Provider: "mock", ProviderRecordID: "rec-1",
		ServiceID: "svc-de-edge", Zone: "example.com", Name: "edge.example.com", RecordType: "A",
		Content: "203.0.113.10", TTL: 60, OwnerTag: "clivpn-managed", OwnershipVerified: true,
		RevisionHash: "hash-before", LastVerifiedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("UpsertManagedDNSRecord: %v", err)
	}
	if err := s.UpsertServiceIncident(ServiceIncidentRecord{
		IncidentID: "inc-1", ServiceID: "svc-de-edge", Category: "endpoint_unavailable",
		Severity: "critical", Status: "open", Summary: "app health unreachable",
		EvidenceRefs: []string{"probe-1", "probe-2"}, ConfirmationCount: 2,
		FirstDetectedAt: now.Add(-2 * time.Minute), LastObservedAt: now, EvidenceExpiresAt: now.Add(10 * time.Minute),
	}); err != nil {
		t.Fatalf("UpsertServiceIncident: %v", err)
	}
	if err := s.UpsertRecoveryPlan(RecoveryPlanRecord{
		PlanID: "plan-1", IncidentID: "inc-1", ServiceID: "svc-de-edge", RootCause: "endpoint_unavailable",
		AuthorizedScope: "example.com/edge.example.com", ProposedAction: "failover_dns_endpoint",
		TargetDestination: "203.0.113.20", ExpectedResult: "healthy backup", RiskLevel: "low",
		AutomationMode: "approval", PolicyEligible: true, Status: "awaiting_approval",
		CreatedAt: now, ExpiresAt: now.Add(15 * time.Minute),
	}); err != nil {
		t.Fatalf("UpsertRecoveryPlan: %v", err)
	}

	// 3. Automation Operation + Dedupe + CAS Transitions + DNS Snapshot.
	op := AutomationOperationRecord{
		OperationID: "op-m5-1", DedupeKey: "dedupe-svc-de-edge", IncidentID: "inc-1", PlanID: "plan-1",
		ServiceID: "svc-de-edge", RecordKey: "mock|example.com|edge.example.com|A", Action: "failover_dns_endpoint",
		AutomationMode: "approval", Actor: "admin:42", Status: AutoStateDetected, CreatedAt: now, UpdatedAt: now,
	}
	if err := s.InsertAutomationOperation(op); err != nil {
		t.Fatalf("InsertAutomationOperation: %v", err)
	}
	dupOp := op
	dupOp.OperationID = "op-m5-dup"
	if err := s.InsertAutomationOperation(dupOp); !errors.Is(err, ErrConflict) {
		t.Fatalf("expected ErrConflict on active dedupe_key, got %v", err)
	}

	// Atomic CAS state transition + stale CAS rejection.
	op.Status = AutoStateExecuting
	op.AttemptCount = 1
	op.UpdatedAt = now.Add(time.Second)
	if err := s.TransitionAutomationOperation(op, AutoStateDetected, AutomationTransitionRecord{
		OperationID: op.OperationID, FromState: AutoStateDetected, ToState: AutoStateExecuting,
		At: now.Add(time.Second), Reason: "authorized",
	}); err != nil {
		t.Fatalf("TransitionAutomationOperation: %v", err)
	}
	if err := s.TransitionAutomationOperation(op, AutoStateDetected, AutomationTransitionRecord{
		OperationID: op.OperationID, FromState: AutoStateDetected, ToState: AutoStateExecuting,
		At: now.Add(2 * time.Second),
	}); !errors.Is(err, ErrStateConflict) {
		t.Fatalf("expected ErrStateConflict on stale expectedFromState, got %v", err)
	}
	if err := s.SaveDNSSnapshot(DNSSnapshotRecord{
		SnapshotID: "snap-1", OperationID: op.OperationID, RecordKey: op.RecordKey, Phase: "before",
		Provider: "mock", Zone: "example.com", RecordName: "edge.example.com", RecordType: "A",
		KeyID: "k1", EnvelopeJSON: `{"v":1}`, PayloadSHA256: "abc", RevisionHash: "rev", CreatedAt: now,
	}); err != nil {
		t.Fatalf("SaveDNSSnapshot: %v", err)
	}

	// 4. Durable DNS record lock refuses steal while operation is in-flight even if expired!
	lock1 := DNSRecordLock{
		RecordKey: op.RecordKey, OwnerID: "owner-1", OperationID: op.OperationID, LeaseToken: "tok-1",
		AcquiredAt: now.Add(-10 * time.Minute), ExpiresAt: now.Add(-5 * time.Minute), HeartbeatAt: now.Add(-6 * time.Minute),
	}
	acq, err := s.AcquireDNSLock(lock1, now.Add(-10*time.Minute))
	if err != nil || !acq {
		t.Fatalf("initial AcquireDNSLock failed: acq=%v err=%v", acq, err)
	}
	lock2 := lock1
	lock2.OperationID = "op-other"
	lock2.LeaseToken = "tok-2"
	acq2, err := s.AcquireDNSLock(lock2, now)
	if err != nil || acq2 {
		t.Fatalf("expired lock MUST NOT be stolen while owning op is in-flight: acq2=%v err=%v", acq2, err)
	}
	// TakeOverExpiredDNSLock works ONLY for the exact owning operation.
	took, err := s.TakeOverExpiredDNSLock(DNSRecordLock{
		RecordKey: op.RecordKey, OwnerID: "reconciler", OperationID: op.OperationID, LeaseToken: "tok-rec",
		AcquiredAt: now, ExpiresAt: now.Add(5 * time.Minute), HeartbeatAt: now,
	}, now)
	if err != nil || !took {
		t.Fatalf("TakeOverExpiredDNSLock failed for owning op: took=%v err=%v", took, err)
	}

	// 5. Outbox, Workflow Executions, Nonces & Pruning.
	if _, _, err := s.CreateWorkflowExecutionIdempotent(WorkflowExecutionRecord{
		ExecutionID: "exec-1", OperationID: op.OperationID, WorkflowName: "authorized_dns_recovery",
		IdempotencyKey: "idemp-1", Status: "succeeded", CreatedAt: now.Add(-40 * 24 * time.Hour), UpdatedAt: now.Add(-40 * 24 * time.Hour),
	}); err != nil {
		t.Fatalf("CreateWorkflowExecutionIdempotent: %v", err)
	}
	if dup, err := s.EnqueueOutbox(AutomationOutboxRecord{
		OutboxID: "ob-1", OperationID: op.OperationID, ExecutionID: "exec-1", WorkflowName: "incident_notification",
		IdempotencyKey: "ob-idemp-1", PayloadJSON: "{}", Status: "queued", NextAttemptAt: now.Add(-time.Second),
		CreatedAt: now, UpdatedAt: now,
	}); err != nil || dup {
		t.Fatalf("EnqueueOutbox: dup=%v err=%v", dup, err)
	}
	claimed, err := s.ClaimDueOutbox(now, 5)
	if err != nil || len(claimed) != 1 || claimed[0].Status != "sending" {
		t.Fatalf("ClaimDueOutbox: claimed=%+v err=%v", claimed, err)
	}
	fresh, err := s.RecordOrchestrationNonce("n8n", "nonce-abc", now, now.Add(2*time.Minute))
	if err != nil || !fresh {
		t.Fatalf("first nonce failed: fresh=%v err=%v", fresh, err)
	}
	replay, err := s.RecordOrchestrationNonce("n8n", "nonce-abc", now, now.Add(2*time.Minute))
	if err != nil || replay {
		t.Fatalf("replayed nonce must return false: replay=%v err=%v", replay, err)
	}
	if err := s.PruneMilestone5(30, now); err != nil {
		t.Fatalf("PruneMilestone5: %v", err)
	}
	if execs, err := s.ListWorkflowExecutions(10); err != nil || len(execs) != 0 {
		t.Fatalf("expected old terminal workflow execution pruned, got %+v err=%v", execs, err)
	}
}
