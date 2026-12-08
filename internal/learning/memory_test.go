package learning

import (
	"path/filepath"
	"strings"
	"testing"
	"time"

	"clivpn/internal/storage"
)

func TestSyncDecisionMemoryIsIdempotentAcrossRestart(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "memory.db")
	now := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)

	st, err := storage.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	ep := storage.ServiceEndpointRecord{
		ServiceID: "svc-1", NodeID: "node-1", InboundID: 1, DNSZone: "example.com",
		RecordName: "edge.example.com", RecordType: "A", CurrentDestination: "192.0.2.10",
		ConfigRevision: "rev-1", Authorized: true, OwnershipVerified: true,
	}
	if err := st.UpsertServiceEndpoint(ep); err != nil {
		t.Fatal(err)
	}
	plan := storage.RecoveryPlanRecord{
		PlanID: "plan-1", IncidentID: "inc-1", ServiceID: "svc-1", RootCause: "endpoint_unavailable",
		ProposedAction: "failover_dns", PolicyEligible: true, RiskLevel: "low", Status: "approved",
		ApprovedBy: "admin:1", ApprovedAt: now.Add(-time.Hour), CreatedAt: now.Add(-2 * time.Hour),
		ExpiresAt: now.Add(time.Hour), AutomationMode: "approval",
		RejectionReason: "rejected by admin:sensitive-operator-name",
	}
	if err := st.UpsertRecoveryPlan(plan); err != nil {
		t.Fatal(err)
	}
	if err := st.InsertAutomationOperation(storage.AutomationOperationRecord{
		OperationID: "op-1", IncidentID: "inc-1", PlanID: "plan-1", ServiceID: "svc-1",
		Action: "failover_dns", Status: storage.AutoStateRecovered, DNSReadbackOK: true,
		ServiceHealthOK: true, ExpectedRevision: "rev-1", ObservedRevision: "rev-1",
		CreatedAt: now.Add(-30 * time.Minute), UpdatedAt: now.Add(-20 * time.Minute),
		CompletedAt: now.Add(-20 * time.Minute),
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := SyncDecisionMemory(st, "speed", now); err != nil {
		t.Fatal(err)
	}
	first, err := st.ListDecisionMemory(storage.DecisionMemoryFilter{Limit: 10})
	if err != nil || len(first) != 1 {
		t.Fatalf("expected one decision after first sync, got %+v err=%v", first, err)
	}
	firstCreated := first[0].CreatedAt
	if first[0].ExecutionOutcome != storage.AutoStateRecovered || first[0].EvidenceQuality != storage.DecisionEvidenceVerified {
		t.Fatalf("unexpected projected decision: %+v", first[0])
	}
	// Rejection text may contain an operator identity and must never be persisted.
	if strings.Contains(first[0].ValidationJSON, "sensitive-operator-name") {
		t.Fatalf("decision memory leaked operator identity: %s", first[0].ValidationJSON)
	}
	if !strings.Contains(first[0].ValidationJSON, `"rejection_recorded":true`) {
		t.Fatalf("the fact of a rejection must still be remembered: %s", first[0].ValidationJSON)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}

	// Reopen (database restart) and sync again: no duplicates, creation time preserved.
	st2, err := storage.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer st2.Close()
	if _, err := SyncDecisionMemory(st2, "speed", now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	second, err := st2.ListDecisionMemory(storage.DecisionMemoryFilter{Limit: 10})
	if err != nil || len(second) != 1 {
		t.Fatalf("restart must not duplicate decisions, got %+v err=%v", second, err)
	}
	if !second[0].CreatedAt.Equal(firstCreated) {
		t.Fatalf("creation time must be preserved across syncs: %v vs %v", second[0].CreatedAt, firstCreated)
	}

	// Filters are honored.
	if got, _ := st2.ListDecisionMemory(storage.DecisionMemoryFilter{ISPFamily: "none", Limit: 10}); len(got) != 0 {
		t.Fatalf("unexpected ISP filter result: %+v", got)
	}
	if got, _ := st2.ListDecisionMemory(storage.DecisionMemoryFilter{Objective: "speed", Limit: 10}); len(got) != 1 {
		t.Fatalf("expected objective filter match: %+v", got)
	}
}
