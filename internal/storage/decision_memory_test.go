package storage

import (
	"path/filepath"
	"testing"
	"time"
)

func TestDecisionMemoryPersistsAcrossRestartAndUpsertIsIdempotent(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "decision.db")
	at := time.Date(2026, 12, 8, 10, 0, 0, 0, time.UTC)

	st, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	rec := DecisionMemoryRecord{
		DecisionID:       "dec-1",
		Source:           DecisionSourceAutomationPlan,
		ResourceKind:     "service_endpoint",
		ResourceKey:      "node-1|1",
		ConfigRevision:   "rev-1",
		MeasurementScope: "service_endpoint",
		ISPFamily:        "MCI",
		Objective:        "speed",
		BaselineJSON:     `{"incident_category":"endpoint_unavailable"}`,
		ProposedChange:   "failover_dns",
		ValidationJSON:   `{"policy_eligible":true}`,
		OperatorDecision: DecisionOperatorPending,
		DecidedAt:        at,
		CreatedAt:        at,
		UpdatedAt:        at,
	}
	if err := st.UpsertDecisionMemory(rec); err != nil {
		t.Fatal(err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}

	// Reopen: the decision survives a database restart.
	st2, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer st2.Close()
	got, err := st2.GetDecisionMemory("dec-1")
	if err != nil || got.DecisionID != "dec-1" || !got.CreatedAt.Equal(at) {
		t.Fatalf("decision did not survive restart: %+v err=%v", got, err)
	}

	// Upsert with new outcome information: one row, original creation time preserved.
	rec.ExecutionOutcome = "recovered"
	rec.UpdatedAt = at.Add(time.Hour)
	if err := st2.UpsertDecisionMemory(rec); err != nil {
		t.Fatal(err)
	}
	list, err := st2.ListDecisionMemory(DecisionMemoryFilter{Limit: 10})
	if err != nil || len(list) != 1 {
		t.Fatalf("upsert must not duplicate: %+v err=%v", list, err)
	}
	if list[0].ExecutionOutcome != "recovered" || !list[0].CreatedAt.Equal(at) {
		t.Fatalf("unexpected upsert result: %+v", list[0])
	}
	if got, _ := st2.ListDecisionMemory(DecisionMemoryFilter{ISPFamily: "Irancell", Limit: 10}); len(got) != 0 {
		t.Fatalf("ISP filter must exclude non-matching rows: %+v", got)
	}
	if got, _ := st2.ListDecisionMemory(DecisionMemoryFilter{ISPFamily: "MCI", Objective: "speed", Limit: 10}); len(got) != 1 {
		t.Fatalf("cohort filter must match: %+v", got)
	}

	// Pruning keeps the newest records.
	for i := 0; i < 5; i++ {
		if err := st2.UpsertDecisionMemory(DecisionMemoryRecord{
			DecisionID: "dec-" + string(rune('a'+i)), DecidedAt: at.Add(time.Duration(i+1) * time.Hour), CreatedAt: at,
		}); err != nil {
			t.Fatal(err)
		}
	}
	if err := st2.PruneDecisionMemory(3); err != nil {
		t.Fatal(err)
	}
	if list, _ := st2.ListDecisionMemory(DecisionMemoryFilter{Limit: 20}); len(list) != 3 {
		t.Fatalf("expected 3 retained decisions, got %d", len(list))
	}
}
