package automation

import (
	"context"
	"testing"
	"time"

	"clivpn/internal/storage"
)

func TestPhase11_6_DecisionMemorySeparatesProposedFromVerified(t *testing.T) {
	st, _, _, orch, _, ep, now := setupOrchestratorFixture(t, ModeControlledAuto)
	res, err := orch.EvaluateObservations(context.Background(), ep, downObservations(*now), nil)
	if err != nil || res.Plan == nil {
		t.Fatalf("fixture evaluation failed: %+v err=%v", res, err)
	}
	_, op, err := orch.ApprovePlan(context.Background(), res.Plan.PlanID, "admin:42", true)
	if err != nil || op == nil || op.OperationID == "" {
		t.Fatalf("approved execution failed: op=%+v err=%v", op, err)
	}
	rec, err := st.GetDecisionMemory("operation:" + op.OperationID)
	if err != nil {
		t.Fatal(err)
	}
	if rec.IncidentID != res.Incident.IncidentID || rec.AuthorizationRef != "admin:42" {
		t.Fatalf("decision must record incident and authorization provenance: %+v", rec)
	}
	if rec.ImprovementState != storage.DecisionImprovementProposed || rec.OutcomeVerified {
		t.Fatalf("a completed DNS change is not a verified performance improvement: %+v", rec)
	}
	if rec.BaselineJSON == "" || rec.ValidationJSON == "" || rec.PostChangeJSON == "" {
		t.Fatalf("decision must record pre-change evidence, validation, and execution result: %+v", rec)
	}

	// An independent measurement attaches the verified outcome.
	if err := RecordVerifiedOutcome(st, op.OperationID, "success_rate +12pp", true, `{"source":"active_benchmark","windows":4}`, now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	rec2, err := st.GetDecisionMemory("operation:" + op.OperationID)
	if err != nil {
		t.Fatal(err)
	}
	if !rec2.OutcomeVerified || rec2.ImprovementState != storage.DecisionImprovementVerified {
		t.Fatalf("verified outcome not recorded: %+v", rec2)
	}
}

func TestPhase11_6_RejectedActionIsNotRepeatedWithoutNewEvidence(t *testing.T) {
	st, _, _, orch, _, ep, now := setupOrchestratorFixture(t, ModeShadow)
	res, err := orch.EvaluateObservations(context.Background(), ep, downObservations(*now), nil)
	if err != nil || res.Plan == nil {
		t.Fatalf("fixture evaluation failed: %+v err=%v", res, err)
	}
	action := res.Plan.ProposedAction
	if _, err := orch.RejectPlan(res.Plan.PlanID, "admin:7", "operator declined"); err != nil {
		t.Fatal(err)
	}
	recs, err := st.ListDecisionMemory(storage.DecisionMemoryFilter{ResourceKey: ep.ServiceID, Limit: 20})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := SuppressingDecision(recs, action, res.Incident.FirstDetectedAt); !ok {
		t.Fatalf("rejected action must be suppressed within the same evidence window: %+v", recs)
	}
	// New evidence after the rejection lifts the suppression.
	if _, ok := SuppressingDecision(recs, action, now.Add(time.Hour)); ok {
		t.Fatalf("new evidence must allow re-evaluation: %+v", recs)
	}
	// A different action is never suppressed.
	if _, ok := SuppressingDecision(recs, ActionRestoreDNS, res.Incident.FirstDetectedAt); ok {
		t.Fatal("unrelated action must not be suppressed")
	}
}
