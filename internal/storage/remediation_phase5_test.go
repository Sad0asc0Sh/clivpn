package storage

import (
	"database/sql"
	"path/filepath"
	"testing"
	"time"
)

func TestPhase5OperationMetadataPersistenceAndLegacyMigration(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "legacy_phase5.db")

	// Seed a legacy M1 schema (before Phase 5 columns) with one legacy unversioned row.
	raw, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	_, err = raw.Exec(`
		CREATE TABLE remediation_log (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			created_at INTEGER,
			node_id TEXT,
			inbound_id INTEGER,
			action TEXT,
			before_json TEXT,
			after_json TEXT,
			status TEXT,
			applied_by TEXT
		);
		INSERT INTO remediation_log (created_at,node_id,inbound_id,action,before_json,after_json,status,applied_by)
		VALUES (1700000000,'master',1,'ROTATE_PORT','{"port":443}','{"port":8443}','applied','legacy');
	`)
	if err != nil {
		raw.Close()
		t.Fatal(err)
	}
	raw.Close()

	// Re-open through storage.Open: migration must add Phase 5 columns idempotently
	// without making legacy rows rollback-eligible.
	s, err := Open(dbPath)
	if err != nil {
		t.Fatalf("Open migrated db: %v", err)
	}
	legacy, err := s.OperationByLogID(1)
	if err != nil {
		t.Fatalf("OperationByLogID legacy: %v", err)
	}
	if legacy.RollbackEligible() {
		t.Fatal("legacy row must remain RollbackEligible() == false")
	}
	if legacy.LifecycleStage != "" || legacy.AuthorizationRef != "" {
		t.Fatalf("legacy row unexpected Phase 5 defaults: %+v", legacy)
	}

	// Insert and transition a full Phase 5 operation record.
	now := time.Unix(1700001000, 0).UTC()
	op := Operation{
		OperationID:           "op-phase5-1",
		CreatedAt:             now,
		UpdatedAt:             now,
		NodeID:                "master",
		InboundID:             2,
		Action:                "ROTATE_PORT",
		Actor:                 "admin:1",
		State:                 "",
		BeforeJSON:            "enc:before",
		AfterJSON:             "enc:after",
		BeforeSHA256:          "abc123",
		AfterSHA256:           "def456",
		BeforeRevision:        "rev-1",
		SnapshotSchemaVersion: SnapshotSchemaVersion,
		SnapshotKeyID:         "key-1",
		ExpiresAt:             now.Add(15 * time.Minute),
		LifecycleStage:        "validated",
		ImpactJSON:            `{"node_id":"master","inbound_id":2}`,
		PortPlanJSON:          `{"current_listener_port":443,"target_listener_port":2087}`,
		AuthorizationRef:      "auth:ticket-7",
		LabRunID:              "lab-run-42",
		ServiceHealthStatus:   "pending",
	}
	id, err := s.InsertOperation(op)
	if err != nil {
		t.Fatalf("InsertOperation: %v", err)
	}
	op.ID = id

	// Advance stage-only transition validated -> lab_tested -> authorized -> applying -> committed.
	tr1 := Transition{
		OperationID: op.OperationID, From: "", To: StatePrepared,
		FromStage: "observed", ToStage: "validated", At: now, Reason: "preflight",
	}
	op.State = StatePrepared
	if err := s.TransitionOperation(op, "", tr1); err != nil {
		t.Fatalf("TransitionOperation prepared: %v", err)
	}

	op.State = StateApplied
	op.LifecycleStage = "committed"
	op.ServiceHealthStatus = "healthy"
	op.ServiceHealthVerifiedAt = now.Add(2 * time.Minute)
	op.ObservedRevision = "rev-2"
	tr2 := Transition{
		OperationID: op.OperationID, From: StatePrepared, To: StateApplied,
		FromStage: "validated", ToStage: "committed", At: now.Add(2 * time.Minute), Reason: "verified",
	}
	if err := s.TransitionOperation(op, StatePrepared, tr2); err != nil {
		t.Fatalf("TransitionOperation applied: %v", err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}

	// Re-open database and verify complete Phase 5 state survived restart cleanly.
	s2, err := Open(dbPath)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer s2.Close()

	got, err := s2.OperationByID("op-phase5-1")
	if err != nil {
		t.Fatalf("OperationByID: %v", err)
	}
	if got.LifecycleStage != "committed" || got.AuthorizationRef != "auth:ticket-7" ||
		got.LabRunID != "lab-run-42" || got.ServiceHealthStatus != "healthy" ||
		got.ServiceHealthVerifiedAt.IsZero() || got.PortPlanJSON == "" || got.ImpactJSON == "" {
		t.Fatalf("reloaded Phase 5 fields incomplete: %+v", got)
	}
	trs, err := s2.Transitions("op-phase5-1")
	if err != nil || len(trs) != 2 {
		t.Fatalf("Transitions = %+v, err=%v", trs, err)
	}
	if trs[0].FromStage != "observed" || trs[0].ToStage != "validated" ||
		trs[1].FromStage != "validated" || trs[1].ToStage != "committed" {
		t.Fatalf("stage transitions mismatch: %+v", trs)
	}
}
