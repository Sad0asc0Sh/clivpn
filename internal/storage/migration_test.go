package storage

import (
	"database/sql"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// v130Schema is the remediation_log shape shipped before Milestone 1: no
// operation identity, no integrity fields and no transition ledger.
const v130Schema = `
CREATE TABLE settings (key TEXT PRIMARY KEY, value TEXT);
CREATE TABLE isp_rankings (
	asn INTEGER, province TEXT, node_id TEXT, inbound_id INTEGER,
	score REAL, success_rate REAL, p50_rtt REAL, early_drop_rate REAL,
	updated_at INTEGER, expires_at INTEGER,
	PRIMARY KEY (asn, province, node_id, inbound_id)
);
CREATE TABLE probe_events (
	ts INTEGER, node_id TEXT, inbound_id INTEGER, kind TEXT, score INTEGER
);
CREATE TABLE alerts_log (
	id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER, kind TEXT,
	node_id TEXT, inbound_id INTEGER, asn INTEGER, province TEXT,
	message TEXT, alternatives TEXT
);
CREATE TABLE remediation_log (
	id INTEGER PRIMARY KEY AUTOINCREMENT, created_at INTEGER,
	node_id TEXT, inbound_id INTEGER, action TEXT,
	before_json TEXT, after_json TEXT, status TEXT, applied_by TEXT
);
`

// seedV130Database writes a pre-Milestone-1 database with historical data.
func seedV130Database(t *testing.T, path string) {
	t.Helper()
	raw, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	if _, err := raw.Exec(v130Schema); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 11, 1, 9, 0, 0, 0, time.UTC)
	if _, err := raw.Exec(`INSERT INTO settings (key,value) VALUES ('language','fa'),('retention_days','30')`); err != nil {
		t.Fatal(err)
	}
	if _, err := raw.Exec(`INSERT INTO isp_rankings VALUES (197207,'Tehran','master',1,88.5,0.97,42.0,0.01,?,?)`,
		now.Unix(), now.Add(6*time.Hour).Unix()); err != nil {
		t.Fatal(err)
	}
	if _, err := raw.Exec(`INSERT INTO probe_events VALUES (?,'master',1,'replay',60)`, now.Unix()); err != nil {
		t.Fatal(err)
	}
	if _, err := raw.Exec(`INSERT INTO alerts_log (ts,kind,node_id,inbound_id,asn,province,message,alternatives)
		VALUES (?,'ROUTE_DISRUPTED','master',1,197207,'Tehran','disrupted','')`, now.Unix()); err != nil {
		t.Fatal(err)
	}
	// Two historical remediation rows with partial plaintext snapshots.
	if _, err := raw.Exec(`INSERT INTO remediation_log (created_at,node_id,inbound_id,action,before_json,after_json,status,applied_by)
		VALUES (?,'master',1,'ROTATE_PORT','{"id":1,"port":443}','{"id":1,"port":8443}','applied','operator-1')`,
		now.Unix()); err != nil {
		t.Fatal(err)
	}
	if _, err := raw.Exec(`INSERT INTO remediation_log (created_at,node_id,inbound_id,action,before_json,after_json,status,applied_by)
		VALUES (?,'master',2,'DISABLE_DEGRADED_INBOUND','{"id":2,"enable":true}','{"id":2,"enable":false}','rolled_back','operator-2')`,
		now.Add(time.Hour).Unix()); err != nil {
		t.Fatal(err)
	}
}

func TestFreshDatabaseHasTheRemediationSafetySchema(t *testing.T) {
	s := openTest(t)

	columns, err := tableColumns(t, s, "remediation_log")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"operation_id", "before_sha256", "after_sha256", "before_revision",
		"observed_revision", "restored_revision", "snapshot_schema_version",
		"snapshot_key_id", "verified_at", "rollback_verified_at", "updated_at",
		"error_code", "error_detail", "attempt_count",
	} {
		if !columns[want] {
			t.Errorf("remediation_log is missing the %q column", want)
		}
	}
	for _, table := range []string{"inbound_locks", "remediation_transitions"} {
		cols, err := tableColumns(t, s, table)
		if err != nil {
			t.Fatal(err)
		}
		if len(cols) == 0 {
			t.Errorf("table %q was not created", table)
		}
	}
	for _, index := range []string{
		"idx_remediation_operation_id", "idx_remediation_inbound", "idx_transitions_operation",
	} {
		if !indexExists(t, s, index) {
			t.Errorf("index %q was not created", index)
		}
	}
}

func TestV130UpgradePreservesHistoricalData(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "v130.db")
	seedV130Database(t, dbPath)

	s, err := Open(dbPath)
	if err != nil {
		t.Fatalf("upgrade from the previous schema failed: %v", err)
	}
	defer s.Close()

	// Historical remediation history survives.
	history, err := s.RemediationHistory(10)
	if err != nil {
		t.Fatal(err)
	}
	if len(history) != 2 {
		t.Fatalf("remediation history = %d rows, want 2", len(history))
	}
	if history[0].AppliedBy != "operator-2" || history[0].Status != "rolled_back" {
		t.Fatalf("newest historical row = %+v", history[0])
	}
	if history[1].Action != "ROTATE_PORT" || history[1].AppliedBy != "operator-1" {
		t.Fatalf("oldest historical row = %+v", history[1])
	}

	// Existing settings survive.
	if v, err := s.Setting("language"); err != nil || v != "fa" {
		t.Fatalf("language setting = %q, err=%v", v, err)
	}
	if v, err := s.Setting("retention_days"); err != nil || v != "30" {
		t.Fatalf("retention_days setting = %q, err=%v", v, err)
	}

	// Existing rankings survive.
	rankings, err := s.Rankings(197207, "Tehran", time.Date(2026, 11, 1, 10, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	if len(rankings) != 1 || rankings[0].Score != 88.5 {
		t.Fatalf("rankings = %+v", rankings)
	}

	// Existing telemetry and alerts survive.
	probes, err := s.ProbeSummaries(time.Date(2026, 11, 1, 8, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	if len(probes) != 1 || probes[0].Score != 60 || probes[0].Replays != 1 {
		t.Fatalf("probe summaries = %+v", probes)
	}
	alerts, err := s.Alerts(10)
	if err != nil {
		t.Fatal(err)
	}
	if len(alerts) != 1 || alerts[0].Kind != "ROUTE_DISRUPTED" {
		t.Fatalf("alerts = %+v", alerts)
	}
}

func TestLegacyRemediationRowsAreNeverRollbackEligible(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "v130.db")
	seedV130Database(t, dbPath)

	s, err := Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	ops, err := s.Operations(10)
	if err != nil {
		t.Fatal(err)
	}
	if len(ops) != 2 {
		t.Fatalf("operations = %d, want 2", len(ops))
	}
	for _, op := range ops {
		if op.RollbackEligible() {
			t.Fatalf("legacy row %d must never become eligible for automatic rollback", op.ID)
		}
		// No integrity hash may be manufactured for an incomplete snapshot.
		if op.BeforeSHA256 != "" || op.BeforeRevision != "" {
			t.Fatalf("legacy row %d gained integrity fields: %+v", op.ID, op)
		}
		if op.SnapshotSchemaVersion != 0 {
			t.Fatalf("legacy row %d snapshot_schema_version = %d, want 0", op.ID, op.SnapshotSchemaVersion)
		}
		if op.OperationID != "" {
			t.Fatalf("legacy row %d gained an operation id %q", op.ID, op.OperationID)
		}
	}
}

func TestRepeatedMigrationIsIdempotent(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "v130.db")
	seedV130Database(t, dbPath)

	for i := 0; i < 4; i++ {
		s, err := Open(dbPath)
		if err != nil {
			t.Fatalf("Open #%d failed: %v", i+1, err)
		}
		history, err := s.RemediationHistory(10)
		if err != nil {
			t.Fatalf("Open #%d history: %v", i+1, err)
		}
		if len(history) != 2 {
			t.Fatalf("Open #%d lost history: %+v", i+1, history)
		}
		s.Close()
	}

	s, err := Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	columns, err := tableColumns(t, s, "remediation_log")
	if err != nil {
		t.Fatal(err)
	}
	// A repeated ALTER TABLE would fail, so a clean reopen proves the columns
	// were added exactly once.
	if !columns["operation_id"] || !columns["attempt_count"] {
		t.Fatalf("columns after repeated migration = %+v", columns)
	}
}

func TestMigrationAllowsManyLegacyRowsWithoutOperationIDs(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "v130.db")
	seedV130Database(t, dbPath)

	s, err := Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	// The unique index is partial, so legacy rows with a NULL operation_id may
	// coexist in any number. They are written directly, exactly as a pre-1.4.0
	// release would have written them.
	for i := 0; i < 5; i++ {
		if _, err := s.db.Exec(`INSERT INTO remediation_log
			(created_at,node_id,inbound_id,action,before_json,after_json,status,applied_by)
			VALUES (?,'master',3,'ROTATE_PORT','{"id":3}','{"id":3,"port":8443}','applied','operator')`,
			time.Now().Unix()); err != nil {
			t.Fatalf("legacy-shaped insert %d: %v", i, err)
		}
	}
	ops, err := s.Operations(20)
	if err != nil {
		t.Fatal(err)
	}
	if len(ops) != 7 {
		t.Fatalf("operations = %d, want 7", len(ops))
	}
	for _, op := range ops {
		if op.RollbackEligible() {
			t.Fatalf("legacy row %d must never become eligible for automatic rollback", op.ID)
		}
	}
}

func TestUniqueOperationIDIsEnforced(t *testing.T) {
	s := openTest(t)
	now := time.Now()
	op := Operation{
		OperationID: "op-duplicate", CreatedAt: now, UpdatedAt: now,
		NodeID: "master", InboundID: 1, Action: "ROTATE_PORT", State: StatePrepared,
	}
	if _, err := s.InsertOperation(op); err != nil {
		t.Fatal(err)
	}
	if _, err := s.InsertOperation(op); err == nil {
		t.Fatal("a duplicate operation id must be rejected")
	}
}

func TestMigrationFailureIsReportedAndRecoverable(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "broken.db")
	raw, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	// A pre-existing database whose operation_id column already contains
	// duplicates cannot satisfy the unique index, so the migration must fail
	// loudly instead of silently dropping or rewriting rows.
	if _, err := raw.Exec(v130Schema); err != nil {
		t.Fatal(err)
	}
	if _, err := raw.Exec(`ALTER TABLE remediation_log ADD COLUMN operation_id TEXT`); err != nil {
		t.Fatal(err)
	}
	now := time.Now().Unix()
	for i := 0; i < 2; i++ {
		if _, err := raw.Exec(`INSERT INTO remediation_log (created_at,node_id,inbound_id,action,before_json,after_json,status,applied_by,operation_id)
			VALUES (?,'master',1,'ROTATE_PORT','{}','{}','applied','op','op-duplicate')`, now); err != nil {
			t.Fatal(err)
		}
	}
	raw.Close()

	if _, err := Open(dbPath); err == nil {
		t.Fatal("a migration that cannot create its unique index must be reported")
	} else if !strings.Contains(err.Error(), "migrate") {
		t.Fatalf("error = %v, want a migration failure", err)
	}

	// The pre-existing rows must be untouched, and the migration must succeed
	// once the conflict is resolved by an operator.
	raw, err = sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := raw.Exec(`UPDATE remediation_log SET operation_id='op-unique' WHERE id=2`); err != nil {
		t.Fatal(err)
	}
	raw.Close()

	s, err := Open(dbPath)
	if err != nil {
		t.Fatalf("migration must succeed after the conflict is resolved: %v", err)
	}
	defer s.Close()
	history, err := s.RemediationHistory(10)
	if err != nil {
		t.Fatal(err)
	}
	if len(history) != 2 {
		t.Fatalf("history = %d rows, want the 2 preserved rows", len(history))
	}
}

func TestReopenAfterMigrationPreservesSafetyRecords(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "reopen.db")
	s, err := Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	id, err := s.InsertOperation(Operation{
		OperationID: "op-reopen", CreatedAt: now, UpdatedAt: now,
		NodeID: "master", InboundID: 1, Action: "ROTATE_PORT", State: StatePrepared,
		BeforeJSON: `{"v":1}`, BeforeSHA256: "abc", BeforeRevision: "rev",
		SnapshotSchemaVersion: SnapshotSchemaVersion, SnapshotKeyID: "key-1",
		AttemptCount: 2,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.AppendTransition(Transition{
		OperationID: "op-reopen", From: "", To: StatePrepared, At: now, Reason: "", Detail: "",
	}); err != nil {
		t.Fatal(err)
	}
	held, err := s.AcquireLock(Lock{
		NodeID: "master", InboundID: 1, OwnerID: "owner", OperationID: "op-reopen",
		LeaseToken: "token", AcquiredAt: now, ExpiresAt: now.Add(5 * time.Minute), HeartbeatAt: now,
	}, now)
	if err != nil || !held {
		t.Fatalf("lock acquire: held=%v err=%v", held, err)
	}
	s.Close()

	reopened, err := Open(dbPath)
	if err != nil {
		t.Fatalf("reopen after migration: %v", err)
	}
	defer reopened.Close()

	op, err := reopened.OperationByID("op-reopen")
	if err != nil {
		t.Fatal(err)
	}
	if op.ID != id || op.AttemptCount != 2 || op.SnapshotKeyID != "key-1" {
		t.Fatalf("operation did not survive the reopen: %+v", op)
	}
	if !op.RollbackEligible() {
		t.Fatal("a complete snapshot record must remain rollback-eligible after a reopen")
	}
	transitions, err := reopened.Transitions("op-reopen")
	if err != nil {
		t.Fatal(err)
	}
	if len(transitions) != 1 || transitions[0].To != StatePrepared {
		t.Fatalf("transition ledger did not survive the reopen: %+v", transitions)
	}
	lock, ok, err := reopened.LockByInbound("master", 1)
	if err != nil || !ok {
		t.Fatalf("lease did not survive the reopen: ok=%v err=%v", ok, err)
	}
	if lock.LeaseToken != "token" || lock.OperationID != "op-reopen" {
		t.Fatalf("lease = %+v", lock)
	}
}

func TestFreshDatabaseHasMilestone2BenchmarkSchema(t *testing.T) {
	s := openTest(t)
	tables := []string{
		"benchmark_agents",
		"benchmark_endpoints",
		"benchmark_jobs",
		"benchmark_attempts",
		"benchmark_results",
		"benchmark_aggregates",
		"experiment_definitions",
		"experiment_evaluations",
		"benchmark_seen_nonces",
	}
	forbiddenCols := map[string]bool{
		"before_json":    true,
		"after_json":     true,
		"settings":       true,
		"streamSettings": true,
		"clients":        true,
	}
	for _, tbl := range tables {
		cols, err := tableColumns(t, s, tbl)
		if err != nil {
			t.Fatal(err)
		}
		if len(cols) == 0 {
			t.Fatalf("benchmark table %q was not created", tbl)
		}
		for col := range cols {
			if forbiddenCols[col] {
				t.Fatalf("benchmark table %q must not store snapshot/credential column %q", tbl, col)
			}
		}
	}
	for _, idx := range []string{
		"idx_bench_agents_token_hash",
		"idx_bench_jobs_dedupe",
		"idx_bench_results_isp_time",
		"idx_bench_attempts_job",
		"idx_bench_agg_isp_exp",
		"idx_exp_eval_exp_time",
		"idx_bench_nonces_exp",
	} {
		if !indexExists(t, s, idx) {
			t.Errorf("benchmark index %q was not created", idx)
		}
	}
}

func TestV140UpgradeToV150PreservesSafetyAndTelemetry(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "v140.db")
	// Start from v1.3.0 seeded DB, migrate via current Open (or simulate v1.4.0 state
	// by dropping the Milestone 2 & 3 tables first), then reopen repeatedly.
	seedV130Database(t, dbPath)
	s, err := Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 4, 10, 0, 0, 0, time.UTC)
	if _, err := s.InsertOperation(Operation{
		OperationID: "op-v140", CreatedAt: now, UpdatedAt: now,
		NodeID: "master", InboundID: 1, Action: "ROTATE_PORT", State: StateApplied,
		BeforeJSON: "enc", BeforeSHA256: "sha", BeforeRevision: "rev",
		SnapshotSchemaVersion: SnapshotSchemaVersion, SnapshotKeyID: "k1",
	}); err != nil {
		t.Fatal(err)
	}
	// Simulate an existing v1.4.0 database that did not yet have Milestone 2 or Milestone 3 tables.
	for _, tbl := range []string{
		"laboratory_validation_results", "laboratory_runs",
		"laboratory_profile_revisions", "laboratory_profiles",
		"capability_registry_revisions", "capability_observations",
		"capability_definitions", "core_inventory",
		"benchmark_seen_nonces", "experiment_evaluations", "experiment_definitions",
		"benchmark_aggregates", "benchmark_attempts", "benchmark_results",
		"benchmark_jobs", "benchmark_endpoints", "benchmark_agents",
	} {
		if _, err := s.db.Exec("DROP TABLE IF EXISTS " + tbl); err != nil {
			t.Fatal(err)
		}
	}
	s.Close()

	for i := 0; i < 3; i++ {
		reopened, err := Open(dbPath)
		if err != nil {
			t.Fatalf("v1.4.0 -> v1.6.0 open #%d failed: %v", i+1, err)
		}
		op, err := reopened.OperationByID("op-v140")
		if err != nil || op.State != StateApplied {
			t.Fatalf("v1.4.0 operation lost on open #%d: %+v err=%v", i+1, op, err)
		}
		if v, err := reopened.Setting("language"); err != nil || v != "fa" {
			t.Fatalf("setting lost on open #%d: %q err=%v", i+1, v, err)
		}
		cols, err := tableColumns(t, reopened, "benchmark_results")
		if err != nil || len(cols) == 0 {
			t.Fatalf("benchmark_results missing on open #%d: err=%v", i+1, err)
		}
		expCols, err := tableColumns(t, reopened, "experiment_definitions")
		if err != nil || !expCols["allow_lab_evidence"] {
			t.Fatalf("experiment_definitions.allow_lab_evidence missing on open #%d", i+1)
		}
		for _, m3tbl := range []string{
			"core_inventory", "capability_definitions", "capability_observations",
			"capability_registry_revisions", "laboratory_profiles", "laboratory_profile_revisions",
			"laboratory_runs", "laboratory_validation_results",
		} {
			m3cols, err := tableColumns(t, reopened, m3tbl)
			if err != nil || len(m3cols) == 0 {
				t.Fatalf("milestone3 table %s missing on open #%d", m3tbl, i+1)
			}
		}
		reopened.Close()
	}
}

func TestV150UpgradeToV160PreservesBenchmarkResultsWithUnverifiedDefault(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "v150.db")
	s, err := Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 4, 10, 0, 0, 0, time.UTC)
	if err := s.UpsertBenchmarkEndpoint(BenchmarkEndpoint{
		EndpointID: "ep-legacy", BaseURL: "https://ep.example.test", Purpose: "both",
		Enabled: true, MaxConcurrency: 2, MaxDownloadMB: 16, MaxUploadMB: 16, DailyBudgetMB: 256,
		CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.UpsertBenchmarkAgent(BenchmarkAgent{
		AgentID: "ag-legacy", Name: "legacy", TokenHash: "hash-legacy", EnrollmentStatus: "enrolled",
		ExpectedISP: "TCI", ExpectedASN: 58224, CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.CreateBenchmarkJob(BenchmarkJob{
		JobID: "job-legacy", AgentID: "ag-legacy", EndpointID: "ep-legacy",
		NodeID: "master", InboundID: 1, ConfigRevision: "rev-1", Protocol: "vless",
		Transport: "tcp", Security: "reality", JobKind: "download",
		WorkloadID: "wl-1", WorkloadVersion: "bench-workload/v1",
		ParamsJSON: "{}", State: "completed", CreatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.InsertBenchmarkResult(BenchmarkResultRecord{
		ResultID: "res-legacy-v150", JobID: "job-legacy", AgentID: "ag-legacy", EndpointID: "ep-legacy",
		SchemaVersion: 1, EvidenceSource: "active_benchmark",
		NodeID: "master", InboundID: 1, ConfigRevision: "rev-1", Protocol: "vless",
		Transport: "tcp", Security: "reality", WorkloadID: "wl-1", WorkloadVersion: "bench-workload/v1",
		ISPFamily: "TCI", ASN: 58224, AccessType: "fixed_broadband",
		MeasuredAt: now, WindowStart: now, WindowEnd: now.Add(time.Minute), ReceivedAt: now,
		Parallelism: 1, Attempts: 10, Successes: 10, Completed: 10,
		ValidationStatus: "valid", PayloadSHA256: "sha-legacy",
	}, nil); err != nil {
		t.Fatal(err)
	}
	// Drop Milestone 3 tables to simulate a v1.5.0 schema upgrade
	for _, tbl := range []string{
		"laboratory_validation_results", "laboratory_runs",
		"laboratory_profile_revisions", "laboratory_profiles",
		"capability_registry_revisions", "capability_observations",
		"capability_definitions", "core_inventory",
	} {
		if _, err := s.db.Exec("DROP TABLE IF EXISTS " + tbl); err != nil {
			t.Fatal(err)
		}
	}
	// Ensure legacy row retains empty/unverified path classification prior to migration upgrade.
	if _, err := s.db.Exec(`UPDATE benchmark_results SET path_classification='path_unverified' WHERE result_id='res-legacy-v150'`); err != nil {
		t.Fatal(err)
	}
	s.Close()

	reopened, err := Open(dbPath)
	if err != nil {
		t.Fatalf("v1.5.0 -> v1.6.0 reopen failed: %v", err)
	}
	defer reopened.Close()

	rows, err := reopened.QueryBenchmarkResults(BenchmarkResultFilter{IncludeInvalidated: true, Limit: 10})
	if err != nil || len(rows) != 1 {
		t.Fatalf("legacy v1.5.0 benchmark result missing: %+v err=%v", rows, err)
	}
	if rows[0].PathClassification != "path_unverified" {
		t.Fatalf("expected legacy path_unverified preserved, got %q", rows[0].PathClassification)
	}
	if runs, err := reopened.ListLabRuns("", 10); err != nil || len(runs) != 0 {
		t.Fatalf("expected clean empty laboratory_runs after upgrade, got %+v err=%v", runs, err)
	}
}

func tableColumns(t *testing.T, s *Store, table string) (map[string]bool, error) {
	t.Helper()
	rows, err := s.db.Query("PRAGMA table_info(" + table + ")")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]bool{}
	for rows.Next() {
		var cid int
		var name, colType string
		var notNull, pk int
		var dflt sql.NullString
		if err := rows.Scan(&cid, &name, &colType, &notNull, &dflt, &pk); err != nil {
			return nil, err
		}
		out[name] = true
	}
	return out, rows.Err()
}

func indexExists(t *testing.T, s *Store, name string) bool {
	t.Helper()
	var found string
	err := s.db.QueryRow(`SELECT name FROM sqlite_master WHERE type='index' AND name=?`, name).Scan(&found)
	return err == nil && found == name
}

func TestV160UpgradeToV170PreservesExistingDataAndAddsMilestone4Tables(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "v160.db")
	s, err := Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	if err := s.SaveLabRun(LabRunRecord{
		LabRunID: "m3-run-1", ProfileID: "prof-legacy", ProfileRevision: 1, ConfigDigest: "dig-1",
		Status: "PASSED", ExecutionKind: "real_core_runtime", CoreFamily: "xray-core",
		RealRuntimeValidated: true, CleanupVerified: true, StartedAt: now, CompletedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	// Simulate pre-v1.7.0 (v1.6.0) state by dropping Milestone 4 tables cleanly.
	for _, tbl := range []string{
		"lab_resource_usage", "lab_mtu_assessments", "lab_knowledge_records",
		"lab_probe_metrics", "lab_stage_results", "lab_research_jobs", "lab_runtime_artifacts",
	} {
		if _, err := s.db.Exec("DROP TABLE IF EXISTS " + tbl); err != nil {
			t.Fatal(err)
		}
	}
	s.Close()

	reopened, err := Open(dbPath)
	if err != nil {
		t.Fatalf("v1.6.0 -> v1.7.0 migration reopen failed: %v", err)
	}
	defer reopened.Close()

	// All 7 M4 tables and upgraded laboratory_runs columns must exist cleanly.
	for _, tbl := range []string{
		"lab_runtime_artifacts", "lab_research_jobs", "lab_stage_results",
		"lab_probe_metrics", "lab_knowledge_records", "lab_mtu_assessments", "lab_resource_usage",
	} {
		cols, cerr := tableColumns(t, reopened, tbl)
		if cerr != nil || len(cols) == 0 {
			t.Fatalf("missing Milestone 4 table %s after migration: cols=%v err=%v", tbl, cols, cerr)
		}
	}
	lrCols, _ := tableColumns(t, reopened, "laboratory_runs")
	for _, c := range []string{"isolation_backend", "renderer_version", "server_config_sha256", "client_config_sha256", "failure_category", "probe_json"} {
		if !lrCols[c] {
			t.Fatalf("laboratory_runs missing upgraded M4 column %q", c)
		}
	}
	epCols, _ := tableColumns(t, reopened, "benchmark_endpoints")
	if !epCols["authoritative_instance_id"] {
		t.Fatalf("benchmark_endpoints missing upgraded M4 column authoritative_instance_id")
	}

	gotRun, err := reopened.GetLabRun("m3-run-1")
	if err != nil || gotRun.LabRunID != "m3-run-1" {
		t.Fatalf("pre-upgrade laboratory_runs row lost across migration: %+v err=%v", gotRun, err)
	}
}

func TestV170UpgradeToV180PreservesExistingDataAndAddsMilestone5Tables(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "v170.db")
	s, err := Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)
	if err := s.UpsertLabRuntimeArtifact(LabRuntimeArtifactRecord{
		ArtifactID: "art-v170", CoreFamily: "xray-core", Version: "26.11.9", Platform: "linux", Arch: "amd64",
		SourceType: "approved_upstream", SHA256: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		ExpectedSHA256: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", Verified: true,
		VerifiedAt: now, ExpiresAt: now.Add(24 * time.Hour),
	}); err != nil {
		t.Fatal(err)
	}
	// Simulate pre-v1.8.0 (v1.7.0) by dropping Milestone 5 tables cleanly.
	for _, tbl := range []string{
		"orchestration_seen_nonces", "dns_record_locks", "automation_audit_events",
		"automation_outbox", "workflow_executions", "dns_snapshots",
		"automation_transitions", "automation_operations", "recovery_plans",
		"service_incidents", "managed_dns_records", "service_endpoints",
	} {
		if _, err := s.db.Exec("DROP TABLE IF EXISTS " + tbl); err != nil {
			t.Fatal(err)
		}
	}
	s.Close()

	reopened, err := Open(dbPath)
	if err != nil {
		t.Fatalf("v1.7.0 -> v1.8.0 migration reopen failed: %v", err)
	}
	defer reopened.Close()

	for _, tbl := range []string{
		"service_endpoints", "managed_dns_records", "service_incidents", "recovery_plans",
		"automation_operations", "automation_transitions", "dns_snapshots", "workflow_executions",
		"automation_outbox", "automation_audit_events", "dns_record_locks", "orchestration_seen_nonces",
	} {
		cols, cerr := tableColumns(t, reopened, tbl)
		if cerr != nil || len(cols) == 0 {
			t.Fatalf("missing Milestone 5 table %s after migration: cols=%v err=%v", tbl, cols, cerr)
		}
	}
	brCols, _ := tableColumns(t, reopened, "benchmark_results")
	if !brCols["trust_level"] || !brCols["measurement_class"] {
		t.Fatalf("benchmark_results missing M5 trust_level/measurement_class columns: %+v", brCols)
	}
	baCols, _ := tableColumns(t, reopened, "benchmark_aggregates")
	if !baCols["path_classification"] || !baCols["trust_level"] {
		t.Fatalf("benchmark_aggregates missing M5 path_classification/trust_level columns: %+v", baCols)
	}
	arts, err := reopened.ListLabRuntimeArtifacts(true)
	if err != nil || len(arts) != 1 || arts[0].ArtifactID != "art-v170" {
		t.Fatalf("pre-upgrade lab_runtime_artifacts row lost: %+v err=%v", arts, err)
	}
}

func TestUpgradeFromV180PreservesDataAndAddsMilestone6Schema(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "upgrade-v180.db")
	s, err := Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	if err := s.UpsertServiceEndpoint(ServiceEndpointRecord{
		ServiceID: "svc-v180", NodeID: "master", InboundID: 44, DNSZone: "example.com",
		RecordName: "edge.example.com", CurrentDestination: "203.0.113.10",
		OwnershipVerified: true, Authorized: true, UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	// Drop Milestone 6 tables to simulate a v1.8.0 database before reopening on v1.9.0.
	for _, tbl := range []string{"inbound_protections", "coordination_leases", "n8n_installed_workflows", "ai_request_log"} {
		if _, err := s.db.Exec("DROP TABLE IF EXISTS " + tbl); err != nil {
			t.Fatal(err)
		}
	}
	_ = s.Close()

	reopened, err := Open(dbPath)
	if err != nil {
		t.Fatalf("v1.8.0 -> v1.9.0 migration reopen failed: %v", err)
	}
	defer reopened.Close()

	for _, tbl := range []string{"inbound_protections", "coordination_leases", "n8n_installed_workflows", "ai_request_log"} {
		cols, cerr := tableColumns(t, reopened, tbl)
		if cerr != nil || len(cols) == 0 {
			t.Fatalf("missing Milestone 6 table %s after migration: cols=%v err=%v", tbl, cols, cerr)
		}
	}
	ep, err := reopened.GetServiceEndpoint("svc-v180")
	if err != nil || ep.RecordName != "edge.example.com" {
		t.Fatalf("pre-upgrade v1.8.0 service endpoint lost: %+v err=%v", ep, err)
	}
}
