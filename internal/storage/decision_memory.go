package storage

import (
	"database/sql"
	"errors"
	"strings"
	"time"
)

// Decision memory sources and normalized decision fields.
const (
	DecisionSourceAutomationPlan = "automation_plan"
	DecisionSourceRemediation    = "remediation_operation"

	DecisionOperatorApproved = "approved"
	DecisionOperatorRejected = "rejected"
	DecisionOperatorPending  = "pending"
	DecisionOperatorSystem   = "system"

	DecisionEvidenceVerified   = "verified"
	DecisionEvidenceUnverified = "unverified"
	DecisionEvidenceStale      = "stale"
	DecisionEvidenceMissing    = "missing"

	// Improvement states separate what was proposed from what was measured.
	DecisionImprovementProposed    = "proposed"
	DecisionImprovementVerified    = "verified"
	DecisionImprovementRegressed   = "regressed"
	DecisionImprovementIneffective = "ineffective"
	DecisionImprovementRejected    = "rejected"
	DecisionImprovementRolledBack  = "rolled_back"
)

// DecisionMemoryRecord is one persisted operational decision with its baseline,
// proposed change, validation, execution outcome, post-change observations, reliability
// impact, rollback outcome, evidence quality, operator decision, and timestamp.
//
// It stores only aggregate/verification metadata: never secrets, credentials, client
// identifiers, raw record contents, or personal user information.
type DecisionMemoryRecord struct {
	DecisionID        string    `json:"decision_id"`
	Source            string    `json:"source"`
	ResourceKind      string    `json:"resource_kind"`
	ResourceKey       string    `json:"resource_key"`
	ConfigRevision    string    `json:"config_revision,omitempty"`
	MeasurementScope  string    `json:"measurement_scope,omitempty"`
	ISPFamily         string    `json:"isp_family,omitempty"`
	Objective         string    `json:"objective,omitempty"`
	BaselineJSON      string    `json:"baseline_json,omitempty"`
	ProposedChange    string    `json:"proposed_change,omitempty"`
	ValidationJSON    string    `json:"validation_json,omitempty"`
	ExecutionOutcome  string    `json:"execution_outcome,omitempty"`
	PostChangeJSON    string    `json:"post_change_json,omitempty"`
	ReliabilityImpact string    `json:"reliability_impact,omitempty"`
	RollbackOutcome   string    `json:"rollback_outcome,omitempty"`
	EvidenceQuality   string    `json:"evidence_quality,omitempty"`
	OperatorDecision  string    `json:"operator_decision,omitempty"`
	DecidedAt         time.Time `json:"decided_at,omitempty"`
	OperationID       string    `json:"operation_id,omitempty"`
	// Phase 11.6: explicit provenance and outcome separation. A proposed
	// improvement is never the same thing as an independently verified one.
	IncidentID       string    `json:"incident_id,omitempty"`
	DiagnosisID      string    `json:"diagnosis_id,omitempty"`
	AuthorizationRef string    `json:"authorization_ref,omitempty"`
	ImprovementState string    `json:"improvement_state,omitempty"`
	OutcomeVerified  bool      `json:"outcome_verified"`
	RollbackVerified bool      `json:"rollback_verified"`
	CreatedAt        time.Time `json:"created_at"`
	UpdatedAt        time.Time `json:"updated_at"`
}

// DecisionMemoryFilter narrows decision memory queries.
type DecisionMemoryFilter struct {
	Source           string
	ResourceKey      string
	ISPFamily        string
	Objective        string
	OperatorDecision string
	Since            time.Time
	Limit            int
}

func migrateDecisionMemory(db *sql.DB) error {
	stmts := []string{
		`CREATE TABLE IF NOT EXISTS decision_memory (
			decision_id TEXT PRIMARY KEY,
			source TEXT NOT NULL DEFAULT '',
			resource_kind TEXT NOT NULL DEFAULT '',
			resource_key TEXT NOT NULL DEFAULT '',
			config_revision TEXT NOT NULL DEFAULT '',
			measurement_scope TEXT NOT NULL DEFAULT '',
			isp_family TEXT NOT NULL DEFAULT '',
			objective TEXT NOT NULL DEFAULT '',
			baseline_json TEXT NOT NULL DEFAULT '{}',
			proposed_change TEXT NOT NULL DEFAULT '',
			validation_json TEXT NOT NULL DEFAULT '{}',
			execution_outcome TEXT NOT NULL DEFAULT '',
			post_change_json TEXT NOT NULL DEFAULT '{}',
			reliability_impact TEXT NOT NULL DEFAULT '',
			rollback_outcome TEXT NOT NULL DEFAULT '',
			evidence_quality TEXT NOT NULL DEFAULT '',
			operator_decision TEXT NOT NULL DEFAULT '',
			decided_at INTEGER NOT NULL DEFAULT 0,
			operation_id TEXT NOT NULL DEFAULT '',
			created_at INTEGER NOT NULL DEFAULT 0,
			updated_at INTEGER NOT NULL DEFAULT 0
		)`,
		`CREATE INDEX IF NOT EXISTS idx_decision_memory_resource ON decision_memory (resource_key, decided_at DESC)`,
		`CREATE INDEX IF NOT EXISTS idx_decision_memory_cohort ON decision_memory (isp_family, objective, decided_at DESC)`,
		`CREATE INDEX IF NOT EXISTS idx_decision_memory_operator ON decision_memory (operator_decision, decided_at DESC)`,
		`CREATE INDEX IF NOT EXISTS idx_decision_memory_operation ON decision_memory (operation_id)`,
	}
	for _, stmt := range stmts {
		if _, err := db.Exec(stmt); err != nil {
			return err
		}
	}
	return ensureColumns(db, "decision_memory", []colDef{
		{name: "incident_id", ddl: "TEXT NOT NULL DEFAULT ''"},
		{name: "diagnosis_id", ddl: "TEXT NOT NULL DEFAULT ''"},
		{name: "authorization_ref", ddl: "TEXT NOT NULL DEFAULT ''"},
		{name: "improvement_state", ddl: "TEXT NOT NULL DEFAULT ''"},
		{name: "outcome_verified", ddl: "INTEGER NOT NULL DEFAULT 0"},
		{name: "rollback_verified", ddl: "INTEGER NOT NULL DEFAULT 0"},
	})
}

// UpsertDecisionMemory inserts or refreshes one decision record by its stable ID. It is
// idempotent: a database restart or repeated sync never duplicates a decision and never
// resets its original creation time.
func (s *Store) UpsertDecisionMemory(r DecisionMemoryRecord) error {
	if strings.TrimSpace(r.DecisionID) == "" {
		return errors.New("decision ID is required")
	}
	now := time.Now().UTC()
	if r.CreatedAt.IsZero() {
		r.CreatedAt = now
	}
	if r.UpdatedAt.IsZero() {
		r.UpdatedAt = now
	}
	_, err := s.db.Exec(`INSERT INTO decision_memory (
		decision_id,source,resource_kind,resource_key,config_revision,measurement_scope,isp_family,objective,
		baseline_json,proposed_change,validation_json,execution_outcome,post_change_json,reliability_impact,
		rollback_outcome,evidence_quality,operator_decision,decided_at,operation_id,
		incident_id,diagnosis_id,authorization_ref,improvement_state,outcome_verified,rollback_verified,
		created_at,updated_at
	) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
	ON CONFLICT(decision_id) DO UPDATE SET
		source=excluded.source,
		resource_kind=excluded.resource_kind,
		resource_key=excluded.resource_key,
		config_revision=excluded.config_revision,
		measurement_scope=excluded.measurement_scope,
		isp_family=excluded.isp_family,
		objective=excluded.objective,
		baseline_json=excluded.baseline_json,
		proposed_change=excluded.proposed_change,
		validation_json=excluded.validation_json,
		execution_outcome=excluded.execution_outcome,
		post_change_json=excluded.post_change_json,
		reliability_impact=excluded.reliability_impact,
		rollback_outcome=excluded.rollback_outcome,
		evidence_quality=excluded.evidence_quality,
		operator_decision=excluded.operator_decision,
		decided_at=excluded.decided_at,
		operation_id=excluded.operation_id,
		incident_id=excluded.incident_id,
		diagnosis_id=excluded.diagnosis_id,
		authorization_ref=excluded.authorization_ref,
		improvement_state=excluded.improvement_state,
		outcome_verified=excluded.outcome_verified,
		rollback_verified=excluded.rollback_verified,
		updated_at=excluded.updated_at`,
		r.DecisionID, r.Source, r.ResourceKind, r.ResourceKey, r.ConfigRevision, r.MeasurementScope,
		r.ISPFamily, r.Objective, r.BaselineJSON, r.ProposedChange, r.ValidationJSON,
		r.ExecutionOutcome, r.PostChangeJSON, r.ReliabilityImpact, r.RollbackOutcome,
		r.EvidenceQuality, r.OperatorDecision, unixOrZero(r.DecidedAt), r.OperationID,
		r.IncidentID, r.DiagnosisID, r.AuthorizationRef, r.ImprovementState, boolInt(r.OutcomeVerified), boolInt(r.RollbackVerified),
		unixOrZero(r.CreatedAt), unixOrZero(r.UpdatedAt))
	return err
}

const decisionMemoryColumns = `decision_id,source,resource_kind,resource_key,config_revision,measurement_scope,
	isp_family,objective,baseline_json,proposed_change,validation_json,execution_outcome,post_change_json,
	reliability_impact,rollback_outcome,evidence_quality,operator_decision,decided_at,operation_id,
	incident_id,diagnosis_id,authorization_ref,improvement_state,outcome_verified,rollback_verified,
	created_at,updated_at`

func scanDecisionMemory(scan func(dest ...any) error) (DecisionMemoryRecord, error) {
	var r DecisionMemoryRecord
	var decidedAt, createdAt, updatedAt int64
	var outcomeVerified, rollbackVerified int
	err := scan(&r.DecisionID, &r.Source, &r.ResourceKind, &r.ResourceKey, &r.ConfigRevision,
		&r.MeasurementScope, &r.ISPFamily, &r.Objective, &r.BaselineJSON, &r.ProposedChange,
		&r.ValidationJSON, &r.ExecutionOutcome, &r.PostChangeJSON, &r.ReliabilityImpact,
		&r.RollbackOutcome, &r.EvidenceQuality, &r.OperatorDecision, &decidedAt, &r.OperationID,
		&r.IncidentID, &r.DiagnosisID, &r.AuthorizationRef, &r.ImprovementState, &outcomeVerified, &rollbackVerified,
		&createdAt, &updatedAt)
	if err != nil {
		return r, err
	}
	r.OutcomeVerified = outcomeVerified == 1
	r.RollbackVerified = rollbackVerified == 1
	r.DecidedAt = timeFromUnix(decidedAt)
	r.CreatedAt = timeFromUnix(createdAt)
	r.UpdatedAt = timeFromUnix(updatedAt)
	return r, nil
}

// GetDecisionMemory reads one decision by ID.
func (s *Store) GetDecisionMemory(decisionID string) (DecisionMemoryRecord, error) {
	row := s.db.QueryRow(`SELECT `+decisionMemoryColumns+` FROM decision_memory WHERE decision_id=?`, strings.TrimSpace(decisionID))
	return scanDecisionMemory(row.Scan)
}

// ListDecisionMemory returns decision records newest first.
func (s *Store) ListDecisionMemory(f DecisionMemoryFilter) ([]DecisionMemoryRecord, error) {
	limit := f.Limit
	if limit <= 0 || limit > 2000 {
		limit = 200
	}
	var where []string
	var args []any
	if v := strings.TrimSpace(f.Source); v != "" {
		where = append(where, "source=?")
		args = append(args, v)
	}
	if v := strings.TrimSpace(f.ResourceKey); v != "" {
		where = append(where, "resource_key=?")
		args = append(args, v)
	}
	if v := strings.TrimSpace(f.ISPFamily); v != "" {
		where = append(where, "isp_family=?")
		args = append(args, v)
	}
	if v := strings.TrimSpace(f.Objective); v != "" {
		where = append(where, "objective=?")
		args = append(args, v)
	}
	if v := strings.TrimSpace(f.OperatorDecision); v != "" {
		where = append(where, "operator_decision=?")
		args = append(args, v)
	}
	if !f.Since.IsZero() {
		where = append(where, "decided_at>=?")
		args = append(args, unixOrZero(f.Since))
	}
	q := `SELECT ` + decisionMemoryColumns + ` FROM decision_memory`
	if len(where) > 0 {
		q += " WHERE " + strings.Join(where, " AND ")
	}
	q += " ORDER BY decided_at DESC, decision_id DESC LIMIT ?"
	args = append(args, limit)
	rows, err := s.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []DecisionMemoryRecord{}
	for rows.Next() {
		r, err := scanDecisionMemory(rows.Scan)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// CountDecisionMemory reports the number of remembered decisions.
func (s *Store) CountDecisionMemory() (int, error) {
	var n int
	err := s.db.QueryRow(`SELECT COUNT(*) FROM decision_memory`).Scan(&n)
	return n, err
}

// PruneDecisionMemory keeps the newest keep records and removes older ones.
func (s *Store) PruneDecisionMemory(keep int) error {
	if keep <= 0 {
		keep = 5000
	}
	_, err := s.db.Exec(`DELETE FROM decision_memory WHERE decision_id NOT IN (
		SELECT decision_id FROM decision_memory ORDER BY decided_at DESC, decision_id DESC LIMIT ?)`, keep)
	return err
}
