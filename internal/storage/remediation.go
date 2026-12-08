package storage

import (
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
)

// ErrStateConflict is returned when an atomic CAS transition fails because
// the stored operation state was modified concurrently.
var ErrStateConflict = errors.New("operation state changed concurrently")

// Remediation operation lifecycle states.
//
// These replace the previous implicit free-form status strings. Legacy rows
// keep their original status value and are never reinterpreted as trustworthy
// full snapshots; see Operation.RollbackEligible.
const (
	StatePrepared                 = "prepared"
	StateApplying                 = "applying"
	StateVerifying                = "verifying"
	StateApplied                  = "applied"
	StateAborted                  = "aborted"
	StateConflictDetected         = "conflict_detected"
	StateVerificationFailed       = "verification_failed"
	StateOutcomeUnknown           = "outcome_unknown"
	StateReconciling              = "reconciling"
	StateRollingBack              = "rolling_back"
	StateRolledBack               = "rolled_back"
	StateRollbackFailed           = "rollback_failed"
	StateManualInterventionNeeded = "manual_intervention_required"
)

// SnapshotSchemaVersion is the version of the snapshot envelope written by this
// release. A row whose snapshot_schema_version differs (or is NULL, as on every
// legacy row) is never eligible for automatic rollback.
const SnapshotSchemaVersion = 1

// Operation is one durable remediation operation.
//
// BeforeJSON and AfterJSON hold either a protected snapshot envelope written by
// this release or, for legacy rows, whatever the previous implementation
// stored. Callers must treat legacy content as untrusted.
type Operation struct {
	ID          int64  `json:"id"`
	OperationID string `json:"operation_id"`
	CreatedAt   time.Time
	UpdatedAt   time.Time
	NodeID      string
	InboundID   int
	Action      string
	Actor       string
	// AppliedBy is the legacy operator column, preserved for historical rows.
	AppliedBy string
	State     string

	BeforeJSON string
	AfterJSON  string

	BeforeSHA256     string
	AfterSHA256      string
	BeforeRevision   string
	ObservedRevision string
	RestoredRevision string

	SnapshotSchemaVersion int
	SnapshotKeyID         string

	VerifiedAt         time.Time
	RollbackVerifiedAt time.Time
	ExpiresAt          time.Time

	ErrorCode    string
	ErrorDetail  string
	AttemptCount int

	// Phase 5 transactional change-management & safe port-management metadata.
	LifecycleStage          string    `json:"lifecycle_stage,omitempty"`
	ImpactJSON              string    `json:"impact_json,omitempty"`
	PortPlanJSON            string    `json:"port_plan_json,omitempty"`
	AuthorizationRef        string    `json:"authorization_ref,omitempty"`
	LabRunID                string    `json:"lab_run_id,omitempty"`
	ServiceHealthVerifiedAt time.Time `json:"service_health_verified_at,omitempty"`
	ServiceHealthStatus     string    `json:"service_health_status,omitempty"`
}

// RollbackEligible reports whether the stored snapshot may be used for an
// automatic or operator-requested rollback.
//
// A row is eligible only when it carries a snapshot written under a known
// schema version, an integrity hash and a revision. Legacy rows and rows whose
// snapshot could not be validated are never eligible, because an integrity
// hash must never be manufactured for an incomplete historical snapshot.
func (o Operation) RollbackEligible() bool {
	return o.SnapshotSchemaVersion == SnapshotSchemaVersion &&
		o.BeforeSHA256 != "" &&
		o.BeforeRevision != "" &&
		o.BeforeJSON != ""
}

// Terminal reports whether the operation has reached a final state.
func (o Operation) Terminal() bool {
	switch o.State {
	case StateApplied, StateAborted, StateRolledBack, StateConflictDetected,
		StateRollbackFailed, StateManualInterventionNeeded:
		return true
	}
	return false
}

// InFlight reports whether a remote mutation may still be in progress, which
// means a lease expiry alone must never authorize a new mutation.
func (o Operation) InFlight() bool {
	switch o.State {
	case StatePrepared, StateApplying, StateVerifying, StateRollingBack,
		StateOutcomeUnknown, StateReconciling:
		return true
	}
	return false
}

const operationColumns = `id,operation_id,created_at,updated_at,node_id,inbound_id,action,actor,status AS state,
	before_json,after_json,before_sha256,after_sha256,before_revision,observed_revision,restored_revision,
	snapshot_schema_version,snapshot_key_id,verified_at,rollback_verified_at,expires_at,error_code,error_detail,attempt_count,applied_by,
	lifecycle_stage,impact_json,port_plan_json,authorization_ref,lab_run_id,service_health_verified_at,service_health_status`

func scanOperation(scan func(dest ...any) error) (Operation, error) {
	var o Operation
	var created, updated, verified, rollbackVerified, expires, svcHealthVerified sql.NullInt64
	var opID, actor, beforeSHA, afterSHA, beforeRev, observedRev, restoredRev sql.NullString
	var keyID, errCode, errDetail, appliedBy sql.NullString
	var lifecycleStage, impactJSON, portPlanJSON, authRef, labRunID, svcHealthStatus sql.NullString
	var schemaVersion sql.NullInt64
	var attempts sql.NullInt64
	err := scan(&o.ID, &opID, &created, &updated, &o.NodeID, &o.InboundID, &o.Action, &actor, &o.State,
		&o.BeforeJSON, &o.AfterJSON, &beforeSHA, &afterSHA, &beforeRev, &observedRev, &restoredRev,
		&schemaVersion, &keyID, &verified, &rollbackVerified, &expires, &errCode, &errDetail, &attempts, &appliedBy,
		&lifecycleStage, &impactJSON, &portPlanJSON, &authRef, &labRunID, &svcHealthVerified, &svcHealthStatus)
	if err != nil {
		return Operation{}, err
	}
	o.OperationID = opID.String
	o.Actor = actor.String
	o.AppliedBy = appliedBy.String
	o.BeforeSHA256 = beforeSHA.String
	o.AfterSHA256 = afterSHA.String
	o.BeforeRevision = beforeRev.String
	o.ObservedRevision = observedRev.String
	o.RestoredRevision = restoredRev.String
	o.SnapshotSchemaVersion = int(schemaVersion.Int64)
	o.SnapshotKeyID = keyID.String
	o.ErrorCode = errCode.String
	o.ErrorDetail = errDetail.String
	o.AttemptCount = int(attempts.Int64)
	o.LifecycleStage = lifecycleStage.String
	o.ImpactJSON = impactJSON.String
	o.PortPlanJSON = portPlanJSON.String
	o.AuthorizationRef = authRef.String
	o.LabRunID = labRunID.String
	o.ServiceHealthStatus = svcHealthStatus.String
	if created.Valid {
		o.CreatedAt = time.Unix(created.Int64, 0)
	}
	if updated.Valid {
		o.UpdatedAt = time.Unix(updated.Int64, 0)
	}
	if verified.Valid {
		o.VerifiedAt = time.Unix(verified.Int64, 0)
	}
	if rollbackVerified.Valid {
		o.RollbackVerifiedAt = time.Unix(rollbackVerified.Int64, 0)
	}
	if expires.Valid {
		o.ExpiresAt = time.Unix(expires.Int64, 0)
	}
	if svcHealthVerified.Valid && svcHealthVerified.Int64 > 0 {
		o.ServiceHealthVerifiedAt = time.Unix(svcHealthVerified.Int64, 0)
	}
	return o, nil
}

func unixOrZero(t time.Time) int64 {
	if t.IsZero() {
		return 0
	}
	return t.Unix()
}

// InsertOperation persists a new operation. The operation must be persisted
// before any external mutation request is sent.
func (s *Store) InsertOperation(o Operation) (int64, error) {
	if strings.TrimSpace(o.OperationID) == "" {
		return 0, fmt.Errorf("operation_id is required")
	}
	res, err := s.db.Exec(`INSERT INTO remediation_log
		(created_at,updated_at,node_id,inbound_id,action,actor,status,before_json,after_json,
		 before_sha256,after_sha256,before_revision,observed_revision,restored_revision,
		 snapshot_schema_version,snapshot_key_id,verified_at,rollback_verified_at,expires_at,
		 error_code,error_detail,attempt_count,operation_id,
		 lifecycle_stage,impact_json,port_plan_json,authorization_ref,lab_run_id,service_health_verified_at,service_health_status)
		VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		unixOrZero(o.CreatedAt), unixOrZero(o.UpdatedAt), o.NodeID, o.InboundID, o.Action, o.Actor, o.State,
		o.BeforeJSON, o.AfterJSON, o.BeforeSHA256, o.AfterSHA256, o.BeforeRevision, o.ObservedRevision,
		o.RestoredRevision, o.SnapshotSchemaVersion, o.SnapshotKeyID, unixOrZero(o.VerifiedAt),
		unixOrZero(o.RollbackVerifiedAt), unixOrZero(o.ExpiresAt), o.ErrorCode, o.ErrorDetail,
		o.AttemptCount, o.OperationID,
		o.LifecycleStage, o.ImpactJSON, o.PortPlanJSON, o.AuthorizationRef, o.LabRunID,
		unixOrZero(o.ServiceHealthVerifiedAt), o.ServiceHealthStatus)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// UpdateOperation persists every mutable field of an operation.
func (s *Store) UpdateOperation(o Operation) error {
	_, err := s.db.Exec(`UPDATE remediation_log SET
		updated_at=?, status=?, actor=?, before_json=?, after_json=?, before_sha256=?, after_sha256=?,
		before_revision=?, observed_revision=?, restored_revision=?, snapshot_schema_version=?, snapshot_key_id=?,
		verified_at=?, rollback_verified_at=?, expires_at=?, error_code=?, error_detail=?, attempt_count=?,
		lifecycle_stage=?, impact_json=?, port_plan_json=?, authorization_ref=?, lab_run_id=?,
		service_health_verified_at=?, service_health_status=?
		WHERE operation_id=?`,
		unixOrZero(o.UpdatedAt), o.State, o.Actor, o.BeforeJSON, o.AfterJSON, o.BeforeSHA256, o.AfterSHA256,
		o.BeforeRevision, o.ObservedRevision, o.RestoredRevision, o.SnapshotSchemaVersion, o.SnapshotKeyID,
		unixOrZero(o.VerifiedAt), unixOrZero(o.RollbackVerifiedAt), unixOrZero(o.ExpiresAt),
		o.ErrorCode, o.ErrorDetail, o.AttemptCount,
		o.LifecycleStage, o.ImpactJSON, o.PortPlanJSON, o.AuthorizationRef, o.LabRunID,
		unixOrZero(o.ServiceHealthVerifiedAt), o.ServiceHealthStatus, o.OperationID)
	return err
}

// OperationByID loads one operation by its persistent operation ID.
func (s *Store) OperationByID(operationID string) (Operation, error) {
	row := s.db.QueryRow(`SELECT `+operationColumns+` FROM remediation_log WHERE operation_id=?`, operationID)
	return scanOperation(row.Scan)
}

// OperationByLogID loads one operation by its numeric remediation_log ID.
// The numeric form remains supported so existing operator workflows and
// `clivpn remediate rollback <id>` keep working.
func (s *Store) OperationByLogID(id int64) (Operation, error) {
	row := s.db.QueryRow(`SELECT `+operationColumns+` FROM remediation_log WHERE id=?`, id)
	return scanOperation(row.Scan)
}

// Operations returns recent operations, newest first.
func (s *Store) Operations(limit int) ([]Operation, error) {
	if limit <= 0 {
		limit = 20
	}
	rows, err := s.db.Query(`SELECT `+operationColumns+` FROM remediation_log ORDER BY id DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Operation
	for rows.Next() {
		o, err := scanOperation(rows.Scan)
		if err != nil {
			return nil, err
		}
		out = append(out, o)
	}
	return out, rows.Err()
}

// UnfinishedOperations returns every operation that has not reached a terminal
// state, oldest first. Startup reconciliation must inspect all of them.
func (s *Store) UnfinishedOperations() ([]Operation, error) {
	rows, err := s.db.Query(`SELECT ` + operationColumns + ` FROM remediation_log
		WHERE status IN ('prepared','applying','verifying','rolling_back','outcome_unknown','reconciling')
		ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Operation
	for rows.Next() {
		o, err := scanOperation(rows.Scan)
		if err != nil {
			return nil, err
		}
		out = append(out, o)
	}
	return out, rows.Err()
}

// BlockingOperationsForInbound returns operations on one inbound that must
// block further mutations until an operator reconciles them.
func (s *Store) BlockingOperationsForInbound(nodeID string, inboundID int) ([]Operation, error) {
	rows, err := s.db.Query(`SELECT `+operationColumns+` FROM remediation_log
		WHERE node_id=? AND inbound_id=? AND status IN ('conflict_detected','rollback_failed','manual_intervention_required')
		ORDER BY id DESC`, nodeID, inboundID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Operation
	for rows.Next() {
		o, err := scanOperation(rows.Scan)
		if err != nil {
			return nil, err
		}
		out = append(out, o)
	}
	return out, rows.Err()
}

// InFlightOperationForInbound returns the newest operation on one inbound whose
// remote outcome may still be unresolved.
func (s *Store) InFlightOperationForInbound(nodeID string, inboundID int) (Operation, bool, error) {
	row := s.db.QueryRow(`SELECT `+operationColumns+` FROM remediation_log
		WHERE node_id=? AND inbound_id=? AND status IN ('prepared','applying','verifying','rolling_back','outcome_unknown','reconciling')
		ORDER BY id DESC LIMIT 1`, nodeID, inboundID)
	o, err := scanOperation(row.Scan)
	if err == sql.ErrNoRows {
		return Operation{}, false, nil
	}
	if err != nil {
		return Operation{}, false, err
	}
	return o, true, nil
}

// Transition is one append-only state-machine event.
type Transition struct {
	ID          int64     `json:"id"`
	OperationID string    `json:"operation_id"`
	From        string    `json:"from"`
	To          string    `json:"to"`
	FromStage   string    `json:"from_stage,omitempty"`
	ToStage     string    `json:"to_stage,omitempty"`
	At          time.Time `json:"at"`
	Reason      string    `json:"reason,omitempty"`
	Detail      string    `json:"detail,omitempty"`
}

// AppendTransition records one state transition. The ledger is append-only:
// rows are never updated or deleted.
func (s *Store) AppendTransition(t Transition) error {
	_, err := s.db.Exec(`INSERT INTO remediation_transitions (operation_id,from_state,to_state,from_stage,to_stage,at,reason,detail)
		VALUES (?,?,?,?,?,?,?,?)`, t.OperationID, t.From, t.To, t.FromStage, t.ToStage, unixOrZero(t.At), t.Reason, t.Detail)
	return err
}

// TransitionOperation atomically updates an operation row only if its persisted
// status still equals expectedFromState and appends the corresponding transition
// ledger row in the same SQLite transaction.
func (s *Store) TransitionOperation(o Operation, expectedFromState string, tr Transition) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	res, err := tx.Exec(`UPDATE remediation_log SET
		updated_at=?, status=?, actor=?, before_json=?, after_json=?, before_sha256=?, after_sha256=?,
		before_revision=?, observed_revision=?, restored_revision=?, snapshot_schema_version=?, snapshot_key_id=?,
		verified_at=?, rollback_verified_at=?, expires_at=?, error_code=?, error_detail=?, attempt_count=?,
		lifecycle_stage=?, impact_json=?, port_plan_json=?, authorization_ref=?, lab_run_id=?,
		service_health_verified_at=?, service_health_status=?
		WHERE operation_id=? AND status=?`,
		unixOrZero(o.UpdatedAt), o.State, o.Actor, o.BeforeJSON, o.AfterJSON, o.BeforeSHA256, o.AfterSHA256,
		o.BeforeRevision, o.ObservedRevision, o.RestoredRevision, o.SnapshotSchemaVersion, o.SnapshotKeyID,
		unixOrZero(o.VerifiedAt), unixOrZero(o.RollbackVerifiedAt), unixOrZero(o.ExpiresAt),
		o.ErrorCode, o.ErrorDetail, o.AttemptCount,
		o.LifecycleStage, o.ImpactJSON, o.PortPlanJSON, o.AuthorizationRef, o.LabRunID,
		unixOrZero(o.ServiceHealthVerifiedAt), o.ServiceHealthStatus,
		o.OperationID, expectedFromState)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n != 1 {
		return fmt.Errorf("%w: operation %s is no longer in state %q", ErrStateConflict, o.OperationID, expectedFromState)
	}
	if _, err := tx.Exec(`INSERT INTO remediation_transitions (operation_id,from_state,to_state,from_stage,to_stage,at,reason,detail)
		VALUES (?,?,?,?,?,?,?,?)`, tr.OperationID, tr.From, tr.To, tr.FromStage, tr.ToStage, unixOrZero(tr.At), tr.Reason, tr.Detail); err != nil {
		return err
	}
	return tx.Commit()
}

// Transitions returns the ordered transition history of one operation.
func (s *Store) Transitions(operationID string) ([]Transition, error) {
	rows, err := s.db.Query(`SELECT id,operation_id,from_state,to_state,from_stage,to_stage,at,reason,detail
		FROM remediation_transitions WHERE operation_id=? ORDER BY id`, operationID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Transition
	for rows.Next() {
		var t Transition
		var at int64
		var from, fromStage, toStage, reason, detail sql.NullString
		if err := rows.Scan(&t.ID, &t.OperationID, &from, &t.To, &fromStage, &toStage, &at, &reason, &detail); err != nil {
			return nil, err
		}
		t.From = from.String
		t.FromStage = fromStage.String
		t.ToStage = toStage.String
		t.Reason = reason.String
		t.Detail = detail.String
		t.At = time.Unix(at, 0)
		out = append(out, t)
	}
	return out, rows.Err()
}
