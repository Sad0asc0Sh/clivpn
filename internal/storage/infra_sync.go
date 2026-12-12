package storage

import (
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"time"
)

// Target types and canonical synchronization states stored in infra_sync_status.
const (
	InfraSyncTargetPanel  = "panel"
	InfraSyncTargetDNS    = "dns_provider"
	InfraSyncTargetHealth = "service_health"
	InfraSyncTargetGraph  = "dependency_graph"

	InfraSyncStatusNeverRun    = "never_run"
	InfraSyncStatusOK          = "ok"
	InfraSyncStatusDegraded    = "degraded"
	InfraSyncStatusUnavailable = "unavailable"
	InfraSyncStatusPartial     = "partial"
	InfraSyncStatusError       = "error"
	InfraSyncStatusInProgress  = "in_progress"
	InfraSyncStatusInterrupted = "interrupted"

	// Canonical drift origins distinguish internal reconciliations from external edits.
	DriftOriginInternalReconcile  = "internal_reconciliation"
	DriftOriginCLIVPNAutomation   = "clivpn_automation"
	DriftOriginRuntimeStateChange = "runtime_state_change"
	DriftOriginExternalOperator   = "external_operator_change"
	DriftOriginUnknown            = "unknown"
)

// InfraSyncStatusRecord persists per-provider, per-panel, health, or graph synchronization status
// alongside last-known-good snapshots and change-event resume cursors.
type InfraSyncStatusRecord struct {
	TargetKey             string    `json:"target_key"`
	TargetType            string    `json:"target_type"`
	ProviderName          string    `json:"provider_name"`
	DisplayName           string    `json:"display_name,omitempty"`
	SyncMode              string    `json:"sync_mode"` // change_events | polling_fallback | startup | on_demand | periodic
	Status                string    `json:"status"`
	InProgress            bool      `json:"in_progress"`
	SupportsEvents        bool      `json:"supports_events"`
	ConsecutiveFailures   int       `json:"consecutive_failures"`
	RecordsObserved       int       `json:"records_observed"`
	CurrentRecords        int       `json:"current_records"`
	StaleRecords          int       `json:"stale_records"`
	PrunedRecords         int       `json:"pruned_records"`
	DriftDetectedCount    int       `json:"drift_detected_count"`
	LastCursor            string    `json:"last_cursor,omitempty"`
	LastKnownGoodRevision string    `json:"last_known_good_revision,omitempty"`
	LastKnownGoodSummary  string    `json:"last_known_good_summary,omitempty"`
	LastError             string    `json:"last_error,omitempty"`
	LastDurationMs        int64     `json:"last_duration_ms,omitempty"`
	LastAttemptAt         time.Time `json:"last_attempt_at,omitempty"`
	LastSuccessAt         time.Time `json:"last_success_at,omitempty"`
	UpdatedAt             time.Time `json:"updated_at,omitempty"`
}

// InfraDriftEventRecord persists one detected configuration or infrastructure drift observation.
// Manual changes are recorded with AutoReverted=false and never trigger automatic reversal.
type InfraDriftEventRecord struct {
	DriftID               string    `json:"drift_id"`
	EntityType            string    `json:"entity_type"` // inbound | dns_record | node | certificate | dependency_edge | service_endpoint
	EntityKey             string    `json:"entity_key"`
	EntityLabel           string    `json:"entity_label,omitempty"`
	Zone                  string    `json:"zone,omitempty"`
	NodeID                string    `json:"node_id,omitempty"`
	InboundID             int       `json:"inbound_id,omitempty"`
	ChangeKind            string    `json:"change_kind"`
	ChangedFields         []string  `json:"changed_fields,omitempty"`
	BeforeRevision        string    `json:"before_revision,omitempty"`
	AfterRevision         string    `json:"after_revision,omitempty"`
	BeforeSummaryJSON     string    `json:"before_summary_json,omitempty"`
	AfterSummaryJSON      string    `json:"after_summary_json,omitempty"`
	Actor                 string    `json:"actor,omitempty"`
	ActorTrustworthy      bool      `json:"actor_trustworthy"`
	EvidenceSource        string    `json:"evidence_source,omitempty"`
	ChangeOrigin          string    `json:"change_origin,omitempty"`
	ManualChangeSuspected bool      `json:"manual_change_suspected"`
	AutoReverted          bool      `json:"auto_reverted"`
	SyncRunID             string    `json:"sync_run_id,omitempty"`
	ObservedAt            time.Time `json:"observed_at"`
}

// InfraDriftFilter narrows queries over infra_drift_events.
type InfraDriftFilter struct {
	EntityType string
	EntityKey  string
	Zone       string
	NodeID     string
	InboundID  int
	ChangeKind string
	Limit      int
}

func migrateInfraSync(db *sql.DB) error {
	stmts := []string{
		`CREATE TABLE IF NOT EXISTS infra_sync_status (
			target_key TEXT PRIMARY KEY,
			target_type TEXT NOT NULL,
			provider_name TEXT NOT NULL DEFAULT '',
			display_name TEXT NOT NULL DEFAULT '',
			sync_mode TEXT NOT NULL DEFAULT '',
			status TEXT NOT NULL DEFAULT 'never_run',
			in_progress INTEGER NOT NULL DEFAULT 0,
			supports_events INTEGER NOT NULL DEFAULT 0,
			consecutive_failures INTEGER NOT NULL DEFAULT 0,
			records_observed INTEGER NOT NULL DEFAULT 0,
			current_records INTEGER NOT NULL DEFAULT 0,
			stale_records INTEGER NOT NULL DEFAULT 0,
			pruned_records INTEGER NOT NULL DEFAULT 0,
			drift_detected_count INTEGER NOT NULL DEFAULT 0,
			last_cursor TEXT NOT NULL DEFAULT '',
			last_known_good_revision TEXT NOT NULL DEFAULT '',
			last_known_good_summary TEXT NOT NULL DEFAULT '',
			last_error TEXT NOT NULL DEFAULT '',
			last_duration_ms INTEGER NOT NULL DEFAULT 0,
			last_attempt_at INTEGER NOT NULL DEFAULT 0,
			last_success_at INTEGER NOT NULL DEFAULT 0,
			updated_at INTEGER NOT NULL DEFAULT 0
		)`,
		`CREATE INDEX IF NOT EXISTS idx_infra_sync_type ON infra_sync_status (target_type, updated_at DESC)`,
		`CREATE TABLE IF NOT EXISTS infra_drift_events (
			drift_id TEXT PRIMARY KEY,
			entity_type TEXT NOT NULL,
			entity_key TEXT NOT NULL,
			entity_label TEXT NOT NULL DEFAULT '',
			zone TEXT NOT NULL DEFAULT '',
			node_id TEXT NOT NULL DEFAULT '',
			inbound_id INTEGER NOT NULL DEFAULT 0,
			change_kind TEXT NOT NULL,
			changed_fields_json TEXT NOT NULL DEFAULT '[]',
			before_revision TEXT NOT NULL DEFAULT '',
			after_revision TEXT NOT NULL DEFAULT '',
			before_summary_json TEXT NOT NULL DEFAULT '{}',
			after_summary_json TEXT NOT NULL DEFAULT '{}',
			actor TEXT NOT NULL DEFAULT '',
			actor_trustworthy INTEGER NOT NULL DEFAULT 0,
			evidence_source TEXT NOT NULL DEFAULT '',
			change_origin TEXT NOT NULL DEFAULT 'unknown',
			manual_change_suspected INTEGER NOT NULL DEFAULT 1,
			auto_reverted INTEGER NOT NULL DEFAULT 0,
			sync_run_id TEXT NOT NULL DEFAULT '',
			observed_at INTEGER NOT NULL
		)`,
		`CREATE INDEX IF NOT EXISTS idx_infra_drift_time ON infra_drift_events (observed_at DESC)`,
		`CREATE INDEX IF NOT EXISTS idx_infra_drift_entity ON infra_drift_events (entity_type, entity_key, observed_at DESC)`,
		`CREATE INDEX IF NOT EXISTS idx_infra_drift_zone ON infra_drift_events (zone, observed_at DESC)`,
	}
	for _, stmt := range stmts {
		if _, err := db.Exec(stmt); err != nil {
			return err
		}
	}
	if err := ensureColumns(db, "infra_sync_status", []colDef{
		{name: "current_records", ddl: "INTEGER NOT NULL DEFAULT 0"},
		{name: "stale_records", ddl: "INTEGER NOT NULL DEFAULT 0"},
		{name: "pruned_records", ddl: "INTEGER NOT NULL DEFAULT 0"},
	}); err != nil {
		return err
	}
	return ensureColumns(db, "infra_drift_events", []colDef{
		{name: "change_origin", ddl: "TEXT NOT NULL DEFAULT 'unknown'"},
	})
}

// BeginInfraSyncAttempt records an in-flight sync start while preserving previous last_known_good fields.
func (s *Store) BeginInfraSyncAttempt(targetKey, targetType, providerName, displayName, syncMode string, at time.Time) error {
	if s == nil || s.db == nil {
		return errors.New("storage is not initialized")
	}
	if strings.TrimSpace(targetKey) == "" {
		return errors.New("target_key is required")
	}
	if at.IsZero() {
		at = time.Now().UTC()
	}
	ts := unixOrZero(at)
	_, err := s.db.Exec(`INSERT INTO infra_sync_status (
		target_key,target_type,provider_name,display_name,sync_mode,status,in_progress,last_attempt_at,updated_at
	) VALUES (?,?,?,?,?,?,1,?,?)
		ON CONFLICT(target_key) DO UPDATE SET
			target_type=CASE WHEN excluded.target_type<>'' THEN excluded.target_type ELSE infra_sync_status.target_type END,
			provider_name=CASE WHEN excluded.provider_name<>'' THEN excluded.provider_name ELSE infra_sync_status.provider_name END,
			display_name=CASE WHEN excluded.display_name<>'' THEN excluded.display_name ELSE infra_sync_status.display_name END,
			sync_mode=CASE WHEN excluded.sync_mode<>'' THEN excluded.sync_mode ELSE infra_sync_status.sync_mode END,
			in_progress=1,
			last_attempt_at=excluded.last_attempt_at,
			updated_at=excluded.updated_at`,
		strings.TrimSpace(targetKey), strings.TrimSpace(targetType), strings.TrimSpace(providerName),
		strings.TrimSpace(displayName), strings.TrimSpace(syncMode), InfraSyncStatusInProgress, ts, ts,
	)
	return err
}

// FinishInfraSyncSuccess records a successful sync completion along with last-known-good state.
func (s *Store) FinishInfraSyncSuccess(rec InfraSyncStatusRecord) error {
	if s == nil || s.db == nil {
		return errors.New("storage is not initialized")
	}
	if strings.TrimSpace(rec.TargetKey) == "" {
		return errors.New("target_key is required")
	}
	if rec.LastSuccessAt.IsZero() {
		rec.LastSuccessAt = time.Now().UTC()
	}
	if rec.LastAttemptAt.IsZero() {
		rec.LastAttemptAt = rec.LastSuccessAt
	}
	if rec.UpdatedAt.IsZero() {
		rec.UpdatedAt = rec.LastSuccessAt
	}
	status := firstNonEmptyStr(rec.Status, InfraSyncStatusOK)
	_, err := s.db.Exec(`INSERT INTO infra_sync_status (
		target_key,target_type,provider_name,display_name,sync_mode,status,in_progress,supports_events,
		consecutive_failures,records_observed,current_records,stale_records,pruned_records,drift_detected_count,last_cursor,
		last_known_good_revision,last_known_good_summary,last_error,last_duration_ms,
		last_attempt_at,last_success_at,updated_at
	) VALUES (?,?,?,?,?,?,0,?,0,?,?,?,?,?,?,?,?,'',?,?,?,?)
		ON CONFLICT(target_key) DO UPDATE SET
			target_type=CASE WHEN excluded.target_type<>'' THEN excluded.target_type ELSE infra_sync_status.target_type END,
			provider_name=CASE WHEN excluded.provider_name<>'' THEN excluded.provider_name ELSE infra_sync_status.provider_name END,
			display_name=CASE WHEN excluded.display_name<>'' THEN excluded.display_name ELSE infra_sync_status.display_name END,
			sync_mode=CASE WHEN excluded.sync_mode<>'' THEN excluded.sync_mode ELSE infra_sync_status.sync_mode END,
			status=excluded.status,
			in_progress=0,
			supports_events=excluded.supports_events,
			consecutive_failures=0,
			records_observed=excluded.records_observed,
			current_records=excluded.current_records,
			stale_records=excluded.stale_records,
			pruned_records=excluded.pruned_records,
			drift_detected_count=excluded.drift_detected_count,
			last_cursor=CASE WHEN excluded.last_cursor<>'' THEN excluded.last_cursor ELSE infra_sync_status.last_cursor END,
			last_known_good_revision=CASE WHEN excluded.last_known_good_revision<>'' THEN excluded.last_known_good_revision ELSE infra_sync_status.last_known_good_revision END,
			last_known_good_summary=CASE WHEN excluded.last_known_good_summary<>'' THEN excluded.last_known_good_summary ELSE infra_sync_status.last_known_good_summary END,
			last_error='',
			last_duration_ms=excluded.last_duration_ms,
			last_attempt_at=excluded.last_attempt_at,
			last_success_at=excluded.last_success_at,
			updated_at=excluded.updated_at`,
		strings.TrimSpace(rec.TargetKey), strings.TrimSpace(rec.TargetType), strings.TrimSpace(rec.ProviderName),
		strings.TrimSpace(rec.DisplayName), strings.TrimSpace(rec.SyncMode), status, boolInt(rec.SupportsEvents),
		rec.RecordsObserved, rec.CurrentRecords, rec.StaleRecords, rec.PrunedRecords, rec.DriftDetectedCount, rec.LastCursor,
		rec.LastKnownGoodRevision, rec.LastKnownGoodSummary, rec.LastDurationMs,
		unixOrZero(rec.LastAttemptAt), unixOrZero(rec.LastSuccessAt), unixOrZero(rec.UpdatedAt),
	)
	return err
}

// FinishInfraSyncFailure records a sync failure while strictly preserving last_success_at,
// last_cursor, and last-known-good snapshots so healthy or stale views are never wiped to zero.
func (s *Store) FinishInfraSyncFailure(targetKey, targetType, providerName, displayName, syncMode, status, errMsg string, durationMs int64, at time.Time) error {
	if s == nil || s.db == nil {
		return errors.New("storage is not initialized")
	}
	if strings.TrimSpace(targetKey) == "" {
		return errors.New("target_key is required")
	}
	if at.IsZero() {
		at = time.Now().UTC()
	}
	ts := unixOrZero(at)
	status = firstNonEmptyStr(status, InfraSyncStatusError)
	_, err := s.db.Exec(`INSERT INTO infra_sync_status (
		target_key,target_type,provider_name,display_name,sync_mode,status,in_progress,
		consecutive_failures,last_error,last_duration_ms,last_attempt_at,updated_at
	) VALUES (?,?,?,?,?,?,0,1,?,?,?,?)
		ON CONFLICT(target_key) DO UPDATE SET
			target_type=CASE WHEN excluded.target_type<>'' THEN excluded.target_type ELSE infra_sync_status.target_type END,
			provider_name=CASE WHEN excluded.provider_name<>'' THEN excluded.provider_name ELSE infra_sync_status.provider_name END,
			display_name=CASE WHEN excluded.display_name<>'' THEN excluded.display_name ELSE infra_sync_status.display_name END,
			sync_mode=CASE WHEN excluded.sync_mode<>'' THEN excluded.sync_mode ELSE infra_sync_status.sync_mode END,
			status=excluded.status,
			in_progress=0,
			consecutive_failures=infra_sync_status.consecutive_failures + 1,
			last_error=excluded.last_error,
			last_duration_ms=excluded.last_duration_ms,
			last_attempt_at=excluded.last_attempt_at,
			updated_at=excluded.updated_at`,
		strings.TrimSpace(targetKey), strings.TrimSpace(targetType), strings.TrimSpace(providerName),
		strings.TrimSpace(displayName), strings.TrimSpace(syncMode), status,
		errMsg, durationMs, ts, ts,
	)
	return err
}

// MarkInFlightInfraSyncsInterrupted clears any dangling in_progress flags on daemon restart/recovery
// without erasing prior last-known-good state or last_success_at timestamps.
func (s *Store) MarkInFlightInfraSyncsInterrupted(at time.Time) (int64, error) {
	if s == nil || s.db == nil {
		return 0, errors.New("storage is not initialized")
	}
	if at.IsZero() {
		at = time.Now().UTC()
	}
	res, err := s.db.Exec(`UPDATE infra_sync_status
		SET in_progress=0, status=?, last_error='interrupted by daemon restart; reconciled', updated_at=?
		WHERE in_progress=1`,
		InfraSyncStatusInterrupted, unixOrZero(at),
	)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

func scanInfraSyncStatusRow(scanner interface{ Scan(...any) error }) (InfraSyncStatusRecord, error) {
	var r InfraSyncStatusRecord
	var inProg, supEvents int
	var attemptAt, successAt, updAt int64
	if err := scanner.Scan(
		&r.TargetKey, &r.TargetType, &r.ProviderName, &r.DisplayName, &r.SyncMode, &r.Status,
		&inProg, &supEvents, &r.ConsecutiveFailures, &r.RecordsObserved, &r.CurrentRecords,
		&r.StaleRecords, &r.PrunedRecords, &r.DriftDetectedCount,
		&r.LastCursor, &r.LastKnownGoodRevision, &r.LastKnownGoodSummary, &r.LastError, &r.LastDurationMs,
		&attemptAt, &successAt, &updAt,
	); err != nil {
		return InfraSyncStatusRecord{}, err
	}
	r.InProgress = inProg == 1
	r.SupportsEvents = supEvents == 1
	r.LastAttemptAt = timeFromUnix(attemptAt)
	r.LastSuccessAt = timeFromUnix(successAt)
	r.UpdatedAt = timeFromUnix(updAt)
	return r, nil
}

const infraSyncSelectCols = `target_key,target_type,provider_name,display_name,sync_mode,status,
	in_progress,supports_events,consecutive_failures,records_observed,current_records,stale_records,pruned_records,drift_detected_count,last_cursor,
	last_known_good_revision,last_known_good_summary,last_error,last_duration_ms,
	last_attempt_at,last_success_at,updated_at`

// GetInfraSyncStatus fetches persisted status for a single sync target.
func (s *Store) GetInfraSyncStatus(targetKey string) (InfraSyncStatusRecord, bool, error) {
	if s == nil || s.db == nil {
		return InfraSyncStatusRecord{}, false, errors.New("storage is not initialized")
	}
	row := s.db.QueryRow(`SELECT `+infraSyncSelectCols+` FROM infra_sync_status WHERE target_key=?`, strings.TrimSpace(targetKey))
	r, err := scanInfraSyncStatusRow(row)
	if errors.Is(err, sql.ErrNoRows) {
		return InfraSyncStatusRecord{}, false, nil
	}
	if err != nil {
		return InfraSyncStatusRecord{}, false, err
	}
	return r, true, nil
}

// ListInfraSyncStatuses returns persisted per-provider/per-panel sync statuses filtered optionally by targetType.
func (s *Store) ListInfraSyncStatuses(targetType string) ([]InfraSyncStatusRecord, error) {
	if s == nil || s.db == nil {
		return nil, errors.New("storage is not initialized")
	}
	q := `SELECT ` + infraSyncSelectCols + ` FROM infra_sync_status`
	var args []any
	if tt := strings.TrimSpace(targetType); tt != "" {
		q += ` WHERE target_type=?`
		args = append(args, tt)
	}
	q += ` ORDER BY target_type ASC, target_key ASC`
	rows, err := s.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []InfraSyncStatusRecord
	for rows.Next() {
		r, serr := scanInfraSyncStatusRow(rows)
		if serr != nil {
			return nil, serr
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// RecordInfraDriftEvents persists observed configuration or dependency drift events atomically.
func (s *Store) RecordInfraDriftEvents(events []InfraDriftEventRecord) error {
	if s == nil || s.db == nil {
		return errors.New("storage is not initialized")
	}
	if len(events) == 0 {
		return nil
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()

	stmt, err := tx.Prepare(`INSERT OR IGNORE INTO infra_drift_events (
		drift_id,entity_type,entity_key,entity_label,zone,node_id,inbound_id,
		change_kind,changed_fields_json,before_revision,after_revision,
		before_summary_json,after_summary_json,actor,actor_trustworthy,evidence_source,
		change_origin,manual_change_suspected,auto_reverted,sync_run_id,observed_at
	) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`)
	if err != nil {
		return err
	}
	defer stmt.Close()

	for _, ev := range events {
		if strings.TrimSpace(ev.DriftID) == "" || strings.TrimSpace(ev.EntityType) == "" || strings.TrimSpace(ev.EntityKey) == "" {
			return errors.New("drift_id, entity_type, and entity_key are required")
		}
		obs := ev.ObservedAt
		if obs.IsZero() {
			obs = time.Now().UTC()
		}
		chJSON, _ := json.Marshal(ev.ChangedFields)
		beforeJSON := firstNonEmptyStr(ev.BeforeSummaryJSON, "{}")
		afterJSON := firstNonEmptyStr(ev.AfterSummaryJSON, "{}")
		// Safety invariant: drift recording never triggers automatic reversal of manual edits.
		autoReverted := 0
		if !ev.ManualChangeSuspected && ev.AutoReverted {
			autoReverted = 1
		}
		if _, err := stmt.Exec(
			ev.DriftID, ev.EntityType, ev.EntityKey, ev.EntityLabel,
			strings.ToLower(strings.TrimSpace(ev.Zone)), strings.TrimSpace(ev.NodeID), ev.InboundID,
			ev.ChangeKind, string(chJSON), ev.BeforeRevision, ev.AfterRevision,
			beforeJSON, afterJSON, ev.Actor, boolInt(ev.ActorTrustworthy), ev.EvidenceSource,
			firstNonEmptyStr(ev.ChangeOrigin, DriftOriginUnknown),
			boolInt(ev.ManualChangeSuspected), autoReverted, ev.SyncRunID, unixOrZero(obs),
		); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// ListInfraDriftEvents returns historical configuration/dependency drift events newest-first.
func (s *Store) ListInfraDriftEvents(f InfraDriftFilter) ([]InfraDriftEventRecord, error) {
	if s == nil || s.db == nil {
		return nil, errors.New("storage is not initialized")
	}
	q := `SELECT drift_id,entity_type,entity_key,entity_label,zone,node_id,inbound_id,
		change_kind,changed_fields_json,before_revision,after_revision,
		before_summary_json,after_summary_json,actor,actor_trustworthy,evidence_source,
		COALESCE(change_origin,'unknown'),manual_change_suspected,auto_reverted,sync_run_id,observed_at
		FROM infra_drift_events WHERE 1=1`
	var args []any
	if et := strings.TrimSpace(f.EntityType); et != "" {
		q += ` AND entity_type=?`
		args = append(args, et)
	}
	if ek := strings.TrimSpace(f.EntityKey); ek != "" {
		q += ` AND entity_key=?`
		args = append(args, ek)
	}
	if z := strings.ToLower(strings.TrimSpace(f.Zone)); z != "" {
		q += ` AND zone=?`
		args = append(args, z)
	}
	if n := strings.TrimSpace(f.NodeID); n != "" {
		q += ` AND node_id=?`
		args = append(args, n)
	}
	if f.InboundID > 0 {
		q += ` AND inbound_id=?`
		args = append(args, f.InboundID)
	}
	if ck := strings.TrimSpace(f.ChangeKind); ck != "" {
		q += ` AND change_kind=?`
		args = append(args, ck)
	}
	limit := f.Limit
	if limit <= 0 {
		limit = 50
	}
	if limit > 500 {
		limit = 500
	}
	q += ` ORDER BY observed_at DESC, rowid DESC LIMIT ?`
	args = append(args, limit)

	rows, err := s.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []InfraDriftEventRecord
	for rows.Next() {
		var r InfraDriftEventRecord
		var chJSON string
		var actorTrust, manualSusp, autoRev int
		var obsAt int64
		if serr := rows.Scan(
			&r.DriftID, &r.EntityType, &r.EntityKey, &r.EntityLabel, &r.Zone, &r.NodeID, &r.InboundID,
			&r.ChangeKind, &chJSON, &r.BeforeRevision, &r.AfterRevision,
			&r.BeforeSummaryJSON, &r.AfterSummaryJSON, &r.Actor, &actorTrust, &r.EvidenceSource,
			&r.ChangeOrigin, &manualSusp, &autoRev, &r.SyncRunID, &obsAt,
		); serr != nil {
			return nil, serr
		}
		_ = json.Unmarshal([]byte(chJSON), &r.ChangedFields)
		r.ActorTrustworthy = actorTrust == 1
		r.ManualChangeSuspected = manualSusp == 1
		r.AutoReverted = autoRev == 1
		r.ObservedAt = timeFromUnix(obsAt)
		out = append(out, r)
	}
	return out, rows.Err()
}

// CountInfraDriftEvents counts recorded drift events observed on or after since.
func (s *Store) CountInfraDriftEvents(since time.Time) (int, error) {
	if s == nil || s.db == nil {
		return 0, errors.New("storage is not initialized")
	}
	var cnt int
	var err error
	if since.IsZero() {
		err = s.db.QueryRow(`SELECT COUNT(*) FROM infra_drift_events`).Scan(&cnt)
	} else {
		err = s.db.QueryRow(`SELECT COUNT(*) FROM infra_drift_events WHERE observed_at >= ?`, unixOrZero(since)).Scan(&cnt)
	}
	return cnt, err
}
