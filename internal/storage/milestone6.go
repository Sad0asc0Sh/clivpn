package storage

import (
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
)

// InboundProtection is a durable, operator-authored lock on one inbound. Any automated
// process that mutates inbound parameters must refuse protected inbounds: a manual
// decision is never overwritten by an automated one.
type InboundProtection struct {
	ID        string    `json:"id"`
	NodeID    string    `json:"node_id"`
	InboundID int       `json:"inbound_id"`
	ServiceID string    `json:"service_id,omitempty"`
	Reason    string    `json:"reason"`
	Actor     string    `json:"actor"`
	CreatedAt time.Time `json:"created_at"`
}

// CoordinationLease is the single-writer lease that lets exactly one autopilot
// coordinator instance run observation and planning cycles against one database.
type CoordinationLease struct {
	Name        string    `json:"name"`
	Holder      string    `json:"holder"`
	AcquiredAt  time.Time `json:"acquired_at"`
	HeartbeatAt time.Time `json:"heartbeat_at"`
	ExpiresAt   time.Time `json:"expires_at"`
}

// N8NInstalledWorkflow records what the zero-touch installer deployed so later runs can
// detect drift and never touch workflows that CLIVPN did not install itself.
type N8NInstalledWorkflow struct {
	Name            string    `json:"name"`
	RemoteID        string    `json:"remote_id"`
	Checksum        string    `json:"checksum"`
	WorkflowVersion string    `json:"workflow_version,omitempty"`
	Published       bool      `json:"published"`
	InstalledBy     string    `json:"installed_by"`
	InstalledAt     time.Time `json:"installed_at"`
	LastVerifiedAt  time.Time `json:"last_verified_at,omitempty"`
}

// AIRequestRecord is one advisory AI request counted against the operator request budget.
type AIRequestRecord struct {
	Day         string    `json:"day"`
	Kind        string    `json:"kind"`
	IncidentKey string    `json:"incident_key,omitempty"`
	Status      string    `json:"status"`
	CreatedAt   time.Time `json:"created_at"`
}

func migrateMilestone6(db *sql.DB) error {
	stmts := []string{
		`CREATE TABLE IF NOT EXISTS inbound_protections (
			id TEXT PRIMARY KEY,
			node_id TEXT NOT NULL,
			inbound_id INTEGER NOT NULL,
			service_id TEXT NOT NULL DEFAULT '',
			reason TEXT NOT NULL DEFAULT '',
			actor TEXT NOT NULL DEFAULT '',
			created_at INTEGER NOT NULL,
			UNIQUE (node_id, inbound_id)
		)`,
		`CREATE TABLE IF NOT EXISTS coordination_leases (
			name TEXT PRIMARY KEY,
			holder TEXT NOT NULL,
			acquired_at INTEGER NOT NULL,
			heartbeat_at INTEGER NOT NULL,
			expires_at INTEGER NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS n8n_installed_workflows (
			name TEXT PRIMARY KEY,
			remote_id TEXT NOT NULL DEFAULT '',
			checksum TEXT NOT NULL DEFAULT '',
			published INTEGER NOT NULL DEFAULT 0,
			installed_by TEXT NOT NULL DEFAULT '',
			installed_at INTEGER NOT NULL,
			last_verified_at INTEGER NOT NULL DEFAULT 0
		)`,
		`CREATE TABLE IF NOT EXISTS ai_request_log (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			day TEXT NOT NULL,
			kind TEXT NOT NULL,
			incident_key TEXT NOT NULL DEFAULT '',
			status TEXT NOT NULL,
			created_at INTEGER NOT NULL
		)`,
		`CREATE INDEX IF NOT EXISTS idx_ai_request_day ON ai_request_log (day, kind)`,
		`CREATE INDEX IF NOT EXISTS idx_ai_request_incident ON ai_request_log (kind, incident_key, created_at)`,
	}
	for _, stmt := range stmts {
		if _, err := db.Exec(stmt); err != nil {
			return fmt.Errorf("milestone6 schema: %w", err)
		}
	}
	return nil
}

// --- Manual Inbound Protection ---

func protectionID(nodeID string, inboundID int) string {
	return fmt.Sprintf("prot-%s-%d", strings.NewReplacer(" ", "-", "/", "-").Replace(strings.TrimSpace(nodeID)), inboundID)
}

// UpsertInboundProtection creates or refreshes a manual protection on one inbound.
func (s *Store) UpsertInboundProtection(p InboundProtection) error {
	if strings.TrimSpace(p.NodeID) == "" || p.InboundID <= 0 {
		return errors.New("node_id and a positive inbound_id are required")
	}
	if strings.TrimSpace(p.ID) == "" {
		p.ID = protectionID(p.NodeID, p.InboundID)
	}
	_, err := s.db.Exec(`INSERT INTO inbound_protections
		(id,node_id,inbound_id,service_id,reason,actor,created_at)
		VALUES (?,?,?,?,?,?,?)
		ON CONFLICT(node_id, inbound_id) DO UPDATE SET
			service_id=excluded.service_id, reason=excluded.reason, actor=excluded.actor`,
		p.ID, strings.TrimSpace(p.NodeID), p.InboundID, strings.TrimSpace(p.ServiceID),
		p.Reason, p.Actor, unixOrZero(p.CreatedAt))
	return err
}

// RemoveInboundProtection lifts a manual protection. Only an operator action calls this.
func (s *Store) RemoveInboundProtection(nodeID string, inboundID int) error {
	res, err := s.db.Exec(`DELETE FROM inbound_protections WHERE node_id=? AND inbound_id=?`,
		strings.TrimSpace(nodeID), inboundID)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return fmt.Errorf("no protection found for %s/%d", nodeID, inboundID)
	}
	return nil
}

func (s *Store) ListInboundProtections() ([]InboundProtection, error) {
	rows, err := s.db.Query(`SELECT id,node_id,inbound_id,service_id,reason,actor,created_at
		FROM inbound_protections ORDER BY created_at ASC, node_id ASC, inbound_id ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []InboundProtection
	for rows.Next() {
		var p InboundProtection
		var crAt int64
		if err := rows.Scan(&p.ID, &p.NodeID, &p.InboundID, &p.ServiceID, &p.Reason, &p.Actor, &crAt); err != nil {
			return nil, err
		}
		p.CreatedAt = timeFromUnix(crAt)
		out = append(out, p)
	}
	return out, rows.Err()
}

// IsInboundProtected reports whether an operator manually protected the inbound.
func (s *Store) IsInboundProtected(nodeID string, inboundID int) (bool, error) {
	var n int
	err := s.db.QueryRow(`SELECT COUNT(*) FROM inbound_protections WHERE node_id=? AND inbound_id=?`,
		strings.TrimSpace(nodeID), inboundID).Scan(&n)
	return n > 0, err
}

// --- Single-Writer Coordination Lease ---

// AcquireCoordinationLease takes or renews the named lease for holder. An unexpired lease
// held by a different holder is never stolen; the current holder is returned for reporting.
func (s *Store) AcquireCoordinationLease(l CoordinationLease, now time.Time) (bool, string, error) {
	if strings.TrimSpace(l.Name) == "" || strings.TrimSpace(l.Holder) == "" {
		return false, "", errors.New("lease name and holder are required")
	}
	res, err := s.db.Exec(`INSERT INTO coordination_leases (name,holder,acquired_at,heartbeat_at,expires_at)
		VALUES (?,?,?,?,?)
		ON CONFLICT(name) DO UPDATE SET
			holder=excluded.holder, acquired_at=excluded.acquired_at,
			heartbeat_at=excluded.heartbeat_at, expires_at=excluded.expires_at
		WHERE coordination_leases.expires_at < ? OR coordination_leases.holder = excluded.holder`,
		l.Name, l.Holder, unixOrZero(l.AcquiredAt), unixOrZero(l.HeartbeatAt), unixOrZero(l.ExpiresAt),
		unixOrZero(now))
	if err != nil {
		return false, "", err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, "", err
	}
	if n > 0 {
		return true, l.Holder, nil
	}
	holder, _, _, err := s.GetCoordinationLease(l.Name)
	return false, holder, err
}

// GetCoordinationLease returns the current holder of a lease and when that lease expires.
// Liveness is left to the caller so that it follows the caller's clock.
func (s *Store) GetCoordinationLease(name string) (holder string, expiresAt time.Time, found bool, err error) {
	var acquiredAt, exp int64
	err = s.db.QueryRow(`SELECT holder, acquired_at, expires_at FROM coordination_leases WHERE name=?`,
		strings.TrimSpace(name)).Scan(&holder, &acquiredAt, &exp)
	if errors.Is(err, sql.ErrNoRows) {
		return "", time.Time{}, false, nil
	}
	if err != nil {
		return "", time.Time{}, false, err
	}
	return holder, timeFromUnix(exp), true, nil
}

// ReleaseCoordinationLease drops a lease, but only when the caller is its holder.
func (s *Store) ReleaseCoordinationLease(name, holder string) error {
	_, err := s.db.Exec(`DELETE FROM coordination_leases WHERE name=? AND holder=?`,
		strings.TrimSpace(name), strings.TrimSpace(holder))
	return err
}

// --- Installed n8n Workflow State ---

func (s *Store) UpsertN8NInstalledWorkflow(w N8NInstalledWorkflow) error {
	if strings.TrimSpace(w.Name) == "" {
		return errors.New("workflow name is required")
	}
	_, err := s.db.Exec(`INSERT INTO n8n_installed_workflows
		(name,remote_id,checksum,workflow_version,published,installed_by,installed_at,last_verified_at)
		VALUES (?,?,?,?,?,?,?,?)
		ON CONFLICT(name) DO UPDATE SET
			remote_id=excluded.remote_id, checksum=excluded.checksum, workflow_version=excluded.workflow_version,
			published=excluded.published, installed_by=excluded.installed_by, installed_at=excluded.installed_at,
			last_verified_at=excluded.last_verified_at`,
		w.Name, w.RemoteID, w.Checksum, w.WorkflowVersion, boolInt(w.Published), w.InstalledBy,
		unixOrZero(w.InstalledAt), unixOrZero(w.LastVerifiedAt))
	return err
}

func (s *Store) ListN8NInstalledWorkflows() ([]N8NInstalledWorkflow, error) {
	rows, err := s.db.Query(`SELECT name,remote_id,checksum,workflow_version,published,installed_by,installed_at,last_verified_at
		FROM n8n_installed_workflows ORDER BY name ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []N8NInstalledWorkflow
	for rows.Next() {
		var w N8NInstalledWorkflow
		var published int
		var insAt, verAt int64
		if err := rows.Scan(&w.Name, &w.RemoteID, &w.Checksum, &w.WorkflowVersion, &published, &w.InstalledBy, &insAt, &verAt); err != nil {
			return nil, err
		}
		w.Published = published == 1
		w.InstalledAt = timeFromUnix(insAt)
		w.LastVerifiedAt = timeFromUnix(verAt)
		out = append(out, w)
	}
	return out, rows.Err()
}

// --- Advisory AI Request Ledger ---

func (s *Store) RecordAIRequest(r AIRequestRecord) error {
	if strings.TrimSpace(r.Day) == "" || strings.TrimSpace(r.Kind) == "" {
		return errors.New("day and kind are required")
	}
	_, err := s.db.Exec(`INSERT INTO ai_request_log (day,kind,incident_key,status,created_at) VALUES (?,?,?,?,?)`,
		r.Day, r.Kind, r.IncidentKey, firstNonEmptyStr(r.Status, "ok"), unixOrZero(r.CreatedAt))
	return err
}

// CountAIRequests counts recorded requests of one kind since the given instant.
func (s *Store) CountAIRequests(kind string, since time.Time) (int, error) {
	var n int
	err := s.db.QueryRow(`SELECT COUNT(*) FROM ai_request_log WHERE kind=? AND created_at>=?`,
		strings.TrimSpace(kind), unixOrZero(since)).Scan(&n)
	return n, err
}

// CountAIRequestsForIncident counts recorded requests for one incident episode since the instant.
func (s *Store) CountAIRequestsForIncident(kind, incidentKey string, since time.Time) (int, error) {
	var n int
	err := s.db.QueryRow(`SELECT COUNT(*) FROM ai_request_log WHERE kind=? AND incident_key=? AND created_at>=?`,
		strings.TrimSpace(kind), incidentKey, unixOrZero(since)).Scan(&n)
	return n, err
}

// --- Incident Episode Lookup ---

// FindOpenServiceIncident returns the most recent unresolved incident of one category for a
// service so a persisting fault keeps a single durable identity across probe cycles.
func (s *Store) FindOpenServiceIncident(serviceID, category string) (ServiceIncidentRecord, bool, error) {
	row := s.db.QueryRow(`SELECT incident_id,service_id,category,severity,status,summary,evidence_refs_json,isp_scope,
		isp_local_only,icmp_only,confirmation_count,first_detected_at,last_observed_at,evidence_expires_at,resolved_at,
		quarantined,quarantine_reason,diagnostic_report,ai_summary
		FROM service_incidents
		WHERE service_id=? AND category=? AND status NOT IN ('resolved','suppressed')
		ORDER BY last_observed_at DESC, first_detected_at DESC LIMIT 1`, serviceID, category)
	inc, err := scanServiceIncident(row)
	if errors.Is(err, sql.ErrNoRows) {
		return ServiceIncidentRecord{}, false, nil
	}
	if err != nil {
		return ServiceIncidentRecord{}, false, err
	}
	return inc, true, nil
}

// FindLatestRecoveryPlanForIncident returns the newest plan of one incident episode.
func (s *Store) FindLatestRecoveryPlanForIncident(incidentID string) (RecoveryPlanRecord, bool, error) {
	row := s.db.QueryRow(`SELECT plan_id,incident_id,service_id,root_cause,evidence_refs_json,authorized_scope,proposed_action,
		target_destination,target_hostname,expected_result,risk_level,verification_reqs_json,rollback_reqs_json,
		automation_mode,policy_eligible,rejection_reason,status,approved_by,approved_at,ai_review_note,created_at,expires_at
		FROM recovery_plans WHERE incident_id=? ORDER BY created_at DESC, plan_id DESC LIMIT 1`, incidentID)
	p, err := scanRecoveryPlan(row)
	if errors.Is(err, sql.ErrNoRows) {
		return RecoveryPlanRecord{}, false, nil
	}
	if err != nil {
		return RecoveryPlanRecord{}, false, err
	}
	return p, true, nil
}

// ResolveServiceIncidents closes unresolved incidents of a service that are no longer
// observed, except the listed incident, so recovered faults become resolved history. It
// returns how many incidents were closed.
func (s *Store) ResolveServiceIncidents(serviceID string, at time.Time, keepIncidentID string) (int64, error) {
	res, err := s.db.Exec(`UPDATE service_incidents
		SET status='resolved', resolved_at=?
		WHERE service_id=? AND status NOT IN ('resolved','suppressed','quarantined') AND incident_id<>?`,
		unixOrZero(at), serviceID, keepIncidentID)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// ExpireStaleRecoveryPlans closes plans whose time box has passed, so a stale decision can
// never be approved and the pending list only shows current decisions.
func (s *Store) ExpireStaleRecoveryPlans(now time.Time) error {
	_, err := s.db.Exec(`UPDATE recovery_plans SET status='expired'
		WHERE status IN ('proposed','awaiting_approval','approved') AND expires_at > 0 AND expires_at < ?`,
		unixOrZero(now))
	return err
}

// PruneMilestone6 removes advisory AI request ledger rows beyond retentionDays.
func (s *Store) PruneMilestone6(retentionDays int, now time.Time) error {
	if retentionDays <= 0 {
		retentionDays = 30
	}
	cutoff := now.AddDate(0, 0, -retentionDays).Unix()
	_, err := s.db.Exec(`DELETE FROM ai_request_log WHERE created_at < ?`, cutoff)
	return err
}

// SetAutomationModeTx atomically persists automation_mode, automation_mode_downgrade, and an
// accompanying audit event inside one SQLite transaction.
func (s *Store) SetAutomationModeTx(mode, downgradeReason string, ev AutomationAuditEvent) error {
	if strings.TrimSpace(ev.EventID) == "" {
		return errors.New("event_id is required")
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()

	if _, err := tx.Exec(`INSERT INTO settings (key,value) VALUES (?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value`,
		"automation_mode", mode); err != nil {
		return err
	}
	if _, err := tx.Exec(`INSERT INTO settings (key,value) VALUES (?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value`,
		"automation_mode_downgrade", downgradeReason); err != nil {
		return err
	}
	if _, err := tx.Exec(`INSERT INTO automation_audit_events
		(event_id,incident_id,operation_id,service_id,actor,event_type,summary,detail_redacted,created_at)
		VALUES (?,?,?,?,?,?,?,?,?)`,
		ev.EventID, ev.IncidentID, ev.OperationID, ev.ServiceID, ev.Actor, ev.EventType, ev.Summary, ev.DetailRedacted, unixOrZero(ev.CreatedAt)); err != nil {
		return err
	}
	return tx.Commit()
}

// SetSettingWithAuditTx atomically updates a settings key and records an audit event inside one transaction.
func (s *Store) SetSettingWithAuditTx(key, value string, ev AutomationAuditEvent) error {
	if strings.TrimSpace(key) == "" || strings.TrimSpace(ev.EventID) == "" {
		return errors.New("key and event_id are required")
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()

	if _, err := tx.Exec(`INSERT INTO settings (key,value) VALUES (?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value`,
		key, value); err != nil {
		return err
	}
	if _, err := tx.Exec(`INSERT INTO automation_audit_events
		(event_id,incident_id,operation_id,service_id,actor,event_type,summary,detail_redacted,created_at)
		VALUES (?,?,?,?,?,?,?,?,?)`,
		ev.EventID, ev.IncidentID, ev.OperationID, ev.ServiceID, ev.Actor, ev.EventType, ev.Summary, ev.DetailRedacted, unixOrZero(ev.CreatedAt)); err != nil {
		return err
	}
	return tx.Commit()
}
