package storage

import (
	"database/sql"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// NodeStaleThreshold is the unified heartbeat freshness window after which an
// online node agent is transitioned to stale.
const NodeStaleThreshold = 3 * time.Minute

// Canonical lifecycle statuses for managed fleet nodes.
const (
	NodeStatusRegistered     = "registered"
	NodeStatusOnline         = "online"
	NodeStatusStale          = "stale"
	NodeStatusIncompatible   = "incompatible"
	NodeStatusActionRequired = "action_required"
	NodeStatusUpgrading      = "upgrading"
	NodeStatusRollback       = "rollback"
)

// NodeAgentHeartbeat captures telemetry and identity health sent directly by an
// authenticated node agent (distinct from 3x-ui panel inventory discovery).
type NodeAgentHeartbeat struct {
	ID                     string
	Name                   string
	Addr                   string
	PortsObserved          int
	PPS                    float64
	CollectorStatus        string
	ScannerPacketsFiltered uint64
	AgentVersion           string
	Arch                   string
	OSInfo                 string
	CapabilitiesJSON       string
	HealthJSON             string
	DesiredVersion         string
	UpgradeState           string
	Status                 string
	StatusReason           string
	Online                 bool
	HeartbeatAt            time.Time
	EnrolledAt             time.Time
}

// NodeEnrollmentRecord is a single-use, short-lived enrollment credential
// stored only as a SHA-256 hash.
type NodeEnrollmentRecord struct {
	ID        string    `json:"id"`
	NodeID    string    `json:"node_id"`
	TokenHash string    `json:"-"`
	CreatedBy string    `json:"created_by,omitempty"`
	CreatedAt time.Time `json:"created_at"`
	ExpiresAt time.Time `json:"expires_at"`
	UsedAt    time.Time `json:"used_at,omitempty"`
	RevokedAt time.Time `json:"revoked_at,omitempty"`
}

// NodeCredentialRecord is a bound per-node API credential stored strictly by hash.
type NodeCredentialRecord struct {
	KeyID      string    `json:"key_id"`
	NodeID     string    `json:"node_id"`
	TokenHash  string    `json:"-"`
	CreatedAt  time.Time `json:"created_at"`
	LastUsedAt time.Time `json:"last_used_at,omitempty"`
	RevokedAt  time.Time `json:"revoked_at,omitempty"`
}

// NodeUpgradeRecord tracks a staged software upgrade rollout and health gate for one node.
type NodeUpgradeRecord struct {
	ID             string    `json:"id"`
	NodeID         string    `json:"node_id"`
	FromVersion    string    `json:"from_version,omitempty"`
	TargetVersion  string    `json:"target_version"`
	Arch           string    `json:"arch,omitempty"`
	ArtifactSHA256 string    `json:"artifact_sha256,omitempty"`
	State          string    `json:"state"` // queued | staged | verified | failed | rollback
	Detail         string    `json:"detail,omitempty"`
	CreatedAt      time.Time `json:"created_at"`
	UpdatedAt      time.Time `json:"updated_at"`
}

// SetupRunRecord persists the unified installation / setup lifecycle controller state.
type SetupRunRecord struct {
	RunID         string    `json:"run_id"`
	Mode          string    `json:"mode"`
	State         string    `json:"state"`
	Version       string    `json:"version"`
	DetectionJSON string    `json:"detection_json,omitempty"`
	StagesJSON    string    `json:"stages_json"`
	PrereqsJSON   string    `json:"prereqs_json,omitempty"`
	StartedAt     time.Time `json:"started_at"`
	UpdatedAt     time.Time `json:"updated_at"`
	CompletedAt   time.Time `json:"completed_at,omitempty"`
}

// MaintenanceEventRecord logs reconciliation, fleet, workflow, and repair history.
type MaintenanceEventRecord struct {
	ID        int64     `json:"id"`
	Timestamp time.Time `json:"timestamp"`
	Kind      string    `json:"kind"`
	Target    string    `json:"target,omitempty"`
	Status    string    `json:"status"`
	Summary   string    `json:"summary"`
	Detail    string    `json:"detail,omitempty"`
}

// AIReportRecord stores persisted advisory analyses and daily digests.
type AIReportRecord struct {
	ID                 int64     `json:"id"`
	Timestamp          time.Time `json:"timestamp"`
	Kind               string    `json:"kind"`   // on_demand | daily_digest | incident
	Source             string    `json:"source"` // ai | deterministic_fallback
	FallbackReason     string    `json:"fallback_reason,omitempty"`
	SummaryFA          string    `json:"summary_fa"`
	ReportJSON         string    `json:"report_json"`
	EvidenceConfidence string    `json:"evidence_confidence,omitempty"`
	IncidentID         string    `json:"incident_id,omitempty"`
}

const nodeSelectCols = `SELECT id, COALESCE(name,''), COALESCE(addr,''), COALESCE(last_heartbeat,0),
	COALESCE(online,0), COALESCE(ports_observed,0), COALESCE(pps,0), COALESCE(collector_status,''),
	COALESCE(scanner_packets_filtered,0), COALESCE(agent_version,''), COALESCE(arch,''),
	COALESCE(os_info,''), COALESCE(enrolled_at,0), COALESCE(last_agent_heartbeat,0),
	COALESCE(panel_seen_at,0), COALESCE(status,''), COALESCE(min_compat_version,''),
	COALESCE(capabilities_json,''), COALESCE(health_json,''), COALESCE(desired_version,''),
	COALESCE(upgrade_state,''), COALESCE(status_reason,'') FROM nodes`

func scanNodeRow(scan func(dest ...any) error) (Node, error) {
	var n Node
	var hb, enrolledAt, agentHB, panelSeen int64
	var online int
	if err := scan(
		&n.ID, &n.Name, &n.Addr, &hb, &online,
		&n.PortsObserved, &n.PPS, &n.CollectorStatus, &n.ScannerPacketsFiltered,
		&n.AgentVersion, &n.Arch, &n.OSInfo, &enrolledAt, &agentHB,
		&panelSeen, &n.Status, &n.MinCompatVersion, &n.CapabilitiesJSON,
		&n.HealthJSON, &n.DesiredVersion, &n.UpgradeState, &n.StatusReason,
	); err != nil {
		return Node{}, err
	}
	n.LastHeartbeat = timeFromUnix(hb)
	n.Online = online == 1
	n.EnrolledAt = timeFromUnix(enrolledAt)
	n.LastAgentHeartbeat = timeFromUnix(agentHB)
	n.PanelSeenAt = timeFromUnix(panelSeen)
	if n.Status == "" {
		if n.Online {
			n.Status = NodeStatusOnline
		} else {
			n.Status = NodeStatusRegistered
		}
	}
	return n, nil
}

func migrateV110(db *sql.DB) error {
	if err := ensureColumns(db, "nodes", []colDef{
		{name: "agent_version", ddl: "TEXT NOT NULL DEFAULT ''"},
		{name: "arch", ddl: "TEXT NOT NULL DEFAULT ''"},
		{name: "os_info", ddl: "TEXT NOT NULL DEFAULT ''"},
		{name: "enrolled_at", ddl: "INTEGER NOT NULL DEFAULT 0"},
		{name: "last_agent_heartbeat", ddl: "INTEGER NOT NULL DEFAULT 0"},
		{name: "panel_seen_at", ddl: "INTEGER NOT NULL DEFAULT 0"},
		{name: "status", ddl: "TEXT NOT NULL DEFAULT 'registered'"},
		{name: "min_compat_version", ddl: "TEXT NOT NULL DEFAULT ''"},
		{name: "capabilities_json", ddl: "TEXT NOT NULL DEFAULT ''"},
		{name: "health_json", ddl: "TEXT NOT NULL DEFAULT ''"},
		{name: "desired_version", ddl: "TEXT NOT NULL DEFAULT ''"},
		{name: "upgrade_state", ddl: "TEXT NOT NULL DEFAULT ''"},
		{name: "status_reason", ddl: "TEXT NOT NULL DEFAULT ''"},
	}); err != nil {
		return err
	}

	stmts := []string{
		`CREATE TABLE IF NOT EXISTS node_enrollments (
			id TEXT PRIMARY KEY,
			node_id TEXT NOT NULL,
			token_hash TEXT NOT NULL UNIQUE,
			created_by TEXT NOT NULL DEFAULT '',
			created_at INTEGER NOT NULL,
			expires_at INTEGER NOT NULL,
			used_at INTEGER NOT NULL DEFAULT 0,
			revoked_at INTEGER NOT NULL DEFAULT 0
		)`,
		`CREATE INDEX IF NOT EXISTS idx_node_enroll_node ON node_enrollments (node_id, expires_at)`,
		`CREATE TABLE IF NOT EXISTS node_credentials (
			key_id TEXT PRIMARY KEY,
			node_id TEXT NOT NULL,
			token_hash TEXT NOT NULL UNIQUE,
			created_at INTEGER NOT NULL,
			last_used_at INTEGER NOT NULL DEFAULT 0,
			revoked_at INTEGER NOT NULL DEFAULT 0
		)`,
		`CREATE INDEX IF NOT EXISTS idx_node_cred_node ON node_credentials (node_id, revoked_at)`,
		`CREATE TABLE IF NOT EXISTS node_seen_nonces (
			node_id TEXT NOT NULL,
			nonce TEXT NOT NULL,
			expires_at INTEGER NOT NULL,
			PRIMARY KEY (node_id, nonce)
		)`,
		`CREATE INDEX IF NOT EXISTS idx_node_nonce_exp ON node_seen_nonces (expires_at)`,
		`CREATE TABLE IF NOT EXISTS node_upgrades (
			id TEXT PRIMARY KEY,
			node_id TEXT NOT NULL,
			from_version TEXT NOT NULL DEFAULT '',
			target_version TEXT NOT NULL,
			arch TEXT NOT NULL DEFAULT '',
			artifact_sha256 TEXT NOT NULL DEFAULT '',
			state TEXT NOT NULL,
			detail TEXT NOT NULL DEFAULT '',
			created_at INTEGER NOT NULL,
			updated_at INTEGER NOT NULL
		)`,
		`CREATE INDEX IF NOT EXISTS idx_node_upgrades_node ON node_upgrades (node_id, created_at DESC)`,
		`CREATE TABLE IF NOT EXISTS setup_runs (
			run_id TEXT PRIMARY KEY,
			mode TEXT NOT NULL,
			state TEXT NOT NULL,
			version TEXT NOT NULL DEFAULT '',
			detection_json TEXT NOT NULL DEFAULT '',
			stages_json TEXT NOT NULL,
			prereqs_json TEXT NOT NULL DEFAULT '',
			started_at INTEGER NOT NULL,
			updated_at INTEGER NOT NULL,
			completed_at INTEGER NOT NULL DEFAULT 0
		)`,
		`CREATE TABLE IF NOT EXISTS maintenance_events (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			ts INTEGER NOT NULL,
			kind TEXT NOT NULL,
			target TEXT NOT NULL DEFAULT '',
			status TEXT NOT NULL,
			summary TEXT NOT NULL,
			detail TEXT NOT NULL DEFAULT ''
		)`,
		`CREATE INDEX IF NOT EXISTS idx_maint_ts ON maintenance_events (ts DESC, id DESC)`,
		`CREATE TABLE IF NOT EXISTS ai_reports (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			ts INTEGER NOT NULL,
			kind TEXT NOT NULL,
			source TEXT NOT NULL,
			fallback_reason TEXT NOT NULL DEFAULT '',
			summary_fa TEXT NOT NULL,
			report_json TEXT NOT NULL,
			evidence_confidence TEXT NOT NULL DEFAULT '',
			incident_id TEXT NOT NULL DEFAULT ''
		)`,
		`CREATE INDEX IF NOT EXISTS idx_ai_reports_kind_ts ON ai_reports (kind, ts DESC, id DESC)`,
	}
	for _, stmt := range stmts {
		if _, err := db.Exec(stmt); err != nil {
			return fmt.Errorf("v1.10.0 schema: %w", err)
		}
	}
	return nil
}

// GetNode returns a single node record by ID.
func (s *Store) GetNode(id string) (Node, error) {
	row := s.db.QueryRow(nodeSelectCols+` WHERE id=?`, strings.TrimSpace(id))
	return scanNodeRow(row.Scan)
}

// UpsertPanelDiscoveredNode records 3x-ui node inventory discovery without ever
// overwriting agent heartbeats, collector metrics, or online state of a real node agent.
func (s *Store) UpsertPanelDiscoveredNode(id, name, addr string, panelOnline bool, seenAt time.Time) error {
	id = strings.TrimSpace(id)
	if id == "" {
		return errors.New("node id is required")
	}
	if seenAt.IsZero() {
		seenAt = time.Now().UTC()
	}
	reason := "awaiting_agent_enrollment"
	if !panelOnline {
		reason = "panel_reported_offline"
	}
	_, err := s.db.Exec(`INSERT INTO nodes (
		id,name,addr,last_heartbeat,online,ports_observed,pps,collector_status,scanner_packets_filtered,
		panel_seen_at,status,status_reason
	) VALUES (?,?,?,0,0,0,0,'',0,?,'registered',?)
		ON CONFLICT(id) DO UPDATE SET
		name=CASE WHEN excluded.name!='' THEN excluded.name ELSE nodes.name END,
		addr=CASE WHEN excluded.addr!='' THEN excluded.addr ELSE nodes.addr END,
		panel_seen_at=excluded.panel_seen_at`,
		id, name, addr, unixOrZero(seenAt), reason)
	return err
}

// RecordNodeAgentHeartbeat updates live telemetry and version metadata from an
// authenticated node agent, preserving panel-supplied Name and Addr when present.
func (s *Store) RecordNodeAgentHeartbeat(h NodeAgentHeartbeat) error {
	id := strings.TrimSpace(h.ID)
	if id == "" {
		return errors.New("node id is required")
	}
	at := h.HeartbeatAt
	if at.IsZero() {
		at = time.Now().UTC()
	}
	status := strings.TrimSpace(h.Status)
	if status == "" {
		if h.Online {
			status = NodeStatusOnline
		} else {
			status = NodeStatusRegistered
		}
	}
	hbUnix := unixOrZero(at)
	enrolledUnix := unixOrZero(h.EnrolledAt)
	name := strings.TrimSpace(h.Name)
	if name == "" {
		name = id
	}
	_, err := s.db.Exec(`INSERT INTO nodes (
		id,name,addr,last_heartbeat,online,ports_observed,pps,collector_status,scanner_packets_filtered,
		agent_version,arch,os_info,enrolled_at,last_agent_heartbeat,status,capabilities_json,
		health_json,desired_version,upgrade_state,status_reason
	) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(id) DO UPDATE SET
		name=CASE WHEN COALESCE(nodes.name,'')!='' AND nodes.name!=nodes.id THEN nodes.name WHEN excluded.name!='' THEN excluded.name ELSE nodes.name END,
		addr=CASE WHEN COALESCE(nodes.addr,'')!='' AND nodes.addr!='local' THEN nodes.addr ELSE excluded.addr END,
		last_heartbeat=excluded.last_heartbeat,
		last_agent_heartbeat=excluded.last_agent_heartbeat,
		online=excluded.online,
		ports_observed=excluded.ports_observed,
		pps=excluded.pps,
		collector_status=excluded.collector_status,
		scanner_packets_filtered=excluded.scanner_packets_filtered,
		agent_version=CASE WHEN excluded.agent_version!='' THEN excluded.agent_version ELSE nodes.agent_version END,
		arch=CASE WHEN excluded.arch!='' THEN excluded.arch ELSE nodes.arch END,
		os_info=CASE WHEN excluded.os_info!='' THEN excluded.os_info ELSE nodes.os_info END,
		enrolled_at=CASE WHEN excluded.enrolled_at>0 THEN excluded.enrolled_at WHEN nodes.enrolled_at>0 THEN nodes.enrolled_at ELSE excluded.last_agent_heartbeat END,
		status=excluded.status,
		capabilities_json=CASE WHEN excluded.capabilities_json!='' THEN excluded.capabilities_json ELSE nodes.capabilities_json END,
		health_json=CASE WHEN excluded.health_json!='' THEN excluded.health_json ELSE nodes.health_json END,
		desired_version=CASE WHEN excluded.desired_version!='' THEN excluded.desired_version ELSE nodes.desired_version END,
		upgrade_state=CASE WHEN excluded.upgrade_state!='' THEN excluded.upgrade_state ELSE nodes.upgrade_state END,
		status_reason=excluded.status_reason`,
		id, name, h.Addr, hbUnix, boolInt(h.Online), h.PortsObserved, h.PPS, h.CollectorStatus, h.ScannerPacketsFiltered,
		h.AgentVersion, h.Arch, h.OSInfo, enrolledUnix, hbUnix, status, h.CapabilitiesJSON,
		h.HealthJSON, h.DesiredVersion, h.UpgradeState, h.StatusReason)
	return err
}

// SetNodeLifecycleStatus explicitly updates a node's lifecycle status and reason
// (e.g. action_required after credential revocation, upgrading, or rollback).
func (s *Store) SetNodeLifecycleStatus(nodeID, status, reason string, online bool) error {
	res, err := s.db.Exec(`UPDATE nodes SET status=?, status_reason=?, online=? WHERE id=?`,
		status, reason, boolInt(online), strings.TrimSpace(nodeID))
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err == nil && n == 0 {
		return sql.ErrNoRows
	}
	return nil
}

// SweepStaleNodes is the backward-compatible entry point used when no trusted local
// role configuration is available. The daemon and CLI call SweepStaleNodesWithPolicy.
func (s *Store) SweepStaleNodes(now time.Time, staleAfter time.Duration, minCompatVersion string) (int, error) {
	return s.SweepStaleNodesWithPolicy(now, "", staleAfter, minCompatVersion)
}

// SweepStaleNodesWithPolicy evaluates lifecycle from the shared role-aware heartbeat
// policy. Every write is conditional on the heartbeat that was evaluated, so a
// concurrent fresh observation is never overwritten by an older sweep.
func (s *Store) SweepStaleNodesWithPolicy(now time.Time, localNodeID string, staleAfter time.Duration, minCompatVersion string) (int, error) {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	if staleAfter <= 0 {
		staleAfter = NodeStaleThreshold
	}
	nodes, err := s.Nodes()
	if err != nil {
		return 0, err
	}
	updated := 0
	for _, n := range nodes {
		// Preserve terminal operator/upgrade alert states until cleared.
		if n.Status == NodeStatusActionRequired || n.Status == NodeStatusRollback || n.Status == NodeStatusUpgrading {
			continue
		}
		hb := ResolveNodeHeartbeat(n, localNodeID, now, staleAfter)
		if hb.Role != NodeRoleLocalPanel && hb.Role != NodeRoleRemoteAgent {
			// Explicit unknown/conflict role: never flip lifecycle from an unrelated
			// timestamp. Record why, conditionally.
			if hb.Reason != "" && n.StatusReason != hb.Reason {
				_, _ = s.db.Exec(`UPDATE nodes SET status_reason=? WHERE id=? AND COALESCE(status_reason,'')=?`,
					hb.Reason, n.ID, n.StatusReason)
			}
			continue
		}

		tsCond := "COALESCE(last_heartbeat,0)=?"
		if hb.HeartbeatSource == HeartbeatSourceAuthenticatedAgent {
			tsCond = "COALESCE(last_agent_heartbeat,0)=?"
		}
		ts := unixOrZero(hb.EffectiveAt)

		if hb.Stale {
			if hb.EffectiveAt.IsZero() {
				// A node that has never heartbeated is not evidence of an outage; keep its
				// lifecycle and record the missing observation instead.
				reason := hb.HeartbeatSource + " heartbeat missing"
				if n.StatusReason != reason {
					_, _ = s.db.Exec(`UPDATE nodes SET status_reason=? WHERE id=? AND COALESCE(status_reason,'')=?`,
						reason, n.ID, n.StatusReason)
				}
				continue
			}
			reason := fmt.Sprintf("%s heartbeat stale (%ds > %ds)", hb.HeartbeatSource, hb.AgeSeconds, int(staleAfter.Seconds()))
			res, uerr := s.db.Exec(`UPDATE nodes SET online=0,status=?,status_reason=?
				WHERE id=? AND status NOT IN (?,?,?) AND `+tsCond,
				NodeStatusStale, reason, n.ID, NodeStatusActionRequired, NodeStatusRollback, NodeStatusUpgrading, ts)
			if uerr != nil {
				return updated, uerr
			}
			if rows, _ := res.RowsAffected(); rows > 0 {
				updated++
			}
			continue
		}

		// Fresh evidence recovers a stale lifecycle state instead of leaving an
		// obsolete stale reason attached to an online node.
		if n.Status == NodeStatusStale {
			res, uerr := s.db.Exec(`UPDATE nodes SET online=1,status=?,status_reason='' WHERE id=? AND status=? AND `+tsCond,
				NodeStatusOnline, n.ID, NodeStatusStale, ts)
			if uerr != nil {
				return updated, uerr
			}
			if rows, _ := res.RowsAffected(); rows > 0 {
				updated++
			}
		}

		if minCompatVersion != "" && hb.Role == NodeRoleRemoteAgent && hb.AgentVersion != "" && CompareSemver(hb.AgentVersion, minCompatVersion) < 0 {
			if n.Status != NodeStatusIncompatible {
				res, uerr := s.db.Exec(`UPDATE nodes SET status=?, min_compat_version=?, status_reason=?
					WHERE id=? AND status NOT IN (?,?,?)`,
					NodeStatusIncompatible, minCompatVersion,
					fmt.Sprintf("agent %s < min compatible %s", hb.AgentVersion, minCompatVersion), n.ID,
					NodeStatusActionRequired, NodeStatusRollback, NodeStatusUpgrading)
				if uerr != nil {
					return updated, uerr
				}
				if rows, _ := res.RowsAffected(); rows > 0 {
					updated++
				}
			}
		} else if minCompatVersion != "" && n.MinCompatVersion != minCompatVersion {
			_, _ = s.db.Exec(`UPDATE nodes SET min_compat_version=? WHERE id=?`, minCompatVersion, n.ID)
		}
	}
	return updated, nil
}

// CompareSemver orders semantic versions with optional leading "v" and
// pre-release labels (v1.10.0-rc1 < v1.10.0).
func CompareSemver(a, b string) int {
	pa, preA := splitSemverParts(a)
	pb, preB := splitSemverParts(b)
	for i := 0; i < 3; i++ {
		if pa[i] != pb[i] {
			if pa[i] < pb[i] {
				return -1
			}
			return 1
		}
	}
	switch {
	case preA == preB:
		return 0
	case preA == "" && preB != "":
		return 1
	case preA != "" && preB == "":
		return -1
	default:
		partsA := strings.Split(preA, ".")
		partsB := strings.Split(preB, ".")
		n := len(partsA)
		if len(partsB) < n {
			n = len(partsB)
		}
		for i := 0; i < n; i++ {
			if partsA[i] == partsB[i] {
				continue
			}
			ai, errA := strconv.Atoi(partsA[i])
			bi, errB := strconv.Atoi(partsB[i])
			if errA == nil && errB == nil {
				if ai < bi {
					return -1
				}
				return 1
			}
			if partsA[i] < partsB[i] {
				return -1
			}
			return 1
		}
		if len(partsA) < len(partsB) {
			return -1
		}
		return 1
	}
}

func splitSemverParts(raw string) ([3]int, string) {
	v := strings.TrimPrefix(strings.TrimSpace(raw), "v")
	if i := strings.IndexByte(v, '+'); i >= 0 {
		v = v[:i]
	}
	var pre string
	if i := strings.IndexByte(v, '-'); i >= 0 {
		pre = v[i+1:]
		v = v[:i]
	}
	var out [3]int
	for i, part := range strings.SplitN(v, ".", 3) {
		if i > 2 {
			break
		}
		n, _ := strconv.Atoi(part)
		out[i] = n
	}
	return out, pre
}

// --- Node Enrollment & Credentials ---

func (s *Store) CreateNodeEnrollment(rec NodeEnrollmentRecord) error {
	if strings.TrimSpace(rec.ID) == "" || strings.TrimSpace(rec.NodeID) == "" || strings.TrimSpace(rec.TokenHash) == "" {
		return errors.New("id, node_id, and token_hash are required")
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`INSERT INTO node_enrollments
		(id,node_id,token_hash,created_by,created_at,expires_at,used_at,revoked_at)
		VALUES (?,?,?,?,?,?,0,0)`,
		rec.ID, strings.TrimSpace(rec.NodeID), strings.TrimSpace(rec.TokenHash), rec.CreatedBy,
		unixOrZero(rec.CreatedAt), unixOrZero(rec.ExpiresAt)); err != nil {
		return err
	}
	// Ensure node appears as registered in inventory if unseen before.
	if _, err := tx.Exec(`INSERT INTO nodes (
		id,name,addr,last_heartbeat,online,ports_observed,pps,collector_status,scanner_packets_filtered,
		status,status_reason
	) VALUES (?,?,'',0,0,0,0,'',0,'registered','awaiting_agent_enrollment')
		ON CONFLICT(id) DO NOTHING`,
		strings.TrimSpace(rec.NodeID), strings.TrimSpace(rec.NodeID)); err != nil {
		return err
	}
	return tx.Commit()
}

// ConsumeNodeEnrollment atomically validates and burns a single-use enrollment
// token bound to nodeID. Fails closed if missing, expired, revoked, already used,
// or bound to a different node_id.
func (s *Store) ConsumeNodeEnrollment(nodeID, tokenHash string, now time.Time) (NodeEnrollmentRecord, error) {
	nodeID = strings.TrimSpace(nodeID)
	tokenHash = strings.TrimSpace(tokenHash)
	if nodeID == "" || tokenHash == "" {
		return NodeEnrollmentRecord{}, errors.New("node_id and token_hash are required")
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	tx, err := s.db.Begin()
	if err != nil {
		return NodeEnrollmentRecord{}, err
	}
	defer tx.Rollback()
	res, err := tx.Exec(`UPDATE node_enrollments SET used_at=?
		WHERE node_id=? AND token_hash=? AND used_at=0 AND revoked_at=0 AND expires_at>?`,
		unixOrZero(now), nodeID, tokenHash, unixOrZero(now))
	if err != nil {
		return NodeEnrollmentRecord{}, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return NodeEnrollmentRecord{}, err
	}
	if n != 1 {
		return NodeEnrollmentRecord{}, sql.ErrNoRows
	}
	var rec NodeEnrollmentRecord
	var cAt, eAt, uAt, rAt int64
	row := tx.QueryRow(`SELECT id,node_id,token_hash,created_by,created_at,expires_at,used_at,revoked_at
		FROM node_enrollments WHERE token_hash=?`, tokenHash)
	if err := row.Scan(&rec.ID, &rec.NodeID, &rec.TokenHash, &rec.CreatedBy, &cAt, &eAt, &uAt, &rAt); err != nil {
		return NodeEnrollmentRecord{}, err
	}
	rec.CreatedAt = timeFromUnix(cAt)
	rec.ExpiresAt = timeFromUnix(eAt)
	rec.UsedAt = timeFromUnix(uAt)
	rec.RevokedAt = timeFromUnix(rAt)
	if err := tx.Commit(); err != nil {
		return NodeEnrollmentRecord{}, err
	}
	return rec, nil
}

// LookupActiveNodeEnrollmentByHash checks whether tokenHash corresponds to an
// unconsumed, unrevoked, unexpired enrollment token without consuming it.
// Intended solely for pre-enrollment artifact downloads (/dl/*).
func (s *Store) LookupActiveNodeEnrollmentByHash(tokenHash string, now time.Time) (NodeEnrollmentRecord, error) {
	tokenHash = strings.TrimSpace(tokenHash)
	if tokenHash == "" {
		return NodeEnrollmentRecord{}, errors.New("token_hash is required")
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	var rec NodeEnrollmentRecord
	var cAt, eAt, uAt, rAt int64
	row := s.db.QueryRow(`SELECT id,node_id,token_hash,created_by,created_at,expires_at,used_at,revoked_at
		FROM node_enrollments WHERE token_hash=? AND used_at=0 AND revoked_at=0 AND expires_at>? LIMIT 1`,
		tokenHash, unixOrZero(now))
	if err := row.Scan(&rec.ID, &rec.NodeID, &rec.TokenHash, &rec.CreatedBy, &cAt, &eAt, &uAt, &rAt); err != nil {
		return NodeEnrollmentRecord{}, err
	}
	rec.CreatedAt = timeFromUnix(cAt)
	rec.ExpiresAt = timeFromUnix(eAt)
	rec.UsedAt = timeFromUnix(uAt)
	rec.RevokedAt = timeFromUnix(rAt)
	return rec, nil
}

func (s *Store) ListNodeEnrollments(nodeID string) ([]NodeEnrollmentRecord, error) {
	q := `SELECT id,node_id,token_hash,created_by,created_at,expires_at,used_at,revoked_at FROM node_enrollments`
	var args []any
	if strings.TrimSpace(nodeID) != "" {
		q += ` WHERE node_id=?`
		args = append(args, strings.TrimSpace(nodeID))
	}
	q += ` ORDER BY created_at DESC, id DESC`
	rows, err := s.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []NodeEnrollmentRecord{}
	for rows.Next() {
		var rec NodeEnrollmentRecord
		var cAt, eAt, uAt, rAt int64
		if err := rows.Scan(&rec.ID, &rec.NodeID, &rec.TokenHash, &rec.CreatedBy, &cAt, &eAt, &uAt, &rAt); err != nil {
			return nil, err
		}
		rec.CreatedAt = timeFromUnix(cAt)
		rec.ExpiresAt = timeFromUnix(eAt)
		rec.UsedAt = timeFromUnix(uAt)
		rec.RevokedAt = timeFromUnix(rAt)
		out = append(out, rec)
	}
	return out, rows.Err()
}

func (s *Store) RevokeNodeEnrollments(nodeID string, now time.Time) error {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	_, err := s.db.Exec(`UPDATE node_enrollments SET revoked_at=? WHERE node_id=? AND used_at=0 AND revoked_at=0`,
		unixOrZero(now), strings.TrimSpace(nodeID))
	return err
}

func (s *Store) InsertNodeCredential(c NodeCredentialRecord) error {
	if strings.TrimSpace(c.KeyID) == "" || strings.TrimSpace(c.NodeID) == "" || strings.TrimSpace(c.TokenHash) == "" {
		return errors.New("key_id, node_id, and token_hash are required")
	}
	_, err := s.db.Exec(`INSERT INTO node_credentials (key_id,node_id,token_hash,created_at,last_used_at,revoked_at)
		VALUES (?,?,?,?,?,?)
		ON CONFLICT(token_hash) DO NOTHING`,
		strings.TrimSpace(c.KeyID), strings.TrimSpace(c.NodeID), strings.TrimSpace(c.TokenHash),
		unixOrZero(c.CreatedAt), unixOrZero(c.LastUsedAt), unixOrZero(c.RevokedAt))
	return err
}

func (s *Store) LookupActiveNodeCredentialByHash(tokenHash string) (NodeCredentialRecord, error) {
	var rec NodeCredentialRecord
	var cAt, lAt, rAt int64
	row := s.db.QueryRow(`SELECT key_id,node_id,token_hash,created_at,last_used_at,revoked_at
		FROM node_credentials WHERE token_hash=? AND revoked_at=0 LIMIT 1`, strings.TrimSpace(tokenHash))
	if err := row.Scan(&rec.KeyID, &rec.NodeID, &rec.TokenHash, &cAt, &lAt, &rAt); err != nil {
		return NodeCredentialRecord{}, err
	}
	rec.CreatedAt = timeFromUnix(cAt)
	rec.LastUsedAt = timeFromUnix(lAt)
	rec.RevokedAt = timeFromUnix(rAt)
	return rec, nil
}

func (s *Store) TouchNodeCredential(keyID string, at time.Time) error {
	if at.IsZero() {
		at = time.Now().UTC()
	}
	_, err := s.db.Exec(`UPDATE node_credentials SET last_used_at=? WHERE key_id=?`, unixOrZero(at), keyID)
	return err
}

func (s *Store) ListNodeCredentials(nodeID string) ([]NodeCredentialRecord, error) {
	q := `SELECT key_id,node_id,token_hash,created_at,last_used_at,revoked_at FROM node_credentials`
	var args []any
	if strings.TrimSpace(nodeID) != "" {
		q += ` WHERE node_id=?`
		args = append(args, strings.TrimSpace(nodeID))
	}
	q += ` ORDER BY created_at DESC, key_id DESC`
	rows, err := s.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []NodeCredentialRecord{}
	for rows.Next() {
		var rec NodeCredentialRecord
		var cAt, lAt, rAt int64
		if err := rows.Scan(&rec.KeyID, &rec.NodeID, &rec.TokenHash, &cAt, &lAt, &rAt); err != nil {
			return nil, err
		}
		rec.CreatedAt = timeFromUnix(cAt)
		rec.LastUsedAt = timeFromUnix(lAt)
		rec.RevokedAt = timeFromUnix(rAt)
		out = append(out, rec)
	}
	return out, rows.Err()
}

func (s *Store) RevokeNodeCredentials(nodeID string, now time.Time) error {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	_, err := s.db.Exec(`UPDATE node_credentials SET revoked_at=? WHERE node_id=? AND revoked_at=0`,
		unixOrZero(now), strings.TrimSpace(nodeID))
	return err
}

// --- Node Replay Protection ---

func (s *Store) RecordNodeNonceIfNew(nodeID, nonce string, expiresAt, now time.Time) (bool, error) {
	nodeID = strings.TrimSpace(nodeID)
	nonce = strings.TrimSpace(nonce)
	if nodeID == "" || nonce == "" {
		return false, errors.New("node_id and nonce are required")
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	if expiresAt.IsZero() {
		expiresAt = now.Add(5 * time.Minute)
	}
	tx, err := s.db.Begin()
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	_, _ = tx.Exec(`DELETE FROM node_seen_nonces WHERE expires_at<=?`, unixOrZero(now))
	res, err := tx.Exec(`INSERT OR IGNORE INTO node_seen_nonces (node_id,nonce,expires_at) VALUES (?,?,?)`,
		nodeID, nonce, unixOrZero(expiresAt))
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	if err := tx.Commit(); err != nil {
		return false, err
	}
	return n == 1, nil
}

func (s *Store) PruneNodeNonces(now time.Time) error {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	_, err := s.db.Exec(`DELETE FROM node_seen_nonces WHERE expires_at<=?`, unixOrZero(now))
	return err
}

// --- Node Upgrades ---

func (s *Store) CreateNodeUpgrade(u NodeUpgradeRecord) error {
	if strings.TrimSpace(u.ID) == "" || strings.TrimSpace(u.NodeID) == "" || strings.TrimSpace(u.TargetVersion) == "" {
		return errors.New("id, node_id, and target_version are required")
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`INSERT INTO node_upgrades
		(id,node_id,from_version,target_version,arch,artifact_sha256,state,detail,created_at,updated_at)
		VALUES (?,?,?,?,?,?,?,?,?,?)`,
		u.ID, u.NodeID, u.FromVersion, u.TargetVersion, u.Arch, u.ArtifactSHA256, u.State, u.Detail,
		unixOrZero(u.CreatedAt), unixOrZero(u.UpdatedAt)); err != nil {
		return err
	}
	_, _ = tx.Exec(`UPDATE nodes SET desired_version=?, upgrade_state=? WHERE id=?`, u.TargetVersion, u.State, u.NodeID)
	return tx.Commit()
}

func (s *Store) UpdateNodeUpgradeState(id, nodeID, state, detail string, at time.Time) error {
	if at.IsZero() {
		at = time.Now().UTC()
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	res, err := tx.Exec(`UPDATE node_upgrades SET state=?, detail=?, updated_at=? WHERE id=?`,
		state, detail, unixOrZero(at), id)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err == nil && n == 0 {
		return sql.ErrNoRows
	}
	nodeStatus := ""
	switch state {
	case "queued", "staged":
		nodeStatus = NodeStatusUpgrading
	case "rollback":
		nodeStatus = NodeStatusRollback
	case "failed":
		nodeStatus = NodeStatusActionRequired
	case "verified":
		nodeStatus = NodeStatusOnline
	}
	if nodeStatus != "" && strings.TrimSpace(nodeID) != "" {
		_, _ = tx.Exec(`UPDATE nodes SET upgrade_state=?, status=?, status_reason=? WHERE id=?`,
			state, nodeStatus, detail, strings.TrimSpace(nodeID))
	}
	return tx.Commit()
}

func (s *Store) LatestNodeUpgrade(nodeID string) (NodeUpgradeRecord, error) {
	row := s.db.QueryRow(`SELECT id,node_id,from_version,target_version,arch,artifact_sha256,state,detail,created_at,updated_at
		FROM node_upgrades WHERE node_id=? ORDER BY created_at DESC, id DESC LIMIT 1`, strings.TrimSpace(nodeID))
	var u NodeUpgradeRecord
	var cAt, uAt int64
	if err := row.Scan(&u.ID, &u.NodeID, &u.FromVersion, &u.TargetVersion, &u.Arch, &u.ArtifactSHA256, &u.State, &u.Detail, &cAt, &uAt); err != nil {
		return NodeUpgradeRecord{}, err
	}
	u.CreatedAt = timeFromUnix(cAt)
	u.UpdatedAt = timeFromUnix(uAt)
	return u, nil
}

func (s *Store) ListNodeUpgrades(nodeID string, limit int) ([]NodeUpgradeRecord, error) {
	if limit <= 0 {
		limit = 20
	}
	q := `SELECT id,node_id,from_version,target_version,arch,artifact_sha256,state,detail,created_at,updated_at FROM node_upgrades`
	var args []any
	if strings.TrimSpace(nodeID) != "" {
		q += ` WHERE node_id=?`
		args = append(args, strings.TrimSpace(nodeID))
	}
	q += ` ORDER BY created_at DESC, id DESC LIMIT ?`
	args = append(args, limit)
	rows, err := s.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []NodeUpgradeRecord{}
	for rows.Next() {
		var u NodeUpgradeRecord
		var cAt, uAt int64
		if err := rows.Scan(&u.ID, &u.NodeID, &u.FromVersion, &u.TargetVersion, &u.Arch, &u.ArtifactSHA256, &u.State, &u.Detail, &cAt, &uAt); err != nil {
			return nil, err
		}
		u.CreatedAt = timeFromUnix(cAt)
		u.UpdatedAt = timeFromUnix(uAt)
		out = append(out, u)
	}
	return out, rows.Err()
}

// --- Unified Setup Runs ---

func (s *Store) UpsertSetupRun(r SetupRunRecord) error {
	if strings.TrimSpace(r.RunID) == "" {
		return errors.New("run_id is required")
	}
	_, err := s.db.Exec(`INSERT INTO setup_runs
		(run_id,mode,state,version,detection_json,stages_json,prereqs_json,started_at,updated_at,completed_at)
		VALUES (?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(run_id) DO UPDATE SET
			mode=excluded.mode, state=excluded.state, version=excluded.version,
			detection_json=excluded.detection_json, stages_json=excluded.stages_json,
			prereqs_json=excluded.prereqs_json, updated_at=excluded.updated_at,
			completed_at=excluded.completed_at`,
		r.RunID, r.Mode, r.State, r.Version, r.DetectionJSON, r.StagesJSON, r.PrereqsJSON,
		unixOrZero(r.StartedAt), unixOrZero(r.UpdatedAt), unixOrZero(r.CompletedAt))
	return err
}

func (s *Store) LatestSetupRun() (SetupRunRecord, error) {
	row := s.db.QueryRow(`SELECT run_id,mode,state,version,detection_json,stages_json,prereqs_json,started_at,updated_at,completed_at
		FROM setup_runs ORDER BY updated_at DESC, rowid DESC LIMIT 1`)
	var r SetupRunRecord
	var sAt, uAt, cAt int64
	if err := row.Scan(&r.RunID, &r.Mode, &r.State, &r.Version, &r.DetectionJSON, &r.StagesJSON, &r.PrereqsJSON, &sAt, &uAt, &cAt); err != nil {
		return SetupRunRecord{}, err
	}
	r.StartedAt = timeFromUnix(sAt)
	r.UpdatedAt = timeFromUnix(uAt)
	r.CompletedAt = timeFromUnix(cAt)
	return r, nil
}

func (s *Store) ListSetupRuns(limit int) ([]SetupRunRecord, error) {
	if limit <= 0 {
		limit = 20
	}
	rows, err := s.db.Query(`SELECT run_id,mode,state,version,detection_json,stages_json,prereqs_json,started_at,updated_at,completed_at
		FROM setup_runs ORDER BY updated_at DESC, rowid DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []SetupRunRecord{}
	for rows.Next() {
		var r SetupRunRecord
		var sAt, uAt, cAt int64
		if err := rows.Scan(&r.RunID, &r.Mode, &r.State, &r.Version, &r.DetectionJSON, &r.StagesJSON, &r.PrereqsJSON, &sAt, &uAt, &cAt); err != nil {
			return nil, err
		}
		r.StartedAt = timeFromUnix(sAt)
		r.UpdatedAt = timeFromUnix(uAt)
		r.CompletedAt = timeFromUnix(cAt)
		out = append(out, r)
	}
	return out, rows.Err()
}

// --- Maintenance History ---

func (s *Store) RecordMaintenanceEvent(ev MaintenanceEventRecord) error {
	if ev.Timestamp.IsZero() {
		ev.Timestamp = time.Now().UTC()
	}
	_, err := s.db.Exec(`INSERT INTO maintenance_events (ts,kind,target,status,summary,detail) VALUES (?,?,?,?,?,?)`,
		unixOrZero(ev.Timestamp), ev.Kind, ev.Target, ev.Status, ev.Summary, ev.Detail)
	return err
}

func (s *Store) ListMaintenanceEvents(limit int) ([]MaintenanceEventRecord, error) {
	if limit <= 0 {
		limit = 30
	}
	rows, err := s.db.Query(`SELECT id,ts,kind,target,status,summary,detail FROM maintenance_events ORDER BY ts DESC, id DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []MaintenanceEventRecord{}
	for rows.Next() {
		var ev MaintenanceEventRecord
		var ts int64
		if err := rows.Scan(&ev.ID, &ts, &ev.Kind, &ev.Target, &ev.Status, &ev.Summary, &ev.Detail); err != nil {
			return nil, err
		}
		ev.Timestamp = timeFromUnix(ts)
		out = append(out, ev)
	}
	return out, rows.Err()
}

// --- Persisted AI Reports & Digests ---

func (s *Store) InsertAIReport(r AIReportRecord) error {
	if r.Timestamp.IsZero() {
		r.Timestamp = time.Now().UTC()
	}
	_, err := s.db.Exec(`INSERT INTO ai_reports
		(ts,kind,source,fallback_reason,summary_fa,report_json,evidence_confidence,incident_id)
		VALUES (?,?,?,?,?,?,?,?)`,
		unixOrZero(r.Timestamp), r.Kind, r.Source, r.FallbackReason, r.SummaryFA, r.ReportJSON, r.EvidenceConfidence, r.IncidentID)
	return err
}

func (s *Store) LatestAIReport(kind string) (AIReportRecord, error) {
	q := `SELECT id,ts,kind,source,fallback_reason,summary_fa,report_json,evidence_confidence,incident_id FROM ai_reports`
	var args []any
	if strings.TrimSpace(kind) != "" {
		q += ` WHERE kind=?`
		args = append(args, strings.TrimSpace(kind))
	}
	q += ` ORDER BY ts DESC, id DESC LIMIT 1`
	var r AIReportRecord
	var ts int64
	if err := s.db.QueryRow(q, args...).Scan(&r.ID, &ts, &r.Kind, &r.Source, &r.FallbackReason, &r.SummaryFA, &r.ReportJSON, &r.EvidenceConfidence, &r.IncidentID); err != nil {
		return AIReportRecord{}, err
	}
	r.Timestamp = timeFromUnix(ts)
	return r, nil
}

func (s *Store) ListAIReports(kind string, limit int) ([]AIReportRecord, error) {
	if limit <= 0 {
		limit = 20
	}
	q := `SELECT id,ts,kind,source,fallback_reason,summary_fa,report_json,evidence_confidence,incident_id FROM ai_reports`
	var args []any
	if strings.TrimSpace(kind) != "" {
		q += ` WHERE kind=?`
		args = append(args, strings.TrimSpace(kind))
	}
	q += ` ORDER BY ts DESC, id DESC LIMIT ?`
	args = append(args, limit)
	rows, err := s.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []AIReportRecord{}
	for rows.Next() {
		var r AIReportRecord
		var ts int64
		if err := rows.Scan(&r.ID, &ts, &r.Kind, &r.Source, &r.FallbackReason, &r.SummaryFA, &r.ReportJSON, &r.EvidenceConfidence, &r.IncidentID); err != nil {
			return nil, err
		}
		r.Timestamp = timeFromUnix(ts)
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *Store) PruneAIReports(keepPerKind int) error {
	if keepPerKind <= 0 {
		keepPerKind = 30
	}
	kinds := []string{"on_demand", "daily_digest", "incident", "incident_supervision"}
	for _, k := range kinds {
		if _, err := s.db.Exec(`DELETE FROM ai_reports WHERE kind=? AND id NOT IN (
			SELECT id FROM ai_reports WHERE kind=? ORDER BY ts DESC, id DESC LIMIT ?
		)`, k, k, keepPerKind); err != nil {
			return err
		}
	}
	return nil
}

// --- Lab Queue & Daily Budget Accounting ---

func (s *Store) CountPendingLabResearchJobs() (int, error) {
	var count int
	err := s.db.QueryRow(`SELECT COUNT(*) FROM lab_research_jobs WHERE status IN ('queued','running')`).Scan(&count)
	return count, err
}

func (s *Store) SumLabResearchBytesToday(now time.Time) (int64, error) {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	start := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, time.UTC).Unix()
	var total sql.NullInt64
	err := s.db.QueryRow(`SELECT SUM(CASE WHEN actual_bytes > estimated_bytes THEN actual_bytes ELSE estimated_bytes END)
		FROM lab_research_jobs WHERE created_at >= ? AND status != 'canceled'`, start).Scan(&total)
	if err != nil {
		return 0, err
	}
	return total.Int64, nil
}
