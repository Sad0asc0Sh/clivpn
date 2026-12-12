// Package storage persists anonymized telemetry in a pure-Go SQLite (WAL)
// database. No raw IP ever enters any struct or column in this package.
package storage

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	_ "modernc.org/sqlite"

	"clivpn/internal/stats"
)

// Bucket is the storage-side 1-minute bucket received from a collector
// (local or remote). Route fields contain geo attributes only.
type Bucket struct {
	NodeID    string `json:"node_id"`
	InboundID int    `json:"inbound_id"`
	Port      uint16 `json:"port"`
	Protocol  string `json:"protocol"`
	Transport string `json:"transport"`
	Security  string `json:"security,omitempty"`
	// Attribution is the inbound-attribution evidence state (measured_local,
	// unresolved_attribution, mixed, ...). It is never an ownership claim.
	Attribution         string    `json:"attribution,omitempty"`
	ASN                 uint      `json:"asn"`
	ISP                 string    `json:"isp"`
	Province            string    `json:"province"`
	WindowStart         time.Time `json:"window_start"`
	Attempts            int       `json:"total_attempts"`
	OK                  int       `json:"handshake_ok"`
	Fail                int       `json:"handshake_fail"`
	EarlyDrops          int       `json:"early_drops"`
	Samples             []float64 `json:"rtt_samples"`
	HandshakeSamples    []float64 `json:"handshake_samples,omitempty"`
	SessionDurations    []float64 `json:"session_durations_s,omitempty"`
	PeakConcurrentConns *int      `json:"peak_concurrent_conns,omitempty"`
	DataPkts            int       `json:"data_pkts,omitempty"`
	RetransPkts         int       `json:"retrans_pkts,omitempty"`
	ActiveFlows         int       `json:"active_flows,omitempty"`
	ThrottledFlows      int       `json:"throttled_flows,omitempty"`
	GoodputKBps         float64   `json:"goodput_kbps,omitempty"`
	UpDataPkts          int       `json:"up_data_pkts,omitempty"`
	UpRetransPkts       int       `json:"up_retrans_pkts,omitempty"`
	UpThrottledFlows    int       `json:"up_throttled_flows,omitempty"`
	UpGoodputKBps       float64   `json:"up_goodput_kbps,omitempty"`
	UDPAttempts         int       `json:"udp_attempts,omitempty"`
	UDPOK               int       `json:"udp_ok,omitempty"`
	UDPEarlyDrops       int       `json:"udp_early_drops,omitempty"`
	QUICInitialPkts     int       `json:"quic_initial_pkts,omitempty"`
	GoodputSamples      int       `json:"goodput_samples,omitempty"`
	UpGoodputSamples    int       `json:"up_goodput_samples,omitempty"`
}

// ProbeEvent mirrors collector.ProbeEvent for ingestion/storage.
type ProbeEvent struct {
	Time      time.Time `json:"time"`
	NodeID    string    `json:"node_id"`
	InboundID int       `json:"inbound_id"`
	Kind      string    `json:"kind"`
	Score     int       `json:"score"`
}

type Node struct {
	ID                     string    `json:"id"`
	Name                   string    `json:"name"`
	Addr                   string    `json:"addr"`
	LastHeartbeat          time.Time `json:"last_heartbeat"`
	Online                 bool      `json:"online"`
	PortsObserved          int       `json:"ports_observed"`
	PPS                    float64   `json:"pps"`
	CollectorStatus        string    `json:"collector_status"`
	ScannerPacketsFiltered uint64    `json:"scanner_packets_filtered,omitempty"`
	AgentVersion           string    `json:"agent_version,omitempty"`
	Arch                   string    `json:"arch,omitempty"`
	OSInfo                 string    `json:"os_info,omitempty"`
	EnrolledAt             time.Time `json:"enrolled_at,omitempty"`
	LastAgentHeartbeat     time.Time `json:"last_agent_heartbeat,omitempty"`
	PanelSeenAt            time.Time `json:"panel_seen_at,omitempty"`
	Status                 string    `json:"status,omitempty"`
	MinCompatVersion       string    `json:"min_compat_version,omitempty"`
	CapabilitiesJSON       string    `json:"capabilities_json,omitempty"`
	HealthJSON             string    `json:"health_json,omitempty"`
	DesiredVersion         string    `json:"desired_version,omitempty"`
	UpgradeState           string    `json:"upgrade_state,omitempty"`
	StatusReason           string    `json:"status_reason,omitempty"`
}

type Inbound struct {
	ID        int    `json:"id"`
	NodeID    string `json:"node_id"`
	Port      uint16 `json:"port"`
	Protocol  string `json:"protocol"`
	Transport string `json:"transport"`
	Security  string `json:"security"`
	Tag       string `json:"tag"`
	Direct    bool   `json:"direct"`
	// SourceKey identifies the authoritative snapshot that observed this row. Empty on
	// legacy rows written before source-scoped reconciliation.
	SourceKey string `json:"source_key,omitempty"`
	// Stale marks a tombstoned inventory row that no authoritative source currently
	// observes. Tombstones keep identity and history; current queries exclude them.
	Stale       bool      `json:"stale,omitempty"`
	StaleSince  time.Time `json:"stale_since,omitempty"`
	StaleReason string    `json:"stale_reason,omitempty"`
	LastSeenAt  time.Time `json:"last_seen_at,omitempty"`
}

// Canonical tombstone reasons. A superseded row is a retired identity for an
// inbound ID that is still current elsewhere, never a missing inbound.
const (
	InboundStaleMissingUpstream  = "missing_upstream"
	InboundStaleSuperseded       = "superseded"
	InboundStaleOrphanedClaim    = "orphaned_claim"
	InboundStaleLegacyUnverified = "legacy_unverified"
)

// InboundReconcileScope bounds reconciliation to one authoritative source and to a
// snapshot the caller can prove is complete.
type InboundReconcileScope struct {
	SourceKey string
	// Complete must be true only when the source returned the full inbound list.
	Complete bool
	// AdoptLegacy allows pre-source rows for observed IDs to be assigned to this source.
	// It is only honored while no other source exists.
	AdoptLegacy bool
	// StaleAfter retires unobserved rows whose newest source claim is older than this
	// retention window. Zero uses DefaultInboundClaimRetention. Retired rows are
	// tombstoned, never hard-deleted.
	StaleAfter time.Duration
}

// DefaultInboundClaimRetention is how long an unrefreshed source claim keeps an
// inbound row current. Older claims become tombstones, never hard deletes.
const DefaultInboundClaimRetention = 7 * 24 * time.Hour

const schema = `
CREATE TABLE IF NOT EXISTS nodes (
	id TEXT PRIMARY KEY, name TEXT, addr TEXT,
	last_heartbeat INTEGER, online INTEGER,
	ports_observed INTEGER, pps REAL, collector_status TEXT,
	scanner_packets_filtered INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS inbounds (
	id INTEGER, node_id TEXT, port INTEGER, protocol TEXT, transport TEXT,
	security TEXT, tag TEXT, direct INTEGER, source_key TEXT NOT NULL DEFAULT '',
	stale INTEGER NOT NULL DEFAULT 0, stale_since INTEGER NOT NULL DEFAULT 0,
	stale_reason TEXT NOT NULL DEFAULT '', last_seen_at INTEGER NOT NULL DEFAULT 0,
	PRIMARY KEY (id, node_id)
);
CREATE TABLE IF NOT EXISTS route_metrics_5m (
	window_start INTEGER, node_id TEXT, inbound_id INTEGER, port INTEGER,
	protocol TEXT, transport TEXT, asn INTEGER, isp TEXT, province TEXT,
	attempts INTEGER, handshake_ok INTEGER, handshake_fail INTEGER, early_drops INTEGER,
	rtt_samples TEXT, rtt_p50 REAL, rtt_p95 REAL,
	security TEXT NOT NULL DEFAULT '',
	data_pkts INTEGER NOT NULL DEFAULT 0,
	retrans_pkts INTEGER NOT NULL DEFAULT 0,
	active_flows INTEGER NOT NULL DEFAULT 0,
	throttled_flows INTEGER NOT NULL DEFAULT 0,
	goodput_kbps REAL NOT NULL DEFAULT 0,
	up_data_pkts INTEGER NOT NULL DEFAULT 0,
	up_retrans_pkts INTEGER NOT NULL DEFAULT 0,
	up_throttled_flows INTEGER NOT NULL DEFAULT 0,
	up_goodput_kbps REAL NOT NULL DEFAULT 0,
	attribution TEXT NOT NULL DEFAULT '',
	PRIMARY KEY (window_start, node_id, inbound_id, port, protocol, transport, asn, isp, province)
);
CREATE TABLE IF NOT EXISTS probe_events (
	ts INTEGER, node_id TEXT, inbound_id INTEGER, kind TEXT, score INTEGER
);
CREATE INDEX IF NOT EXISTS idx_probe_ts ON probe_events (ts);
CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT);
CREATE TABLE IF NOT EXISTS isp_rankings (
	asn INTEGER, province TEXT, node_id TEXT, inbound_id INTEGER,
	score REAL, success_rate REAL, p50_rtt REAL, early_drop_rate REAL,
	updated_at INTEGER, expires_at INTEGER,
	PRIMARY KEY (asn, province, node_id, inbound_id)
);
CREATE TABLE IF NOT EXISTS alerts_log (
	id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER, kind TEXT,
	node_id TEXT, inbound_id INTEGER, asn INTEGER, province TEXT,
	message TEXT, alternatives TEXT
);
CREATE INDEX IF NOT EXISTS idx_alerts_ts ON alerts_log (ts);
CREATE TABLE IF NOT EXISTS alert_cooldowns (
	key TEXT PRIMARY KEY, last_sent INTEGER
);
CREATE TABLE IF NOT EXISTS remediation_log (
	id INTEGER PRIMARY KEY AUTOINCREMENT, created_at INTEGER,
	node_id TEXT, inbound_id INTEGER, action TEXT,
	before_json TEXT, after_json TEXT, status TEXT, applied_by TEXT
);
CREATE TABLE IF NOT EXISTS inbound_locks (
	node_id TEXT NOT NULL, inbound_id INTEGER NOT NULL,
	owner_id TEXT NOT NULL, operation_id TEXT NOT NULL, lease_token TEXT NOT NULL,
	acquired_at INTEGER NOT NULL, expires_at INTEGER NOT NULL, heartbeat_at INTEGER NOT NULL,
	PRIMARY KEY (node_id, inbound_id)
);
CREATE TABLE IF NOT EXISTS remediation_transitions (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	operation_id TEXT NOT NULL, from_state TEXT, to_state TEXT NOT NULL,
	at INTEGER NOT NULL, reason TEXT, detail TEXT
);
CREATE INDEX IF NOT EXISTS idx_transitions_operation ON remediation_transitions (operation_id, id);
`

const maxSamples = 1024

type Store struct {
	db *sql.DB
}

func Open(path string) (*Store, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return nil, err
	}
	dsn := path + "?_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)&_pragma=synchronous(NORMAL)&_pragma=foreign_keys(1)"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1) // modernc.org/sqlite: serialize writers
	if _, err := db.Exec(schema); err != nil {
		db.Close()
		return nil, fmt.Errorf("schema: %w", err)
	}
	// The inbound lifecycle migration is additive, but it still rewrites
	// tombstones and sync counters. Keep one consistent pre-migration snapshot so
	// an operator can roll back by restoring the file.
	if err := backupBeforeLifecycleMigration(db, path); err != nil {
		db.Close()
		return nil, fmt.Errorf("pre-migration backup: %w", err)
	}
	if err := migrate(db); err != nil {
		db.Close()
		return nil, fmt.Errorf("migrate: %w", err)
	}
	// The database holds node credentials, audit events, and AI reports. Restrict it to
	// the service account; SQLite creates WAL/SHM sidecars with the same mode. Best effort
	// because Windows only models the read-only attribute and some filesystems reject chmod.
	_ = os.Chmod(path, 0o600)
	return &Store{db: db}, nil
}

type colDef struct {
	name string
	ddl  string
}

// backupBeforeLifecycleMigration creates one consistent SQLite snapshot before
// additive lifecycle columns are applied to an existing database. Fresh databases
// already have the columns and need no backup. Rollback is restoring the file.
func backupBeforeLifecycleMigration(db *sql.DB, path string) error {
	if db == nil || strings.TrimSpace(path) == "" || path == ":memory:" || strings.Contains(path, "mode=memory") {
		return nil
	}
	needed := false
	for _, req := range []struct{ table, column string }{
		{"inbounds", "stale"},
		{"inbound_digital_twins", "exclude_from_sub_known"},
		{"infra_sync_status", "stale_records"},
	} {
		exists, has := tableHasColumn(db, req.table, req.column)
		if exists && !has {
			needed = true
			break
		}
	}
	if !needed {
		return nil
	}
	backup := path + ".pre-lifecycle.bak"
	if _, err := os.Stat(backup); err == nil {
		return nil // keep the first rollback point
	}
	if _, err := os.Stat(path); err != nil {
		return nil
	}
	escaped := strings.ReplaceAll(backup, "'", "''")
	_, err := db.Exec(`VACUUM INTO '` + escaped + `'`)
	return err
}

func tableHasColumn(db *sql.DB, table, column string) (exists, has bool) {
	rows, err := db.Query("PRAGMA table_info(" + table + ")")
	if err != nil {
		return false, false
	}
	defer rows.Close()
	for rows.Next() {
		var cid int
		var name, colType string
		var notNull, pk int
		var dflt sql.NullString
		if err := rows.Scan(&cid, &name, &colType, &notNull, &dflt, &pk); err != nil {
			return true, false
		}
		exists = true
		if name == column {
			has = true
		}
	}
	return exists, has
}

func migrate(db *sql.DB) error {
	if err := ensureColumns(db, "route_metrics_5m", []colDef{
		{name: "security", ddl: "TEXT NOT NULL DEFAULT ''"},
		{name: "data_pkts", ddl: "INTEGER NOT NULL DEFAULT 0"},
		{name: "retrans_pkts", ddl: "INTEGER NOT NULL DEFAULT 0"},
		{name: "active_flows", ddl: "INTEGER NOT NULL DEFAULT 0"},
		{name: "throttled_flows", ddl: "INTEGER NOT NULL DEFAULT 0"},
		{name: "goodput_kbps", ddl: "REAL NOT NULL DEFAULT 0"},
		{name: "up_data_pkts", ddl: "INTEGER NOT NULL DEFAULT 0"},
		{name: "up_retrans_pkts", ddl: "INTEGER NOT NULL DEFAULT 0"},
		{name: "up_throttled_flows", ddl: "INTEGER NOT NULL DEFAULT 0"},
		{name: "up_goodput_kbps", ddl: "REAL NOT NULL DEFAULT 0"},
		{name: "handshake_samples", ddl: "TEXT NOT NULL DEFAULT ''"},
		{name: "handshake_p50", ddl: "REAL NOT NULL DEFAULT 0"},
		{name: "handshake_p95", ddl: "REAL NOT NULL DEFAULT 0"},
		{name: "session_durations", ddl: "TEXT NOT NULL DEFAULT ''"},
		{name: "peak_concurrent_conns", ddl: "INTEGER NOT NULL DEFAULT -1"},
	}); err != nil {
		return err
	}
	if err := ensureColumns(db, "nodes", []colDef{
		{name: "scanner_packets_filtered", ddl: "INTEGER NOT NULL DEFAULT 0"},
	}); err != nil {
		return err
	}
	if err := ensureColumns(db, "inbounds", []colDef{
		{name: "source_key", ddl: "TEXT NOT NULL DEFAULT ''"},
		{name: "stale", ddl: "INTEGER NOT NULL DEFAULT 0"},
		{name: "stale_since", ddl: "INTEGER NOT NULL DEFAULT 0"},
		{name: "stale_reason", ddl: "TEXT NOT NULL DEFAULT ''"},
		{name: "last_seen_at", ddl: "INTEGER NOT NULL DEFAULT 0"},
	}); err != nil {
		return err
	}
	if _, err := db.Exec(`CREATE INDEX IF NOT EXISTS idx_inbounds_current ON inbounds (stale, node_id, id)`); err != nil {
		return err
	}
	if err := ensureColumns(db, "route_metrics_5m", []colDef{
		{name: "attribution", ddl: "TEXT NOT NULL DEFAULT ''"},
		{name: "udp_attempts", ddl: "INTEGER NOT NULL DEFAULT 0"},
		{name: "udp_ok", ddl: "INTEGER NOT NULL DEFAULT 0"},
		{name: "udp_early_drops", ddl: "INTEGER NOT NULL DEFAULT 0"},
		{name: "quic_initial_pkts", ddl: "INTEGER NOT NULL DEFAULT 0"},
		{name: "goodput_samples", ddl: "INTEGER NOT NULL DEFAULT 0"},
		{name: "up_goodput_samples", ddl: "INTEGER NOT NULL DEFAULT 0"},
	}); err != nil {
		return err
	}
	if err := migrateRemediation(db); err != nil {
		return err
	}
	if err := migrateBenchmark(db); err != nil {
		return err
	}
	if err := migrateMilestone3(db); err != nil {
		return err
	}
	if err := migrateMilestone4(db); err != nil {
		return err
	}
	if err := migrateMilestone5(db); err != nil {
		return err
	}
	if err := migrateDNSInventory(db); err != nil {
		return err
	}
	if err := migrateInfraInventory(db); err != nil {
		return err
	}
	if err := migrateInfraSync(db); err != nil {
		return err
	}
	if err := migrateMilestone6(db); err != nil {
		return err
	}
	if err := migratePerfTelemetry(db); err != nil {
		return err
	}
	if err := migrateOrchestrationPhase6(db); err != nil {
		return err
	}
	if err := migrateDecisionMemory(db); err != nil {
		return err
	}
	if err := migrateInventoryAssociations(db); err != nil {
		return err
	}
	if err := migrateInboundClaims(db); err != nil {
		return err
	}
	if err := migrateCapacityHistory(db); err != nil {
		return err
	}
	if err := migrateV110(db); err != nil {
		return err
	}
	if err := migrateReliability(db); err != nil {
		return err
	}
	return migrateHeartbeatReconciliation(db)
}

// migrateHeartbeatReconciliation clears historical synthetic agent timestamps on
// confirmed local panel-host nodes (addr=local, no enrollment, no agent version, and a
// local heartbeat at least as recent). Remote agent metadata and every other table are
// untouched. The statement is idempotent: after the first run no row matches.
func migrateHeartbeatReconciliation(db *sql.DB) error {
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`UPDATE nodes SET
		last_agent_heartbeat=0,
		status_reason=CASE WHEN status_reason LIKE 'agent heartbeat stale%' THEN '' ELSE status_reason END
		WHERE addr='local'
		  AND COALESCE(enrolled_at,0)=0
		  AND COALESCE(agent_version,'')=''
		  AND COALESCE(last_agent_heartbeat,0)>0
		  AND COALESCE(last_heartbeat,0)>=COALESCE(last_agent_heartbeat,0)`); err != nil {
		return err
	}
	return tx.Commit()
}

// migrateRemediation adds the Milestone 1 remediation safety columns.
//
// Every column is nullable (or defaulted) so existing rows and existing
// databases are preserved unchanged. Legacy rows therefore keep a NULL
// snapshot_schema_version and are never treated as restorable full snapshots.
func migrateRemediation(db *sql.DB) error {
	if err := ensureColumns(db, "remediation_log", []colDef{
		{name: "updated_at", ddl: "INTEGER NOT NULL DEFAULT 0"},
		{name: "actor", ddl: "TEXT"},
		{name: "operation_id", ddl: "TEXT"},
		{name: "before_sha256", ddl: "TEXT"},
		{name: "after_sha256", ddl: "TEXT"},
		{name: "before_revision", ddl: "TEXT"},
		{name: "observed_revision", ddl: "TEXT"},
		{name: "restored_revision", ddl: "TEXT"},
		{name: "snapshot_schema_version", ddl: "INTEGER"},
		{name: "snapshot_key_id", ddl: "TEXT"},
		{name: "verified_at", ddl: "INTEGER NOT NULL DEFAULT 0"},
		{name: "rollback_verified_at", ddl: "INTEGER NOT NULL DEFAULT 0"},
		{name: "expires_at", ddl: "INTEGER NOT NULL DEFAULT 0"},
		{name: "error_code", ddl: "TEXT"},
		{name: "error_detail", ddl: "TEXT"},
		{name: "attempt_count", ddl: "INTEGER NOT NULL DEFAULT 0"},
		{name: "lifecycle_stage", ddl: "TEXT NOT NULL DEFAULT ''"},
		{name: "impact_json", ddl: "TEXT NOT NULL DEFAULT ''"},
		{name: "port_plan_json", ddl: "TEXT NOT NULL DEFAULT ''"},
		{name: "authorization_ref", ddl: "TEXT NOT NULL DEFAULT ''"},
		{name: "lab_run_id", ddl: "TEXT NOT NULL DEFAULT ''"},
		{name: "service_health_verified_at", ddl: "INTEGER NOT NULL DEFAULT 0"},
		{name: "service_health_status", ddl: "TEXT NOT NULL DEFAULT ''"},
	}); err != nil {
		return err
	}
	// A unique index (rather than a UNIQUE column) keeps repeated migration
	// runs idempotent and still allows many legacy rows with a NULL id.
	if _, err := db.Exec(`CREATE UNIQUE INDEX IF NOT EXISTS idx_remediation_operation_id
		ON remediation_log (operation_id) WHERE operation_id IS NOT NULL`); err != nil {
		return err
	}
	if _, err := db.Exec(`CREATE INDEX IF NOT EXISTS idx_remediation_inbound
		ON remediation_log (node_id, inbound_id, status)`); err != nil {
		return err
	}
	if _, err := db.Exec(`CREATE TABLE IF NOT EXISTS inbound_locks (
		node_id TEXT NOT NULL, inbound_id INTEGER NOT NULL,
		owner_id TEXT NOT NULL, operation_id TEXT NOT NULL, lease_token TEXT NOT NULL,
		acquired_at INTEGER NOT NULL, expires_at INTEGER NOT NULL, heartbeat_at INTEGER NOT NULL,
		PRIMARY KEY (node_id, inbound_id)
	)`); err != nil {
		return err
	}
	if _, err := db.Exec(`CREATE TABLE IF NOT EXISTS remediation_transitions (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		operation_id TEXT NOT NULL, from_state TEXT, to_state TEXT NOT NULL,
		at INTEGER NOT NULL, reason TEXT, detail TEXT
	)`); err != nil {
		return err
	}
	if err := ensureColumns(db, "remediation_transitions", []colDef{
		{name: "from_stage", ddl: "TEXT NOT NULL DEFAULT ''"},
		{name: "to_stage", ddl: "TEXT NOT NULL DEFAULT ''"},
	}); err != nil {
		return err
	}
	_, err := db.Exec(`CREATE INDEX IF NOT EXISTS idx_transitions_operation
		ON remediation_transitions (operation_id, id)`)
	return err
}

func ensureColumns(db *sql.DB, table string, cols []colDef) error {
	rows, err := db.Query("PRAGMA table_info(" + table + ")")
	if err != nil {
		return err
	}
	have := map[string]bool{}
	for rows.Next() {
		var cid int
		var name, colType string
		var notNull, pk int
		var dflt sql.NullString
		if err := rows.Scan(&cid, &name, &colType, &notNull, &dflt, &pk); err != nil {
			rows.Close()
			return err
		}
		have[name] = true
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return err
	}
	// Close before running ALTER TABLE because MaxOpenConns is 1.
	rows.Close()

	for _, c := range cols {
		if have[c.name] {
			continue
		}
		if _, err := db.Exec(fmt.Sprintf("ALTER TABLE %s ADD COLUMN %s %s", table, c.name, c.ddl)); err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) Close() error { return s.db.Close() }

// MergeBuckets folds 1-minute buckets into 5-minute rollup rows. RTT samples
// are merged (capped) and percentiles recomputed exactly over the sample set.
func (s *Store) MergeBuckets(buckets []Bucket) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, b := range buckets {
		w := b.WindowStart.Truncate(5 * time.Minute).Unix()
		var existing, existingHS, existingDur sql.NullString
		var oldSec, oldAttribution string
		var a, ok, f, e, oldData, oldRetrans, oldActive, oldThrottled int
		var oldUpData, oldUpRetrans, oldUpThrottled int
		var oldUDPAtt, oldUDPOK, oldUDPEarly, oldQUICInit, oldGPSamples, oldUpGPSamples int
		var oldPeak int = -1
		var oldGoodput, oldUpGoodput float64
		err := tx.QueryRow(`SELECT attempts, handshake_ok, handshake_fail, early_drops, rtt_samples,
			COALESCE(handshake_samples,''), COALESCE(session_durations,''), COALESCE(peak_concurrent_conns,-1),
			COALESCE(security,''), COALESCE(data_pkts,0), COALESCE(retrans_pkts,0),
			COALESCE(active_flows,0), COALESCE(throttled_flows,0), COALESCE(goodput_kbps,0),
			COALESCE(up_data_pkts,0), COALESCE(up_retrans_pkts,0),
			COALESCE(up_throttled_flows,0), COALESCE(up_goodput_kbps,0), COALESCE(attribution,''),
			COALESCE(udp_attempts,0), COALESCE(udp_ok,0), COALESCE(udp_early_drops,0),
			COALESCE(quic_initial_pkts,0), COALESCE(goodput_samples,0), COALESCE(up_goodput_samples,0)
			FROM route_metrics_5m WHERE window_start=? AND node_id=? AND inbound_id=? AND port=?
			AND protocol=? AND transport=? AND asn=? AND isp=? AND province=?`,
			w, b.NodeID, b.InboundID, b.Port, b.Protocol, b.Transport, b.ASN, b.ISP, b.Province).
			Scan(&a, &ok, &f, &e, &existing, &existingHS, &existingDur, &oldPeak,
				&oldSec, &oldData, &oldRetrans, &oldActive, &oldThrottled, &oldGoodput,
				&oldUpData, &oldUpRetrans, &oldUpThrottled, &oldUpGoodput, &oldAttribution,
				&oldUDPAtt, &oldUDPOK, &oldUDPEarly, &oldQUICInit, &oldGPSamples, &oldUpGPSamples)
		if err != nil && err != sql.ErrNoRows {
			return err
		}
		samples := b.Samples
		if existing.Valid && existing.String != "" {
			var old []float64
			if json.Unmarshal([]byte(existing.String), &old) == nil {
				samples = append(old, samples...)
			}
		}
		if len(samples) > maxSamples {
			samples = samples[len(samples)-maxSamples:]
		}
		sb, _ := json.Marshal(samples)

		hsSamples := append([]float64(nil), b.HandshakeSamples...)
		if existingHS.Valid && existingHS.String != "" {
			var old []float64
			if json.Unmarshal([]byte(existingHS.String), &old) == nil {
				hsSamples = append(old, hsSamples...)
			}
		}
		if len(hsSamples) > maxSamples {
			hsSamples = hsSamples[len(hsSamples)-maxSamples:]
		}
		var hsJSON string
		if len(hsSamples) > 0 {
			hb, _ := json.Marshal(hsSamples)
			hsJSON = string(hb)
		}

		durSamples := append([]float64(nil), b.SessionDurations...)
		if existingDur.Valid && existingDur.String != "" {
			var old []float64
			if json.Unmarshal([]byte(existingDur.String), &old) == nil {
				durSamples = append(old, durSamples...)
			}
		}
		if len(durSamples) > maxSamples {
			durSamples = durSamples[len(durSamples)-maxSamples:]
		}
		var durJSON string
		if len(durSamples) > 0 {
			db, _ := json.Marshal(durSamples)
			durJSON = string(db)
		}

		peak := oldPeak
		if b.PeakConcurrentConns != nil && *b.PeakConcurrentConns >= 0 {
			if peak < 0 || *b.PeakConcurrentConns > peak {
				peak = *b.PeakConcurrentConns
			}
		}

		sec := oldSec
		if b.Security != "" {
			sec = b.Security
		}
		gpSamples := b.GoodputSamples
		if gpSamples == 0 && b.GoodputKBps > 0 {
			gpSamples = 1
		}
		upGPSamples := b.UpGoodputSamples
		if upGPSamples == 0 && b.UpGoodputKBps > 0 {
			upGPSamples = 1
		}
		goodput := weightedGoodput(oldGoodput, b.GoodputKBps, oldActive, b.ActiveFlows)
		upGoodput := weightedGoodput(oldUpGoodput, b.UpGoodputKBps, oldActive, b.ActiveFlows)
		_, err = tx.Exec(`INSERT INTO route_metrics_5m
			(window_start,node_id,inbound_id,port,protocol,transport,asn,isp,province,
			 attempts,handshake_ok,handshake_fail,early_drops,rtt_samples,rtt_p50,rtt_p95,
			 handshake_samples,handshake_p50,handshake_p95,session_durations,peak_concurrent_conns,
			 security,data_pkts,retrans_pkts,active_flows,throttled_flows,goodput_kbps,
			 up_data_pkts,up_retrans_pkts,up_throttled_flows,up_goodput_kbps,attribution,
			 udp_attempts,udp_ok,udp_early_drops,quic_initial_pkts,goodput_samples,up_goodput_samples)
			VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
			ON CONFLICT DO UPDATE SET
			 attempts=excluded.attempts, handshake_ok=excluded.handshake_ok,
			 handshake_fail=excluded.handshake_fail, early_drops=excluded.early_drops,
			 rtt_samples=excluded.rtt_samples, rtt_p50=excluded.rtt_p50, rtt_p95=excluded.rtt_p95,
			 handshake_samples=excluded.handshake_samples, handshake_p50=excluded.handshake_p50, handshake_p95=excluded.handshake_p95,
			 session_durations=excluded.session_durations, peak_concurrent_conns=excluded.peak_concurrent_conns,
			 security=excluded.security, data_pkts=excluded.data_pkts,
			 retrans_pkts=excluded.retrans_pkts, active_flows=excluded.active_flows,
			 throttled_flows=excluded.throttled_flows, goodput_kbps=excluded.goodput_kbps,
			 up_data_pkts=excluded.up_data_pkts, up_retrans_pkts=excluded.up_retrans_pkts,
			 up_throttled_flows=excluded.up_throttled_flows, up_goodput_kbps=excluded.up_goodput_kbps,
			 attribution=excluded.attribution,
			 udp_attempts=excluded.udp_attempts, udp_ok=excluded.udp_ok, udp_early_drops=excluded.udp_early_drops,
			 quic_initial_pkts=excluded.quic_initial_pkts,
			 goodput_samples=excluded.goodput_samples, up_goodput_samples=excluded.up_goodput_samples`,
			w, b.NodeID, b.InboundID, b.Port, b.Protocol, b.Transport, b.ASN, b.ISP, b.Province,
			a+b.Attempts, ok+b.OK, f+b.Fail, e+b.EarlyDrops, string(sb),
			stats.Percentile(samples, 50), stats.Percentile(samples, 95),
			hsJSON, stats.Percentile(hsSamples, 50), stats.Percentile(hsSamples, 95),
			durJSON, peak,
			sec, oldData+b.DataPkts, oldRetrans+b.RetransPkts,
			oldActive+b.ActiveFlows, oldThrottled+b.ThrottledFlows, goodput,
			oldUpData+b.UpDataPkts, oldUpRetrans+b.UpRetransPkts,
			oldUpThrottled+b.UpThrottledFlows, upGoodput, mergeAttribution(oldAttribution, b.Attribution),
			oldUDPAtt+b.UDPAttempts, oldUDPOK+b.UDPOK, oldUDPEarly+b.UDPEarlyDrops, oldQUICInit+b.QUICInitialPkts,
			oldGPSamples+gpSamples, oldUpGPSamples+upGPSamples)
		if err != nil {
			return err
		}
	}
	return tx.Commit()
}

// mergeAttribution keeps the most conservative evidence state: an unresolved
// observation can never be upgraded to measured ownership by a later merge.
func mergeAttribution(existing, observed string) string {
	rank := func(v string) int {
		switch v {
		case "unresolved_attribution":
			return 3
		case "mixed":
			return 2
		case "measured_local":
			return 1
		default:
			return 0
		}
	}
	if rank(observed) > rank(existing) {
		return observed
	}
	if existing == "" {
		return observed
	}
	return existing
}

func (s *Store) InsertProbeEvents(events []ProbeEvent) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, e := range events {
		if _, err := tx.Exec(`INSERT INTO probe_events (ts,node_id,inbound_id,kind,score) VALUES (?,?,?,?,?)`,
			e.Time.Unix(), e.NodeID, e.InboundID, e.Kind, e.Score); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (s *Store) UpsertNode(n Node) error {
	online := 0
	if n.Online {
		online = 1
	}
	status := n.Status
	if status == "" {
		if n.Online {
			status = NodeStatusOnline
		} else {
			status = NodeStatusRegistered
		}
	}
	hb := unixOrZero(n.LastHeartbeat)
	// LastAgentHeartbeat is written only by the authenticated node-agent API.
	// Synthesizing it from the local collector heartbeat conflated two independent
	// freshness sources and produced misleading stale reasons.
	agentHB := unixOrZero(n.LastAgentHeartbeat)
	panelSeen := unixOrZero(n.PanelSeenAt)
	enrolled := unixOrZero(n.EnrolledAt)
	_, err := s.db.Exec(`INSERT INTO nodes (
		id,name,addr,last_heartbeat,online,ports_observed,pps,collector_status,scanner_packets_filtered,
		agent_version,arch,os_info,enrolled_at,last_agent_heartbeat,panel_seen_at,status,
		min_compat_version,capabilities_json,health_json,desired_version,upgrade_state,status_reason
	) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(id) DO UPDATE SET
		name=CASE WHEN excluded.name!='' THEN excluded.name ELSE nodes.name END,
		addr=CASE WHEN excluded.addr!='' THEN excluded.addr ELSE nodes.addr END,
		last_heartbeat=excluded.last_heartbeat,
		online=excluded.online,
		ports_observed=excluded.ports_observed,
		pps=excluded.pps,
		collector_status=excluded.collector_status,
		scanner_packets_filtered=excluded.scanner_packets_filtered,
		agent_version=CASE WHEN excluded.agent_version!='' THEN excluded.agent_version ELSE nodes.agent_version END,
		arch=CASE WHEN excluded.arch!='' THEN excluded.arch ELSE nodes.arch END,
		os_info=CASE WHEN excluded.os_info!='' THEN excluded.os_info ELSE nodes.os_info END,
		enrolled_at=CASE WHEN excluded.enrolled_at>0 THEN excluded.enrolled_at ELSE nodes.enrolled_at END,
		last_agent_heartbeat=CASE WHEN excluded.last_agent_heartbeat>0 THEN excluded.last_agent_heartbeat ELSE nodes.last_agent_heartbeat END,
		panel_seen_at=CASE WHEN excluded.panel_seen_at>0 THEN excluded.panel_seen_at ELSE nodes.panel_seen_at END,
		status=CASE WHEN nodes.status IN ('action_required','rollback','upgrading') THEN nodes.status ELSE excluded.status END,
		status_reason=CASE
			WHEN excluded.status_reason!='' THEN excluded.status_reason
			WHEN nodes.status IN ('action_required','rollback','upgrading') THEN nodes.status_reason
			WHEN excluded.online=1 THEN ''
			ELSE nodes.status_reason END,
		min_compat_version=CASE WHEN excluded.min_compat_version!='' THEN excluded.min_compat_version ELSE nodes.min_compat_version END,
		capabilities_json=CASE WHEN excluded.capabilities_json!='' THEN excluded.capabilities_json ELSE nodes.capabilities_json END,
		health_json=CASE WHEN excluded.health_json!='' THEN excluded.health_json ELSE nodes.health_json END,
		desired_version=CASE WHEN excluded.desired_version!='' THEN excluded.desired_version ELSE nodes.desired_version END,
		upgrade_state=CASE WHEN excluded.upgrade_state!='' THEN excluded.upgrade_state ELSE nodes.upgrade_state END`,
		n.ID, n.Name, n.Addr, hb, online, n.PortsObserved, n.PPS, n.CollectorStatus, n.ScannerPacketsFiltered,
		n.AgentVersion, n.Arch, n.OSInfo, enrolled, agentHB, panelSeen, status,
		n.MinCompatVersion, n.CapabilitiesJSON, n.HealthJSON, n.DesiredVersion, n.UpgradeState, n.StatusReason)
	return err
}

func upsertInboundTx(tx *sql.Tx, i Inbound, now time.Time) error {
	d := 0
	if i.Direct {
		d = 1
	}
	stale := 0
	if i.Stale {
		stale = 1
	}
	lastSeen := i.LastSeenAt
	if lastSeen.IsZero() {
		lastSeen = now
	}
	_, err := tx.Exec(`INSERT INTO inbounds (
			id,node_id,port,protocol,transport,security,tag,direct,source_key,
			stale,stale_since,stale_reason,last_seen_at
		) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(id,node_id) DO UPDATE SET port=excluded.port, protocol=excluded.protocol,
		transport=excluded.transport, security=excluded.security, tag=excluded.tag, direct=excluded.direct,
		source_key=CASE WHEN excluded.source_key!='' THEN excluded.source_key ELSE inbounds.source_key END,
		stale=excluded.stale, stale_since=excluded.stale_since, stale_reason=excluded.stale_reason,
		last_seen_at=excluded.last_seen_at`,
		i.ID, i.NodeID, i.Port, i.Protocol, i.Transport, i.Security, i.Tag, d, i.SourceKey,
		stale, unixOrZero(i.StaleSince), i.StaleReason, unixOrZero(lastSeen))
	return err
}

// UpsertInbounds writes a batch without deleting anything. Use ReconcileInbounds when the
// batch is a complete snapshot of one authoritative source.
func (s *Store) UpsertInbounds(inbs []Inbound) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	now := time.Now().UTC()
	for _, i := range inbs {
		if err := upsertInboundTx(tx, i, now); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// ReconcileInbounds upserts one source's complete snapshot and tombstones rows that no
// longer have fresh evidence. A row is never hard-deleted: stale rows keep their
// identity, last observation time, and source attribution for history and rollback.
// Rows still claimed by another source (or claimed within the retention window) stay
// current because they are absent only from this observation.
func (s *Store) ReconcileInbounds(scope InboundReconcileScope, inbs []Inbound) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := reconcileInboundsTx(tx, scope, inbs); err != nil {
		return err
	}
	return tx.Commit()
}

func reconcileInboundsTx(tx *sql.Tx, scope InboundReconcileScope, inbs []Inbound) error {
	source := strings.TrimSpace(scope.SourceKey)
	if source == "" {
		return errors.New("inbound reconcile source key is required")
	}
	observed := map[int]map[string]bool{}
	for _, i := range inbs {
		if observed[i.ID] == nil {
			observed[i.ID] = map[string]bool{}
		}
		observed[i.ID][i.NodeID] = true
	}
	now := time.Now().UTC()
	nowUnix := unixOrZero(now)
	retention := scope.StaleAfter
	if retention <= 0 {
		retention = DefaultInboundClaimRetention
	}
	retentionCutoff := nowUnix - int64(retention/time.Second)
	adoptLegacy := false
	if scope.Complete {
		if scope.AdoptLegacy {
			// Only another panel snapshot makes legacy ownership ambiguous.
			// Node-agent sources are monitoring claims, not inbound configuration
			// authorities, so they must not block adoption or tombstoning.
			var otherPanelSources int
			if err := tx.QueryRow(`SELECT COUNT(DISTINCT source_key) FROM inbounds
				WHERE source_key <> '' AND source_key <> ? AND source_key LIKE 'panel:%'`, source).Scan(&otherPanelSources); err != nil {
				return err
			}
			adoptLegacy = otherPanelSources == 0
			if adoptLegacy {
				rows, err := tx.Query(`SELECT id,node_id FROM inbounds WHERE source_key=''`)
				if err != nil {
					return err
				}
				type pair struct {
					id   int
					node string
				}
				var legacy []pair
				for rows.Next() {
					var p pair
					if err := rows.Scan(&p.id, &p.node); err != nil {
						_ = rows.Close()
						return err
					}
					if observed[p.id] != nil {
						legacy = append(legacy, p)
					}
				}
				if err := rows.Err(); err != nil {
					_ = rows.Close()
					return err
				}
				_ = rows.Close()
				for _, p := range legacy {
					if _, err := tx.Exec(`UPDATE inbounds SET source_key=? WHERE id=? AND node_id=? AND source_key=''`, source, p.id, p.node); err != nil {
						return err
					}
					if _, err := tx.Exec(`INSERT INTO inbound_claims (source_key,id,node_id,observed_at) VALUES (?,?,?,?)
						ON CONFLICT(source_key,id,node_id) DO UPDATE SET observed_at=excluded.observed_at`,
						source, p.id, p.node, nowUnix); err != nil {
						return err
					}
				}
			}
		}
		// Retire this source's claims that a complete snapshot no longer contains.
		// The inbound row itself is tombstoned later, never deleted: a shared
		// (id,node) row survives while another source still claims it.
		rows, err := tx.Query(`SELECT id,node_id FROM inbound_claims WHERE source_key=?`, source)
		if err != nil {
			return err
		}
		type pair struct {
			id   int
			node string
		}
		var retired []pair
		for rows.Next() {
			var p pair
			if err := rows.Scan(&p.id, &p.node); err != nil {
				_ = rows.Close()
				return err
			}
			if observed[p.id][p.node] {
				continue
			}
			retired = append(retired, p)
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return err
		}
		_ = rows.Close()
		for _, p := range retired {
			if _, err := tx.Exec(`DELETE FROM inbound_claims WHERE source_key=? AND id=? AND node_id=?`, source, p.id, p.node); err != nil {
				return err
			}
		}
	}
	// Refresh claims for the observed snapshot before deciding what is stale.
	for _, i := range inbs {
		if _, err := tx.Exec(`INSERT INTO inbound_claims (source_key,id,node_id,observed_at) VALUES (?,?,?,?)
			ON CONFLICT(source_key,id,node_id) DO UPDATE SET observed_at=excluded.observed_at`,
			source, i.ID, i.NodeID, nowUnix); err != nil {
			return err
		}
	}
	for _, i := range inbs {
		i.SourceKey = source
		i.Stale = false
		i.StaleSince = time.Time{}
		if i.LastSeenAt.IsZero() {
			i.LastSeenAt = now
		}
		if err := upsertInboundTx(tx, i, now); err != nil {
			return err
		}
	}
	if scope.Complete {
		// Tombstone rows without a fresh claim. Historical data is preserved in place;
		// current queries filter stale=0. The three retire reasons are:
		//   1. this source no longer observes the row,
		//   2. an adopted legacy row is absent from the authoritative snapshot,
		//   3. every remaining claim is older than the retention window.
		if _, err := tx.Exec(`UPDATE inbounds SET
			stale=1,
			stale_since=CASE WHEN stale_since>0 THEN stale_since ELSE ? END
			WHERE stale=0
			  AND NOT EXISTS (
				SELECT 1 FROM inbound_claims c
				WHERE c.id=inbounds.id AND c.node_id=inbounds.node_id AND c.observed_at>=?
			  )
			  AND (
				source_key=?
				OR (source_key='' AND ?)
				OR EXISTS (SELECT 1 FROM inbound_claims c WHERE c.id=inbounds.id AND c.node_id=inbounds.node_id)
			  )`, nowUnix, retentionCutoff, source, boolInt(adoptLegacy)); err != nil {
			return err
		}
		if err := classifyInboundTombstonesTx(tx, source, observed, adoptLegacy); err != nil {
			return err
		}
	}
	return nil
}

// InboundReconcilePreview is the read-only result of applying one snapshot inside a
// rolled-back transaction. It reports exactly what would be tombstoned and what stays.
type InboundReconcilePreview struct {
	Current            int            `json:"current"`
	Stale              int            `json:"stale"`
	Total              int            `json:"total"`
	PreservedCurrent   int            `json:"preserved_current"`
	NewlyTombstoned    []Inbound      `json:"newly_tombstoned,omitempty"`
	TombstonedByReason map[string]int `json:"tombstoned_by_reason,omitempty"`
}

// PreviewInboundReconcile runs the real reconciliation inside a transaction and rolls
// it back, so the dry-run can never change inventory, claims, or history.
func (s *Store) PreviewInboundReconcile(scope InboundReconcileScope, inbs []Inbound) (InboundReconcilePreview, error) {
	var out InboundReconcilePreview
	if s == nil || s.db == nil {
		return out, errors.New("storage is not initialized")
	}
	tx, err := s.db.Begin()
	if err != nil {
		return out, err
	}
	defer tx.Rollback()

	beforeCurrent, err := inboundKeySetTx(tx, false)
	if err != nil {
		return out, err
	}
	beforeStale, err := inboundKeySetTx(tx, true)
	if err != nil {
		return out, err
	}
	if err := reconcileInboundsTx(tx, scope, inbs); err != nil {
		return out, err
	}
	rows, err := tx.Query(`SELECT ` + inboundSelectCols + ` FROM inbounds WHERE stale=1 ORDER BY node_id,id`)
	if err != nil {
		return out, err
	}
	afterStale, err := scanInboundRows(rows)
	if err != nil {
		return out, err
	}
	afterCurrent, err := inboundKeySetTx(tx, false)
	if err != nil {
		return out, err
	}
	out.TombstonedByReason = map[string]int{}
	for _, r := range afterStale {
		k := fmt.Sprintf("%s|%d", r.NodeID, r.ID)
		if !beforeStale[k] {
			out.NewlyTombstoned = append(out.NewlyTombstoned, r)
			out.TombstonedByReason[firstNonEmptyStr(r.StaleReason, "unclassified")]++
		}
	}
	for k := range beforeCurrent {
		if afterCurrent[k] {
			out.PreservedCurrent++
		}
	}
	out.Current = len(afterCurrent)
	out.Stale = len(afterStale)
	out.Total = out.Current + out.Stale
	return out, nil
}

func inboundKeySetTx(tx *sql.Tx, stale bool) (map[string]bool, error) {
	rows, err := tx.Query(`SELECT id,node_id FROM inbounds WHERE stale=?`, boolInt(stale))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]bool{}
	for rows.Next() {
		var id int
		var node string
		if err := rows.Scan(&id, &node); err != nil {
			return nil, err
		}
		out[fmt.Sprintf("%s|%d", node, id)] = true
	}
	return out, rows.Err()
}

// classifyInboundTombstonesTx labels why a row was retired. The label is what
// keeps a superseded identity (same inbound still current under another node
// attribution) from being reported as a missing inbound.
func classifyInboundTombstonesTx(tx *sql.Tx, source string, observed map[int]map[string]bool, adoptLegacy bool) error {
	rows, err := tx.Query(`SELECT id,node_id,source_key,COALESCE(stale_reason,'') FROM inbounds WHERE stale=1`)
	if err != nil {
		return err
	}
	type tomb struct {
		node, src, reason string
		inboundID         int
	}
	var todos []tomb
	for rows.Next() {
		var t tomb
		if err := rows.Scan(&t.inboundID, &t.node, &t.src, &t.reason); err != nil {
			_ = rows.Close()
			return err
		}
		next := t.reason
		switch {
		case observed[t.inboundID] != nil:
			next = InboundStaleSuperseded
		case next == "":
			switch {
			case t.src == source:
				next = InboundStaleMissingUpstream
			case t.src == "" && adoptLegacy:
				// The authoritative source has adopted the legacy namespace, so an
				// absent legacy ID is a genuine missing upstream record.
				next = InboundStaleMissingUpstream
			case t.src == "":
				next = InboundStaleLegacyUnverified
			default:
				next = InboundStaleOrphanedClaim
			}
		}
		if next != t.reason {
			t.reason = next
			todos = append(todos, t)
		}
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return err
	}
	_ = rows.Close()
	for _, t := range todos {
		if _, err := tx.Exec(`UPDATE inbounds SET stale_reason=? WHERE id=? AND node_id=?`, t.reason, t.inboundID, t.node); err != nil {
			return err
		}
	}
	return nil
}

func migrateInboundClaims(db *sql.DB) error {
	if _, err := db.Exec(`CREATE TABLE IF NOT EXISTS inbound_claims (
		source_key TEXT NOT NULL,
		id INTEGER NOT NULL,
		node_id TEXT NOT NULL,
		observed_at INTEGER NOT NULL DEFAULT 0,
		PRIMARY KEY (source_key, id, node_id)
	)`); err != nil {
		return err
	}
	_, err := db.Exec(`CREATE INDEX IF NOT EXISTS idx_inbound_claims_pair ON inbound_claims (id, node_id)`)
	return err
}

func (s *Store) Nodes() ([]Node, error) {
	rows, err := s.db.Query(nodeSelectCols + ` ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Node{}
	for rows.Next() {
		n, err := scanNodeRow(rows.Scan)
		if err != nil {
			return nil, err
		}
		out = append(out, n)
	}
	return out, rows.Err()
}

const inboundSelectCols = `id,node_id,port,protocol,transport,security,tag,direct,COALESCE(source_key,''),
	stale,stale_since,COALESCE(stale_reason,''),last_seen_at`

func scanInboundRows(rows *sql.Rows) ([]Inbound, error) {
	defer rows.Close()
	var out []Inbound
	for rows.Next() {
		var i Inbound
		var d, stale int
		var staleSince, lastSeen int64
		if err := rows.Scan(&i.ID, &i.NodeID, &i.Port, &i.Protocol, &i.Transport, &i.Security,
			&i.Tag, &d, &i.SourceKey, &stale, &staleSince, &i.StaleReason, &lastSeen); err != nil {
			return nil, err
		}
		i.Direct = d == 1
		i.Stale = stale == 1
		i.StaleSince = timeFromUnix(staleSince)
		i.LastSeenAt = timeFromUnix(lastSeen)
		out = append(out, i)
	}
	return out, rows.Err()
}

func (s *Store) scanInbounds(query string, args ...any) ([]Inbound, error) {
	rows, err := s.db.Query(query, args...)
	if err != nil {
		return nil, err
	}
	return scanInboundRows(rows)
}

// Inbounds returns current (non-tombstoned) inbound inventory rows.
func (s *Store) Inbounds() ([]Inbound, error) {
	return s.scanInbounds(`SELECT ` + inboundSelectCols + ` FROM inbounds WHERE stale=0 ORDER BY node_id,id`)
}

// InboundsIncludingStale returns every inventory row, including tombstones kept for
// history. Use it only for diagnostics, never for live matching or current counts.
func (s *Store) InboundsIncludingStale() ([]Inbound, error) {
	return s.scanInbounds(`SELECT ` + inboundSelectCols + ` FROM inbounds ORDER BY node_id,id`)
}

// Cell is one ISP x Inbound aggregation for the health matrix.
type Cell struct {
	ASN              uint
	ISP, Province    string
	NodeID           string
	InboundID        int
	Protocol         string
	Transport        string
	Security         string
	Attribution      string
	Attempts         int
	OK               int
	EarlyDrops       int
	P50              float64
	P95              float64
	DataPkts         int
	RetransPkts      int
	ActiveFlows      int
	ThrottledFlows   int
	GoodputKBps      float64
	UpDataPkts       int
	UpRetransPkts    int
	UpThrottledFlows int
	UpGoodputKBps    float64
	UDPAttempts      int
	UDPOK            int
	UDPEarlyDrops    int
	QUICInitialPkts  int
	GoodputSamples   int
	UpGoodputSamples int
	RTTSampleCount   int
}

func weightedGoodput(oldVal, newVal float64, oldFlows, newFlows int) float64 {
	switch {
	case newVal > 0 && oldVal > 0:
		wOld := oldFlows
		if wOld <= 0 {
			wOld = 1
		}
		wNew := newFlows
		if wNew <= 0 {
			wNew = 1
		}
		return (oldVal*float64(wOld) + newVal*float64(wNew)) / float64(wOld+wNew)
	case newVal > 0:
		return newVal
	default:
		return oldVal
	}
}

// Cells aggregates route metrics since the given time.
func (s *Store) Cells(since time.Time) ([]Cell, error) {
	return s.cellsRange(since.Unix(), -1)
}

// CellsRange aggregates route metrics in [from, to).
func (s *Store) CellsRange(from, to time.Time) ([]Cell, error) {
	return s.cellsRange(from.Unix(), to.Unix())
}

func (s *Store) cellsRange(fromUnix, toUnix int64) ([]Cell, error) {
	q := `SELECT asn,isp,province,node_id,inbound_id,protocol,transport,COALESCE(security,''),COALESCE(attribution,''),
		attempts,handshake_ok,early_drops,rtt_samples,
		COALESCE(data_pkts,0),COALESCE(retrans_pkts,0),COALESCE(active_flows,0),COALESCE(throttled_flows,0),COALESCE(goodput_kbps,0),
		COALESCE(up_data_pkts,0),COALESCE(up_retrans_pkts,0),COALESCE(up_throttled_flows,0),COALESCE(up_goodput_kbps,0),
		COALESCE(udp_attempts,0),COALESCE(udp_ok,0),COALESCE(udp_early_drops,0),COALESCE(quic_initial_pkts,0),
		COALESCE(goodput_samples,0),COALESCE(up_goodput_samples,0)
		FROM route_metrics_5m WHERE window_start>=?`
	args := []any{fromUnix}
	if toUnix >= 0 {
		q += ` AND window_start<?`
		args = append(args, toUnix)
	}
	rows, err := s.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	type agg struct {
		cell       Cell
		samples    []float64
		goodputs   []float64
		upGoodputs []float64
	}
	m := map[string]*agg{}
	var order []string
	for rows.Next() {
		var c Cell
		var samplesJSON string
		if err := rows.Scan(&c.ASN, &c.ISP, &c.Province, &c.NodeID, &c.InboundID, &c.Protocol, &c.Transport, &c.Security, &c.Attribution,
			&c.Attempts, &c.OK, &c.EarlyDrops, &samplesJSON,
			&c.DataPkts, &c.RetransPkts, &c.ActiveFlows, &c.ThrottledFlows, &c.GoodputKBps,
			&c.UpDataPkts, &c.UpRetransPkts, &c.UpThrottledFlows, &c.UpGoodputKBps,
			&c.UDPAttempts, &c.UDPOK, &c.UDPEarlyDrops, &c.QUICInitialPkts,
			&c.GoodputSamples, &c.UpGoodputSamples); err != nil {
			return nil, err
		}
		key := fmt.Sprintf("%s|%s|%s|%d|%s|%s", c.ISP, c.Province, c.NodeID, c.InboundID, c.Protocol, c.Transport)
		a := m[key]
		if a == nil {
			a = &agg{cell: Cell{
				ASN: c.ASN, ISP: c.ISP, Province: c.Province, NodeID: c.NodeID,
				InboundID: c.InboundID, Protocol: c.Protocol, Transport: c.Transport, Security: c.Security,
			}}
			m[key] = a
			order = append(order, key)
		}
		if a.cell.ASN == 0 && c.ASN != 0 {
			a.cell.ASN = c.ASN
		}
		if a.cell.Security == "" && c.Security != "" {
			a.cell.Security = c.Security
		}
		a.cell.Attribution = mergeAttribution(a.cell.Attribution, c.Attribution)
		a.cell.Attempts += c.Attempts
		a.cell.OK += c.OK
		a.cell.EarlyDrops += c.EarlyDrops
		a.cell.DataPkts += c.DataPkts
		a.cell.RetransPkts += c.RetransPkts
		a.cell.ActiveFlows += c.ActiveFlows
		a.cell.ThrottledFlows += c.ThrottledFlows
		a.cell.UpDataPkts += c.UpDataPkts
		a.cell.UpRetransPkts += c.UpRetransPkts
		a.cell.UpThrottledFlows += c.UpThrottledFlows
		a.cell.UDPAttempts += c.UDPAttempts
		a.cell.UDPOK += c.UDPOK
		a.cell.UDPEarlyDrops += c.UDPEarlyDrops
		a.cell.QUICInitialPkts += c.QUICInitialPkts
		gpCnt := c.GoodputSamples
		if gpCnt == 0 && c.GoodputKBps > 0 {
			gpCnt = 1
		}
		a.cell.GoodputSamples += gpCnt
		upGPCnt := c.UpGoodputSamples
		if upGPCnt == 0 && c.UpGoodputKBps > 0 {
			upGPCnt = 1
		}
		a.cell.UpGoodputSamples += upGPCnt
		if c.GoodputKBps > 0 {
			a.goodputs = append(a.goodputs, c.GoodputKBps)
		}
		if c.UpGoodputKBps > 0 {
			a.upGoodputs = append(a.upGoodputs, c.UpGoodputKBps)
		}
		var ss []float64
		if json.Unmarshal([]byte(samplesJSON), &ss) == nil {
			a.samples = append(a.samples, ss...)
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	out := make([]Cell, 0, len(order))
	for _, k := range order {
		a := m[k]
		a.cell.RTTSampleCount = len(a.samples)
		a.cell.P50 = stats.Percentile(a.samples, 50)
		a.cell.P95 = stats.Percentile(a.samples, 95)
		a.cell.GoodputKBps = stats.Percentile(a.goodputs, 50)
		a.cell.UpGoodputKBps = stats.Percentile(a.upGoodputs, 50)
		out = append(out, a.cell)
	}
	return out, nil
}

// ProbeSummary is the rolling-window probe status of one inbound.
type ProbeSummary struct {
	NodeID    string
	InboundID int
	Replays   int
	Bursts    int
	Score     int
	LastEvent time.Time
}

func (s *Store) ProbeSummaries(since time.Time) ([]ProbeSummary, error) {
	rows, err := s.db.Query(`SELECT node_id,inbound_id,kind,ts,score FROM probe_events WHERE ts>=? ORDER BY ts`, since.Unix())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	m := map[string]*ProbeSummary{}
	var order []string
	for rows.Next() {
		var nodeID, kind string
		var inboundID, score int
		var ts int64
		if err := rows.Scan(&nodeID, &inboundID, &kind, &ts, &score); err != nil {
			return nil, err
		}
		key := fmt.Sprintf("%s|%d", nodeID, inboundID)
		ps := m[key]
		if ps == nil {
			ps = &ProbeSummary{NodeID: nodeID, InboundID: inboundID}
			m[key] = ps
			order = append(order, key)
		}
		switch kind {
		case "replay":
			ps.Replays++
		case "burst":
			ps.Bursts++
		}
		if score > ps.Score {
			ps.Score = score
		}
		ps.LastEvent = time.Unix(ts, 0)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	out := make([]ProbeSummary, 0, len(order))
	for _, k := range order {
		out = append(out, *m[k])
	}
	return out, nil
}

// Prune removes data older than the retention window.
func (s *Store) Prune(retentionDays int) error {
	cutoff := time.Now().AddDate(0, 0, -retentionDays).Unix()
	if _, err := s.db.Exec(`DELETE FROM route_metrics_5m WHERE window_start<?`, cutoff); err != nil {
		return err
	}
	if _, err := s.db.Exec(`DELETE FROM probe_events WHERE ts<?`, cutoff); err != nil {
		return err
	}
	if _, err := s.db.Exec(`DELETE FROM service_probe_samples WHERE observed_at<?`, cutoff); err != nil {
		return err
	}
	if _, err := s.db.Exec(`DELETE FROM alerts_log WHERE ts<?`, cutoff); err != nil {
		return err
	}
	if _, err := s.db.Exec(`DELETE FROM alert_cooldowns WHERE last_sent<?`, cutoff); err != nil {
		return err
	}
	_, err := s.db.Exec(`DELETE FROM isp_rankings WHERE expires_at<?`, time.Now().Unix())
	return err
}

func (s *Store) SetSetting(key, value string) error {
	_, err := s.db.Exec(`INSERT INTO settings (key,value) VALUES (?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value`, key, value)
	return err
}

func (s *Store) Setting(key string) (string, error) {
	var v string
	err := s.db.QueryRow(`SELECT value FROM settings WHERE key=?`, key).Scan(&v)
	if err == sql.ErrNoRows {
		return "", nil
	}
	return v, err
}

// --- Phase 2: rankings, alerts, route windows ---

// Ranking is one live Direct-quality ranking entry with a 6-hour TTL.
type Ranking struct {
	ASN       uint      `json:"asn"`
	Province  string    `json:"province"`
	NodeID    string    `json:"node_id"`
	InboundID int       `json:"inbound_id"`
	Score     float64   `json:"score"`
	Success   float64   `json:"success_rate"`
	P50       float64   `json:"p50_rtt"`
	EarlyDrop float64   `json:"early_drop_rate"`
	UpdatedAt time.Time `json:"updated_at"`
	ExpiresAt time.Time `json:"expires_at"`
}

func (s *Store) UpsertRankings(rs []Ranking) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, r := range rs {
		if _, err := tx.Exec(`INSERT INTO isp_rankings
			(asn,province,node_id,inbound_id,score,success_rate,p50_rtt,early_drop_rate,updated_at,expires_at)
			VALUES (?,?,?,?,?,?,?,?,?,?)
			ON CONFLICT(asn,province,node_id,inbound_id) DO UPDATE SET
			score=excluded.score, success_rate=excluded.success_rate, p50_rtt=excluded.p50_rtt,
			early_drop_rate=excluded.early_drop_rate, updated_at=excluded.updated_at, expires_at=excluded.expires_at`,
			r.ASN, r.Province, r.NodeID, r.InboundID, r.Score, r.Success, r.P50, r.EarlyDrop,
			r.UpdatedAt.Unix(), r.ExpiresAt.Unix()); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// Rankings returns non-expired rankings for (asn, province), best first.
func (s *Store) Rankings(asn uint, province string, now time.Time) ([]Ranking, error) {
	rows, err := s.db.Query(`SELECT asn,province,node_id,inbound_id,score,success_rate,p50_rtt,early_drop_rate,updated_at,expires_at
		FROM isp_rankings WHERE asn=? AND province=? AND expires_at>? ORDER BY score DESC`, asn, province, now.Unix())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Ranking
	for rows.Next() {
		var r Ranking
		var up, ex int64
		if err := rows.Scan(&r.ASN, &r.Province, &r.NodeID, &r.InboundID, &r.Score, &r.Success, &r.P50, &r.EarlyDrop, &up, &ex); err != nil {
			return nil, err
		}
		r.UpdatedAt = time.Unix(up, 0)
		r.ExpiresAt = time.Unix(ex, 0)
		out = append(out, r)
	}
	return out, rows.Err()
}

// AllRankings returns every non-expired ranking, best first.
func (s *Store) AllRankings(now time.Time) ([]Ranking, error) {
	rows, err := s.db.Query(`SELECT asn,province,node_id,inbound_id,score,success_rate,p50_rtt,early_drop_rate,updated_at,expires_at
		FROM isp_rankings WHERE expires_at>? ORDER BY score DESC`, now.Unix())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Ranking
	for rows.Next() {
		var r Ranking
		var up, ex int64
		if err := rows.Scan(&r.ASN, &r.Province, &r.NodeID, &r.InboundID, &r.Score, &r.Success, &r.P50, &r.EarlyDrop, &up, &ex); err != nil {
			return nil, err
		}
		r.UpdatedAt = time.Unix(up, 0)
		r.ExpiresAt = time.Unix(ex, 0)
		out = append(out, r)
	}
	return out, rows.Err()
}

// AlertRecord is one persisted alert (inspectable via `clivpn alerts`).
type AlertRecord struct {
	ID           int64     `json:"id"`
	Time         time.Time `json:"time"`
	Kind         string    `json:"kind"`
	NodeID       string    `json:"node_id"`
	InboundID    int       `json:"inbound_id"`
	ASN          uint      `json:"asn"`
	Province     string    `json:"province"`
	Message      string    `json:"message"`
	Alternatives []string  `json:"alternatives,omitempty"`
}

func (s *Store) InsertAlert(a AlertRecord) error {
	alts, _ := json.Marshal(a.Alternatives)
	_, err := s.db.Exec(`INSERT INTO alerts_log (ts,kind,node_id,inbound_id,asn,province,message,alternatives)
		VALUES (?,?,?,?,?,?,?,?)`,
		a.Time.Unix(), a.Kind, a.NodeID, a.InboundID, a.ASN, a.Province, a.Message, string(alts))
	return err
}

func (s *Store) Alerts(limit int) ([]AlertRecord, error) {
	if limit <= 0 {
		limit = 20
	}
	rows, err := s.db.Query(`SELECT id,ts,kind,node_id,inbound_id,asn,province,message,alternatives
		FROM alerts_log ORDER BY ts DESC, id DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AlertRecord
	for rows.Next() {
		var a AlertRecord
		var ts int64
		var alts string
		if err := rows.Scan(&a.ID, &ts, &a.Kind, &a.NodeID, &a.InboundID, &a.ASN, &a.Province, &a.Message, &alts); err != nil {
			return nil, err
		}
		a.Time = time.Unix(ts, 0)
		_ = json.Unmarshal([]byte(alts), &a.Alternatives)
		out = append(out, a)
	}
	return out, rows.Err()
}

// AlertCountSince returns the exact number of persisted alerts in a window.
func (s *Store) AlertCountSince(since time.Time) (int, error) {
	var count int
	err := s.db.QueryRow(`SELECT COUNT(*) FROM alerts_log WHERE ts>=?`, since.Unix()).Scan(&count)
	return count, err
}

// RouteWindow is one (NodeID, InboundID, ASN, Province) aggregate for a
// single 5-minute window — the analyzer's input unit.
type RouteWindow struct {
	NodeID           string
	InboundID        int
	ASN              uint
	ISP              string
	Province         string
	Security         string
	WindowStart      time.Time
	Attempts         int
	OK               int
	EarlyDrops       int
	P50              float64
	P95              float64
	DataPkts         int
	RetransPkts      int
	ActiveFlows      int
	ThrottledFlows   int
	GoodputKBps      float64
	UpDataPkts       int
	UpRetransPkts    int
	UpThrottledFlows int
	UpGoodputKBps    float64
	UDPAttempts      int
	UDPOK            int
	UDPEarlyDrops    int
	QUICInitialPkts  int
	GoodputSamples   int
	UpGoodputSamples int
	RTTSampleCount   int
}

func (s *Store) scanRouteWindows(rows *sql.Rows) ([]RouteWindow, error) {
	defer rows.Close()
	var out []RouteWindow
	for rows.Next() {
		var w RouteWindow
		var ws int64
		var samplesJSON string
		if err := rows.Scan(&w.NodeID, &w.InboundID, &w.ASN, &w.ISP, &w.Province, &ws, &w.Security,
			&w.Attempts, &w.OK, &w.EarlyDrops, &samplesJSON,
			&w.DataPkts, &w.RetransPkts, &w.ActiveFlows, &w.ThrottledFlows, &w.GoodputKBps,
			&w.UpDataPkts, &w.UpRetransPkts, &w.UpThrottledFlows, &w.UpGoodputKBps); err != nil {
			return nil, err
		}
		w.WindowStart = time.Unix(ws, 0)
		var samples []float64
		if json.Unmarshal([]byte(samplesJSON), &samples) == nil {
			w.P50 = stats.Percentile(samples, 50)
			w.P95 = stats.Percentile(samples, 95)
		}
		out = append(out, w)
	}
	return out, rows.Err()
}

// LatestWindowStart returns the newest 5-minute window in the database.
func (s *Store) LatestWindowStart() (time.Time, error) {
	var ws sql.NullInt64
	if err := s.db.QueryRow(`SELECT MAX(window_start) FROM route_metrics_5m`).Scan(&ws); err != nil {
		return time.Time{}, err
	}
	if !ws.Valid {
		return time.Time{}, nil
	}
	return time.Unix(ws.Int64, 0), nil
}

// RouteWindowsAt aggregates all routes for one exact 5-minute window.
// rtt_samples are merged per route before computing p50 and p95.
func (s *Store) RouteWindowsAt(w time.Time) ([]RouteWindow, error) {
	rows, err := s.db.Query(`SELECT node_id, inbound_id, asn, isp, province, window_start, COALESCE(security,''),
		attempts, handshake_ok, early_drops, rtt_samples,
		COALESCE(data_pkts,0), COALESCE(retrans_pkts,0), COALESCE(active_flows,0), COALESCE(throttled_flows,0), COALESCE(goodput_kbps,0),
		COALESCE(up_data_pkts,0), COALESCE(up_retrans_pkts,0), COALESCE(up_throttled_flows,0), COALESCE(up_goodput_kbps,0)
		FROM route_metrics_5m WHERE window_start=?`, w.Unix())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	type agg struct {
		w          RouteWindow
		samples    []float64
		goodputs   []float64
		upGoodputs []float64
	}
	m := map[string]*agg{}
	var order []string
	for rows.Next() {
		var rw RouteWindow
		var ws int64
		var samplesJSON string
		if err := rows.Scan(&rw.NodeID, &rw.InboundID, &rw.ASN, &rw.ISP, &rw.Province, &ws, &rw.Security,
			&rw.Attempts, &rw.OK, &rw.EarlyDrops, &samplesJSON,
			&rw.DataPkts, &rw.RetransPkts, &rw.ActiveFlows, &rw.ThrottledFlows, &rw.GoodputKBps,
			&rw.UpDataPkts, &rw.UpRetransPkts, &rw.UpThrottledFlows, &rw.UpGoodputKBps); err != nil {
			return nil, err
		}
		key := fmt.Sprintf("%s|%d|%d|%s", rw.NodeID, rw.InboundID, rw.ASN, rw.Province)
		a := m[key]
		if a == nil {
			a = &agg{w: RouteWindow{
				NodeID: rw.NodeID, InboundID: rw.InboundID, ASN: rw.ASN, ISP: rw.ISP, Province: rw.Province,
				Security: rw.Security, WindowStart: time.Unix(ws, 0),
			}}
			m[key] = a
			order = append(order, key)
		}
		if a.w.ISP == "" && rw.ISP != "" {
			a.w.ISP = rw.ISP
		}
		if a.w.Security == "" && rw.Security != "" {
			a.w.Security = rw.Security
		}
		a.w.Attempts += rw.Attempts
		a.w.OK += rw.OK
		a.w.EarlyDrops += rw.EarlyDrops
		a.w.DataPkts += rw.DataPkts
		a.w.RetransPkts += rw.RetransPkts
		a.w.ActiveFlows += rw.ActiveFlows
		a.w.ThrottledFlows += rw.ThrottledFlows
		a.w.UpDataPkts += rw.UpDataPkts
		a.w.UpRetransPkts += rw.UpRetransPkts
		a.w.UpThrottledFlows += rw.UpThrottledFlows
		if rw.GoodputKBps > 0 {
			a.goodputs = append(a.goodputs, rw.GoodputKBps)
		}
		if rw.UpGoodputKBps > 0 {
			a.upGoodputs = append(a.upGoodputs, rw.UpGoodputKBps)
		}
		var ss []float64
		if json.Unmarshal([]byte(samplesJSON), &ss) == nil {
			a.samples = append(a.samples, ss...)
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	out := make([]RouteWindow, 0, len(order))
	for _, k := range order {
		a := m[k]
		a.w.P50 = stats.Percentile(a.samples, 50)
		a.w.P95 = stats.Percentile(a.samples, 95)
		a.w.GoodputKBps = stats.Percentile(a.goodputs, 50)
		a.w.UpGoodputKBps = stats.Percentile(a.upGoodputs, 50)
		out = append(out, a.w)
	}
	return out, nil
}

// RouteHistory returns all windows of one route since the given time
// (used for the time-aware baseline).
func (s *Store) RouteHistory(nodeID string, inboundID int, asn uint, province string, since time.Time) ([]RouteWindow, error) {
	rows, err := s.db.Query(`SELECT node_id, inbound_id, asn, isp, province, window_start, COALESCE(security,''),
		attempts, handshake_ok, early_drops, rtt_samples,
		COALESCE(data_pkts,0), COALESCE(retrans_pkts,0), COALESCE(active_flows,0), COALESCE(throttled_flows,0), COALESCE(goodput_kbps,0),
		COALESCE(up_data_pkts,0), COALESCE(up_retrans_pkts,0), COALESCE(up_throttled_flows,0), COALESCE(up_goodput_kbps,0)
		FROM route_metrics_5m WHERE node_id=? AND inbound_id=? AND asn=? AND province=? AND window_start>=?
		ORDER BY window_start`, nodeID, inboundID, asn, province, since.Unix())
	if err != nil {
		return nil, err
	}
	return s.scanRouteWindows(rows)
}

// --- Phase 3: persistent alert cooldowns & remediation log ---

// SetCooldown records the last send time for a cooldown key so daemon
// restarts never re-spam alerts within the configured window.
func (s *Store) SetCooldown(key string, t time.Time) error {
	_, err := s.db.Exec(`INSERT INTO alert_cooldowns (key,last_sent) VALUES (?,?)
		ON CONFLICT(key) DO UPDATE SET last_sent=excluded.last_sent`, key, t.Unix())
	return err
}

// Cooldown returns the last send time for a key (ok=false when absent).
func (s *Store) Cooldown(key string) (time.Time, bool, error) {
	var ts int64
	err := s.db.QueryRow(`SELECT last_sent FROM alert_cooldowns WHERE key=?`, key).Scan(&ts)
	if err == sql.ErrNoRows {
		return time.Time{}, false, nil
	}
	if err != nil {
		return time.Time{}, false, err
	}
	return time.Unix(ts, 0), true, nil
}

// RemediationEntry is one anti-DPI remediation action with a full
// before-snapshot for one-command rollback.
type RemediationEntry struct {
	ID         int64     `json:"id"`
	CreatedAt  time.Time `json:"created_at"`
	NodeID     string    `json:"node_id"`
	InboundID  int       `json:"inbound_id"`
	Action     string    `json:"action"`
	BeforeJSON string    `json:"before_json"`
	AfterJSON  string    `json:"after_json"`
	Status     string    `json:"status"` // pending | applied | failed | rolled_back
	AppliedBy  string    `json:"applied_by"`
}

// InsertRemediation persists a before-snapshot and returns the new log ID.
func (s *Store) InsertRemediation(e RemediationEntry) (int64, error) {
	res, err := s.db.Exec(`INSERT INTO remediation_log
		(created_at,node_id,inbound_id,action,before_json,after_json,status,applied_by)
		VALUES (?,?,?,?,?,?,?,?)`,
		e.CreatedAt.Unix(), e.NodeID, e.InboundID, e.Action, e.BeforeJSON, e.AfterJSON, e.Status, e.AppliedBy)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// UpdateRemediation sets the after-state, status and operator of a log entry.
func (s *Store) UpdateRemediation(id int64, afterJSON, status, appliedBy string) error {
	_, err := s.db.Exec(`UPDATE remediation_log SET after_json=?, status=?, applied_by=? WHERE id=?`,
		afterJSON, status, appliedBy, id)
	return err
}

// RemediationByID loads one log entry for rollback.
//
// The scan tolerates NULL columns so rows written by the transactional engine
// (which leaves applied_by unset) remain readable through this legacy accessor.
func (s *Store) RemediationByID(id int64) (RemediationEntry, error) {
	var e RemediationEntry
	var ts int64
	var nodeID, action, before, after, status, appliedBy sql.NullString
	err := s.db.QueryRow(`SELECT id,created_at,node_id,inbound_id,action,before_json,after_json,status,applied_by
		FROM remediation_log WHERE id=?`, id).
		Scan(&e.ID, &ts, &nodeID, &e.InboundID, &action, &before, &after, &status, &appliedBy)
	if err != nil {
		return RemediationEntry{}, err
	}
	e.CreatedAt = time.Unix(ts, 0)
	e.NodeID = nodeID.String
	e.Action = action.String
	e.BeforeJSON = before.String
	e.AfterJSON = after.String
	e.Status = status.String
	e.AppliedBy = appliedBy.String
	return e, nil
}

// RemediationHistory returns recent remediation log entries, newest first.
func (s *Store) RemediationHistory(limit int) ([]RemediationEntry, error) {
	if limit <= 0 {
		limit = 20
	}
	rows, err := s.db.Query(`SELECT id,created_at,node_id,inbound_id,action,before_json,after_json,status,applied_by
		FROM remediation_log ORDER BY id DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []RemediationEntry
	for rows.Next() {
		var e RemediationEntry
		var ts int64
		var nodeID, action, before, after, status, appliedBy sql.NullString
		if err := rows.Scan(&e.ID, &ts, &nodeID, &e.InboundID, &action, &before, &after, &status, &appliedBy); err != nil {
			return nil, err
		}
		e.CreatedAt = time.Unix(ts, 0)
		e.NodeID = nodeID.String
		e.Action = action.String
		e.BeforeJSON = before.String
		e.AfterJSON = after.String
		e.Status = status.String
		e.AppliedBy = appliedBy.String
		out = append(out, e)
	}
	return out, rows.Err()
}

// DBHealth runs PRAGMA integrity_check and returns the result string.
func (s *Store) DBHealth() (string, error) {
	var v string
	err := s.db.QueryRow(`PRAGMA integrity_check`).Scan(&v)
	return v, err
}

// DeleteUnknownISPMetrics removes polluted empty or "unknown" ISP rows from
// route_metrics_5m and returns the number of deleted rows.
func (s *Store) DeleteUnknownISPMetrics() (int64, error) {
	res, err := s.db.Exec(`DELETE FROM route_metrics_5m WHERE LOWER(TRIM(COALESCE(isp, ''))) IN ('', 'unknown')`)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}
