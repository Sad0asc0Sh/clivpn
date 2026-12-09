package storage

import (
	"database/sql"
	"time"
)

// NodeCapacitySample is one management-plane host capacity observation. Pointer fields
// preserve "not measured" distinctly from a measured zero.
type NodeCapacitySample struct {
	ID                   int64     `json:"id"`
	NodeID               string    `json:"node_id"`
	ObservedAt           time.Time `json:"observed_at"`
	CPUUtilPct           *float64  `json:"cpu_util_pct,omitempty"`
	MemoryPressurePct    *float64  `json:"memory_pressure_pct,omitempty"`
	NetUtilPct           *float64  `json:"net_util_pct,omitempty"`
	NetThroughputMbps    *float64  `json:"net_throughput_mbps,omitempty"`
	AvailableCapacityPct *float64  `json:"available_capacity_pct,omitempty"`
	Severity             string    `json:"severity,omitempty"`
}

func migrateCapacityHistory(db *sql.DB) error {
	stmts := []string{
		`CREATE TABLE IF NOT EXISTS node_capacity_samples (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			node_id TEXT NOT NULL,
			observed_at INTEGER NOT NULL,
			cpu_util_pct REAL,
			memory_pressure_pct REAL,
			net_util_pct REAL,
			net_throughput_mbps REAL,
			available_capacity_pct REAL,
			severity TEXT NOT NULL DEFAULT ''
		)`,
		`CREATE INDEX IF NOT EXISTS idx_capacity_node_ts ON node_capacity_samples (node_id, observed_at DESC)`,
		`CREATE INDEX IF NOT EXISTS idx_capacity_ts ON node_capacity_samples (observed_at DESC)`,
	}
	for _, stmt := range stmts {
		if _, err := db.Exec(stmt); err != nil {
			return err
		}
	}
	return nil
}

// RecordNodeCapacitySamples appends measured capacity observations. Unmeasured metrics
// are stored as NULL, never as zero.
func (s *Store) RecordNodeCapacitySamples(samples []NodeCapacitySample) error {
	if len(samples) == 0 {
		return nil
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	stmt, err := tx.Prepare(`INSERT INTO node_capacity_samples
		(node_id,observed_at,cpu_util_pct,memory_pressure_pct,net_util_pct,net_throughput_mbps,available_capacity_pct,severity)
		VALUES (?,?,?,?,?,?,?,?)`)
	if err != nil {
		return err
	}
	defer stmt.Close()
	for _, sm := range samples {
		at := sm.ObservedAt
		if at.IsZero() {
			at = time.Now().UTC()
		}
		// Repeated readings of identical values are not independent fresh evidence.
		// Keep the original observation timestamp and skip the duplicate.
		var lastAt int64
		var cpu, mem, netU, netT, avail sql.NullFloat64
		lerr := tx.QueryRow(`SELECT observed_at,cpu_util_pct,memory_pressure_pct,net_util_pct,net_throughput_mbps,available_capacity_pct
			FROM node_capacity_samples WHERE node_id=? ORDER BY observed_at DESC, id DESC LIMIT 1`, sm.NodeID).
			Scan(&lastAt, &cpu, &mem, &netU, &netT, &avail)
		if lerr != nil && lerr != sql.ErrNoRows {
			return lerr
		}
		if lerr == nil &&
			sameOptionalFloat(sm.CPUUtilPct, nullableFloat(cpu)) &&
			sameOptionalFloat(sm.MemoryPressurePct, nullableFloat(mem)) &&
			sameOptionalFloat(sm.NetUtilPct, nullableFloat(netU)) &&
			sameOptionalFloat(sm.NetThroughputMbps, nullableFloat(netT)) &&
			sameOptionalFloat(sm.AvailableCapacityPct, nullableFloat(avail)) {
			continue
		}
		if _, err := stmt.Exec(sm.NodeID, at.Unix(),
			floatPtrArg(sm.CPUUtilPct), floatPtrArg(sm.MemoryPressurePct), floatPtrArg(sm.NetUtilPct),
			floatPtrArg(sm.NetThroughputMbps), floatPtrArg(sm.AvailableCapacityPct), sm.Severity); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func sameOptionalFloat(a, b *float64) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return *a == *b
}

func floatPtrArg(v *float64) any {
	if v == nil {
		return nil
	}
	return *v
}

func nullableFloat(v sql.NullFloat64) *float64 {
	if !v.Valid {
		return nil
	}
	out := v.Float64
	return &out
}

// ListNodeCapacitySamples returns newest capacity observations, optionally per node.
func (s *Store) ListNodeCapacitySamples(since time.Time, nodeID string, limit int) ([]NodeCapacitySample, error) {
	if limit <= 0 || limit > 5000 {
		limit = 500
	}
	q := `SELECT id,node_id,observed_at,cpu_util_pct,memory_pressure_pct,net_util_pct,net_throughput_mbps,available_capacity_pct,severity
		FROM node_capacity_samples WHERE observed_at>=?`
	args := []any{since.Unix()}
	if nodeID != "" {
		q += " AND node_id=?"
		args = append(args, nodeID)
	}
	// Select the newest bounded window, then return it in ascending time order so the
	// limit drops old history rather than the recent evidence analysts need.
	q += " ORDER BY observed_at DESC, id DESC LIMIT ?"
	args = append(args, limit)
	rows, err := s.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []NodeCapacitySample{}
	for rows.Next() {
		var sm NodeCapacitySample
		var at int64
		var cpu, mem, netU, netT, avail sql.NullFloat64
		if err := rows.Scan(&sm.ID, &sm.NodeID, &at, &cpu, &mem, &netU, &netT, &avail, &sm.Severity); err != nil {
			return nil, err
		}
		sm.ObservedAt = timeFromUnix(at)
		sm.CPUUtilPct = nullableFloat(cpu)
		sm.MemoryPressurePct = nullableFloat(mem)
		sm.NetUtilPct = nullableFloat(netU)
		sm.NetThroughputMbps = nullableFloat(netT)
		sm.AvailableCapacityPct = nullableFloat(avail)
		out = append(out, sm)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for i, j := 0, len(out)-1; i < j; i, j = i+1, j-1 {
		out[i], out[j] = out[j], out[i]
	}
	return out, nil
}

// PruneCapacityHistory removes capacity samples older than the cutoff and reports how
// many rows were removed.
func (s *Store) PruneCapacityHistory(before time.Time) (int64, error) {
	res, err := s.db.Exec(`DELETE FROM node_capacity_samples WHERE observed_at < ?`, before.Unix())
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// LatestNodeCapacitySampleAt returns the newest sample timestamp, or the zero time when
// no capacity history exists.
func (s *Store) LatestNodeCapacitySampleAt() (time.Time, error) {
	var at sql.NullInt64
	if err := s.db.QueryRow(`SELECT MAX(observed_at) FROM node_capacity_samples`).Scan(&at); err != nil {
		return time.Time{}, err
	}
	if !at.Valid {
		return time.Time{}, nil
	}
	return timeFromUnix(at.Int64), nil
}
