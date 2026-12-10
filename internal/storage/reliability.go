package storage

import (
	"database/sql"
	"strings"
	"time"
)

// Reliability detector states. The state machine is deliberately explicit so a
// restart can never silently reset a confirmed incident or a recovering one.
const (
	ReliabilityStateHealthy    = "healthy"
	ReliabilityStatePending    = "pending"
	ReliabilityStateFiring     = "firing"
	ReliabilityStateRecovering = "recovering"
)

// ReliabilityDetectorState is the persisted hysteresis residue for one signal.
// ConsecutiveBad/Good are what make a single noisy sample insufficient to open
// or close an incident, across daemon restarts.
type ReliabilityDetectorState struct {
	SignalKey       string    `json:"signal_key"`
	Kind            string    `json:"kind"`
	Domain          string    `json:"domain"`
	State           string    `json:"state"`
	ConsecutiveBad  int       `json:"consecutive_bad"`
	ConsecutiveGood int       `json:"consecutive_good"`
	Baseline        float64   `json:"baseline"`
	BaselineSamples int       `json:"baseline_samples"`
	LastValue       float64   `json:"last_value"`
	LastObservedAt  time.Time `json:"last_observed_at"`
	FirstBadAt      time.Time `json:"first_bad_at"`
	LastBadAt       time.Time `json:"last_bad_at"`
	IncidentID      string    `json:"incident_id"`
	UpdatedAt       time.Time `json:"updated_at"`
}

func migrateReliability(db *sql.DB) error {
	stmts := []string{
		`CREATE TABLE IF NOT EXISTS reliability_detector_state (
			signal_key TEXT PRIMARY KEY,
			kind TEXT NOT NULL DEFAULT '',
			domain TEXT NOT NULL DEFAULT 'unknown',
			state TEXT NOT NULL DEFAULT 'healthy',
			consecutive_bad INTEGER NOT NULL DEFAULT 0,
			consecutive_good INTEGER NOT NULL DEFAULT 0,
			baseline REAL NOT NULL DEFAULT 0,
			baseline_samples INTEGER NOT NULL DEFAULT 0,
			last_value REAL NOT NULL DEFAULT 0,
			last_observed_at INTEGER NOT NULL DEFAULT 0,
			first_bad_at INTEGER NOT NULL DEFAULT 0,
			last_bad_at INTEGER NOT NULL DEFAULT 0,
			incident_id TEXT NOT NULL DEFAULT '',
			updated_at INTEGER NOT NULL DEFAULT 0
		)`,
		`CREATE INDEX IF NOT EXISTS idx_reliability_detector_kind ON reliability_detector_state (kind, state)`,
	}
	for _, stmt := range stmts {
		if _, err := db.Exec(stmt); err != nil {
			return err
		}
	}
	return nil
}

// GetReliabilityDetectorState returns one persisted detector residue.
func (s *Store) GetReliabilityDetectorState(signalKey string) (ReliabilityDetectorState, bool, error) {
	var d ReliabilityDetectorState
	var lastObs, firstBad, lastBad, updated int64
	err := s.db.QueryRow(`SELECT signal_key, kind, domain, state, consecutive_bad, consecutive_good,
		baseline, baseline_samples, last_value, last_observed_at, first_bad_at, last_bad_at,
		incident_id, updated_at FROM reliability_detector_state WHERE signal_key=?`, signalKey).
		Scan(&d.SignalKey, &d.Kind, &d.Domain, &d.State, &d.ConsecutiveBad, &d.ConsecutiveGood,
			&d.Baseline, &d.BaselineSamples, &d.LastValue, &lastObs, &firstBad, &lastBad,
			&d.IncidentID, &updated)
	if err == sql.ErrNoRows {
		return ReliabilityDetectorState{}, false, nil
	}
	if err != nil {
		return ReliabilityDetectorState{}, false, err
	}
	d.LastObservedAt = timeFromUnix(lastObs)
	d.FirstBadAt = timeFromUnix(firstBad)
	d.LastBadAt = timeFromUnix(lastBad)
	d.UpdatedAt = timeFromUnix(updated)
	return d, true, nil
}

// ListReliabilityDetectorStates returns persisted detector residues, newest first.
func (s *Store) ListReliabilityDetectorStates(kind string, limit int) ([]ReliabilityDetectorState, error) {
	if limit <= 0 || limit > 1000 {
		limit = 200
	}
	q := `SELECT signal_key, kind, domain, state, consecutive_bad, consecutive_good,
		baseline, baseline_samples, last_value, last_observed_at, first_bad_at, last_bad_at,
		incident_id, updated_at FROM reliability_detector_state`
	var args []any
	if strings.TrimSpace(kind) != "" {
		q += ` WHERE kind=?`
		args = append(args, strings.TrimSpace(kind))
	}
	q += ` ORDER BY updated_at DESC LIMIT ?`
	args = append(args, limit)
	rows, err := s.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ReliabilityDetectorState
	for rows.Next() {
		var d ReliabilityDetectorState
		var lastObs, firstBad, lastBad, updated int64
		if err := rows.Scan(&d.SignalKey, &d.Kind, &d.Domain, &d.State, &d.ConsecutiveBad, &d.ConsecutiveGood,
			&d.Baseline, &d.BaselineSamples, &d.LastValue, &lastObs, &firstBad, &lastBad,
			&d.IncidentID, &updated); err != nil {
			return nil, err
		}
		d.LastObservedAt = timeFromUnix(lastObs)
		d.FirstBadAt = timeFromUnix(firstBad)
		d.LastBadAt = timeFromUnix(lastBad)
		d.UpdatedAt = timeFromUnix(updated)
		out = append(out, d)
	}
	return out, rows.Err()
}

// UpsertReliabilityDetectorState persists one detector residue idempotently.
func (s *Store) UpsertReliabilityDetectorState(d ReliabilityDetectorState) error {
	if strings.TrimSpace(d.SignalKey) == "" {
		return nil
	}
	if d.UpdatedAt.IsZero() {
		d.UpdatedAt = time.Now().UTC()
	}
	_, err := s.db.Exec(`INSERT INTO reliability_detector_state (
		signal_key, kind, domain, state, consecutive_bad, consecutive_good, baseline,
		baseline_samples, last_value, last_observed_at, first_bad_at, last_bad_at,
		incident_id, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(signal_key) DO UPDATE SET
			kind=excluded.kind, domain=excluded.domain, state=excluded.state,
			consecutive_bad=excluded.consecutive_bad, consecutive_good=excluded.consecutive_good,
			baseline=excluded.baseline, baseline_samples=excluded.baseline_samples,
			last_value=excluded.last_value, last_observed_at=excluded.last_observed_at,
			first_bad_at=excluded.first_bad_at, last_bad_at=excluded.last_bad_at,
			incident_id=excluded.incident_id, updated_at=excluded.updated_at`,
		d.SignalKey, d.Kind, d.Domain, d.State, d.ConsecutiveBad, d.ConsecutiveGood,
		d.Baseline, d.BaselineSamples, d.LastValue, d.LastObservedAt.Unix(),
		d.FirstBadAt.Unix(), d.LastBadAt.Unix(), d.IncidentID, d.UpdatedAt.Unix())
	return err
}

// timeFromUnix and unixOrZero are shared storage helpers defined alongside the
// other timestamp conversions.
