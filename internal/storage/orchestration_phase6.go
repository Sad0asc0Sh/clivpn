package storage

import (
	"database/sql"
	"errors"
	"strings"
	"time"
)

// ErrQueueBackpressure is returned when automation_outbox exceeds its bounded capacity.
var ErrQueueBackpressure = errors.New("outbox queue capacity limit exceeded")

// OutboxStats reports queue depth, urgent backlog, coalesced merges, and dead-letter totals.
type OutboxStats struct {
	Queued         int `json:"queued"`
	PriorityQueued int `json:"priority_queued"`
	Sending        int `json:"sending"`
	Sent           int `json:"sent"`
	DeadLetter     int `json:"dead_letter"`
	CoalescedTotal int `json:"coalesced_total"`
}

func migrateOrchestrationPhase6(db *sql.DB) error {
	if err := ensureColumns(db, "workflow_executions", []colDef{
		{name: "event_id", ddl: "TEXT NOT NULL DEFAULT ''"},
		{name: "event_type", ddl: "TEXT NOT NULL DEFAULT ''"},
		{name: "schema_version", ddl: "TEXT NOT NULL DEFAULT ''"},
		{name: "workflow_version", ddl: "TEXT NOT NULL DEFAULT ''"},
		{name: "correlation_id", ddl: "TEXT NOT NULL DEFAULT ''"},
		{name: "last_sequence", ddl: "INTEGER NOT NULL DEFAULT 0"},
		{name: "last_event_at", ddl: "INTEGER NOT NULL DEFAULT 0"},
		{name: "dead_lettered_at", ddl: "INTEGER NOT NULL DEFAULT 0"},
	}); err != nil {
		return err
	}
	if err := ensureColumns(db, "automation_outbox", []colDef{
		{name: "priority", ddl: "INTEGER NOT NULL DEFAULT 2"},
		{name: "event_id", ddl: "TEXT NOT NULL DEFAULT ''"},
		{name: "event_type", ddl: "TEXT NOT NULL DEFAULT ''"},
		{name: "coalesce_key", ddl: "TEXT NOT NULL DEFAULT ''"},
		{name: "coalesced_count", ddl: "INTEGER NOT NULL DEFAULT 1"},
		{name: "correlation_id", ddl: "TEXT NOT NULL DEFAULT ''"},
		{name: "workflow_version", ddl: "TEXT NOT NULL DEFAULT ''"},
	}); err != nil {
		return err
	}
	if err := ensureColumns(db, "n8n_installed_workflows", []colDef{
		{name: "workflow_version", ddl: "TEXT NOT NULL DEFAULT ''"},
	}); err != nil {
		return err
	}
	stmts := []string{
		`CREATE INDEX IF NOT EXISTS idx_auto_outbox_prio_due ON automation_outbox (status, priority, next_attempt_at, created_at)`,
		`CREATE INDEX IF NOT EXISTS idx_auto_outbox_coalesce ON automation_outbox (status, workflow_name, event_type, coalesce_key)`,
	}
	for _, stmt := range stmts {
		if _, err := db.Exec(stmt); err != nil {
			return err
		}
	}
	return nil
}

// EnqueueOrCoalesceOutbox atomically deduplicates idempotency keys, coalesces repetitive
// queued events sharing (workflow_name, event_type, coalesce_key) within window, and applies
// bounded queue backpressure while protecting urgent (priority=1) service-health items.
func (s *Store) EnqueueOrCoalesceOutbox(item AutomationOutboxRecord, window time.Duration, maxDepth int) (deduplicated bool, coalesced bool, err error) {
	if strings.TrimSpace(item.OutboxID) == "" || strings.TrimSpace(item.IdempotencyKey) == "" {
		return false, false, errors.New("outbox_id and idempotency_key are required")
	}
	if item.Priority <= 0 {
		item.Priority = 2
	}
	if item.CoalescedCount <= 0 {
		item.CoalescedCount = 1
	}
	if item.MaxRetries <= 0 {
		item.MaxRetries = 3
	}
	nowUnix := unixOrZero(item.UpdatedAt)
	if nowUnix == 0 {
		nowUnix = unixOrZero(item.CreatedAt)
	}
	if nowUnix == 0 {
		nowUnix = time.Now().UTC().Unix()
	}

	tx, err := s.db.Begin()
	if err != nil {
		return false, false, err
	}
	defer tx.Rollback()

	var existingID string
	err = tx.QueryRow(`SELECT outbox_id FROM automation_outbox WHERE idempotency_key=?`, item.IdempotencyKey).Scan(&existingID)
	if err == nil {
		return true, false, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return false, false, err
	}

	// Repetitive event coalescing across unsent queued entries within window.
	if ck := strings.TrimSpace(item.CoalesceKey); ck != "" && window > 0 {
		cutoff := nowUnix - int64(window.Seconds())
		var targetID string
		var oldPrio int
		cerr := tx.QueryRow(`SELECT outbox_id, priority FROM automation_outbox
			WHERE status='queued' AND workflow_name=? AND event_type=? AND coalesce_key=? AND created_at>=?
			ORDER BY created_at DESC LIMIT 1`,
			item.WorkflowName, item.EventType, ck, cutoff).Scan(&targetID, &oldPrio)
		if cerr == nil && targetID != "" {
			nextPrio := oldPrio
			if item.Priority < nextPrio {
				nextPrio = item.Priority
			}
			if _, uerr := tx.Exec(`UPDATE automation_outbox SET
				payload_json=?, event_id=?, correlation_id=?, priority=?,
				coalesced_count=coalesced_count+1, updated_at=?,
				next_attempt_at=MIN(next_attempt_at, ?)
				WHERE outbox_id=?`,
				item.PayloadJSON, item.EventID, item.CorrelationID, nextPrio,
				nowUnix, unixOrZero(item.NextAttemptAt), targetID); uerr != nil {
				return false, false, uerr
			}
			if err := tx.Commit(); err != nil {
				return false, false, err
			}
			return false, true, nil
		}
		if cerr != nil && !errors.Is(cerr, sql.ErrNoRows) {
			return false, false, cerr
		}
	}

	// Bounded queue backpressure with priority protection for urgent service-health alerts.
	if maxDepth > 0 {
		var pendingCount int
		if err := tx.QueryRow(`SELECT COUNT(*) FROM automation_outbox WHERE status IN ('queued','sending')`).Scan(&pendingCount); err != nil {
			return false, false, err
		}
		if pendingCount >= maxDepth {
			if item.Priority == 1 {
				// Evict oldest routine (priority >= 3) unsent report if available; allow 20% urgent headroom.
				var routineID string
				if serr := tx.QueryRow(`SELECT outbox_id FROM automation_outbox WHERE status='queued' AND priority>=3 ORDER BY created_at ASC LIMIT 1`).Scan(&routineID); serr == nil && routineID != "" {
					_, _ = tx.Exec(`UPDATE automation_outbox SET status='canceled', last_error='evicted_by_urgent_health_priority', updated_at=? WHERE outbox_id=?`, nowUnix, routineID)
				} else if pendingCount >= maxDepth+(maxDepth/5)+1 {
					return false, false, ErrQueueBackpressure
				}
			} else {
				return false, false, ErrQueueBackpressure
			}
		}
	}

	if _, err := tx.Exec(`INSERT INTO automation_outbox
		(outbox_id,operation_id,execution_id,workflow_name,idempotency_key,payload_json,status,
		 retry_count,max_retries,next_attempt_at,last_error,created_at,updated_at,
		 priority,event_id,event_type,coalesce_key,coalesced_count,correlation_id,workflow_version)
		VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		item.OutboxID, item.OperationID, item.ExecutionID, item.WorkflowName, item.IdempotencyKey,
		item.PayloadJSON, firstNonEmptyStr(item.Status, "queued"), item.RetryCount, item.MaxRetries,
		unixOrZero(item.NextAttemptAt), item.LastError, unixOrZero(item.CreatedAt), unixOrZero(item.UpdatedAt),
		item.Priority, item.EventID, item.EventType, item.CoalesceKey, item.CoalescedCount,
		item.CorrelationID, item.WorkflowVersion); err != nil {
		if isSQLiteConstraintError(err) {
			return true, false, nil
		}
		return false, false, err
	}
	if err := tx.Commit(); err != nil {
		return false, false, err
	}
	return false, false, nil
}

// RequeueDeadLetterOutbox moves one dead-letter outbox item back to queued and resets its
// associated workflow_executions record to pending so offline n8n recovery replays cleanly.
func (s *Store) RequeueDeadLetterOutbox(outboxID string, now time.Time) (bool, error) {
	nowUnix := unixOrZero(now)
	if nowUnix == 0 {
		nowUnix = time.Now().UTC().Unix()
	}
	tx, err := s.db.Begin()
	if err != nil {
		return false, err
	}
	defer tx.Rollback()

	var execID string
	err = tx.QueryRow(`SELECT execution_id FROM automation_outbox WHERE outbox_id=? AND status='dead_letter'`, outboxID).Scan(&execID)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	res, err := tx.Exec(`UPDATE automation_outbox SET status='queued', retry_count=0, next_attempt_at=?, last_error='', updated_at=? WHERE outbox_id=? AND status='dead_letter'`,
		nowUnix, nowUnix, outboxID)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return false, nil
	}
	if execID != "" {
		_, _ = tx.Exec(`UPDATE workflow_executions SET status='pending', dead_lettered_at=0, updated_at=? WHERE execution_id=? AND status='failed'`,
			nowUnix, execID)
	}
	if err := tx.Commit(); err != nil {
		return false, err
	}
	return true, nil
}

// RequeueAllDeadLetters requeues up to limit dead-lettered items, optionally filtered by workflow name.
func (s *Store) RequeueAllDeadLetters(limit int, workflowFilter string, now time.Time) (int, error) {
	if limit <= 0 {
		limit = 50
	}
	var rows *sql.Rows
	var err error
	if wf := strings.TrimSpace(workflowFilter); wf != "" {
		rows, err = s.db.Query(`SELECT outbox_id FROM automation_outbox WHERE status='dead_letter' AND workflow_name=? ORDER BY priority ASC, updated_at ASC LIMIT ?`, wf, limit)
	} else {
		rows, err = s.db.Query(`SELECT outbox_id FROM automation_outbox WHERE status='dead_letter' ORDER BY priority ASC, updated_at ASC LIMIT ?`, limit)
	}
	if err != nil {
		return 0, err
	}
	var ids []string
	for rows.Next() {
		var id string
		if serr := rows.Scan(&id); serr != nil {
			rows.Close()
			return 0, serr
		}
		ids = append(ids, id)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return 0, err
	}
	rows.Close()

	count := 0
	for _, id := range ids {
		ok, rerr := s.RequeueDeadLetterOutbox(id, now)
		if rerr != nil {
			return count, rerr
		}
		if ok {
			count++
		}
	}
	return count, nil
}

// OutboxStats returns aggregate outbox queue counts across all statuses.
func (s *Store) OutboxStats() (OutboxStats, error) {
	var st OutboxStats
	rows, err := s.db.Query(`SELECT status, COUNT(*), COALESCE(SUM(CASE WHEN priority <= 1 THEN 1 ELSE 0 END), 0), COALESCE(SUM(CASE WHEN coalesced_count > 1 THEN coalesced_count - 1 ELSE 0 END), 0)
		FROM automation_outbox GROUP BY status`)
	if err != nil {
		return st, err
	}
	defer rows.Close()
	for rows.Next() {
		var status string
		var cnt, prioCnt, coalescedExtra int
		if err := rows.Scan(&status, &cnt, &prioCnt, &coalescedExtra); err != nil {
			return st, err
		}
		st.CoalescedTotal += coalescedExtra
		switch status {
		case "queued":
			st.Queued += cnt
			st.PriorityQueued += prioCnt
		case "sending":
			st.Sending += cnt
		case "sent":
			st.Sent += cnt
		case "dead_letter":
			st.DeadLetter += cnt
		}
	}
	return st, rows.Err()
}
