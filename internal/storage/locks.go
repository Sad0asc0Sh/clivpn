package storage

import (
	"database/sql"
	"time"
)

// Lock is one durable per-inbound operation lease.
//
// The lock coordinates CLIVPN writers only: CLI, daemon and the Telegram panel
// all acquire it before mutating an inbound. It cannot prevent a concurrent
// change made directly through the 3x-ui panel, because the external API
// exposes no revision-based conditional write or fencing token.
type Lock struct {
	NodeID      string    `json:"node_id"`
	InboundID   int       `json:"inbound_id"`
	OwnerID     string    `json:"owner_id"`
	OperationID string    `json:"operation_id"`
	LeaseToken  string    `json:"lease_token"`
	AcquiredAt  time.Time `json:"acquired_at"`
	ExpiresAt   time.Time `json:"expires_at"`
	HeartbeatAt time.Time `json:"heartbeat_at"`
}

// Expired reports whether the lease has passed its expiry at now.
func (l Lock) Expired(now time.Time) bool { return !now.Before(l.ExpiresAt) }

// AcquireLock atomically takes the lease for (node_id, inbound_id).
//
// The statement succeeds only when no lease exists, or when the existing lease
// has expired AND its owning operation is no longer in flight. A TTL expiry
// alone therefore never authorizes a new mutation while a prior remote
// operation may still be in progress.
//
// It returns true when the lease is now held by the caller.
func (s *Store) AcquireLock(l Lock, now time.Time) (bool, error) {
	res, err := s.db.Exec(`INSERT INTO inbound_locks
		(node_id,inbound_id,owner_id,operation_id,lease_token,acquired_at,expires_at,heartbeat_at)
		VALUES (?,?,?,?,?,?,?,?)
		ON CONFLICT(node_id,inbound_id) DO UPDATE SET
			owner_id=excluded.owner_id,
			operation_id=excluded.operation_id,
			lease_token=excluded.lease_token,
			acquired_at=excluded.acquired_at,
			expires_at=excluded.expires_at,
			heartbeat_at=excluded.heartbeat_at
		WHERE inbound_locks.expires_at < ?
		  AND NOT EXISTS (
			SELECT 1 FROM remediation_log r
			WHERE r.operation_id = inbound_locks.operation_id
			  AND r.status IN ('prepared','applying','verifying','rolling_back','outcome_unknown','reconciling')
		  )`,
		l.NodeID, l.InboundID, l.OwnerID, l.OperationID, l.LeaseToken,
		l.AcquiredAt.Unix(), l.ExpiresAt.Unix(), l.HeartbeatAt.Unix(), now.Unix())
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	return n > 0, nil
}

// TakeOverExpiredLock replaces an expired lease whose owning operation is the
// operation the caller is resolving.
//
// AcquireLock refuses to hand out a lease while its owning operation is still
// in flight, because a TTL expiry alone must never authorize a *new* mutation
// while a remote operation may still be in progress. Reconciliation is not a
// new mutation: it resolves exactly the operation that owns the orphaned lease,
// so it may take that lease over once the previous owner is presumed dead. A
// lease that has not expired is never taken over, and a lease owned by a
// different operation is never taken over at all.
//
// It returns true when the lease is now held by the caller.
func (s *Store) TakeOverExpiredLock(l Lock, now time.Time) (bool, error) {
	res, err := s.db.Exec(`UPDATE inbound_locks SET
			owner_id=?, lease_token=?, acquired_at=?, expires_at=?, heartbeat_at=?
		WHERE node_id=? AND inbound_id=? AND operation_id=? AND expires_at < ?`,
		l.OwnerID, l.LeaseToken, l.AcquiredAt.Unix(), l.ExpiresAt.Unix(), l.HeartbeatAt.Unix(),
		l.NodeID, l.InboundID, l.OperationID, now.Unix())
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	return n > 0, nil
}

// RenewLock extends a lease. Only the current lease-token owner can renew.
func (s *Store) RenewLock(nodeID string, inboundID int, leaseToken string, heartbeatAt, expiresAt time.Time) (bool, error) {
	res, err := s.db.Exec(`UPDATE inbound_locks SET heartbeat_at=?, expires_at=?
		WHERE node_id=? AND inbound_id=? AND lease_token=?`,
		heartbeatAt.Unix(), expiresAt.Unix(), nodeID, inboundID, leaseToken)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	return n > 0, nil
}

// ReleaseLock drops a lease. Only the current lease-token owner can release,
// so a stale owner can never free another writer's lease.
func (s *Store) ReleaseLock(nodeID string, inboundID int, leaseToken string) (bool, error) {
	res, err := s.db.Exec(`DELETE FROM inbound_locks WHERE node_id=? AND inbound_id=? AND lease_token=?`,
		nodeID, inboundID, leaseToken)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	return n > 0, nil
}

// ReleaseLocksByOperation drops every lease held by one operation. It is used
// during crash recovery when a lease outlives the process that took it.
func (s *Store) ReleaseLocksByOperation(operationID string) (int64, error) {
	res, err := s.db.Exec(`DELETE FROM inbound_locks WHERE operation_id=?`, operationID)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// LockByInbound reads the current lease for one inbound.
func (s *Store) LockByInbound(nodeID string, inboundID int) (Lock, bool, error) {
	var l Lock
	var acquired, expires, heartbeat int64
	err := s.db.QueryRow(`SELECT node_id,inbound_id,owner_id,operation_id,lease_token,acquired_at,expires_at,heartbeat_at
		FROM inbound_locks WHERE node_id=? AND inbound_id=?`, nodeID, inboundID).
		Scan(&l.NodeID, &l.InboundID, &l.OwnerID, &l.OperationID, &l.LeaseToken, &acquired, &expires, &heartbeat)
	if err == sql.ErrNoRows {
		return Lock{}, false, nil
	}
	if err != nil {
		return Lock{}, false, err
	}
	l.AcquiredAt = time.Unix(acquired, 0)
	l.ExpiresAt = time.Unix(expires, 0)
	l.HeartbeatAt = time.Unix(heartbeat, 0)
	return l, true, nil
}

// Locks returns every held lease, ordered by node and inbound.
func (s *Store) Locks() ([]Lock, error) {
	rows, err := s.db.Query(`SELECT node_id,inbound_id,owner_id,operation_id,lease_token,acquired_at,expires_at,heartbeat_at
		FROM inbound_locks ORDER BY node_id,inbound_id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Lock
	for rows.Next() {
		var l Lock
		var acquired, expires, heartbeat int64
		if err := rows.Scan(&l.NodeID, &l.InboundID, &l.OwnerID, &l.OperationID, &l.LeaseToken, &acquired, &expires, &heartbeat); err != nil {
			return nil, err
		}
		l.AcquiredAt = time.Unix(acquired, 0)
		l.ExpiresAt = time.Unix(expires, 0)
		l.HeartbeatAt = time.Unix(heartbeat, 0)
		out = append(out, l)
	}
	return out, rows.Err()
}
