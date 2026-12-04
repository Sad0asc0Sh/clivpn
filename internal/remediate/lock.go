package remediate

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"sync"
	"time"

	"clivpn/internal/storage"
)

// Lock reason codes.
const (
	CodeInboundLocked     = "inbound_locked"
	CodeLockNotHeld       = "lock_not_held"
	CodeLockAcquireFailed = "lock_acquire_failed"
)

// ErrInboundLocked is returned when another operation holds the inbound lease
// or when an unresolved remote operation blocks acquisition.
var ErrInboundLocked = errors.New("inbound is locked by another operation")

// lease is a held per-inbound operation lease.
type lease struct {
	nodeID      string
	inboundID   int
	operationID string
	token       string

	stop chan struct{}
	// releaseOnce makes Release idempotent, so an explicit release followed by
	// a deferred one can never return the in-process gate token twice.
	releaseOnce sync.Once
	done        chan struct{}
	// lost is closed when a heartbeat renewal fails, which means the lease is
	// no longer owned and the operation must abort.
	lost chan struct{}
}

func (l *lease) Lost() <-chan struct{} { return l.lost }

// lockManager combines in-process coordination with a durable SQLite lease so
// CLI, daemon and Telegram writers cannot mutate the same inbound concurrently.
//
// No database transaction is held open while an external request is in flight:
// the lease is a committed row, renewed by a background heartbeat.
type lockManager struct {
	store *storage.Store

	mu    sync.Mutex
	local map[string]chan struct{}

	ownerID        string
	leaseDuration  time.Duration
	acquireTimeout time.Duration
	now            func() time.Time
}

func newLockManager(store *storage.Store, leaseDuration, acquireTimeout time.Duration, now func() time.Time) *lockManager {
	if leaseDuration <= 0 {
		leaseDuration = 5 * time.Minute
	}
	if acquireTimeout <= 0 {
		acquireTimeout = 10 * time.Second
	}
	if now == nil {
		now = time.Now
	}
	return &lockManager{
		store:          store,
		local:          map[string]chan struct{}{},
		ownerID:        newOwnerID(),
		leaseDuration:  leaseDuration,
		acquireTimeout: acquireTimeout,
		now:            now,
	}
}

func newOwnerID() string {
	host, _ := os.Hostname()
	buf := make([]byte, 8)
	_, _ = rand.Read(buf)
	return fmt.Sprintf("%s/%d/%s", host, os.Getpid(), hex.EncodeToString(buf))
}

func lockKey(nodeID string, inboundID int) string {
	return fmt.Sprintf("%s|%d", nodeID, inboundID)
}

// localMutex returns the in-process gate for one inbound.
func (m *lockManager) localMutex(key string) chan struct{} {
	m.mu.Lock()
	defer m.mu.Unlock()
	gate, ok := m.local[key]
	if !ok {
		gate = make(chan struct{}, 1)
		gate <- struct{}{}
		m.local[key] = gate
	}
	return gate
}

// Acquire takes the lease for one inbound, bounded by acquireTimeout and
// cancellable through ctx.
//
// The bound is measured in wall-clock time: it is an operational wait, not
// business logic, so it must not depend on an injected clock.
func (m *lockManager) Acquire(ctx context.Context, nodeID string, inboundID int, operationID string) (*lease, error) {
	return m.acquire(ctx, nodeID, inboundID, operationID, false)
}

// AcquireForReconcile takes the lease required to resolve an operation whose
// remote outcome is ambiguous.
//
// When the previous owner died mid-operation, the lease it left behind still
// names this operation. AcquireLock correctly refuses to hand such a lease to a
// new mutation, so without an explicit takeover a crashed operation could never
// be reconciled: recovery would deadlock on the lease of the very operation it
// is trying to resolve. An expired lease owned by this operation may therefore
// be taken over. A lease that has not expired is still respected, because its
// owner may still be alive.
func (m *lockManager) AcquireForReconcile(ctx context.Context, nodeID string, inboundID int, operationID string) (*lease, error) {
	return m.acquire(ctx, nodeID, inboundID, operationID, true)
}

func (m *lockManager) acquire(ctx context.Context, nodeID string, inboundID int, operationID string, allowTakeover bool) (*lease, error) {
	key := lockKey(nodeID, inboundID)
	gate := m.localMutex(key)

	// An already-cancelled context must never acquire a lease, even when the
	// gate happens to be free.
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	// In-process coordination first: this also serializes goroutines inside a
	// single daemon process before touching the database.
	gateTimer := time.NewTimer(m.acquireTimeout)
	select {
	case <-gate:
		gateTimer.Stop()
	case <-ctx.Done():
		gateTimer.Stop()
		return nil, ctx.Err()
	case <-gateTimer.C:
		return nil, fmt.Errorf("%w: %s/%d (another writer in this process)", ErrInboundLocked, nodeID, inboundID)
	}

	token, err := newLeaseToken()
	if err != nil {
		gate <- struct{}{}
		return nil, err
	}

	deadline := time.Now().Add(m.acquireTimeout)
	backoff := 20 * time.Millisecond
	for {
		now := m.now()
		lock := storage.Lock{
			NodeID:      nodeID,
			InboundID:   inboundID,
			OwnerID:     m.ownerID,
			OperationID: operationID,
			LeaseToken:  token,
			AcquiredAt:  now,
			ExpiresAt:   now.Add(m.leaseDuration),
			HeartbeatAt: now,
		}
		held, err := m.store.AcquireLock(lock, now)
		if err != nil {
			gate <- struct{}{}
			return nil, fmt.Errorf("%s: %w", CodeLockAcquireFailed, err)
		}
		if !held && allowTakeover {
			held, err = m.store.TakeOverExpiredLock(lock, now)
			if err != nil {
				gate <- struct{}{}
				return nil, fmt.Errorf("%s: %w", CodeLockAcquireFailed, err)
			}
		}
		if held {
			break
		}
		if !time.Now().Before(deadline) {
			gate <- struct{}{}
			return nil, fmt.Errorf("%w: %s/%d", ErrInboundLocked, nodeID, inboundID)
		}
		timer := time.NewTimer(backoff)
		select {
		case <-ctx.Done():
			timer.Stop()
			gate <- struct{}{}
			return nil, ctx.Err()
		case <-timer.C:
		}
		if backoff < 200*time.Millisecond {
			backoff *= 2
		}
	}

	l := &lease{
		nodeID:      nodeID,
		inboundID:   inboundID,
		operationID: operationID,
		token:       token,
		stop:        make(chan struct{}),
		done:        make(chan struct{}),
		lost:        make(chan struct{}),
	}
	go m.heartbeat(l)
	return l, nil
}

// heartbeat renews the lease while the operation runs.
func (m *lockManager) heartbeat(l *lease) {
	defer close(l.done)
	interval := m.leaseDuration / 3
	if interval < time.Second {
		interval = time.Second
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-l.stop:
			return
		case <-ticker.C:
			now := m.now()
			ok, err := m.store.RenewLock(l.nodeID, l.inboundID, l.token, now, now.Add(m.leaseDuration))
			if err != nil || !ok {
				// Ownership was lost. The caller must abort rather than
				// continue mutating without the lease.
				select {
				case <-l.lost:
				default:
					close(l.lost)
				}
				return
			}
		}
	}
}

// Verify confirms the lease is still owned by this operation.
func (m *lockManager) Verify(l *lease) error {
	if l == nil {
		return fmt.Errorf("%s: no lease held", CodeLockNotHeld)
	}
	current, ok, err := m.store.LockByInbound(l.nodeID, l.inboundID)
	if err != nil {
		return fmt.Errorf("%s: %w", CodeLockAcquireFailed, err)
	}
	if !ok || current.LeaseToken != l.token {
		return fmt.Errorf("%s: lease for %s/%d is no longer owned", CodeLockNotHeld, l.nodeID, l.inboundID)
	}
	if current.Expired(m.now()) {
		return fmt.Errorf("%s: lease for %s/%d has expired", CodeLockNotHeld, l.nodeID, l.inboundID)
	}
	return nil
}

// Release drops the lease. Only the lease-token owner can release, so a stale
// owner can never free another writer's lease.
//
// Release is idempotent: calling it twice is safe, so a caller may release
// explicitly and still keep a deferred release.
func (m *lockManager) Release(l *lease) error {
	if l == nil {
		return nil
	}
	var err error
	l.releaseOnce.Do(func() {
		close(l.stop)
		<-l.done
		_, err = m.store.ReleaseLock(l.nodeID, l.inboundID, l.token)
		m.mu.Lock()
		gate, ok := m.local[lockKey(l.nodeID, l.inboundID)]
		m.mu.Unlock()
		if ok {
			select {
			case gate <- struct{}{}:
			default:
			}
		}
	})
	return err
}

// verifyLease confirms both durable database lease ownership and that the
// in-process heartbeat has not marked the lease as lost. It must be called
// immediately before every external write, including compensation and rollback.
func (e *Engine) verifyLease(l *lease) error {
	if l == nil {
		return snapshotErr(CodeLockNotHeld, "no inbound lease held")
	}
	if err := e.locks.Verify(l); err != nil {
		return snapshotErr(CodeLockNotHeld, "%v", err)
	}
	select {
	case <-l.Lost():
		return snapshotErr(CodeLockNotHeld, "lease for %s/%d was lost", l.nodeID, l.inboundID)
	default:
	}
	return nil
}

func newLeaseToken() (string, error) {
	buf := make([]byte, 16)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("generate lease token: %w", err)
	}
	return hex.EncodeToString(buf), nil
}

func newOperationID() (string, error) {
	buf := make([]byte, 16)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("generate operation id: %w", err)
	}
	return "op-" + hex.EncodeToString(buf), nil
}
