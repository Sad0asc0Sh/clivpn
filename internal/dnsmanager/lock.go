package dnsmanager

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

type lockManager struct {
	store          *storage.Store
	now            func() time.Time
	ownerID        string
	leaseDuration  time.Duration
	acquireTimeout time.Duration

	mu    sync.Mutex
	local map[string]chan struct{}
}

func newLockManager(store *storage.Store, now func() time.Time, leaseDuration, acquireTimeout time.Duration) *lockManager {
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
		now:            now,
		ownerID:        buildOwnerID(),
		leaseDuration:  leaseDuration,
		acquireTimeout: acquireTimeout,
		local:          make(map[string]chan struct{}),
	}
}

type recordLease struct {
	mgr       *lockManager
	recordKey string
	opID      string
	token     string

	stop chan struct{}
	done chan struct{}
	lost chan struct{}
	once sync.Once
}

func (l *recordLease) Lost() <-chan struct{} { return l.lost }

func (l *recordLease) Release() error {
	var err error
	l.once.Do(func() {
		close(l.stop)
		<-l.done
		_, rerr := l.mgr.store.ReleaseDNSLock(l.recordKey, l.token)
		err = rerr
		l.mgr.releaseLocal(l.recordKey)
	})
	return err
}

func (l *recordLease) Verify(now time.Time) error {
	select {
	case <-l.lost:
		return errors.New("dns record lease lost during heartbeat")
	default:
	}
	cur, ok, err := l.mgr.store.DNSLockByRecord(l.recordKey)
	if err != nil {
		return err
	}
	if !ok || cur.LeaseToken != l.token || cur.OperationID != l.opID {
		return errors.New("dns record lease is no longer owned by this operation")
	}
	if cur.Expired(now) {
		return errors.New("dns record lease expired")
	}
	return nil
}

func (m *lockManager) gate(recordKey string) chan struct{} {
	m.mu.Lock()
	defer m.mu.Unlock()
	ch, ok := m.local[recordKey]
	if !ok {
		ch = make(chan struct{}, 1)
		m.local[recordKey] = ch
	}
	return ch
}

func (m *lockManager) acquireLocal(ctx context.Context, recordKey string, deadline time.Time) error {
	ch := m.gate(recordKey)
	for {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		select {
		case ch <- struct{}{}:
			return nil
		default:
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("timed out acquiring local dns lock for %s", recordKey)
		}
		t := time.NewTimer(15 * time.Millisecond)
		select {
		case ch <- struct{}{}:
			t.Stop()
			return nil
		case <-ctx.Done():
			t.Stop()
			return ctx.Err()
		case <-t.C:
		}
	}
}

func (m *lockManager) releaseLocal(recordKey string) {
	ch := m.gate(recordKey)
	select {
	case <-ch:
	default:
	}
}

func (m *lockManager) Acquire(ctx context.Context, recordKey, opID string) (*recordLease, error) {
	return m.acquire(ctx, recordKey, opID, false)
}

func (m *lockManager) AcquireForReconcile(ctx context.Context, recordKey, opID string) (*recordLease, error) {
	return m.acquire(ctx, recordKey, opID, true)
}

func (m *lockManager) acquire(ctx context.Context, recordKey, opID string, reconcile bool) (*recordLease, error) {
	deadline := time.Now().Add(m.acquireTimeout)
	if err := m.acquireLocal(ctx, recordKey, deadline); err != nil {
		return nil, err
	}
	tok := randomHex(16)
	backoff := 20 * time.Millisecond
	for {
		now := m.now().UTC()
		l := storage.DNSRecordLock{
			RecordKey:   recordKey,
			OwnerID:     m.ownerID,
			OperationID: opID,
			LeaseToken:  tok,
			AcquiredAt:  now,
			ExpiresAt:   now.Add(m.leaseDuration),
			HeartbeatAt: now,
		}
		var ok bool
		var err error
		if reconcile {
			ok, err = m.store.AcquireDNSLock(l, now)
			if err == nil && !ok {
				ok, err = m.store.TakeOverExpiredDNSLock(l, now)
			}
		} else {
			ok, err = m.store.AcquireDNSLock(l, now)
		}
		if err != nil {
			m.releaseLocal(recordKey)
			return nil, err
		}
		if ok {
			rl := &recordLease{
				mgr:       m,
				recordKey: recordKey,
				opID:      opID,
				token:     tok,
				stop:      make(chan struct{}),
				done:      make(chan struct{}),
				lost:      make(chan struct{}),
			}
			go rl.runHeartbeat()
			return rl, nil
		}
		if time.Now().After(deadline) {
			m.releaseLocal(recordKey)
			return nil, fmt.Errorf("dns record %s is currently locked by another operation", recordKey)
		}
		t := time.NewTimer(backoff)
		select {
		case <-ctx.Done():
			t.Stop()
			m.releaseLocal(recordKey)
			return nil, ctx.Err()
		case <-t.C:
		}
		if backoff < 200*time.Millisecond {
			backoff *= 2
		}
	}
}

func (l *recordLease) runHeartbeat() {
	defer close(l.done)
	interval := l.mgr.leaseDuration / 3
	if interval < time.Second {
		interval = time.Second
	}
	tk := time.NewTicker(interval)
	defer tk.Stop()
	for {
		select {
		case <-l.stop:
			return
		case <-tk.C:
			now := l.mgr.now().UTC()
			ok, err := l.mgr.store.RenewDNSLock(l.recordKey, l.token, now, now.Add(l.mgr.leaseDuration))
			if err != nil || !ok {
				close(l.lost)
				return
			}
		}
	}
}

func buildOwnerID() string {
	host, _ := os.Hostname()
	if host == "" {
		host = "clivpn"
	}
	return fmt.Sprintf("%s/%d/%s", host, os.Getpid(), randomHex(4))
}

func randomHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}
