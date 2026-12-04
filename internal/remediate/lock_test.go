package remediate

import (
	"context"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"clivpn/internal/storage"
)

func TestLockIsAtomicAndExclusive(t *testing.T) {
	env := newTestEnv(t)
	first, err := env.engine.locks.Acquire(context.Background(), "master", 1, "op-a")
	if err != nil {
		t.Fatalf("first acquire: %v", err)
	}
	if _, err := env.engine.locks.Acquire(context.Background(), "master", 1, "op-b"); err == nil {
		t.Fatal("a second writer must not acquire a held lease")
	}
	if err := env.engine.locks.Release(first); err != nil {
		t.Fatalf("release: %v", err)
	}
	second, err := env.engine.locks.Acquire(context.Background(), "master", 1, "op-b")
	if err != nil {
		t.Fatalf("acquire after release: %v", err)
	}
	if err := env.engine.locks.Release(second); err != nil {
		t.Fatal(err)
	}
}

func TestDifferentInboundsAndNodesOperateIndependently(t *testing.T) {
	env := newTestEnv(t)
	a, err := env.engine.locks.Acquire(context.Background(), "master", 1, "op-a")
	if err != nil {
		t.Fatal(err)
	}
	defer env.engine.locks.Release(a)

	b, err := env.engine.locks.Acquire(context.Background(), "master", 2, "op-b")
	if err != nil {
		t.Fatalf("a different inbound on the same node must be independent: %v", err)
	}
	defer env.engine.locks.Release(b)

	c, err := env.engine.locks.Acquire(context.Background(), "node-2", 1, "op-c")
	if err != nil {
		t.Fatalf("the same inbound id on a different node must be independent: %v", err)
	}
	defer env.engine.locks.Release(c)
}

func TestConcurrentOperationsOnSameInboundAreSerialized(t *testing.T) {
	env := newTestEnv(t)
	env.engine.locks.acquireTimeout = 300 * time.Millisecond

	holder, err := env.engine.locks.Acquire(context.Background(), "master", 1, "op-holder")
	if err != nil {
		t.Fatal(err)
	}

	var wg sync.WaitGroup
	var mu sync.Mutex
	var successes int
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			lease, err := env.engine.locks.Acquire(context.Background(), "master", 1, "op-concurrent")
			mu.Lock()
			defer mu.Unlock()
			if err == nil {
				successes++
				_ = env.engine.locks.Release(lease)
			}
		}()
	}
	wg.Wait()
	if successes != 0 {
		t.Fatalf("no writer may acquire a held lease; successes = %d", successes)
	}

	if err := env.engine.locks.Release(holder); err != nil {
		t.Fatal(err)
	}
	next, err := env.engine.locks.Acquire(context.Background(), "master", 1, "op-after")
	if err != nil {
		t.Fatalf("the lease must be acquirable after release: %v", err)
	}
	if err := env.engine.locks.Release(next); err != nil {
		t.Fatal(err)
	}
}

func TestSeparateStorageConnectionsCoordinate(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "clivpn.db")
	storeA, err := storage.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer storeA.Close()
	storeB, err := storage.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer storeB.Close()

	now := time.Now()
	ok, err := storeA.AcquireLock(storage.Lock{
		NodeID: "master", InboundID: 1, OwnerID: "a", OperationID: "op-a",
		LeaseToken: "token-a", AcquiredAt: now, ExpiresAt: now.Add(time.Minute), HeartbeatAt: now,
	}, now)
	if err != nil || !ok {
		t.Fatalf("first connection must acquire: ok=%v err=%v", ok, err)
	}
	ok, err = storeB.AcquireLock(storage.Lock{
		NodeID: "master", InboundID: 1, OwnerID: "b", OperationID: "op-b",
		LeaseToken: "token-b", AcquiredAt: now, ExpiresAt: now.Add(time.Minute), HeartbeatAt: now,
	}, now)
	if err != nil {
		t.Fatal(err)
	}
	if ok {
		t.Fatal("a second connection must not acquire a held lease")
	}
}

func TestExpiredLeaseDoesNotAuthorizeWhileOperationInFlight(t *testing.T) {
	env := newTestEnv(t)
	now := env.clock.Now()

	// An operation whose remote outcome may still be in progress.
	op := storage.Operation{
		OperationID: "op-inflight", CreatedAt: now, UpdatedAt: now,
		NodeID: "master", InboundID: 1, Action: ActionRotatePort, State: StateApplying,
	}
	if _, err := env.store.InsertOperation(op); err != nil {
		t.Fatal(err)
	}
	if _, err := env.store.AcquireLock(storage.Lock{
		NodeID: "master", InboundID: 1, OwnerID: "a", OperationID: "op-inflight",
		LeaseToken: "token-a", AcquiredAt: now.Add(-time.Hour), ExpiresAt: now.Add(-time.Minute),
		HeartbeatAt: now.Add(-time.Hour),
	}, now); err != nil {
		t.Fatal(err)
	}

	// The lease is expired, but the remote operation may still be running.
	ok, err := env.store.AcquireLock(storage.Lock{
		NodeID: "master", InboundID: 1, OwnerID: "b", OperationID: "op-new",
		LeaseToken: "token-b", AcquiredAt: now, ExpiresAt: now.Add(time.Minute), HeartbeatAt: now,
	}, now)
	if err != nil {
		t.Fatal(err)
	}
	if ok {
		t.Fatal("a TTL expiry alone must never authorize a new mutation")
	}

	// Once the operation reaches a terminal state, takeover is allowed.
	resolved := op
	resolved.State = StateApplied
	if err := env.store.UpdateOperation(resolved); err != nil {
		t.Fatal(err)
	}
	ok, err = env.store.AcquireLock(storage.Lock{
		NodeID: "master", InboundID: 1, OwnerID: "b", OperationID: "op-new",
		LeaseToken: "token-b", AcquiredAt: now, ExpiresAt: now.Add(time.Minute), HeartbeatAt: now,
	}, now)
	if err != nil {
		t.Fatal(err)
	}
	if !ok {
		t.Fatal("an expired lease with a terminal operation must be reclaimable")
	}
}

func TestOwnerOnlyRenewAndRelease(t *testing.T) {
	env := newTestEnv(t)
	now := env.clock.Now()
	if _, err := env.store.AcquireLock(storage.Lock{
		NodeID: "master", InboundID: 1, OwnerID: "a", OperationID: "op-a",
		LeaseToken: "token-a", AcquiredAt: now, ExpiresAt: now.Add(time.Minute), HeartbeatAt: now,
	}, now); err != nil {
		t.Fatal(err)
	}

	if ok, err := env.store.RenewLock("master", 1, "wrong-token", now, now.Add(2*time.Minute)); err != nil || ok {
		t.Fatalf("a stale owner must not renew: ok=%v err=%v", ok, err)
	}
	if ok, err := env.store.ReleaseLock("master", 1, "wrong-token"); err != nil || ok {
		t.Fatalf("a stale owner must not release: ok=%v err=%v", ok, err)
	}
	if ok, err := env.store.RenewLock("master", 1, "token-a", now, now.Add(2*time.Minute)); err != nil || !ok {
		t.Fatalf("the owner must be able to renew: ok=%v err=%v", ok, err)
	}
	l, ok, err := env.store.LockByInbound("master", 1)
	if err != nil || !ok {
		t.Fatalf("lock must be readable: ok=%v err=%v", ok, err)
	}
	if l.LeaseToken != "token-a" || l.OperationID != "op-a" {
		t.Fatalf("lock = %+v", l)
	}
	if ok, err := env.store.ReleaseLock("master", 1, "token-a"); err != nil || !ok {
		t.Fatalf("the owner must be able to release: ok=%v err=%v", ok, err)
	}
	if _, ok, _ := env.store.LockByInbound("master", 1); ok {
		t.Fatal("the lease must be gone after release")
	}
}

func TestLeaseRenewalKeepsLongOperationsAlive(t *testing.T) {
	env := newTestEnv(t)
	env.engine.locks.leaseDuration = 3 * time.Second
	lease, err := env.engine.locks.Acquire(context.Background(), "master", 1, "op-long")
	if err != nil {
		t.Fatal(err)
	}
	// The heartbeat renews at lease/3; waiting longer than one lease must not
	// lose ownership.
	time.Sleep(4 * time.Second)
	select {
	case <-lease.Lost():
		t.Fatal("heartbeat renewal must keep the lease alive")
	default:
	}
	if err := env.engine.locks.Verify(lease); err != nil {
		t.Fatalf("lease must still be owned: %v", err)
	}
	if err := env.engine.locks.Release(lease); err != nil {
		t.Fatal(err)
	}
}

func TestLockAcquisitionIsBoundedAndCancellable(t *testing.T) {
	env := newTestEnv(t)
	env.engine.locks.acquireTimeout = 200 * time.Millisecond
	held, err := env.engine.locks.Acquire(context.Background(), "master", 1, "op-holder")
	if err != nil {
		t.Fatal(err)
	}
	defer env.engine.locks.Release(held)

	start := time.Now()
	if _, err := env.engine.locks.Acquire(context.Background(), "master", 1, "op-waiter"); err == nil {
		t.Fatal("acquisition must fail while the lease is held")
	}
	if elapsed := time.Since(start); elapsed > 3*time.Second {
		t.Fatalf("acquisition was not bounded: %s", elapsed)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := env.engine.locks.Acquire(ctx, "master", 2, "op-cancelled"); err == nil {
		t.Fatal("a cancelled context must abort acquisition")
	}
}

func TestPreparedOperationIsRejectedWhenItBecomesStale(t *testing.T) {
	env := newTestEnv(t)
	env.seedProbedInbound(1, 443)
	op, err := env.engine.Prepare(context.Background(), env.rotatePortPlan(1, 2087), "op")
	if err != nil {
		t.Fatal(err)
	}
	env.clock.Advance(2 * time.Hour)
	if _, err := env.engine.Execute(context.Background(), op.OperationID, "op"); err == nil {
		t.Fatal("a stale preparation must not be executed")
	}
	if env.mcp.updateCount() != 0 {
		t.Fatal("an expired preparation must not mutate")
	}
	stored, err := env.store.OperationByID(op.OperationID)
	if err != nil {
		t.Fatal(err)
	}
	if stored.State != StateAborted {
		t.Fatalf("state = %q, want aborted", stored.State)
	}
}

func TestUnresolvedRemoteOutcomeBlocksNewMutation(t *testing.T) {
	env := newTestEnv(t)
	env.seedProbedInbound(1, 443)

	op := storage.Operation{
		OperationID: "op-unresolved", CreatedAt: env.clock.Now(), UpdatedAt: env.clock.Now(),
		NodeID: "master", InboundID: 1, Action: ActionRotatePort, State: StateOutcomeUnknown,
	}
	if _, err := env.store.InsertOperation(op); err != nil {
		t.Fatal(err)
	}
	// The lease is absent, but the remote outcome is unresolved.
	if _, err := env.engine.Prepare(context.Background(), env.rotatePortPlan(1, 2087), "op"); err == nil {
		t.Fatal("an unresolved remote outcome must not be bypassed by a fresh preparation")
	}
	if env.mcp.updateCount() != 0 {
		t.Fatal("no mutation may be sent while a prior outcome is unresolved")
	}
}

func TestReleaseLocksByOperation(t *testing.T) {
	env := newTestEnv(t)
	now := env.clock.Now()
	if _, err := env.store.AcquireLock(storage.Lock{
		NodeID: "master", InboundID: 1, OwnerID: "a", OperationID: "op-a",
		LeaseToken: "t", AcquiredAt: now, ExpiresAt: now.Add(time.Minute), HeartbeatAt: now,
	}, now); err != nil {
		t.Fatal(err)
	}
	n, err := env.store.ReleaseLocksByOperation("op-a")
	if err != nil || n != 1 {
		t.Fatalf("released = %d, err=%v", n, err)
	}
	locks, err := env.store.Locks()
	if err != nil {
		t.Fatal(err)
	}
	if len(locks) != 0 {
		t.Fatalf("locks = %+v", locks)
	}
}
