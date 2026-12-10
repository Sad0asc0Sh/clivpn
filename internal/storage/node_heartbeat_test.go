package storage

import (
	"path/filepath"
	"sync"
	"testing"
	"time"
)

// productionFixture reproduces the reported production shape:
// Master: local collector heartbeat 30s old, obsolete Agent timestamp 331s old.
// Node 1: authenticated Agent heartbeat fresh, Agent version v1.12.2.
func productionFixture(now time.Time) (Node, Node) {
	master := Node{
		ID: "master", Addr: "local", CollectorStatus: "running", PortsObserved: 7, PPS: 49.63,
		LastHeartbeat:      now.Add(-30 * time.Second),
		LastAgentHeartbeat: now.Add(-331 * time.Second),
		Online:             false,
		Status:             NodeStatusStale,
		StatusReason:       "agent heartbeat stale (301s > 180s)",
	}
	node1 := Node{
		ID: "node-1", Addr: "198.51.100.20:9443", EnrolledAt: now.Add(-72 * time.Hour),
		LastAgentHeartbeat: now.Add(-10 * time.Second),
		AgentVersion:       "v1.12.2",
		Online:             true,
		Status:             NodeStatusOnline,
	}
	return master, node1
}

func TestProductionHeartbeatFixtureResolvesMasterOnline(t *testing.T) {
	now := time.Date(2026, 12, 10, 7, 1, 2, 0, time.UTC)
	master, node1 := productionFixture(now)
	m := ResolveNodeHeartbeat(master, "master", now, 180*time.Second)
	n := ResolveNodeHeartbeat(node1, "master", now, 180*time.Second)

	if m.Role != NodeRoleLocalPanel || m.HeartbeatSource != HeartbeatSourceLocalCollector {
		t.Fatalf("master must use the local collector heartbeat: %+v", m)
	}
	if m.Stale || m.AgeSeconds != 30 {
		t.Fatalf("master must be online with a 30s local heartbeat: %+v", m)
	}
	if m.Status != NodeStatusOnline {
		t.Fatalf("legacy agent stale reason must be corrected at read time: %+v", m)
	}
	if n.Role != NodeRoleRemoteAgent || n.HeartbeatSource != HeartbeatSourceAuthenticatedAgent || n.Stale {
		t.Fatalf("node 1 must use the authenticated agent heartbeat: %+v", n)
	}

	online, stale := 0, 0
	for _, hb := range []NodeHeartbeat{m, n} {
		if hb.Stale {
			stale++
		} else if hb.Role == NodeRoleLocalPanel || hb.Role == NodeRoleRemoteAgent {
			online++
		}
	}
	if online != 2 || stale != 0 {
		t.Fatalf("expected total=2 online=2 stale=0, got online=%d stale=%d", online, stale)
	}
}

func TestGenuinelyStaleHeartbeatsAreStillDetected(t *testing.T) {
	now := time.Date(2026, 12, 10, 7, 1, 2, 0, time.UTC)
	master, node1 := productionFixture(now)

	master.LastHeartbeat = now.Add(-400 * time.Second)
	if hb := ResolveNodeHeartbeat(master, "master", now, 180*time.Second); !hb.Stale || hb.HeartbeatSource != HeartbeatSourceLocalCollector {
		t.Fatalf("stale local collector must be stale: %+v", hb)
	}

	// Fresh panel metadata and a fresh local timestamp do not prove agent health.
	node1.LastAgentHeartbeat = now.Add(-400 * time.Second)
	node1.PanelSeenAt = now
	node1.LastHeartbeat = now
	if hb := ResolveNodeHeartbeat(node1, "master", now, 180*time.Second); !hb.Stale || hb.HeartbeatSource != HeartbeatSourceAuthenticatedAgent {
		t.Fatalf("expired authenticated agent heartbeat must be stale: %+v", hb)
	}
}

func TestSweepUsesRoleAwareHeartbeatAndRecoversStaleReason(t *testing.T) {
	st, err := Open(filepath.Join(t.TempDir(), "heartbeat.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	now := time.Date(2026, 12, 10, 7, 1, 2, 0, time.UTC)
	master, node1 := productionFixture(now)
	if err := st.UpsertNode(master); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertNode(node1); err != nil {
		t.Fatal(err)
	}
	if _, err := st.SweepStaleNodesWithPolicy(now, "master", 180*time.Second, ""); err != nil {
		t.Fatal(err)
	}
	nodes, _ := st.Nodes()
	for _, n := range nodes {
		switch n.ID {
		case "master":
			if !n.Online || n.Status != NodeStatusOnline || n.StatusReason != "" {
				t.Fatalf("master was not recovered: %+v", n)
			}
		case "node-1":
			if !n.Online || n.Status != NodeStatusOnline {
				t.Fatalf("node 1 should stay online: %+v", n)
			}
		}
	}

	// Fresh authenticated agent recovery clears an obsolete stale reason.
	_ = st.SetNodeLifecycleStatus("node-1", NodeStatusStale, "authenticated_agent heartbeat stale (400s > 180s)", false)
	if _, err := st.SweepStaleNodesWithPolicy(now, "master", 180*time.Second, ""); err != nil {
		t.Fatal(err)
	}
	nodes, _ = st.Nodes()
	for _, n := range nodes {
		if n.ID == "node-1" && (n.Status != NodeStatusOnline || n.StatusReason != "") {
			t.Fatalf("fresh agent recovery failed: %+v", n)
		}
	}
}

func TestCustomLocalNodeIDIsUsedInsteadOfHardcodedMaster(t *testing.T) {
	now := time.Date(2026, 12, 10, 7, 1, 2, 0, time.UTC)
	custom := Node{ID: "panel-berlin", Addr: "local", LastHeartbeat: now.Add(-30 * time.Second), CollectorStatus: "running"}
	if hb := ResolveNodeHeartbeat(custom, "panel-berlin", now, 180*time.Second); hb.Role != NodeRoleLocalPanel || hb.HeartbeatSource != HeartbeatSourceLocalCollector {
		t.Fatalf("configured local ID must be honored: %+v", hb)
	}
	other := Node{ID: "master", LastHeartbeat: now.Add(-30 * time.Second)}
	if hb := ResolveNodeHeartbeat(other, "panel-berlin", now, 180*time.Second); hb.Role != NodeRoleUnknown {
		t.Fatalf("an unconfigured node with no agent evidence must be explicit unknown: %+v", hb)
	}
}

func TestHeartbeatMigrationClearsOnlyLocalSyntheticAgentTimestamps(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "v1124.db")
	st, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 10, 7, 1, 2, 0, time.UTC)
	// Simulated v1.12.4 rows written before the migration existed.
	if err := st.UpsertNode(Node{ID: "master", Addr: "local", Online: true, LastHeartbeat: now.Add(-30 * time.Second)}); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertNode(Node{ID: "node-1", EnrolledAt: now.Add(-time.Hour), AgentVersion: "v1.12.2", Online: true, LastAgentHeartbeat: now.Add(-10 * time.Second)}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.db.Exec(`UPDATE nodes SET last_agent_heartbeat=?, status=?, status_reason=? WHERE id='master'`,
		now.Add(-331*time.Second).Unix(), NodeStatusStale, "agent heartbeat stale (301s > 180s)"); err != nil {
		t.Fatal(err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}

	// Reopen runs the migration on the existing database.
	st2, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer st2.Close()
	nodes, _ := st2.Nodes()
	for _, n := range nodes {
		switch n.ID {
		case "master":
			if !n.LastAgentHeartbeat.IsZero() || n.StatusReason != "" {
				t.Fatalf("local synthetic agent timestamp was not reconciled: %+v", n)
			}
		case "node-1":
			if n.LastAgentHeartbeat.IsZero() || n.AgentVersion != "v1.12.2" || n.EnrolledAt.IsZero() {
				t.Fatalf("remote agent metadata must be preserved: %+v", n)
			}
		}
	}
	masterBefore, _ := st2.GetNode("master")

	// Repeated migration is safe (idempotent).
	if err := st2.Close(); err != nil {
		t.Fatal(err)
	}
	st3, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer st3.Close()
	masterAfter, _ := st3.GetNode("master")
	if !masterAfter.LastAgentHeartbeat.IsZero() || masterAfter.StatusReason != masterBefore.StatusReason {
		t.Fatalf("repeated migration changed state: before=%+v after=%+v", masterBefore, masterAfter)
	}
}

func TestSweepPreservesTerminalStatesAndConcurrentUpdates(t *testing.T) {
	st, err := Open(filepath.Join(t.TempDir(), "concurrent.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	now := time.Date(2026, 12, 10, 7, 1, 2, 0, time.UTC)
	if err := st.UpsertNode(Node{ID: "protected", Addr: "local", Online: true, LastHeartbeat: now.Add(-time.Hour)}); err != nil {
		t.Fatal(err)
	}
	if err := st.SetNodeLifecycleStatus("protected", NodeStatusActionRequired, "credential revoked", false); err != nil {
		t.Fatal(err)
	}
	if _, err := st.SweepStaleNodesWithPolicy(now, "master", 180*time.Second, ""); err != nil {
		t.Fatal(err)
	}
	if n, _ := st.GetNode("protected"); n.Status != NodeStatusActionRequired || n.StatusReason != "credential revoked" {
		t.Fatalf("terminal state was overwritten: %+v", n)
	}

	// Concurrent fresh heartbeat writes and stale sweeps must converge on fresh.
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			_ = st.UpsertNode(Node{ID: "racing", Addr: "local", Online: true,
				LastHeartbeat: now.Add(time.Duration(i) * time.Second)})
		}(i)
	}
	for i := 0; i < 10; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _ = st.SweepStaleNodesWithPolicy(now, "master", 180*time.Second, "")
		}()
	}
	wg.Wait()
	if n, _ := st.GetNode("racing"); !n.Online || n.Status == NodeStatusStale {
		t.Fatalf("a stale sweep overwrote a newer observation: %+v", n)
	}
}
