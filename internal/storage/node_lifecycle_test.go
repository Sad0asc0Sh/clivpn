package storage

import (
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestNodeLifecycleReasonStaysConsistent(t *testing.T) {
	st, err := Open(filepath.Join(t.TempDir(), "lifecycle.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	now := time.Date(2026, 12, 9, 10, 0, 0, 0, time.UTC)

	// A stale reason from an old sweep must not survive a fresh online observation.
	if err := st.UpsertNode(Node{ID: "n1", Online: false, LastHeartbeat: now.Add(-time.Hour),
		Status: NodeStatusStale, StatusReason: "collector heartbeat stale (9999s > 90s)"}); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertNode(Node{ID: "n1", Online: true, LastHeartbeat: now}); err != nil {
		t.Fatal(err)
	}
	nodes, _ := st.Nodes()
	find := func(id string) Node {
		for _, n := range nodes {
			if n.ID == id {
				return n
			}
		}
		t.Fatalf("node %s not found", id)
		return Node{}
	}
	if n := find("n1"); n.Status != NodeStatusOnline || n.StatusReason != "" {
		t.Fatalf("obsolete stale reason survived: %+v", n)
	}

	// Terminal operator/upgrade reasons are preserved.
	if err := st.SetNodeLifecycleStatus("n1", NodeStatusActionRequired, "credential revoked", false); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertNode(Node{ID: "n1", Online: true, LastHeartbeat: now.Add(time.Minute)}); err != nil {
		t.Fatal(err)
	}
	nodes, _ = st.Nodes()
	if n := find("n1"); n.Status != NodeStatusActionRequired || n.StatusReason != "credential revoked" {
		t.Fatalf("terminal lifecycle reason was cleared: %+v", n)
	}

	// Sweep names the heartbeat source and a fresh sweep recovers the stale state.
	if err := st.UpsertNode(Node{ID: "n2", Online: true, LastHeartbeat: now.Add(-time.Hour)}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.SweepStaleNodes(now, NodeStaleThreshold, ""); err != nil {
		t.Fatal(err)
	}
	nodes, _ = st.Nodes()
	if n := find("n2"); n.Status != NodeStatusStale || !strings.Contains(n.StatusReason, "collector heartbeat stale") {
		t.Fatalf("stale reason must name the heartbeat source: %+v", n)
	}
	if err := st.UpsertNode(Node{ID: "n2", Online: true, LastHeartbeat: now.Add(time.Minute)}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.SweepStaleNodes(now.Add(2*time.Minute), NodeStaleThreshold, ""); err != nil {
		t.Fatal(err)
	}
	nodes, _ = st.Nodes()
	if n := find("n2"); n.Status != NodeStatusOnline || n.StatusReason != "" {
		t.Fatalf("fresh evidence must recover the stale lifecycle: %+v", n)
	}
}
