package daemon

import (
	"path/filepath"
	"testing"
	"time"

	"clivpn/internal/storage"
)

func TestMetasForPreservesUnresolvedCoverageWithoutGuessing(t *testing.T) {
	inbs := []storage.Inbound{
		{ID: 1, NodeID: "master", Port: 1001, Protocol: "vless"},
		{ID: 2, NodeID: storage.NodeUnresolved, Port: 1002, Protocol: "vless"},
		{ID: 3, NodeID: "node-2", Port: 1003, Protocol: "vless"},
		{ID: 4, NodeID: storage.NodeUnresolved, Port: 1001, Protocol: "vmess"}, // collides with measured 1
		{ID: 5, NodeID: "master", Port: 1005, Protocol: "trojan"},
	}
	stale := map[string]bool{"master|5": true}
	metas, cov := metasFor(inbs, "master", stale)
	if cov.Measured != 1 || cov.Unresolved != 2 || cov.PortCollision != 1 || cov.Unavailable != 1 || cov.Stale != 1 {
		t.Fatalf("unexpected coverage: %+v", cov)
	}
	byPort := map[uint16]string{}
	for _, m := range metas {
		byPort[m.Port] = m.Attribution
		if m.NodeID != "master" {
			t.Fatalf("collector identity must stay local, got %+v", m)
		}
	}
	if byPort[1001] != monitoringMeasured {
		t.Fatalf("a measured inbound must win a port collision: %+v", byPort)
	}
	if byPort[1002] != monitoringUnresolved {
		t.Fatalf("unresolved inbound must stay monitored and labeled: %+v", byPort)
	}
	if _, ok := byPort[1003]; ok {
		t.Fatalf("a remote-attributed inbound must not appear local: %+v", byPort)
	}
	if _, ok := byPort[1005]; ok {
		t.Fatalf("stale inbound must be excluded: %+v", byPort)
	}
}

func TestBuildCollectorInboundsSeparatesConfiguredFromObserved(t *testing.T) {
	st, err := storage.Open(filepath.Join(t.TempDir(), "coverage.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	now := time.Date(2026, 12, 9, 9, 0, 0, 0, time.UTC)
	if err := st.UpsertInbounds([]storage.Inbound{
		{ID: 1, NodeID: "master", Port: 1001, Protocol: "vless"},
		{ID: 2, NodeID: storage.NodeUnresolved, Port: 1002, Protocol: "vless"},
		{ID: 3, NodeID: storage.NodeUnresolved, Port: 1003, Protocol: "vless"},
	}); err != nil {
		t.Fatal(err)
	}
	// Real traffic exists for inbound 1 (measured) and inbound 2 (unresolved), not 3.
	for _, id := range []int{1, 2} {
		if err := st.MergeBuckets([]storage.Bucket{{
			NodeID: "master", InboundID: id, Port: uint16(1000 + id), Protocol: "vless", Transport: "tcp",
			ASN: 44244, ISP: "MCI", Province: "Tehran", WindowStart: now.Add(-time.Minute),
			Attempts: 7, OK: 7,
		}}); err != nil {
			t.Fatal(err)
		}
	}
	metas, cov, err := BuildCollectorInbounds(st, "master", now.Add(-15*time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if len(metas) != 3 {
		t.Fatalf("expected three monitored resources, got %+v", metas)
	}
	if cov.Measured != 1 || cov.Unresolved != 2 || cov.ObservedResources != 2 || cov.ConfiguredOnly != 1 {
		t.Fatalf("unexpected coverage: %+v", cov)
	}
	observed := map[int]bool{}
	for _, r := range cov.Resources {
		observed[r.InboundID] = r.Observed
		if r.InboundID == 2 && r.Attribution != monitoringUnresolved {
			t.Fatalf("unresolved attribution was not preserved: %+v", r)
		}
	}
	if !observed[1] || !observed[2] || observed[3] {
		t.Fatalf("configured coverage and actual observations were conflated: %+v", observed)
	}
}

func TestAssignmentsForNeverSendsUnresolvedToRemoteNode(t *testing.T) {
	inbs := []storage.Inbound{
		{ID: 1, NodeID: "master", Port: 1001},
		{ID: 2, NodeID: storage.NodeUnresolved, Port: 1002},
		{ID: 3, NodeID: "node-2", Port: 1003},
	}
	local := assignmentsFor(inbs, "master", "master")
	if len(local) != 2 {
		t.Fatalf("local node must receive measured and unresolved assignments: %+v", local)
	}
	remote := assignmentsFor(inbs, "node-2", "master")
	if len(remote) != 1 || remote[0].InboundID != 3 {
		t.Fatalf("remote node must receive only its measured assignment: %+v", remote)
	}
	// Legacy fallback: a remote node with no exact rows may receive resolved rows (the
	// historical replicated-inbound behavior), but never unresolved ones.
	fallback := assignmentsFor(inbs, "node-9", "master")
	if len(fallback) != 2 {
		t.Fatalf("legacy fallback should keep resolved rows: %+v", fallback)
	}
	for _, a := range fallback {
		if a.InboundID == 2 {
			t.Fatalf("unresolved inbound was delivered to a remote node: %+v", fallback)
		}
	}
}

func TestMetasForPreservesRemoteNodeIDOnUnavailableAndStale(t *testing.T) {
	inbs := []storage.Inbound{
		{ID: 3, NodeID: "node-2", Port: 1003, Protocol: "vless"},
		{ID: 5, NodeID: "node-3", Port: 1005, Protocol: "trojan"},
	}
	stale := map[string]bool{"node-3|5": true}
	_, cov := metasFor(inbs, "master", stale)
	if cov.Unavailable != 1 || cov.Stale != 1 {
		t.Fatalf("unexpected coverage: %+v", cov)
	}
	if len(cov.Resources) != 2 || cov.Resources[0].NodeID != "node-2" || cov.Resources[1].NodeID != "node-3" {
		t.Fatalf("unavailable/stale resources must keep their own NodeID instead of local nodeID: %+v", cov.Resources)
	}
}
