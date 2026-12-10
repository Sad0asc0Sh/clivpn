package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"clivpn/internal/storage"
)

func TestFleetStatusHeartbeatConsistency(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "fleet.db")
	cfgPath := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(cfgPath, []byte(fmt.Sprintf(
		"mode: panel\npanel:\n  node_id: master\nstorage:\n  db_path: %q\n", dbPath)), 0o600); err != nil {
		t.Fatal(err)
	}
	st, err := storage.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	if err := st.UpsertNode(storage.Node{
		ID: "master", Addr: "local", CollectorStatus: "running", PortsObserved: 7, PPS: 49.63,
		LastHeartbeat: now.Add(-30 * time.Second), LastAgentHeartbeat: now.Add(-331 * time.Second),
		Online: false, Status: storage.NodeStatusStale, StatusReason: "agent heartbeat stale (301s > 180s)",
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertNode(storage.Node{
		ID: "node-1", Addr: "198.51.100.20:9443", EnrolledAt: now.Add(-72 * time.Hour),
		LastAgentHeartbeat: now.Add(-10 * time.Second), AgentVersion: "v1.12.2",
		Online: true, Status: storage.NodeStatusOnline,
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}

	var human bytes.Buffer
	if err := runFleetCLI(&human, []string{"status", "--config", cfgPath}); err != nil {
		t.Fatalf("fleet status: %v", err)
	}
	text := human.String()
	for _, want := range []string{
		"total=2", "online=2", "stale=0",
		"role=local_panel", "source=local_collector",
		"role=remote_agent", "source=authenticated_agent",
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("human output missing %q:\n%s", want, text)
		}
	}

	var raw bytes.Buffer
	if err := runFleetCLI(&raw, []string{"status", "--config", cfgPath, "--json"}); err != nil {
		t.Fatalf("fleet status --json: %v", err)
	}
	var doc struct {
		Counts map[string]int             `json:"counts"`
		Nodes  []storage.HeartbeatSummary `json:"nodes"`
	}
	if err := json.Unmarshal(raw.Bytes(), &doc); err != nil {
		t.Fatalf("decode JSON: %v\n%s", err, raw.String())
	}
	if doc.Counts["total"] != 2 || doc.Counts["online"] != 2 || doc.Counts["stale"] != 0 {
		t.Fatalf("JSON counts disagree with the human view: %+v", doc.Counts)
	}
	sources := map[string]string{}
	for _, n := range doc.Nodes {
		sources[n.NodeID] = n.HeartbeatSource
	}
	if sources["master"] != storage.HeartbeatSourceLocalCollector || sources["node-1"] != storage.HeartbeatSourceAuthenticatedAgent {
		t.Fatalf("JSON heartbeat sources disagree with the human view: %+v", sources)
	}
}
