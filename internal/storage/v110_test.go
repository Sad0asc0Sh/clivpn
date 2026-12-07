package storage

import (
	"database/sql"
	"encoding/json"
	"errors"
	"path/filepath"
	"testing"
	"time"
)

func TestV110MigrationIdempotentAndFleetTelemetryPreserved(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "v110.db")
	s, err := Open(dbPath)
	if err != nil {
		t.Fatalf("first Open: %v", err)
	}
	s.Close()

	s, err = Open(dbPath)
	if err != nil {
		t.Fatalf("second Open: %v", err)
	}
	defer s.Close()

	// Empty lists serialize to [] rather than null.
	agents, err := s.ListBenchmarkAgents()
	if err != nil {
		t.Fatalf("ListBenchmarkAgents: %v", err)
	}
	if b, _ := json.Marshal(agents); string(b) != "[]" {
		t.Fatalf("expected [] for empty agents, got %s", b)
	}
	eps, err := s.ListBenchmarkEndpoints()
	if err != nil {
		t.Fatalf("ListBenchmarkEndpoints: %v", err)
	}
	if b, _ := json.Marshal(eps); string(b) != "[]" {
		t.Fatalf("expected [] for empty endpoints, got %s", b)
	}
	jobs, err := s.ListBenchmarkJobs(10)
	if err != nil {
		t.Fatalf("ListBenchmarkJobs: %v", err)
	}
	if b, _ := json.Marshal(jobs); string(b) != "[]" {
		t.Fatalf("expected [] for empty jobs, got %s", b)
	}
	exps, err := s.ListExperimentDefinitions()
	if err != nil {
		t.Fatalf("ListExperimentDefinitions: %v", err)
	}
	if b, _ := json.Marshal(exps); string(b) != "[]" {
		t.Fatalf("expected [] for empty experiments, got %s", b)
	}
	profs, err := s.ListLabProfiles()
	if err != nil {
		t.Fatalf("ListLabProfiles: %v", err)
	}
	if b, _ := json.Marshal(profs); string(b) != "[]" {
		t.Fatalf("expected [] for empty profiles, got %s", b)
	}

	// UpsertPanelDiscoveredNode records new node as registered (online=false)
	// and never wipes real agent heartbeats or telemetry counters.
	now := time.Now().UTC().Truncate(time.Second)
	if err := s.UpsertPanelDiscoveredNode("node-2", "DE Node", "203.0.113.10:2053", true, now); err != nil {
		t.Fatalf("UpsertPanelDiscoveredNode initial: %v", err)
	}
	n, err := s.GetNode("node-2")
	if err != nil {
		t.Fatalf("GetNode: %v", err)
	}
	if n.Online || n.Status != NodeStatusRegistered || !n.LastAgentHeartbeat.IsZero() {
		t.Fatalf("discovered node without agent must stay registered/offline: %+v", n)
	}

	if err := s.RecordNodeAgentHeartbeat(NodeAgentHeartbeat{
		ID:                     "node-2",
		Addr:                   "198.51.100.99:443",
		AgentVersion:           "v1.10.0",
		Arch:                   "amd64",
		OSInfo:                 "debian 12",
		Online:                 true,
		PortsObserved:          6,
		PPS:                    42.5,
		CollectorStatus:        "running",
		ScannerPacketsFiltered: 120,
		HeartbeatAt:            now,
	}); err != nil {
		t.Fatalf("RecordNodeAgentHeartbeat: %v", err)
	}

	// Simulate periodic SyncOnce discovering the same node from 3x-ui.
	if err := s.UpsertPanelDiscoveredNode("node-2", "DE Node Updated", "203.0.113.10:2053", true, now.Add(time.Minute)); err != nil {
		t.Fatalf("UpsertPanelDiscoveredNode resync: %v", err)
	}
	n2, err := s.GetNode("node-2")
	if err != nil {
		t.Fatalf("GetNode after resync: %v", err)
	}
	if !n2.Online || n2.PortsObserved != 6 || n2.PPS != 42.5 || n2.CollectorStatus != "running" || n2.ScannerPacketsFiltered != 120 || n2.AgentVersion != "v1.10.0" {
		t.Fatalf("SyncOnce panel discovery overwrote agent telemetry: %+v", n2)
	}
	if n2.Name != "DE Node Updated" || n2.Addr != "203.0.113.10:2053" {
		t.Fatalf("panel metadata name/addr did not update cleanly: %+v", n2)
	}
}

func TestV110NodeEnrollmentCredentialsNoncesUpgradesAndSweep(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "fleet.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	now := time.Now().UTC().Truncate(time.Second)
	if err := s.CreateNodeEnrollment(NodeEnrollmentRecord{
		ID:        "enr-1",
		NodeID:    "node-eu",
		TokenHash: "hash-enr-1",
		CreatedBy: "panel",
		CreatedAt: now,
		ExpiresAt: now.Add(10 * time.Minute),
	}); err != nil {
		t.Fatalf("CreateNodeEnrollment: %v", err)
	}

	// Wrong node ID fails closed.
	if _, err := s.ConsumeNodeEnrollment("other-node", "hash-enr-1", now.Add(time.Minute)); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("expected ErrNoRows on wrong node_id, got %v", err)
	}
	// Expired fails closed.
	if _, err := s.ConsumeNodeEnrollment("node-eu", "hash-enr-1", now.Add(20*time.Minute)); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("expected ErrNoRows on expired enrollment, got %v", err)
	}
	// Valid single-use succeeds once, second attempt fails.
	rec, err := s.ConsumeNodeEnrollment("node-eu", "hash-enr-1", now.Add(time.Minute))
	if err != nil || rec.NodeID != "node-eu" {
		t.Fatalf("ConsumeNodeEnrollment valid failed: %v %+v", err, rec)
	}
	if _, err := s.ConsumeNodeEnrollment("node-eu", "hash-enr-1", now.Add(2*time.Minute)); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("reused enrollment token must fail: %v", err)
	}

	// Credentials lookup & revocation.
	if err := s.InsertNodeCredential(NodeCredentialRecord{
		KeyID:     "k-1",
		NodeID:    "node-eu",
		TokenHash: "cred-hash-1",
		CreatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	cred, err := s.LookupActiveNodeCredentialByHash("cred-hash-1")
	if err != nil || cred.NodeID != "node-eu" {
		t.Fatalf("LookupActiveNodeCredentialByHash failed: %v %+v", err, cred)
	}
	if err := s.RevokeNodeCredentials("node-eu", now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if _, err := s.LookupActiveNodeCredentialByHash("cred-hash-1"); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("revoked credential still returned: %v", err)
	}

	// Replay nonce check.
	fresh, err := s.RecordNodeNonceIfNew("node-eu", "n-1", now.Add(5*time.Minute), now)
	if err != nil || !fresh {
		t.Fatalf("expected fresh nonce accepted, got fresh=%v err=%v", fresh, err)
	}
	fresh2, err := s.RecordNodeNonceIfNew("node-eu", "n-1", now.Add(5*time.Minute), now.Add(time.Second))
	if err != nil || fresh2 {
		t.Fatalf("expected replayed nonce rejected, got fresh=%v err=%v", fresh2, err)
	}

	// Stale and incompatible sweep.
	_ = s.RecordNodeAgentHeartbeat(NodeAgentHeartbeat{
		ID: "node-stale", Online: true, AgentVersion: "v1.10.0", HeartbeatAt: now.Add(-10 * time.Minute),
	})
	_ = s.RecordNodeAgentHeartbeat(NodeAgentHeartbeat{
		ID: "node-oldver", Online: true, AgentVersion: "v1.10.0-rc1", HeartbeatAt: now,
	})
	swept, err := s.SweepStaleNodes(now, NodeStaleThreshold, "v1.10.0")
	if err != nil || swept != 2 {
		t.Fatalf("SweepStaleNodes got %d err=%v, want 2", swept, err)
	}
	staleNode, _ := s.GetNode("node-stale")
	if staleNode.Online || staleNode.Status != NodeStatusStale {
		t.Fatalf("expected stale node marked offline/stale: %+v", staleNode)
	}
	oldVerNode, _ := s.GetNode("node-oldver")
	if oldVerNode.Status != NodeStatusIncompatible {
		t.Fatalf("expected v1.10.0-rc1 < v1.10.0 incompatible: %+v", oldVerNode)
	}

	// Setup runs, maintenance events, AI reports.
	if err := s.UpsertSetupRun(SetupRunRecord{
		RunID: "run-1", Mode: "panel", State: "ready", Version: "v1.10.0",
		StagesJSON: `[{"id":"detect","status":"ok"}]`, StartedAt: now, UpdatedAt: now, CompletedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	sr, err := s.LatestSetupRun()
	if err != nil || sr.RunID != "run-1" || sr.State != "ready" {
		t.Fatalf("LatestSetupRun failed: %v %+v", err, sr)
	}
	if err := s.RecordMaintenanceEvent(MaintenanceEventRecord{
		Timestamp: now, Kind: "reconcile", Target: "n8n", Status: "ok", Summary: "workflows synced",
	}); err != nil {
		t.Fatal(err)
	}
	evs, err := s.ListMaintenanceEvents(10)
	if err != nil || len(evs) != 1 || evs[0].Target != "n8n" {
		t.Fatalf("ListMaintenanceEvents failed: %v %+v", err, evs)
	}
	if err := s.InsertAIReport(AIReportRecord{
		Timestamp: now, Kind: "daily_digest", Source: "ai", SummaryFA: "وضعیت پایدار است.", ReportJSON: `{"summary_fa":"وضعیت پایدار است."}`,
	}); err != nil {
		t.Fatal(err)
	}
	aiRep, err := s.LatestAIReport("daily_digest")
	if err != nil || aiRep.SummaryFA == "" {
		t.Fatalf("LatestAIReport failed: %v %+v", err, aiRep)
	}
}
