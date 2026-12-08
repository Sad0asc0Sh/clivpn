package main

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"clivpn/internal/storage"
)

func TestLearningCLIProjectsAndReportsDecisionMemory(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "learning.db")
	cfgPath := filepath.Join(dir, "config.yaml")
	cfgText := fmt.Sprintf("mode: panel\nstorage:\n  db_path: %q\nautomation:\n  enabled: true\n  mode: shadow\n", dbPath)
	if err := os.WriteFile(cfgPath, []byte(cfgText), 0o600); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)

	st, err := storage.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if err := st.UpsertServiceEndpoint(storage.ServiceEndpointRecord{
		ServiceID: "svc-learn-1", NodeID: "node-1", InboundID: 1, DNSZone: "example.com",
		RecordName: "edge.example.com", RecordType: "A", ConfigRevision: "rev-1",
		Authorized: true, OwnershipVerified: true,
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertRecoveryPlan(storage.RecoveryPlanRecord{
		PlanID: "plan-learn-1", IncidentID: "inc-learn-1", ServiceID: "svc-learn-1",
		RootCause: "endpoint_unavailable", ProposedAction: "failover_dns", PolicyEligible: true,
		RiskLevel: "low", Status: "rejected", AutomationMode: "shadow",
		CreatedAt: now.Add(-time.Hour), ExpiresAt: now.Add(time.Hour),
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}

	var out bytes.Buffer
	if err := runLearningCLI(&out, []string{"sync", "--config", cfgPath, "--json"}); err != nil {
		t.Fatalf("learning sync: %v", err)
	}
	if !strings.Contains(out.String(), `"scanned": 1`) {
		t.Fatalf("expected one projected plan, got %s", out.String())
	}

	out.Reset()
	if err := runLearningCLI(&out, []string{"decisions", "--config", cfgPath, "--json"}); err != nil {
		t.Fatalf("learning decisions: %v", err)
	}
	if !strings.Contains(out.String(), `"decision_id": "dec-`) || !strings.Contains(out.String(), `"operator_decision": "rejected"`) {
		t.Fatalf("expected a rejected decision projection, got %s", out.String())
	}

	out.Reset()
	if err := runLearningCLI(&out, []string{"summary", "--config", cfgPath, "--json"}); err != nil {
		t.Fatalf("learning summary: %v", err)
	}
	for _, want := range []string{`"total": 1`, `"rejected": 1`, `"evidence_freshness"`} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("summary missing %s: %s", want, out.String())
		}
	}

	out.Reset()
	if err := runLearningCLI(&out, []string{"summary", "--config", cfgPath}); err != nil {
		t.Fatalf("learning summary text: %v", err)
	}
	if !strings.Contains(out.String(), "Decision memory:") || !strings.Contains(out.String(), "Rollback frequency:") {
		t.Fatalf("unexpected text summary: %s", out.String())
	}
}
