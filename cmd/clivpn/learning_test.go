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

func TestLearningCLICohortPaginationAccessesOmittedCohorts(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "cohorts.db")
	cfgPath := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(cfgPath, []byte(fmt.Sprintf("mode: panel\nstorage:\n  db_path: %q\nautomation:\n  enabled: true\n  mode: shadow\n", dbPath)), 0o600); err != nil {
		t.Fatal(err)
	}
	st, err := storage.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(5 * time.Minute)
	for i := 0; i < 10; i++ {
		for j := 0; j < 5; j++ {
			if err := st.MergeBuckets([]storage.Bucket{{
				NodeID: "master", InboundID: i + 1, Port: uint16(10000 + i), Protocol: "vless", Transport: "tcp",
				ASN: uint(44244 + i), ISP: fmt.Sprintf("ISP%02d", i), Province: "Tehran",
				WindowStart: now.Add(time.Duration(j-6) * 5 * time.Minute), Attempts: 10, OK: 9,
			}}); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}

	type doc struct {
		Summary struct {
			CohortCoverage struct {
				Total    int `json:"total"`
				Included int `json:"included"`
				Omitted  int `json:"omitted"`
				Page     int `json:"page"`
				PageSize int `json:"page_size"`
			} `json:"cohort_coverage"`
			Trends []struct {
				ResourceKey string `json:"resource_key"`
			} `json:"trends"`
		} `json:"summary"`
	}
	run := func(extra ...string) doc {
		t.Helper()
		var out bytes.Buffer
		args := append([]string{"summary", "--config", cfgPath, "--json"}, extra...)
		if err := runLearningCLI(&out, args); err != nil {
			t.Fatalf("learning %v: %v", extra, err)
		}
		var d doc
		if err := json.Unmarshal(out.Bytes(), &d); err != nil {
			t.Fatalf("decode summary: %v\n%s", err, out.String())
		}
		return d
	}
	cohortTrends := func(d doc) []string {
		var out []string
		for _, tr := range d.Summary.Trends {
			if !strings.HasPrefix(tr.ResourceKey, "aggregate|") {
				out = append(out, tr.ResourceKey)
			}
		}
		return out
	}
	p0 := run("--cohort-page", "0", "--cohort-page-size", "8")
	if p0.Summary.CohortCoverage.Total != 10 || p0.Summary.CohortCoverage.Included != 8 || p0.Summary.CohortCoverage.Omitted != 2 || p0.Summary.CohortCoverage.PageSize != 8 || len(cohortTrends(p0)) != 8 {
		t.Fatalf("unexpected page 0: %+v trends=%d", p0.Summary.CohortCoverage, len(cohortTrends(p0)))
	}
	p1 := run("--cohort-page", "1", "--cohort-page-size", "8")
	if p1.Summary.CohortCoverage.Included != 2 || p1.Summary.CohortCoverage.Omitted != 8 || len(cohortTrends(p1)) != 2 {
		t.Fatalf("unexpected page 1: %+v trends=%d", p1.Summary.CohortCoverage, len(cohortTrends(p1)))
	}
	seen := map[string]bool{}
	for _, key := range append(cohortTrends(p0), cohortTrends(p1)...) {
		if seen[key] {
			t.Fatalf("pages overlap: %s", key)
		}
		seen[key] = true
	}
	if len(seen) != 10 {
		t.Fatalf("omitted cohorts were not reachable through pagination: %d", len(seen))
	}

	var out bytes.Buffer
	if err := runLearningCLI(&out, []string{"summary", "--config", cfgPath, "--cohort-page-size", "0"}); err == nil {
		t.Fatal("page size 0 must be rejected")
	}
	if err := runLearningCLI(&out, []string{"summary", "--config", cfgPath, "--cohort-page", "-1"}); err == nil {
		t.Fatal("negative page must be rejected")
	}
}
