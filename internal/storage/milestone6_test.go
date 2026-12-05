package storage

import (
	"path/filepath"
	"testing"
	"time"
)

func TestV180UpgradeToV190PreservesExistingDataAndAddsMilestone6Tables(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "v180.db")
	s, err := Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)
	ep := ServiceEndpointRecord{
		ServiceID: "svc-v180", DNSZone: "example.com", RecordName: "edge.example.com", RecordType: "A",
		CurrentDestination: "203.0.113.10", HealthStatus: "healthy", UpdatedAt: now,
	}
	if err := s.UpsertServiceEndpoint(ep); err != nil {
		t.Fatal(err)
	}
	if err := s.SetSetting("automation_mode", "approval"); err != nil {
		t.Fatal(err)
	}
	// Simulate pre-v1.9.0 (v1.8.0) by dropping Milestone 6 tables cleanly.
	for _, tbl := range []string{"ai_request_log", "n8n_installed_workflows", "coordination_leases", "inbound_protections"} {
		if _, err := s.db.Exec("DROP TABLE IF EXISTS " + tbl); err != nil {
			t.Fatal(err)
		}
	}
	s.Close()

	reopened, err := Open(dbPath)
	if err != nil {
		t.Fatalf("v1.8.0 -> v1.9.0 migration reopen failed: %v", err)
	}
	defer reopened.Close()

	for _, tbl := range []string{"inbound_protections", "coordination_leases", "n8n_installed_workflows", "ai_request_log"} {
		cols, cerr := tableColumns(t, reopened, tbl)
		if cerr != nil || len(cols) == 0 {
			t.Fatalf("missing Milestone 6 table %s after migration: cols=%v err=%v", tbl, cols, cerr)
		}
	}
	if !indexExists(t, reopened, "idx_ai_request_day") || !indexExists(t, reopened, "idx_ai_request_incident") {
		t.Fatal("milestone 6 AI request ledger indexes missing after migration")
	}
	got, err := reopened.GetServiceEndpoint("svc-v180")
	if err != nil || got.ServiceID != "svc-v180" || got.CurrentDestination != "203.0.113.10" {
		t.Fatalf("pre-upgrade service endpoint lost: %+v err=%v", got, err)
	}
	if mode, _ := reopened.Setting("automation_mode"); mode != "approval" {
		t.Fatalf("pre-upgrade operator setting lost: %q", mode)
	}
}

func TestInboundProtectionSurvivesReopenAndBlocksByNodeInbound(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "protections.db")
	s, err := Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)
	if err := s.UpsertInboundProtection(InboundProtection{
		NodeID: "node-de-1", InboundID: 10, ServiceID: "svc-edge-de", Reason: "manual override", Actor: "admin:1", CreatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.UpsertInboundProtection(InboundProtection{NodeID: "", InboundID: 10}); err == nil {
		t.Fatal("protection without node_id must be rejected")
	}
	if err := s.UpsertInboundProtection(InboundProtection{NodeID: "node-de-1", InboundID: 0}); err == nil {
		t.Fatal("protection without a positive inbound_id must be rejected")
	}
	s.Close()

	reopened, err := Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	protected, err := reopened.IsInboundProtected("node-de-1", 10)
	if err != nil || !protected {
		t.Fatalf("manual protection lost across restart: protected=%v err=%v", protected, err)
	}
	if other, _ := reopened.IsInboundProtected("node-de-1", 11); other {
		t.Fatal("protection must be scoped to the exact node/inbound pair")
	}
	list, _ := reopened.ListInboundProtections()
	if len(list) != 1 || list[0].ID != "prot-node-de-1-10" || list[0].Actor != "admin:1" || !list[0].CreatedAt.Equal(now) {
		t.Fatalf("unexpected protection rows: %+v", list)
	}
	if err := reopened.RemoveInboundProtection("node-de-1", 10); err != nil {
		t.Fatal(err)
	}
	if err := reopened.RemoveInboundProtection("node-de-1", 10); err == nil {
		t.Fatal("removing an absent protection must be reported")
	}
	if protected, _ := reopened.IsInboundProtected("node-de-1", 10); protected {
		t.Fatal("protection must be removable by an operator action")
	}
}

func TestCoordinationLeaseIsSingleWriterAndExpires(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "lease.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	now := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)
	a := CoordinationLease{Name: "autopilot-cycle", Holder: "panel-A", AcquiredAt: now, HeartbeatAt: now, ExpiresAt: now.Add(90 * time.Second)}

	if _, _, err := s.AcquireCoordinationLease(CoordinationLease{Name: "", Holder: "x"}, now); err == nil {
		t.Fatal("lease without a name must be rejected")
	}
	ok, holder, err := s.AcquireCoordinationLease(a, now)
	if err != nil || !ok || holder != "panel-A" {
		t.Fatalf("first holder must acquire: ok=%v holder=%q err=%v", ok, holder, err)
	}
	ok, holder, err = s.AcquireCoordinationLease(CoordinationLease{Name: "autopilot-cycle", Holder: "cli-B", ExpiresAt: now.Add(90 * time.Second)}, now.Add(10*time.Second))
	if err != nil || ok || holder != "panel-A" {
		t.Fatalf("unexpired lease must never be stolen: ok=%v holder=%q err=%v", ok, holder, err)
	}
	ok, _, err = s.AcquireCoordinationLease(CoordinationLease{Name: "autopilot-cycle", Holder: "panel-A", ExpiresAt: now.Add(3 * time.Minute)}, now.Add(30*time.Second))
	if err != nil || !ok {
		t.Fatalf("holder must renew its own lease: ok=%v err=%v", ok, err)
	}
	ok, _, err = s.AcquireCoordinationLease(CoordinationLease{Name: "autopilot-cycle", Holder: "cli-B", ExpiresAt: now.Add(10 * time.Minute)}, now.Add(4*time.Minute))
	if err != nil || !ok {
		t.Fatalf("expired lease must be claimable: ok=%v err=%v", ok, err)
	}
	leaseLive := func(holder string, expiresAt time.Time, found bool, err error) bool {
		return err == nil && found && holder != "" && now.Before(expiresAt)
	}
	if err := s.ReleaseCoordinationLease("autopilot-cycle", "panel-A"); err != nil {
		t.Fatal(err)
	}
	// cli-B acquired its lease at now+4m with an expiry at now+10m.
	if holder, exp, found, _ := s.GetCoordinationLease("autopilot-cycle"); holder != "cli-B" || !found || !exp.Equal(now.Add(10*time.Minute)) {
		t.Fatalf("release by a non-holder must not drop the lease, holder=%q found=%v exp=%v", holder, found, exp)
	}
	if err := s.ReleaseCoordinationLease("autopilot-cycle", "cli-B"); err != nil {
		t.Fatal(err)
	}
	if leaseLive(s.GetCoordinationLease("autopilot-cycle")) {
		t.Fatal("lease must be released by its holder")
	}
	if leaseLive(s.GetCoordinationLease("missing-lease")) {
		t.Fatal("an unknown lease must not be reported as held")
	}
}

func TestIncidentEpisodeLookupAndAIRequestLedger(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "episode.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	now := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)
	ep := ServiceEndpointRecord{ServiceID: "svc-1", DNSZone: "example.com", RecordName: "a.example.com", RecordType: "A", UpdatedAt: now}
	if err := s.UpsertServiceEndpoint(ep); err != nil {
		t.Fatal(err)
	}
	inc := ServiceIncidentRecord{
		IncidentID: "inc-1", ServiceID: "svc-1", Category: "endpoint_unavailable", Severity: "critical",
		Status: "open", FirstDetectedAt: now, LastObservedAt: now.Add(time.Minute),
	}
	if err := s.UpsertServiceIncident(inc); err != nil {
		t.Fatal(err)
	}
	got, ok, err := s.FindOpenServiceIncident("svc-1", "endpoint_unavailable")
	if err != nil || !ok || got.IncidentID != "inc-1" {
		t.Fatalf("open incident must be found: ok=%v got=%+v err=%v", ok, got, err)
	}
	if _, ok, _ := s.FindOpenServiceIncident("svc-1", "tls_certificate_failure"); ok {
		t.Fatal("episode lookup must be scoped to the incident category")
	}
	plan := RecoveryPlanRecord{
		PlanID: "plan-1", IncidentID: "inc-1", ServiceID: "svc-1", RootCause: "endpoint_unavailable",
		ProposedAction: "failover_dns_endpoint", RiskLevel: "low", AutomationMode: "approval",
		Status: "awaiting_approval", CreatedAt: now, ExpiresAt: now.Add(15 * time.Minute),
	}
	if err := s.UpsertRecoveryPlan(plan); err != nil {
		t.Fatal(err)
	}
	if p, ok, err := s.FindLatestRecoveryPlanForIncident("inc-1"); err != nil || !ok || p.PlanID != "plan-1" || p.Status != "awaiting_approval" || p.PolicyEligible {
		t.Fatalf("latest plan lookup failed: ok=%v p=%+v err=%v", ok, p, err)
	}
	if err := s.ExpireStaleRecoveryPlans(now); err != nil {
		t.Fatal(err)
	}
	// An expired plan must never stay approvable.
	if err := s.ExpireStaleRecoveryPlans(now.Add(16 * time.Minute)); err != nil {
		t.Fatal(err)
	}
	expired, _ := s.GetRecoveryPlan("plan-1")
	if expired.Status != "expired" {
		t.Fatalf("plan past its time box must be closed, got %q", expired.Status)
	}
	resolved, err := s.ResolveServiceIncidents("svc-1", now.Add(2*time.Minute), "inc-none")
	if err != nil || resolved != 1 {
		t.Fatalf("expected exactly one incident to be resolved, got %d err=%v", resolved, err)
	}
	if again, _ := s.ResolveServiceIncidents("svc-1", now.Add(3*time.Minute), ""); again != 0 {
		t.Fatalf("nothing should be left to resolve, got %d", again)
	}
	if _, ok, _ := s.FindOpenServiceIncident("svc-1", "endpoint_unavailable"); ok {
		t.Fatal("recovered incident must no longer be open")
	}
	closed, _ := s.GetServiceIncident("inc-1")
	if closed.Status != "resolved" || closed.ResolvedAt.IsZero() {
		t.Fatalf("resolved incident must record its resolution: %+v", closed)
	}

	for i := 0; i < 3; i++ {
		if err := s.RecordAIRequest(AIRequestRecord{Day: "2026-12-05", Kind: "incident_report", IncidentKey: "inc-2", CreatedAt: now}); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.RecordAIRequest(AIRequestRecord{Day: "2026-12-05", Kind: "route_analysis", CreatedAt: now}); err != nil {
		t.Fatal(err)
	}
	if err := s.RecordAIRequest(AIRequestRecord{Day: "", Kind: "incident_report"}); err == nil {
		t.Fatal("ledger rows without day/kind must be rejected")
	}
	if n, _ := s.CountAIRequests("incident_report", now.Add(-time.Hour)); n != 3 {
		t.Fatalf("expected 3 incident_report requests, got %d", n)
	}
	if n, _ := s.CountAIRequestsForIncident("incident_report", "inc-2", now.Add(-time.Hour)); n != 3 {
		t.Fatalf("expected 3 requests for the incident episode, got %d", n)
	}
	if n, _ := s.CountAIRequests("route_analysis", now.Add(-time.Hour)); n != 1 {
		t.Fatalf("expected 1 route_analysis request, got %d", n)
	}
	// Two-day-old ledger rows are inside the retention window and must survive.
	if err := s.PruneMilestone6(30, now.Add(48*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if n, _ := s.CountAIRequests("incident_report", now.Add(-40*24*time.Hour)); n != 3 {
		t.Fatalf("ledger rows inside retention must survive pruning, got %d", n)
	}
	if err := s.PruneMilestone6(30, now.Add(40*24*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if n, _ := s.CountAIRequests("incident_report", now.Add(-40*24*time.Hour)); n != 0 {
		t.Fatalf("ledger rows beyond retention must be pruned, got %d", n)
	}
}

func TestInstalledN8NWorkflowStateTracksDrift(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "n8nstate.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	now := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)
	if err := s.UpsertN8NInstalledWorkflow(N8NInstalledWorkflow{
		Name: "incident_notification", RemoteID: "wf-1", Checksum: "aaa", Published: true, InstalledBy: "cli", InstalledAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.UpsertN8NInstalledWorkflow(N8NInstalledWorkflow{Name: ""}); err == nil {
		t.Fatal("workflow state without a name must be rejected")
	}
	if err := s.UpsertN8NInstalledWorkflow(N8NInstalledWorkflow{
		Name: "incident_notification", RemoteID: "wf-1", Checksum: "bbb", Published: true, InstalledBy: "cli",
		InstalledAt: now, LastVerifiedAt: now.Add(time.Hour),
	}); err != nil {
		t.Fatal(err)
	}
	rows, err := s.ListN8NInstalledWorkflows()
	if err != nil || len(rows) != 1 || rows[0].Checksum != "bbb" || !rows[0].Published || !rows[0].LastVerifiedAt.Equal(now.Add(time.Hour)) {
		t.Fatalf("installed workflow state must track the latest revision: rows=%+v err=%v", rows, err)
	}
}
