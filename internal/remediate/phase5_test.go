package remediate

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"clivpn/internal/config"
	"clivpn/internal/mcp"
	"clivpn/internal/storage"
)

type listAwareMCP struct {
	*fakeMCP
	listHook func() ([]map[string]any, error)
}

func (m *listAwareMCP) CallTool(ctx context.Context, name string, args map[string]any) (*mcp.ToolResult, error) {
	if name == "list_inbounds" && m.listHook != nil {
		items, err := m.listHook()
		if err != nil {
			return nil, err
		}
		raw, _ := json.Marshal(map[string]any{"obj": items})
		return &mcp.ToolResult{Content: []mcp.ContentBlock{{Type: "text", Text: string(raw)}}}, nil
	}
	return m.fakeMCP.CallTool(ctx, name, args)
}

type fakePortChecker struct {
	available bool
	reason    string
	err       error
}

func (f fakePortChecker) CheckPortAvailable(_ context.Context, _ string, _ int, _ int, _ string, _ string) (bool, string, error) {
	return f.available, f.reason, f.err
}

type fakeHealthVerifier struct {
	fn  func() (ServiceHealthCheckResult, error)
	res ServiceHealthCheckResult
	err error
}

func (f fakeHealthVerifier) VerifyServiceHealth(_ context.Context, _ storage.Operation, _ *Snapshot, _ *Snapshot) (ServiceHealthCheckResult, error) {
	if f.fn != nil {
		return f.fn()
	}
	return f.res, f.err
}

func wantSnapshotErrCode(t *testing.T, err error, code string) {
	t.Helper()
	var se *SnapshotError
	if !errors.As(err, &se) || se.Code != code {
		t.Fatalf("expected SnapshotError code %q, got %v", code, err)
	}
}

func TestPhase5AutoApplyRemainsFalseByDefault(t *testing.T) {
	cfg := config.Default()
	if cfg.Remediation.AutoApply {
		t.Fatal("Remediation.AutoApply MUST remain false by default for safe port management")
	}
}

func TestPhase5PortResourceSeparationAndCloudflareProxyCompat(t *testing.T) {
	env := newTestEnv(t)
	now := env.clock.Now()

	// Seed digital twin with distinct listener port (443) vs public advertised port (2096).
	if _, err := env.store.ReconcileInboundTwinsSnapshot("panel-1", true, []storage.InboundDigitalTwinRecord{{
		TwinKey:           "panel-1|master|1",
		PanelID:           "panel-1",
		NodeID:            "master",
		InboundID:         1,
		Tag:               "inbound-1",
		OriginalRemark:    "direct-edge",
		DisplayName:       "Edge TLS",
		Enable:            true,
		Direct:            true,
		ListenAddr:        "0.0.0.0",
		ListenerPort:      443,
		AdvertisedPort:    2096,
		Protocol:          "vless",
		Transport:         "ws",
		Security:          "tls",
		CertSNI:           "edge.dgkkala.ir",
		PublicHostnames:   []string{"edge.dgkkala.ir"},
		ClientCount:       5,
		ActiveClientCount: 3,
		ClientCountKnown:  true,
		ConfigRevision:    "rev-twin-1",
		PresentUpstream:   true,
	}}, now); err != nil {
		t.Fatal(err)
	}

	// Seed read-only discovered proxied Cloudflare DNS record + service endpoint + dependency edge.
	if err := env.store.SaveZoneDiscoverySnapshot(storage.DNSZoneDiscoveryStatusRecord{
		ZoneKey: "cloudflare|dgkkala.ir", Provider: "cloudflare", Zone: "dgkkala.ir", Status: "complete", Complete: true, ProviderAvailable: true,
	}, []storage.DiscoveredDNSRecord{{
		InventoryKey: "cloudflare|dgkkala.ir|cf-rec-1",
		Provider:     "cloudflare", Zone: "dgkkala.ir", ZoneID: "z1", ProviderRecordID: "cf-rec-1",
		Name: "edge.dgkkala.ir", RecordType: "A", RecordClass: "A", Content: "203.0.113.10",
		Proxied: true, InventoryState: "matched", OwnershipVerified: true, DiscoveredAt: now, LastSeenAt: now,
	}}); err != nil {
		t.Fatal(err)
	}
	if err := env.store.UpsertServiceEndpoint(storage.ServiceEndpointRecord{
		ServiceID: "svc-edge", NodeID: "master", InboundID: 1, DNSZone: "dgkkala.ir",
		RecordName: "edge.dgkkala.ir", RecordType: "A", CurrentDestination: "203.0.113.10",
		HealthStatus: "healthy", OwnershipVerified: true, Authorized: true, UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	if err := env.store.ReplaceInfraDependencyGraph([]storage.InfraDependencyEdgeRecord{{
		EdgeKey: "edge-1", EdgeKind: "dns_to_endpoint", SourceType: "dns", SourceID: "cloudflare|dgkkala.ir|cf-rec-1",
		TargetType: "inbound", TargetID: "panel-1|master|1", Zone: "dgkkala.ir",
		DNSRecordKey: "cloudflare|dgkkala.ir|cf-rec-1", FQDN: "edge.dgkkala.ir",
		NodeID: "master", InboundID: 1, EvidenceSource: "explicit", MatchReason: "hostname_match",
		Confidence: "high", VerificationStatus: "verified", LastVerifiedAt: now, UpdatedAt: now,
	}}, nil, now); err != nil {
		t.Fatal(err)
	}

	// Switch fakeMCP inbound to TLS/WS so TLS+proxy compatibility rules exercise completely.
	tlsInb := validInbound(1, 443, true)
	tlsInb["streamSettings"] = map[string]any{
		"network":     "ws",
		"security":    "tls",
		"tlsSettings": map[string]any{"serverName": "edge.dgkkala.ir"},
	}
	env.mcp.setCurrent(tlsInb)

	// Port 9443 is invalid under Cloudflare proxied HTTPS DNS -> fail closed.
	badRep, badErr := env.engine.Preflight(context.Background(), env.rotatePortPlan(1, 9443), PreflightOptions{Actor: "admin:1"})
	wantSnapshotErrCode(t, badErr, CodeCompatibilityFailed)
	if badRep.Allowed || badRep.LifecycleStage != StageRejected {
		t.Fatalf("badRep = %+v, want allowed=false stage=%q", badRep, StageRejected)
	}

	// Port 8443 is Cloudflare-proxied compatible: inspect separated resources & no secret leaks.
	goodPlan := env.rotatePortPlan(1, 8443)
	goodPlan.ExplicitApproval = true
	goodRep, goodErr := env.engine.Preflight(context.Background(), goodPlan, PreflightOptions{Actor: "admin:1", ExplicitApproval: true})
	if goodErr != nil || !goodRep.Allowed {
		t.Fatalf("goodPreflight allowed=%v err=%v", goodRep.Allowed, goodErr)
	}
	if goodRep.PortPlan.CurrentListenerPort != 443 || goodRep.PortPlan.TargetListenerPort != 8443 {
		t.Fatalf("listener ports mismatch: %+v", goodRep.PortPlan)
	}
	if goodRep.PortPlan.CurrentAdvertisedPort != 2096 || goodRep.PortPlan.TargetAdvertisedPort != 2096 {
		t.Fatalf("distinct advertised port must be preserved when != listener: %+v", goodRep.PortPlan)
	}
	if len(goodRep.PortPlan.DNSRecords) != 1 || goodRep.PortPlan.DNSRecords[0].ContainsConnectionPort || goodRep.PortPlan.DNSRecords[0].RequiresDNSChange {
		t.Fatalf("DNS records must explicitly indicate ContainsConnectionPort=false and RequiresDNSChange=false: %+v", goodRep.PortPlan.DNSRecords)
	}
	if !goodRep.PortPlan.ClientConfigAffected || !goodRep.PortPlan.SubscriptionSyncNeeded {
		t.Fatalf("expected client & subscription sync flags set: %+v", goodRep.PortPlan)
	}
	if !goodRep.Impact.Disruption.WillDisruptActiveUsers || !goodRep.Impact.Disruption.RequiresExplicitApproval || goodRep.Impact.Disruption.ActiveClients != 3 {
		t.Fatalf("disruption calculation wrong: %+v", goodRep.Impact.Disruption)
	}
	rendered := goodRep.Render()
	for _, secret := range []string{"11111111-2222-3333-4444-555555555555", "a@example.com", "demo-private-key"} {
		if strings.Contains(rendered, secret) {
			t.Fatalf("secret %q leaked into PreflightReport.Render(): %s", secret, rendered)
		}
	}
}

func TestPhase5PortConflictsAcrossLivePanelTwinsAndChecker(t *testing.T) {
	env := newTestEnv(t)
	now := env.clock.Now()

	// Sibling inbound #2 owns listener port 2087 in digital twins.
	if _, err := env.store.ReconcileInboundTwinsSnapshot("panel-1", true, []storage.InboundDigitalTwinRecord{{
		TwinKey: "panel-1|master|2", PanelID: "panel-1", NodeID: "master", InboundID: 2,
		Enable: true, Direct: true, ListenerPort: 2087, Protocol: "vless", PresentUpstream: true,
	}}, now); err != nil {
		t.Fatal(err)
	}
	if _, err := env.engine.Prepare(context.Background(), env.rotatePortPlan(1, 2087), "admin:1"); err == nil {
		t.Fatal("Prepare must fail closed on digital twin listener port conflict")
	} else {
		wantSnapshotErrCode(t, err, CodePortConflict)
	}
	if env.mcp.updateCount() != 0 {
		t.Fatal("port conflict must cause zero panel updates")
	}

	// Verify Plan skips port 2087 (reserved by twin) and picks unused 8443/2096 instead.
	env.seedProbedInbound(1, 443)
	plans, err := env.engine.Plan(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	for _, pl := range plans {
		if pl.Action == ActionRotatePort && fmt.Sprint(pl.After["port"]) == "2087" {
			t.Fatalf("Plan picked twin-occupied port 2087: %+v", pl)
		}
	}

	// Live panel list_inbounds conflict detected even if DB was stale (e.g. port 2096 appeared on #3 live).
	lmcp := &listAwareMCP{
		fakeMCP: env.mcp,
		listHook: func() ([]map[string]any, error) {
			return []map[string]any{
				validInbound(1, 443, true),
				validInbound(3, 2096, true),
			}, nil
		},
	}
	liveEngine := NewWithOptions(env.store, lmcp, testConfig(filepath.Join(env.dir, "snapshot.key")), Options{
		Now:             env.clock.Now,
		SnapshotKeyPath: filepath.Join(env.dir, "snapshot.key"),
	})
	_, err = liveEngine.Prepare(context.Background(), env.rotatePortPlan(1, 2096), "admin:1")
	wantSnapshotErrCode(t, err, CodePortConflict)

	// Host listener checker rejection.
	hostEngine := NewWithOptions(env.store, env.mcp, testConfig(filepath.Join(env.dir, "snapshot.key")), Options{
		Now:                 env.clock.Now,
		SnapshotKeyPath:     filepath.Join(env.dir, "snapshot.key"),
		PortConflictChecker: fakePortChecker{available: false, reason: "port bound by external nginx process"},
	})
	_, err = hostEngine.Prepare(context.Background(), env.rotatePortPlan(1, 8443), "admin:1")
	wantSnapshotErrCode(t, err, CodePortConflict)
}

func TestPhase5FrozenServiceAndAutonomousApprovalGate(t *testing.T) {
	env := newTestEnv(t)
	now := env.clock.Now()

	// Autonomous actor must be refused even on a healthy plan when AutoApply is false.
	for _, autoActor := range []string{"", "autopilot", "autopilot:scheduler", "autonomous"} {
		if _, err := env.engine.Prepare(context.Background(), env.rotatePortPlan(1, 8443), autoActor); err == nil {
			t.Fatalf("autonomous actor %q must be refused at Prepare", autoActor)
		}
	}
	opRequireApproval := env.rotatePortPlan(1, 8443)
	opRequireApproval.RequireExplicitApproval = true
	_, err := env.engine.Prepare(context.Background(), opRequireApproval, "admin:1")
	wantSnapshotErrCode(t, err, CodeApprovalRequired)

	// Freeze linked service endpoint AFTER Prepare -> Execute must abort before any remote mutation.
	op, err := env.engine.Prepare(context.Background(), env.rotatePortPlan(1, 8443), "admin:1")
	if err != nil {
		t.Fatal(err)
	}
	if err := env.store.UpsertServiceEndpoint(storage.ServiceEndpointRecord{
		ServiceID: "svc-freeze", NodeID: "master", InboundID: 1, DNSZone: "dgkkala.ir",
		RecordName: "srv.dgkkala.ir", RecordType: "A", CurrentDestination: "1.2.3.4",
		Frozen: true, FrozenBy: "secops", FrozenReason: "incident freeze", UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	_, execErr := env.engine.Execute(context.Background(), op.OperationID, "admin:1")
	wantSnapshotErrCode(t, execErr, CodeInboundProtected)
	if env.mcp.updateCount() != 0 {
		t.Fatal("frozen service must prevent panel updates")
	}
}

func TestPhase5CapabilityCompatibilityAndFullLabLifecycle(t *testing.T) {
	env := newTestEnv(t)
	now := env.clock.Now()

	// Incompatible installed core version (xray 1.8.24 < required min 25.1.1) -> fail closed!
	if err := env.store.UpsertCoreInventory(storage.CoreInventoryRecord{
		InventoryID: "xray-local", ComponentKind: "core_binary", CoreFamily: "xray", ComponentName: "xray",
		Version: "1.8.24", DigestVerified: true, EvidenceSource: "local_binary_inspection",
		VerificationMethod: "sha256", Confidence: "high", Available: true,
		DiscoveredAt: now, ExpiresAt: now.Add(24 * time.Hour),
	}); err != nil {
		t.Fatal(err)
	}
	if err := env.store.UpsertCapabilityDefinition(storage.CapabilityDefinitionRecord{
		CapabilityID: "xray-core/VLESS/TCP", SchemaVersion: "cap-registry/v1", CoreFamily: "xray-core",
		MinCoreVersion: "25.1.1", Protocol: "VLESS", Transport: "TCP", SpecState: "SUPPORTED",
		DiscoveredAt: now, ExpiresAt: now.Add(24 * time.Hour), DigestSHA256: "cap-sha-1",
	}); err != nil {
		t.Fatal(err)
	}
	_, err := env.engine.Prepare(context.Background(), env.rotatePortPlan(1, 8443), "admin:1")
	wantSnapshotErrCode(t, err, CodeCompatibilityFailed)

	// Upgrade inventory to compatible version + seed matching observation -> passes preflight.
	if err := env.store.UpsertCoreInventory(storage.CoreInventoryRecord{
		InventoryID: "xray-local", ComponentKind: "core_binary", CoreFamily: "xray-core", ComponentName: "xray",
		Version: "25.2.0", DigestVerified: true, EvidenceSource: "local_binary_inspection",
		VerificationMethod: "sha256", Confidence: "high", Available: true,
		DiscoveredAt: now, ExpiresAt: now.Add(24 * time.Hour),
	}); err != nil {
		t.Fatal(err)
	}
	if err := env.store.InsertCapabilityObservation(storage.CapabilityObservationRecord{
		ObservationID: "obs-1", CapabilityID: "xray-core/VLESS/TCP", CoreFamily: "xray-core", CoreVersion: "25.2.0",
		ObservedState: "SUPPORTED", EvidenceSource: "local_binary_inspection", VerificationMethod: "version_probe",
		Confidence: "high", ObservedAt: now, ExpiresAt: now.Add(24 * time.Hour),
	}); err != nil {
		t.Fatal(err)
	}

	// Seed passing and failing lab runs.
	if err := env.store.UpsertLabProfile(storage.LabProfileRecord{
		ProfileID: "prof-vless", Label: "VLESS Reality", CoreFamily: "xray", Protocol: "vless", Transport: "tcp", CurrentRevision: 1, Status: "active", CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	if err := env.store.CreateLabProfileRevision(storage.LabProfileRevisionRecord{
		ProfileID: "prof-vless", Revision: 1, CoreFamily: "xray", CoreVersion: "25.2.0",
		Protocol: "vless", Transport: "tcp", SchemaVersion: "1", ConfigDigest: "cfg-1",
		LabEnvironment: "isolated", CreatedAt: now, CreatedSource: "test", Status: "verified", PayloadJSON: "{}",
	}); err != nil {
		t.Fatal(err)
	}
	if err := env.store.SaveLabRun(storage.LabRunRecord{
		LabRunID: "lab-fail-1", ProfileID: "prof-vless", ProfileRevision: 1, ConfigDigest: "cfg-1",
		Status: "failed", ExecutionKind: "synthetic", CoreFamily: "xray", CoreVersion: "25.2.0",
		FailureCategory: "handshake_failed", FailureReason: "timeout", StartedAt: now, CompletedAt: now, PayloadJSON: "{}",
	}); err != nil {
		t.Fatal(err)
	}
	if err := env.store.SaveLabRun(storage.LabRunRecord{
		LabRunID: "lab-pass-1", ProfileID: "prof-vless", ProfileRevision: 1, ConfigDigest: "cfg-1",
		Status: "passed", ExecutionKind: "real_runtime", CoreFamily: "xray", CoreVersion: "25.2.0",
		RealRuntimeValidated: true, CleanupVerified: true, StartedAt: now, CompletedAt: now, PayloadJSON: "{}",
	}); err != nil {
		t.Fatal(err)
	}

	op, err := env.engine.Prepare(context.Background(), env.rotatePortPlan(1, 8443), "admin:1")
	if err != nil {
		t.Fatalf("Prepare with compatible core: %v", err)
	}
	if op.LifecycleStage != StageValidated {
		t.Fatalf("initial stage = %q, want %q", op.LifecycleStage, StageValidated)
	}
	if _, lerr := env.engine.RecordLabVerification(context.Background(), op.OperationID, "lab-fail-1", "admin:1"); lerr == nil {
		t.Fatal("failed lab run must be rejected")
	}
	op, err = env.engine.RecordLabVerification(context.Background(), op.OperationID, "lab-pass-1", "admin:1")
	if err != nil || op.LifecycleStage != StageLabTested {
		t.Fatalf("RecordLabVerification = (%v, %v), want stage=%q", op.LifecycleStage, err, StageLabTested)
	}
	op, err = env.engine.AuthorizeOperation(context.Background(), op.OperationID, "admin:1", "chg-ticket-99")
	if err != nil || op.LifecycleStage != StageAuthorized || op.AuthorizationRef != "chg-ticket-99" {
		t.Fatalf("AuthorizeOperation = (%+v, %v)", op, err)
	}
	applied, err := env.engine.Execute(context.Background(), op.OperationID, "admin:1")
	if err != nil || applied.State != StateApplied || applied.LifecycleStage != StageCommitted {
		t.Fatalf("Execute = (%q/%q, %v), want applied/committed", applied.State, applied.LifecycleStage, err)
	}
	rep, err := env.engine.Report(applied.OperationID)
	if err != nil {
		t.Fatal(err)
	}
	if rep.LifecycleStage != StageCommitted || rep.LabRunID != "lab-pass-1" || rep.AuthorizationRef != "chg-ticket-99" {
		t.Fatalf("Report missing Phase 5 fields: %+v", rep)
	}
	trs, _ := env.engine.Transitions(applied.OperationID)
	var gotStages []string
	for _, tr := range trs {
		gotStages = append(gotStages, tr.ToStage)
	}
	wantStages := []string{StageValidated, StageLabTested, StageAuthorized, StageExecuting, StageVerifying, StageCommitted}
	if len(gotStages) != len(wantStages) {
		t.Fatalf("stage ledger mismatch: got %v, want %v", gotStages, wantStages)
	}
	for i := range wantStages {
		if gotStages[i] != wantStages[i] {
			t.Fatalf("stage[%d] = %q, want %q (all=%v)", i, gotStages[i], wantStages[i], gotStages)
		}
	}
}

func TestPhase5ServiceHealthVerificationAndCompensatingRollback(t *testing.T) {
	// Subtest A: real NetServiceHealthVerifier against live loopback TCP listener succeeds cleanly.
	t.Run("real_tcp_listener_healthy", func(t *testing.T) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		go func() {
			for {
				c, aerr := ln.Accept()
				if aerr != nil {
					return
				}
				_ = c.Close()
			}
		}()
		targetPort := ln.Addr().(*net.TCPAddr).Port

		env := newTestEnv(t)
		inb := validInbound(1, 443, true)
		inb["listen"] = "127.0.0.1"
		env.mcp.setCurrent(inb)

		eng := NewWithOptions(env.store, env.mcp, testConfig(filepath.Join(env.dir, "snapshot.key")), Options{
			Now:                env.clock.Now,
			SnapshotKeyPath:    filepath.Join(env.dir, "snapshot.key"),
			HealthVerifier:     &NetServiceHealthVerifier{Store: env.store, DialHost: "127.0.0.1", Timeout: 2 * time.Second},
			RequireHealthCheck: true,
		})
		op, err := eng.Prepare(context.Background(), env.rotatePortPlan(1, targetPort), "admin:1")
		if err != nil {
			t.Fatal(err)
		}
		res, err := eng.Execute(context.Background(), op.OperationID, "admin:1")
		if err != nil || res.State != StateApplied || res.LifecycleStage != StageCommitted {
			t.Fatalf("Execute with live TCP health = (%q/%q, %v)", res.State, res.LifecycleStage, err)
		}
		if res.ServiceHealthStatus != "healthy" || res.ServiceHealthVerifiedAt.IsZero() {
			t.Fatalf("expected healthy timestamp, got status=%q at=%v", res.ServiceHealthStatus, res.ServiceHealthVerifiedAt)
		}
	})

	// Subtest B: MCP write returns 200 and read-back passes, but target TCP listener refuses connection ->
	// must NOT mark applied; must execute verified compensating rollback back to 443.
	t.Run("unhealthy_port_triggers_verified_compensating_rollback", func(t *testing.T) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		deadPort := ln.Addr().(*net.TCPAddr).Port
		_ = ln.Close() // guaranteed dead/refusing connections cleanly

		env := newTestEnv(t)
		eng := NewWithOptions(env.store, env.mcp, testConfig(filepath.Join(env.dir, "snapshot.key")), Options{
			Now:                env.clock.Now,
			SnapshotKeyPath:    filepath.Join(env.dir, "snapshot.key"),
			HealthVerifier:     &NetServiceHealthVerifier{Store: env.store, DialHost: "127.0.0.1", Timeout: 500 * time.Millisecond},
			RequireHealthCheck: true,
		})
		op, err := eng.Prepare(context.Background(), env.rotatePortPlan(1, deadPort), "admin:1")
		if err != nil {
			t.Fatal(err)
		}
		res, execErr := eng.Execute(context.Background(), op.OperationID, "admin:1")
		wantSnapshotErrCode(t, execErr, CodeServiceHealthFailed)
		if res.State != StateRolledBack || res.LifecycleStage != StageRolledBack {
			t.Fatalf("res state/stage = %q/%q, want rolled_back", res.State, res.LifecycleStage)
		}
		if res.RollbackVerifiedAt.IsZero() {
			t.Fatal("compensating rollback verification timestamp missing")
		}
		if got := toIntMust(t, env.mcp.state()["port"]); got != 443 {
			t.Fatalf("live port after compensating rollback = %d, want 443", got)
		}
	})

	// Subtest C: health check fails AND external admin concurrently mutated live config ->
	// refuse unsafe auto-rollback and quarantine cleanly as ConflictDetected.
	t.Run("unhealthy_with_concurrent_drift_refuses_unsafe_rollback", func(t *testing.T) {
		env := newTestEnv(t)
		failHealth := fakeHealthVerifier{
			fn: func() (ServiceHealthCheckResult, error) {
				// Simulate concurrent external admin edit right before compensating rollback runs.
				drifted := deepCopyMap(env.mcp.state())
				drifted["port"] = 9999
				drifted["enable"] = false
				env.mcp.setCurrent(drifted)
				return ServiceHealthCheckResult{Healthy: false, ReasonCode: "probe_timeout", Detail: "timeout"}, nil
			},
		}
		eng := NewWithOptions(env.store, env.mcp, testConfig(filepath.Join(env.dir, "snapshot.key")), Options{
			Now:                env.clock.Now,
			SnapshotKeyPath:    filepath.Join(env.dir, "snapshot.key"),
			HealthVerifier:     failHealth,
			RequireHealthCheck: true,
		})
		op, err := eng.Prepare(context.Background(), env.rotatePortPlan(1, 2087), "admin:1")
		if err != nil {
			t.Fatal(err)
		}
		res, execErr := eng.Execute(context.Background(), op.OperationID, "admin:1")
		wantSnapshotErrCode(t, execErr, CodeDriftDetected)
		if res.State != StateConflictDetected || res.LifecycleStage != StageConflictDetected {
			t.Fatalf("expected conflict_detected without overwriting external edit, got %q/%q", res.State, res.LifecycleStage)
		}
		if got := toIntMust(t, env.mcp.state()["port"]); got != 9999 {
			t.Fatalf("external edit 9999 was overwritten to %d", got)
		}
	})
}

func TestPhase5CrashRecoveryStaleRevisionAndConcurrency(t *testing.T) {
	// Crash mid-applying where panel already updated to 2087, then recovered engine enforces health check.
	t.Run("crash_reconcile_verifies_service_health", func(t *testing.T) {
		env := newTestEnv(t)
		op, err := env.engine.Prepare(context.Background(), env.rotatePortPlan(1, 2087), "admin:1")
		if err != nil {
			t.Fatal(err)
		}
		// Simulate crash right after sending update: live is at 2087 while DB stalled in StateApplying.
		env.mcp.setCurrent(validInbound(1, 2087, true))
		if err := env.engine.transition(op, StateApplying, "", "simulated crash point"); err != nil {
			t.Fatal(err)
		}

		// Rebooted engine with failing health check recovers by safely rolling back to 443.
		rebooted := NewWithOptions(env.store, env.mcp, testConfig(filepath.Join(env.dir, "snapshot.key")), Options{
			Now:                env.clock.Now,
			SnapshotKeyPath:    filepath.Join(env.dir, "snapshot.key"),
			HealthVerifier:     fakeHealthVerifier{res: ServiceHealthCheckResult{Healthy: false, ReasonCode: "dead_socket", Detail: "refused"}},
			RequireHealthCheck: true,
		})
		ops, recErr := rebooted.Reconcile(context.Background())
		if recErr != nil || len(ops) != 1 || ops[0].State != StateRolledBack || ops[0].LifecycleStage != StageRolledBack || ops[0].ErrorCode != CodeServiceHealthFailed {
			t.Fatalf("expected crash reconcile to detect unhealthy port and rollback: ops=%+v err=%v", ops, recErr)
		}
		if got := toIntMust(t, env.mcp.state()["port"]); got != 443 {
			t.Fatalf("port after crash recovery health rollback = %d, want 443", got)
		}
	})

	// Stale ExpectedRevision rejection at Preflight.
	t.Run("stale_expected_revision_rejected", func(t *testing.T) {
		env := newTestEnv(t)
		pl := env.rotatePortPlan(1, 8443)
		pl.ExpectedRevision = "stale-rev-xyz"
		_, err := env.engine.Prepare(context.Background(), pl, "admin:1")
		wantSnapshotErrCode(t, err, CodeDriftDetected)
		if env.mcp.updateCount() != 0 {
			t.Fatal("stale revision must abort before any update")
		}
	})

	// Concurrent lease lock rejection ensures two parallel writers cannot mutate the same inbound.
	t.Run("concurrent_writers_serialized", func(t *testing.T) {
		env := newTestEnv(t)
		op, err := env.engine.Prepare(context.Background(), env.rotatePortPlan(1, 8443), "admin:1")
		if err != nil {
			t.Fatal(err)
		}
		now := env.clock.Now()
		ok, err := env.store.AcquireLock(storage.Lock{
			NodeID: "master", InboundID: 1, OwnerID: "other-worker", OperationID: "op-other",
			LeaseToken: "tok-other", AcquiredAt: now, ExpiresAt: now.Add(5 * time.Minute), HeartbeatAt: now,
		}, now)
		if err != nil || !ok {
			t.Fatalf("AcquireLock setup failed: ok=%v err=%v", ok, err)
		}

		// Shrink AcquireTimeout to fail quickly on lock contention.
		cfg := testConfig(filepath.Join(env.dir, "snapshot.key"))
		cfg.LockAcquireTimeoutSeconds = 1
		fastEng := NewWithOptions(env.store, env.mcp, cfg, Options{
			Now:             env.clock.Now,
			SnapshotKeyPath: filepath.Join(env.dir, "snapshot.key"),
		})
		var wg sync.WaitGroup
		var errs [2]error
		for i := 0; i < 2; i++ {
			wg.Add(1)
			go func(idx int) {
				defer wg.Done()
				_, errs[idx] = fastEng.Execute(context.Background(), op.OperationID, "admin:1")
			}(i)
		}
		wg.Wait()
		if errs[0] == nil || errs[1] == nil {
			t.Fatalf("both locked attempts should fail contention cleanly: errs=%v", errs)
		}
	})
}
