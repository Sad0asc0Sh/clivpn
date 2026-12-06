package automation

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"clivpn/internal/ai"
	"clivpn/internal/benchmark"
	"clivpn/internal/config"
	"clivpn/internal/storage"

	_ "modernc.org/sqlite"
)

func TestReadinessMandatoryVsOptionalAndFailClosedChecks(t *testing.T) {
	t.Run("missing_and_placeholder_authorization_blocks_controlled_auto", func(t *testing.T) {
		st, _, _, orch, cfg, _, _ := setupOrchestratorFixture(t, ModeApproval)
		_ = st
		for _, badAuth := range []string{"", "none", "null", "auto", "ai"} {
			cfg.Automation.ControlledAutoAuthorizedBy = badAuth
			err := orch.SetMode(ModeControlledAuto, "tg-admin:42")
			if !errors.Is(err, ErrControlledAutoUnauthorized) {
				t.Fatalf("expected ErrControlledAutoUnauthorized for %q, got %v", badAuth, err)
			}
			rep := orch.Readiness(context.Background())
			if rep.ControlledAutoReady {
				t.Fatalf("controlled_auto must not be ready when authorizer=%q", badAuth)
			}
			info, ok := rep.ModeInfo(ModeControlledAuto)
			if !ok || info.Eligible || !containsStr(info.Blockers, "admin_authorization") {
				t.Fatalf("expected admin_authorization blocker for %q, got %+v", badAuth, info)
			}
			if !rep.MonitoringReady {
				t.Fatalf("deterministic monitoring must stay ready even when controlled_auto lacks auth: %+v", rep)
			}
		}

		// Unavailable AI and unreachable n8n are optional: they must NOT block controlled_auto once authorized.
		deadSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {}))
		deadURL := deadSrv.URL
		deadSrv.Close()

		cfg.Automation.ControlledAutoAuthorizedBy = "admin:42"
		cfg.Panel.XUIURL = "https://xui.invalid"
		cfg.N8N = config.N8NConfig{
			Enabled:                true,
			BaseURL:                deadURL,
			AllowInsecureLoopback:  true,
			SigningSecret:          "secret-test-key-32-chars-min!!!!!!",
			RequestTimeoutSeconds:  1,
			RequireSignedCallbacks: true,
		}
		cfg.AI = config.AIConfig{Enabled: true, APIBaseURL: deadURL, APIKey: "sk-secret", MaxRequestsPerDay: 5}
		rt, err := NewRuntime(cfg, st)
		if err != nil {
			t.Fatal(err)
		}
		defer rt.Close()
		_ = rt.Advisor.SummarizeIncident(context.Background(), ai.IncidentReportInput{
			IncidentID: "inc-ai-probe", ServiceID: "svc-edge-de", Category: CatEndpointUnavailable, Severity: "critical", Summary: "test",
		})
		rt.SetXUIChecker(func(context.Context) (bool, string) { return false, "3x-ui down" })

		rep := rt.Readiness(context.Background())
		if !rep.MonitoringReady || !rep.ControlledAutoReady {
			t.Fatalf("optional n8n/AI/3x-ui outages must NOT block monitoring or controlled_auto: %+v", rep)
		}
		if chk := findCheck(rep.Checks, "ai_supervisor"); chk == nil || chk.Status != CheckWarn {
			t.Fatalf("expected ai_supervisor CheckWarn on dead provider, got %+v", chk)
		}
		if chk := findCheck(rep.Checks, "xui_connectivity"); chk == nil || chk.Status != CheckWarn {
			t.Fatalf("expected xui_connectivity CheckWarn on unreachable 3x-ui, got %+v", chk)
		}
		for _, optKey := range []string{"n8n_integration", "ai_supervisor", "xui_connectivity", "measurement_evidence"} {
			chk := findCheck(rep.Checks, optKey)
			if chk == nil || chk.Mandatory {
				t.Fatalf("expected non-mandatory check %s, got %+v", optKey, chk)
			}
		}
		if findCheck(rep.Checks, "measurement_evidence").Status != CheckWarn {
			t.Fatalf("missing measurement evidence must remain warning/insufficient, got %+v", findCheck(rep.Checks, "measurement_evidence"))
		}

		// Disabled AI and exhausted AI budget both stay non-blocking.
		cfg.AI.Enabled = false
		if repOff := rt.Readiness(context.Background()); !repOff.ControlledAutoReady || findCheck(repOff.Checks, "ai_supervisor").Status != CheckOff {
			t.Fatalf("disabled AI must be CheckOff and non-blocking, got %+v", findCheck(repOff.Checks, "ai_supervisor"))
		}
		cfg.AI.Enabled = true
		cfg.AI.MaxRequestsPerDay = 1
		_ = st.RecordAIRequest(storage.AIRequestRecord{Day: time.Now().UTC().Format("2006-01-02"), Kind: "incident_brief", Status: "ok", CreatedAt: time.Now().UTC()})
		if repBudget := rt.Readiness(context.Background()); !repBudget.ControlledAutoReady || findCheck(repBudget.Checks, "ai_supervisor").Status != CheckWarn {
			t.Fatalf("exhausted AI budget must be CheckWarn and non-blocking, got %+v", findCheck(repBudget.Checks, "ai_supervisor"))
		}
	})

	t.Run("emergency_stop_and_protected_inbound_block_controlled_auto", func(t *testing.T) {
		st, _, _, orch, cfg, ep, _ := setupOrchestratorFixture(t, ModeApproval)
		cfg.Automation.ControlledAutoAuthorizedBy = "admin:42"
		if err := orch.ProtectInbound(ep.NodeID, ep.InboundID, "manual lock", "admin:42"); err != nil {
			t.Fatal(err)
		}
		repProt := orch.Readiness(context.Background())
		if repProt.ControlledAutoReady {
			t.Fatalf("all endpoints manually protected must block controlled_auto: %+v", repProt)
		}
		if chk := findCheck(repProt.Checks, "manual_locks"); chk == nil || chk.Status != CheckBlocked {
			t.Fatalf("expected manual_locks CheckBlocked, got %+v", chk)
		}

		// Partial protection (1 of 2 endpoints protected) warns while leaving controlled_auto eligible for the unlocked one.
		ep2 := ep
		ep2.ServiceID = "svc-edge-unlocked"
		ep2.InboundID = 99
		ep2.RecordName = "edge2.example.com"
		_ = st.UpsertServiceEndpoint(ep2)
		repPartial := orch.Readiness(context.Background())
		if !repPartial.ControlledAutoReady || findCheck(repPartial.Checks, "manual_locks").Status != CheckWarn {
			t.Fatalf("partial protection should warn without blocking unlocked endpoint: ready=%v chk=%+v", repPartial.ControlledAutoReady, findCheck(repPartial.Checks, "manual_locks"))
		}

		if err := orch.UnprotectInbound(ep.NodeID, ep.InboundID, "admin:42"); err != nil {
			t.Fatal(err)
		}
		if err := orch.EngageEmergencyStop("admin:42", "drill"); err != nil {
			t.Fatal(err)
		}
		repStop := orch.Readiness(context.Background())
		if repStop.ControlledAutoReady || repStop.OverallState != "stopped" {
			t.Fatalf("emergency stop must block controlled_auto and report stopped, got %+v", repStop)
		}
		if err := orch.SetMode(ModeControlledAuto, "admin:42"); !errors.Is(err, ErrEmergencyStop) {
			t.Fatalf("SetMode(controlled_auto) during emergency stop must return ErrEmergencyStop, got %v", err)
		}
		_ = st
	})
}

func TestModeConsistencyRevokedAuthorizationRestartAndPersistenceFailure(t *testing.T) {
	dir := t.TempDir()
	cfg := baseTestConfig(dir, ModeShadow)
	cfg.Automation.ControlledAutoAuthorizedBy = "admin:1"

	st, err := storage.Open(cfg.Storage.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	rt, err := NewRuntime(cfg, st)
	if err != nil {
		t.Fatal(err)
	}
	if err := rt.Orchestrator.SetMode(ModeControlledAuto, "tg-admin:1"); err != nil {
		t.Fatalf("SetMode(controlled_auto): %v", err)
	}
	if ms := rt.Orchestrator.ModeState(); !ms.Mismatch || ms.EffectiveMode != ModeControlledAuto || ms.ConfigMode != ModeShadow || ms.PersistedMode != ModeControlledAuto {
		t.Fatalf("expected config=shadow vs persisted=controlled_auto mismatch, got %+v", ms)
	}
	_ = rt.Close()
	_ = st.Close()

	// Restart 1: valid authorization persists controlled_auto across restart.
	st2, err := storage.Open(cfg.Storage.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	rt2, err := NewRuntime(cfg, st2)
	if err != nil {
		t.Fatal(err)
	}
	if got := rt2.Orchestrator.CurrentMode(); got != ModeControlledAuto {
		t.Fatalf("expected controlled_auto preserved across authorized restart, got %q", got)
	}
	_ = rt2.Close()
	_ = st2.Close()

	// Restart 2: administrator revokes controlled_auto_authorized_by in YAML.
	// Persisted controlled_auto MUST NOT bypass revoked authorization; it MUST downgrade to approval!
	cfgRevoked := baseTestConfig(dir, ModeShadow)
	cfgRevoked.Automation.ControlledAutoAuthorizedBy = ""
	st3, err := storage.Open(cfgRevoked.Storage.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	rt3, err := NewRuntime(cfgRevoked, st3)
	if err != nil {
		t.Fatal(err)
	}
	ms3 := rt3.Orchestrator.ModeState()
	if ms3.EffectiveMode != ModeApproval || !ms3.AuthorizationRevoked || ms3.PersistedMode != ModeApproval {
		t.Fatalf("expected revoked controlled_auto to downgrade to approval fail-closed, got %+v", ms3)
	}
	events, _ := st3.ListAutomationAuditEvents(20)
	foundRevokeAudit := false
	for _, ev := range events {
		if ev.EventType == "automation_mode_downgraded_auth_revoked" {
			foundRevokeAudit = true
			break
		}
	}
	if !foundRevokeAudit {
		t.Fatalf("expected automation_mode_downgraded_auth_revoked audit event, got %+v", events)
	}
	_ = rt3.Close()
	_ = st3.Close()

	// Restart 3: re-adding authorizer MUST NOT auto-re-arm controlled_auto from old state.
	cfgReAuth := baseTestConfig(dir, ModeShadow)
	cfgReAuth.Automation.ControlledAutoAuthorizedBy = "admin:1"
	st4, err := storage.Open(cfgReAuth.Storage.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	defer st4.Close()
	rt4, err := NewRuntime(cfgReAuth, st4)
	if err != nil {
		t.Fatal(err)
	}
	defer rt4.Close()
	if got := rt4.Orchestrator.CurrentMode(); got != ModeApproval {
		t.Fatalf("re-adding authorizer must stay in approval until operator re-selects controlled_auto, got %q", got)
	}

	// Persistence failure: SQLite trigger rejects settings update -> SetMode fails & keeps memory unchanged.
	rawDB, err := sql.Open("sqlite", cfgReAuth.Storage.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	defer rawDB.Close()
	if _, err := rawDB.Exec(`CREATE TRIGGER deny_mode_write BEFORE UPDATE ON settings WHEN NEW.key='automation_mode' BEGIN SELECT RAISE(ABORT, 'disk full'); END;`); err != nil {
		t.Fatal(err)
	}
	prevCfgMode := rt4.cfg.Automation.Mode
	if err := rt4.Orchestrator.SetMode(ModeControlledAuto, "tg-admin:1"); !errors.Is(err, ErrModePersistenceFailed) {
		t.Fatalf("expected ErrModePersistenceFailed on DB failure, got %v", err)
	}
	if rt4.Orchestrator.CurrentMode() != ModeApproval || rt4.cfg.Automation.Mode != prevCfgMode {
		t.Fatalf("failed persistence must leave persisted mode at approval and config unchanged at %q, got runtime=%q cfg=%q", prevCfgMode, rt4.Orchestrator.CurrentMode(), rt4.cfg.Automation.Mode)
	}

	// Invalid persisted mode fails closed to shadow, and unreadable store fails closed (never controlled_auto).
	_, _ = rawDB.Exec(`DROP TRIGGER deny_mode_write;`)
	_ = st4.SetSetting(SettingAutomationMode, "bogus_mode")
	if msBogus := rt4.Orchestrator.ModeState(); msBogus.EffectiveMode != ModeShadow || !msBogus.Mismatch {
		t.Fatalf("invalid persisted mode must fail closed to shadow, got %+v", msBogus)
	}
	cfgClosed := baseTestConfig(dir, ModeControlledAuto)
	cfgClosed.Automation.ControlledAutoAuthorizedBy = "admin:1"
	closedStore, _ := storage.Open(filepath.Join(t.TempDir(), "closed.db"))
	_ = closedStore.Close()
	msClosed := ResolveModeState(cfgClosed, ModeControlledAuto, "", closedStore)
	if msClosed.EffectiveMode == ModeControlledAuto || msClosed.StoreError == "" {
		t.Fatalf("unreadable store must fail closed and never yield controlled_auto, got %+v", msClosed)
	}
}

func TestRunCyclePropagatesSanitizedErrorsAndConnectsFieldReadiness(t *testing.T) {
	st, _, _, orch, cfg, ep, now := setupOrchestratorFixture(t, ModeShadow)
	cfg.Automation.MaxEvidenceAgeSeconds = 600
	// Register a second healthy endpoint so we verify RunCycle evaluates all endpoints and joins errors.
	ep2 := ep
	ep2.ServiceID = "svc-edge-nl"
	ep2.RecordName = "nl.example.com"
	ep2.InboundID = 11
	if err := st.UpsertServiceEndpoint(ep2); err != nil {
		t.Fatal(err)
	}
	if stBefore, _ := orch.Status(); !stBefore.LastEvaluatedAt.IsZero() {
		t.Fatalf("LastEvaluatedAt must remain zero before any evaluation runs, got %v", stBefore.LastEvaluatedAt)
	}

	var seenFR *benchmark.FieldReadinessReport
	orch.prober = stubProber{obs: func() []Observation { return downObservations(*now) }}

	// Verify RunCycle calls EvaluateObservations with a real BuildFieldReadinessFromStore report when no DB trigger fails.
	fr, _, err := BuildFieldReadinessFromStore(st, *now)
	if err != nil || fr == nil || len(fr.ISPs) != 4 || fr.AnyISPFieldVerified {
		t.Fatalf("expected valid unverified 4-ISP field readiness report, got fr=%+v err=%v", fr, err)
	}
	seenFR = fr
	_ = seenFR

	// Inject a DB trigger failing incident writes for svc-edge-de with an embedded secret to test error propagation + redaction.
	rawDB, err := sql.Open("sqlite", cfg.Storage.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	defer rawDB.Close()
	if _, err := rawDB.Exec(`CREATE TRIGGER fail_de_incident BEFORE INSERT ON service_incidents WHEN NEW.service_id='svc-edge-de' BEGIN SELECT RAISE(ABORT, 'Bearer top-secret-token-123 incident write blocked'); END;`); err != nil {
		t.Fatal(err)
	}

	results, cycleErr := orch.RunCycle(context.Background())
	if cycleErr == nil {
		t.Fatal("RunCycle MUST propagate EvaluateObservations error instead of discarding it")
	}
	if len(results) != 2 {
		t.Fatalf("expected both endpoints evaluated despite first failure, got %d", len(results))
	}
	var failedRes, okRes *CycleResult
	for i := range results {
		if results[i].ServiceID == "svc-edge-de" {
			failedRes = &results[i]
		} else if results[i].ServiceID == "svc-edge-nl" {
			okRes = &results[i]
		}
	}
	if failedRes == nil || failedRes.EvalError == "" || strings.Contains(failedRes.EvalError, "top-secret-token-123") {
		t.Fatalf("expected sanitized EvalError for failing service, got %+v", failedRes)
	}
	if !strings.Contains(failedRes.StatusFA, "خطا در ارزیابی") {
		t.Fatalf("expected Persian error status on failed CycleResult, got %q", failedRes.StatusFA)
	}
	if okRes == nil || okRes.EvalError != "" || !okRes.Detected || okRes.Incident == nil || !strings.Contains(okRes.Incident.DiagnosticReport, "FieldReadiness:") {
		t.Fatalf("expected second endpoint evaluated with FieldReadiness summary attached, got %+v", okRes)
	}

	diag := orch.LastCycleDiagnostic()
	if diag == nil || diag.Failed != 1 || diag.Total != 2 || strings.Contains(diag.SummaryEN, "top-secret-token-123") || strings.Contains(diag.SummaryFA, "top-secret-token-123") {
		t.Fatalf("expected sanitized persisted CycleDiagnostic, got %+v", diag)
	}
	stAfter, _ := orch.Status()
	if stAfter.LastEvaluatedAt.IsZero() {
		t.Fatal("expected LastEvaluatedAt set after RunCycle")
	}

	// Verify dashboard reflects cycle evaluation failure on Monitoring and Autopilot.
	rt, err := NewRuntime(cfg, st)
	if err != nil {
		t.Fatal(err)
	}
	defer rt.Close()
	m := rt.BuildDashboard(context.Background(), "v1.9.1")
	if m.Monitoring.State != "degraded" || m.Autopilot.State != "degraded" || m.AutopilotFacts.LastCycleFailed != 1 {
		t.Fatalf("expected Monitoring and Autopilot degraded after RunCycle error, got mon=%+v auto=%+v facts=%+v", m.Monitoring, m.Autopilot, m.AutopilotFacts)
	}
}

func TestXUIConnectivityReadOnlyCheck(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/panel/api/inbounds/list/slim":
			if r.Header.Get("Authorization") != "Bearer tok-ok" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			_, _ = w.Write([]byte(`{"success":true,"obj":[]}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	cfg := baseTestConfig(t.TempDir(), ModeShadow)
	cfg.Panel.XUIURL = srv.URL
	cfg.Panel.APIToken = "tok-ok"
	st, err := storage.Open(cfg.Storage.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	rt, err := NewRuntime(cfg, st)
	if err != nil {
		t.Fatal(err)
	}
	defer rt.Close()

	rep := rt.Readiness(context.Background())
	if chk := findCheck(rep.Checks, "xui_connectivity"); chk == nil || chk.Status != CheckReady {
		t.Fatalf("expected xui_connectivity CheckReady, got %+v", chk)
	}

	cfg.Panel.APIToken = "bad-tok"
	repBad := rt.Readiness(context.Background())
	chkBad := findCheck(repBad.Checks, "xui_connectivity")
	if chkBad == nil || chkBad.Status != CheckWarn || strings.Contains(chkBad.DetailEN, "bad-tok") {
		t.Fatalf("expected xui_connectivity CheckWarn without leaking token, got %+v", chkBad)
	}

	// Missing snapshot key directory blocks recovery_rollback check.
	cfg.Automation.SnapshotKeyPath = filepath.Join(t.TempDir(), "missing-subdir", "snap.key")
	repKey := rt.Readiness(context.Background())
	if chk := findCheck(repKey.Checks, "recovery_rollback"); chk == nil || chk.Status != CheckBlocked {
		t.Fatalf("expected recovery_rollback blocked on missing snapshot parent dir, got %+v", chk)
	}
}

func findCheck(checks []ReadinessCheck, key string) *ReadinessCheck {
	for i := range checks {
		if checks[i].Key == key {
			return &checks[i]
		}
	}
	return nil
}

func containsStr(list []string, target string) bool {
	for _, s := range list {
		if s == target {
			return true
		}
	}
	return false
}
