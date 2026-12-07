package main

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"clivpn/internal/automation"
	"clivpn/internal/config"
	"clivpn/internal/dnsmanager"
	"clivpn/internal/doctor"
	"clivpn/internal/geoip"
	"clivpn/internal/mcp"
	"clivpn/internal/orchestration"
	"clivpn/internal/storage"
	"clivpn/internal/subproxy"
	"clivpn/internal/tgbot"
)

type acceptHealthChecker struct {
	healthy    *atomic.Bool
	backupUpOK *atomic.Bool
}

func (c acceptHealthChecker) CheckServiceHealth(_ context.Context, _ storage.ServiceEndpointRecord, host, targetDest string) dnsmanager.HealthCheckResult {
	if !c.backupUpOK.Load() {
		return dnsmanager.HealthCheckResult{Healthy: false, TargetHost: host, TargetDest: targetDest, Error: "target failed health probe"}
	}
	if targetDest == "198.51.100.2" {
		return dnsmanager.HealthCheckResult{Healthy: true, TargetHost: host, TargetDest: targetDest, TLSCertValid: true, HTTPStatus: 200}
	}
	ok := c.healthy.Load()
	return dnsmanager.HealthCheckResult{Healthy: ok, TargetHost: host, TargetDest: targetDest, TLSCertValid: ok}
}

type acceptTgMock struct {
	srv      *httptest.Server
	requests []map[string]any
}

func newAcceptTgMock(t *testing.T) *acceptTgMock {
	t.Helper()
	m := &acceptTgMock{}
	m.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		m.requests = append(m.requests, body)
		_, _ = w.Write([]byte(`{"ok":true,"result":{"message_id":77}}`))
	}))
	t.Cleanup(m.srv.Close)
	return m
}

func (m *acceptTgMock) lastText() string {
	if len(m.requests) == 0 {
		return ""
	}
	return fmt.Sprint(m.requests[len(m.requests)-1]["text"])
}

func TestV192OperationalAcceptanceAllScenarios(t *testing.T) {
	t.Run("1_FreshInstallation_HonestMissingPrereqs", func(t *testing.T) {
		dir := t.TempDir()
		cfgPath := filepath.Join(dir, "config.yaml")
		var out bytes.Buffer
		if err := runGuidedInitCLI(&out, nil, []string{"--config", cfgPath, "--non-interactive", "--skip-reload", "--json"}); err != nil {
			t.Fatalf("fresh init failed: %v\n%s", err, out.String())
		}
		var rep map[string]any
		if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
			t.Fatalf("decode init JSON: %v", err)
		}
		if rep["all_ready"] == true {
			t.Fatalf("fresh install without 3x-ui/agents must not falsely claim all_ready=true: %s", out.String())
		}
		if len(rep["steps"].([]any)) != 13 {
			t.Fatalf("expected 13 guided init steps, got %d", len(rep["steps"].([]any)))
		}
	})

	t.Run("2_And_3_UpgradeFromV191_PreservesCredentialsAndManualSettings", func(t *testing.T) {
		dir := t.TempDir()
		cfgPath := filepath.Join(dir, "config.yaml")
		cfg := config.Default()
		cfg.Storage.DBPath = filepath.Join(dir, "clivpn.db")
		cfg.Panel.XUIURL = "https://panel.example.com"
		cfg.Panel.APIToken = "xui-secret-token-never-print"
		cfg.Alerts.Telegram.BotToken = "123456:tg-secret-never-print"
		cfg.TelegramBot.AdminChatIDs = []int64{42}
		cfg.NodeLabels = map[string]string{"master": "🇩🇪 CustomNode"}
		cfg.DNSManager.APIToken = "cf-inline-secret-never-print"
		cfg.AI.APIKey = "sk-ai-secret-never-print"
		if err := config.Save(cfgPath, cfg); err != nil {
			t.Fatal(err)
		}

		var out bytes.Buffer
		if err := runGuidedInitCLI(&out, nil, []string{"--config", cfgPath, "--non-interactive", "--skip-sync", "--skip-reload", "--objective", "speed"}); err != nil {
			t.Fatalf("upgrade init failed: %v\n%s", err, out.String())
		}
		// Never leak secrets in init stdout!
		for _, sec := range []string{"xui-secret-token-never-print", "tg-secret-never-print", "cf-inline-secret-never-print", "sk-ai-secret-never-print"} {
			if strings.Contains(out.String(), sec) {
				t.Fatalf("init output leaked credential %q", sec)
			}
		}
		// Verify all preserved settings survived reload.
		reloaded, err := config.Load(cfgPath)
		if err != nil {
			t.Fatal(err)
		}
		if reloaded.Panel.APIToken != "xui-secret-token-never-print" || reloaded.Alerts.Telegram.BotToken != "123456:tg-secret-never-print" || reloaded.NodeLabels["master"] != "🇩🇪 CustomNode" {
			t.Fatalf("upgrade did not preserve user config/credentials: %+v", reloaded)
		}
		if reloaded.Objective() != config.ObjectiveSpeed {
			t.Fatalf("expected updated objective=speed, got %q", reloaded.Objective())
		}
	})

	t.Run("4_MissingCredentialsAndTruthfulDoctor", func(t *testing.T) {
		dir := t.TempDir()
		cfg := config.Default()
		cfg.Storage.DBPath = filepath.Join(dir, "doc.db")
		cfg.Automation.Enabled = true
		cfg.DNSManager.Enabled = true
		cfg.DNSManager.Provider = "cloudflare"
		cfg.DNSManager.AllowedZones = []string{"example.com"}
		st, err := storage.Open(cfg.Storage.DBPath)
		if err != nil {
			t.Fatal(err)
		}
		defer st.Close()
		checks := doctor.RunWithStore(context.Background(), cfg, st, "")
		foundDNSWarn := false
		for _, c := range checks {
			if c.Name == "Managed DNS" && c.Status == doctor.Warn {
				foundDNSWarn = true
			}
		}
		if !foundDNSWarn {
			t.Fatalf("expected Managed DNS Warn when Cloudflare token/endpoints are missing: %+v", checks)
		}
	})

	t.Run("5_And_6_BundledN8NWorkflowsAndIdempotentInstallState", func(t *testing.T) {
		// Note: Uses mocked HTTP n8n health server + real bundled workflow YAML/JSON validation;
		// live pinned n8n:3.4.4 container verification runs in TestRealSelfHostedN8NIntegration.
		n8nSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/healthz" {
				_, _ = w.Write([]byte(`{"status":"ok"}`))
				return
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"data":[]}`))
		}))
		defer n8nSrv.Close()

		tpls, err := orchestration.LoadWorkflowTemplates(filepath.Join("..", "..", "deploy", "n8n"))
		if err != nil || len(tpls) != 4 {
			t.Fatalf("expected 4 valid bundled workflows, err=%v len=%d", err, len(tpls))
		}
		st, err := storage.Open(filepath.Join(t.TempDir(), "n8n.db"))
		if err != nil {
			t.Fatal(err)
		}
		defer st.Close()
		now := time.Now().UTC()
		for pass := 0; pass < 2; pass++ {
			for _, tpl := range tpls {
				if err := st.UpsertN8NInstalledWorkflow(storage.N8NInstalledWorkflow{
					Name:           tpl.Name,
					Checksum:       tpl.Checksum,
					RemoteID:       "wf-" + tpl.Name,
					Published:      true,
					LastVerifiedAt: now,
				}); err != nil {
					t.Fatalf("idempotent upsert pass %d %s: %v", pass, tpl.Name, err)
				}
			}
		}
		list, _ := st.ListN8NInstalledWorkflows()
		if len(list) != 4 {
			t.Fatalf("expected idempotent 4 workflows, got %d", len(list))
		}
	})

	t.Run("7_OptionalAIUnavailable_KeepsMonitoringOperational", func(t *testing.T) {
		dir := t.TempDir()
		st, _ := storage.Open(filepath.Join(dir, "ai-down.db"))
		defer st.Close()
		cfg := config.Default()
		cfg.Storage.DBPath = filepath.Join(dir, "ai-down.db")
		cfg.Automation.Enabled = true
		cfg.Automation.Mode = automation.ModeApproval
		cfg.AI.Enabled = true
		cfg.AI.APIBaseURL = "http://127.0.0.1:1" // unreachable provider
		rt, err := automation.NewRuntime(cfg, st)
		if err != nil {
			t.Fatal(err)
		}
		defer rt.Close()

		ep := storage.ServiceEndpointRecord{
			ServiceID: "svc-ai-down", NodeID: "master", InboundID: 1, DNSZone: "example.com",
			RecordName: "edge.example.com", CurrentDestination: "198.51.100.1", Authorized: true,
		}
		_ = st.UpsertServiceEndpoint(ep)
		now := time.Now().UTC()
		obs := []automation.Observation{
			{SourceID: "s1", ProbeInfraHealthy: true, NodeOnline: true, DNSResolvedOK: true, DNSConsistent: true, TLSHandshakeOK: true, TLSCertValid: true, ObservedAt: now},
			{SourceID: "s2", ProbeInfraHealthy: true, NodeOnline: true, DNSResolvedOK: true, DNSConsistent: true, TLSHandshakeOK: true, TLSCertValid: true, ObservedAt: now},
		}
		res, err := rt.Orchestrator.EvaluateObservations(context.Background(), ep, obs, nil)
		if err != nil || !res.Detected || res.AdvisoryReport == nil || res.AdvisoryReport.Source != "deterministic_fallback" {
			t.Fatalf("monitoring + deterministic fallback must stay operational during AI outage: res=%+v err=%v", res, err)
		}
	})

	t.Run("8_DNSUnavailable_And_9_MCPUnavailable", func(t *testing.T) {
		st, _ := storage.Open(filepath.Join(t.TempDir(), "dns-mcp.db"))
		defer st.Close()
		cfg := config.Default()
		cfg.Automation.Enabled = true
		cfg.DNSManager.Enabled = true
		cfg.DNSManager.Provider = "cloudflare"
		cfg.DNSManager.AllowedZones = []string{"example.com"}
		rt, err := automation.NewRuntime(cfg, st) // Cloudflare token missing -> rt.DNS is nil
		if err != nil {
			t.Fatal(err)
		}
		defer rt.Close()
		rep := rt.Readiness(context.Background())
		if !rep.MonitoringReady {
			t.Fatalf("monitoring must stay ready when optional/DNS creds missing: %+v", rep)
		}

		// MCP HTTP 404 -> ErrDisabled; HTTP 401 -> ErrUnauthorized
		mcp404 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusNotFound)
		}))
		defer mcp404.Close()
		if _, merr := mcp.NewClient(mcp404.URL, "", nil).Initialize(context.Background()); merr != mcp.ErrDisabled {
			t.Fatalf("expected ErrDisabled on 404, got %v", merr)
		}
		mcp401 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusUnauthorized)
		}))
		defer mcp401.Close()
		if _, merr := mcp.NewClient(mcp401.URL, "", nil).Initialize(context.Background()); merr != mcp.ErrUnauthorized {
			t.Fatalf("expected ErrUnauthorized on 401, got %v", merr)
		}
	})

	t.Run("10_MissingBenchmarkEvidence_TruthfulPersianUX", func(t *testing.T) {
		mock := newAcceptTgMock(t)
		st, _ := storage.Open(filepath.Join(t.TempDir(), "ux.db"))
		defer st.Close()
		cfg := config.Default()
		bot, err := tgbot.New(tgbot.Config{
			Token: "T", APIBaseURL: mock.srv.URL, AdminChatIDs: []int64{42}, Language: "fa", Version: "v1.9.2",
		}, tgbot.Dependencies{
			Store: st, AutomationConfig: cfg.Automation, DNSConfig: cfg.DNSManager,
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := bot.HandleUpdate(context.Background(), tgbot.Update{
			UpdateID: 1,
			CallbackQuery: &tgbot.CallbackQuery{
				ID: "q1", Data: "ux:quality",
				Message: &tgbot.Message{MessageID: 1, Chat: tgbot.Chat{ID: 42}},
			},
		}); err != nil {
			t.Fatal(err)
		}
		txt := mock.lastText()
		if !strings.Contains(txt, "هنوز اندازه‌گیری معتبر ثبت نشده است.") {
			t.Fatalf("expected clear Persian missing measurement text, got:\n%s", txt)
		}
		for _, jargon := range []string{"INSUFFICIENT_EVIDENCE", "RuntimeUnavailable", "ValidationRejected", "CapabilityRegistry"} {
			if strings.Contains(txt, jargon) {
				t.Fatalf("quality view leaked raw jargon %q:\n%s", jargon, txt)
			}
		}
	})

	t.Run("11_InvalidConfigurationRejection", func(t *testing.T) {
		bad := config.Default()
		bad.Automation.Mode = "autonomous_godmode"
		if err := config.Validate(bad); err == nil {
			t.Fatal("invalid automation mode must be rejected by Validate")
		}
		unauthCA := config.Default()
		unauthCA.Automation.Enabled = true
		unauthCA.Automation.Mode = automation.ModeControlledAuto
		if err := config.Validate(unauthCA); err == nil {
			t.Fatal("controlled_auto without controlled_auto_authorized_by must be rejected")
		}
	})

	t.Run("12_DBModeConflict_SafeReconciliation_PersistenceRollback_And_Restart", func(t *testing.T) {
		dir := t.TempDir()
		cfgPath := filepath.Join(dir, "config.yaml")
		dbPath := filepath.Join(dir, "conflict.db")
		cfg := config.Default()
		cfg.Storage.DBPath = dbPath
		cfg.Automation.Enabled = true
		cfg.Automation.Mode = automation.ModeShadow
		_ = config.Save(cfgPath, cfg)

		st, _ := storage.Open(dbPath)
		defer st.Close()
		_ = st.SetSetting(automation.SettingAutomationMode, automation.ModeControlledAuto) // unauth conflict!

		rt, err := automation.NewRuntime(cfg, st)
		if err != nil {
			t.Fatal(err)
		}
		rt.SetConfigPath(cfgPath)
		// Unauth controlled_auto must downgrade safely to approval (never silent controlled_auto!).
		if rt.Orchestrator.CurrentMode() != automation.ModeApproval {
			t.Fatalf("expected unauth controlled_auto downgraded to approval, got %q", rt.Orchestrator.CurrentMode())
		}
		ms, err := rt.Orchestrator.SyncModeToConfig("test-sync")
		if err != nil {
			t.Fatal(err)
		}
		if ms.Mismatch || ms.EffectiveMode != automation.ModeApproval {
			t.Fatalf("expected aligned mode=approval, got %+v", ms)
		}
		_ = rt.Close()

		reloadedCfg, _ := config.Load(cfgPath)
		if reloadedCfg.Automation.Mode != automation.ModeApproval {
			t.Fatalf("expected YAML updated atomically to approval, got %q", reloadedCfg.Automation.Mode)
		}

		// Persistence failure rollback via SQLite trigger.
		rawDB, _ := sql.Open("sqlite", dbPath)
		defer rawDB.Close()
		_, _ = rawDB.Exec(`CREATE TRIGGER deny_mode BEFORE UPDATE ON settings WHEN NEW.key='automation_mode' BEGIN SELECT RAISE(ABORT, 'read only'); END;`)
		rt2, _ := automation.NewRuntime(reloadedCfg, st)
		rt2.SetConfigPath(cfgPath)
		defer rt2.Close()
		if err := rt2.Orchestrator.SetMode(automation.ModeShadow, "test"); err == nil {
			t.Fatal("expected SQLite persistence failure to return error")
		}
		afterFailCfg, _ := config.Load(cfgPath)
		if afterFailCfg.Automation.Mode != automation.ModeApproval {
			t.Fatalf("expected YAML rolled back / untouched at approval on SQLite error, got %q", afterFailCfg.Automation.Mode)
		}
	})

	t.Run("13_EmergencyStop_And_14_ManualProtectionOverride", func(t *testing.T) {
		st, _ := storage.Open(filepath.Join(t.TempDir(), "guards.db"))
		defer st.Close()
		cfg := config.Default()
		cfg.Automation.Enabled = true
		cfg.Automation.Mode = automation.ModeControlledAuto
		cfg.Automation.ControlledAutoAuthorizedBy = "admin:founder"
		cfg.DNSManager.Enabled = true
		cfg.DNSManager.Provider = "mock"
		cfg.DNSManager.AllowedZones = []string{"example.com"}

		rt, _ := automation.NewRuntime(cfg, st)
		defer rt.Close()
		if err := rt.Orchestrator.ProtectInbound("master", 44, "keep manual", "admin"); err != nil {
			t.Fatal(err)
		}
		ep := storage.ServiceEndpointRecord{
			ServiceID: "svc-prot", NodeID: "master", InboundID: 44, DNSZone: "example.com",
			RecordName: "edge.example.com", CurrentDestination: "198.51.100.1", ApprovedBackups: []string{"198.51.100.2"},
			OwnershipVerified: true, CertCompatible: true, Authorized: true,
		}
		_ = st.UpsertServiceEndpoint(ep)
		now := time.Now().UTC()
		obs := []automation.Observation{
			{SourceID: "s1", ProbeInfraHealthy: true, NodeOnline: true, DNSResolvedOK: true, DNSConsistent: true, TCPConnectOK: false, ObservedAt: now},
			{SourceID: "s2", ProbeInfraHealthy: true, NodeOnline: true, DNSResolvedOK: true, DNSConsistent: true, TCPConnectOK: false, ObservedAt: now},
		}
		res, err := rt.Orchestrator.EvaluateObservations(context.Background(), ep, obs, nil)
		if err != nil {
			t.Fatal(err)
		}
		if res.Plan == nil || res.Plan.PolicyEligible || res.Operation != nil {
			t.Fatalf("manual inbound protection must block automated failover: res=%+v", res)
		}
		_ = rt.Orchestrator.UnprotectInbound("master", 44, "admin")
		_ = rt.Orchestrator.EngageEmergencyStop("admin", "drill")
		resStop, err := rt.Orchestrator.EvaluateObservations(context.Background(), ep, obs, nil)
		if err != nil {
			t.Fatal(err)
		}
		if resStop.Operation != nil || resStop.SkippedReason == "" {
			t.Fatalf("emergency stop must block automated recovery: %+v", resStop)
		}
	})

	t.Run("15_PartialSetupRestartAndResume", func(t *testing.T) {
		dir := t.TempDir()
		cfgPath := filepath.Join(dir, "config.yaml")
		cfg := config.Default()
		cfg.Storage.DBPath = filepath.Join(dir, "resume.db")
		_ = config.Save(cfgPath, cfg)
		st, _ := storage.Open(cfg.Storage.DBPath)
		_ = st.SetSetting(settingInitLastState, `{"version":"v1.9.2","config_path":"`+filepath.ToSlash(cfgPath)+`","completed_steps":["detect_install","preserve_settings"],"last_step":"preserve_settings","completed":false}`)
		_ = st.Close()

		var out bytes.Buffer
		if err := runGuidedInitCLI(&out, nil, []string{"--config", cfgPath, "--non-interactive", "--resume", "--skip-sync", "--skip-reload", "--json"}); err != nil {
			t.Fatalf("resumed init failed: %v\n%s", err, out.String())
		}
		var rep map[string]any
		_ = json.Unmarshal(out.Bytes(), &rep)
		if rep["resumed"] != true {
			t.Fatalf("expected resumed=true on partial checkpoint, got %+v", rep)
		}
	})

	t.Run("16_ControlledRecoverySuccess_And_17_FailedRecoveryVerifiedRollback", func(t *testing.T) {
		var dest1Healthy atomic.Bool
		dest1Healthy.Store(false)
		var backupUpOK atomic.Bool
		backupUpOK.Store(true)

		dir := t.TempDir()
		st, _ := storage.Open(filepath.Join(dir, "recovery.db"))
		defer st.Close()

		// Success path using Mock DNS Provider + acceptHealthChecker.
		mockDNS := dnsmanager.NewMockProvider([]string{"example.com"})
		mockDNS.SeedRecord(dnsmanager.DNSRecord{
			Zone: "example.com", Name: "edge.example.com", Type: "A", Content: "198.51.100.1", TTL: 60, OwnerTag: "clivpn-managed",
		})
		hc := acceptHealthChecker{healthy: &dest1Healthy, backupUpOK: &backupUpOK}
		eng := dnsmanager.NewEngine(st, mockDNS, nil, hc, nil, dnsmanager.EngineConfig{
			Enabled: true, AllowedZones: []string{"example.com"}, ManagedRecordOwner: "clivpn-managed",
			SnapshotKeyPath: filepath.Join(dir, "dns_snap.key"), VerifyTimeout: 2 * time.Second,
		}, nil)

		cfg := config.Default()
		cfg.Automation.Enabled = true
		cfg.Automation.Mode = automation.ModeControlledAuto
		cfg.Automation.ControlledAutoAuthorizedBy = "admin:founder"
		cfg.DNSManager.Enabled = true
		cfg.DNSManager.Provider = "mock"
		cfg.DNSManager.AllowedZones = []string{"example.com"}

		orch := automation.NewOrchestrator(cfg, st, eng, nil, nil, nil, nil)
		ep := storage.ServiceEndpointRecord{
			ServiceID: "svc-ok", NodeID: "master", InboundID: 44, DNSZone: "example.com",
			RecordName: "edge.example.com", RecordType: "A", CurrentDestination: "198.51.100.1",
			ApprovedBackups: []string{"198.51.100.2"}, OwnershipVerified: true, CertCompatible: true, Authorized: true,
		}
		_ = st.UpsertServiceEndpoint(ep)
		now := time.Now().UTC()
		failObs := []automation.Observation{
			{SourceID: "s1", ProbeInfraHealthy: true, NodeOnline: true, DNSResolvedOK: true, DNSConsistent: true, TCPConnectOK: false, ObservedAt: now},
			{SourceID: "s2", ProbeInfraHealthy: true, NodeOnline: true, DNSResolvedOK: true, DNSConsistent: true, TCPConnectOK: false, ObservedAt: now},
		}
		resOK, err := orch.EvaluateObservations(context.Background(), ep, failObs, nil)
		if err != nil || resOK.Operation == nil || resOK.Operation.Status != storage.AutoStateRecovered {
			t.Fatalf("expected recovered DNS failover operation (controlled mock), got res=%+v err=%v", resOK, err)
		}
		gotRec, _ := mockDNS.GetRecord(context.Background(), "example.com", "edge.example.com", "A")
		if gotRec.Content != "198.51.100.2" {
			t.Fatalf("expected DNS failover to 198.51.100.2, got %q", gotRec.Content)
		}

		// Failure + automatic verified rollback path when target fails verification probe.
		backupUpOK.Store(false)
		epFail := storage.ServiceEndpointRecord{
			ServiceID: "svc-rb", NodeID: "master", InboundID: 45, DNSZone: "example.com",
			RecordName: "rb.example.com", RecordType: "A", CurrentDestination: "198.51.100.10",
			ApprovedBackups: []string{"198.51.100.20"}, OwnershipVerified: true, CertCompatible: true, Authorized: true,
		}
		mockDNS.SeedRecord(dnsmanager.DNSRecord{
			Zone: "example.com", Name: "rb.example.com", Type: "A", Content: "198.51.100.10", TTL: 60, OwnerTag: "clivpn-managed",
		})
		_ = st.UpsertServiceEndpoint(epFail)
		resRB, _ := orch.EvaluateObservations(context.Background(), epFail, failObs, nil)
		if resRB.Operation == nil || !resRB.Operation.RollbackVerified || resRB.Operation.Status != storage.AutoStateRolledBack {
			t.Fatalf("expected failed verification to trigger verified rollback, got res=%+v", resRB)
		}
		restored, _ := mockDNS.GetRecord(context.Background(), "example.com", "rb.example.com", "A")
		if restored.Content != "198.51.100.10" {
			t.Fatalf("expected DNS record rolled back to 198.51.100.10, got %q", restored.Content)
		}
	})

	t.Run("18_SubscriptionPreservationAndCLITelegramE2ERoundTrip", func(t *testing.T) {
		dir := t.TempDir()
		cfgPath := filepath.Join(dir, "config.yaml")
		dbPath := filepath.Join(dir, "e2e.db")
		// Attempted allow_subscription_rewrite: true in YAML must be forced false at Load.
		rawYAML := "mode: panel\nstorage:\n  db_path: " + filepath.ToSlash(dbPath) + "\nautomation:\n  enabled: true\n  mode: approval\n  allow_subscription_rewrite: true\n"
		if err := os.WriteFile(cfgPath, []byte(rawYAML), 0o600); err != nil {
			t.Fatal(err)
		}
		cfg, err := config.Load(cfgPath)
		if err != nil {
			t.Fatal(err)
		}
		if cfg.Automation.AllowSubscriptionRewrite {
			t.Fatal("allow_subscription_rewrite must always be forced false")
		}

		// Verify Smart Subscription Proxy keeps original client subscription links intact.
		upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte("vless://11111111-1111-1111-1111-111111111111@edge.example.com:2053#Alpha\n"))
		}))
		defer upstream.Close()
		st, _ := storage.Open(dbPath)
		defer st.Close()
		geoRes, _ := geoip.NewResolver("", "")
		defer geoRes.Close()
		px, err := subproxy.New(subproxy.Config{Enabled: true, UpstreamBaseURL: upstream.URL}, geoRes, st)
		if err != nil {
			t.Fatal(err)
		}
		req := httptest.NewRequest(http.MethodGet, "/sub/test", nil)
		rec := httptest.NewRecorder()
		px.Handler().ServeHTTP(rec, req)
		if !strings.Contains(rec.Body.String(), "11111111-1111-1111-1111-111111111111@edge.example.com:2053") {
			t.Fatalf("subscription link altered unexpectedly: %s", rec.Body.String())
		}

		// CLI init + Telegram 4-section roundtrip on shared DB.
		var cliOut bytes.Buffer
		if err := runGuidedInitCLI(&cliOut, nil, []string{"--config", cfgPath, "--non-interactive", "--skip-sync", "--skip-reload"}); err != nil {
			t.Fatalf("E2E init failed: %v", err)
		}
		mock := newAcceptTgMock(t)
		rt, err := buildAutomationRuntime(cfg, st)
		if err != nil {
			t.Fatal(err)
		}
		rt.SetConfigPath(cfgPath)
		defer rt.Close()
		bot, err := tgbot.New(tgbot.Config{
			Token: "T", APIBaseURL: mock.srv.URL, AdminChatIDs: []int64{42}, Language: "fa", Version: version,
		}, tgbot.Dependencies{
			Store: st, Automation: rt.Orchestrator, Readiness: rt.Readiness, ConfigPath: cfgPath,
			AutomationConfig: cfg.Automation, DNSConfig: cfg.DNSManager, SubProxyConfig: cfg.SubProxy,
		})
		if err != nil {
			t.Fatal(err)
		}
		for _, cb := range []string{"ux:autopilot", "ux:quality", "ux:infra", "ux:settings", "ux:subproxy"} {
			if err := bot.HandleUpdate(context.Background(), tgbot.Update{
				UpdateID: 100,
				CallbackQuery: &tgbot.CallbackQuery{
					ID: cb, Data: cb, Message: &tgbot.Message{MessageID: 1, Chat: tgbot.Chat{ID: 42}},
				},
			}); err != nil {
				t.Fatalf("tgbot callback %s: %v", cb, err)
			}
		}
	})
}
