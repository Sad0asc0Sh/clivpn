package config

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestWizardPanel(t *testing.T) {
	in := strings.NewReader("panel\nhttp://127.0.0.1:2053\ntoken\nTOK123\n:9443\ny\n")
	var out bytes.Buffer
	cfg, err := Wizard(in, &out)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Mode != "panel" || cfg.Panel.APIToken != "TOK123" || cfg.Panel.Listen != ":9443" || !cfg.Panel.LocalCollect {
		t.Fatalf("wizard panel config wrong: %+v", cfg)
	}
}

func TestWizardNode(t *testing.T) {
	in := strings.NewReader("node\nhttps://panel:8443\nnode-2\nTOK\nPIN\n")
	var out bytes.Buffer
	cfg, err := Wizard(in, &out)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Mode != "node" || cfg.Node.NodeID != "node-2" || cfg.Node.Token != "TOK" || cfg.Node.PinSHA256 != "PIN" {
		t.Fatalf("wizard node config wrong: %+v", cfg)
	}
}

func TestSaveLoadRoundtrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	cfg := Default()
	cfg.Mode = "node"
	cfg.Node.PanelURL = "https://panel:8443"
	cfg.Node.Token = "secret"
	if err := Save(path, cfg); err != nil {
		t.Fatal(err)
	}
	got, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if got.Mode != "node" || got.Node.Token != "secret" || got.Node.PushSecs != 60 || got.Storage.RetentionDays != 30 {
		t.Fatalf("roundtrip wrong: %+v", got)
	}
}

func TestLoadInvalidMode(t *testing.T) {
	path := filepath.Join(t.TempDir(), "bad.yaml")
	if err := Save(path, &Config{Mode: "bogus"}); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path); err == nil {
		t.Fatal("invalid mode must fail")
	}
}

func TestNormalizeListenAddr(t *testing.T) {
	cases := map[string]string{
		"7777":         ":7777",
		"8443":         ":8443",
		":9443":        ":9443",
		"0.0.0.0:8443": "0.0.0.0:8443",
		"[::]:8443":    "[::]:8443",
		"":             "",
		"  2087  ":     ":2087",
		"localhost":    "localhost",
	}
	for in, want := range cases {
		if got := normalizeListenAddr(in); got != want {
			t.Errorf("normalizeListenAddr(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestWizardBarePortNormalized(t *testing.T) {
	in := strings.NewReader("panel\nhttp://127.0.0.1:2053\ntoken\nTOK\n7777\ny\n")
	var out bytes.Buffer
	cfg, err := Wizard(in, &out)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Panel.Listen != ":7777" {
		t.Fatalf("bare port not normalized: %q", cfg.Panel.Listen)
	}
}

func TestLoadNormalizesBarePorts(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	yaml := "mode: panel\npanel:\n  listen: \"7777\"\nsub_proxy:\n  listen_addr: \"8080\"\n"
	if err := os.WriteFile(path, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Panel.Listen != ":7777" || cfg.SubProxy.ListenAddr != ":8080" {
		t.Fatalf("Load did not normalize bare ports: listen=%q sub=%q", cfg.Panel.Listen, cfg.SubProxy.ListenAddr)
	}
}

func TestTelegramBotDefaultsAndAdminWhitelist(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	yaml := "mode: panel\nalerts:\n  telegram:\n    bot_token: token\n    chat_id: \"123\"\ntelegram_bot:\n  admin_chat_ids: [456, 123, 456]\n"
	if err := os.WriteFile(path, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.TelegramBotEnabled() || cfg.TelegramBot.Language != "fa" {
		t.Fatalf("Telegram defaults wrong: %+v", cfg.TelegramBot)
	}
	ids := cfg.TelegramAdminIDs()
	if len(ids) != 2 || ids[0] != 456 || ids[1] != 123 {
		t.Fatalf("effective whitelist = %v, want [456 123]", ids)
	}
}

func TestTelegramBotExplicitlyDisabled(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	yaml := "mode: panel\nalerts:\n  telegram:\n    bot_token: token\n    chat_id: \"123\"\ntelegram_bot:\n  enabled: false\n  language: en\n"
	if err := os.WriteFile(path, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.TelegramBotEnabled() || cfg.TelegramBot.Language != "en" {
		t.Fatalf("explicit bot settings not preserved: %+v", cfg.TelegramBot)
	}
}

func TestCollectorCountryFilterConfig(t *testing.T) {
	// Omitted collector section defaults to target_countries: ["IR"].
	pathDefault := filepath.Join(t.TempDir(), "default.yaml")
	if err := os.WriteFile(pathDefault, []byte("mode: panel\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(pathDefault)
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.Collector.TargetCountries) != 1 || cfg.Collector.TargetCountries[0] != "IR" || cfg.Collector.IncludeAllCountries {
		t.Fatalf("default collector config wrong: %+v", cfg.Collector)
	}

	// Explicit empty slice disables country filtering.
	pathEmpty := filepath.Join(t.TempDir(), "empty.yaml")
	if err := os.WriteFile(pathEmpty, []byte("mode: panel\ncollector:\n  target_countries: []\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfgEmpty, err := Load(pathEmpty)
	if err != nil {
		t.Fatal(err)
	}
	if len(cfgEmpty.Collector.TargetCountries) != 0 {
		t.Fatalf("explicit empty target_countries must stay empty: %+v", cfgEmpty.Collector.TargetCountries)
	}

	// include_all_countries + lowercased codes load cleanly.
	pathAll := filepath.Join(t.TempDir(), "all.yaml")
	if err := os.WriteFile(pathAll, []byte("mode: node\ncollector:\n  target_countries: [ir, de]\n  include_all_countries: true\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfgAll, err := Load(pathAll)
	if err != nil {
		t.Fatal(err)
	}
	if !cfgAll.Collector.IncludeAllCountries || len(cfgAll.Collector.TargetCountries) != 2 || cfgAll.Collector.TargetCountries[0] != "IR" || cfgAll.Collector.TargetCountries[1] != "DE" {
		t.Fatalf("collector normalization wrong: %+v", cfgAll.Collector)
	}
}

func TestAutonomousMutationCannotBeEnabledByConfiguration(t *testing.T) {
	// The defaults must keep autonomous optimization disabled.
	def := Default()
	if def.Optimizer.AutoApply || def.Optimizer.Enabled || def.Optimizer.Mode != "shadow" {
		t.Fatalf("default optimizer config must stay read-only: %+v", def.Optimizer)
	}
	if def.Remediation.AutoApply {
		t.Fatal("remediation must not auto-apply by default")
	}

	// A configuration file must not be able to turn autonomous optimization on.
	path := filepath.Join(t.TempDir(), "unsafe.yaml")
	yaml := "mode: panel\noptimizer:\n  enabled: true\n  mode: production\n  auto_apply: true\n"
	if err := os.WriteFile(path, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Optimizer.AutoApply {
		t.Fatal("optimizer auto_apply must never be enabled by configuration in v1.4.0")
	}
	if cfg.Optimizer.Mode != "production" {
		// Mode is normalized only when empty; an explicit value is preserved for
		// forward compatibility but can never authorize a mutation.
		t.Logf("optimizer mode = %q", cfg.Optimizer.Mode)
	}
	if cfg.Optimizer.Enabled {
		t.Log("optimizer.enabled is accepted for forward compatibility; it grants no mutation authority")
	}
}

func TestRemediationSafetyDefaults(t *testing.T) {
	cfg := Default()
	if cfg.Remediation.MCPGetTool != "get_inbound" || cfg.Remediation.MCPUpdateTool != "update_inbound" {
		t.Fatalf("MCP tool defaults wrong: %+v", cfg.Remediation)
	}
	if cfg.Remediation.LockLeaseSeconds != 300 {
		t.Fatalf("lock lease = %d, want 300", cfg.Remediation.LockLeaseSeconds)
	}
	if cfg.Remediation.LockAcquireTimeoutSeconds != 10 {
		t.Fatalf("lock acquire timeout = %d, want 10", cfg.Remediation.LockAcquireTimeoutSeconds)
	}
	if cfg.Remediation.PrepareTTLSeconds != 900 {
		t.Fatalf("prepare TTL = %d, want 900", cfg.Remediation.PrepareTTLSeconds)
	}
	if strings.TrimSpace(cfg.Remediation.SnapshotKeyPath) == "" {
		t.Fatal("a snapshot protection key path must be configured by default")
	}
}

func TestLoadDerivesSnapshotKeyPathFromDatabase(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	yaml := "mode: panel\nstorage:\n  db_path: /var/lib/clivpn/insight.db\n"
	if err := os.WriteFile(path, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Remediation.SnapshotKeyPath != "/var/lib/clivpn/snapshot.key" {
		t.Fatalf("snapshot key path = %q", cfg.Remediation.SnapshotKeyPath)
	}
}

func TestOptimizerPolicyAndRankingDefaults(t *testing.T) {
	p := Default().Optimizer.Policy
	if p.MinSamples != 30 || p.MinSuccessRate != 0.98 || p.MaxSuccessRegression != 0.01 ||
		p.MinMeanGoodputGain != 0.10 || p.MaxDirectionRegression != 0.05 || p.MaxP95RTTRegression != 0.15 {
		t.Fatalf("policy defaults wrong: %+v", p)
	}
	r := Default().Optimizer.Ranking
	total := r.Download + r.Upload + r.Stability + r.Latency + r.Retransmission + r.Jitter
	if total < 0.999 || total > 1.001 {
		t.Fatalf("ranking weights must sum to 1, got %v", total)
	}
	if r.Download != 0.35 || r.Upload != 0.35 || r.Stability != 0.15 ||
		r.Latency != 0.05 || r.Retransmission != 0.05 || r.Jitter != 0.05 {
		t.Fatalf("ranking defaults wrong: %+v", r)
	}
}

func TestNodeLabelsConfigAndHelpers(t *testing.T) {
	path := filepath.Join(t.TempDir(), "labels.yaml")
	yaml := "mode: panel\nnode_labels:\n  master: \"🇩🇪 آلمان\"\n  \"1\": \"🇺🇸 آمریکا\"\n"
	if err := os.WriteFile(path, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := NodeLabel(cfg.NodeLabels, "master"); got != "🇩🇪 آلمان" {
		t.Fatalf("NodeLabel(master) = %q", got)
	}
	if got := NodeInboundLabel(cfg.NodeLabels, "1", 27); got != "🇺🇸 آمریکا #27" {
		t.Fatalf("NodeInboundLabel(1, 27) = %q", got)
	}
	if got := NodeInboundLabel(cfg.NodeLabels, "node-x", 9); got != "node-x/9" {
		t.Fatalf("NodeInboundLabel fallback = %q", got)
	}
}

func TestBenchmarkConfigDefaultsDisabledAndSafe(t *testing.T) {
	def := Default()
	if def.Benchmark.Enabled || def.Benchmark.Scheduler.Enabled || def.Benchmark.Endpoint.Enabled {
		t.Fatalf("benchmark subsystem, scheduler, and endpoint must be disabled by default: %+v", def.Benchmark)
	}
	if def.Benchmark.RetentionDays != 30 || def.Benchmark.MaxClockSkewSeconds != 120 || def.Benchmark.MaxRequestBytes != 262144 {
		t.Fatalf("benchmark safety defaults wrong: %+v", def.Benchmark)
	}
	if def.Benchmark.Scheduler.MaxConcurrentPerAgent != 1 || def.Benchmark.Scheduler.GlobalDailyMB != 2048 {
		t.Fatalf("scheduler defaults wrong: %+v", def.Benchmark.Scheduler)
	}
	if def.Benchmark.Endpoint.Listen != "127.0.0.1:9444" || def.Benchmark.Endpoint.MaxConcurrency != 4 {
		t.Fatalf("endpoint defaults wrong: %+v", def.Benchmark.Endpoint)
	}

	path := filepath.Join(t.TempDir(), "bench.yaml")
	yaml := "mode: panel\nbenchmark:\n  endpoint:\n    listen: \"9555\"\noptimizer:\n  auto_apply: true\n"
	if err := os.WriteFile(path, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.Optimizer.AutoApply {
		t.Fatal("optimizer auto_apply must remain forced false")
	}
	if loaded.Benchmark.Enabled || loaded.Benchmark.Scheduler.Enabled {
		t.Fatal("omitted benchmark and scheduler flags must remain disabled")
	}
	if loaded.Benchmark.Endpoint.Listen != ":9555" {
		t.Fatalf("endpoint bare port not normalized: %q", loaded.Benchmark.Endpoint.Listen)
	}
}

func TestMilestone3ConfigDefaultsDisabledAndSafetyInvariants(t *testing.T) {
	def := Default()
	if def.Capability.Enabled || def.Lab.Enabled {
		t.Fatalf("capability and lab must be disabled by default: cap=%+v lab=%+v", def.Capability, def.Lab)
	}
	if def.Capability.DiscoveryMode != "read_only" || def.Lab.Mode != "isolated" || def.Lab.AllowProductionAccess {
		t.Fatalf("unsafe Milestone 3 default invariants: cap=%+v lab=%+v", def.Capability, def.Lab)
	}

	path := filepath.Join(t.TempDir(), "m3.yaml")
	yaml := `mode: panel
capability:
  enabled: true
  discovery_mode: write_unsafe
  discovery_timeout_seconds: 999
lab:
  enabled: true
  mode: host_network
  allow_production_access: true
  max_concurrent_runs: 99
optimizer:
  auto_apply: true
`
	if err := os.WriteFile(path, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if loaded.Optimizer.AutoApply {
		t.Fatal("optimizer.auto_apply must remain forced false")
	}
	if loaded.Capability.DiscoveryMode != "read_only" || loaded.Capability.DiscoveryTimeoutSeconds != 15 {
		t.Fatalf("capability safety invariants failed: %+v", loaded.Capability)
	}
	if loaded.Lab.Mode != "isolated" || loaded.Lab.AllowProductionAccess || loaded.Lab.MaxConcurrentRuns != 4 {
		t.Fatalf("lab safety invariants failed: %+v", loaded.Lab)
	}

	badPath := filepath.Join(t.TempDir(), "m3_bad_workdir.yaml")
	badYAML := "mode: panel\nlab:\n  work_dir: /var/lib/clivpn/lab\n"
	if err := os.WriteFile(badPath, []byte(badYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(badPath); err == nil {
		t.Fatal("expected production lab.work_dir to be rejected")
	}
}

func TestMilestone4BoundedLabConfigAndUnsafeBackendRejection(t *testing.T) {
	def := Default()
	if def.Lab.Backend != "auto" || def.Lab.ContainerImage != DefaultPinnedLabImage || def.Lab.MemoryLimitMB != 128 || def.Lab.PIDsLimit != 64 || def.Lab.MaxQueuedJobs != 32 || def.Lab.DailyBudgetMB != 512 {
		t.Fatalf("unexpected M4 Lab defaults: %+v", def.Lab)
	}
	p := filepath.Join(t.TempDir(), "m4.yaml")
	y := `mode: panel
lab:
  enabled: true
  backend: host
  allow_production_access: true
  cpu_limit: "8.0"
  memory_limit_mb: 99999
  pids_limit: 99999
  max_queued_jobs: 99999
  daily_budget_mb: 99999
optimizer:
  mode: active
  auto_apply: true
`
	if err := os.WriteFile(p, []byte(y), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := Load(p)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if got.Lab.Backend != "unavailable" || got.Lab.AllowProductionAccess || got.Optimizer.AutoApply || got.Optimizer.Mode != "shadow" {
		t.Fatalf("unsafe backend or optimizer mode not clamped cleanly: backend=%q allowProd=%v mode=%q autoApply=%v",
			got.Lab.Backend, got.Lab.AllowProductionAccess, got.Optimizer.Mode, got.Optimizer.AutoApply)
	}
	if got.Lab.MemoryLimitMB != 512 || got.Lab.PIDsLimit != 256 || got.Lab.MaxQueuedJobs != 64 || got.Lab.DailyBudgetMB != 2048 || got.Lab.CPULimit != "2.0" {
		t.Fatalf("M4 resource bounds not clamped: %+v", got.Lab)
	}

	unpinnedPath := filepath.Join(t.TempDir(), "m4_unpinned.yaml")
	if err := os.WriteFile(unpinnedPath, []byte("mode: panel\nlab:\n  container_image: alpine:3.21\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(unpinnedPath); err == nil {
		t.Fatal("expected unpinned mutable lab.container_image tag to be rejected")
	}
}

func TestMilestone5ConfigSafetyInvariantsAndValidation(t *testing.T) {
	def := Default()
	if def.Automation.Enabled || def.Automation.Mode != "shadow" || def.Automation.AllowSubscriptionRewrite {
		t.Fatalf("unsafe M5 automation defaults: %+v", def.Automation)
	}
	if def.DNSManager.Enabled || def.DNSManager.Provider != "" || def.DNSManager.AllowWildcardPerms {
		t.Fatalf("unsafe M5 DNS defaults (must not assume provider): %+v", def.DNSManager)
	}
	if def.N8N.Enabled || !def.N8N.RequireSignedCallbacks {
		t.Fatalf("unsafe M5 n8n defaults: %+v", def.N8N)
	}

	p := filepath.Join(t.TempDir(), "m5.yaml")
	y := `mode: panel
automation:
  mode: approval
  allow_subscription_rewrite: true
  max_concurrent_operations: 99
  max_approved_alternates: 99
dns_manager:
  provider: Cloudflare
  allowed_zones: ["Example.COM."]
  allow_wildcard_perms: true
n8n:
  base_url: https://n8n.example.com
  require_signed_callbacks: false
`
	if err := os.WriteFile(p, []byte(y), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := Load(p)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if got.Automation.AllowSubscriptionRewrite || got.DNSManager.AllowWildcardPerms || !got.N8N.RequireSignedCallbacks {
		t.Fatalf("M5 safety invariants were not forced: auto=%v dns=%v n8n=%v",
			got.Automation.AllowSubscriptionRewrite, got.DNSManager.AllowWildcardPerms, got.N8N.RequireSignedCallbacks)
	}
	if got.Automation.MaxConcurrentOperations != 4 || got.Automation.MaxApprovedAlternates != 3 || got.DNSManager.AllowedZones[0] != "example.com" {
		t.Fatalf("unexpected M5 clamping/normalization: auto=%+v dns=%+v", got.Automation, got.DNSManager)
	}

	// Reject controlled_auto without explicit administrator authorization, wildcard zone, and non-HTTPS remote n8n.
	for name, badYAML := range map[string]string{
		"controlled_auto_unauth": "mode: panel\nautomation:\n  mode: controlled_auto\n",
		"wildcard_zone":          "mode: panel\ndns_manager:\n  allowed_zones: [\"*.example.com\"]\n",
		"insecure_remote_n8n":    "mode: panel\nn8n:\n  base_url: http://n8n.example.com:5678\n  allow_insecure_loopback: true\n",
	} {
		bp := filepath.Join(t.TempDir(), name+".yaml")
		if err := os.WriteFile(bp, []byte(badYAML), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := Load(bp); err == nil {
			t.Fatalf("expected invalid M5 config %q to be rejected", name)
		}
	}
}
