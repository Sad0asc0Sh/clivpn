package main

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"clivpn/internal/automation"
	"clivpn/internal/config"
	"clivpn/internal/storage"

	_ "modernc.org/sqlite"
)

func TestAIOEvalDemoJSONContractPreserved(t *testing.T) {
	var out bytes.Buffer
	if err := runAIO(&out, []string{"eval-demo", "--json"}); err != nil {
		t.Fatalf("eval-demo --json: %v", err)
	}
	var doc struct {
		Command   string `json:"command"`
		Synthetic bool   `json:"synthetic"`
		ReadOnly  bool   `json:"read_only"`
		Scenarios []struct {
			Name   string `json:"name"`
			Result struct {
				DeploymentApproved bool `json:"deployment_approved"`
			} `json:"result"`
		} `json:"scenarios"`
	}
	if err := json.Unmarshal(out.Bytes(), &doc); err != nil {
		t.Fatalf("decode eval-demo json: %v\n%s", err, out.String())
	}
	if doc.Command != "clivpn aio eval-demo" || !doc.Synthetic || !doc.ReadOnly || len(doc.Scenarios) == 0 {
		t.Fatalf("unexpected eval-demo JSON header: %+v", doc)
	}
	for _, sc := range doc.Scenarios {
		if sc.Result.DeploymentApproved {
			t.Fatalf("eval-demo scenario %s had deployment_approved=true", sc.Name)
		}
	}
}

func TestAIOBenchmarkAgentEndpointAndExperimentCLIWorkflow(t *testing.T) {
	tmp := t.TempDir()
	dbPath := filepath.Join(tmp, "clivpn-cli-test.db")
	cfgPath := filepath.Join(tmp, "config.yaml")

	cfg := config.Default()
	cfg.Storage.DBPath = dbPath
	cfg.Benchmark.Enabled = true
	cfg.Benchmark.Scheduler.Enabled = true
	if err := config.Save(cfgPath, cfg); err != nil {
		t.Fatalf("config.Save: %v", err)
	}

	// 1. Status & empty 4-ISP coverage.
	var out bytes.Buffer
	if err := runAIO(&out, []string{"status", "--config", cfgPath, "--json"}); err != nil {
		t.Fatalf("aio status: %v", err)
	}
	if !strings.Contains(out.String(), `"auto_apply": false`) || !strings.Contains(out.String(), `"deployment_authorized": false`) {
		t.Fatalf("unexpected status JSON: %s", out.String())
	}

	out.Reset()
	if err := runAIO(&out, []string{"coverage", "--config", cfgPath}); err != nil {
		t.Fatalf("aio coverage: %v", err)
	}
	if strings.Count(out.String(), "INSUFFICIENT_EVIDENCE") < 4 {
		t.Fatalf("expected INSUFFICIENT_EVIDENCE for missing ISPs:\n%s", out.String())
	}

	// 2. Register agent and verify raw token does not appear in SQLite DB.
	out.Reset()
	if err := runAIO(&out, []string{
		"agent", "register", "--config", cfgPath,
		"--name", "tehran-irancell-1", "--expected-isp", "IR", "--expected-asn", "44244",
		"--region", "Tehran", "--access-type", "mobile", "--json",
	}); err != nil {
		t.Fatalf("agent register: %v", err)
	}
	var regResp struct {
		Agent struct {
			AgentID string `json:"agent_id"`
		} `json:"agent"`
		Token string `json:"token"`
	}
	if err := json.Unmarshal(out.Bytes(), &regResp); err != nil || regResp.Agent.AgentID == "" || regResp.Token == "" {
		t.Fatalf("unexpected agent register output: %v\n%s", err, out.String())
	}
	st, err := storage.Open(dbPath)
	if err != nil {
		t.Fatalf("storage.Open: %v", err)
	}
	agStored, err := st.BenchmarkAgentByID(regResp.Agent.AgentID)
	_ = st.Close()
	if err != nil || agStored.TokenHash == regResp.Token || len(agStored.TokenHash) != 64 {
		t.Fatalf("agent token must be stored hashed in SQLite, got %+v err=%v", agStored, err)
	}

	// 3. Add endpoint, enqueue bounded benchmark job, inspect history, pause & stop-active.
	out.Reset()
	if err := runAIO(&out, []string{
		"endpoint", "add", "--config", cfgPath,
		"--id", "ep-de-1", "--url", "https://bench.example.com:9443", "--purpose", "both", "--region", "DE",
	}); err != nil {
		t.Fatalf("endpoint add: %v", err)
	}

	out.Reset()
	if err := runAIO(&out, []string{
		"benchmark", "run", "--config", cfgPath,
		"--agent", regResp.Agent.AgentID, "--endpoint", "ep-de-1",
		"--kind", "combined_speed", "--download-mb", "4", "--upload-mb", "2", "--probes", "10", "--json",
	}); err != nil {
		t.Fatalf("benchmark run: %v", err)
	}
	var job storage.BenchmarkJob
	if err := json.Unmarshal(out.Bytes(), &job); err != nil || job.JobID == "" {
		t.Fatalf("decode benchmark run output: %v\n%s", err, out.String())
	}

	out.Reset()
	if err := runAIO(&out, []string{"benchmark", "inspect", job.JobID, "--config", cfgPath, "--json"}); err != nil {
		t.Fatalf("benchmark inspect: %v", err)
	}
	if !strings.Contains(out.String(), job.JobID) {
		t.Fatalf("inspect missing job ID: %s", out.String())
	}

	out.Reset()
	if err := runAIO(&out, []string{"benchmark", "stop-active", "--config", cfgPath, "--reason", "cli test stop"}); err != nil {
		t.Fatalf("benchmark stop-active: %v", err)
	}

	// 4. Create and evaluate experiment, rotate & revoke agent.
	out.Reset()
	if err := runAIO(&out, []string{
		"experiment", "create", "--config", cfgPath,
		"--id", "exp-cli-1", "--name", "shadow check",
		"--baseline-rev", "rev-1", "--candidate-rev", "rev-2", "--endpoint", "ep-de-1",
	}); err != nil {
		t.Fatalf("experiment create: %v", err)
	}
	out.Reset()
	if err := runAIO(&out, []string{"experiment", "evaluate", "exp-cli-1", "--config", cfgPath, "--json"}); err != nil {
		t.Fatalf("experiment evaluate: %v", err)
	}
	if !strings.Contains(out.String(), `"deployment_approved": false`) {
		t.Fatalf("expected deployment_approved: false in experiment evaluate output: %s", out.String())
	}
	out.Reset()
	if err := runAIO(&out, []string{"agent", "rotate", regResp.Agent.AgentID, "--config", cfgPath, "--json"}); err != nil {
		t.Fatalf("agent rotate: %v", err)
	}
	out.Reset()
	if err := runAIO(&out, []string{"agent", "revoke", regResp.Agent.AgentID, "--config", cfgPath, "--reason", "done"}); err != nil {
		t.Fatalf("agent revoke: %v", err)
	}
}

func TestMilestone3CLICapabilityProfileAndLabWorkflow(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "clivpn.db")
	cfgPath := filepath.Join(dir, "config.yaml")
	labWorkDir := t.TempDir()

	// Start with default disabled capability & lab to verify fail-closed CLI behavior.
	cfgText := fmt.Sprintf("mode: panel\nstorage:\n  db_path: %q\n", dbPath)
	if err := os.WriteFile(cfgPath, []byte(cfgText), 0o600); err != nil {
		t.Fatal(err)
	}

	var out bytes.Buffer
	if err := runAIO(&out, []string{"capability", "discover", "--config", cfgPath}); err == nil {
		t.Fatal("capability discover must fail closed when disabled by default")
	}
	out.Reset()
	if err := runAIO(&out, []string{"capability", "mtu", "--config", cfgPath, "--json"}); err != nil {
		t.Fatalf("capability mtu: %v", err)
	}
	if !strings.Contains(out.String(), `"universal_inbound_mtu_exists": false`) {
		t.Fatalf("expected explicit MTU boundary JSON, got %s", out.String())
	}

	out.Reset()
	if err := runAIO(&out, []string{"profile", "examples", "--config", cfgPath, "--json"}); err != nil {
		t.Fatalf("profile examples: %v", err)
	}
	if !strings.Contains(out.String(), `"production_deployable": false`) {
		t.Fatalf("expected non-deployable profile examples: %s", out.String())
	}

	// Create immutable lab profile and validate schema
	out.Reset()
	if err := runAIO(&out, []string{
		"profile", "create", "--config", cfgPath,
		"--id", "prof-cli-1", "--rev", "1", "--label", "CLI Lab VLESS",
		"--core", "xray", "--protocol", "VLESS", "--transport", "XHTTP",
		"--port", "18443", "--security", "tls", "--xhttp-path", "/lab-xhttp", "--credential-ref", "lab-secret://lab/cli/1", "--json",
	}); err != nil {
		t.Fatalf("profile create: %v", err)
	}
	out.Reset()
	if err := runAIO(&out, []string{"profile", "validate", "--config", cfgPath, "--id", "prof-cli-1", "--rev", "1", "--json"}); err != nil {
		t.Fatalf("profile validate: %v", err)
	}
	if !strings.Contains(out.String(), `"runtime_verified": false`) {
		t.Fatalf("schema validate must preserve runtime_verified:false: %s", out.String())
	}

	// Lab run must fail closed while disabled by default
	out.Reset()
	if err := runAIO(&out, []string{"lab", "run", "--config", cfgPath, "--profile", "prof-cli-1", "--rev", "1"}); err == nil {
		t.Fatal("lab run must fail closed while lab.enabled is false")
	}

	// Enable capability & lab explicitly with isolated work_dir (no core binaries present -> honest UNAVAILABLE)
	cfgEnabled := fmt.Sprintf("mode: panel\nstorage:\n  db_path: %q\ncapability:\n  enabled: true\nlab:\n  enabled: true\n  work_dir: %q\n", dbPath, labWorkDir)
	if err := os.WriteFile(cfgPath, []byte(cfgEnabled), 0o600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	if err := runAIO(&out, []string{"capability", "discover", "--config", cfgPath, "--json"}); err != nil {
		t.Fatalf("capability discover enabled: %v", err)
	}
	if !strings.Contains(out.String(), `"discovery_mode": "read_only"`) {
		t.Fatalf("expected read_only discovery mode: %s", out.String())
	}

	out.Reset()
	if err := runAIO(&out, []string{"lab", "run", "--config", cfgPath, "--profile", "prof-cli-1", "--rev", "1", "--run-id", "cli-run-1", "--json"}); err != nil {
		t.Fatalf("lab run with unavailable binary should complete cleanly as UNAVAILABLE, got err=%v out=%s", err, out.String())
	}
	if !strings.Contains(out.String(), `"status": "UNAVAILABLE"`) || !strings.Contains(out.String(), `"deployment_approved": false`) {
		t.Fatalf("unexpected lab run JSON output: %s", out.String())
	}

	out.Reset()
	if err := runAIO(&out, []string{"status", "--config", cfgPath, "--json"}); err != nil {
		t.Fatalf("aio status: %v", err)
	}
	if !strings.Contains(out.String(), `"lab_allow_production_access": false`) {
		t.Fatalf("expected Milestone 3 status fields: %s", out.String())
	}
}

func TestMilestone4CLILabDoctorRuntimesInspectPositionalAndReadiness(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "clivpn-m4.db")
	cfgPath := filepath.Join(dir, "config.yaml")
	cfgText := fmt.Sprintf("mode: panel\nstorage:\n  db_path: %q\nlab:\n  enabled: true\n  backend: unavailable\n  work_dir: %q\n", dbPath, t.TempDir())
	if err := os.WriteFile(cfgPath, []byte(cfgText), 0o600); err != nil {
		t.Fatal(err)
	}

	var out bytes.Buffer
	// 1. Create profile & validate via positional ID.
	if err := runAIO(&out, []string{
		"profile", "create", "--config", cfgPath,
		"--id", "prof-m4-1", "--rev", "1", "--label", "M4 Positional",
		"--core", "xray", "--protocol", "VLESS", "--transport", "WebSocket",
		"--port", "18443", "--security", "tls", "--ws-path", "/ws", "--server-name", "localhost",
		"--credential-ref", "lab-secret://lab/m4/1", "--json",
	}); err != nil {
		t.Fatalf("profile create: %v", err)
	}
	out.Reset()
	if err := runAIO(&out, []string{"profile", "validate", "prof-m4-1", "--config", cfgPath, "--rev", "1", "--json"}); err != nil {
		t.Fatalf("positional profile validate: %v", err)
	}
	if !strings.Contains(out.String(), `"profile_id": "prof-m4-1"`) {
		t.Fatalf("positional validate output wrong: %s", out.String())
	}

	// 2. capability mtu --profile
	out.Reset()
	if err := runAIO(&out, []string{"capability", "mtu", "--config", cfgPath, "--profile", "prof-m4-1", "--rev", "1", "--json"}); err != nil {
		t.Fatalf("capability mtu --profile: %v", err)
	}
	if !strings.Contains(out.String(), `"verdict": "MTU_UNKNOWN"`) {
		t.Fatalf("expected unprobed MTU_UNKNOWN verdict: %s", out.String())
	}

	// 3. lab runtimes / doctor / research enqueue & recover / pause & resume / coverage --readiness
	out.Reset()
	if err := runAIO(&out, []string{"lab", "runtimes", "--config", cfgPath, "--json"}); err != nil {
		t.Fatalf("lab runtimes: %v", err)
	}
	if !strings.Contains(out.String(), `"approved_upstream_catalog"`) || !strings.Contains(out.String(), "26.11.9") {
		t.Fatalf("unexpected lab runtimes output: %s", out.String())
	}

	out.Reset()
	if err := runAIO(&out, []string{"lab", "doctor", "--config", cfgPath, "--json"}); err != nil {
		t.Fatalf("lab doctor: %v", err)
	}
	if !strings.Contains(out.String(), `"allow_production_access": false`) {
		t.Fatalf("unexpected lab doctor output: %s", out.String())
	}

	out.Reset()
	if err := runAIO(&out, []string{"lab", "research", "enqueue", "--config", cfgPath, "--profile", "prof-m4-1", "--rev", "1", "--json"}); err != nil {
		t.Fatalf("lab research enqueue: %v", err)
	}
	if !strings.Contains(out.String(), `"status": "queued"`) {
		t.Fatalf("unexpected enqueue output: %s", out.String())
	}

	out.Reset()
	if err := runAIO(&out, []string{"lab", "pause", "--config", cfgPath, "--json"}); err != nil {
		t.Fatalf("lab pause: %v", err)
	}
	out.Reset()
	if err := runAIO(&out, []string{"lab", "resume", "--config", cfgPath, "--json"}); err != nil {
		t.Fatalf("lab resume: %v", err)
	}
	out.Reset()
	if err := runAIO(&out, []string{"lab", "recover", "--config", cfgPath, "--json"}); err != nil {
		t.Fatalf("lab recover: %v", err)
	}

	out.Reset()
	if err := runAIO(&out, []string{"coverage", "--readiness", "--config", cfgPath, "--json"}); err != nil {
		t.Fatalf("coverage --readiness: %v", err)
	}
	if !strings.Contains(out.String(), `"production_auto_apply": false`) || !strings.Contains(out.String(), `"any_isp_field_verified": false`) {
		t.Fatalf("unexpected readiness report: %s", out.String())
	}
}

func TestMilestone5CLIAutomationIncidentsDNSAndN8N(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "clivpn-m5.db")
	cfgPath := filepath.Join(dir, "config.yaml")
	cfgText := fmt.Sprintf(`mode: panel
storage:
  db_path: %q
automation:
  enabled: true
  mode: shadow
dns_manager:
  enabled: true
  provider: mock
  allowed_zones:
    - example.com
n8n:
  enabled: false
`, dbPath)
	if err := os.WriteFile(cfgPath, []byte(cfgText), 0o600); err != nil {
		t.Fatal(err)
	}

	var out bytes.Buffer
	if err := runDNSCLI(&out, []string{
		"register-endpoint", "--config", cfgPath,
		"--id", "svc-cli-1", "--zone", "example.com", "--name", "edge.example.com",
		"--dest", "203.0.113.10", "--backups", "203.0.113.20", "--json",
	}); err != nil {
		t.Fatalf("dns register-endpoint: %v", err)
	}

	out.Reset()
	if err := runAutomationCLI(&out, []string{"status", "--config", cfgPath, "--json"}); err != nil {
		t.Fatalf("automation status: %v", err)
	}
	if !strings.Contains(out.String(), `"mode": "shadow"`) || !strings.Contains(out.String(), `"allow_subscription_rewrite": false`) {
		t.Fatalf("unexpected automation status JSON: %s", out.String())
	}

	out.Reset()
	if err := runAutomationCLI(&out, []string{"pause", "--config", cfgPath, "--scope", "dns", "--json"}); err != nil {
		t.Fatalf("automation pause dns: %v", err)
	}
	out.Reset()
	if err := runAutomationCLI(&out, []string{"freeze", "--config", cfgPath, "--service", "svc-cli-1", "--json"}); err != nil {
		t.Fatalf("automation freeze: %v", err)
	}
	out.Reset()
	if err := runAutomationCLI(&out, []string{"unfreeze", "--config", cfgPath, "--service", "svc-cli-1", "--json"}); err != nil {
		t.Fatalf("automation unfreeze: %v", err)
	}

	// controlled_auto without config controlled_auto_authorized_by MUST fail closed!
	out.Reset()
	if err := runAutomationCLI(&out, []string{"mode", "--config", cfgPath, "controlled_auto"}); err == nil {
		t.Fatal("mode controlled_auto without controlled_auto_authorized_by must fail")
	}

	out.Reset()
	if err := runIncidentsCLI(&out, []string{"list", "--config", cfgPath, "--json"}); err != nil {
		t.Fatalf("incidents list: %v", err)
	}

	out.Reset()
	if err := runN8NCLI(&out, []string{"validate", "--dir", filepath.Join("..", "..", "deploy", "n8n"), "--json"}); err != nil {
		t.Fatalf("n8n validate: %v", err)
	}
	if !strings.Contains(out.String(), `"valid": true`) {
		t.Fatalf("expected valid templates report: %s", out.String())
	}
}

func TestMilestone6CLISettingsEmergencyStopProtectInboundDashboardAndInit(t *testing.T) {
	tmp := t.TempDir()
	dbPath := filepath.Join(tmp, "m6-cli.db")
	cfgPath := filepath.Join(tmp, "config.yaml")

	cfgYAML := fmt.Sprintf(`mode: panel
storage:
  db_path: %s
custom_legacy_section:
  keep_me: true
automation:
  enabled: true
  mode: shadow
dns_manager:
  enabled: true
  provider: mock
  allowed_zones:
    - example.com
n8n:
  enabled: false
`, dbPath)
	if err := os.WriteFile(cfgPath, []byte(cfgYAML), 0o600); err != nil {
		t.Fatal(err)
	}

	// 1. Settings set updates operator surface while preserving custom_legacy_section.
	var out bytes.Buffer
	if err := runSettingsCLI(&out, []string{
		"set", "--config", cfgPath,
		"--mode", "approval", "--objective", "gaming",
		"--authorized-servers", "node-a,node-b",
		"--ai-daily-budget", "25", "--json",
	}); err != nil {
		t.Fatalf("settings set: %v", err)
	}
	savedRaw, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(savedRaw), "custom_legacy_section:") || !strings.Contains(string(savedRaw), "keep_me: true") {
		t.Fatalf("settings set must preserve unknown legacy config keys:\n%s", string(savedRaw))
	}
	if !strings.Contains(out.String(), `"performance_objective": "gaming"`) || !strings.Contains(out.String(), `"automation_mode": "approval"`) {
		t.Fatalf("unexpected settings JSON: %s", out.String())
	}

	// 2. Manual inbound protection & emergency stop CLI roundtrip.
	out.Reset()
	if err := runAutomationCLI(&out, []string{
		"protect-inbound", "protect", "--config", cfgPath,
		"--node", "node-a", "--inbound", "443", "--reason", "manual lock", "--json",
	}); err != nil {
		t.Fatalf("protect-inbound protect: %v", err)
	}
	out.Reset()
	if err := runAutomationCLI(&out, []string{"emergency-stop", "engage", "--config", cfgPath, "--reason", "drill", "--json"}); err != nil {
		t.Fatalf("emergency-stop engage: %v", err)
	}
	if err := runAutomationCLI(&bytes.Buffer{}, []string{"emergency-stop", "release", "--config", cfgPath}); err == nil {
		t.Fatal("emergency-stop release without --ack must fail")
	}

	// 3. Dashboard & unified status surface real emergency stop + locks without health %.
	out.Reset()
	if err := runDashboardCLI(&out, []string{"--config", cfgPath, "--json"}); err != nil {
		t.Fatalf("dashboard --json: %v", err)
	}
	if !strings.Contains(out.String(), `"version": "`+version+`"`) || !strings.Contains(out.String(), `"EmergencyStop": true`) {
		t.Fatalf("unexpected dashboard JSON: %s", out.String())
	}
	out.Reset()
	if err := runUnifiedStatusCLI(&out, []string{"--config", cfgPath}); err != nil {
		t.Fatalf("unified status: %v", err)
	}
	if !strings.Contains(out.String(), "CLIVPN Unified Dashboard ("+version) {
		t.Fatalf("unified status missing dashboard section:\n%s", out.String())
	}

	// 4. n8n setup read-only + non-interactive init.
	out.Reset()
	if err := runN8NCLI(&out, []string{"setup", "--config", cfgPath, "--json"}); err != nil {
		t.Fatalf("n8n setup: %v", err)
	}
	if !strings.Contains(out.String(), `"setup":`) {
		t.Fatalf("expected setup report in n8n setup JSON: %s", out.String())
	}
	out.Reset()
	if err := runInitCLI(&out, nil, []string{"--config", cfgPath, "--non-interactive", "--json"}); err != nil {
		t.Fatalf("init --non-interactive: %v", err)
	}
	if !strings.Contains(out.String(), `"Safety Invariants"`) {
		t.Fatalf("init report missing doctor checks: %s", out.String())
	}
}

func TestSettingsModeSyncMismatchValidationAndEvalPropagation(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "sync.db")
	cfgPath := filepath.Join(dir, "config.yaml")

	cfgYAML := fmt.Sprintf(`mode: panel
storage:
  db_path: %s
automation:
  enabled: true
  mode: shadow
  snapshot_key_path: %s
dns_manager:
  enabled: true
  provider: mock
  allowed_zones:
    - example.com
n8n:
  enabled: false
`, dbPath, filepath.Join(dir, "snap.key"))
	if err := os.WriteFile(cfgPath, []byte(cfgYAML), 0o600); err != nil {
		t.Fatal(err)
	}

	// 1. settings set --mode controlled_auto without authorizer fails BEFORE modifying YAML on disk.
	if err := runSettingsCLI(&bytes.Buffer{}, []string{"set", "--config", cfgPath, "--mode", "controlled_auto"}); err == nil {
		t.Fatal("settings set --mode controlled_auto without authorizer must fail")
	}
	afterInvalid, _ := os.ReadFile(cfgPath)
	if string(afterInvalid) != cfgYAML {
		t.Fatalf("failed settings validation must leave config.yaml untouched, got:\n%s", string(afterInvalid))
	}

	// 2. settings set --mode approval updates BOTH YAML and SQLite consistently across CLI views.
	if err := runSettingsCLI(&bytes.Buffer{}, []string{"set", "--config", cfgPath, "--mode", "approval"}); err != nil {
		t.Fatalf("settings set --mode approval: %v", err)
	}
	st, err := storage.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	persisted, _ := st.Setting(automation.SettingAutomationMode)
	if persisted != automation.ModeApproval {
		t.Fatalf("expected SQLite automation_mode=approval after settings set, got %q", persisted)
	}

	// 3. Simulate YAML vs SQLite mismatch (SQLite=monitor while YAML=approval); CLI commands must agree.
	_ = st.SetSetting(automation.SettingAutomationMode, automation.ModeMonitor)
	_ = st.Close()

	var setOut, autoOut, dashOut bytes.Buffer
	if err := runSettingsCLI(&setOut, []string{"show", "--config", cfgPath, "--json"}); err != nil {
		t.Fatal(err)
	}
	if err := runAutomationCLI(&autoOut, []string{"status", "--config", cfgPath, "--json"}); err != nil {
		t.Fatal(err)
	}
	if err := runDashboardCLI(&dashOut, []string{"--config", cfgPath, "--json"}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(setOut.String(), `"automation_mode": "monitor"`) || !strings.Contains(setOut.String(), `"mode_mismatch": true`) {
		t.Fatalf("settings show did not report synced mode/mismatch: %s", setOut.String())
	}
	if !strings.Contains(autoOut.String(), `"mode": "monitor"`) || !strings.Contains(autoOut.String(), `"mismatch": true`) {
		t.Fatalf("automation status did not report synced mode/mismatch: %s", autoOut.String())
	}
	if !strings.Contains(dashOut.String(), `"mode": "monitor"`) || !strings.Contains(dashOut.String(), `"ModeMismatch": true`) {
		t.Fatalf("dashboard did not report synced mode/mismatch: %s", dashOut.String())
	}

	// 4. Persistence failure during settings set restores original YAML bytes.
	beforeFail, _ := os.ReadFile(cfgPath)
	rawDB, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rawDB.Exec(`CREATE TRIGGER deny_cli_mode BEFORE UPDATE ON settings WHEN NEW.key='automation_mode' BEGIN SELECT RAISE(ABORT, 'disk full'); END;`); err != nil {
		t.Fatal(err)
	}
	if err := runSettingsCLI(&bytes.Buffer{}, []string{"set", "--config", cfgPath, "--mode", "shadow"}); err == nil {
		t.Fatal("settings set must fail when SQLite persistence fails")
	}
	afterFail, _ := os.ReadFile(cfgPath)
	if string(afterFail) != string(beforeFail) {
		t.Fatal("settings set must restore original config.yaml when SQLite persistence fails")
	}
	_, _ = rawDB.Exec(`DROP TRIGGER deny_cli_mode;`)
	_ = rawDB.Close()

	// 5. automation eval propagates evaluation errors and outputs eval_error + Persian status_fa.
	if err := runDNSCLI(&bytes.Buffer{}, []string{
		"register-endpoint", "--config", cfgPath, "--id", "svc-cli-err", "--zone", "example.com",
		"--name", "127.0.0.1", "--dest", "127.0.0.1", "--backups", "203.0.113.20",
	}); err != nil {
		t.Fatal(err)
	}
	rawDB2, _ := sql.Open("sqlite", dbPath)
	_, _ = rawDB2.Exec(`CREATE TRIGGER fail_cli_inc BEFORE INSERT ON service_incidents BEGIN SELECT RAISE(ABORT, 'incident insert blocked'); END;`)
	_ = rawDB2.Close()

	var evalOut bytes.Buffer
	if err := runAutomationCLI(&evalOut, []string{"eval", "--config", cfgPath, "--json"}); err == nil {
		t.Fatal("expected automation eval to return error when EvaluateObservations fails")
	}
	if !strings.Contains(evalOut.String(), `"eval_error"`) || !strings.Contains(evalOut.String(), `"status_fa"`) {
		t.Fatalf("expected eval_error and status_fa in eval JSON output, got:\n%s", evalOut.String())
	}
}
