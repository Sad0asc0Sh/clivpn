package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// v180Config is a configuration exactly as v1.8.0 wrote it: no operator section.
const v180Config = `mode: panel
panel:
  xui_url: http://127.0.0.1:2053
  listen: :8443
storage:
  db_path: /tmp/clivpn-test.db
telegram_bot:
  enabled: false
  admin_chat_ids: [123]
alerts:
  language: en
ai:
  enabled: true
  api_base_url: https://ai.example.com/v1
  model: old-model
  daily_digest: true
remediation:
  reality_targets: [www.speedtest.net:443]
automation:
  enabled: true
  mode: approval
  max_concurrent_operations: 3
  max_actions_per_window: 1
n8n:
  enabled: false
`

func writeTempConfig(t *testing.T, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestV180ConfigurationLoadsUnchangedWithoutOperatorSection(t *testing.T) {
	cfg, err := Load(writeTempConfig(t, v180Config))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Automation.Mode != "approval" || cfg.Automation.MaxConcurrentOperations != 3 || cfg.Automation.MaxActionsPerWindow != 1 {
		t.Fatalf("v1.8.0 automation settings changed: %+v", cfg.Automation)
	}
	if !cfg.AI.Enabled || cfg.AI.Model != "old-model" || !cfg.AI.DailyDigest || cfg.AI.APIBaseURL != "https://ai.example.com/v1" {
		t.Fatalf("v1.8.0 AI settings changed: %+v", cfg.AI)
	}
	if cfg.TelegramBot.Enabled || len(cfg.TelegramBot.AdminChatIDs) != 1 || cfg.Alerts.Language != "en" {
		t.Fatalf("v1.8.0 notification settings changed: %+v", cfg.TelegramBot)
	}
	if len(cfg.Remediation.RealityTargets) != 1 {
		t.Fatalf("v1.8.0 remediation settings changed: %+v", cfg.Remediation)
	}
	if len(cfg.Overrides) != 0 || len(cfg.UnknownKeys) != 0 {
		t.Fatalf("a v1.8.0 file must produce no overrides or unknown keys: %+v %+v", cfg.Overrides, cfg.UnknownKeys)
	}
	// Validated defaults fill the new fields.
	if cfg.AI.MaxRequestsPerDay != 50 || cfg.AI.MaxIncidentReportsPerEpisode != 3 {
		t.Fatalf("AI budgets must default to validated values: %+v", cfg.AI)
	}
	if cfg.N8N.Management != "none" || cfg.N8N.MinSupportedVersion != "3.4.4" {
		t.Fatalf("n8n management must default to none with the reviewed baseline: %+v", cfg.N8N)
	}
	if cfg.Objective() != ObjectiveBalanced {
		t.Fatalf("objective must default to balanced, got %q", cfg.Objective())
	}
}

func TestOperatorSurfaceOverridesAdvancedSectionsAndExplainsItself(t *testing.T) {
	// The advanced section keeps every safety prerequisite; the surface never weakens one.
	body := strings.Replace(v180Config, "  mode: approval\n", "  mode: approval\n  controlled_auto_authorized_by: admin:1\n", 1)
	body = strings.Replace(body, "n8n:\n  enabled: false\n", "n8n:\n  enabled: false\n  allow_insecure_loopback: true\n", 1)
	body += `operator:
  automation_mode: controlled_auto
  performance_objective: gaming
  authorized_servers: [node-de-1, node-us-2]
  authorized_services: [svc-edge]
  ai_supervisor:
    provider: https://new.example.com/v1
    model: new-model
    max_requests_per_day: 20
  n8n_connection:
    enabled: true
    url: http://127.0.0.1:5678
  resource_budgets:
    max_concurrent_recoveries: 2
    max_recovery_actions_per_hour: 1
  notifications:
    daily_digest: false
`
	cfg, err := Load(writeTempConfig(t, body))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Automation.Mode != "controlled_auto" || cfg.Objective() != ObjectiveGaming {
		t.Fatalf("operator mode/objective must take precedence: mode=%s objective=%s", cfg.Automation.Mode, cfg.Objective())
	}
	if len(cfg.Automation.AuthorizedServers) != 2 || len(cfg.Automation.AuthorizedServices) != 1 {
		t.Fatalf("authorized resources not applied: %+v", cfg.Automation)
	}
	if cfg.AI.APIBaseURL != "https://new.example.com/v1" || cfg.AI.Model != "new-model" || cfg.AI.MaxRequestsPerDay != 20 || !cfg.AI.Enabled {
		t.Fatalf("operator AI settings not applied: %+v", cfg.AI)
	}
	if cfg.AI.DailyDigest {
		t.Fatal("operator.notifications.daily_digest=false must disable the digest")
	}
	if !cfg.N8N.Enabled || cfg.N8N.BaseURL != "http://127.0.0.1:5678" {
		t.Fatalf("operator n8n connection not applied: %+v", cfg.N8N)
	}
	if cfg.Automation.MaxConcurrentOperations != 2 || cfg.Automation.MaxActionsPerWindow != 1 || cfg.Automation.OscillationWindowSeconds != 3600 {
		t.Fatalf("operator budgets not applied: %+v", cfg.Automation)
	}
	overrides := map[string]SettingOverride{}
	for _, o := range cfg.Overrides {
		overrides[o.OperatorKey] = o
	}
	for _, key := range []string{"operator.automation_mode", "operator.ai_supervisor.provider", "operator.n8n_connection.url"} {
		o, ok := overrides[key]
		if !ok || o.Value == "" || o.AdvancedKey == "" {
			t.Fatalf("override %s must be explained: %+v", key, cfg.Overrides)
		}
	}
	if o := overrides["operator.automation_mode"]; o.Previous != "approval" || o.AdvancedKey != "automation.mode" {
		t.Fatalf("override must record the advanced value it replaced: %+v", o)
	}
	view := cfg.OperatorSettings()
	if view.AI.Model != "new-model" || view.Budgets.MaxConcurrentRecoveries != 2 || view.Notifications.DailyDigest {
		t.Fatalf("operator view must report effective values: %+v", view)
	}

	// controlled_auto still cannot be selected without its authorizer.
	weak, err := Load(writeTempConfig(t, v180Config+"operator:\n  automation_mode: controlled_auto\n"))
	if err == nil || !strings.Contains(err.Error(), "controlled_auto_authorized_by") || weak != nil {
		t.Fatalf("operator surface must not weaken the controlled_auto prerequisite: %v", err)
	}
}

func TestUnknownSettingsAreReportedAndPreservedOnSave(t *testing.T) {
	path := writeTempConfig(t, `# clivpn configuration
mode: panel
storage:
  db_path: /tmp/one.db
ai:
  model: keep-me
  future_ai_option: true   # written by a newer release
future_section:
  nested:
    secret_like: "abc#def"
operator:
  performance_objective: speed
`)
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(cfg.UnknownKeys, ",")
	for _, k := range []string{"ai.future_ai_option", "future_section"} {
		if !strings.Contains(joined, k) {
			t.Fatalf("unknown key %q must be reported, got %v", k, cfg.UnknownKeys)
		}
	}
	if len(cfg.UnknownKeys) != 2 || len(cfg.LoadWarnings) != 2 {
		t.Fatalf("exactly the two unknown settings must be reported: %v %v", cfg.UnknownKeys, cfg.LoadWarnings)
	}

	// Rewrite the file with one changed and one cleared known setting.
	cfg.AI.Model = "changed"
	cfg.AI.APIBaseURL = "https://will-be-cleared.example.com"
	cfg.AI.APIBaseURL = ""
	if err := Save(path, cfg); err != nil {
		t.Fatal(err)
	}
	saved, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	text := string(saved)
	for _, want := range []string{"# clivpn configuration", "future_ai_option: true", "# written by a newer release", "future_section:", "nested:", `abc#def`, "model: changed", "performance_objective: speed"} {
		if !strings.Contains(text, want) {
			t.Fatalf("saved configuration lost %q:\n%s", want, text)
		}
	}
	if strings.Contains(text, "will-be-cleared") || strings.Contains(text, "model: keep-me") {
		t.Fatalf("cleared or replaced known settings must not linger:\n%s", text)
	}
	if _, err := os.Stat(path + ".tmp"); !os.IsNotExist(err) {
		t.Fatal("save must not leave a temporary file behind")
	}

	// The preserved file reloads with the same effective values and still reports the keys.
	reloaded, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if reloaded.AI.Model != "changed" || reloaded.Objective() != ObjectiveSpeed || len(reloaded.UnknownKeys) != 2 {
		t.Fatalf("reloaded configuration differs: model=%s objective=%s unknown=%v", reloaded.AI.Model, reloaded.Objective(), reloaded.UnknownKeys)
	}
}

func TestSaveWithoutExistingFileWritesPlainConfiguration(t *testing.T) {
	dir := t.TempDir()
	empty := filepath.Join(dir, "empty.yaml")
	if err := os.WriteFile(empty, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := Default()
	cfg.Storage.DBPath = "/tmp/x.db"
	if err := Save(empty, cfg); err != nil {
		t.Fatal(err)
	}
	reloaded, err := Load(empty)
	if err != nil || reloaded.Storage.DBPath != "/tmp/x.db" || reloaded.Mode != "panel" {
		t.Fatalf("empty existing file must be replaced: %+v err=%v", reloaded.Storage, err)
	}

	fresh := filepath.Join(dir, "fresh.yaml")
	if err := Save(fresh, cfg); err != nil {
		t.Fatal(err)
	}
	if reloaded, err := Load(fresh); err != nil || reloaded.Storage.DBPath != "/tmp/x.db" {
		t.Fatalf("saving a new file must produce a loadable configuration: %+v err=%v", reloaded.Storage, err)
	}
}

func TestRemediationAutoApplyIsForcedOffAndReported(t *testing.T) {
	cfg, err := Load(writeTempConfig(t, "mode: panel\nremediation:\n  auto_apply: true\n"))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Remediation.AutoApply {
		t.Fatal("automatic production inbound mutation must stay disabled")
	}
	if len(cfg.LoadWarnings) == 0 || !strings.Contains(strings.Join(cfg.LoadWarnings, "\n"), "auto_apply") {
		t.Fatalf("the forced safety clamp must be reported: %v", cfg.LoadWarnings)
	}
}

func TestN8NManagementValidation(t *testing.T) {
	cases := []struct {
		name    string
		n8nYAML string
		wantErr string
	}{
		{name: "docker loopback", n8nYAML: "  management: docker\n  base_url: http://127.0.0.1:5678\n"},
		{name: "docker public url", n8nYAML: "  management: docker\n  base_url: https://n8n.example.com\n", wantErr: "loopback"},
		{name: "api read-only", n8nYAML: "  management: api\n  base_url: https://n8n.example.com\n  server_version: 3.4.4\n  api_key_env: N8N_API_KEY\n"},
		{name: "api without version", n8nYAML: "  management: api\n  base_url: https://n8n.example.com\n  api_key_env: N8N_API_KEY\n", wantErr: "server_version"},
		{name: "api without key", n8nYAML: "  management: api\n  base_url: https://n8n.example.com\n  server_version: 3.4.4\n", wantErr: "api_key_env"},
		{name: "unknown mode", n8nYAML: "  management: remote-exec\n", wantErr: "management"},
		{name: "bad version", n8nYAML: "  server_version: three-four\n", wantErr: "server_version"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := Load(writeTempConfig(t, "mode: panel\nn8n:\n  enabled: true\n  allow_insecure_loopback: true\n"+tc.n8nYAML))
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("expected error containing %q, got %v", tc.wantErr, err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if cfg.N8N.Management == "" {
				t.Fatal("management must be normalized")
			}
		})
	}
}

func TestAIBudgetsClampToCeilings(t *testing.T) {
	cfg, err := Load(writeTempConfig(t, "mode: panel\nai:\n  max_requests_per_day: 99999\n  max_incident_reports_per_episode: 99\n"))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.AI.MaxRequestsPerDay != 500 || cfg.AI.MaxIncidentReportsPerEpisode != 10 {
		t.Fatalf("AI budgets must be clamped to their ceilings: %+v", cfg.AI)
	}
}

func TestOperatorRejectsInvalidValues(t *testing.T) {
	cases := map[string]string{
		"mode":      "operator:\n  automation_mode: auto\n",
		"objective": "operator:\n  performance_objective: turbo\n",
		"provider":  "operator:\n  ai_supervisor:\n    provider: ftp://ai.example.com\n",
	}
	for name, operator := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := Load(writeTempConfig(t, "mode: panel\n"+operator)); err == nil {
				t.Fatal("invalid operator value must be rejected, never guessed")
			}
		})
	}
}

func TestVersionComparison(t *testing.T) {
	if v, err := ParseVersion("3.4.4"); err != nil || !v.AtLeast(Version{Major: 3, Minor: 4, Patch: 4}) {
		t.Fatalf("3.4.4 must satisfy its own baseline: %+v err=%v", v, err)
	}
	old, _ := ParseVersion("1.123.103")
	if old.AtLeast(Version{Major: 3, Minor: 4, Patch: 4}) {
		t.Fatal("an unpatched 1.x release must not pass the reviewed baseline")
	}
	beta, _ := ParseVersion("3.5.0-beta.1")
	if beta.AtLeast(Version{Major: 3, Minor: 5}) {
		t.Fatal("a pre-release sorts below the release it precedes")
	}
	if _, err := ParseVersion("three-four"); err == nil {
		t.Fatal("non-semantic versions must be rejected")
	}
}

func TestControlledAutoAuthorizerValidation(t *testing.T) {
	invalid := []string{"", "   ", "none", "null", "NIL", "false", "true", "disabled", "unset", "unknown", "n/a", "todo", "TBD", "changeme", "auto", "system", "ai", "bot", "-", "admin\n1", strings.Repeat("a", 129)}
	for _, raw := range invalid {
		if _, err := ValidateControlledAutoAuthorizer(raw); err == nil {
			t.Fatalf("expected ValidateControlledAutoAuthorizer(%q) to fail", raw)
		}
		cfg := Default()
		cfg.Automation.Mode = "controlled_auto"
		cfg.Automation.ControlledAutoAuthorizedBy = raw
		if err := Validate(cfg); err == nil {
			t.Fatalf("expected config.Validate to fail for authorizer %q", raw)
		}
	}
	valid := []string{"admin:1", "ops@example.com", "sadra"}
	for _, raw := range valid {
		got, err := ValidateControlledAutoAuthorizer(" " + raw + " ")
		if err != nil || got != raw {
			t.Fatalf("expected valid authorizer %q, got %q err=%v", raw, got, err)
		}
		cfg := Default()
		cfg.Automation.Mode = "controlled_auto"
		cfg.Automation.ControlledAutoAuthorizedBy = raw
		if err := Validate(cfg); err != nil {
			t.Fatalf("expected config.Validate to pass for %q, got %v", raw, err)
		}
	}
}
