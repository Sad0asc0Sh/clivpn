package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	bundle "clivpn/deploy/n8n"
	"clivpn/internal/automation"
	"clivpn/internal/config"
	"clivpn/internal/storage"
)

func TestInitPreservesOperatorSelectedMode(t *testing.T) {
	t.Run("FlagModeOverridesPersistedConflictCleanly", func(t *testing.T) {
		dir := t.TempDir()
		cfgPath := filepath.Join(dir, "config.yaml")
		dbPath := filepath.Join(dir, "mode-flag.db")

		cfg := config.Default()
		cfg.Storage.DBPath = dbPath
		cfg.Automation.Enabled = true
		cfg.Automation.Mode = automation.ModeShadow
		cfg.Operator.AutomationMode = automation.ModeShadow
		if err := config.Save(cfgPath, cfg); err != nil {
			t.Fatal(err)
		}
		st, err := storage.Open(dbPath)
		if err != nil {
			t.Fatal(err)
		}
		if err := st.SetSetting(automation.SettingAutomationMode, automation.ModeShadow); err != nil {
			_ = st.Close()
			t.Fatal(err)
		}
		_ = st.Close()

		var out bytes.Buffer
		if err := runGuidedInitCLI(&out, nil, []string{
			"--config", cfgPath,
			"--mode", "approval",
			"--non-interactive",
			"--skip-sync",
			"--skip-reload",
			"--json",
		}); err != nil {
			t.Fatalf("init --mode approval failed: %v\n%s", err, out.String())
		}

		reloaded, err := config.Load(cfgPath)
		if err != nil {
			t.Fatal(err)
		}
		if reloaded.Automation.Mode != automation.ModeApproval || reloaded.Operator.AutomationMode != automation.ModeApproval {
			t.Fatalf("expected YAML modes preserved as approval, got automation=%q operator=%q", reloaded.Automation.Mode, reloaded.Operator.AutomationMode)
		}
		st2, err := storage.Open(dbPath)
		if err != nil {
			t.Fatal(err)
		}
		defer st2.Close()
		dbMode, err := st2.Setting(automation.SettingAutomationMode)
		if err != nil || dbMode != automation.ModeApproval {
			t.Fatalf("expected SQLite automation_mode=approval, got %q (err=%v)", dbMode, err)
		}
	})

	t.Run("InteractiveModeOverridesPersistedMode", func(t *testing.T) {
		dir := t.TempDir()
		cfgPath := filepath.Join(dir, "config.yaml")
		dbPath := filepath.Join(dir, "mode-interactive.db")

		cfg := config.Default()
		cfg.Storage.DBPath = dbPath
		cfg.Automation.Enabled = true
		cfg.Automation.Mode = automation.ModeApproval
		cfg.Operator.AutomationMode = automation.ModeApproval
		if err := config.Save(cfgPath, cfg); err != nil {
			t.Fatal(err)
		}
		st, err := storage.Open(dbPath)
		if err != nil {
			t.Fatal(err)
		}
		_ = st.SetSetting(automation.SettingAutomationMode, automation.ModeApproval)
		_ = st.Close()

		// Prompts: 3x-ui URL, objective, mode=monitor, telegram IDs, CF zones, AI URL, deploy n8n.
		stdin := strings.NewReader("\n\nmonitor\n\n\n\nn\n")
		var out bytes.Buffer
		if err := runGuidedInitCLI(&out, stdin, []string{
			"--config", cfgPath,
			"--skip-sync",
			"--skip-reload",
		}); err != nil {
			t.Fatalf("interactive init failed: %v\n%s", err, out.String())
		}

		reloaded, err := config.Load(cfgPath)
		if err != nil {
			t.Fatal(err)
		}
		if reloaded.Automation.Mode != automation.ModeMonitor || reloaded.Operator.AutomationMode != automation.ModeMonitor {
			t.Fatalf("expected interactive mode=monitor preserved in YAML, got automation=%q operator=%q", reloaded.Automation.Mode, reloaded.Operator.AutomationMode)
		}
		st2, err := storage.Open(dbPath)
		if err != nil {
			t.Fatal(err)
		}
		defer st2.Close()
		if dbMode, _ := st2.Setting(automation.SettingAutomationMode); dbMode != automation.ModeMonitor {
			t.Fatalf("expected SQLite automation_mode=monitor, got %q", dbMode)
		}
	})

	t.Run("UnauthorizedControlledAutoRejectedWithoutMutation", func(t *testing.T) {
		dir := t.TempDir()
		cfgPath := filepath.Join(dir, "config.yaml")
		cfg := config.Default()
		cfg.Storage.DBPath = filepath.Join(dir, "unauth.db")
		cfg.Automation.Mode = automation.ModeApproval
		cfg.Operator.AutomationMode = automation.ModeApproval
		_ = config.Save(cfgPath, cfg)

		var out bytes.Buffer
		err := runGuidedInitCLI(&out, nil, []string{
			"--config", cfgPath,
			"--mode", "controlled_auto",
			"--non-interactive",
			"--skip-sync",
			"--skip-reload",
		})
		if err == nil {
			t.Fatal("expected unauthorized --mode controlled_auto to fail explicitly")
		}
		after, _ := config.Load(cfgPath)
		if after.Automation.Mode != automation.ModeApproval {
			t.Fatalf("mode must remain untouched after rejection, got %q", after.Automation.Mode)
		}
	})
}

func TestN8NValidateAndInstallTemplatesCLI(t *testing.T) {
	installDir := filepath.Join(t.TempDir(), "etc-n8n")
	var out bytes.Buffer
	if err := runN8NCLI(&out, []string{"install-templates", "--dir", installDir, "--json"}); err != nil {
		t.Fatalf("n8n install-templates failed: %v\n%s", err, out.String())
	}
	var instDoc struct {
		OK     bool   `json:"ok"`
		Error  string `json:"error"`
		Result struct {
			Written []string `json:"written"`
		} `json:"result"`
	}
	if err := json.Unmarshal(out.Bytes(), &instDoc); err != nil {
		t.Fatalf("decode install-templates JSON: %v\n%s", err, out.String())
	}
	if !instDoc.OK || len(instDoc.Result.Written) != len(bundle.TemplateFiles())+1 {
		t.Fatalf("unexpected install-templates result: %+v", instDoc)
	}
	for _, fn := range bundle.TemplateFiles() {
		if _, err := os.Stat(filepath.Join(installDir, fn)); err != nil {
			t.Fatalf("missing installed template %s: %v", fn, err)
		}
	}

	out.Reset()
	if err := runN8NCLI(&out, []string{"validate", "--dir", installDir, "--json"}); err != nil {
		t.Fatalf("validate installed dir failed: %v\n%s", err, out.String())
	}

	// Default validate without --dir outside repo root must fall back cleanly to embedded bundle.
	t.Chdir(t.TempDir())
	out.Reset()
	if err := runN8NCLI(&out, []string{"validate", "--json"}); err != nil {
		t.Fatalf("validate without --dir outside repo failed: %v\n%s", err, out.String())
	}
	if !strings.Contains(out.String(), `"valid": true`) {
		t.Fatalf("expected valid:true from embedded fallback, got %s", out.String())
	}

	// Explicit missing --dir must still fail.
	out.Reset()
	if err := runN8NCLI(&out, []string{"validate", "--dir", filepath.Join(t.TempDir(), "does-not-exist"), "--json"}); err == nil {
		t.Fatal("expected explicit missing --dir to fail validate")
	}
}

func TestInitDeployFailureTruthfulAndLiveProgress(t *testing.T) {
	t.Run("FailedN8NDeployReportsFailNonZeroAndKeepsJSONClean", func(t *testing.T) {
		t.Setenv("PATH", t.TempDir()) // ensure docker executable is absent
		dir := t.TempDir()
		cfgPath := filepath.Join(dir, "config.yaml")
		dbPath := filepath.Join(dir, "fail.db")
		cfg := config.Default()
		cfg.Storage.DBPath = dbPath
		_ = config.Save(cfgPath, cfg)

		var out bytes.Buffer
		err := runGuidedInitCLI(&out, nil, []string{
			"--config", cfgPath,
			"--deploy-n8n",
			"--non-interactive",
			"--skip-sync",
			"--skip-reload",
			"--json",
		})
		if err == nil {
			t.Fatalf("expected failed --deploy-n8n init to return non-nil error\n%s", out.String())
		}

		var doc struct {
			OK           bool `json:"ok"`
			StepFailures int  `json:"step_failures"`
			Steps        []struct {
				ID     string `json:"id"`
				Status string `json:"status"`
			} `json:"steps"`
		}
		if jerr := json.Unmarshal(out.Bytes(), &doc); jerr != nil {
			t.Fatalf("--json stdout must remain strict JSON without live progress text: %v\n%s", jerr, out.String())
		}
		if doc.OK || doc.StepFailures == 0 {
			t.Fatalf("expected ok=false and step_failures>0, got %+v", doc)
		}
		step7Status := ""
		for _, s := range doc.Steps {
			if s.ID == "detect_or_deploy_n8n" {
				step7Status = s.Status
			}
		}
		if step7Status != "fail" {
			t.Fatalf("expected step 7 detect_or_deploy_n8n status=fail, got %q", step7Status)
		}

		reloaded, lerr := config.Load(cfgPath)
		if lerr != nil {
			t.Fatal(lerr)
		}
		if reloaded.N8N.Enabled {
			t.Fatal("failed deploy must not set n8n.enabled=true in config")
		}

		st, serr := storage.Open(dbPath)
		if serr != nil {
			t.Fatal(serr)
		}
		defer st.Close()
		rawCP, _ := st.Setting(settingInitLastState)
		var cp initCheckpoint
		if uerr := json.Unmarshal([]byte(rawCP), &cp); uerr != nil || cp.Completed {
			t.Fatalf("expected init_last_state.completed=false on failed deploy, got %q (err=%v)", rawCP, uerr)
		}
	})

	t.Run("LiveProgressPrintedInHumanMode", func(t *testing.T) {
		dir := t.TempDir()
		cfgPath := filepath.Join(dir, "config.yaml")
		var out bytes.Buffer
		if err := runGuidedInitCLI(&out, nil, []string{
			"--config", cfgPath,
			"--non-interactive",
			"--skip-sync",
			"--skip-reload",
		}); err != nil {
			t.Fatalf("init non-json failed: %v\n%s", err, out.String())
		}
		text := out.String()
		for _, want := range []string{"[ 1/13]", "[13/13]", "Initialization Result:"} {
			if !strings.Contains(text, want) {
				t.Fatalf("expected live progress marker %q in output:\n%s", want, text)
			}
		}
	})
}
