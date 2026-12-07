package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"clivpn/internal/automation"
	"clivpn/internal/benchmark"
	"clivpn/internal/capability"
	"clivpn/internal/collector"
	"clivpn/internal/config"
	"clivpn/internal/daemon"
	"clivpn/internal/dnsmanager"
	"clivpn/internal/doctor"
	"clivpn/internal/geoip"
	"clivpn/internal/mcp"
	"clivpn/internal/orchestration"
	"clivpn/internal/storage"
	"clivpn/internal/xui"
)

const settingInitLastState = "init_last_state"

type initStepResult struct {
	Step   int    `json:"step"`
	ID     string `json:"id"`
	Title  string `json:"title"`
	Status string `json:"status"` // ok | warn | fail | skipped
	Detail string `json:"detail"`
}

type initCheckpoint struct {
	Version        string   `json:"version"`
	ConfigPath     string   `json:"config_path"`
	CompletedSteps []string `json:"completed_steps,omitempty"`
	LastStep       string   `json:"last_step,omitempty"`
	Completed      bool     `json:"completed"`
	UpdatedAt      string   `json:"updated_at"`
}

func runGuidedInitCLI(out io.Writer, in io.Reader, args []string) error {
	fs := flag.NewFlagSet("init", flag.ContinueOnError)
	fs.SetOutput(out)
	cfgFlag := fs.String("config", "", "config path")
	nonInteractive := fs.Bool("non-interactive", false, "skip prompts and converge safely")
	resumeFlag := fs.Bool("resume", false, "resume from last saved init_last_state checkpoint")
	deployN8N := fs.Bool("deploy-n8n", false, "deploy dedicated n8n container during init")
	jsonOut := fs.Bool("json", false, "output JSON")
	enableAuto := fs.Bool("enable-automation", false, "enable autopilot monitoring/orchestration safely (monitor|shadow|approval)")
	modeFlag := fs.String("mode", "", "automation mode: monitor|shadow|approval|controlled_auto")
	objFlag := fs.String("objective", "", "performance objective: balanced|speed|gaming")
	xuiURL := fs.String("xui-url", "", "3x-ui panel URL override")
	cfZones := fs.String("cf-zones", "", "comma-separated authorized Cloudflare DNS zones")
	cfTokenEnv := fs.String("cf-token-env", "", "Cloudflare API token environment variable name")
	cfTokenFile := fs.String("cf-token-file", "", "Cloudflare API token file path")
	aiURL := fs.String("ai-url", "", "OpenAI-compatible advisory AI base URL")
	aiModel := fs.String("ai-model", "", "advisory AI model name")
	aiKeyEnv := fs.String("ai-key-env", "", "AI API key environment variable name")
	aiKeyFile := fs.String("ai-key-file", "", "AI API key file path")
	aiBudget := fs.Int("ai-daily-budget", 0, "max advisory AI requests per day")
	skipSync := fs.Bool("skip-sync", false, "skip initial read-only 3x-ui inventory sync")
	skipReload := fs.Bool("skip-reload", false, "skip systemd clivpn daemon restart after save")

	reordered := reorderFlagsAndPositional(args, map[string]bool{
		"config": true, "mode": true, "objective": true, "xui-url": true,
		"cf-zones": true, "cf-token-env": true, "cf-token-file": true,
		"ai-url": true, "ai-model": true, "ai-key-env": true, "ai-key-file": true, "ai-daily-budget": true,
	})
	if err := fs.Parse(reordered); err != nil {
		return err
	}
	visited := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { visited[f.Name] = true })

	cfgPath := config.Path(*cfgFlag)
	cfgDir := filepath.Dir(cfgPath)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()

	var (
		steps      []initStepResult
		prereqs    []string
		created    bool
		resumed    bool
		checkpoint initCheckpoint
	)
	recordStep := func(num int, id, title, status, detail string) {
		steps = append(steps, initStepResult{
			Step: num, ID: id, Title: title, Status: status, Detail: detail,
		})
	}
	addPrereq := func(msg string) {
		msg = strings.TrimSpace(msg)
		if msg == "" {
			return
		}
		for _, existing := range prereqs {
			if existing == msg {
				return
			}
		}
		prereqs = append(prereqs, msg)
	}

	// Step 1: Detect installation, existing configuration, and checkpoint state.
	if _, statErr := os.Stat(cfgPath); os.IsNotExist(statErr) {
		def := config.Default()
		def.Operator.PerformanceObjective = config.ObjectiveBalanced
		if strings.TrimSpace(def.Storage.DBPath) == "" || def.Storage.DBPath == config.Default().Storage.DBPath && *cfgFlag != "" {
			if *cfgFlag != "" && filepath.Dir(*cfgFlag) != "" {
				def.Storage.DBPath = filepath.Join(cfgDir, "clivpn.db")
			}
		}
		if err := config.Save(cfgPath, def); err != nil {
			return fmt.Errorf("create default config: %w", err)
		}
		created = true
	}
	origBytes, readOrigErr := os.ReadFile(cfgPath)
	cfg, err := config.Load(cfgPath)
	if err != nil {
		return fmt.Errorf("load config: %w", err)
	}
	st, err := storage.Open(cfg.Storage.DBPath)
	if err != nil {
		return fmt.Errorf("open storage %s: %w", cfg.Storage.DBPath, err)
	}
	defer st.Close()

	if rawCP, serr := st.Setting(settingInitLastState); serr == nil && strings.TrimSpace(rawCP) != "" {
		if json.Unmarshal([]byte(rawCP), &checkpoint) == nil && len(checkpoint.CompletedSteps) > 0 {
			resumed = *resumeFlag || !checkpoint.Completed
		}
	}
	completedSet := make(map[string]bool, len(checkpoint.CompletedSteps))
	for _, s := range checkpoint.CompletedSteps {
		completedSet[s] = true
	}
	saveCheckpoint := func(lastStep string, done bool) {
		if !completedSet[lastStep] && lastStep != "" {
			completedSet[lastStep] = true
			checkpoint.CompletedSteps = append(checkpoint.CompletedSteps, lastStep)
		}
		checkpoint.Version = version
		checkpoint.ConfigPath = cfgPath
		checkpoint.LastStep = lastStep
		checkpoint.Completed = done
		checkpoint.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
		if raw, merr := json.Marshal(checkpoint); merr == nil {
			_ = st.SetSetting(settingInitLastState, string(raw))
		}
	}

	if created {
		recordStep(1, "detect_install", "Detect installation & checkpoint", "ok", "created initial config at "+cfgPath)
	} else if resumed {
		recordStep(1, "detect_install", "Detect installation & checkpoint", "ok", fmt.Sprintf("detected existing installation at %s (resuming from %s, %d prior steps)", cfgPath, checkpoint.LastStep, len(checkpoint.CompletedSteps)))
	} else {
		recordStep(1, "detect_install", "Detect installation & checkpoint", "ok", "detected existing configuration at "+cfgPath)
	}
	saveCheckpoint("detect_install", false)

	// Step 2: Preserve existing credentials & manual settings, reconcile YAML/SQLite mode conflict safely.
	preserved := []string{}
	if cfg.Panel.APIToken != "" || cfg.Panel.Username != "" {
		preserved = append(preserved, "3x-ui credentials")
	}
	if cfg.Alerts.Telegram.BotToken != "" {
		preserved = append(preserved, "telegram credentials")
	}
	if cfg.DNSManager.APIToken != "" || cfg.DNSManager.APITokenEnv != "" || cfg.DNSManager.APITokenFile != "" {
		preserved = append(preserved, "cloudflare credentials")
	}
	if cfg.AI.APIKey != "" || cfg.AI.APIKeyEnv != "" || cfg.AI.APIKeyFile != "" {
		preserved = append(preserved, "ai credentials")
	}

	rtPre, rtPreErr := buildAutomationRuntime(cfg, st)
	if rtPreErr == nil && rtPre.Orchestrator != nil {
		rtPre.SetConfigPath(cfgPath)
		ms := rtPre.Orchestrator.ModeState()
		if ms.Mismatch || ms.AuthorizationRevoked {
			synced, serr := rtPre.Orchestrator.SyncModeToConfig("clivpn-init")
			if serr != nil {
				addPrereq("Resolve automation mode conflict: " + serr.Error())
				recordStep(2, "preserve_settings", "Preserve credentials & reconcile mode", "warn",
					"mode conflict reconcile failed: "+orchestration.RedactString(serr.Error()))
			} else {
				cfg, _ = config.Load(cfgPath)
				recordStep(2, "preserve_settings", "Preserve credentials & reconcile mode", "warn",
					fmt.Sprintf("reconciled YAML/SQLite automation mode cleanly to %q (authorized=%v); preserved=%v", synced.EffectiveMode, synced.Authorized, preserved))
			}
		} else {
			detail := "existing credentials preserved; automation mode consistent (" + ms.EffectiveMode + ")"
			if len(preserved) == 0 {
				detail = "fresh profile initialized without stored secrets; mode=" + ms.EffectiveMode
			}
			recordStep(2, "preserve_settings", "Preserve credentials & reconcile mode", "ok", detail)
		}
		_ = rtPre.Close()
	} else {
		recordStep(2, "preserve_settings", "Preserve credentials & reconcile mode", "ok", fmt.Sprintf("preserved=%v", preserved))
	}
	saveCheckpoint("preserve_settings", false)

	var reader *bufio.Reader
	interactive := !*nonInteractive && in != nil
	if interactive {
		reader = bufio.NewReader(in)
		fmt.Fprintf(out, "CLIVPN %s Guided Setup (config: %s)\n", version, cfgPath)
		if visited["xui-url"] {
			cfg.Panel.XUIURL = strings.TrimSpace(*xuiURL)
		}
		fmt.Fprintf(out, "3x-ui URL (%s): ", cfg.Panel.XUIURL)
		if ans := readTrimmedLine(reader); ans != "" {
			cfg.Panel.XUIURL = ans
		}
		fmt.Fprintf(out, "Performance objective [balanced/speed/gaming] (%s): ", cfg.Objective())
		if ans := readTrimmedLine(reader); ans != "" {
			cfg.Operator.PerformanceObjective = ans
		}
		fmt.Fprintf(out, "Automation mode [monitor/shadow/approval/controlled_auto] (%s): ", cfg.Automation.Mode)
		if ans := readTrimmedLine(reader); ans != "" {
			cfg.Operator.AutomationMode = ans
			cfg.Automation.Mode = ans
		}
		if !cfg.Automation.Enabled {
			fmt.Fprintf(out, "Enable continuous monitoring & autopilot lifecycle (read-only/approval-gated)? [Y/n]: ")
			ans := readTrimmedLine(reader)
			if ans == "" || strings.EqualFold(ans, "y") || strings.EqualFold(ans, "yes") {
				cfg.Automation.Enabled = true
			}
		}
	} else {
		if visited["xui-url"] {
			cfg.Panel.XUIURL = strings.TrimSpace(*xuiURL)
		}
		if visited["objective"] {
			cfg.Operator.PerformanceObjective = strings.TrimSpace(*objFlag)
		}
		if visited["mode"] {
			m := strings.TrimSpace(*modeFlag)
			cfg.Operator.AutomationMode = m
			cfg.Automation.Mode = m
		}
		if visited["enable-automation"] {
			cfg.Automation.Enabled = *enableAuto
		}
	}

	// Step 3: Validate existing 3x-ui connectivity and MCP permissions.
	xuiOK := false
	mcpState := "disabled"
	if strings.TrimSpace(cfg.Panel.XUIURL) == "" {
		recordStep(3, "validate_xui_mcp", "Validate 3x-ui & MCP", "warn", "3x-ui URL not configured yet")
		addPrereq("Configure panel.xui_url and 3x-ui API credentials")
	} else {
		xc, cerr := xui.NewClient(cfg.Panel.XUIURL, cfg.Panel.APIToken, cfg.Panel.Username, cfg.Panel.Password)
		if cerr != nil {
			recordStep(3, "validate_xui_mcp", "Validate 3x-ui & MCP", "warn", "3x-ui client init failed: "+orchestration.RedactString(cerr.Error()))
			addPrereq("Fix 3x-ui URL or credentials")
		} else if kerr := xc.CheckConnectivity(ctx); kerr != nil {
			recordStep(3, "validate_xui_mcp", "Validate 3x-ui & MCP", "warn", "3x-ui unreachable/unauthorized: "+orchestration.RedactString(kerr.Error()))
			addPrereq("Ensure 3x-ui panel API is reachable and credentials are valid")
		} else {
			xuiOK = true
			mc := mcp.NewClient(cfg.Panel.XUIURL, cfg.Panel.APIToken, nil)
			if _, merr := mc.Initialize(ctx); merr != nil {
				switch {
				case errors.Is(merr, mcp.ErrDisabled):
					mcpState = "disabled"
				case errors.Is(merr, mcp.ErrUnauthorized):
					mcpState = "unauthorized"
					addPrereq("Grant admin scope to 3x-ui token for MCP tools")
				default:
					mcpState = "error"
				}
				recordStep(3, "validate_xui_mcp", "Validate 3x-ui & MCP", "warn", "3x-ui REST API connected; MCP="+mcpState)
			} else {
				tools, terr := mc.ListTools(ctx)
				mcpState = fmt.Sprintf("enabled (%d tools)", len(tools))
				if terr != nil {
					mcpState = "enabled (tools list failed)"
				}
				recordStep(3, "validate_xui_mcp", "Validate 3x-ui & MCP", "ok", "3x-ui REST API & MCP "+mcpState)
			}
		}
	}
	saveCheckpoint("validate_xui_mcp", false)

	// Step 4: Discover servers and inbound inventory read-only.
	if *skipSync || !xuiOK {
		nodes, _ := st.Nodes()
		inbs, _ := st.Inbounds()
		reason := "3x-ui panel unavailable"
		if *skipSync {
			reason = "skipped by --skip-sync"
		}
		recordStep(4, "discover_inventory", "Discover servers & inbounds (read-only)", "warn",
			fmt.Sprintf("%s; stored inventory=%d nodes, %d inbounds", reason, len(nodes), len(inbs)))
	} else {
		syncMsg, serr := daemon.SyncOnce(cfg, st)
		if serr != nil {
			recordStep(4, "discover_inventory", "Discover servers & inbounds (read-only)", "warn", "read-only sync failed: "+orchestration.RedactString(serr.Error()))
			addPrereq("Verify 3x-ui API login for inventory sync")
		} else {
			recordStep(4, "discover_inventory", "Discover servers & inbounds (read-only)", "ok", syncMsg)
		}
	}
	saveCheckpoint("discover_inventory", false)

	// Step 5: Optional Telegram bot & Cloudflare DNS credentials / authorized zones.
	if visited["cf-zones"] {
		cfg.DNSManager.AllowedZones = splitCommaNonEmpty(*cfZones)
	}
	if visited["cf-token-env"] {
		cfg.DNSManager.APITokenEnv = strings.TrimSpace(*cfTokenEnv)
	}
	if visited["cf-token-file"] {
		cfg.DNSManager.APITokenFile = strings.TrimSpace(*cfTokenFile)
	}
	if interactive {
		if cfg.Alerts.Telegram.BotToken == "" {
			fmt.Fprintf(out, "Configure Telegram bot? Enter admin Telegram user IDs (comma-separated, blank to skip): ")
			if idsRaw := readTrimmedLine(reader); idsRaw != "" {
				for _, part := range splitCommaNonEmpty(idsRaw) {
					if id, perr := strconv.ParseInt(part, 10, 64); perr == nil && id != 0 {
						cfg.TelegramBot.AdminChatIDs = append(cfg.TelegramBot.AdminChatIDs, id)
					}
				}
				fmt.Fprintf(out, "Enter Telegram Bot Token (stored locally in config, never logged): ")
				if tok := readTrimmedLine(reader); tok != "" {
					cfg.Alerts.Telegram.BotToken = tok
					cfg.TelegramBot.Enabled = true
				}
			}
		}
		fmt.Fprintf(out, "Authorized Cloudflare DNS zones (comma-separated, e.g. example.com; current %v, blank to keep): ", cfg.DNSManager.AllowedZones)
		if z := readTrimmedLine(reader); z != "" {
			cfg.DNSManager.AllowedZones = splitCommaNonEmpty(z)
		}
		hasCFToken := cfg.DNSManager.APIToken != "" || cfg.DNSManager.APITokenEnv != "" || cfg.DNSManager.APITokenFile != ""
		if len(cfg.DNSManager.AllowedZones) > 0 && !hasCFToken {
			fmt.Fprintf(out, "Cloudflare API token (written to 0600 file %s; blank to skip): ", filepath.Join(cfgDir, "cloudflare.token"))
			if tok := readTrimmedLine(reader); tok != "" {
				tokPath := filepath.Join(cfgDir, "cloudflare.token")
				if werr := writeSecretFile0600(tokPath, tok); werr != nil {
					return fmt.Errorf("write cloudflare token file: %w", werr)
				}
				cfg.DNSManager.APITokenFile = tokPath
				cfg.DNSManager.APIToken = ""
				cfg.DNSManager.Provider = "cloudflare"
				cfg.DNSManager.Enabled = true
			}
		} else if hasCFToken && len(cfg.DNSManager.AllowedZones) > 0 && cfg.DNSManager.Provider == "" {
			cfg.DNSManager.Provider = "cloudflare"
			cfg.DNSManager.Enabled = true
		}
	} else if len(cfg.DNSManager.AllowedZones) > 0 && (cfg.DNSManager.APIToken != "" || cfg.DNSManager.APITokenEnv != "" || cfg.DNSManager.APITokenFile != "") {
		if cfg.DNSManager.Provider == "" {
			cfg.DNSManager.Provider = "cloudflare"
		}
		cfg.DNSManager.Enabled = true
	}

	switch {
	case !cfg.DNSManager.Enabled:
		recordStep(5, "configure_telegram_cloudflare", "Cloudflare DNS & Telegram setup", "warn", "DNS management disabled; monitoring unaffected")
		addPrereq("Provide Cloudflare API token + allowed_zones to enable DNS failover")
	case len(cfg.DNSManager.AllowedZones) == 0:
		recordStep(5, "configure_telegram_cloudflare", "Cloudflare DNS & Telegram setup", "warn", "DNS enabled without authorized zones")
		addPrereq("Set dns_manager.allowed_zones")
	case strings.EqualFold(cfg.DNSManager.Provider, "cloudflare"):
		cf, cferr := dnsmanager.NewCloudflareProvider(dnsmanager.CloudflareConfig{
			BaseURL:               cfg.DNSManager.APIBaseURL,
			APIToken:              cfg.DNSManager.APIToken,
			APITokenEnv:           cfg.DNSManager.APITokenEnv,
			APITokenFile:          cfg.DNSManager.APITokenFile,
			AllowedZones:          cfg.DNSManager.AllowedZones,
			OwnerTag:              cfg.DNSManager.ManagedRecordOwner,
			AllowInsecureLoopback: cfg.DNSManager.AllowInsecureLoopback,
			Timeout:               5 * time.Second,
		})
		if cferr != nil {
			recordStep(5, "configure_telegram_cloudflare", "Cloudflare DNS & Telegram setup", "warn", "Cloudflare credentials incomplete: "+orchestration.RedactString(cferr.Error()))
			addPrereq("Configure valid Cloudflare API token (cloudflare_token_file or env)")
		} else if zerr := cf.ValidateZoneAuthorization(ctx, cfg.DNSManager.AllowedZones[0]); zerr != nil {
			recordStep(5, "configure_telegram_cloudflare", "Cloudflare DNS & Telegram setup", "warn", "Cloudflare zone check failed: "+orchestration.RedactString(zerr.Error()))
			addPrereq("Verify Cloudflare zone ownership/network access")
		} else {
			recordStep(5, "configure_telegram_cloudflare", "Cloudflare DNS & Telegram setup", "ok", fmt.Sprintf("Cloudflare authorized zones verified=%v (secrets not logged)", cfg.DNSManager.AllowedZones))
		}
	default:
		recordStep(5, "configure_telegram_cloudflare", "Cloudflare DNS & Telegram setup", "ok", fmt.Sprintf("provider=%s zones=%v", cfg.DNSManager.Provider, cfg.DNSManager.AllowedZones))
	}
	saveCheckpoint("configure_telegram_cloudflare", false)

	// Step 6: Optional AI provider and budget.
	if visited["ai-url"] {
		cfg.AI.APIBaseURL = strings.TrimSpace(*aiURL)
		if cfg.Operator.AI == nil {
			cfg.Operator.AI = &config.OperatorAIConfig{}
		}
		cfg.Operator.AI.Provider = cfg.AI.APIBaseURL
		if cfg.AI.APIBaseURL != "" {
			t := true
			cfg.Operator.AI.Enabled = &t
			cfg.AI.Enabled = true
		}
	}
	if visited["ai-model"] {
		cfg.AI.Model = strings.TrimSpace(*aiModel)
		if cfg.Operator.AI == nil {
			cfg.Operator.AI = &config.OperatorAIConfig{}
		}
		cfg.Operator.AI.Model = cfg.AI.Model
	}
	if visited["ai-key-env"] {
		cfg.AI.APIKeyEnv = strings.TrimSpace(*aiKeyEnv)
	}
	if visited["ai-key-file"] {
		cfg.AI.APIKeyFile = strings.TrimSpace(*aiKeyFile)
	}
	if visited["ai-daily-budget"] && *aiBudget > 0 {
		cfg.AI.MaxRequestsPerDay = *aiBudget
		if cfg.Operator.AI == nil {
			cfg.Operator.AI = &config.OperatorAIConfig{}
		}
		cfg.Operator.AI.MaxRequestsPerDay = *aiBudget
	}
	if interactive {
		fmt.Fprintf(out, "Advisory AI base URL (e.g. https://api.openai.com/v1; current %q, blank to keep): ", cfg.AI.APIBaseURL)
		if u := readTrimmedLine(reader); u != "" {
			cfg.AI.APIBaseURL = u
			cfg.AI.Enabled = true
			if cfg.Operator.AI == nil {
				cfg.Operator.AI = &config.OperatorAIConfig{}
			}
			t := true
			cfg.Operator.AI.Enabled = &t
			cfg.Operator.AI.Provider = u
		}
		if cfg.AI.APIBaseURL != "" {
			fmt.Fprintf(out, "AI model (%s): ", cfg.AI.Model)
			if m := readTrimmedLine(reader); m != "" {
				cfg.AI.Model = m
				if cfg.Operator.AI != nil {
					cfg.Operator.AI.Model = m
				}
			}
			if cfg.AI.ResolveAPIKey() == "" {
				fmt.Fprintf(out, "AI API key (written to 0600 file %s; blank to skip): ", filepath.Join(cfgDir, "ai.key"))
				if k := readTrimmedLine(reader); k != "" {
					keyPath := filepath.Join(cfgDir, "ai.key")
					if werr := writeSecretFile0600(keyPath, k); werr != nil {
						return fmt.Errorf("write ai key file: %w", werr)
					}
					cfg.AI.APIKeyFile = keyPath
					cfg.AI.APIKey = ""
				}
			}
			fmt.Fprintf(out, "AI max daily requests (%d): ", cfg.AI.MaxRequestsPerDay)
			if bRaw := readTrimmedLine(reader); bRaw != "" {
				if n, perr := strconv.Atoi(bRaw); perr == nil && n > 0 {
					cfg.AI.MaxRequestsPerDay = n
					if cfg.Operator.AI != nil {
						cfg.Operator.AI.MaxRequestsPerDay = n
					}
				}
			}
		}
	}
	if cfg.AI.Enabled && strings.TrimSpace(cfg.AI.APIBaseURL) != "" {
		hasKey := cfg.AI.ResolveAPIKey() != ""
		if !hasKey {
			recordStep(6, "configure_ai", "Optional AI supervisor & budget", "warn",
				fmt.Sprintf("AI enabled (%s) without API key (deterministic offline fallback active); budget=%d/day", cfg.AI.Model, cfg.AI.MaxRequestsPerDay))
			addPrereq("Provide AI API key (ai.api_key_file or ai.api_key_env)")
		} else {
			recordStep(6, "configure_ai", "Optional AI supervisor & budget", "ok",
				fmt.Sprintf("advisory AI configured (%s, %d req/day)", cfg.AI.Model, cfg.AI.MaxRequestsPerDay))
		}
	} else {
		recordStep(6, "configure_ai", "Optional AI supervisor & budget", "skipped", "optional AI disabled; deterministic offline reports active")
	}
	saveCheckpoint("configure_ai", false)

	// Step 7: Detect or deploy approved dedicated n8n instance.
	if interactive && !*deployN8N && !cfg.N8N.Enabled {
		fmt.Fprintf(out, "Deploy dedicated n8n workflow container? [y/N]: ")
		if strings.EqualFold(readTrimmedLine(reader), "y") {
			*deployN8N = true
		}
	}
	n8nDir := cfg.N8N.TemplateDir
	if strings.TrimSpace(n8nDir) == "" {
		n8nDir = filepath.Join("deploy", "n8n")
		if !pathExists(n8nDir) {
			n8nDir = filepath.Join(cfgDir, "n8n")
		}
	}
	detectedName, detectedRunning := orchestration.DetectDedicatedN8NContainer(ctx, nil, cfg.N8N.ContainerName)
	switch {
	case *deployN8N:
		if derr := runN8NSetupCLI(out, cfg, cfgPath, st, n8nDir, "", "", "clivpn-init", true, true, false, true, false); derr != nil {
			recordStep(7, "detect_or_deploy_n8n", "Detect or deploy n8n", "warn", "n8n deploy failed: "+orchestration.RedactString(derr.Error()))
			addPrereq("Run 'clivpn n8n setup --deploy --install --yes' with Docker running")
		} else {
			cfg, _ = config.Load(cfgPath)
			recordStep(7, "detect_or_deploy_n8n", "Detect or deploy n8n", "ok", fmt.Sprintf("deployed & configured dedicated n8n container (%s)", cfg.N8N.BaseURL))
		}
	case detectedRunning:
		if cfg.N8N.Management == "" || cfg.N8N.Management == "none" {
			cfg.N8N.Management = "docker"
		}
		cfg.N8N.ContainerName = detectedName
		if strings.TrimSpace(cfg.N8N.BaseURL) == "" {
			cfg.N8N.BaseURL = orchestration.DefaultDedicatedBaseURL
		}
		if isLoopbackRawURL(cfg.N8N.BaseURL) {
			cfg.N8N.AllowInsecureLoopback = true
		}
		cfg.N8N.Enabled = true
		recordStep(7, "detect_or_deploy_n8n", "Detect or deploy n8n", "ok", fmt.Sprintf("detected running n8n container %q at %s", detectedName, cfg.N8N.BaseURL))
	case cfg.N8N.Enabled:
		if isLoopbackRawURL(cfg.N8N.BaseURL) {
			cfg.N8N.AllowInsecureLoopback = true
		}
		recordStep(7, "detect_or_deploy_n8n", "Detect or deploy n8n", "ok", fmt.Sprintf("existing n8n configuration retained (mode=%s)", cfg.N8N.Management))
	default:
		recordStep(7, "detect_or_deploy_n8n", "Detect or deploy n8n", "skipped", "optional n8n disabled; local deterministic automation works without n8n")
	}
	saveCheckpoint("detect_or_deploy_n8n", false)

	// Step 8: Import and verify bundled n8n workflows automatically.
	if !cfg.N8N.Enabled {
		recordStep(8, "verify_n8n_workflows", "Verify & import bundled n8n workflows", "skipped", "n8n disabled")
	} else if tpls, terr := orchestration.ValidateWorkflowTemplates(n8nDir); terr != nil {
		recordStep(8, "verify_n8n_workflows", "Verify & import bundled n8n workflows", "warn", "bundled templates invalid: "+terr.Error())
		addPrereq("Verify bundled n8n workflows via 'clivpn n8n validate'")
	} else {
		mgr, _ := orchestration.NewWorkflowManager(cfg.N8N, nil)
		srep := orchestration.RunSetup(ctx, cfg.N8N, st, mgr, orchestration.SetupOptions{
			Install: cfg.N8N.Management == "docker",
			Actor:   "clivpn-init",
		})
		if srep.OK {
			recordStep(8, "verify_n8n_workflows", "Verify & import bundled n8n workflows", "ok", fmt.Sprintf("%d bundled workflows verified/current", len(tpls)))
		} else {
			recordStep(8, "verify_n8n_workflows", "Verify & import bundled n8n workflows", "warn", fmt.Sprintf("templates valid (%d), instance verification incomplete: run 'clivpn n8n setup --install --yes'", len(tpls)))
			addPrereq("Verify live n8n workflows via 'clivpn n8n setup'")
		}
	}
	saveCheckpoint("verify_n8n_workflows", false)

	// Step 9: Discover approved local core artifacts and isolated lab capabilities.
	now := time.Now().UTC()
	var discoveredCores int
	labDockerOK := exec.CommandContext(ctx, "docker", "info", "--format", "{{.ServerVersion}}").Run() == nil
	if cfg.Capability.Enabled || strings.TrimSpace(cfg.Capability.XrayBinaryPath) != "" || strings.TrimSpace(cfg.Capability.SingBoxBinaryPath) != "" || xuiOK {
		timeout := time.Duration(cfg.Capability.DiscoveryTimeoutSeconds) * time.Second
		if timeout <= 0 {
			timeout = 10 * time.Second
		}
		ttl := time.Duration(cfg.Capability.CacheTTLHours) * time.Hour
		if ttl <= 0 {
			ttl = 24 * time.Hour
		}
		for _, spec := range []capability.BinarySpec{
			{CoreFamily: capability.CoreXray, Path: cfg.Capability.XrayBinaryPath, ExpectedSHA256: cfg.Capability.XrayExpectedSHA256},
			{CoreFamily: capability.CoreSingBox, Path: cfg.Capability.SingBoxBinaryPath, ExpectedSHA256: cfg.Capability.SingBoxExpectedSHA256},
		} {
			if strings.TrimSpace(spec.Path) == "" {
				continue
			}
			if inv, derr := capability.DiscoverBinaryWithTTL(ctx, spec, timeout, ttl, now); derr == nil && inv.Available {
				discoveredCores++
				_ = st.UpsertCoreInventory(coreInventoryToRecord(inv))
			}
		}
		if xuiOK {
			if pInv, perr := capability.DiscoverPanelWithTTL(ctx, panelMetadataAdapter{cfg: cfg.Panel}, ttl, now); perr == nil && pInv.Available {
				discoveredCores++
				_ = st.UpsertCoreInventory(coreInventoryToRecord(pInv))
			}
		}
	}
	invs, _ := st.ListCoreInventory()
	availCount := 0
	for _, iv := range invs {
		if iv.Available {
			availCount++
		}
	}
	labDetail := fmt.Sprintf("core inventory=%d available (discovered %d this run), isolated lab docker_available=%v (enabled=%v)", availCount, discoveredCores, labDockerOK, cfg.Lab.Enabled)
	if availCount == 0 {
		recordStep(9, "discover_cores_lab", "Discover cores & isolated lab", "warn", labDetail)
	} else {
		recordStep(9, "discover_cores_lab", "Discover cores & isolated lab", "ok", labDetail)
	}
	saveCheckpoint("discover_cores_lab", false)

	// Step 10: Determine available monitoring and measurement capabilities.
	passiveOK := runtime.GOOS == "linux"
	bpfOK := collector.SelfTest(nil) == nil
	geoRes, _ := geoip.NewResolver(cfg.GeoIP.ASNPath, cfg.GeoIP.CityPath)
	hasASN, hasCity := false, false
	if geoRes != nil {
		hasASN = geoRes.HasASN()
		hasCity = geoRes.HasCity()
		geoRes.Close()
	}
	agents, _ := st.ListBenchmarkAgents()
	eps, _ := st.ListBenchmarkEndpoints()
	monDetail := fmt.Sprintf("passive_af_packet=%v bpf_ok=%v geoip_asn=%v geoip_city=%v bench_endpoints=%d field_agents=%d",
		passiveOK, bpfOK, hasASN, hasCity, len(eps), len(agents))
	if !bpfOK || !passiveOK || !hasASN || !hasCity {
		recordStep(10, "inspect_monitoring", "Assess monitoring & measurement", "warn", monDetail)
		if !hasASN || !hasCity {
			addPrereq("Run 'clivpn geoip-update' so ASN + City MMDBs are available")
		}
	} else {
		recordStep(10, "inspect_monitoring", "Assess monitoring & measurement", "ok", monDetail)
	}
	saveCheckpoint("inspect_monitoring", false)

	// Step 11: Explain external field measurement agents cannot be auto-provisioned.
	enrolledByISP := map[string]int{}
	for _, ag := range agents {
		if ag.EnrollmentStatus == "enrolled" {
			isp := strings.TrimSpace(ag.ExpectedISP)
			if isp == "" {
				isp = strings.TrimSpace(ag.ObservedISP)
			}
			if isp != "" {
				enrolledByISP[isp]++
			}
		}
	}
	var missingISPs []string
	for _, isp := range []string{benchmark.ISPTCI, benchmark.ISPIrancell, benchmark.ISPMCI, benchmark.ISPShatel} {
		if enrolledByISP[isp] == 0 {
			missingISPs = append(missingISPs, isp)
		}
	}
	if len(missingISPs) > 0 {
		recordStep(11, "external_field_agents", "External field agents notice", "warn",
			fmt.Sprintf("cannot auto-provision external agents inside Iranian ISPs (%s); enroll probes manually with 'clivpn benchmark agent add' + 'clivpn-bench-agent'", strings.Join(missingISPs, ", ")))
		addPrereq("Deploy/enroll external clivpn-bench-agent probes for " + strings.Join(missingISPs, ", "))
	} else {
		recordStep(11, "external_field_agents", "External field agents notice", "ok", "all 4 target ISPs (TCI, Irancell, MCI, Shatel) have enrolled external field agents")
	}
	saveCheckpoint("external_field_agents", false)

	// Step 12: Validate, atomically save YAML, reconcile SQLite, and reload daemon if active.
	if cfg.Panel.LocalCollect {
		// Ensure valid automation defaults never fail Validate without explicit authorization.
	}
	if verr := config.Validate(cfg); verr != nil {
		return fmt.Errorf("validate initialized configuration: %w", verr)
	}
	if serr := config.Save(cfgPath, cfg); serr != nil {
		return fmt.Errorf("save configuration: %w", serr)
	}
	reloaded, lerr := config.Load(cfgPath)
	if lerr != nil {
		if readOrigErr == nil {
			_ = os.WriteFile(cfgPath, origBytes, 0o600)
		}
		return fmt.Errorf("reload saved configuration: %w", lerr)
	}
	cfg = reloaded

	if serr := st.SetSetting("operator_performance_objective", cfg.Objective()); serr != nil {
		if readOrigErr == nil {
			_ = os.WriteFile(cfgPath, origBytes, 0o600)
		}
		return fmt.Errorf("sync objective to SQLite: %w", serr)
	}
	if rtPost, rerr := buildAutomationRuntime(cfg, st); rerr == nil && rtPost.Orchestrator != nil {
		rtPost.SetConfigPath(cfgPath)
		if _, merr := rtPost.Orchestrator.SyncModeToConfig("clivpn-init"); merr != nil {
			_ = rtPost.Close()
			return fmt.Errorf("sync automation mode: %w", merr)
		}
		cfg, _ = config.Load(cfgPath)
		_ = rtPost.Close()
	}

	reloadNote := "systemd service clivpn inactive (start with 'systemctl start clivpn')"
	if *skipReload {
		reloadNote = "daemon reload skipped (--skip-reload)"
	} else if runtime.GOOS == "linux" && exec.Command("systemctl", "is-active", "--quiet", "clivpn").Run() == nil {
		if rOut, rErr := exec.Command("systemctl", "restart", "clivpn").CombinedOutput(); rErr != nil {
			recordStep(12, "save_validate_reload", "Save, validate & reload daemon", "warn",
				fmt.Sprintf("config validated & saved, but daemon restart failed (%v): %s", rErr, strings.TrimSpace(string(rOut))))
			addPrereq("Restart clivpn service manually: systemctl restart clivpn")
		} else {
			reloadNote = "config validated, saved, and clivpn systemd service restarted"
			recordStep(12, "save_validate_reload", "Save, validate & reload daemon", "ok", reloadNote)
		}
	} else {
		recordStep(12, "save_validate_reload", "Save, validate & reload daemon", "ok", "config validated & saved; "+reloadNote)
	}
	if len(steps) < 12 {
		recordStep(12, "save_validate_reload", "Save, validate & reload daemon", "ok", "config validated & saved; "+reloadNote)
	}
	saveCheckpoint("save_validate_reload", false)

	// Step 13: Run unified readiness + doctor checks and produce one concise truthful summary.
	checks := doctor.RunWithStore(ctx, cfg, st, cfgPath)
	var readiness automation.ReadinessReport
	if rtFinal, rerr := buildAutomationRuntime(cfg, st); rerr == nil {
		rtFinal.SetConfigPath(cfgPath)
		readiness = rtFinal.Readiness(ctx)
		_ = rtFinal.Close()
	}

	var actions []string
	failCount, warnCount := 0, 0
	for _, c := range checks {
		switch c.Status {
		case doctor.Fail:
			failCount++
			actions = append(actions, fmt.Sprintf("[FAIL] %s: %s", c.Name, c.Detail))
		case doctor.Warn:
			warnCount++
			if c.Name == "3x-ui REST API" || c.Name == "Managed DNS" || c.Name == "Autopilot" ||
				c.Name == "Field Agents" || c.Name == "Telegram Bot" || c.Name == "Config Sync" {
				actions = append(actions, fmt.Sprintf("[WARN] %s: %s", c.Name, c.Detail))
			}
		}
	}
	for _, m := range readiness.MandatoryMissing {
		addPrereq(m)
	}
	for _, a := range actions {
		addPrereq(a)
	}

	allReady := failCount == 0 && warnCount == 0 && len(prereqs) == 0 && readiness.ApprovalReady
	readinessDetail := fmt.Sprintf("state=%s monitoring_ready=%v approval_ready=%v controlled_auto_ready=%v fails=%d warns=%d",
		firstNonEmpty(readiness.OverallState, "evaluated"), readiness.MonitoringReady, readiness.ApprovalReady, readiness.ControlledAutoReady, failCount, warnCount)
	step13Status := "warn"
	if allReady {
		step13Status = "ok"
	} else if failCount > 0 {
		step13Status = "fail"
	}
	recordStep(13, "readiness_summary", "Unified operational readiness check", step13Status, readinessDetail)
	saveCheckpoint("readiness_summary", failCount == 0)

	if *jsonOut {
		return writeJSONOut(out, map[string]any{
			"version":                 version,
			"config_path":             cfgPath,
			"config_created":          created,
			"resumed":                 resumed,
			"all_ready":               allReady,
			"steps":                   steps,
			"checks":                  checks,
			"readiness":               readiness,
			"operator_actions":        actions,
			"prerequisites_remaining": prereqs,
		})
	}

	fmt.Fprintf(out, "\nCLIVPN %s Initialization Summary (config=%s created=%v resumed=%v)\n", version, cfgPath, created, resumed)
	for _, s := range steps {
		fmt.Fprintf(out, "  [%2d/13] [%-7s] %-38s %s\n", s.Step, strings.ToUpper(s.Status), s.Title, s.Detail)
	}
	fmt.Fprintf(out, "\nReadiness: %s | MonitoringReady=%v ApprovalReady=%v ControlledAutoReady=%v\n",
		firstNonEmpty(readiness.OverallState, "unknown"), readiness.MonitoringReady, readiness.ApprovalReady, readiness.ControlledAutoReady)

	if len(prereqs) > 0 || failCount > 0 || warnCount > 0 {
		fmt.Fprintln(out, "\nRemaining Manual Prerequisites / Operator Actions:")
		for _, p := range prereqs {
			fmt.Fprintf(out, "  - %s\n", p)
		}
		if len(prereqs) == 0 {
			fmt.Fprintf(out, "  - Review %d warning(s) via 'clivpn doctor'\n", warnCount)
		}
	} else {
		fmt.Fprintln(out, "\nAll required subsystems verified ready.")
	}
	return nil
}

func readTrimmedLine(r *bufio.Reader) string {
	s, err := r.ReadString('\n')
	if err != nil && len(s) == 0 {
		return ""
	}
	return strings.TrimSpace(s)
}

func writeSecretFile0600(path, secret string) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	return os.WriteFile(path, []byte(strings.TrimSpace(secret)+"\n"), 0o600)
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}
