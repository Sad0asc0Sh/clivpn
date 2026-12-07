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
	"strings"
	"time"

	"clivpn/internal/ai"
	"clivpn/internal/automation"
	"clivpn/internal/capability"
	"clivpn/internal/collector"
	"clivpn/internal/config"
	"clivpn/internal/daemon"
	"clivpn/internal/dnsmanager"
	"clivpn/internal/geoip"
	"clivpn/internal/lifecycle"
	"clivpn/internal/mcp"
	"clivpn/internal/orchestration"
	"clivpn/internal/storage"
	xuisync "clivpn/internal/sync"
	"clivpn/internal/xui"
)

func setupUsage() string {
	return `clivpn setup — unified zero-touch installation, convergence, and repair controller

Usage:
  clivpn setup --all [--panel|--node] [OPTIONS]
  clivpn setup --status [--json]
  clivpn setup --repair [--non-interactive]
  clivpn setup --resume [--deploy-n8n]

Options:
  --all                     Run full desired-state convergence for detected/selected role
  --panel                   Converge Panel installation (16 idempotent stages)
  --node                    Converge Node installation (enrollment & identity preservation)
  --repair                  Reconcile drift, workflows, capabilities, and incomplete setup stages
  --resume                  Resume interrupted setup checkpoint without losing progress
  --status                  Report detected installation state and component health
  --force                   Re-run already-converged stages instead of skipping
  --non-interactive         Do not prompt on stdin
  --deploy-n8n              Deploy/ensure dedicated local n8n container
  --skip-owner-setup        Skip loopback n8n owner initialization
  --owner-email EMAIL       Initial n8n owner email (default admin@clivpn.local)
  --skip-sync               Skip initial 3x-ui inventory sync
  --skip-service-restart    Do not start/restart systemd service after convergence
  --skip-ai-probe           Skip bounded live AI completion test (offline test only)
  --mode MODE               Override automation mode (monitor|shadow|approval|controlled_auto)
  --objective OBJ           Override performance objective (balanced|speed|gaming)
  --xui-url URL             3x-ui panel URL
  --cf-zones ZONES          Comma-separated authorized Cloudflare zones
  --cf-token-file PATH      Cloudflare API token file
  --cf-token-env ENV        Cloudflare API token env var
  --ai-url URL              OpenAI-compatible base URL
  --ai-model MODEL          AI model name
  --ai-key-file PATH        AI API key file
  --ai-key-env ENV          AI API key env var
  --ai-daily-budget N       Daily AI request budget
  --panel-url URL           Panel HTTPS URL (node mode)
  --node-id ID              Node ID (node mode)
  --enroll-token-file PATH  Single-use enrollment token file (or set CLIVPN_ENROLL_TOKEN)
  --token-file PATH         Bound node token file (or set CLIVPN_TOKEN)
  --pin SHA256              Panel TLS certificate SHA-256 pin(s)
  --config PATH             Config file path (default /etc/clivpn/config.yaml)
  --json                    Strict JSON output
`
}

func runSetupCLI(out io.Writer, in io.Reader, args []string) error {
	fs := flag.NewFlagSet("setup", flag.ContinueOnError)
	fs.SetOutput(io.Discard)

	cfgFlag := fs.String("config", "", "config path")
	allFlag := fs.Bool("all", false, "converge all stages for selected/detected mode")
	panelFlag := fs.Bool("panel", false, "panel mode")
	nodeFlag := fs.Bool("node", false, "node mode")
	repairFlag := fs.Bool("repair", false, "reconcile drift & incomplete stages")
	resumeFlag := fs.Bool("resume", false, "resume interrupted setup")
	statusFlag := fs.Bool("status", false, "report installation detection & health status")
	forceFlag := fs.Bool("force", false, "force re-running already-converged stages")
	nonInteractive := fs.Bool("non-interactive", false, "non-interactive mode")
	deployN8N := fs.Bool("deploy-n8n", false, "deploy dedicated n8n container")
	skipOwnerSetup := fs.Bool("skip-owner-setup", false, "skip automatic n8n owner setup")
	ownerEmail := fs.String("owner-email", "", "initial n8n owner email")
	skipSync := fs.Bool("skip-sync", false, "skip initial 3x-ui inventory sync")
	skipServiceRestart := fs.Bool("skip-service-restart", false, "skip systemd reload/restart")
	skipAIProbe := fs.Bool("skip-ai-probe", false, "skip bounded AI connectivity test")
	jsonOut := fs.Bool("json", false, "strict JSON output")

	modeFlag := fs.String("mode", "", "automation mode")
	objFlag := fs.String("objective", "", "performance objective")
	xuiURL := fs.String("xui-url", "", "3x-ui panel URL")
	cfZones := fs.String("cf-zones", "", "Cloudflare authorized zones")
	cfTokenEnv := fs.String("cf-token-env", "", "Cloudflare API token env")
	cfTokenFile := fs.String("cf-token-file", "", "Cloudflare API token file")
	aiURL := fs.String("ai-url", "", "AI base URL")
	aiModel := fs.String("ai-model", "", "AI model")
	aiKeyEnv := fs.String("ai-key-env", "", "AI key env")
	aiKeyFile := fs.String("ai-key-file", "", "AI key file")
	aiBudget := fs.Int("ai-daily-budget", 0, "AI daily budget")

	panelURL := fs.String("panel-url", "", "panel URL (node)")
	nodeID := fs.String("node-id", "", "node id (node)")
	enrollTokenFile := fs.String("enroll-token-file", "", "enrollment token file")
	tokenFile := fs.String("token-file", "", "bound node token file")
	pin := fs.String("pin", "", "panel TLS pin")

	if shown, err := parseFlagsOrHelp(fs, args, out, setupUsage()); err != nil {
		return err
	} else if shown {
		return nil
	}
	if !*allFlag && !*panelFlag && !*nodeFlag && !*repairFlag && !*resumeFlag && !*statusFlag && len(args) == 0 {
		_, _ = io.WriteString(out, setupUsage())
		return nil
	}

	visited := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { visited[f.Name] = true })

	cfgPath := config.Path(*cfgFlag)
	cfgDir := filepath.Dir(cfgPath)
	_, statErr := os.Stat(cfgPath)
	configExisted := statErr == nil

	var cfg *config.Config
	if configExisted {
		loaded, err := config.Load(cfgPath)
		if err != nil {
			return fmt.Errorf("load config %s: %w", cfgPath, err)
		}
		cfg = loaded
	} else {
		cfg = config.Default()
		if *cfgFlag != "" && filepath.Dir(*cfgFlag) != "" {
			cfg.Storage.DBPath = filepath.Join(cfgDir, "clivpn.db")
			cfg.GeoIP.ASNPath = filepath.Join(cfgDir, "geoip", "GeoLite2-ASN.mmdb")
			cfg.GeoIP.CityPath = filepath.Join(cfgDir, "geoip", "GeoLite2-City.mmdb")
		}
	}

	if *panelFlag && *nodeFlag {
		return errors.New("--panel and --node are mutually exclusive")
	}
	if *nodeFlag {
		cfg.Mode = "node"
	} else if *panelFlag || cfg.Mode == "" {
		cfg.Mode = "panel"
	}

	// Read-only status reporting mode.
	if *statusFlag {
		var st *storage.Store
		if cfg.Mode == "panel" {
			if _, dberr := os.Stat(cfg.Storage.DBPath); dberr == nil {
				st, _ = storage.Open(cfg.Storage.DBPath)
				if st != nil {
					defer st.Close()
				}
			}
		}
		det := lifecycle.DetectInstallState(cfgPath, cfg, st, version)
		health := lifecycle.EvaluatePlatformHealth(cfg, st, version, time.Now().UTC())
		if *jsonOut {
			return writeJSONOut(out, map[string]any{
				"detection": det,
				"health":    health,
			})
		}
		fmt.Fprintf(out, "CLIVPN Setup Status: mode=%s kind=%s state=%s version=%s (prev=%s interrupted=%v)\n",
			det.Mode, det.InstallKind, health.OverallState, version, firstNonEmpty(det.PreviousVersion, "-"), det.Interrupted)
		for _, ch := range health.Components {
			fmt.Fprintf(out, "  %-22s [%-21s] %s\n", ch.Name, ch.State, ch.Detail)
		}
		if len(health.IncompletePrerequisites) > 0 {
			fmt.Fprintln(out, "Incomplete Prerequisites:")
			for _, p := range health.IncompletePrerequisites {
				fmt.Fprintf(out, "  - %s\n", p)
			}
		}
		return nil
	}

	// --- NODE MODE LIFECYCLE ---
	if cfg.Mode == "node" {
		return runNodeSetupController(out, in, setupNodeOpts{
			cfgPath: cfgPath, cfg: cfg, configExisted: configExisted,
			force: *forceFlag, repair: *repairFlag, jsonOut: *jsonOut,
			nonInteractive: *nonInteractive, skipRestart: *skipServiceRestart,
			panelURL: *panelURL, nodeID: *nodeID, pin: *pin,
			enrollTokenFile: *enrollTokenFile, tokenFile: *tokenFile,
		})
	}

	// --- PANEL MODE 16-STAGE CONVERGENCE ---
	var (
		modeSelected bool
		selectedMode string
	)
	if visited["mode"] {
		m, merr := config.ValidateAutomationMode(*modeFlag)
		if merr != nil {
			return merr
		}
		modeSelected = true
		selectedMode = m
		if selectedMode == automation.ModeControlledAuto {
			if _, authErr := config.ValidateControlledAutoAuthorizer(cfg.Automation.ControlledAutoAuthorizedBy); authErr != nil {
				return fmt.Errorf("cannot select automation mode controlled_auto: %w", authErr)
			}
		}
	}

	if visited["xui-url"] {
		cfg.Panel.XUIURL = strings.TrimSpace(*xuiURL)
	}
	if visited["objective"] {
		cfg.Operator.PerformanceObjective = strings.TrimSpace(*objFlag)
	}
	if visited["cf-zones"] {
		cfg.DNSManager.AllowedZones = splitCommaNonEmpty(*cfZones)
	}
	if visited["cf-token-env"] {
		cfg.DNSManager.APITokenEnv = strings.TrimSpace(*cfTokenEnv)
	}
	if visited["cf-token-file"] {
		cfg.DNSManager.APITokenFile = strings.TrimSpace(*cfTokenFile)
	}
	if visited["ai-url"] {
		cfg.AI.APIBaseURL = strings.TrimSpace(*aiURL)
		if cfg.AI.APIBaseURL != "" {
			cfg.AI.Enabled = true
		}
	}
	if visited["ai-model"] {
		cfg.AI.Model = strings.TrimSpace(*aiModel)
	}
	if visited["ai-key-env"] {
		cfg.AI.APIKeyEnv = strings.TrimSpace(*aiKeyEnv)
	}
	if visited["ai-key-file"] {
		cfg.AI.APIKeyFile = strings.TrimSpace(*aiKeyFile)
	}
	if visited["ai-daily-budget"] && *aiBudget > 0 {
		cfg.AI.MaxRequestsPerDay = *aiBudget
	}

	interactive := !*nonInteractive && in != nil
	var reader *bufio.Reader
	if interactive {
		reader = bufio.NewReader(in)
		if cfg.Panel.XUIURL == "" {
			fmt.Fprintf(out, "3x-ui Panel URL (blank to configure later): ")
			if v := readTrimmedLine(reader); v != "" {
				cfg.Panel.XUIURL = v
			}
		}
	}

	if !configExisted {
		if err := config.Save(cfgPath, cfg); err != nil {
			return fmt.Errorf("create panel config: %w", err)
		}
		var reloadErr error
		cfg, reloadErr = config.Load(cfgPath)
		if reloadErr != nil {
			return reloadErr
		}
	}

	st, err := storage.Open(cfg.Storage.DBPath)
	if err != nil {
		return fmt.Errorf("open panel database %s: %w", cfg.Storage.DBPath, err)
	}
	defer st.Close()

	origBytes, origReadErr := os.ReadFile(cfgPath)
	det := lifecycle.DetectInstallState(cfgPath, cfg, st, version)
	if !*forceFlag && det.Interrupted && *resumeFlag && !*jsonOut {
		fmt.Fprintf(out, "Resuming interrupted %s setup (prior stage=%s)\n", det.Mode, det.InterruptedStage)
	}

	var (
		xuiOK         bool
		n8nDir        = resolveN8NTemplatesDir("", cfg.N8N.TemplateDir, cfgPath)
		n8nContainer  string
		n8nRunning    bool
		discoveredCnt int
	)

	forceRun := *forceFlag || *repairFlag
	stages := []lifecycle.StageSpec{
		{
			Index: 1, ID: "detect_environment", Title: "Detect installation, mode & drift", Required: true, Timeout: 10 * time.Second,
			Run: func(context.Context, func(string)) lifecycle.StageOutcome {
				return lifecycle.StageOutcome{
					Status: lifecycle.StageOK, TruthState: lifecycle.StateConfigured,
					Detail: fmt.Sprintf("kind=%s mode=%s interrupted=%v drift=%v preserved=%v",
						det.InstallKind, det.Mode, det.Interrupted, det.ConfigDrift, det.PreservedItems),
				}
			},
		},
		{
			Index: 2, ID: "config_and_storage", Title: "Converge config, credentials & panel defaults", Required: true, Timeout: 15 * time.Second,
			Run: func(context.Context, func(string)) lifecycle.StageOutcome {
				migrated, _ := daemon.MigrateLegacyNodeTokens(st)
				lifecycle.ApplyPanelSmartDefaults(cfg)
				if len(cfg.DNSManager.AllowedZones) > 0 && (cfg.DNSManager.APIToken != "" || cfg.DNSManager.APITokenEnv != "" || cfg.DNSManager.APITokenFile != "") {
					if cfg.DNSManager.Provider == "" {
						cfg.DNSManager.Provider = "cloudflare"
					}
					cfg.DNSManager.Enabled = true
				}
				if rt, rerr := buildAutomationRuntime(cfg, st); rerr == nil && rt.Orchestrator != nil {
					rt.SetConfigPath(cfgPath)
					if modeSelected {
						cfg.Operator.AutomationMode = selectedMode
						cfg.Automation.Mode = selectedMode
					} else {
						ms := rt.Orchestrator.ModeState()
						if ms.Mismatch || ms.AuthorizationRevoked {
							_, _ = rt.Orchestrator.SyncModeToConfig("clivpn-setup")
						}
					}
					_ = rt.Close()
				}
				return lifecycle.StageOutcome{
					Status: lifecycle.StageOK, TruthState: lifecycle.StateConfigured,
					Detail: fmt.Sprintf("migrated_legacy_tokens=%d capability_enabled=%v benchmark_enabled=%v daily_digest=%v",
						migrated, cfg.Capability.Enabled, cfg.Benchmark.Enabled, cfg.AI.DailyDigest),
				}
			},
		},
		{
			Index: 3, ID: "systemd_unit", Title: "Verify systemd service unit", Required: false, Timeout: 10 * time.Second,
			Run: func(context.Context, func(string)) lifecycle.StageOutcome {
				if runtime.GOOS != "linux" {
					return lifecycle.StageOutcome{Status: lifecycle.StageSkipped, TruthState: lifecycle.StateDisabled, Detail: "non-linux host"}
				}
				installed := systemdUnitInstalled("clivpn")
				active := systemdServiceActive("clivpn")
				if !installed {
					return lifecycle.StageOutcome{Status: lifecycle.StageWarn, TruthState: lifecycle.StateConfigured, Detail: "clivpn.service unit not installed", MissingPrereq: "Install unit via scripts/install.sh"}
				}
				return lifecycle.StageOutcome{Status: lifecycle.StageOK, TruthState: lifecycle.StateOperational, Detail: fmt.Sprintf("installed=true active=%v", active)}
			},
		},
		{
			Index: 4, ID: "geoip_databases", Title: "Verify GeoIP ASN & City databases", Required: false, Timeout: 10 * time.Second,
			Run: func(context.Context, func(string)) lifecycle.StageOutcome {
				res, _ := geoip.NewResolver(cfg.GeoIP.ASNPath, cfg.GeoIP.CityPath)
				hasASN, hasCity := false, false
				if res != nil {
					hasASN, hasCity = res.HasASN(), res.HasCity()
					res.Close()
				}
				if hasASN && hasCity {
					return lifecycle.StageOutcome{Status: lifecycle.StageOK, TruthState: lifecycle.StateOperational, Detail: "ASN and City MMDBs loaded"}
				}
				return lifecycle.StageOutcome{Status: lifecycle.StageWarn, TruthState: lifecycle.StateDegraded, Detail: fmt.Sprintf("asn=%v city=%v", hasASN, hasCity), MissingPrereq: "Run 'clivpn geoip-update --license-key YOUR_MAXMIND_KEY'"}
			},
		},
		{
			Index: 5, ID: "xui_rest_and_mcp", Title: "Validate 3x-ui REST/MCP & read-only inventory", Required: false, Timeout: 30 * time.Second, Retries: 1,
			Run: func(ctx context.Context, _ func(string)) lifecycle.StageOutcome {
				if strings.TrimSpace(cfg.Panel.XUIURL) == "" {
					return lifecycle.StageOutcome{Status: lifecycle.StageWarn, TruthState: lifecycle.StateConfigured, Detail: "3x-ui URL not configured", MissingPrereq: "Configure panel.xui_url and API token"}
				}
				xc, cerr := xui.NewClient(cfg.Panel.XUIURL, cfg.Panel.APIToken, cfg.Panel.Username, cfg.Panel.Password)
				if cerr != nil {
					return lifecycle.StageOutcome{Status: lifecycle.StageWarn, TruthState: lifecycle.StateDegraded, Detail: cerr.Error(), MissingPrereq: "Fix 3x-ui credentials"}
				}
				if kerr := xc.CheckConnectivity(ctx); kerr != nil {
					return lifecycle.StageOutcome{Status: lifecycle.StageWarn, TruthState: lifecycle.StateDegraded, Detail: "unreachable: " + kerr.Error(), MissingPrereq: "Ensure 3x-ui API is reachable"}
				}
				xuiOK = true
				mcpDetail := "disabled"
				mc := mcp.NewClient(cfg.Panel.XUIURL, cfg.Panel.APIToken, nil)
				if _, merr := mc.Initialize(ctx); merr == nil {
					if tools, terr := mc.ListTools(ctx); terr == nil {
						mcpDetail = fmt.Sprintf("enabled (%d tools)", len(tools))
					} else {
						mcpDetail = "enabled"
					}
				} else if errors.Is(merr, mcp.ErrUnauthorized) {
					mcpDetail = "unauthorized"
				}
				syncDetail := "sync skipped"
				if !*skipSync {
					if msg, serr := daemon.SyncOnce(cfg, st); serr == nil {
						syncDetail = msg
					} else {
						syncDetail = "sync failed: " + serr.Error()
					}
				}
				return lifecycle.StageOutcome{
					Status: lifecycle.StageOK, TruthState: lifecycle.StateOperational,
					Detail: fmt.Sprintf("REST reachable; MCP=%s; %s", mcpDetail, syncDetail),
				}
			},
		},
		{
			Index: 6, ID: "telegram_bot", Title: "Verify Telegram bot configuration", Required: false, Timeout: 10 * time.Second,
			Run: func(context.Context, func(string)) lifecycle.StageOutcome {
				if cfg.Alerts.Telegram.BotToken == "" {
					return lifecycle.StageOutcome{Status: lifecycle.StageWarn, TruthState: lifecycle.StateDisabled, Detail: "Telegram bot token not configured", MissingPrereq: "Configure alerts.telegram.bot_token + telegram_bot.admin_chat_ids"}
				}
				if len(cfg.TelegramBot.AdminChatIDs) == 0 {
					return lifecycle.StageOutcome{Status: lifecycle.StageWarn, TruthState: lifecycle.StateConfigured, Detail: "bot token present without admin_chat_ids", MissingPrereq: "Set telegram_bot.admin_chat_ids"}
				}
				cfg.TelegramBot.Enabled = true
				return lifecycle.StageOutcome{Status: lifecycle.StageOK, TruthState: lifecycle.StateEnabled, Detail: fmt.Sprintf("configured (%d admin chat IDs)", len(cfg.TelegramBot.AdminChatIDs))}
			},
		},
		{
			Index: 7, ID: "cloudflare_dns", Title: "Verify Cloudflare DNS credentials across all zones", Required: false, Timeout: 30 * time.Second, Retries: 1,
			Run: func(ctx context.Context, _ func(string)) lifecycle.StageOutcome {
				if !cfg.DNSManager.Enabled {
					return lifecycle.StageOutcome{Status: lifecycle.StageWarn, TruthState: lifecycle.StateDisabled, Detail: "Cloudflare DNS disabled", MissingPrereq: "Set dns_manager.allowed_zones and Cloudflare token"}
				}
				if len(cfg.DNSManager.AllowedZones) == 0 {
					return lifecycle.StageOutcome{Status: lifecycle.StageWarn, TruthState: lifecycle.StateConfigured, Detail: "enabled without allowed_zones", MissingPrereq: "Set dns_manager.allowed_zones"}
				}
				if !strings.EqualFold(cfg.DNSManager.Provider, "cloudflare") {
					return lifecycle.StageOutcome{Status: lifecycle.StageOK, TruthState: lifecycle.StateConfigured, Detail: fmt.Sprintf("provider=%s zones=%v", cfg.DNSManager.Provider, cfg.DNSManager.AllowedZones)}
				}
				cf, cerr := dnsmanager.NewCloudflareProvider(dnsmanager.CloudflareConfig{
					BaseURL:               cfg.DNSManager.APIBaseURL,
					APIToken:              cfg.DNSManager.APIToken,
					APITokenEnv:           cfg.DNSManager.APITokenEnv,
					APITokenFile:          cfg.DNSManager.APITokenFile,
					AllowedZones:          cfg.DNSManager.AllowedZones,
					OwnerTag:              cfg.DNSManager.ManagedRecordOwner,
					AllowInsecureLoopback: cfg.DNSManager.AllowInsecureLoopback,
					Timeout:               8 * time.Second,
				})
				if cerr != nil {
					return lifecycle.StageOutcome{Status: lifecycle.StageWarn, TruthState: lifecycle.StateDegraded, Detail: cerr.Error(), MissingPrereq: "Configure valid Cloudflare API token"}
				}
				var failed []string
				for _, z := range cfg.DNSManager.AllowedZones {
					if zerr := cf.ValidateZoneAuthorization(ctx, z); zerr != nil {
						failed = append(failed, fmt.Sprintf("%s: %s", z, zerr.Error()))
					}
				}
				if len(failed) > 0 {
					return lifecycle.StageOutcome{
						Status: lifecycle.StageWarn, TruthState: lifecycle.StateDegraded,
						Detail:        fmt.Sprintf("%d/%d zones verified; failed=[%s]", len(cfg.DNSManager.AllowedZones)-len(failed), len(cfg.DNSManager.AllowedZones), strings.Join(failed, "; ")),
						MissingPrereq: "Verify Cloudflare token permissions for all configured zones",
					}
				}
				return lifecycle.StageOutcome{
					Status: lifecycle.StageOK, TruthState: lifecycle.StateOperational,
					Detail: fmt.Sprintf("all %d Cloudflare zones verified (%v)", len(cfg.DNSManager.AllowedZones), cfg.DNSManager.AllowedZones),
				}
			},
		},
		{
			Index: 8, ID: "ai_supervisor", Title: "Validate AI provider connectivity (bounded response test)", Required: false, Timeout: 20 * time.Second,
			Run: func(ctx context.Context, _ func(string)) lifecycle.StageOutcome {
				if !cfg.AI.Enabled || strings.TrimSpace(cfg.AI.APIBaseURL) == "" {
					return lifecycle.StageOutcome{Status: lifecycle.StageSkipped, TruthState: lifecycle.StateDisabled, Detail: "optional AI disabled; deterministic offline SRE reports active"}
				}
				if *skipAIProbe {
					return lifecycle.StageOutcome{Status: lifecycle.StageOK, TruthState: lifecycle.StateConfigured, Detail: "AI configured (live completion test skipped by --skip-ai-probe)"}
				}
				adv := ai.New(ai.Config{
					Enabled: true, APIBaseURL: cfg.AI.APIBaseURL, APIKey: cfg.AI.ResolveAPIKey(),
					Model: cfg.AI.Model, Language: cfg.AI.Language, DailyDigest: cfg.AI.DailyDigest,
					ProxyURL: cfg.AI.ProxyURL, MaxRequestsPerDay: cfg.AI.MaxRequestsPerDay,
				}, nil)
				adv.SetLedger(st)
				res := adv.CheckConnectivity(ctx)
				if !res.Operational {
					return lifecycle.StageOutcome{
						Status: lifecycle.StageWarn, TruthState: res.State, Detail: res.Detail,
						MissingPrereq: "Verify ai.api_base_url, model, and API key for live AI completions",
					}
				}
				return lifecycle.StageOutcome{Status: lifecycle.StageOK, TruthState: lifecycle.StateOperational, Detail: res.Detail}
			},
		},
		{
			Index: 9, ID: "n8n_instance", Title: "Detect or deploy dedicated n8n container", Required: *deployN8N, Timeout: 12 * time.Minute,
			Run: func(ctx context.Context, emit func(string)) lifecycle.StageOutcome {
				name, running := orchestration.DetectDedicatedN8NContainer(ctx, nil, cfg.N8N.ContainerName)
				n8nContainer, n8nRunning = name, running
				if running && !*forceFlag {
					if cfg.N8N.Management == "" || cfg.N8N.Management == "none" {
						cfg.N8N.Management = "docker"
					}
					cfg.N8N.ContainerName = name
					if strings.TrimSpace(cfg.N8N.BaseURL) == "" {
						cfg.N8N.BaseURL = orchestration.DefaultDedicatedBaseURL
					}
					if isLoopbackRawURL(cfg.N8N.BaseURL) {
						cfg.N8N.AllowInsecureLoopback = true
					}
					cfg.N8N.Enabled = true
					if _, ierr := orchestration.InstallBundledTemplates(n8nDir, false); ierr == nil {
						cfg.N8N.TemplateDir = n8nDir
					}
					return lifecycle.StageOutcome{Status: lifecycle.StageOK, TruthState: lifecycle.StateReachable, Detail: fmt.Sprintf("healthy container %q preserved at %s", name, cfg.N8N.BaseURL)}
				}
				if *deployN8N {
					nCfg := cfg.N8N
					if strings.TrimSpace(nCfg.BaseURL) == "" {
						nCfg.BaseURL = orchestration.DefaultDedicatedBaseURL
					}
					nCfg.Management = "docker"
					if isLoopbackRawURL(nCfg.BaseURL) {
						nCfg.AllowInsecureLoopback = true
					}
					if strings.TrimSpace(nCfg.ContainerName) == "" {
						nCfg.ContainerName = "clivpn-n8n"
					}
					nCfg.TemplateDir = n8nDir
					d, derr := orchestration.DeployDedicated(ctx, nCfg, orchestration.DeployOptions{
						Dir: n8nDir, Actor: "clivpn-setup", Progress: func(s, m string) { emit(s + ": " + m) },
						PullStartTimeout: 10 * time.Minute, ReadyTimeout: 180 * time.Second,
					})
					if d.SigningSecret != "" && d.Started {
						secPath := filepath.Join(cfgDir, "n8n_signing.secret")
						if werr := writeSecretFile0600(secPath, d.SigningSecret); werr == nil {
							nCfg.SigningSecretFile = secPath
						}
					}
					if derr != nil || !d.OK() {
						msg := d.FirstError()
						if derr != nil {
							msg = derr.Error()
						}
						return lifecycle.StageOutcome{Status: lifecycle.StageFail, TruthState: lifecycle.StateFailed, Detail: msg, MissingPrereq: "Ensure Docker Engine is installed and running, then run clivpn setup --deploy-n8n --resume", Err: errors.New(msg)}
					}
					nCfg.Enabled = true
					nCfg.BaseURL = d.BaseURL
					if isLoopbackRawURL(nCfg.BaseURL) {
						nCfg.AllowInsecureLoopback = true
					}
					cfg.N8N = nCfg
					n8nRunning = true
					n8nContainer = nCfg.ContainerName
					return lifecycle.StageOutcome{Status: lifecycle.StageOK, TruthState: lifecycle.StateReachable, Detail: fmt.Sprintf("deployed container %q at %s", n8nContainer, cfg.N8N.BaseURL)}
				}
				if cfg.N8N.Enabled {
					return lifecycle.StageOutcome{Status: lifecycle.StageWarn, TruthState: lifecycle.StateConfigured, Detail: "n8n configured but dedicated container not running", MissingPrereq: "Run 'clivpn setup --deploy-n8n' if dedicated n8n is desired"}
				}
				return lifecycle.StageOutcome{Status: lifecycle.StageSkipped, TruthState: lifecycle.StateDisabled, Detail: "optional n8n disabled"}
			},
		},
		{
			Index: 10, ID: "n8n_workflows", Title: "Install templates & reconcile 4 bundled n8n workflows", Required: *deployN8N, Timeout: 8 * time.Minute,
			Run: func(ctx context.Context, emit func(string)) lifecycle.StageOutcome {
				if !cfg.N8N.Enabled {
					return lifecycle.StageOutcome{Status: lifecycle.StageSkipped, TruthState: lifecycle.StateDisabled, Detail: "n8n disabled"}
				}
				if !pathExists(n8nDir) || !orchestration.HasAllBundledTemplates(n8nDir) {
					if _, ierr := orchestration.InstallBundledTemplates(n8nDir, false); ierr != nil {
						return lifecycle.StageOutcome{Status: lifecycle.StageFail, TruthState: lifecycle.StateFailed, Detail: ierr.Error(), Err: ierr}
					}
				}
				cfg.N8N.TemplateDir = n8nDir
				tpls, terr := orchestration.ValidateWorkflowTemplates(n8nDir)
				if terr != nil {
					return lifecycle.StageOutcome{Status: lifecycle.StageFail, TruthState: lifecycle.StateFailed, Detail: terr.Error(), Err: terr}
				}
				mgr, _ := orchestration.NewWorkflowManager(cfg.N8N, nil)
				srep := orchestration.RunSetup(ctx, cfg.N8N, st, mgr, orchestration.SetupOptions{
					Install:            cfg.N8N.Management == "docker",
					Actor:              "clivpn-setup",
					RegistrationWait:   90 * time.Second,
					ReadyWait:          180 * time.Second,
					Progress:           func(s, m string) { emit(s + ": " + m) },
					SkipCallbackProbe:  true,
					WorkflowRetries:    3,
					WorkflowRetryDelay: 3 * time.Second,
					WorkflowTimeout:    2 * time.Minute,
				})
				if !srep.OK {
					stName := lifecycle.StageWarn
					if *deployN8N || n8nRunning {
						stName = lifecycle.StageFail
					}
					return lifecycle.StageOutcome{Status: stName, TruthState: lifecycle.StateDegraded, Detail: firstFailedSetupDetail(srep), MissingPrereq: "Reconcile workflows via 'clivpn setup --repair'", Err: errors.New("n8n workflow reconciliation incomplete")}
				}
				return lifecycle.StageOutcome{Status: lifecycle.StageOK, TruthState: lifecycle.StateOperational, Detail: fmt.Sprintf("%d bundled workflows verified & published", len(tpls))}
			},
		},
		{
			Index: 11, ID: "n8n_owner", Title: "Initialize secure loopback n8n owner account", Required: false, Timeout: 30 * time.Second,
			Run: func(ctx context.Context, emit func(string)) lifecycle.StageOutcome {
				if !cfg.N8N.Enabled || *skipOwnerSetup || !isLoopbackRawURL(cfg.N8N.BaseURL) {
					return lifecycle.StageOutcome{Status: lifecycle.StageSkipped, TruthState: lifecycle.StateConfigured, Detail: "loopback owner setup skipped/not applicable"}
				}
				credsFile := filepath.Join(n8nDir, "secrets", "owner_credentials")
				or, oerr := orchestration.EnsureOwnerAccount(ctx, orchestration.OwnerSetupOptions{
					BaseURL: cfg.N8N.BaseURL, CredentialsFile: credsFile, Email: strings.TrimSpace(*ownerEmail),
					Progress: func(s, m string) { emit(s + ": " + m) },
				})
				if oerr != nil {
					return lifecycle.StageOutcome{Status: lifecycle.StageWarn, TruthState: lifecycle.StateDegraded, Detail: oerr.Error(), MissingPrereq: "Run 'clivpn n8n setup --setup-owner'"}
				}
				if or.Status == "created" {
					auditN8NOwnerInitialized(st, "clivpn-setup", or)
				}
				return lifecycle.StageOutcome{Status: lifecycle.StageOK, TruthState: lifecycle.StateOperational, Detail: fmt.Sprintf("owner=%s creds=%s", or.Status, or.CredentialsFile)}
			},
		},
		{
			Index: 12, ID: "capability_registry", Title: "Discover read-only capability & core inventory", Required: false, Timeout: 25 * time.Second,
			Run: func(ctx context.Context, _ func(string)) lifecycle.StageOutcome {
				ttl := time.Duration(cfg.Capability.CacheTTLHours) * time.Hour
				if ttl <= 0 {
					ttl = 24 * time.Hour
				}
				now := time.Now().UTC()
				for _, spec := range []capability.BinarySpec{
					{CoreFamily: capability.CoreXray, Path: cfg.Capability.XrayBinaryPath, ExpectedSHA256: cfg.Capability.XrayExpectedSHA256},
					{CoreFamily: capability.CoreSingBox, Path: cfg.Capability.SingBoxBinaryPath, ExpectedSHA256: cfg.Capability.SingBoxExpectedSHA256},
				} {
					if strings.TrimSpace(spec.Path) == "" {
						continue
					}
					if inv, derr := capability.DiscoverBinaryWithTTL(ctx, spec, 10*time.Second, ttl, now); derr == nil && inv.Available {
						discoveredCnt++
						_ = st.UpsertCoreInventory(coreInventoryToRecord(inv))
					}
				}
				if xuiOK {
					if pInv, perr := capability.DiscoverPanelWithTTL(ctx, panelMetadataAdapter{cfg: cfg.Panel}, ttl, now); perr == nil && pInv.Available {
						discoveredCnt++
						_ = st.UpsertCoreInventory(coreInventoryToRecord(pInv))
					}
				}
				invs, _ := st.ListCoreInventory()
				avail := 0
				for _, iv := range invs {
					if iv.Available {
						avail++
					}
				}
				if avail == 0 {
					return lifecycle.StageOutcome{Status: lifecycle.StageWarn, TruthState: lifecycle.StateEnabled, Detail: "capability registry enabled (read_only); 0 cores discovered yet"}
				}
				return lifecycle.StageOutcome{Status: lifecycle.StageOK, TruthState: lifecycle.StateOperational, Detail: fmt.Sprintf("capability registry read_only enabled (%d available cores/panel)", avail)}
			},
		},
		{
			Index: 13, ID: "monitoring_and_digest", Title: "Verify monitoring collector & daily AI digest", Required: false, Timeout: 10 * time.Second,
			Run: func(context.Context, func(string)) lifecycle.StageOutcome {
				bpfOK := runtime.GOOS == "linux" && collector.SelfTest(nil) == nil
				if !bpfOK {
					return lifecycle.StageOutcome{Status: lifecycle.StageWarn, TruthState: lifecycle.StateEnabled, Detail: fmt.Sprintf("os=%s bpf_ok=false daily_digest=%v", runtime.GOOS, cfg.AI.DailyDigest)}
				}
				return lifecycle.StageOutcome{Status: lifecycle.StageOK, TruthState: lifecycle.StateOperational, Detail: fmt.Sprintf("passive_collector=ready daily_digest=%v", cfg.AI.DailyDigest)}
			},
		},
		{
			Index: 14, ID: "benchmark_readiness", Title: "Assess controlled benchmark prerequisites & ISP coverage", Required: false, Timeout: 10 * time.Second,
			Run: func(context.Context, func(string)) lifecycle.StageOutcome {
				br := lifecycle.EvaluateBenchmarkReadiness(cfg, st, time.Now().UTC())
				if br.EvidenceState == lifecycle.StateReady {
					return lifecycle.StageOutcome{Status: lifecycle.StageOK, TruthState: lifecycle.StateReady, Detail: br.Note}
				}
				return lifecycle.StageOutcome{
					Status: lifecycle.StageWarn, TruthState: lifecycle.StateInsufficientEvidence,
					Detail:        "external field agents required (" + br.Note + ")",
					MissingPrereq: "Enroll external clivpn-bench-agent probes in Iranian ISPs: clivpn benchmark agent add",
				}
			},
		},
		{
			Index: 15, ID: "lab_prerequisites", Title: "Check isolated laboratory prerequisites", Required: false, Timeout: 15 * time.Second,
			Run: func(ctx context.Context, _ func(string)) lifecycle.StageOutcome {
				dockerOK := exec.CommandContext(ctx, "docker", "info", "--format", "{{.ServerVersion}}").Run() == nil
				if !cfg.Lab.Enabled && !dockerOK {
					return lifecycle.StageOutcome{Status: lifecycle.StageSkipped, TruthState: lifecycle.StateDisabled, Detail: "isolated lab disabled; Docker daemon not running"}
				}
				if !dockerOK {
					return lifecycle.StageOutcome{Status: lifecycle.StageWarn, TruthState: lifecycle.StateDegraded, Detail: "lab enabled but Docker unavailable", MissingPrereq: "Install/start Docker Engine for isolated lab runs"}
				}
				return lifecycle.StageOutcome{Status: lifecycle.StageOK, TruthState: lifecycle.StateReady, Detail: fmt.Sprintf("isolated docker backend reachable (mode=%s, production_access=%v)", cfg.Lab.Mode, cfg.Lab.AllowProductionAccess)}
			},
		},
		{
			Index: 16, ID: "save_restart_callback", Title: "Save config, preserve mode, reload daemon & verify callback", Required: true, Timeout: 45 * time.Second,
			Run: func(ctx context.Context, emit func(string)) lifecycle.StageOutcome {
				if err := config.Validate(cfg); err != nil {
					return lifecycle.StageOutcome{Status: lifecycle.StageFail, TruthState: lifecycle.StateFailed, Detail: "config validation failed: " + err.Error(), Err: err}
				}
				if err := config.Save(cfgPath, cfg); err != nil {
					return lifecycle.StageOutcome{Status: lifecycle.StageFail, TruthState: lifecycle.StateFailed, Detail: "save config failed: " + err.Error(), Err: err}
				}
				reloaded, lerr := config.Load(cfgPath)
				if lerr != nil {
					if origReadErr == nil {
						_ = os.WriteFile(cfgPath, origBytes, 0o600)
					}
					return lifecycle.StageOutcome{Status: lifecycle.StageFail, TruthState: lifecycle.StateFailed, Detail: "reload saved config failed: " + lerr.Error(), Err: lerr}
				}
				cfg = reloaded
				_ = st.SetSetting("operator_performance_objective", cfg.Objective())
				if rtPost, rerr := buildAutomationRuntime(cfg, st); rerr == nil && rtPost.Orchestrator != nil {
					rtPost.SetConfigPath(cfgPath)
					if modeSelected {
						if merr := rtPost.Orchestrator.SetMode(selectedMode, "clivpn-setup"); merr != nil {
							_ = rtPost.Close()
							return lifecycle.StageOutcome{Status: lifecycle.StageFail, TruthState: lifecycle.StateFailed, Detail: merr.Error(), Err: merr}
						}
					} else {
						_, _ = rtPost.Orchestrator.SyncModeToConfig("clivpn-setup")
					}
					_ = rtPost.Close()
				}
				if *skipServiceRestart {
					return lifecycle.StageOutcome{Status: lifecycle.StageOK, TruthState: lifecycle.StateOperational, Detail: "config validated & saved; service restart skipped"}
				}
				svcStatus, svcDetail, active, _ := systemctlRestartOrStart("clivpn", *deployN8N)
				if svcStatus == "warn" {
					return lifecycle.StageOutcome{Status: lifecycle.StageWarn, TruthState: lifecycle.StateConfigured, Detail: svcDetail, MissingPrereq: "Start/restart service: systemctl restart clivpn"}
				}
				if active && cfg.N8N.Enabled && cfg.N8N.Management == "docker" {
					if mgr, merr := orchestration.NewWorkflowManager(cfg.N8N, nil); merr == nil {
						if dm, ok := mgr.(*orchestration.DockerCLIManager); ok {
							okCB, findings := orchestration.VerifyCallbackReachability(ctx, cfg.N8N, dm, 20*time.Second, func(s, m string) { emit(s + ": " + m) })
							if !okCB {
								msg := "callback listener unreachable after service start"
								if len(findings) > 0 {
									msg = findings[0].Message
								}
								return lifecycle.StageOutcome{Status: lifecycle.StageWarn, TruthState: lifecycle.StateDegraded, Detail: svcDetail + "; " + msg, MissingPrereq: msg}
							}
							return lifecycle.StageOutcome{Status: lifecycle.StageOK, TruthState: lifecycle.StateOperational, Detail: svcDetail + "; callback HTTP 200 verified"}
						}
					}
				}
				return lifecycle.StageOutcome{Status: lifecycle.StageOK, TruthState: lifecycle.StateOperational, Detail: svcDetail}
			},
		},
	}

	ctrl := lifecycle.Controller{}
	runRes, runErr := ctrl.Run(context.Background(), lifecycle.ControllerOptions{
		Mode: "panel", Version: version, ConfigPath: cfgPath,
		Force: forceRun, JSON: *jsonOut, Detection: det, Store: st, Out: out, Actor: "clivpn-setup",
	}, stages)

	if *jsonOut {
		_ = writeJSONOut(out, runRes)
	} else {
		fmt.Fprintf(out, "\nCLIVPN %s Setup Summary: state=%s ok=%v ready=%v (config=%s)\n",
			version, strings.ToUpper(runRes.OverallState), runRes.OK, runRes.Ready, cfgPath)
		if len(runRes.Prerequisites) > 0 {
			fmt.Fprintln(out, "Remaining Prerequisites:")
			for _, p := range runRes.Prerequisites {
				fmt.Fprintf(out, "  - %s\n", p)
			}
		}
	}
	return runErr
}

type setupNodeOpts struct {
	cfgPath         string
	cfg             *config.Config
	configExisted   bool
	force           bool
	repair          bool
	jsonOut         bool
	nonInteractive  bool
	skipRestart     bool
	panelURL        string
	nodeID          string
	pin             string
	enrollTokenFile string
	tokenFile       string
}

func runNodeSetupController(out io.Writer, in io.Reader, opts setupNodeOpts) error {
	cfg := opts.cfg
	det := lifecycle.DetectInstallState(opts.cfgPath, cfg, nil, version)
	resolvedPanel := firstNonEmpty(opts.panelURL, cfg.Node.PanelURL)
	resolvedNodeID := firstNonEmpty(opts.nodeID, cfg.Node.NodeID)
	resolvedPin := firstNonEmpty(opts.pin, cfg.Node.PinSHA256)

	enrollTok := strings.TrimSpace(os.Getenv("CLIVPN_ENROLL_TOKEN"))
	if strings.TrimSpace(opts.enrollTokenFile) != "" {
		raw, err := os.ReadFile(strings.TrimSpace(opts.enrollTokenFile))
		if err != nil {
			return fmt.Errorf("read enroll-token-file: %w", err)
		}
		enrollTok = strings.TrimSpace(string(raw))
	}
	boundTok := strings.TrimSpace(cfg.Node.Token)
	if envTok := strings.TrimSpace(os.Getenv("CLIVPN_TOKEN")); envTok != "" {
		boundTok = envTok
	}
	if strings.TrimSpace(opts.tokenFile) != "" {
		raw, err := os.ReadFile(strings.TrimSpace(opts.tokenFile))
		if err != nil {
			return fmt.Errorf("read token-file: %w", err)
		}
		boundTok = strings.TrimSpace(string(raw))
	}

	if !opts.nonInteractive && in != nil && (resolvedPanel == "" || resolvedNodeID == "") {
		r := bufio.NewReader(in)
		if resolvedPanel == "" {
			fmt.Fprintf(out, "Panel HTTPS URL: ")
			resolvedPanel = readTrimmedLine(r)
		}
		if resolvedNodeID == "" {
			fmt.Fprintf(out, "Node ID: ")
			resolvedNodeID = readTrimmedLine(r)
		}
	}

	stages := []lifecycle.StageSpec{
		{
			Index: 1, ID: "node_identity", Title: "Detect & preserve existing Node identity", Required: true, Timeout: 10 * time.Second,
			Run: func(context.Context, func(string)) lifecycle.StageOutcome {
				if resolvedPanel == "" || resolvedNodeID == "" {
					return lifecycle.StageOutcome{
						Status: lifecycle.StageFail, TruthState: lifecycle.StateFailed,
						Detail:        "node setup requires panel URL and node_id",
						MissingPrereq: "Pass --panel-url and --node-id",
						Err:           errors.New("missing node panel_url or node_id"),
					}
				}
				return lifecycle.StageOutcome{
					Status: lifecycle.StageOK, TruthState: lifecycle.StateConfigured,
					Detail: fmt.Sprintf("kind=%s node_id=%s panel=%s existing_cred=%v",
						det.InstallKind, resolvedNodeID, resolvedPanel, boundTok != ""),
				}
			},
		},
		{
			Index: 2, ID: "node_enroll", Title: "Enroll or verify Panel node authentication", Required: true, Timeout: 25 * time.Second, Retries: 1,
			CheckConverged: func(context.Context) (bool, string) {
				if opts.force || boundTok == "" {
					return false, ""
				}
				c := xuisync.NewNodeClient(resolvedPanel, boundTok, resolvedPin)
				c.SetMetadata(version, runtime.GOARCH, runtime.GOOS+"/"+runtime.GOARCH)
				ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
				defer cancel()
				if r, err := c.FetchConfigCtx(ctx); err == nil && r.NodeID == resolvedNodeID {
					saveNodeConfigCacheFile(cfg, r)
					return true, fmt.Sprintf("existing credential verified (node_id=%s inbounds=%d)", r.NodeID, len(r.Inbounds))
				}
				return false, ""
			},
			Run: func(ctx context.Context, _ func(string)) lifecycle.StageOutcome {
				if boundTok == "" && enrollTok != "" {
					c := xuisync.NewNodeClient(resolvedPanel, "", resolvedPin)
					c.SetMetadata(version, runtime.GOARCH, runtime.GOOS+"/"+runtime.GOARCH)
					if strings.HasPrefix(enrollTok, xuisync.EnrollmentTokenPrefix) {
						er, err := c.EnrollCtx(ctx, xuisync.EnrollmentRequest{
							NodeID: resolvedNodeID, EnrollToken: enrollTok, AgentVersion: version,
							Arch: runtime.GOARCH, OSInfo: runtime.GOOS + "/" + runtime.GOARCH,
							Capabilities: []string{"af_packet", "hmac_health", "staged_upgrade"},
						})
						if err != nil {
							return lifecycle.StageOutcome{Status: lifecycle.StageFail, TruthState: lifecycle.StateFailed, Detail: "enrollment failed: " + err.Error(), Err: err}
						}
						boundTok = er.NodeToken
					} else {
						boundTok = enrollTok
					}
				}
				if boundTok == "" {
					return lifecycle.StageOutcome{
						Status: lifecycle.StageFail, TruthState: lifecycle.StateFailed,
						Detail:        "missing node credential or enrollment token",
						MissingPrereq: "Provide CLIVPN_ENROLL_TOKEN, --enroll-token-file, CLIVPN_TOKEN, or --token-file",
						Err:           errors.New("missing node credential"),
					}
				}
				c := xuisync.NewNodeClient(resolvedPanel, boundTok, resolvedPin)
				c.SetMetadata(version, runtime.GOARCH, runtime.GOOS+"/"+runtime.GOARCH)
				resp, err := c.FetchConfigCtx(ctx)
				if err != nil {
					return lifecycle.StageOutcome{Status: lifecycle.StageFail, TruthState: lifecycle.StateFailed, Detail: "panel config fetch failed: " + err.Error(), Err: err}
				}
				saveNodeConfigCacheFile(cfg, resp)
				return lifecycle.StageOutcome{Status: lifecycle.StageOK, TruthState: lifecycle.StateOperational, Detail: fmt.Sprintf("enrolled & verified config (inbounds=%d)", len(resp.Inbounds))}
			},
		},
		{
			Index: 3, ID: "node_save_service", Title: "Save 0600 Node config & verify service", Required: true, Timeout: 20 * time.Second,
			Run: func(context.Context, func(string)) lifecycle.StageOutcome {
				cfg.Mode = "node"
				cfg.Node.PanelURL = resolvedPanel
				cfg.Node.NodeID = resolvedNodeID
				cfg.Node.Token = boundTok
				cfg.Node.PinSHA256 = resolvedPin
				if cfg.Node.PushSecs <= 0 {
					cfg.Node.PushSecs = 60
				}
				if err := config.Save(opts.cfgPath, cfg); err != nil {
					return lifecycle.StageOutcome{Status: lifecycle.StageFail, TruthState: lifecycle.StateFailed, Detail: err.Error(), Err: err}
				}
				if opts.skipRestart || runtime.GOOS != "linux" {
					return lifecycle.StageOutcome{Status: lifecycle.StageOK, TruthState: lifecycle.StateOperational, Detail: "node config saved (0600)"}
				}
				svcSt, svcDet, _, _ := systemctlRestartOrStart("clivpn", true)
				if svcSt == "warn" {
					return lifecycle.StageOutcome{Status: lifecycle.StageWarn, TruthState: lifecycle.StateConfigured, Detail: svcDet}
				}
				return lifecycle.StageOutcome{Status: lifecycle.StageOK, TruthState: lifecycle.StateOperational, Detail: svcDet}
			},
		},
	}

	res, err := (lifecycle.Controller{}).Run(context.Background(), lifecycle.ControllerOptions{
		Mode: "node", Version: version, ConfigPath: opts.cfgPath,
		Force: opts.force || opts.repair, JSON: opts.jsonOut, Detection: det, Out: out, Actor: "clivpn-setup-node",
	}, stages)
	if opts.jsonOut {
		_ = writeJSONOut(out, res)
	} else {
		fmt.Fprintf(out, "\nCLIVPN %s Node Setup: state=%s ok=%v (node_id=%s)\n",
			version, strings.ToUpper(res.OverallState), res.OK, cfg.Node.NodeID)
	}
	return err
}

func saveNodeConfigCacheFile(cfg *config.Config, resp *xuisync.ConfigResp) {
	if resp == nil {
		return
	}
	path := lifecycle.ConfigCachePath(cfg)
	_ = os.MkdirAll(filepath.Dir(path), 0o755)
	if raw, err := json.Marshal(resp); err == nil {
		_ = os.WriteFile(path, raw, 0o600)
	}
}
