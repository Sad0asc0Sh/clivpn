package main

import (
	"bufio"
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"clivpn/internal/automation"
	"clivpn/internal/config"
	"clivpn/internal/daemon"
	"clivpn/internal/dashboard"
	"clivpn/internal/doctor"
	"clivpn/internal/orchestration"
	"clivpn/internal/storage"
)

func runDashboardCLI(out io.Writer, args []string) error {
	fs := flag.NewFlagSet("dashboard", flag.ContinueOnError)
	fs.SetOutput(out)
	cfgFlag := fs.String("config", "", "config path")
	jsonOut := fs.Bool("json", false, "output JSON")
	reordered := reorderFlagsAndPositional(args, map[string]bool{"config": true})
	if err := fs.Parse(reordered); err != nil {
		return err
	}
	cfgPath := config.Path(*cfgFlag)
	cfg, st, err := loadAIOConfigAndStore(cfgPath)
	if err != nil {
		return err
	}
	defer st.Close()
	rt, err := buildAutomationRuntime(cfg, st)
	if err != nil {
		return err
	}
	rt.SetConfigPath(cfgPath)
	defer rt.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	m := rt.BuildDashboard(ctx, version)
	if *jsonOut {
		return writeJSONOut(out, m)
	}
	renderDashboardText(out, m)
	return nil
}

func runUnifiedStatusCLI(out io.Writer, args []string) error {
	fs := flag.NewFlagSet("status", flag.ContinueOnError)
	fs.SetOutput(out)
	cfgFlag := fs.String("config", "", "config path")
	jsonOut := fs.Bool("json", false, "output JSON")
	reordered := reorderFlagsAndPositional(args, map[string]bool{"config": true})
	if err := fs.Parse(reordered); err != nil {
		return err
	}
	cfgPath := config.Path(*cfgFlag)
	cfg, err := config.Load(cfgPath)
	if err != nil {
		return err
	}
	if cfg.Mode != "panel" {
		if *jsonOut {
			return writeJSONOut(out, map[string]any{"version": version, "mode": cfg.Mode, "panel_url": cfg.Node.PanelURL})
		}
		fmt.Fprint(out, daemon.StatusLine(cfg))
		return nil
	}
	st, err := storage.Open(cfg.Storage.DBPath)
	if err != nil {
		if *jsonOut {
			return writeJSONOut(out, map[string]any{"version": version, "mode": cfg.Mode, "store_error": err.Error()})
		}
		fmt.Fprint(out, daemon.StatusLine(cfg))
		fmt.Fprintf(out, "store unavailable: %v\n", err)
		return nil
	}
	defer st.Close()
	rt, err := buildAutomationRuntime(cfg, st)
	if err != nil {
		return err
	}
	rt.SetConfigPath(cfgPath)
	defer rt.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	m := rt.BuildDashboard(ctx, version)
	if *jsonOut {
		return writeJSONOut(out, m)
	}
	fmt.Fprint(out, daemon.StatusLine(cfg))
	fmt.Fprintln(out)
	renderDashboardText(out, m)
	return nil
}

func renderDashboardText(out io.Writer, m dashboard.Model) {
	fmt.Fprintf(out, "CLIVPN Unified Dashboard (%s | mode=%s | objective=%s)\n", m.Version, m.Mode, m.Objective)
	fmt.Fprintf(out, "  Monitoring: %-8s  %s\n", strings.ToUpper(m.Monitoring.State), m.Monitoring.Detail)
	fmt.Fprintf(out, "  Servers:    %-8s  %s\n", strings.ToUpper(m.Servers.State), m.Servers.Detail)
	fmt.Fprintf(out, "  AppHealth:  %-8s  %s\n", strings.ToUpper(m.AppHealth.State), m.AppHealth.Detail)
	fmt.Fprintf(out, "  Freshness:  %-8s  %s\n", strings.ToUpper(m.MeasurementFreshness.State), m.MeasurementFreshness.Detail)
	fmt.Fprintf(out, "  Trust:      %-8s  %s\n", strings.ToUpper(m.MeasurementTrust.State), m.MeasurementTrust.Detail)
	fmt.Fprintf(out, "  Readiness:  %-8s  %s\n", strings.ToUpper(m.AutomationReadiness.State), m.AutomationReadiness.Detail)
	fmt.Fprintf(out, "  Autopilot:  %-8s  %s\n", strings.ToUpper(m.Autopilot.State), m.Autopilot.Detail)
	fmt.Fprintf(out, "  DNS:        %-8s  %s\n", strings.ToUpper(m.DNS.State), m.DNS.Detail)
	fmt.Fprintf(out, "  n8n (opt):  %-8s  %s\n", strings.ToUpper(m.N8N.State), m.N8N.Detail)
	fmt.Fprintf(out, "  AI (opt):   %-8s  %s\n", strings.ToUpper(m.AI.State), m.AI.Detail)
	fmt.Fprintf(out, "  Recovery:   %-8s  %s\n", strings.ToUpper(m.Recovery.State), m.Recovery.Detail)
	fmt.Fprintf(out, "  Locks:      %-8s  %s\n", strings.ToUpper(m.Locks.State), m.Locks.Detail)

	fmt.Fprintf(out, "\nPerformance Quality (grade=%s objective=%s):\n", m.Quality.Grade, m.Quality.Objective)
	if m.Quality.DownloadMbps != nil || m.Quality.UploadMbps != nil {
		dl, ul := 0.0, 0.0
		if m.Quality.DownloadMbps != nil {
			dl = *m.Quality.DownloadMbps
		}
		if m.Quality.UploadMbps != nil {
			ul = *m.Quality.UploadMbps
		}
		fmt.Fprintf(out, "  Download=%.2f Mbps | Upload=%.2f Mbps | Samples=%d (%s)\n", dl, ul, m.Quality.Samples, m.Quality.Cohort)
	} else {
		fmt.Fprintln(out, "  No fresh real-runtime throughput measurement available (unmeasured).")
	}
	fmt.Fprintln(out, "\nISP Coverage:")
	for _, c := range m.ISPCoverage {
		fmt.Fprintf(out, "  %-10s coverage=%-22s quality=%s agents=%d workloads=%d\n", c.ISP, c.Coverage, c.Quality, c.VerifiedAgents, c.Workloads)
	}
	fmt.Fprintln(out, "\nEvidence Validity:")
	for _, ev := range m.Evidence {
		fmt.Fprintf(out, "  %-24s [%s] %s\n", ev.Kind, ev.Grade, ev.Detail)
	}
	if len(m.Incidents) > 0 {
		fmt.Fprintf(out, "\nActive Incidents (%d):\n", len(m.Incidents))
		for _, inc := range m.Incidents {
			fmt.Fprintf(out, "  %s | %s | %s (%s) stale=%v\n", inc.ID, inc.ServiceID, inc.Category, inc.Severity, inc.EvidenceStale)
		}
	}
	if len(m.RecentRecoveries) > 0 {
		fmt.Fprintln(out, "\nRecent Recovery Outcomes:")
		for _, r := range m.RecentRecoveries {
			fmt.Fprintf(out, "  %s | %s | %s -> %s (rollback_verified=%v)\n", r.OperationID, r.ServiceID, r.Action, r.Status, r.RollbackVerified)
		}
	}
	if len(m.Attention) > 0 {
		fmt.Fprintln(out, "\nAttention Required:")
		for _, a := range m.Attention {
			fmt.Fprintf(out, "  [%s] %s: %s\n", strings.ToUpper(a.Severity), a.Code, a.Detail)
		}
	}
}

func runSettingsCLI(out io.Writer, args []string) error {
	sub := "show"
	rest := args
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		sub = args[0]
		rest = args[1:]
	}
	fs := flag.NewFlagSet("settings "+sub, flag.ContinueOnError)
	fs.SetOutput(out)
	cfgFlag := fs.String("config", "", "config path")
	jsonOut := fs.Bool("json", false, "output JSON")
	modeFlag := fs.String("mode", "", "automation mode: monitor|shadow|approval|controlled_auto")
	objFlag := fs.String("objective", "", "performance objective: balanced|speed|gaming")
	srvFlag := fs.String("authorized-servers", "", "comma-separated authorized server IDs (or '-' to clear)")
	svcFlag := fs.String("authorized-services", "", "comma-separated authorized service IDs (or '-' to clear)")
	aiEnabled := fs.Bool("ai-enabled", false, "enable advisory AI")
	aiProvider := fs.String("ai-provider", "", "OpenAI-compatible AI provider base URL")
	aiModel := fs.String("ai-model", "", "AI model name")
	aiDailyBudget := fs.Int("ai-daily-budget", 0, "max AI requests per day")
	n8nEnabled := fs.Bool("n8n-enabled", false, "enable n8n orchestration")
	n8nURL := fs.String("n8n-url", "", "n8n base URL")
	maxConc := fs.Int("max-concurrent", 0, "max concurrent recovery operations")
	maxHour := fs.Int("max-actions-hour", 0, "max recovery actions per hour")
	benchMB := fs.Int("bench-daily-mb", 0, "daily benchmark transfer budget MB")
	digestFlag := fs.Bool("daily-digest", false, "enable daily AI digest")
	tgFlag := fs.Bool("telegram-bot", false, "enable interactive Telegram control panel")

	reordered := reorderFlagsAndPositional(rest, map[string]bool{
		"config": true, "mode": true, "objective": true, "authorized-servers": true, "authorized-services": true,
		"ai-provider": true, "ai-model": true, "ai-daily-budget": true, "n8n-url": true,
		"max-concurrent": true, "max-actions-hour": true, "bench-daily-mb": true,
	})
	if err := fs.Parse(reordered); err != nil {
		return err
	}
	visited := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { visited[f.Name] = true })

	cfgPath := config.Path(*cfgFlag)
	origBytes, readOrigErr := os.ReadFile(cfgPath)
	cfg, err := config.Load(cfgPath)
	if err != nil {
		return err
	}

	if sub == "set" {
		if visited["mode"] {
			m, merr := config.ValidateAutomationMode(*modeFlag)
			if merr != nil {
				return merr
			}
			cfg.Operator.AutomationMode = m
			cfg.Automation.Mode = m
		}
		if visited["objective"] {
			cfg.Operator.PerformanceObjective = strings.TrimSpace(*objFlag)
		}
		if visited["authorized-servers"] {
			if strings.TrimSpace(*srvFlag) == "-" || strings.TrimSpace(*srvFlag) == "" {
				cfg.Operator.AuthorizedServers = nil
				cfg.Automation.AuthorizedServers = nil
			} else {
				cfg.Operator.AuthorizedServers = splitCommaNonEmpty(*srvFlag)
			}
		}
		if visited["authorized-services"] {
			if strings.TrimSpace(*svcFlag) == "-" || strings.TrimSpace(*svcFlag) == "" {
				cfg.Operator.AuthorizedServices = nil
				cfg.Automation.AuthorizedServices = nil
			} else {
				cfg.Operator.AuthorizedServices = splitCommaNonEmpty(*svcFlag)
			}
		}
		if visited["ai-enabled"] || visited["ai-provider"] || visited["ai-model"] || visited["ai-daily-budget"] {
			if cfg.Operator.AI == nil {
				cfg.Operator.AI = &config.OperatorAIConfig{}
			}
			if visited["ai-enabled"] {
				v := *aiEnabled
				cfg.Operator.AI.Enabled = &v
			}
			if visited["ai-provider"] {
				cfg.Operator.AI.Provider = strings.TrimSpace(*aiProvider)
			}
			if visited["ai-model"] {
				cfg.Operator.AI.Model = strings.TrimSpace(*aiModel)
			}
			if visited["ai-daily-budget"] {
				cfg.Operator.AI.MaxRequestsPerDay = *aiDailyBudget
			}
		}
		if visited["n8n-enabled"] || visited["n8n-url"] {
			if cfg.Operator.N8N == nil {
				cfg.Operator.N8N = &config.OperatorN8NConfig{}
			}
			if visited["n8n-enabled"] {
				v := *n8nEnabled
				cfg.Operator.N8N.Enabled = &v
			}
			if visited["n8n-url"] {
				cfg.Operator.N8N.URL = strings.TrimSpace(*n8nURL)
			}
		}
		if visited["max-concurrent"] || visited["max-actions-hour"] || visited["bench-daily-mb"] {
			if cfg.Operator.Budgets == nil {
				cfg.Operator.Budgets = &config.OperatorBudgetConfig{}
			}
			if visited["max-concurrent"] {
				cfg.Operator.Budgets.MaxConcurrentRecoveries = *maxConc
			}
			if visited["max-actions-hour"] {
				cfg.Operator.Budgets.MaxRecoveryActionsPerHour = *maxHour
			}
			if visited["bench-daily-mb"] {
				cfg.Operator.Budgets.BenchmarkDailyMB = *benchMB
			}
		}
		if visited["daily-digest"] || visited["telegram-bot"] {
			if cfg.Operator.Notifications == nil {
				cfg.Operator.Notifications = &config.OperatorNotificationConfig{}
			}
			if visited["daily-digest"] {
				v := *digestFlag
				cfg.Operator.Notifications.DailyDigest = &v
			}
			if visited["telegram-bot"] {
				v := *tgFlag
				cfg.Operator.Notifications.TelegramBot = &v
			}
		}
		if err := config.Validate(cfg); err != nil {
			return err
		}
		if err := config.Save(cfgPath, cfg); err != nil {
			return err
		}
		// Reload immediately so operator precedence, invariants, and unknown keys stay verified.
		cfg, err = config.Load(cfgPath)
		if err != nil {
			if readOrigErr == nil {
				_ = os.WriteFile(cfgPath, origBytes, 0o600)
			}
			return err
		}
		if cfg.Mode == "panel" && (visited["mode"] || visited["objective"]) {
			if serr := syncSettingsToStore(cfg, cfgPath, visited["mode"], visited["objective"]); serr != nil {
				if readOrigErr == nil {
					_ = os.WriteFile(cfgPath, origBytes, 0o600)
				}
				return serr
			}
		}
	} else if sub != "show" {
		return fmt.Errorf("usage: settings [show|set] [flags]")
	}

	view := cfg.OperatorSettings()
	var locks struct {
		EmergencyStop     automation.EmergencyStopState `json:"emergency_stop"`
		FrozenServices    []string                      `json:"frozen_services,omitempty"`
		ProtectedInbounds []storage.InboundProtection   `json:"protected_inbounds,omitempty"`
		PausedFlags       orchestration.PauseFlags      `json:"paused_flags"`
	}
	if cfg.Mode == "panel" {
		if st, serr := storage.Open(cfg.Storage.DBPath); serr == nil {
			defer st.Close()
			locks.PausedFlags = orchestration.ReadPauseFlags(st)
			if rt, rerr := buildAutomationRuntime(cfg, st); rerr == nil {
				rt.SetConfigPath(cfgPath)
				defer rt.Close()
				ms := rt.Orchestrator.ModeState()
				view.AutomationMode = ms.EffectiveMode
				view.ConfigAutomationMode = ms.ConfigMode
				view.PersistedAutomationMode = ms.PersistedMode
				view.ModeMismatch = ms.Mismatch
				view.AuthorizationRevoked = ms.AuthorizationRevoked
				view.ControlledAutoAuthorized = ms.Authorized
				view.ControlledAutoAuthorizedBy = ms.AuthorizedBy
				if es, err := rt.Orchestrator.EmergencyStopState(); err == nil {
					locks.EmergencyStop = es
				}
				if s, err := rt.Orchestrator.Status(); err == nil {
					locks.FrozenServices = s.FrozenServices
				}
				if p, err := rt.Orchestrator.ListInboundProtections(); err == nil {
					locks.ProtectedInbounds = p
				}
			}
		}
	}

	if *jsonOut {
		return writeJSONOut(out, map[string]any{"settings": view, "locks": locks})
	}
	fmt.Fprintf(out, "CLIVPN Simplified Operator Settings (%s)\n", cfgPath)
	fmt.Fprintf(out, "  1. Automation Mode:       %s (authorized=%v)\n", view.AutomationMode, view.ControlledAutoAuthorized)
	if view.ModeMismatch || view.AuthorizationRevoked {
		fmt.Fprintf(out, "     Mode Sync Notice:      config=%s persisted=%s revoked=%v\n", view.ConfigAutomationMode, view.PersistedAutomationMode, view.AuthorizationRevoked)
	}
	fmt.Fprintf(out, "  2. Performance Objective: %s\n", view.PerformanceObjective)
	fmt.Fprintf(out, "  3. Authorized Servers:    %v\n", view.AuthorizedServers)
	fmt.Fprintf(out, "  4. Authorized Services:   %v\n", view.AuthorizedServices)
	fmt.Fprintf(out, "  5. AI Supervisor:         enabled=%v model=%s daily_limit=%d episode_limit=%d\n",
		view.AI.Enabled, view.AI.Model, view.AI.MaxRequestsPerDay, view.AI.MaxIncidentReportsPerEpisode)
	fmt.Fprintf(out, "  6. n8n Connection:        enabled=%v mode=%s url=%q\n",
		view.N8N.Enabled, view.N8N.Management, view.N8N.URL)
	fmt.Fprintf(out, "  7. Resource Budgets:      max_concurrent=%d max_actions_hr=%d ai_per_day=%d bench_daily_mb=%d\n",
		view.Budgets.MaxConcurrentRecoveries, view.Budgets.MaxRecoveryActionsPerHour, view.Budgets.AIRequestsPerDay, view.Budgets.BenchmarkDailyMB)
	fmt.Fprintf(out, "  8. Notifications:         daily_digest=%v telegram_bot=%v\n",
		view.Notifications.DailyDigest, view.Notifications.TelegramBot)
	fmt.Fprintf(out, "  9. Manual Locks:          frozen=%d protected_inbounds=%d\n",
		len(locks.FrozenServices), len(locks.ProtectedInbounds))
	fmt.Fprintf(out, " 10. Emergency Pause:       emergency_stop=%v global_paused=%v dns_paused=%v n8n_paused=%v\n",
		locks.EmergencyStop.Engaged, locks.PausedFlags.Automation, locks.PausedFlags.DNS, locks.PausedFlags.N8N)
	return nil
}

func runInitCLI(out io.Writer, in io.Reader, args []string) error {
	fs := flag.NewFlagSet("init", flag.ContinueOnError)
	fs.SetOutput(out)
	cfgFlag := fs.String("config", "", "config path")
	nonInteractive := fs.Bool("non-interactive", false, "skip prompts and output dependency & next-action report")
	deployN8N := fs.Bool("deploy-n8n", false, "deploy dedicated n8n container during init")
	jsonOut := fs.Bool("json", false, "output JSON")
	reordered := reorderFlagsAndPositional(args, map[string]bool{"config": true})
	if err := fs.Parse(reordered); err != nil {
		return err
	}

	cfgPath := config.Path(*cfgFlag)
	created := false
	var cfg *config.Config
	var err error
	if _, statErr := os.Stat(cfgPath); os.IsNotExist(statErr) {
		cfg = config.Default()
		cfg.Operator.PerformanceObjective = config.ObjectiveBalanced
		if err = config.Save(cfgPath, cfg); err != nil {
			return fmt.Errorf("create default config: %w", err)
		}
		created = true
	}
	cfg, err = config.Load(cfgPath)
	if err != nil {
		return err
	}

	if !*nonInteractive && in != nil {
		r := bufio.NewReader(in)
		fmt.Fprintf(out, "CLIVPN %s Guided Initialization (config: %s)\n", version, cfgPath)
		fmt.Fprintf(out, "Performance objective [balanced/speed/gaming] (%s): ", cfg.Objective())
		if ans, _ := r.ReadString('\n'); strings.TrimSpace(ans) != "" {
			cfg.Operator.PerformanceObjective = strings.TrimSpace(ans)
		}
		fmt.Fprintf(out, "Automation mode [monitor/shadow/approval/controlled_auto] (%s): ", cfg.Automation.Mode)
		if ans, _ := r.ReadString('\n'); strings.TrimSpace(ans) != "" {
			cfg.Operator.AutomationMode = strings.TrimSpace(ans)
		}
		fmt.Fprintf(out, "Deploy dedicated n8n container? [y/N]: ")
		if ans, _ := r.ReadString('\n'); strings.EqualFold(strings.TrimSpace(ans), "y") {
			*deployN8N = true
		}
		if err := config.Validate(cfg); err != nil {
			return err
		}
		if err := config.Save(cfgPath, cfg); err != nil {
			return err
		}
		cfg, err = config.Load(cfgPath)
		if err != nil {
			return err
		}
	}

	if *deployN8N {
		dir := filepath.Join("deploy", "n8n")
		if st, serr := storage.Open(cfg.Storage.DBPath); serr == nil {
			defer st.Close()
			if err := runN8NSetupCLI(out, cfg, cfgPath, st, dir, "", "", "clivpn-init", true, true, false, true, false); err != nil {
				return err
			}
			cfg, _ = config.Load(cfgPath)
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	checks := doctor.Run(ctx, cfg)
	var actions []string
	for _, c := range checks {
		if c.Status == doctor.Fail || (c.Status == doctor.Warn && (c.Name == "3x-ui REST API" || c.Name == "Zero-Touch n8n" || c.Name == "Telegram Bot")) {
			actions = append(actions, fmt.Sprintf("%s: %s", c.Name, c.Detail))
		}
	}

	if *jsonOut {
		return writeJSONOut(out, map[string]any{
			"version":          version,
			"config_path":      cfgPath,
			"config_created":   created,
			"checks":           checks,
			"operator_actions": actions,
		})
	}
	fmt.Fprintf(out, "Initialized CLIVPN %s (config=%s created=%v)\n", version, cfgPath, created)
	for _, c := range checks {
		fmt.Fprintf(out, "  [%-4s] %-26s %s\n", strings.ToUpper(string(c.Status)), c.Name, c.Detail)
	}
	if len(actions) > 0 {
		fmt.Fprintln(out, "\nNecessary Operator Actions:")
		for _, a := range actions {
			fmt.Fprintf(out, "  - %s\n", a)
		}
	} else {
		fmt.Fprintln(out, "\nAll required subsystems ready; no manual action needed.")
	}
	return nil
}

func syncSettingsToStore(cfg *config.Config, cfgPath string, syncMode, syncObjective bool) error {
	st, err := storage.Open(cfg.Storage.DBPath)
	if err != nil {
		return fmt.Errorf("persist settings to SQLite: %w", err)
	}
	defer st.Close()
	if syncObjective {
		if err := st.SetSetting("operator_performance_objective", cfg.Objective()); err != nil {
			return fmt.Errorf("persist performance objective: %w", err)
		}
	}
	if syncMode {
		rt, err := buildAutomationRuntime(cfg, st)
		if err != nil {
			return err
		}
		rt.SetConfigPath(cfgPath)
		defer rt.Close()
		if err := rt.Orchestrator.SetMode(cfg.Automation.Mode, "cli-settings"); err != nil {
			return err
		}
	}
	return nil
}
