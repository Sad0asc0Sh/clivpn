// clivpn: standalone Linux-only passive telemetry companion for 3x-ui.
package main

import (
	"archive/tar"
	"bufio"
	"compress/gzip"
	"context"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"clivpn/internal/config"
	"clivpn/internal/daemon"
	"clivpn/internal/geoip"
	"clivpn/internal/notify"
	"clivpn/internal/storage"
	"clivpn/internal/subproxy"
	xuisync "clivpn/internal/sync"
	"clivpn/internal/tui"
)

var version = "v1.13.1"

func main() {
	if len(os.Args) < 2 {
		runMenu()
		return
	}
	cmd := os.Args[1]
	switch cmd {
	case "setup":
		exitOnErr(runSetupCLI(os.Stdout, os.Stdin, os.Args[2:]))
		return
	case "init":
		exitOnErr(runInitCLI(os.Stdout, os.Stdin, os.Args[2:]))
		return
	case "settings":
		exitOnErr(runSettingsCLI(os.Stdout, os.Args[2:]))
		return
	case "dashboard":
		exitOnErr(runDashboardCLI(os.Stdout, os.Args[2:]))
		return
	case "status":
		exitOnErr(runUnifiedStatusCLI(os.Stdout, os.Args[2:]))
		return
	case "lab-probe":
		exitOnErr(runLabProbeCLI(os.Stdout, os.Args[2:]))
		return
	case "automation":
		exitOnErr(runAutomationCLI(os.Stdout, os.Args[2:]))
		return
	case "incidents":
		exitOnErr(runIncidentsCLI(os.Stdout, os.Args[2:]))
		return
	case "inventory":
		exitOnErr(runInventoryCLI(os.Stdout, os.Args[2:]))
		return
	case "dns":
		exitOnErr(runDNSCLI(os.Stdout, os.Args[2:]))
		return
	case "n8n":
		exitOnErr(runN8NCLI(os.Stdout, os.Args[2:]))
		return
	case "fleet":
		exitOnErr(runFleetCLI(os.Stdout, os.Args[2:]))
		return
	case "join":
		exitOnErr(runJoinCLI(os.Stdout, os.Args[2:]))
		return
	case "aio":
		exitOnErr(runAIO(os.Stdout, os.Args[2:]))
		return
	case "benchmark", "capability", "profile", "lab", "agent", "endpoint", "experiment":
		exitOnErr(runAIO(os.Stdout, append([]string{cmd}, os.Args[2:]...)))
		return
	case "tune":
		exitOnErr(runTune(os.Stdout, os.Args[2:]))
		return
	case "remediate":
		exitOnErr(runRemediate(os.Stdout, os.Args[2:], config.Path(extractConfigArg(os.Args[2:]))))
		return
	case "version", "--version", "-v":
		fmt.Println("clivpn " + version)
		return
	case "help", "--help", "-h":
		usage()
		return
	}
	fs := flag.NewFlagSet(cmd, flag.ExitOnError)
	cfgFlag := fs.String("config", "", "config file path")
	demo := fs.Bool("demo", false, "render from demo fixtures")
	since := fs.Duration("since", time.Hour, "lookback window")
	mode := fs.String("mode", "", "override mode: panel|node")
	licenseKey := fs.String("license-key", "", "MaxMind license key for geoip-update")
	asnURL := fs.String("asn-url", "", "direct GeoLite2-ASN.mmdb URL")
	cityURL := fs.String("city-url", "", "direct GeoLite2-City.mmdb URL")
	limit := fs.Int("limit", 20, "max alerts to show")
	asn := fs.Uint("asn", 0, "ASN for subtest")
	province := fs.String("province", "", "province for subtest")
	sampleFile := fs.String("sample-uri-file", "", "sample subscription file for subtest")
	check := fs.Bool("check", false, "update: only check for a newer release")
	verTag := fs.String("version", "", "update: pin a specific release tag (vX.Y.Z)")
	repo := fs.String("repo", "", "update: GitHub owner/repo override")
	proxy := fs.String("proxy", "", "update: HTTP/SOCKS5 proxy URL")
	yes := fs.Bool("yes", false, "skip confirmation prompts")
	purge := fs.Bool("purge", false, "uninstall: also remove config & database")
	_ = fs.Parse(os.Args[2:])

	cfgPath := config.Path(*cfgFlag)

	switch cmd {
	case "matrix":
		exitOnErr(printReport(os.Stdout, cfgPath, *demo, *since, "matrix"))
	case "probes":
		exitOnErr(printReport(os.Stdout, cfgPath, *demo, *since, "probes"))
	case "speed":
		exitOnErr(printReport(os.Stdout, cfgPath, *demo, *since, "speed"))
	case "nodes":
		exitOnErr(printReport(os.Stdout, cfgPath, *demo, *since, "nodes"))
	case "alerts":
		exitOnErr(showAlerts(os.Stdout, cfgPath, *demo, *limit))
	case "ai-analyze":
		exitOnErr(aiAnalyze(os.Stdout, cfgPath, *demo))
	case "learning":
		exitOnErr(runLearningCLI(os.Stdout, os.Args[2:]))
	case "doctor":
		exitOnErr(runDoctor(os.Stdout, cfgPath, *demo))
	case "update":
		exitOnErr(runUpdate(os.Stdout, cfgPath, *check, *verTag, *repo, *proxy, *yes))
	case "uninstall":
		exitOnErr(runUninstall(os.Stdout, *purge, *yes))
	case "menu":
		if *demo {
			fmt.Print(tui.MenuScreen(tui.DemoStatus()))
		} else {
			runMenu()
		}
	case "subtest":
		exitOnErr(subTest(os.Stdout, cfgPath, *demo, uint(*asn), *province, *sampleFile))
	case "test-alert":
		cfg := mustConfig(cfgPath)
		n := notify.New(cfg.Alerts)
		if !n.Configured() {
			exitOnErr(fmt.Errorf("no Telegram/Bale channel configured (menu option 12)"))
		}
		for _, r := range n.TestAlert() {
			if r.Err != nil {
				fmt.Printf("%s: ERROR %v\n", r.Channel, r.Err)
			} else {
				fmt.Printf("%s: HTTP %d (ok=%v)\n", r.Channel, r.StatusCode, r.OK)
			}
		}
	case "sync":
		cfg := mustConfig(cfgPath)
		store, err := storage.Open(cfg.Storage.DBPath)
		exitOnErr(err)
		defer store.Close()
		msg, err := daemon.SyncOnce(cfg, store)
		exitOnErr(err)
		fmt.Println(msg)
	case "daemon":
		cfg := mustConfig(cfgPath)
		if *mode == "panel" || *mode == "node" {
			cfg.Mode = *mode
		}
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		if cfg.Mode == "panel" {
			exitOnErr(daemon.RunPanel(ctx, cfg, cfgPath, version))
		} else {
			exitOnErr(daemon.RunNode(ctx, cfg, version))
		}
	case "geoip-update":
		cfg := mustConfig(cfgPath)
		exitOnErr(geoipUpdate(cfg, *licenseKey, *asnURL, *cityURL))
	case "db-prune-unknown":
		cfg := mustConfig(cfgPath)
		store, err := storage.Open(cfg.Storage.DBPath)
		exitOnErr(err)
		defer store.Close()
		n, err := store.DeleteUnknownISPMetrics()
		exitOnErr(err)
		fmt.Printf("deleted %d unknown-ISP metric row(s) from %s\n", n, cfg.Storage.DBPath)
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n\n", cmd)
		usage()
		os.Exit(2)
	}
}

func usage() {
	fmt.Print(`clivpn ` + version + ` — Unified Zero-Touch Autopilot & Service Reliability for 3x-ui

Usage:
  clivpn setup [--all|--panel|--node|--repair|--resume|--status] [--json]
  clivpn init [--non-interactive] [--deploy-n8n] [--json]
  clivpn fleet <status|list|enroll-token|revoke|upgrade|rollback> [flags]
  clivpn join --panel-url URL [--pin SHA256] [--non-interactive]
  clivpn dashboard [--json]                Unified service, autopilot, ISP & evidence dashboard
  clivpn status [--json]                   Unified system status summary
  clivpn settings [show|set] [flags]       Simplified operator settings & locks
  clivpn doctor                            Unified pre-flight & control-plane diagnostics
  clivpn automation <subcmd>               status|mode|pause|resume|emergency-stop|protect-inbound|freeze|unfreeze|approve|reject|rollback|reconcile|eval
  clivpn n8n <subcmd>                      setup [--deploy --yes|--install]|status|validate|workflows|outbox
  clivpn incidents <subcmd>                list|show|report [--json]
  clivpn inventory <subcmd>                status|sync|drift|inbounds|inbound --node N --id ID|graph [--json]|unmatched
  clivpn dns <subcmd>                      discover|inventory|status|endpoints|records|verify|register-endpoint
  clivpn ai-analyze                        Advisory AI review with offline deterministic fallback
  clivpn learning <subcmd>                 summary|decisions|trends|forecast|sync [--json]
  clivpn remediate <subcmd>                plan|apply|rollback|history|pause|resume|status|reconcile
  clivpn aio|benchmark|agent|endpoint|experiment|capability|profile|lab <subcmd> [flags]
  clivpn menu [--demo]                     Interactive terminal menu
  clivpn matrix|probes|speed|nodes|alerts  Detailed telemetry views
  clivpn tune check|apply|rollback         Kernel BBR/fq/Upload-buffer tuning
  clivpn sync | test-alert | daemon | update | uninstall | subtest | geoip-update | version | help

Examples:
  clivpn setup --all --non-interactive --json
  clivpn fleet status --json
  clivpn benchmark agent list --json

Flags: --config PATH  --demo  --since 1h  --json  --help
`)
}

func exitOnErr(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func mustConfig(path string) *config.Config {
	cfg, err := config.Load(path)
	if err != nil {
		exitOnErr(fmt.Errorf("config %s: %w (run clivpn interactively for first-run setup)", path, err))
	}
	return cfg
}

func printReport(out io.Writer, cfgPath string, demo bool, since time.Duration, kind string) error {
	if demo {
		switch kind {
		case "matrix":
			fmt.Fprint(out, tui.Matrix(tui.DemoCells()))
		case "probes":
			fmt.Fprint(out, tui.Probes(tui.DemoProbes(), tui.DemoInbounds()))
		case "speed":
			fmt.Fprint(out, tui.SpeedRanking(tui.BuildSpeedRows(tui.DemoCells(), tui.DemoInbounds())))
		case "nodes":
			fmt.Fprint(out, tui.Nodes(tui.DemoNodes(), time.Now().Unix()))
		}
		return nil
	}
	cfg, err := config.Load(cfgPath)
	if err != nil {
		return err
	}
	store, err := storage.Open(cfg.Storage.DBPath)
	if err != nil {
		return err
	}
	defer store.Close()
	now := time.Now()
	switch kind {
	case "matrix":
		cells, err := store.Cells(now.Add(-since))
		if err != nil {
			return err
		}
		fmt.Fprint(out, tui.Matrix(cells, cfg.NodeLabels))
	case "probes":
		sums, err := store.ProbeSummaries(now.Add(-6 * time.Hour))
		if err != nil {
			return err
		}
		inbs, _ := store.Inbounds()
		fmt.Fprint(out, tui.Probes(sums, inbs, cfg.NodeLabels))
	case "speed":
		cells, err := store.Cells(now.Add(-since))
		if err != nil {
			return err
		}
		inbs, _ := store.Inbounds()
		fmt.Fprint(out, tui.SpeedRanking(tui.BuildSpeedRows(cells, inbs), cfg.NodeLabels))
	case "nodes":
		nodes, err := store.Nodes()
		if err != nil {
			return err
		}
		fmt.Fprint(out, tui.Nodes(nodes, now.Unix(), cfg.NodeLabels))
	}
	return nil
}

func showAlerts(out io.Writer, cfgPath string, demo bool, limit int) error {
	if demo {
		fmt.Fprint(out, tui.AlertsTable(tui.DemoAlerts(), time.Now()))
		return nil
	}
	cfg, err := config.Load(cfgPath)
	if err != nil {
		return err
	}
	store, err := storage.Open(cfg.Storage.DBPath)
	if err != nil {
		return err
	}
	defer store.Close()
	recs, err := store.Alerts(limit)
	if err != nil {
		return err
	}
	fmt.Fprint(out, tui.AlertsTable(recs, time.Now()))
	return nil
}

func subTest(out io.Writer, cfgPath string, demo bool, asn uint, province, sampleFile string) error {
	var rankings []storage.Ranking
	var inbs []storage.Inbound
	var nodes []storage.Node
	sample := subproxy.DemoSample()
	if demo {
		rankings, inbs, nodes = subproxy.DemoRankings(), subproxy.DemoInbounds(), subproxy.DemoNodes()
		asn, province = 197207, "Tehran"
	} else {
		cfg, err := config.Load(cfgPath)
		if err != nil {
			return err
		}
		store, err := storage.Open(cfg.Storage.DBPath)
		if err != nil {
			return err
		}
		defer store.Close()
		if asn == 0 {
			return fmt.Errorf("subtest requires --asn (or --demo)")
		}
		rankings, _ = store.Rankings(asn, province, time.Now())
		if len(rankings) == 0 && province != "" {
			rankings, _ = store.Rankings(asn, "", time.Now())
		}
		inbs, _ = store.Inbounds()
		nodes, _ = store.Nodes()
		if sampleFile != "" {
			b, err := os.ReadFile(sampleFile)
			if err != nil {
				return err
			}
			sample = string(b)
		}
	}
	fmt.Fprintf(out, "Dry-run for AS%d (%s)\n", asn, province)
	if len(rankings) == 0 {
		fmt.Fprintln(out, "No valid (non-expired) rankings: subscription would pass through untouched.")
		fmt.Fprintln(out, "\n--- BEFORE (unchanged) ---\n"+sample)
		return nil
	}
	after := subproxy.Reorder([]byte(sample), subproxy.BuildMatcher(rankings, inbs, nodes))
	fmt.Fprintf(out, "Rankings: %d entries\n", len(rankings))
	fmt.Fprintln(out, "\n--- BEFORE ---\n"+sample)
	fmt.Fprintln(out, "\n--- AFTER (reordered, no link deleted) ---\n"+string(after))
	return nil
}

func runMenu() {
	cfgPath := config.Path("")
	if !config.Exists(cfgPath) {
		cfg, err := config.Wizard(os.Stdin, os.Stdout)
		exitOnErr(err)
		exitOnErr(config.Save(cfgPath, cfg))
		fmt.Println("config saved to", cfgPath)
	}
	cfg := mustConfig(cfgPath)

	report := func(kind string) string {
		var b strings.Builder
		if err := printReport(&b, cfgPath, false, time.Hour, kind); err != nil {
			return "error: " + err.Error()
		}
		return b.String()
	}

	h := tui.MenuHandlers{
		Matrix: func() string { return report("matrix") },
		Probes: func() string { return report("probes") },
		Speed:  func() string { return report("speed") },
		Nodes:  func() string { return report("nodes") },
		Sync: func() string {
			store, err := storage.Open(cfg.Storage.DBPath)
			if err != nil {
				return "error: " + err.Error()
			}
			defer store.Close()
			msg, err := daemon.SyncOnce(cfg, store)
			if err != nil {
				return "sync failed: " + err.Error()
			}
			return msg
		},
		JoinCmd: func() string { return joinCommands(cfg) },
		Service: func(action string) string {
			switch action {
			case "start", "stop", "restart", "status":
				out, err := exec.Command("systemctl", action, "clivpn").CombinedOutput()
				if err != nil {
					return string(out) + "\n" + err.Error()
				}
				if len(out) == 0 {
					return "ok"
				}
				return string(out)
			case "logs":
				out, _ := exec.Command("journalctl", "-u", "clivpn", "-n", "50", "--no-pager").CombinedOutput()
				return string(out)
			default:
				return "unknown action"
			}
		},
		Uninstall: func(purge bool, confirm string) string {
			if confirm != "yes" {
				return "uninstall cancelled"
			}
			var b strings.Builder
			if err := runUninstall(&b, purge, true); err != nil {
				return "error: " + err.Error()
			}
			return b.String()
		},
		Status: func() tui.StatusInfo { return gatherStatus(cfg) },
		Update: func() string {
			var b strings.Builder
			if err := runUpdate(&b, cfgPath, false, "", "", "", false); err != nil {
				return "error: " + err.Error()
			}
			return b.String()
		},
		Alerts: func() string {
			var b strings.Builder
			if err := showAlerts(&b, cfgPath, false, 20); err != nil {
				return "error: " + err.Error()
			}
			return b.String()
		},
		SubProxy: func() string {
			var b strings.Builder
			fmt.Fprintf(&b, "sub_proxy: enabled=%v listen=%s upstream=%s\n\n",
				cfg.SubProxy.Enabled, cfg.SubProxy.ListenAddr, cfg.SubProxy.UpstreamBaseURL)
			if err := subTest(&b, cfgPath, true, 0, "", ""); err != nil {
				return b.String() + "error: " + err.Error()
			}
			return b.String()
		},
		ConfigAlerts: func() string {
			r := bufio.NewReader(os.Stdin)
			ask := func(prompt, cur string) string {
				fmt.Printf("%s [%s]: ", prompt, cur)
				line, _ := r.ReadString('\n')
				line = strings.TrimSpace(line)
				if line == "" {
					return cur
				}
				return line
			}
			updated := *cfg
			updated.Alerts.Telegram.BotToken = ask("Telegram bot token", cfg.Alerts.Telegram.BotToken)
			updated.Alerts.Telegram.ChatID = ask("Telegram chat ID", cfg.Alerts.Telegram.ChatID)
			updated.Alerts.Telegram.ProxyURL = ask("Telegram proxy URL (optional)", cfg.Alerts.Telegram.ProxyURL)
			updated.Alerts.Telegram.APIBaseURL = ask("Telegram API base URL / mirror (optional)", cfg.Alerts.Telegram.APIBaseURL)
			enabledText := ask("Interactive Telegram bot (true/false)", strconv.FormatBool(cfg.TelegramBot.Enabled))
			enabled, err := strconv.ParseBool(enabledText)
			if err != nil {
				return "invalid interactive bot enabled value; config not saved"
			}
			adminText := make([]string, 0, len(cfg.TelegramBot.AdminChatIDs))
			for _, id := range cfg.TelegramBot.AdminChatIDs {
				adminText = append(adminText, strconv.FormatInt(id, 10))
			}
			adminValue := ask("Telegram bot admin chat IDs (comma-separated, '-'=alert chat only)", strings.Join(adminText, ","))
			var adminIDs []int64
			if adminValue != "" && adminValue != "-" {
				for _, raw := range strings.Split(adminValue, ",") {
					id, parseErr := strconv.ParseInt(strings.TrimSpace(raw), 10, 64)
					if parseErr != nil || id == 0 {
						return "invalid Telegram admin chat ID; config not saved"
					}
					adminIDs = append(adminIDs, id)
				}
			}
			updated.TelegramBot.Enabled = enabled
			updated.TelegramBot.AdminChatIDs = adminIDs
			updated.Alerts.Bale.BotToken = ask("Bale bot token", cfg.Alerts.Bale.BotToken)
			updated.Alerts.Bale.ChatID = ask("Bale chat ID", cfg.Alerts.Bale.ChatID)
			language := ask("Language (fa/en)", cfg.TelegramBot.Language)
			if language != "fa" && language != "en" {
				return "language must be fa or en; config not saved"
			}
			updated.Alerts.Language = language
			updated.TelegramBot.Language = language
			if err := config.Save(cfgPath, &updated); err != nil {
				return "save failed: " + err.Error()
			}
			*cfg = updated
			return "Telegram/Bale alerts and interactive bot saved. Restart clivpn service, then run 'clivpn test-alert' and open /start in Telegram."
		},
		Rankings: func() string {
			store, err := storage.Open(cfg.Storage.DBPath)
			if err != nil {
				return "error: " + err.Error()
			}
			defer store.Close()
			rs, _ := store.AllRankings(time.Now())
			return tui.RankingsTable(rs, time.Now())
		},
		AI: func() string {
			var b strings.Builder
			if err := aiAnalyze(&b, cfgPath, false); err != nil {
				return "error: " + err.Error()
			}
			return b.String()
		},
		Remediate: func(action string) string {
			var b strings.Builder
			if err := runRemediate(&b, strings.Fields(action), cfgPath); err != nil {
				return "error: " + err.Error()
			}
			return b.String()
		},
		Doctor: func() string {
			var b strings.Builder
			if err := runDoctor(&b, cfgPath, false); err != nil {
				return "error: " + err.Error()
			}
			return b.String()
		},
	}
	tui.RunMenu(os.Stdin, os.Stdout, h)
}

func joinCommands(cfg *config.Config) string {
	store, err := storage.Open(cfg.Storage.DBPath)
	if err != nil {
		return "error: " + err.Error()
	}
	defer store.Close()
	nodes, _ := store.Nodes()
	panelURL := daemon.PanelExternalURL(cfg)
	pin, _ := xuisync.CertFingerprint(filepath.Join(filepath.Dir(config.Path("")), "tls.crt"))
	now := time.Now().UTC()
	var b strings.Builder
	count := 0
	for _, n := range nodes {
		if n.ID == cfg.Panel.NodeID || n.ID == "master" {
			continue
		}
		rawTok, tokHash, enrID, gerr := xuisync.GenerateToken(xuisync.EnrollmentTokenPrefix)
		if gerr != nil {
			continue
		}
		if cerr := store.CreateNodeEnrollment(storage.NodeEnrollmentRecord{
			ID:        enrID,
			NodeID:    n.ID,
			TokenHash: tokHash,
			CreatedBy: "tui",
			CreatedAt: now,
			ExpiresAt: now.Add(30 * time.Minute),
		}); cerr != nil {
			continue
		}
		fmt.Fprintf(&b, "node %s (single-use enrollment token, expires 30m):\n  %s\n", n.ID, xuisync.JoinCommand(panelURL, n.ID, rawTok, pin))
		count++
	}
	if count == 0 {
		return "no remote nodes known yet — run 'clivpn sync' or 'clivpn fleet enroll-token --node-id <id>'"
	}
	return b.String()
}

func runJoinCLI(out io.Writer, args []string) error {
	const joinUsageText = `clivpn join — enroll or configure a remote Node securely

Usage:
  CLIVPN_ENROLL_TOKEN=clivpn_enr_... clivpn join --panel-url https://PANEL:8443 --node-id node-2 [--pin SHA256]
  clivpn join --panel-url https://PANEL:8443 --node-id node-2 --enroll-token-file /etc/clivpn/enroll.tok [--pin SHA256]
`
	fs := flag.NewFlagSet("join", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	cfgFlag := fs.String("config", "", "config file path")
	panelURL := fs.String("panel-url", "", "panel HTTPS URL")
	nodeID := fs.String("node-id", "", "node identifier")
	token := fs.String("token", "", "bound node token (prefer CLIVPN_TOKEN / --token-file)")
	enrollTokenFile := fs.String("enroll-token-file", "", "file containing single-use enrollment token")
	tokenFile := fs.String("token-file", "", "file containing bound node token")
	pin := fs.String("pin", "", "panel TLS SHA-256 certificate pin")
	force := fs.Bool("force", false, "re-enroll even if node identity already exists")
	if shown, err := parseFlagsOrHelp(fs, args, out, joinUsageText); err != nil {
		return err
	} else if shown {
		return nil
	}
	cfgPath := config.Path(*cfgFlag)
	if !*force && config.Exists(cfgPath) {
		if existing, err := config.Load(cfgPath); err == nil && existing.Mode == "node" && existing.Node.NodeID != "" && existing.Node.Token != "" {
			fmt.Fprintf(out, "existing node identity preserved (node_id=%s at %s; use --force to re-enroll)\n", existing.Node.NodeID, cfgPath)
			return nil
		}
	}
	pURL := strings.TrimSpace(*panelURL)
	nid := strings.TrimSpace(*nodeID)
	if pURL == "" || nid == "" {
		return fmt.Errorf("join requires --panel-url and --node-id")
	}
	enrollTok := strings.TrimSpace(os.Getenv("CLIVPN_ENROLL_TOKEN"))
	if strings.TrimSpace(*enrollTokenFile) != "" {
		raw, err := os.ReadFile(strings.TrimSpace(*enrollTokenFile))
		if err != nil {
			return fmt.Errorf("read enroll token file: %w", err)
		}
		enrollTok = strings.TrimSpace(string(raw))
	}
	boundTok := strings.TrimSpace(*token)
	if boundTok == "" {
		boundTok = strings.TrimSpace(os.Getenv("CLIVPN_TOKEN"))
	}
	if strings.TrimSpace(*tokenFile) != "" {
		raw, err := os.ReadFile(strings.TrimSpace(*tokenFile))
		if err != nil {
			return fmt.Errorf("read token file: %w", err)
		}
		boundTok = strings.TrimSpace(string(raw))
	}
	if boundTok == "" && enrollTok != "" {
		if strings.HasPrefix(enrollTok, xuisync.EnrollmentTokenPrefix) {
			client := xuisync.NewNodeClient(pURL, "", *pin)
			client.SetMetadata(version, runtime.GOARCH, runtime.GOOS+"/"+runtime.GOARCH)
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			resp, err := client.EnrollCtx(ctx, xuisync.EnrollmentRequest{
				NodeID:       nid,
				EnrollToken:  enrollTok,
				AgentVersion: version,
				Arch:         runtime.GOARCH,
				OSInfo:       runtime.GOOS + "/" + runtime.GOARCH,
				Capabilities: []string{"af_packet", "hmac_health", "staged_upgrade"},
			})
			cancel()
			if err != nil {
				return fmt.Errorf("node enrollment failed: %w", err)
			}
			boundTok = resp.NodeToken
		} else {
			boundTok = enrollTok
		}
	}
	if boundTok == "" {
		return fmt.Errorf("provide CLIVPN_ENROLL_TOKEN, --enroll-token-file, CLIVPN_TOKEN, or --token-file")
	}
	cfg := config.Default()
	cfg.Mode = "node"
	cfg.Node.PanelURL = pURL
	cfg.Node.NodeID = nid
	cfg.Node.Token = boundTok
	cfg.Node.PinSHA256 = strings.TrimSpace(*pin)
	if err := config.Save(cfgPath, cfg); err != nil {
		return err
	}
	fmt.Fprintf(out, "node enrolled and config written (0600) to %s\n", cfgPath)
	return nil
}

func geoipUpdate(cfg *config.Config, licenseKey, asnURL, cityURL string) error {
	if err := os.MkdirAll(filepath.Dir(cfg.GeoIP.ASNPath), 0o755); err != nil {
		return err
	}
	get := func(url, dest string) error {
		resp, err := http.Get(url)
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return fmt.Errorf("download %s: HTTP %d", url, resp.StatusCode)
		}
		if strings.HasSuffix(url, ".tar.gz") || strings.Contains(url, "suffix=tar.gz") {
			return extractMMDB(resp.Body, dest)
		}
		f, err := os.Create(dest)
		if err != nil {
			return err
		}
		defer f.Close()
		_, err = io.Copy(f, resp.Body)
		return err
	}
	switch {
	case asnURL != "" || cityURL != "":
		if asnURL != "" {
			if err := get(asnURL, cfg.GeoIP.ASNPath); err != nil {
				return err
			}
		}
		if cityURL != "" {
			if err := get(cityURL, cfg.GeoIP.CityPath); err != nil {
				return err
			}
		}
	case licenseKey != "":
		base := "https://download.maxmind.com/app/geoip_download?edition_id=%s&license_key=%s&suffix=tar.gz"
		if err := get(fmt.Sprintf(base, "GeoLite2-ASN", licenseKey), cfg.GeoIP.ASNPath); err != nil {
			return err
		}
		if err := get(fmt.Sprintf(base, "GeoLite2-City", licenseKey), cfg.GeoIP.CityPath); err != nil {
			return err
		}
	default:
		fmt.Println("GeoLite2 MMDB files not configured. Options:")
		fmt.Println("  clivpn geoip-update --license-key YOUR_MAXMIND_KEY")
		fmt.Println("  clivpn geoip-update --asn-url URL --city-url URL")
		fmt.Println("Until then the collector runs in fallback mode (ISP=unknown).")
		return nil
	}
	r, _ := geoip.NewResolver(cfg.GeoIP.ASNPath, cfg.GeoIP.CityPath)
	defer r.Close()
	if !r.HasData() {
		return fmt.Errorf("MMDB files still not readable after update")
	}
	fmt.Println("GeoIP databases updated.")
	return nil
}

func extractMMDB(r io.Reader, dest string) error {
	gz, err := gzip.NewReader(r)
	if err != nil {
		return err
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
		if strings.HasSuffix(hdr.Name, ".mmdb") {
			f, err := os.Create(dest)
			if err != nil {
				return err
			}
			if _, err := io.Copy(f, tr); err != nil {
				f.Close()
				return err
			}
			return f.Close()
		}
	}
	return fmt.Errorf("no .mmdb found in archive")
}
