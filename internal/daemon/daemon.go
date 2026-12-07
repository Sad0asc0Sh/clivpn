// Package daemon orchestrates panel and node runtime modes.
package daemon

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"clivpn/internal/ai"
	"clivpn/internal/analyzer"
	"clivpn/internal/automation"
	"clivpn/internal/benchmark/evidence"
	"clivpn/internal/benchmark/scheduler"
	"clivpn/internal/capability"
	"clivpn/internal/collector"
	"clivpn/internal/config"
	"clivpn/internal/dashboard"
	"clivpn/internal/doctor"
	"clivpn/internal/geoip"
	"clivpn/internal/lifecycle"
	"clivpn/internal/mcp"
	"clivpn/internal/notify"
	"clivpn/internal/orchestration"
	"clivpn/internal/remediate"
	"clivpn/internal/storage"
	"clivpn/internal/subproxy"
	xuisync "clivpn/internal/sync"
	"clivpn/internal/tgbot"
	"clivpn/internal/updater"
	"clivpn/internal/xui"
)

// SyncOnce pulls inbounds and nodes from 3x-ui into the local store.
func SyncOnce(cfg *config.Config, store *storage.Store) (string, error) {
	c, err := xui.NewClient(cfg.Panel.XUIURL, cfg.Panel.APIToken, cfg.Panel.Username, cfg.Panel.Password)
	if err != nil {
		return "", err
	}
	if err := c.Login(); err != nil {
		return "", err
	}
	inbs, err := c.ListInbounds()
	if err != nil {
		return "", err
	}
	nodeID := cfg.Panel.NodeID
	if nodeID == "" {
		nodeID = "master"
	}
	sinbs := make([]storage.Inbound, 0, len(inbs))
	for _, i := range inbs {
		sinbs = append(sinbs, storage.Inbound{
			ID: i.ID, NodeID: nodeID, Port: i.Port, Protocol: i.Protocol,
			Transport: i.Transport, Security: i.Security, Tag: i.Tag, Direct: i.Direct,
		})
	}
	if err := store.UpsertInbounds(sinbs); err != nil {
		return "", err
	}
	nodes, err := c.ListNodes()
	if err != nil {
		return "", err
	}
	for _, n := range nodes {
		_ = store.UpsertPanelDiscoveredNode(n.ID, n.Name, n.Addr, n.Online, time.Now().UTC())
	}
	mcp := c.MCPStatus()
	return fmt.Sprintf("synced %d inbounds, %d nodes from 3x-ui; MCP endpoint: %s", len(inbs), len(nodes), mcp), nil
}

func metasFor(inbs []storage.Inbound, nodeID string) []collector.InboundMeta {
	var out []collector.InboundMeta
	for _, i := range inbs {
		if i.NodeID != nodeID {
			continue
		}
		out = append(out, collector.InboundMeta{
			NodeID: i.NodeID, InboundID: i.ID, Port: i.Port,
			Protocol: i.Protocol, Transport: i.Transport, Security: i.Security,
		})
	}
	return out
}

// loadTokens returns the token -> nodeID map used by PanelAPI authentication.
// The persisted settings["node_tokens"] map is nodeID -> token (as written by
// joinCommands/SaveTokens), so it is inverted here cleanly.
func loadTokens(store *storage.Store) map[string]string {
	raw, _ := store.Setting("node_tokens")
	byNode := map[string]string{}
	if raw != "" {
		_ = json.Unmarshal([]byte(raw), &byNode)
	}
	byToken := make(map[string]string, len(byNode))
	for nodeID, tok := range byNode {
		byToken[tok] = nodeID
	}
	return byToken
}

// SaveTokens persists the nodeID -> token map and hashes entries into node_credentials.
func SaveTokens(store *storage.Store, m map[string]string) error {
	b, _ := json.Marshal(m)
	if err := store.SetSetting("node_tokens", string(b)); err != nil {
		return err
	}
	_, _ = MigrateLegacyNodeTokens(store)
	return nil
}

// MigrateLegacyNodeTokens idempotently hashes any legacy plaintext
// settings["node_tokens"] entries into SQLite node_credentials so existing
// v1.9.x nodes keep authenticating immediately without manual re-enrollment.
func MigrateLegacyNodeTokens(store *storage.Store) (int, error) {
	if store == nil {
		return 0, nil
	}
	raw, _ := store.Setting("node_tokens")
	if strings.TrimSpace(raw) == "" {
		return 0, nil
	}
	byNode := map[string]string{}
	if err := json.Unmarshal([]byte(raw), &byNode); err != nil {
		return 0, err
	}
	migrated := 0
	now := time.Now().UTC()
	for nodeID, tok := range byNode {
		nodeID = strings.TrimSpace(nodeID)
		tok = strings.TrimSpace(tok)
		if nodeID == "" || tok == "" {
			continue
		}
		th := xuisync.HashToken(tok)
		if _, err := store.LookupActiveNodeCredentialByHash(th); err == nil {
			continue
		}
		if err := store.InsertNodeCredential(storage.NodeCredentialRecord{
			KeyID:     "legacy_" + th[:10],
			NodeID:    nodeID,
			TokenHash: th,
			CreatedAt: now,
		}); err == nil {
			migrated++
		}
	}
	return migrated, nil
}

// assignmentsFor returns the inbounds assigned to a node. When none are
// explicitly tagged with nid (common in 3x-ui multi-node panels that replicate
// inbounds under "master"), it falls back to all inbounds so remote nodes
// monitor every port instead of receiving an empty assignment.
func assignmentsFor(inbs []storage.Inbound, nid string) []xuisync.Assignment {
	var out []xuisync.Assignment
	for _, i := range inbs {
		if i.NodeID == nid {
			out = append(out, xuisync.Assignment{InboundID: i.ID, Port: i.Port, Protocol: i.Protocol, Transport: i.Transport, Security: i.Security})
		}
	}
	if len(out) == 0 {
		for _, i := range inbs {
			out = append(out, xuisync.Assignment{InboundID: i.ID, Port: i.Port, Protocol: i.Protocol, Transport: i.Transport, Security: i.Security})
		}
	}
	return out
}

// PanelExternalURL guesses the reachable panel URL for join commands.
func PanelExternalURL(cfg *config.Config) string {
	port := "8443"
	if _, p, err := net.SplitHostPort(cfg.Panel.Listen); err == nil && p != "" {
		port = p
	}
	host := "PANEL_IP"
	if conn, err := net.Dial("udp", "8.8.8.8:80"); err == nil {
		host = conn.LocalAddr().(*net.UDPAddr).IP.String()
		conn.Close()
	}
	return "https://" + net.JoinHostPort(host, port)
}

// RunPanel runs the master-panel daemon. The optional version is displayed in
// the Telegram dashboard and defaults to the current release.
func RunPanel(ctx context.Context, cfg *config.Config, cfgPath string, versions ...string) error {
	panelVersion := "v1.10.0"
	if len(versions) > 0 && versions[0] != "" {
		panelVersion = versions[0]
	}
	store, err := storage.Open(cfg.Storage.DBPath)
	if err != nil {
		return err
	}
	defer store.Close()
	resolver, _ := geoip.NewResolver(cfg.GeoIP.ASNPath, cfg.GeoIP.CityPath)
	defer resolver.Close()

	var syncMu sync.Mutex
	syncNow := func(context.Context) (string, error) {
		syncMu.Lock()
		defer syncMu.Unlock()
		return SyncOnce(cfg, store)
	}
	msg, err := syncNow(ctx)
	if err != nil {
		fmt.Fprintf(os.Stderr, "warning: initial 3x-ui sync failed: %v\n", err)
	} else {
		fmt.Println(msg)
	}

	// --- Milestone 1: crash recovery and startup reconciliation ---
	// Interrupted or ambiguous remediation operations are resolved against the
	// live remote state before any new mutation can be prepared. An unresolved
	// mutation is never replayed automatically.
	// One MCP client per process: the remediation engine and the status probe share it.
	mcpClient := mcp.NewClient(cfg.Panel.XUIURL, cfg.Panel.APIToken, nil)
	recoveryEngine := remediate.New(store, mcpClient, cfg.Remediation)
	if reconciled, rerr := recoveryEngine.Reconcile(ctx); rerr != nil {
		fmt.Fprintf(os.Stderr, "remediation startup reconciliation: %v\n", rerr)
	} else if len(reconciled) > 0 {
		for _, op := range reconciled {
			fmt.Fprintf(os.Stderr, "remediation reconciled: %s %s/%d %s -> %s\n",
				op.OperationID, op.NodeID, op.InboundID, op.Action, op.State)
		}
	}

	nodeID := cfg.Panel.NodeID
	if nodeID == "" {
		nodeID = "master"
	}
	api := &xuisync.PanelAPI{
		Store:                store,
		Tokens:               loadTokens(store),
		PanelVersion:         panelVersion,
		MinCompatibleVersion: xuisync.DefaultMinCompatibleNodeVersion,
		Assign: func(nid string) []xuisync.Assignment {
			inbs, _ := store.Inbounds()
			return assignmentsFor(inbs, nid)
		},
	}
	if exe, err := os.Executable(); err == nil {
		api.BinaryPath = exe
	}

	// --- Milestone 2: read-only benchmark evidence API & bounded scheduler (disabled by default) ---
	benchSched := scheduler.New(store, cfg.Benchmark.Scheduler, time.Now)
	if cfg.Benchmark.Enabled {
		if nRec, rerr := benchSched.Recover(ctx); rerr != nil {
			fmt.Fprintf(os.Stderr, "benchmark recovery: %v\n", rerr)
		} else if nRec > 0 {
			fmt.Fprintf(os.Stderr, "benchmark recovered %d expired job lease(s)\n", nRec)
		}
		api.BenchmarkHandler = evidence.NewPanelHandler(store, benchSched, resolver, cfg.Benchmark).Handler()
		if cfg.Benchmark.Scheduler.Enabled {
			br := lifecycle.EvaluateBenchmarkReadiness(cfg, store, time.Now().UTC())
			if !br.ReadyForScheduling {
				fmt.Fprintf(os.Stderr, "benchmark scheduler deferred (prerequisites missing: %s)\n", strings.Join(br.Prerequisites, "; "))
			} else {
				go func() {
					if err := benchSched.Run(ctx); err != nil {
						fmt.Fprintf(os.Stderr, "benchmark scheduler: %v\n", err)
					}
				}()
				defer benchSched.Shutdown()
			}
		}
	}

	certDir := filepath.Dir(cfgPath)
	certPath, keyPath, err := xuisync.EnsureSelfSigned(certDir)
	if err != nil {
		return fmt.Errorf("panel TLS: %w", err)
	}
	if pin, err := xuisync.CertFingerprint(certPath); err == nil {
		fmt.Println("panel TLS pin (sha256):", pin)
	}

	srv := &http.Server{
		Addr:              cfg.Panel.Listen,
		Handler:           api.Handler(),
		TLSConfig:         &tls.Config{MinVersion: tls.VersionTLS12},
		ReadHeaderTimeout: 15 * time.Second,
		ReadTimeout:       60 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       120 * time.Second,
	}
	go func() {
		if err := srv.ListenAndServeTLS(certPath, keyPath); err != nil && err != http.ErrServerClosed {
			fmt.Fprintf(os.Stderr, "panel API: %v\n", err)
		}
	}()
	defer shutdownHTTPServer(srv, 10*time.Second)

	var col *collector.Collector
	if cfg.Panel.LocalCollect {
		inbs, _ := store.Inbounds()
		col = collector.New(nodeID, resolver, metasFor(inbs, nodeID))
		col.SetInterface(cfg.Collector.Interface)
		col.SetCountryFilter(cfg.Collector.TargetCountries, cfg.Collector.IncludeAllCountries)
		col.OnFlush = func(buckets []collector.BucketSnapshot, events []collector.ProbeEvent, st collector.Stats) {
			_ = store.MergeBuckets(toStorageBuckets(buckets))
			_ = store.InsertProbeEvents(toStorageEvents(events))
			_ = store.UpsertNode(storage.Node{
				ID: nodeID, Name: nodeID, Addr: "local", LastHeartbeat: time.Now(), Online: true,
				PortsObserved: st.PortsObserved, PPS: st.PPS, CollectorStatus: st.Status,
				ScannerPacketsFiltered: st.ScannerPacketsFiltered,
			})
		}
		go func() {
			if err := col.Run(ctx); err != nil {
				fmt.Fprintf(os.Stderr, "local collector: %v\n", err)
			}
		}()
	}

	// --- Phase 2: anomaly engine, alerting, smart sub proxy ---
	notifier := notify.New(cfg.Alerts)
	notifier.SetNodeLabels(cfg.NodeLabels)
	notifier.SetCooldownStore(store) // Phase 3: cooldowns survive restarts
	az := analyzer.New(analyzer.Config{
		MinSamples:  cfg.Analyzer.MinSamples,
		HistoryDays: cfg.Analyzer.HistoryDays,
	}, analyzer.StorageBaseline(store, cfg.Analyzer.HistoryDays))

	if cfg.SubProxy.Enabled {
		sp, err := subproxy.New(cfg.SubProxy, resolver, store)
		if err != nil {
			return fmt.Errorf("sub_proxy: %w", err)
		}
		spSrv := &http.Server{
			Addr:              cfg.SubProxy.ListenAddr,
			Handler:           sp.Handler(),
			ReadHeaderTimeout: 15 * time.Second,
			ReadTimeout:       60 * time.Second,
			WriteTimeout:      60 * time.Second,
			IdleTimeout:       120 * time.Second,
		}
		go func() {
			var err error
			if cfg.SubProxy.TLSCert != "" && cfg.SubProxy.TLSKey != "" {
				err = spSrv.ListenAndServeTLS(cfg.SubProxy.TLSCert, cfg.SubProxy.TLSKey)
			} else {
				err = spSrv.ListenAndServe()
			}
			if err != nil && err != http.ErrServerClosed {
				fmt.Fprintf(os.Stderr, "sub_proxy: %v\n", err)
			}
		}()
		defer shutdownHTTPServer(spSrv, 10*time.Second)
		fmt.Println("smart sub proxy listening on", cfg.SubProxy.ListenAddr)
	}

	// --- Milestone 5/6: unified autopilot control plane ---
	// One shared assembly: one DNS engine, one n8n client, one advisor, one pause reader.
	rt, rtErr := automation.NewRuntime(cfg, store)
	if rtErr != nil {
		return rtErr
	}
	rt.SetConfigPath(cfgPath)
	defer func() { _ = rt.Close() }()
	for _, w := range rt.Warnings {
		fmt.Fprintf(os.Stderr, "warning: %s\n", w)
	}
	advisor := rt.Advisor
	orch := rt.Orchestrator

	// NewRuntime attaches the shared remediation and benchmark pause hooks to orch.

	// Routine non-destructive startup reconciliation (legacy token hash migration,
	// interrupted ops/lab/outbox recovery, workflow/mode checks, per-entry capability
	// TTL refresh, stale-node sweep, deduplicated action-only alerts).
	if cfg.Automation.Enabled && cfg.DNSManager.Enabled && rt.DNS != nil {
		if rerr := orch.Reconcile(ctx); rerr != nil {
			fmt.Fprintf(os.Stderr, "warning: automation startup reconciliation: %v\n", rerr)
		}
	}
	reconcileSum := RunStartupReconciliation(ctx, cfg, cfgPath, store, orch, mcpClient, panelVersion, ReconcileDeps{
		Notifier: notifier,
	})
	api.SetTokens(loadTokens(store))
	if reconcileSum.RecoveredOutbox > 0 {
		fmt.Fprintf(os.Stderr, "recovered %d stuck n8n outbox dispatch(es)\n", reconcileSum.RecoveredOutbox)
	}
	if cfg.Automation.Enabled {
		go func() {
			// Settle delay avoids startup storms across rapid restarts.
			select {
			case <-ctx.Done():
				return
			case <-time.After(5 * time.Second):
			}
			if _, aerr := orch.RunCycle(ctx); aerr != nil {
				fmt.Fprintf(os.Stderr, "startup automation cycle: %s\n", orchestration.RedactString(aerr.Error()))
			}
		}()
	}

	if rt.N8N != nil && cfg.N8N.Enabled && strings.TrimSpace(cfg.N8N.CallbackListen) != "" {
		cbHandler := orchestration.NewCallbackHandler(cfg.N8N, store, rt.N8N, orch.HandleN8NCallback, nil)
		if cbSrv, hasTLS, cerr := orchestration.NewCallbackHTTPServer(cfg.N8N, cbHandler); cerr != nil {
			fmt.Fprintf(os.Stderr, "warning: n8n callback listener disabled (%v)\n", cerr)
		} else {
			go func() {
				var serr error
				if hasTLS {
					serr = cbSrv.ListenAndServeTLS(cfg.N8N.CallbackTLSCert, cfg.N8N.CallbackTLSKey)
				} else {
					serr = cbSrv.ListenAndServe()
				}
				if serr != nil && serr != http.ErrServerClosed {
					fmt.Fprintf(os.Stderr, "n8n callback server: %v\n", serr)
				}
			}()
			defer shutdownHTTPServer(cbSrv, 10*time.Second)
		}
	}

	// --- Phase 5: outbound-only interactive Telegram control panel ---
	if cfg.TelegramBotEnabled() {
		botCfg := tgbot.FromConfig(cfg)
		botCfg.Version = panelVersion
		bot, botErr := tgbot.New(botCfg, tgbot.Dependencies{
			Config:      cfg,
			Store:       store,
			Remediation: recoveryEngine,
			Advisor:     advisor,
			AIInput: func() (ai.Input, error) {
				obj, _ := store.Setting("operator_performance_objective")
				if strings.TrimSpace(obj) == "" {
					obj = cfg.Objective()
				}
				return automation.BuildAIInput(store, time.Hour, obj), nil
			},
			Dashboard:        func(ctx context.Context) dashboard.Model { return rt.BuildDashboard(ctx, panelVersion) },
			Objective:        cfg.Objective(),
			BenchmarkConfig:  cfg.Benchmark,
			BenchmarkStop:    benchSched.StopActiveJobs,
			CapabilityConfig: cfg.Capability,
			LabConfig:        cfg.Lab,
			Automation:       orch,
			AutomationConfig: cfg.Automation,
			DNSConfig:        cfg.DNSManager,
			N8NConfig:        cfg.N8N,
			N8NHealth:        rt.N8NHealth,
			Readiness:        rt.Readiness,
			ConfigPath:       cfgPath,
			AIConfig:         cfg.AI,
			SubProxyConfig:   cfg.SubProxy,
			Notifications:    cfg.OperatorSettings().Notifications,
			Doctor:           func(ctx context.Context) []doctor.Check { return doctor.RunWithStore(ctx, cfg, store, cfgPath) },
			Sync:             syncNow,
			Repair: func(rctx context.Context, action string) (string, error) {
				switch action {
				case "reconcile_n8n", "verify_setup":
					sum := RunStartupReconciliation(rctx, cfg, cfgPath, store, orch, mcpClient, panelVersion, ReconcileDeps{Notifier: notifier})
					return fmt.Sprintf("startup_reconcile: workflows=%v templates=%d migrated=%d swept=%d",
						sum.WorkflowsReconciled, sum.TemplatesInstalled, sum.MigratedLegacyTokens, sum.SweptNodes), nil
				case "refresh_caps":
					refreshCapabilityInventory(rctx, cfg, store, mcpClient, true)
					return "capability inventory refreshed", nil
				case "sync_mode":
					if orch == nil {
						return "", fmt.Errorf("automation controller unavailable")
					}
					ms, err := orch.SyncModeToConfig("tg-repair")
					if err != nil {
						return "", err
					}
					return fmt.Sprintf("mode=%s synchronized", ms.EffectiveMode), nil
				case "sweep_nodes":
					n, err := store.SweepStaleNodes(time.Now().UTC(), storage.NodeStaleThreshold, xuisync.DefaultMinCompatibleNodeVersion)
					if err != nil {
						return "", err
					}
					return fmt.Sprintf("swept %d stale/incompatible node(s)", n), nil
				default:
					return "", fmt.Errorf("unknown repair action %q", action)
				}
			},
			MCPStatus: func(ctx context.Context) string {
				if _, err := mcpClient.Initialize(ctx); err != nil {
					switch {
					case errors.Is(err, mcp.ErrDisabled):
						return "disabled"
					case errors.Is(err, mcp.ErrUnauthorized):
						return "unauthorized"
					default:
						return "error"
					}
				}
				return "enabled"
			},
		})
		if botErr != nil {
			fmt.Fprintf(os.Stderr, "telegram bot: %v\n", botErr)
		} else {
			botCtx, stopBot := context.WithCancel(ctx)
			botDone := make(chan struct{})
			bot.OnError = func(err error) { fmt.Fprintf(os.Stderr, "telegram bot: %v\n", err) }
			go func() {
				defer close(botDone)
				_ = bot.Run(botCtx)
			}()
			defer func() {
				stopBot()
				<-botDone
			}()
			fmt.Printf("telegram bot running, %d admin(s)\n", len(cfg.TelegramAdminIDs()))
		}
	}

	syncTick := time.NewTicker(5 * time.Minute)
	defer syncTick.Stop()
	staleTick := time.NewTicker(60 * time.Second)
	defer staleTick.Stop()
	capTick := time.NewTicker(time.Hour)
	defer capTick.Stop()
	pruneTick := time.NewTicker(time.Hour)
	defer pruneTick.Stop()
	analyzeTick := time.NewTicker(5 * time.Minute)
	defer analyzeTick.Stop()
	digestCheckTick := time.NewTicker(time.Hour)
	defer digestCheckTick.Stop()
	updateTick := time.NewTicker(24 * time.Hour)
	defer updateTick.Stop()
	sighupCh, stopSighup := sighupSignalChannel()
	defer stopSighup()

	if cfg.Update.AutoCheck {
		go refreshUpdateCache(cfg)
	}
	_ = store.Prune(cfg.Storage.RetentionDays)
	if cfg.Benchmark.RetentionDays > 0 {
		_ = store.PruneBenchmark(cfg.Benchmark.RetentionDays, time.Now().UTC())
	}
	if cfg.Lab.RetentionDays > 0 {
		_ = store.PruneMilestone3(cfg.Lab.RetentionDays, time.Now().UTC())
		_ = store.PruneMilestone4(cfg.Lab.RetentionDays, time.Now().UTC())
	}
	if cfg.Automation.RetentionDays > 0 {
		_ = store.PruneMilestone5(cfg.Automation.RetentionDays, time.Now().UTC())
		_ = store.PruneMilestone6(cfg.Automation.RetentionDays, time.Now().UTC())
	}
	_ = store.PruneAIReports(30)

	probeInterval := time.Duration(cfg.Automation.ProbeIntervalSeconds) * time.Second
	if probeInterval <= 0 {
		probeInterval = 60 * time.Second
	}
	autoTick := time.NewTicker(probeInterval)
	defer autoTick.Stop()
	outboxInterval := time.Duration(cfg.N8N.OutboxPollSeconds) * time.Second
	if outboxInterval <= 0 {
		outboxInterval = 15 * time.Second
	}
	outboxTick := time.NewTicker(outboxInterval)
	defer outboxTick.Stop()

	var autoBusy, outboxBusy, analyzeBusy, digestBusy, syncBusy, capBusy atomic.Bool

	for {
		select {
		case <-ctx.Done():
			return nil
		case <-sighupCh:
			_, _ = MigrateLegacyNodeTokens(store)
			api.SetTokens(loadTokens(store))
		case <-staleTick.C:
			_, _ = store.SweepStaleNodes(time.Now().UTC(), storage.NodeStaleThreshold, xuisync.DefaultMinCompatibleNodeVersion)
			_ = store.PruneNodeNonces(time.Now().UTC())
		case <-autoTick.C:
			if cfg.Automation.Enabled && autoBusy.CompareAndSwap(false, true) {
				go func() {
					defer autoBusy.Store(false)
					if _, aerr := orch.RunCycle(ctx); aerr != nil {
						fmt.Fprintf(os.Stderr, "automation cycle: %s\n", orchestration.RedactString(aerr.Error()))
					}
				}()
			}
		case <-outboxTick.C:
			if rt.N8N != nil && cfg.N8N.Enabled && outboxBusy.CompareAndSwap(false, true) {
				go func() {
					defer outboxBusy.Store(false)
					if _, _, _, oerr := rt.N8N.ProcessOutboxOnce(ctx, 10); oerr != nil {
						fmt.Fprintf(os.Stderr, "n8n outbox dispatch: %s\n", orchestration.RedactString(oerr.Error()))
					}
				}()
			}
		case <-analyzeTick.C:
			if analyzeBusy.CompareAndSwap(false, true) {
				go func() {
					defer analyzeBusy.Store(false)
					RunAnalysis(store, az, notifier)
				}()
			}
		case <-digestCheckTick.C:
			if cfg.AI.DailyDigest && isDailyDigestDue(store, time.Now().UTC()) && digestBusy.CompareAndSwap(false, true) {
				go func() {
					defer digestBusy.Store(false)
					RunAIDigest(ctx, advisor, store, notifier)
				}()
			}
		case <-capTick.C:
			if cfg.Capability.Enabled && capBusy.CompareAndSwap(false, true) {
				go func() {
					defer capBusy.Store(false)
					refreshCapabilityInventory(ctx, cfg, store, mcpClient, false)
				}()
			}
		case <-updateTick.C:
			if cfg.Update.AutoCheck {
				go refreshUpdateCache(cfg)
			}
		case <-syncTick.C:
			if syncBusy.CompareAndSwap(false, true) {
				go func() {
					defer syncBusy.Store(false)
					if msg, err := syncNow(ctx); err != nil {
						fmt.Fprintf(os.Stderr, "sync: %v\n", err)
					} else {
						fmt.Println(msg)
					}
					if col != nil {
						inbs, _ := store.Inbounds()
						col.UpdateInbounds(metasFor(inbs, nodeID))
					}
					_, _ = MigrateLegacyNodeTokens(store)
					api.SetTokens(loadTokens(store))
				}()
			}
		case <-pruneTick.C:
			_ = store.Prune(cfg.Storage.RetentionDays)
			if cfg.Benchmark.RetentionDays > 0 {
				_ = store.PruneBenchmark(cfg.Benchmark.RetentionDays, time.Now().UTC())
			}
			if cfg.Lab.RetentionDays > 0 {
				_ = store.PruneMilestone3(cfg.Lab.RetentionDays, time.Now().UTC())
				_ = store.PruneMilestone4(cfg.Lab.RetentionDays, time.Now().UTC())
			}
			if cfg.Automation.RetentionDays > 0 {
				_ = store.PruneMilestone5(cfg.Automation.RetentionDays, time.Now().UTC())
				_ = store.PruneMilestone6(cfg.Automation.RetentionDays, time.Now().UTC())
			}
			_ = store.PruneAIReports(30)
		}
	}
}

func backoffWithJitter(attempt int, minD, maxD time.Duration) time.Duration {
	if attempt < 0 {
		attempt = 0
	}
	if attempt > 6 {
		attempt = 6
	}
	d := minD << attempt
	if d > maxD || d <= 0 {
		d = maxD
	}
	var rb [1]byte
	_, _ = rand.Read(rb[:])
	// +-20% bounded jitter.
	pct := int64(rb[0]%41) - 20
	jittered := int64(d) + (int64(d)*pct)/100
	if jittered < int64(time.Second) {
		return time.Second
	}
	return time.Duration(jittered)
}

func nodeCachePath(cfg *config.Config) string {
	dbPath := cfg.Storage.DBPath
	if strings.TrimSpace(dbPath) == "" {
		dbPath = config.DefaultDBPath
	}
	return filepath.Join(filepath.Dir(dbPath), "node-config-cache.json")
}

func saveNodeConfigCache(path string, resp *xuisync.ConfigResp) {
	if resp == nil || strings.TrimSpace(path) == "" {
		return
	}
	_ = os.MkdirAll(filepath.Dir(path), 0o755)
	b, err := json.Marshal(resp)
	if err != nil {
		return
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".node-cfg-*")
	if err != nil {
		return
	}
	tp := tmp.Name()
	_, _ = tmp.Write(b)
	_ = tmp.Chmod(0o600)
	_ = tmp.Close()
	_ = os.Rename(tp, path)
}

func loadNodeConfigCache(path string) (*xuisync.ConfigResp, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var out xuisync.ConfigResp
	if err := json.Unmarshal(b, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// StageNodeUpgrade downloads an upgrade binary directive from Panel, verifies its
// SHA-256 digest, runs a pre-swap smoke test on the staged temp binary, and
// reports status back without loosening systemd sandboxing.
func StageNodeUpgrade(ctx context.Context, client *xuisync.NodeClient, d *xuisync.UpgradeDirective, stageDir string, smokeFn func(string) error) (string, error) {
	if client == nil || d == nil {
		return "", errors.New("missing client or upgrade directive")
	}
	if smokeFn == nil {
		smokeFn = func(p string) error {
			sctx, cancel := context.WithTimeout(ctx, 15*time.Second)
			defer cancel()
			out, err := exec.CommandContext(sctx, p, "version").CombinedOutput()
			if err != nil {
				return fmt.Errorf("%v: %s", err, strings.TrimSpace(string(out)))
			}
			return nil
		}
	}
	stagedPath, err := client.DownloadVerifiedBinaryCtx(ctx, d.ArtifactURL, stageDir, d.ArtifactSHA256)
	if err != nil {
		return "", err
	}
	if err := smokeFn(stagedPath); err != nil {
		_ = os.Remove(stagedPath)
		return "", fmt.Errorf("staged binary failed pre-swap smoke test (rollback kept): %w", err)
	}
	return stagedPath, nil
}

// RunNode runs the remote-node telemetry agent with cached config fallback,
// bounded exponential backoff + jitter reconnects, signed health reporting, and
// graceful shutdown flushing.
func RunNode(ctx context.Context, cfg *config.Config, versions ...string) error {
	nodeVer := "v1.10.0"
	if len(versions) > 0 && strings.TrimSpace(versions[0]) != "" {
		nodeVer = strings.TrimSpace(versions[0])
	}
	client := xuisync.NewNodeClient(cfg.Node.PanelURL, cfg.Node.Token, cfg.Node.PinSHA256)
	client.SetMetadata(nodeVer, runtime.GOARCH, runtime.GOOS+"/"+runtime.GOARCH)
	cacheFile := nodeCachePath(cfg)
	stageDir := filepath.Join(filepath.Dir(cacheFile), "staged")

	var resp *xuisync.ConfigResp
	var attempt int
	for {
		fctx, cancel := context.WithTimeout(ctx, 20*time.Second)
		r, err := client.FetchConfigCtx(fctx)
		cancel()
		if err == nil {
			resp = r
			saveNodeConfigCache(cacheFile, r)
			break
		}
		if cached, cerr := loadNodeConfigCache(cacheFile); cerr == nil && cached != nil {
			fmt.Fprintf(os.Stderr, "panel config unreachable (%v); continuing with cached config\n", err)
			resp = cached
			break
		}
		wait := backoffWithJitter(attempt, 2*time.Second, 60*time.Second)
		attempt++
		fmt.Fprintf(os.Stderr, "panel config pull failed (%v); retrying in %s...\n", err, wait.Round(time.Millisecond))
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(wait):
		}
	}

	resolver, _ := geoip.NewResolver(cfg.GeoIP.ASNPath, cfg.GeoIP.CityPath)
	defer resolver.Close()

	toMetas := func(inbs []xuisync.Assignment) []collector.InboundMeta {
		ms := make([]collector.InboundMeta, 0, len(inbs))
		for _, a := range inbs {
			ms = append(ms, collector.InboundMeta{
				NodeID: cfg.Node.NodeID, InboundID: a.InboundID, Port: a.Port,
				Protocol: a.Protocol, Transport: a.Transport, Security: a.Security,
			})
		}
		return ms
	}
	col := collector.New(cfg.Node.NodeID, resolver, toMetas(resp.Inbounds))
	col.SetInterface(cfg.Collector.Interface)
	col.SetCountryFilter(cfg.Collector.TargetCountries, cfg.Collector.IncludeAllCountries)

	var mu sync.Mutex
	var pendingB []storage.Bucket
	var pendingP []storage.ProbeEvent
	var lastStats collector.Stats
	trimBuffers := func() {
		if len(pendingB) > 20000 {
			pendingB = pendingB[len(pendingB)-20000:]
		}
		if len(pendingP) > 5000 {
			pendingP = pendingP[len(pendingP)-5000:]
		}
	}
	col.OnFlush = func(buckets []collector.BucketSnapshot, events []collector.ProbeEvent, st collector.Stats) {
		mu.Lock()
		defer mu.Unlock()
		pendingB = append(pendingB, toStorageBuckets(buckets)...)
		pendingP = append(pendingP, toStorageEvents(events)...)
		lastStats = st
		trimBuffers()
	}

	colErr := make(chan error, 1)
	go func() { colErr <- col.Run(ctx) }()

	pushSecs := cfg.Node.PushSecs
	if resp.PushIntervalS >= 10 && resp.PushIntervalS <= 600 {
		pushSecs = resp.PushIntervalS
	}
	if pushSecs <= 0 {
		pushSecs = 60
	}
	pushTick := time.NewTicker(time.Duration(pushSecs) * time.Second)
	defer pushTick.Stop()
	cfgTick := time.NewTicker(2 * time.Minute)
	defer cfgTick.Stop()

	reconnectCount := 0
	pushFailStreak := 0
	var nextPushAllowed time.Time
	lastStagedUpgradeID := ""

	sendHealth := func(upID, upState, upDetail string) {
		mu.Lock()
		st := lastStats
		qLen := len(pendingB)
		mu.Unlock()
		hctx, cancel := context.WithTimeout(ctx, 15*time.Second)
		defer cancel()
		_ = client.ReportHealthCtx(hctx, xuisync.NodeHealthReport{
			NodeID:          cfg.Node.NodeID,
			AgentVersion:    nodeVer,
			Arch:            runtime.GOARCH,
			OSInfo:          runtime.GOOS + "/" + runtime.GOARCH,
			CollectorStatus: st.Status,
			PortsObserved:   st.PortsObserved,
			PPS:             st.PPS,
			ReconnectCount:  reconnectCount,
			BufferedBuckets: qLen,
			UpgradeID:       upID,
			UpgradeState:    upState,
			UpgradeDetail:   upDetail,
			Capabilities:    []string{"af_packet", "hmac_health", "staged_upgrade"},
			Timestamp:       time.Now().UTC().Unix(),
		})
	}

	// Best-effort initial signed health check.
	go sendHealth("", "", "")

	flushOnce := func(fctx context.Context) error {
		mu.Lock()
		b, p, st := pendingB, pendingP, lastStats
		pendingB, pendingP = nil, nil
		mu.Unlock()
		if len(b) == 0 && len(p) == 0 && st.Status == "" {
			return nil
		}
		err := client.PushCtx(fctx, xuisync.IngestPayload{
			NodeID: cfg.Node.NodeID, Buckets: b, Probes: p,
			PPS: st.PPS, PortsObserved: st.PortsObserved, CollectorStatus: st.Status,
			ScannerPacketsFiltered: st.ScannerPacketsFiltered,
			AgentVersion:           nodeVer,
			Arch:                   runtime.GOARCH,
			OSInfo:                 runtime.GOOS + "/" + runtime.GOARCH,
			Capabilities:           []string{"af_packet", "hmac_health", "staged_upgrade"},
		})
		if err != nil {
			mu.Lock()
			pendingB = append(b, pendingB...)
			pendingP = append(p, pendingP...)
			trimBuffers()
			mu.Unlock()
			return err
		}
		return nil
	}

	for {
		select {
		case <-ctx.Done():
			fctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			_ = flushOnce(fctx)
			cancel()
			return nil
		case err := <-colErr:
			return err
		case <-cfgTick.C:
			fctx, cancel := context.WithTimeout(ctx, 20*time.Second)
			r, err := client.FetchConfigCtx(fctx)
			cancel()
			if err != nil {
				fmt.Fprintf(os.Stderr, "config sync warning: %v\n", err)
				continue
			}
			saveNodeConfigCache(cacheFile, r)
			col.UpdateInbounds(toMetas(r.Inbounds))
			if r.PushIntervalS >= 10 && r.PushIntervalS <= 600 && r.PushIntervalS != pushSecs {
				pushSecs = r.PushIntervalS
				pushTick.Reset(time.Duration(pushSecs) * time.Second)
			}
			if r.DesiredUpgrade != nil && r.DesiredUpgrade.UpgradeID != "" && r.DesiredUpgrade.UpgradeID != lastStagedUpgradeID {
				lastStagedUpgradeID = r.DesiredUpgrade.UpgradeID
				if staged, serr := StageNodeUpgrade(ctx, client, r.DesiredUpgrade, stageDir, nil); serr != nil {
					sendHealth(r.DesiredUpgrade.UpgradeID, "rollback", serr.Error())
				} else {
					sendHealth(r.DesiredUpgrade.UpgradeID, "staged", "verified "+r.DesiredUpgrade.TargetVersion+" at "+filepath.Base(staged))
				}
			} else {
				sendHealth("", "", "")
			}
		case <-pushTick.C:
			if !nextPushAllowed.IsZero() && time.Now().Before(nextPushAllowed) {
				continue
			}
			pctx, cancel := context.WithTimeout(ctx, 25*time.Second)
			err := flushOnce(pctx)
			cancel()
			if err != nil {
				pushFailStreak++
				reconnectCount++
				delay := backoffWithJitter(pushFailStreak-1, 2*time.Second, 60*time.Second)
				nextPushAllowed = time.Now().Add(delay)
				fmt.Fprintf(os.Stderr, "push failed (backoff %s, retry streak=%d): %v\n", delay.Round(time.Millisecond), pushFailStreak, err)
			} else if pushFailStreak > 0 {
				pushFailStreak = 0
				nextPushAllowed = time.Time{}
				go sendHealth("", "", "")
			}
		}
	}
}

func toStorageBuckets(bs []collector.BucketSnapshot) []storage.Bucket {
	out := make([]storage.Bucket, 0, len(bs))
	for _, b := range bs {
		out = append(out, storage.Bucket{
			NodeID: b.Route.NodeID, InboundID: b.Route.InboundID, Port: b.Route.Port,
			Protocol: b.Route.Protocol, Transport: b.Route.Transport, Security: b.Route.Security,
			ASN: b.Route.ASN, ISP: b.Route.ISP, Province: b.Route.Province,
			WindowStart: b.WindowStart, Attempts: b.Attempts, OK: b.HandshakeOK,
			Fail: b.HandshakeFail, EarlyDrops: b.EarlyDrops, Samples: b.Samples,
			DataPkts: b.DataPkts, RetransPkts: b.RetransPkts,
			ActiveFlows: b.ActiveFlows, ThrottledFlows: b.ThrottledFlows,
			GoodputKBps:      b.GoodputKBps,
			UpDataPkts:       b.UpDataPkts,
			UpRetransPkts:    b.UpRetransPkts,
			UpThrottledFlows: b.UpThrottledFlows,
			UpGoodputKBps:    b.UpGoodputKBps,
		})
	}
	return out
}

func toStorageEvents(es []collector.ProbeEvent) []storage.ProbeEvent {
	out := make([]storage.ProbeEvent, 0, len(es))
	for _, e := range es {
		out = append(out, storage.ProbeEvent{Time: e.Time, NodeID: e.NodeID, InboundID: e.InboundID, Kind: e.Kind, Score: e.Score})
	}
	return out
}

// BuildAIInput assembles the anonymized aggregated snapshot for the AI advisor
// using the unified automation snapshot builder and active objective setting.
func BuildAIInput(store *storage.Store, since time.Duration) ai.Input {
	obj := ""
	if store != nil {
		obj, _ = store.Setting("operator_performance_objective")
	}
	return automation.BuildAIInput(store, since, obj)
}

const settingAILastDigestAt = "ai_last_digest_at"

func shutdownHTTPServer(srv *http.Server, timeout time.Duration) {
	if srv == nil {
		return
	}
	sctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	_ = srv.Shutdown(sctx)
}

func isDailyDigestDue(store *storage.Store, now time.Time) bool {
	if store == nil {
		return false
	}
	raw, _ := store.Setting(settingAILastDigestAt)
	if strings.TrimSpace(raw) == "" {
		return true
	}
	last, err := time.Parse(time.RFC3339, strings.TrimSpace(raw))
	if err != nil {
		return true
	}
	return now.Sub(last) >= 24*time.Hour
}

// RunAIDigest builds a validated structured Persian analysis (using the advisory AI
// provider when enabled and reachable, or deterministic offline analysis otherwise),
// persists the report to ai_reports, records the 24h digest timestamp, and delivers it.
func RunAIDigest(ctx context.Context, advisor *ai.Advisor, store *storage.Store, notifier *notify.Notifier) {
	now := time.Now().UTC()
	in := BuildAIInput(store, 24*time.Hour)
	var res ai.StructuredAnalysisResult
	if advisor != nil {
		res = advisor.AnalyzeStructured(ctx, in, ai.RequestKindDailyDigest)
	} else {
		fb := ai.DeterministicStructuredAnalysis(in, "fa")
		res = ai.StructuredAnalysisResult{
			Analysis:             fb,
			RenderedText:         ai.RenderStructuredAnalysisFA(fb),
			Source:               "deterministic_fallback",
			FallbackReason:       ai.FallbackDisabled,
			AdvisoryOnly:         true,
			CanAuthorizeMutation: false,
			GeneratedAt:          now,
		}
	}
	if strings.TrimSpace(res.RenderedText) == "" {
		return
	}
	if store != nil {
		repRaw, _ := json.Marshal(res.Analysis)
		_ = store.InsertAIReport(storage.AIReportRecord{
			Timestamp:          now,
			Kind:               "daily_digest",
			Source:             res.Source,
			FallbackReason:     res.FallbackReason,
			SummaryFA:          res.RenderedText,
			ReportJSON:         string(repRaw),
			EvidenceConfidence: res.Analysis.Confidence,
		})
		_ = store.SetSetting(settingAILastDigestAt, now.Format(time.RFC3339))
	}
	if notifier != nil && notifier.Configured() {
		for _, r := range notifier.SendText(res.RenderedText) {
			if !r.OK {
				fmt.Fprintf(os.Stderr, "ai digest delivery %s: status=%d err=%v\n", r.Channel, r.StatusCode, r.Err)
			}
		}
	}
}

type daemonPanelReader struct {
	cfg *config.Config
	mc  *mcp.Client
}

func (r daemonPanelReader) ReadPanelMetadata(ctx context.Context) (capability.PanelSnapshotMeta, error) {
	meta := capability.PanelSnapshotMeta{PanelName: "3x-ui", PanelVersion: "unknown"}
	if r.cfg == nil || strings.TrimSpace(r.cfg.Panel.XUIURL) == "" {
		meta.Detail = "panel.xui_url_unconfigured"
		return meta, nil
	}
	xc, err := xui.NewClient(r.cfg.Panel.XUIURL, r.cfg.Panel.APIToken, r.cfg.Panel.Username, r.cfg.Panel.Password)
	if err != nil {
		return meta, err
	}
	if err := xc.Login(); err != nil {
		return meta, err
	}
	inbs, err := xc.ListInbounds()
	if err != nil {
		return meta, err
	}
	meta.Available = true
	for _, inb := range inbs {
		meta.Inbounds = append(meta.Inbounds, capability.PanelInboundMeta{
			NodeID:    r.cfg.Panel.NodeID,
			InboundID: inb.ID,
			Protocol:  inb.Protocol,
			Transport: inb.Transport,
			Security:  inb.Security,
		})
	}
	if r.mc != nil {
		if initRes, merr := r.mc.Initialize(ctx); merr == nil {
			if sv, ok := initRes.ServerInfo["version"].(string); ok && strings.TrimSpace(sv) != "" {
				meta.PanelVersion = strings.TrimSpace(sv)
			}
			if tools, terr := r.mc.ListTools(ctx); terr == nil {
				for _, t := range tools {
					meta.MCPToolNames = append(meta.MCPToolNames, t.Name)
				}
			}
		}
	}
	return meta, nil
}

func refreshCapabilityInventory(ctx context.Context, cfg *config.Config, store *storage.Store, mc *mcp.Client, force bool) {
	if cfg == nil || store == nil {
		return
	}
	now := time.Now().UTC()
	freshByKey := map[string]bool{}
	if !force {
		if invs, err := store.ListCoreInventory(); err == nil {
			for _, inv := range invs {
				if inv.Available && !inv.ExpiresAt.IsZero() && now.Before(inv.ExpiresAt) {
					key := inv.ComponentKind + ":" + strings.ToLower(inv.CoreFamily)
					freshByKey[key] = true
				}
			}
		}
	}
	timeout := time.Duration(cfg.Capability.DiscoveryTimeoutSeconds) * time.Second
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	dctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cacheTTL := time.Duration(cfg.Capability.CacheTTLHours) * time.Hour
	if cacheTTL <= 0 {
		cacheTTL = 24 * time.Hour
	}

	reg := capability.DefaultRegistry(now)
	saveInv := func(inv capability.CoreInventory) {
		reg.AddInventory(inv)
		_ = store.UpsertCoreInventory(storage.CoreInventoryRecord{
			InventoryID:        inv.InventoryID,
			ComponentKind:      inv.ComponentKind,
			CoreFamily:         string(inv.CoreFamily),
			ComponentName:      inv.ComponentName,
			Version:            inv.Version,
			BinaryPath:         inv.BinaryPath,
			BinarySHA256:       inv.BinarySHA256,
			DigestVerified:     inv.DigestVerified,
			PanelVersion:       inv.PanelVersion,
			ClientVersion:      inv.ClientVersion,
			ExposedProtocols:   inv.ExposedProtocols,
			ExposedTransports:  inv.ExposedTransports,
			ExposedMCPTools:    inv.ExposedMCPTools,
			EvidenceSource:     string(inv.EvidenceSource),
			VerificationMethod: inv.VerificationMethod,
			Confidence:         inv.Confidence,
			Available:          inv.Available,
			UnavailableReason:  inv.UnavailableReason,
			DiscoveredAt:       inv.DiscoveredAt,
			ExpiresAt:          inv.ExpiresAt,
		})
	}

	discoveredAny := false
	for _, spec := range []capability.BinarySpec{
		{CoreFamily: capability.CoreXray, Path: cfg.Capability.XrayBinaryPath, ExpectedSHA256: cfg.Capability.XrayExpectedSHA256},
		{CoreFamily: capability.CoreSingBox, Path: cfg.Capability.SingBoxBinaryPath, ExpectedSHA256: cfg.Capability.SingBoxExpectedSHA256},
	} {
		if strings.TrimSpace(spec.Path) == "" {
			continue
		}
		if freshByKey["core_binary:"+strings.ToLower(string(spec.CoreFamily))] {
			continue
		}
		if inv, err := capability.DiscoverBinaryWithTTL(dctx, spec, timeout, cacheTTL, now); err == nil {
			saveInv(inv)
			discoveredAny = true
		}
	}
	if !freshByKey["panel:"] && !freshByKey["panel:panel"] {
		if panelInv, err := capability.DiscoverPanelWithTTL(dctx, daemonPanelReader{cfg: cfg, mc: mc}, cacheTTL, now); err == nil {
			saveInv(panelInv)
			discoveredAny = true
		}
	}
	if !discoveredAny && len(freshByKey) > 0 {
		return
	}
	for _, def := range reg.ListDefinitions() {
		defJSON, _ := json.Marshal(def)
		_ = store.UpsertCapabilityDefinition(storage.CapabilityDefinitionRecord{
			CapabilityID:       def.CapabilityID,
			SchemaVersion:      def.SchemaVersion,
			CoreFamily:         string(def.CoreFamily),
			MinCoreVersion:     def.MinCoreVersion,
			MaxCoreVersion:     def.MaxCoreVersion,
			Protocol:           string(def.Protocol),
			Transport:          string(def.Transport),
			SpecState:          string(def.SpecState),
			DeprecatedSince:    def.DeprecatedSince,
			DeprecationNote:    def.DeprecationNote,
			ClientMinVersion:   def.ClientMinVersion,
			PayloadJSON:        string(defJSON),
			EvidenceSource:     string(def.EvidenceSource),
			VerificationMethod: def.VerificationMethod,
			Confidence:         def.Confidence,
			DiscoveredAt:       def.DiscoveredAt,
			ExpiresAt:          def.ExpiresAt,
			DigestSHA256:       def.DigestSHA256,
		})
	}
	rev := reg.BuildRevision(now)
	_ = store.SaveCapabilityRegistryRevision(storage.CapabilityRegistryRevisionRecord{
		RevisionID:       rev.RevisionID,
		SchemaVersion:    rev.SchemaVersion,
		DefinitionCount:  rev.DefinitionCount,
		InventoryCount:   rev.InventoryCount,
		ObservationCount: rev.ObservationCount,
		DigestSHA256:     rev.DigestSHA256,
		GeneratedAt:      rev.GeneratedAt,
	})
}

// refreshUpdateCache queries the latest GitHub release (best effort) and
// caches it for the menu's update badge. It never installs anything.
func refreshUpdateCache(cfg *config.Config) {
	u := updater.New(updater.Config{Repo: cfg.Update.Repo, ProxyURL: cfg.Update.ProxyURL, AutoCheck: cfg.Update.AutoCheck}, updater.Options{})
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	rel, err := u.LatestRelease(ctx)
	if err != nil {
		return
	}
	_ = updater.SaveCache(updater.DefaultCachePath, updater.Cache{
		TagName: rel.TagName, HTMLURL: rel.HTMLURL, CheckedAt: time.Now(),
	})
}

// StatusLine builds a short status summary for the CLI.
func StatusLine(cfg *config.Config) string {
	var b strings.Builder
	fmt.Fprintf(&b, "mode: %s\n", cfg.Mode)
	if cfg.Mode == "panel" {
		fmt.Fprintf(&b, "3x-ui: %s\nlisten: %s\ndb: %s\n", cfg.Panel.XUIURL, cfg.Panel.Listen, cfg.Storage.DBPath)
		fmt.Fprintf(&b, "sub_proxy: enabled=%v listen=%s\n", cfg.SubProxy.Enabled, cfg.SubProxy.ListenAddr)
		fmt.Fprintf(&b, "alerts: telegram=%v bale=%v lang=%s cooldown=%dm\n",
			cfg.Alerts.Telegram.BotToken != "", cfg.Alerts.Bale.BotToken != "", cfg.Alerts.Language, cfg.Alerts.CooldownMinutes)
	} else {
		fmt.Fprintf(&b, "panel: %s\nnode id: %s\npush: every %ds\n", cfg.Node.PanelURL, cfg.Node.NodeID, cfg.Node.PushSecs)
	}
	return b.String()
}

// RunAnalysis executes one analyzer pass over the latest 5-minute window,
// persists alerts/rankings and delivers notifications.
func RunAnalysis(store *storage.Store, az *analyzer.Analyzer, notifier *notify.Notifier) {
	ws, err := store.LatestWindowStart()
	if err != nil || ws.IsZero() {
		return
	}
	windows, err := store.RouteWindowsAt(ws)
	if err != nil || len(windows) == 0 {
		return
	}
	inbs, _ := store.Inbounds()
	infos := make([]analyzer.InboundInfo, 0, len(inbs))
	for _, i := range inbs {
		infos = append(infos, analyzer.InboundInfo{
			NodeID: i.NodeID, InboundID: i.ID, Direct: i.Direct, Tag: i.Tag,
			Protocol: i.Protocol, Transport: i.Transport, Security: i.Security,
		})
	}
	probeScores := map[string]int{}
	if sums, err := store.ProbeSummaries(time.Now().Add(-6 * time.Hour)); err == nil {
		for _, s := range sums {
			probeScores[fmt.Sprintf("%s|%d", s.NodeID, s.InboundID)] = s.Score
		}
	}
	alerts, rankings := az.Evaluate(windows, infos, probeScores, time.Now())
	if len(rankings) > 0 {
		_ = store.UpsertRankings(rankings)
	}
	for _, a := range alerts {
		rec := storage.AlertRecord{
			Time: a.Time, Kind: a.Kind, NodeID: a.NodeID, InboundID: a.InboundID,
			ASN: a.ASN, Province: a.Province, Message: notifier.Format(a),
		}
		for _, alt := range a.Alternatives {
			rec.Alternatives = append(rec.Alternatives, fmt.Sprintf("%s/%d (score %.1f, success %.0f%%, retrans %.1f%%, goodput %.0f KB/s, RTT %.0fms)",
				alt.NodeID, alt.InboundID, alt.Score, alt.Success, alt.RetransPct, alt.GoodputKBps, alt.P50))
		}
		_ = store.InsertAlert(rec)
		for _, r := range notifier.Send(a) {
			if !r.OK {
				fmt.Fprintf(os.Stderr, "alert delivery %s: status=%d err=%v\n", r.Channel, r.StatusCode, r.Err)
			}
		}
	}
}
