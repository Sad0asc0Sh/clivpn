// Package daemon orchestrates panel and node runtime modes.
package daemon

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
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
		_ = store.UpsertNode(storage.Node{ID: n.ID, Name: n.Name, Addr: n.Addr, Online: n.Online, LastHeartbeat: time.Now()})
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

// SaveTokens persists the nodeID -> token map.
func SaveTokens(store *storage.Store, m map[string]string) error {
	b, _ := json.Marshal(m)
	return store.SetSetting("node_tokens", string(b))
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
	panelVersion := "v1.9.2"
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
		Store:  store,
		Tokens: loadTokens(store),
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
			go func() {
				if err := benchSched.Run(ctx); err != nil {
					fmt.Fprintf(os.Stderr, "benchmark scheduler: %v\n", err)
				}
			}()
			defer benchSched.Shutdown()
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
		Addr:      cfg.Panel.Listen,
		Handler:   api.Handler(),
		TLSConfig: &tls.Config{MinVersion: tls.VersionTLS12},
	}
	go func() {
		if err := srv.ListenAndServeTLS(certPath, keyPath); err != nil && err != http.ErrServerClosed {
			fmt.Fprintf(os.Stderr, "panel API: %v\n", err)
		}
	}()
	defer srv.Close()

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
		spSrv := &http.Server{Addr: cfg.SubProxy.ListenAddr, Handler: sp.Handler()}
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
		defer spSrv.Close()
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

	// Startup reconciliation and stuck-outbox recovery on panel boot.
	if cfg.Automation.Enabled && cfg.DNSManager.Enabled && rt.DNS != nil {
		if rerr := orch.Reconcile(ctx); rerr != nil {
			fmt.Fprintf(os.Stderr, "warning: automation startup reconciliation: %v\n", rerr)
		}
	}
	if cfg.N8N.Enabled {
		if nRec, rerr := store.RecoverStuckOutbox(time.Now().UTC(), 5*time.Minute); rerr != nil {
			fmt.Fprintf(os.Stderr, "warning: outbox startup recovery: %v\n", rerr)
		} else if nRec > 0 {
			fmt.Fprintf(os.Stderr, "recovered %d stuck n8n outbox dispatch(es)\n", nRec)
		}
	}
	if cfg.Automation.Enabled {
		go func() {
			if _, aerr := orch.RunCycle(ctx); aerr != nil {
				fmt.Fprintf(os.Stderr, "startup automation cycle: %s\n", orchestration.RedactString(aerr.Error()))
			}
		}()
	}
	if cfg.Capability.Enabled {
		go runStartupCapabilityDiscovery(ctx, cfg, store, mcpClient)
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
			defer cbSrv.Close()
		}
	}

	// --- Phase 5: outbound-only interactive Telegram control panel ---
	if cfg.TelegramBotEnabled() {
		botCfg := tgbot.FromConfig(cfg)
		botCfg.Version = panelVersion
		bot, botErr := tgbot.New(botCfg, tgbot.Dependencies{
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
	pruneTick := time.NewTicker(time.Hour)
	defer pruneTick.Stop()
	analyzeTick := time.NewTicker(5 * time.Minute)
	defer analyzeTick.Stop()
	digestTick := time.NewTicker(24 * time.Hour)
	defer digestTick.Stop()
	updateTick := time.NewTicker(24 * time.Hour)
	defer updateTick.Stop()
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
	_, _ = store.RecoverInterruptedLabJobs(time.Now().UTC())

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

	for {
		select {
		case <-ctx.Done():
			return nil
		case <-autoTick.C:
			if cfg.Automation.Enabled {
				if _, aerr := orch.RunCycle(ctx); aerr != nil {
					fmt.Fprintf(os.Stderr, "automation cycle: %s\n", orchestration.RedactString(aerr.Error()))
				}
			}
		case <-outboxTick.C:
			if rt.N8N != nil && cfg.N8N.Enabled {
				if _, _, _, oerr := rt.N8N.ProcessOutboxOnce(ctx, 10); oerr != nil {
					fmt.Fprintf(os.Stderr, "n8n outbox dispatch: %s\n", orchestration.RedactString(oerr.Error()))
				}
			}
		case <-analyzeTick.C:
			RunAnalysis(store, az, notifier)
		case <-digestTick.C:
			if cfg.AI.Enabled && cfg.AI.DailyDigest {
				RunAIDigest(ctx, advisor, store, notifier)
			}
		case <-updateTick.C:
			if cfg.Update.AutoCheck {
				refreshUpdateCache(cfg)
			}
		case <-syncTick.C:
			if msg, err := syncNow(ctx); err != nil {
				fmt.Fprintf(os.Stderr, "sync: %v\n", err)
			} else {
				fmt.Println(msg)
			}
			if col != nil {
				inbs, _ := store.Inbounds()
				col.UpdateInbounds(metasFor(inbs, nodeID))
			}
			api.SetTokens(loadTokens(store))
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
		}
	}
}

// RunNode runs the stateless remote-node agent (no local DB, no listeners).
func RunNode(ctx context.Context, cfg *config.Config) error {
	client := xuisync.NewNodeClient(cfg.Node.PanelURL, cfg.Node.Token, cfg.Node.PinSHA256)
	resp, err := client.FetchConfig()
	if err != nil {
		return fmt.Errorf("panel config pull: %w", err)
	}
	resolver, _ := geoip.NewResolver(cfg.GeoIP.ASNPath, cfg.GeoIP.CityPath)
	defer resolver.Close()

	metas := make([]collector.InboundMeta, 0, len(resp.Inbounds))
	for _, a := range resp.Inbounds {
		metas = append(metas, collector.InboundMeta{
			NodeID: cfg.Node.NodeID, InboundID: a.InboundID, Port: a.Port,
			Protocol: a.Protocol, Transport: a.Transport, Security: a.Security,
		})
	}
	col := collector.New(cfg.Node.NodeID, resolver, metas)
	col.SetInterface(cfg.Collector.Interface)
	col.SetCountryFilter(cfg.Collector.TargetCountries, cfg.Collector.IncludeAllCountries)

	var mu sync.Mutex
	var pendingB []storage.Bucket
	var pendingP []storage.ProbeEvent
	var lastStats collector.Stats
	col.OnFlush = func(buckets []collector.BucketSnapshot, events []collector.ProbeEvent, st collector.Stats) {
		mu.Lock()
		defer mu.Unlock()
		pendingB = append(pendingB, toStorageBuckets(buckets)...)
		pendingP = append(pendingP, toStorageEvents(events)...)
		lastStats = st
		// Bound memory if the panel is unreachable for a long time.
		if len(pendingB) > 20000 {
			pendingB = pendingB[len(pendingB)-20000:]
		}
		if len(pendingP) > 5000 {
			pendingP = pendingP[len(pendingP)-5000:]
		}
	}

	colErr := make(chan error, 1)
	go func() { colErr <- col.Run(ctx) }()

	pushTick := time.NewTicker(time.Duration(cfg.Node.PushSecs) * time.Second)
	defer pushTick.Stop()
	cfgTick := time.NewTicker(5 * time.Minute)
	defer cfgTick.Stop()

	for {
		select {
		case <-ctx.Done():
			return nil
		case err := <-colErr:
			return err
		case <-cfgTick.C:
			if r, err := client.FetchConfig(); err == nil {
				ms := make([]collector.InboundMeta, 0, len(r.Inbounds))
				for _, a := range r.Inbounds {
					ms = append(ms, collector.InboundMeta{
						NodeID: cfg.Node.NodeID, InboundID: a.InboundID, Port: a.Port,
						Protocol: a.Protocol, Transport: a.Transport, Security: a.Security,
					})
				}
				col.UpdateInbounds(ms)
			}
		case <-pushTick.C:
			mu.Lock()
			b, p, st := pendingB, pendingP, lastStats
			pendingB, pendingP = nil, nil
			mu.Unlock()
			if len(b) == 0 && len(p) == 0 && st.Status == "" {
				continue
			}
			err := client.Push(xuisync.IngestPayload{
				NodeID: cfg.Node.NodeID, Buckets: b, Probes: p,
				PPS: st.PPS, PortsObserved: st.PortsObserved, CollectorStatus: st.Status,
				ScannerPacketsFiltered: st.ScannerPacketsFiltered,
			})
			if err != nil {
				fmt.Fprintf(os.Stderr, "push failed (will retry): %v\n", err)
				mu.Lock()
				pendingB = append(b, pendingB...)
				pendingP = append(p, pendingP...)
				mu.Unlock()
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

// RunAIDigest queries the shared advisor and delivers the analysis (or deterministic
// fallback brief) to alert channels inside the configured request budget.
func RunAIDigest(ctx context.Context, advisor *ai.Advisor, store *storage.Store, notifier *notify.Notifier) {
	if advisor == nil {
		return
	}
	res := advisor.AnalyzeOrFallback(ctx, BuildAIInput(store, 24*time.Hour))
	if strings.TrimSpace(res.Text) == "" {
		return
	}
	for _, r := range notifier.SendText(res.Text) {
		if !r.OK {
			fmt.Fprintf(os.Stderr, "ai digest delivery %s: status=%d err=%v\n", r.Channel, r.StatusCode, r.Err)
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

func runStartupCapabilityDiscovery(ctx context.Context, cfg *config.Config, store *storage.Store, mc *mcp.Client) {
	if cfg == nil || store == nil {
		return
	}
	now := time.Now().UTC()
	if invs, err := store.ListCoreInventory(); err == nil && len(invs) > 0 {
		for _, inv := range invs {
			if inv.Available && !inv.ExpiresAt.IsZero() && now.Before(inv.ExpiresAt) {
				return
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

	for _, spec := range []capability.BinarySpec{
		{CoreFamily: capability.CoreXray, Path: cfg.Capability.XrayBinaryPath, ExpectedSHA256: cfg.Capability.XrayExpectedSHA256},
		{CoreFamily: capability.CoreSingBox, Path: cfg.Capability.SingBoxBinaryPath, ExpectedSHA256: cfg.Capability.SingBoxExpectedSHA256},
	} {
		if strings.TrimSpace(spec.Path) == "" {
			continue
		}
		if inv, err := capability.DiscoverBinaryWithTTL(dctx, spec, timeout, cacheTTL, now); err == nil {
			saveInv(inv)
		}
	}
	if panelInv, err := capability.DiscoverPanelWithTTL(dctx, daemonPanelReader{cfg: cfg, mc: mc}, cacheTTL, now); err == nil {
		saveInv(panelInv)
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
