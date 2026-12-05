// Package daemon orchestrates panel and node runtime modes.
package daemon

import (
	"context"
	"crypto/tls"
	"encoding/json"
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
	"clivpn/internal/benchmark"
	"clivpn/internal/benchmark/aggregate"
	"clivpn/internal/benchmark/evidence"
	"clivpn/internal/benchmark/scheduler"
	"clivpn/internal/collector"
	"clivpn/internal/config"
	"clivpn/internal/dnsmanager"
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
	panelVersion := "v1.8.0"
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
	recoveryEngine := remediate.New(store, mcp.NewClient(cfg.Panel.XUIURL, cfg.Panel.APIToken, nil), cfg.Remediation)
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

	advisor := ai.New(ai.Config{
		Enabled: cfg.AI.Enabled, APIBaseURL: cfg.AI.APIBaseURL, APIKey: cfg.AI.APIKey,
		Model: cfg.AI.Model, Language: cfg.AI.Language, ProxyURL: cfg.AI.ProxyURL,
	}, nil)

	// --- Milestone 5: intelligent service recovery, scoped DNS failover & self-hosted n8n ---
	var (
		dnsEng    *dnsmanager.Engine
		n8nClient *orchestration.Client
	)
	if cfg.DNSManager.Enabled {
		var dnsProv dnsmanager.Provider
		switch strings.ToLower(strings.TrimSpace(cfg.DNSManager.Provider)) {
		case "mock":
			mp := dnsmanager.NewMockProvider(cfg.DNSManager.AllowedZones)
			if recs, rerr := store.ListManagedDNSRecords(); rerr == nil {
				for _, r := range recs {
					mp.SeedRecord(dnsmanager.DNSRecord{
						ID: r.ProviderRecordID, Zone: r.Zone, Name: r.Name, Type: r.RecordType,
						Content: r.Content, TTL: r.TTL, Proxied: r.Proxied, OwnerTag: r.OwnerTag,
					})
				}
			}
			dnsProv = mp
		case "cloudflare":
			cf, cerr := dnsmanager.NewCloudflareProvider(dnsmanager.CloudflareConfig{
				BaseURL:               cfg.DNSManager.APIBaseURL,
				APIToken:              cfg.DNSManager.APIToken,
				APITokenEnv:           cfg.DNSManager.APITokenEnv,
				APITokenFile:          cfg.DNSManager.APITokenFile,
				AllowedZones:          cfg.DNSManager.AllowedZones,
				OwnerTag:              cfg.DNSManager.ManagedRecordOwner,
				AllowInsecureLoopback: cfg.DNSManager.AllowInsecureLoopback,
				Timeout:               time.Duration(cfg.DNSManager.VerifyTimeoutSeconds) * time.Second,
			})
			if cerr != nil {
				fmt.Fprintf(os.Stderr, "warning: dnsmanager cloudflare init failed (healthy services unaffected): %v\n", cerr)
			} else {
				dnsProv = cf
			}
		}
		if dnsProv != nil {
			var authVer dnsmanager.AuthoritativeVerifier
			if len(cfg.DNSManager.AuthoritativeResolvers) > 0 || cfg.DNSManager.Provider == "cloudflare" {
				authVer = &dnsmanager.NetAuthoritativeVerifier{Resolvers: cfg.DNSManager.AuthoritativeResolvers}
			}
			snapKey := cfg.Automation.SnapshotKeyPath
			if snapKey == "" {
				snapKey = filepath.Join(filepath.Dir(cfg.Storage.DBPath), "dns_snapshot.key")
			}
			dnsEng = dnsmanager.NewEngine(store, dnsProv, authVer,
				&dnsmanager.HTTPServiceHealthChecker{Timeout: time.Duration(cfg.DNSManager.VerifyTimeoutSeconds) * time.Second, UseTLS: true},
				func() (bool, string, error) {
					p1, _ := store.Setting(automation.SettingAutomationPaused)
					p2, _ := store.Setting(automation.SettingDNSPaused)
					if p1 == "true" || p2 == "true" {
						return true, "paused via persistent operator control", nil
					}
					return false, "", nil
				},
				dnsmanager.EngineConfig{
					Enabled:                    cfg.DNSManager.Enabled,
					AllowedZones:               cfg.DNSManager.AllowedZones,
					ManagedRecordOwner:         cfg.DNSManager.ManagedRecordOwner,
					SnapshotKeyPath:            snapKey,
					LockLeaseDuration:          time.Duration(cfg.DNSManager.LockLeaseSeconds) * time.Second,
					LockAcquireTimeout:         time.Duration(cfg.DNSManager.LockAcquireTimeoutSeconds) * time.Second,
					VerifyTimeout:              time.Duration(cfg.DNSManager.VerifyTimeoutSeconds) * time.Second,
					AllowSubdomainProvisioning: cfg.Automation.AllowSubdomainProvisioning,
				}, nil)
		}
	}

	if cfg.N8N.Enabled {
		c, nerr := orchestration.NewClient(cfg.N8N, store, nil)
		if nerr != nil {
			fmt.Fprintf(os.Stderr, "warning: n8n client init failed (healthy services unaffected): %v\n", nerr)
		} else {
			n8nClient = c
		}
	}

	orch := automation.NewOrchestrator(cfg, store, dnsEng, n8nClient, advisor, nil, nil)
	orch.SetNodeStatusProvider(func() []automation.NodeStatusSnapshot {
		nodes, _ := store.Nodes()
		out := make([]automation.NodeStatusSnapshot, 0, len(nodes))
		for _, n := range nodes {
			out = append(out, automation.NodeStatusSnapshot{
				NodeID:   n.ID,
				Online:   n.Online,
				Degraded: !n.Online,
			})
		}
		return out
	})

	if cfg.Automation.Enabled && dnsEng != nil {
		if rerr := orch.Reconcile(ctx); rerr != nil {
			fmt.Fprintf(os.Stderr, "warning: automation startup reconciliation: %v\n", rerr)
		}
	}

	if n8nClient != nil && cfg.N8N.Enabled && strings.TrimSpace(cfg.N8N.CallbackListen) != "" {
		cbHandler := orchestration.NewCallbackHandler(cfg.N8N, store, n8nClient, orch.HandleN8NCallback, nil)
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
			Store:            store,
			Remediation:      recoveryEngine,
			Advisor:          advisor,
			AIInput:          func() (ai.Input, error) { return BuildAIInput(store, time.Hour), nil },
			BenchmarkConfig:  cfg.Benchmark,
			BenchmarkStop:    benchSched.StopActiveJobs,
			CapabilityConfig: cfg.Capability,
			LabConfig:        cfg.Lab,
			Automation:       orch,
			AutomationConfig: cfg.Automation,
			DNSConfig:        cfg.DNSManager,
			N8NConfig:        cfg.N8N,
			N8NHealth: func(cctx context.Context) orchestration.OrchestrationHealth {
				if n8nClient == nil {
					return orchestration.OrchestrationHealth{Enabled: cfg.N8N.Enabled}
				}
				return n8nClient.HealthCheck(cctx)
			},
			Doctor: func(ctx context.Context) []doctor.Check { return doctor.Run(ctx, cfg) },
			Sync:   syncNow,
			MCPStatus: func(ctx context.Context) string {
				statusClient := mcp.NewClient(cfg.Panel.XUIURL, cfg.Panel.APIToken, nil)
				if _, err := statusClient.Initialize(ctx); err != nil {
					return "disabled"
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
					fmt.Fprintf(os.Stderr, "automation cycle: %v\n", aerr)
				}
			}
		case <-outboxTick.C:
			if n8nClient != nil && cfg.N8N.Enabled {
				_, _, _, _ = n8nClient.ProcessOutboxOnce(ctx, 10)
			}
		case <-analyzeTick.C:
			RunAnalysis(store, az, notifier)
		case <-digestTick.C:
			if cfg.AI.Enabled && cfg.AI.DailyDigest {
				RunAIDigest(ctx, cfg, store, notifier)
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
// from the health matrix, probing watchlist and Direct rankings.
func BuildAIInput(store *storage.Store, since time.Duration) ai.Input {
	now := time.Now()
	in := ai.Input{GeneratedAt: now}
	cells, _ := store.Cells(now.Add(-since))
	secByKey := map[string]string{}
	if inbs, err := store.Inbounds(); err == nil {
		for _, ib := range inbs {
			secByKey[fmt.Sprintf("%s|%d", ib.NodeID, ib.ID)] = ib.Security
		}
	}
	probes := map[string]int{}
	if sums, err := store.ProbeSummaries(now.Add(-6 * time.Hour)); err == nil {
		for _, s := range sums {
			probes[fmt.Sprintf("%s|%d", s.NodeID, s.InboundID)] = s.Score
		}
	}
	for _, c := range cells {
		if c.Attempts == 0 && c.DataPkts == 0 && c.UpDataPkts == 0 && c.ActiveFlows == 0 {
			continue
		}
		key := fmt.Sprintf("%s|%d", c.NodeID, c.InboundID)
		sec := c.Security
		if sec == "" {
			sec = secByKey[key]
		}
		success := 0.0
		earlyDrop := 0.0
		if c.Attempts > 0 {
			success = float64(c.OK) / float64(c.Attempts) * 100
			earlyDrop = float64(c.EarlyDrops) / float64(c.Attempts) * 100
		}
		retransPct := 0.0
		if c.DataPkts > 0 {
			retransPct = float64(c.RetransPkts) / float64(c.DataPkts) * 100
		}
		upRetransPct := 0.0
		if c.UpDataPkts > 0 {
			upRetransPct = float64(c.UpRetransPkts) / float64(c.UpDataPkts) * 100
		}
		throttlePct := 0.0
		upThrottlePct := 0.0
		if c.ActiveFlows > 0 {
			throttlePct = float64(c.ThrottledFlows) / float64(c.ActiveFlows) * 100
			upThrottlePct = float64(c.UpThrottledFlows) / float64(c.ActiveFlows) * 100
		}
		in.Routes = append(in.Routes, ai.RouteSummary{
			ISP:           geoip.NormalizeISP(c.ASN, c.ISP, ""),
			Province:      geoip.CleanProvince(c.Province),
			NodeID:        c.NodeID,
			InboundID:     c.InboundID,
			Protocol:      c.Protocol,
			Transport:     c.Transport,
			Security:      sec,
			Success:       success,
			P50:           c.P50,
			P95:           c.P95,
			EarlyDrop:     earlyDrop,
			RetransPct:    retransPct,
			ThrottlePct:   throttlePct,
			GoodputKBps:   c.GoodputKBps,
			UpRetransPct:  upRetransPct,
			UpThrottlePct: upThrottlePct,
			UpGoodputKBps: c.UpGoodputKBps,
			ProbeScore:    probes[key],
		})
	}
	enrichAIInputWithBenchmarks(store, &in, now.UTC())
	enrichAIInputWithMilestone3(store, &in)
	return in
}

func enrichAIInputWithBenchmarks(store *storage.Store, in *ai.Input, now time.Time) {
	if store == nil || in == nil {
		return
	}
	aggs, err := evidence.LoadAggregates(store, storage.BenchmarkAggregateFilter{
		EvidenceSource: string(benchmark.SourceActiveBenchmark),
	}, now)
	if err != nil {
		return
	}
	covs := aggregate.BuildISPCoverage(aggs, now)
	for _, c := range covs {
		in.ISPCoverage = append(in.ISPCoverage, ai.ISPCoverageSummary{
			ISPFamily:          c.ISPFamily,
			DisplayCode:        c.DisplayCode,
			CoverageStatus:     string(c.CoverageStatus),
			VerifiedAgents:     c.VerifiedAgents,
			IndependentWindows: c.IndependentWindows,
			LastMeasuredAt:     c.LastMeasuredAt,
			Caveats:            c.Caveats,
		})
	}
	for _, a := range aggs {
		if !a.Key.EvidenceSource.IsOperationalEligible() {
			continue
		}
		sr := 0.0
		if a.AuthoritativeSuccessRate.Usable() {
			sr = a.AuthoritativeSuccessRate.Value
		}
		in.BenchmarkEvidence = append(in.BenchmarkEvidence, ai.BenchmarkEvidenceSummary{
			ISPFamily:            a.Key.ISPFamily,
			ASN:                  a.Key.ASN,
			EvidenceSource:       string(a.Key.EvidenceSource),
			CoverageStatus:       string(a.CoverageStatus),
			EvidenceQuality:      a.EvidenceQuality,
			OperationalEligible:  a.OperationalEligible,
			VerifiedAgents:       a.IndependentAgents,
			IndependentWindows:   a.IndependentWindows,
			CompletedWorkloads:   a.CompletedWorkloads,
			Attempts:             a.TotalAttempts,
			SuccessRate:          sr,
			DownloadMedianMbps:   a.DownloadMbps.Median,
			UploadMedianMbps:     a.UploadMbps.Median,
			RTTP50Ms:             a.RTTP50Ms.Median,
			RTTP95Ms:             a.RTTP95Ms.Median,
			JitterMs:             a.JitterMs.Median,
			JitterState:          string(a.JitterMs.State),
			PacketLossState:      string(a.PacketLossRate.State),
			LastMeasuredAt:       a.LastMeasuredAt,
			DeploymentAuthorized: false,
		})
	}
}

func enrichAIInputWithMilestone3(store *storage.Store, in *ai.Input) {
	if store == nil || in == nil {
		return
	}
	revs, _ := store.ListCapabilityRegistryRevisions(1)
	invs, _ := store.ListCoreInventory()
	defs, _ := store.ListCapabilityDefinitions()
	if len(revs) > 0 || len(invs) > 0 || len(defs) > 0 {
		cs := &ai.CapabilitySummary{DeploymentAuthorized: false}
		if len(revs) > 0 {
			cs.RegistryRevision = revs[0].RevisionID
		}
		now := time.Now().UTC()
		for _, inv := range invs {
			if inv.ExpiresAt.IsZero() || !now.Before(inv.ExpiresAt) {
				continue
			}
			if inv.ComponentKind == "panel" && inv.Available {
				cs.PanelAvailable = true
			}
			if inv.ComponentKind == "core_binary" && inv.Available {
				cs.KnownCores = append(cs.KnownCores, fmt.Sprintf("%s:%s", inv.CoreFamily, inv.Version))
			}
		}
		for _, d := range defs {
			switch d.SpecState {
			case "UNKNOWN":
				cs.UnknownCount++
			case "CONFLICTING_EVIDENCE":
				cs.ConflictingCount++
			}
		}
		in.Capability = cs
	}
	knByRun := map[string]storage.LabKnowledgeRecord{}
	if knList, err := store.ListLabKnowledge("", false, 20); err == nil {
		for _, k := range knList {
			knByRun[k.LabRunID] = k
		}
	}
	runs, _ := store.ListLabRuns("", 5)
	for _, r := range runs {
		k := knByRun[r.LabRunID]
		in.LabValidations = append(in.LabValidations, ai.LabValidationSummary{
			LabRunID:               r.LabRunID,
			ProfileID:              r.ProfileID,
			ProfileRevision:        r.ProfileRevision,
			Status:                 r.Status,
			ExecutionKind:          r.ExecutionKind,
			IsolationBackend:       k.IsolationBackend,
			MTUVerdict:             k.MTUVerdict,
			DLGoodputMbps:          k.DLGoodputMbps,
			ULGoodputMbps:          k.ULGoodputMbps,
			RTTP50Ms:               k.RTTP50Ms,
			RealRuntimeValidated:   r.RealRuntimeValidated,
			SyntheticFixturePassed: r.SyntheticFixturePassed,
			OperationalEligible:    false,
			DeploymentAuthorized:   false,
		})
	}
}

// RunAIDigest queries the advisor and delivers the analysis to alert channels.
func RunAIDigest(ctx context.Context, cfg *config.Config, store *storage.Store, notifier *notify.Notifier) {
	advisor := ai.New(ai.Config{
		Enabled: cfg.AI.Enabled, APIBaseURL: cfg.AI.APIBaseURL, APIKey: cfg.AI.APIKey,
		Model: cfg.AI.Model, Language: cfg.AI.Language, ProxyURL: cfg.AI.ProxyURL,
	}, nil)
	text, err := advisor.Analyze(ctx, BuildAIInput(store, time.Hour))
	if err != nil {
		fmt.Fprintf(os.Stderr, "ai digest: %v\n", err)
		return
	}
	for _, r := range notifier.SendText(text) {
		if !r.OK {
			fmt.Fprintf(os.Stderr, "ai digest delivery %s: status=%d err=%v\n", r.Channel, r.StatusCode, r.Err)
		}
	}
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
