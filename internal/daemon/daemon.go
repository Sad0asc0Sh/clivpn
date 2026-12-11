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
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"clivpn/internal/ai"
	"clivpn/internal/analyzer"
	"clivpn/internal/automation"
	"clivpn/internal/benchmark"
	"clivpn/internal/benchmark/evidence"
	"clivpn/internal/benchmark/perf"
	"clivpn/internal/benchmark/scheduler"
	"clivpn/internal/capability"
	"clivpn/internal/collector"
	"clivpn/internal/config"
	"clivpn/internal/dashboard"
	"clivpn/internal/doctor"
	"clivpn/internal/geoip"
	"clivpn/internal/learning"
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

// SyncOnce pulls inbounds and nodes from 3x-ui into the local store,
// reconciles versioned inbound digital twins, detects configuration drift, and updates the dependency graph.
func SyncOnce(cfg *config.Config, store *storage.Store) (string, error) {
	coord := automation.NewSyncCoordinator(cfg, store, nil, nil, nil, nil)
	out, err := coord.SyncPanel(context.Background(), automation.SyncOptions{Trigger: "on_demand"})
	if err != nil {
		return "", err
	}
	nodes, _ := store.Nodes()
	c, cerr := xui.NewClient(cfg.Panel.XUIURL, cfg.Panel.APIToken, cfg.Panel.Username, cfg.Panel.Password)
	mcp := "unknown"
	if cerr == nil {
		mcp = c.MCPStatus()
	}
	return fmt.Sprintf("synced %d inbounds, %d nodes from 3x-ui (drift=%d, mode=%s); MCP endpoint: %s",
		out.RecordsObserved, len(nodes), out.DriftDetected, out.SyncMode, mcp), nil
}

// Monitoring attribution states. They describe what the local collector can prove,
// never which remote node owns an inbound configuration.
const (
	monitoringMeasured    = "measured_local"
	monitoringUnresolved  = "unresolved_attribution"
	monitoringUnavailable = "unavailable_locally"
	monitoringStale       = "stale_inventory"
)

// ResourceCoverage separates configured monitoring from actually observed traffic.
// Observed means packets were recorded; it does not prove service ownership.
type ResourceCoverage struct {
	NodeID      string `json:"node_id"`
	InboundID   int    `json:"inbound_id"`
	Port        uint16 `json:"port"`
	Attribution string `json:"attribution"`
	Observed    bool   `json:"observed"`
	Attempts    int    `json:"attempts"`
}

// MonitoringCoverage is the explicit accounting of collector metadata coverage.
type MonitoringCoverage struct {
	Measured      int `json:"measured"`
	Unresolved    int `json:"unresolved"`
	Unavailable   int `json:"unavailable"`
	Stale         int `json:"stale"`
	PortCollision int `json:"unresolved_port_collisions"`
	Total         int `json:"total"`
	// Observation coverage in the selected window.
	ObservedResources int                `json:"observed_resources"`
	ConfiguredOnly    int                `json:"configured_only"`
	Resources         []ResourceCoverage `json:"resources,omitempty"`
}

func (c MonitoringCoverage) String() string {
	return fmt.Sprintf("total=%d measured=%d unresolved=%d unavailable=%d stale=%d unresolved_port_collisions=%d observed=%d configured_only=%d",
		c.Total, c.Measured, c.Unresolved, c.Unavailable, c.Stale, c.PortCollision, c.ObservedResources, c.ConfiguredOnly)
}

var (
	coverageLogMu      sync.Mutex
	lastCoverageLogged string
)

// logMonitoringCoverage emits a diagnostic whenever coverage changes so monitoring is
// never silently reduced.
func logMonitoringCoverage(cov MonitoringCoverage, where string) {
	s := cov.String()
	coverageLogMu.Lock()
	changed := s != lastCoverageLogged
	if changed {
		lastCoverageLogged = s
	}
	coverageLogMu.Unlock()
	if changed {
		fmt.Fprintf(os.Stderr, "monitoring coverage (%s): %s\n", where, s)
	}
}

// staleInboundSet identifies twins whose upstream evidence is stale or absent.
func staleInboundSet(store *storage.Store) map[string]bool {
	set := map[string]bool{}
	if store == nil {
		return set
	}
	twins, err := store.ListInboundDigitalTwins(storage.InboundTwinFilter{IncludeStale: true})
	if err != nil {
		return set
	}
	for _, tw := range twins {
		if tw.Stale || !tw.PresentUpstream {
			set[fmt.Sprintf("%s|%d", tw.NodeID, tw.InboundID)] = true
		}
	}
	return set
}

// metasFor separates authoritative inventory attribution from independently verified
// local collector observations. Inbounds attributed to the local node are measured;
// explicitly unresolved inbounds keep their ports monitored under the local collector
// identity and are labeled unresolved; inbounds attributed elsewhere are unavailable
// locally; stale twins are excluded with an explicit state. A port already covered by a
// measured inbound is never overwritten by an unresolved one.
func metasFor(inbs []storage.Inbound, nodeID string, stale map[string]bool) ([]collector.InboundMeta, MonitoringCoverage) {
	cov := MonitoringCoverage{Total: len(inbs)}
	usedPorts := map[uint16]bool{}
	out := make([]collector.InboundMeta, 0, len(inbs))
	meta := func(i storage.Inbound, attribution string) collector.InboundMeta {
		return collector.InboundMeta{
			NodeID: nodeID, InboundID: i.ID, Port: i.Port,
			Protocol: i.Protocol, Transport: i.Transport, Security: i.Security,
			Attribution: attribution,
		}
	}
	var unresolved []storage.Inbound
	addResource := func(i storage.Inbound, targetNode, attribution string) {
		cov.Resources = append(cov.Resources, ResourceCoverage{
			NodeID: targetNode, InboundID: i.ID, Port: i.Port, Attribution: attribution,
		})
	}
	for _, i := range inbs {
		node := strings.TrimSpace(i.NodeID)
		if stale[fmt.Sprintf("%s|%d", node, i.ID)] {
			cov.Stale++
			target := node
			if target == "" {
				target = nodeID
			}
			addResource(i, target, monitoringStale)
			continue
		}
		switch {
		case node == storage.NodeUnresolved || node == "":
			unresolved = append(unresolved, i)
		case node == nodeID:
			cov.Measured++
			usedPorts[i.Port] = true
			out = append(out, meta(i, monitoringMeasured))
			addResource(i, nodeID, monitoringMeasured)
		default:
			cov.Unavailable++
			addResource(i, node, monitoringUnavailable)
		}
	}
	sort.Slice(unresolved, func(a, b int) bool { return unresolved[a].ID < unresolved[b].ID })
	for _, i := range unresolved {
		cov.Unresolved++
		if usedPorts[i.Port] {
			cov.PortCollision++
			addResource(i, nodeID, "unresolved_port_collision")
			continue
		}
		usedPorts[i.Port] = true
		out = append(out, meta(i, monitoringUnresolved))
		addResource(i, nodeID, monitoringUnresolved)
	}
	return out, cov
}

// observedInboundSet returns attempts per node|inbound for the selected window.
func observedInboundSet(store *storage.Store, since time.Time) (map[string]int, error) {
	cells, err := store.Cells(since)
	if err != nil {
		return nil, err
	}
	out := map[string]int{}
	for _, c := range cells {
		out[fmt.Sprintf("%s|%d", c.NodeID, c.InboundID)] += c.Attempts
	}
	return out, nil
}

// BuildCollectorInbounds assembles collector metadata and its coverage accounting for
// one node and observation window. It is shared by the daemon and the read-only CLI.
func BuildCollectorInbounds(store *storage.Store, nodeID string, since time.Time) ([]collector.InboundMeta, MonitoringCoverage, error) {
	inbs, err := store.Inbounds()
	if err != nil {
		return nil, MonitoringCoverage{}, err
	}
	metas, cov := metasFor(inbs, nodeID, staleInboundSet(store))
	observed, err := observedInboundSet(store, since)
	if err != nil {
		return metas, cov, err
	}
	for i := range cov.Resources {
		r := &cov.Resources[i]
		if attempts, ok := observed[fmt.Sprintf("%s|%d", r.NodeID, r.InboundID)]; ok && attempts > 0 {
			r.Observed = true
			r.Attempts = attempts
			cov.ObservedResources++
		} else {
			cov.ConfiguredOnly++
		}
	}
	return metas, cov, nil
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
func assignmentsFor(inbs []storage.Inbound, nid, localNode string) []xuisync.Assignment {
	assign := func(i storage.Inbound) xuisync.Assignment {
		return xuisync.Assignment{InboundID: i.ID, Port: i.Port, Protocol: i.Protocol, Transport: i.Transport, Security: i.Security}
	}
	var out []xuisync.Assignment
	for _, i := range inbs {
		node := strings.TrimSpace(i.NodeID)
		if node == nid || (nid == localNode && (node == storage.NodeUnresolved || node == "")) {
			out = append(out, assign(i))
		}
	}
	if len(out) == 0 {
		// Backward-compatible fallback for panels that replicate every inbound under
		// master. Unresolved rows are only delivered to the local panel node: sending
		// them to a remote node would restore attribution that was never established.
		for _, i := range inbs {
			node := strings.TrimSpace(i.NodeID)
			if nid != localNode && (node == storage.NodeUnresolved || node == "") {
				continue
			}
			out = append(out, assign(i))
		}
	}
	return out
}

// refreshCollectorInbounds updates collector metadata and reports coverage changes.
func refreshCollectorInbounds(col *collector.Collector, store *storage.Store, nodeID, where string) {
	if col == nil || store == nil {
		return
	}
	metas, cov, err := BuildCollectorInbounds(store, nodeID, time.Now().UTC().Add(-15*time.Minute))
	if err != nil {
		fmt.Fprintf(os.Stderr, "monitoring coverage (%s): %v\n", where, err)
		if len(metas) > 0 {
			col.UpdateInbounds(metas)
		}
		return
	}
	logMonitoringCoverage(cov, where)
	col.UpdateInbounds(metas)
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
	panelVersion := "v1.13.0"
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

	var rtRef sync.Mutex
	var sharedRuntime *automation.Runtime
	syncNow := func(sctx context.Context) (string, error) {
		rtRef.Lock()
		r := sharedRuntime
		rtRef.Unlock()
		if r != nil && r.Sync != nil {
			out, serr := r.Sync.SyncPanel(sctx, automation.SyncOptions{Trigger: "on_demand"})
			if serr != nil {
				return "", serr
			}
			return fmt.Sprintf("synced %d inbounds (%s, drift=%d)", out.RecordsObserved, out.SyncMode, out.DriftDetected), nil
		}
		return SyncOnce(cfg, store)
	}
	if n, rerr := store.MarkInFlightInfraSyncsInterrupted(time.Now().UTC()); rerr == nil && n > 0 {
		fmt.Fprintf(os.Stderr, "reconciled %d interrupted infrastructure sync state(s)\n", n)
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
			return assignmentsFor(inbs, nid, nodeID)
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

	// Warm local host sampler early so subsequent health and capacity ticks compute real CPU/net deltas.
	_ = localHostSnapshot(time.Now().UTC())

	var col *collector.Collector
	if cfg.Panel.LocalCollect {
		col = collector.New(nodeID, resolver, nil)
		refreshCollectorInbounds(col, store, nodeID, "startup")
		col.SetInterface(cfg.Collector.Interface)
		col.SetCountryFilter(cfg.Collector.TargetCountries, cfg.Collector.IncludeAllCountries)
		col.OnFlush = func(buckets []collector.BucketSnapshot, events []collector.ProbeEvent, st collector.Stats) {
			_ = store.MergeBuckets(toStorageBuckets(buckets))
			_ = store.InsertProbeEvents(toStorageEvents(events))
			now := time.Now().UTC()
			_ = store.UpsertNode(storage.Node{
				ID: nodeID, Name: nodeID, Addr: "local", LastHeartbeat: now, Online: true,
				PortsObserved: st.PortsObserved, PPS: st.PPS, CollectorStatus: st.Status,
				ScannerPacketsFiltered: st.ScannerPacketsFiltered,
				HealthJSON:             localPanelHealthJSON(now, st),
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
	AttachRemediationEvents(rt, recoveryEngine)
	rtRef.Lock()
	sharedRuntime = rt
	rtRef.Unlock()
	defer func() { _ = rt.Close() }()
	for _, w := range rt.Warnings {
		fmt.Fprintf(os.Stderr, "warning: %s\n", w)
	}
	advisor := rt.Advisor
	orch := rt.Orchestrator

	if cfg.DNSManager.Enabled {
		go func() {
			if _, derr := rt.Sync.SyncDNS(ctx, automation.SyncOptions{Trigger: "startup"}); derr != nil {
				fmt.Fprintf(os.Stderr, "warning: startup dns discovery failed (prior snapshots preserved): %s\n", orchestration.RedactString(derr.Error()))
			}
		}()
	}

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
				return automation.BuildAIInputWithPolicy(store, cfg, time.Hour, obj), nil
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
			N8NRequeue: func(_ context.Context, actor string) (int, error) {
				if rt.N8N == nil {
					return 0, errors.New("n8n client is unavailable")
				}
				return rt.N8N.RequeueAllDeadLetters(100, "", actor)
			},
			N8NFlush: func(ctx context.Context) (int, int, int, error) {
				if rt.N8N == nil {
					return 0, 0, 0, errors.New("n8n client is unavailable")
				}
				return rt.N8N.ProcessOutboxOnce(ctx, 20)
			},
			Readiness:      rt.Readiness,
			ConfigPath:     cfgPath,
			AIConfig:       cfg.AI,
			SubProxyConfig: cfg.SubProxy,
			Notifications:  cfg.OperatorSettings().Notifications,
			Doctor:         func(ctx context.Context) []doctor.Check { return doctor.RunWithStore(ctx, cfg, store, cfgPath) },
			Sync:           syncNow,
			InfraSync: func(sctx context.Context) (automation.SyncAllResult, error) {
				res, serr := rt.SyncAll(sctx, automation.SyncOptions{Trigger: "telegram"})
				refreshCollectorInbounds(col, store, nodeID, "telegram-sync")
				_, _ = MigrateLegacyNodeTokens(store)
				api.SetTokens(loadTokens(store))
				return res, serr
			},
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
					n, err := store.SweepStaleNodesWithPolicy(time.Now().UTC(), nodeID, storage.NodeStaleThreshold, xuisync.DefaultMinCompatibleNodeVersion)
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

	inboundInterval := time.Duration(cfg.Panel.InboundSyncIntervalSeconds) * time.Second
	if inboundInterval <= 0 {
		inboundInterval = 60 * time.Second
	}
	syncTick := time.NewTicker(inboundInterval)
	defer syncTick.Stop()
	dnsInterval := time.Duration(cfg.DNSManager.DiscoveryIntervalSeconds) * time.Second
	if dnsInterval <= 0 {
		dnsInterval = 300 * time.Second
	}
	dnsTick := time.NewTicker(dnsInterval)
	defer dnsTick.Stop()
	healthInterval := time.Duration(cfg.Automation.ServiceHealthIntervalSeconds) * time.Second
	if healthInterval <= 0 {
		healthInterval = 30 * time.Second
	}
	healthTick := time.NewTicker(healthInterval)
	defer healthTick.Stop()
	staleTick := time.NewTicker(60 * time.Second)
	defer staleTick.Stop()
	capTick := time.NewTicker(time.Hour)
	defer capTick.Stop()
	pruneTick := time.NewTicker(time.Hour)
	defer pruneTick.Stop()
	analyzeTick := time.NewTicker(5 * time.Minute)
	defer analyzeTick.Stop()
	learnTick := time.NewTicker(10 * time.Minute)
	defer learnTick.Stop()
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
	// Decision memory is an idempotent projection of the authoritative ledgers; syncing it
	// at startup makes historical context available immediately after a restart.
	if _, lerr := learning.SyncDecisionMemory(store, cfg.Objective(), time.Now().UTC()); lerr == nil {
		_ = store.PruneDecisionMemory(5000)
	}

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

	var autoBusy, outboxBusy, analyzeBusy, digestBusy, syncBusy, dnsSyncBusy, healthBusy, capBusy, learnBusy atomic.Bool

	for {
		select {
		case <-ctx.Done():
			return nil
		case <-sighupCh:
			_, _ = MigrateLegacyNodeTokens(store)
			api.SetTokens(loadTokens(store))
		case <-staleTick.C:
			_, _ = store.SweepStaleNodesWithPolicy(time.Now().UTC(), nodeID, storage.NodeStaleThreshold, xuisync.DefaultMinCompatibleNodeVersion)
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
					RunAnalysisWithEvents(store, az, notifier, rt)
				}()
			}
		case <-learnTick.C:
			if learnBusy.CompareAndSwap(false, true) {
				go func() {
					defer learnBusy.Store(false)
					now := time.Now().UTC()
					refreshLocalPanelNodeHealth(store, nodeID, now)
					if _, lerr := learning.SyncDecisionMemory(store, cfg.Objective(), now); lerr != nil {
						fmt.Fprintf(os.Stderr, "decision memory sync: %s\n", orchestration.RedactString(lerr.Error()))
					}
					_ = store.PruneDecisionMemory(5000)
					if diag := recordCapacityHistory(store, now, nodeID); diag.HasProblems() {
						fmt.Fprintf(os.Stderr, "capacity history: %s\n", diag.String())
					}
				}()
			}
		case <-digestCheckTick.C:
			if cfg.AI.DailyDigest && isDailyDigestDue(store, time.Now().UTC()) && digestBusy.CompareAndSwap(false, true) {
				go func() {
					defer digestBusy.Store(false)
					RunAIDigestWithEvents(ctx, advisor, store, notifier, rt)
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
					if res, err := rt.Sync.SyncPanel(ctx, automation.SyncOptions{Trigger: "periodic"}); err != nil {
						fmt.Fprintf(os.Stderr, "inbound sync: %s\n", orchestration.RedactString(err.Error()))
					} else if res.DriftDetected > 0 {
						fmt.Printf("inbound sync: %d inbound(s), drift=%d\n", res.RecordsObserved, res.DriftDetected)
					}
					refreshCollectorInbounds(col, store, nodeID, "periodic-sync")
					_, _ = MigrateLegacyNodeTokens(store)
					api.SetTokens(loadTokens(store))
				}()
			}
		case <-dnsTick.C:
			if cfg.DNSManager.Enabled && dnsSyncBusy.CompareAndSwap(false, true) {
				go func() {
					defer dnsSyncBusy.Store(false)
					if _, err := rt.Sync.SyncDNS(ctx, automation.SyncOptions{Trigger: "periodic"}); err != nil {
						fmt.Fprintf(os.Stderr, "dns sync: %s\n", orchestration.RedactString(err.Error()))
					}
				}()
			}
		case <-healthTick.C:
			if healthBusy.CompareAndSwap(false, true) {
				go func() {
					defer healthBusy.Store(false)
					refreshLocalPanelNodeHealth(store, nodeID, time.Now().UTC())
					if _, err := rt.Sync.SyncServiceHealth(ctx, "periodic"); err != nil {
						fmt.Fprintf(os.Stderr, "health sync: %s\n", orchestration.RedactString(err.Error()))
					}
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
	nodeVer := "v1.13.0"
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
	hostSampler := xuisync.NewHostSampler(cfg.Collector.Interface)
	// Warm initial sample so first subsequent health/ingest push can compute CPU/net deltas cleanly.
	_ = hostSampler.Sample(time.Now().UTC())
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
		hm := hostSampler.Sample(time.Now().UTC())
		if st.ConcurrentKnown {
			hm.ConcurrentFlows = st.ConcurrentConns
			hm.ConcurrentKnown = true
		}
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
			Capabilities:    []string{"af_packet", "hmac_health", "staged_upgrade", "host_procfs"},
			HostMetrics:     &hm,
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
		hm := hostSampler.Sample(time.Now().UTC())
		if st.ConcurrentKnown {
			hm.ConcurrentFlows = st.ConcurrentConns
			hm.ConcurrentKnown = true
		}
		err := client.PushCtx(fctx, xuisync.IngestPayload{
			NodeID: cfg.Node.NodeID, Buckets: b, Probes: p,
			PPS: st.PPS, PortsObserved: st.PortsObserved, CollectorStatus: st.Status,
			ScannerPacketsFiltered: st.ScannerPacketsFiltered,
			AgentVersion:           nodeVer,
			Arch:                   runtime.GOARCH,
			OSInfo:                 runtime.GOOS + "/" + runtime.GOARCH,
			Capabilities:           []string{"af_packet", "hmac_health", "staged_upgrade", "host_procfs"},
			HostMetrics:            &hm,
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
			Attribution: b.Route.Attribution,
			ASN:         b.Route.ASN, ISP: b.Route.ISP, Province: b.Route.Province,
			WindowStart: b.WindowStart, Attempts: b.Attempts, OK: b.HandshakeOK,
			Fail: b.HandshakeFail, EarlyDrops: b.EarlyDrops, Samples: b.Samples,
			HandshakeSamples: b.HandshakeSamples, SessionDurations: b.SessionDurations,
			PeakConcurrentConns: b.PeakConcurrentConns,
			DataPkts:            b.DataPkts, RetransPkts: b.RetransPkts,
			ActiveFlows: b.ActiveFlows, ThrottledFlows: b.ThrottledFlows,
			GoodputKBps:      b.GoodputKBps,
			UpDataPkts:       b.UpDataPkts,
			UpRetransPkts:    b.UpRetransPkts,
			UpThrottledFlows: b.UpThrottledFlows,
			UpGoodputKBps:    b.UpGoodputKBps,
			UDPAttempts:      b.UDPAttempts,
			UDPOK:            b.UDPOK,
			UDPEarlyDrops:    b.UDPEarlyDrops,
			QUICInitialPkts:  b.QUICInitialPkts,
			GoodputSamples:   b.GoodputSamples,
			UpGoodputSamples: b.UpGoodputSamples,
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

// CapacityCollectionDiagnostic reports what capacity collection could and could not do.
// Missing metrics, stale history and database failures are distinct states.
type CapacityCollectionDiagnostic struct {
	Nodes          int  `json:"nodes"`
	Samples        int  `json:"samples"`
	MissingMetrics int  `json:"missing_metrics"`
	Stale          bool `json:"stale"`
	// Attempted versus actually persisted observations.
	Persisted int `json:"persisted"`
	Skipped   int `json:"skipped"`
	// Per node+metric history accounting after collection.
	SeriesTotal        int                   `json:"series_total"`
	Series             []CapacitySeriesState `json:"series,omitempty"`
	SeriesFresh        int                   `json:"series_fresh"`
	SeriesStale        int                   `json:"series_stale"`
	SeriesInsufficient int                   `json:"series_insufficient"`
	LocalHostMetrics   int                   `json:"local_host_metrics"`
	ReportError        string                `json:"report_error,omitempty"`
	PersistError       string                `json:"persist_error,omitempty"`
	PruneError         string                `json:"prune_error,omitempty"`
	Pruned             int64                 `json:"pruned"`
}

// HasProblems reports whether the diagnostic needs operator visibility.
func (d CapacityCollectionDiagnostic) HasProblems() bool {
	return d.ReportError != "" || d.PersistError != "" || d.PruneError != "" || d.Stale || d.SeriesStale > 0
}

// CapacitySeriesState exposes one node+metric series state instead of hiding it in a count.
type CapacitySeriesState struct {
	NodeID   string    `json:"node_id"`
	Metric   string    `json:"metric"`
	State    string    `json:"state"` // fresh | stale | insufficient
	Points   int       `json:"points"`
	LatestAt time.Time `json:"latest_at,omitempty"`
}

func (d CapacityCollectionDiagnostic) String() string {
	var nonFresh []string
	for _, s := range d.Series {
		if s.State == "fresh" {
			continue
		}
		nonFresh = append(nonFresh, fmt.Sprintf("%s/%s:%s(%d)", s.NodeID, s.Metric, s.State, s.Points))
		if len(nonFresh) >= 8 {
			break
		}
	}
	return fmt.Sprintf("nodes=%d attempted=%d persisted=%d skipped=%d missing_metrics=%d stale=%v pruned=%d series=%d fresh=%d stale_series=%d insufficient=%d local_host=%d non_fresh=[%s] report_error=%q persist_error=%q prune_error=%q",
		d.Nodes, d.Samples, d.Persisted, d.Skipped, d.MissingMetrics, d.Stale, d.Pruned, d.SeriesTotal,
		d.SeriesFresh, d.SeriesStale, d.SeriesInsufficient, d.LocalHostMetrics, strings.Join(nonFresh, ","),
		d.ReportError, d.PersistError, d.PruneError)
}

// panelHostSampler is stateful across ticks so CPU/network deltas are real rates
// instead of one-shot nil values.
var panelHostSampler = xuisync.NewHostSampler("")

// localHostSnapshot is injectable for tests; production reads the real host sampler.
var localHostSnapshot = func(now time.Time) xuisync.HostMetricsSnapshot {
	return panelHostSampler.Sample(now)
}

func localPanelHealthJSON(now time.Time, st collector.Stats) string {
	hm := localHostSnapshot(now)
	if hm.Source == "" && hm.CPUPercent == nil && hm.MemoryPercent == nil && hm.FDUsageRatio == nil && hm.NetTotalMbps == nil {
		return ""
	}
	if st.ConcurrentKnown {
		hm.ConcurrentFlows = st.ConcurrentConns
		hm.ConcurrentKnown = true
	}
	b, err := json.Marshal(map[string]any{"host_metrics": hm})
	if err != nil {
		return ""
	}
	return string(b)
}

func refreshLocalPanelNodeHealth(store *storage.Store, nodeID string, now time.Time) {
	if store == nil || strings.TrimSpace(nodeID) == "" {
		return
	}
	hj := localPanelHealthJSON(now, collector.Stats{})
	if hj == "" {
		return
	}
	nodes, err := store.Nodes()
	if err != nil {
		return
	}
	for _, n := range nodes {
		if n.ID == nodeID && n.Addr == "local" {
			n.HealthJSON = hj
			if n.LastHeartbeat.IsZero() {
				n.LastHeartbeat = now
			}
			_ = store.UpsertNode(n)
			return
		}
	}
}

func localHostHeadroomPct(snap xuisync.HostMetricsSnapshot) *float64 {
	var avail []float64
	if snap.CPUPercent != nil {
		avail = append(avail, 100-*snap.CPUPercent)
	}
	if snap.MemoryPercent != nil {
		avail = append(avail, 100-*snap.MemoryPercent)
	}
	if snap.NetUtilPercent != nil {
		avail = append(avail, 100-*snap.NetUtilPercent)
	}
	if snap.FDUsageRatio != nil {
		avail = append(avail, (1-*snap.FDUsageRatio)*100)
	}
	if len(avail) == 0 {
		return nil
	}
	min := avail[0]
	for _, v := range avail[1:] {
		if v < min {
			min = v
		}
	}
	return &min
}

func firstMetricTimestamp(fallback time.Time, envs ...perf.MetricEnvelope) time.Time {
	for _, env := range envs {
		if env.State == perf.StateMeasured && !env.Timestamp.IsZero() {
			return env.Timestamp
		}
	}
	return fallback
}

// recordCapacityHistory persists measured host capacity so learning can forecast from a
// real management-plane baseline. Unmeasured metrics stay NULL (never zero). Every
// failure mode is returned instead of being silently discarded.
func recordCapacityHistory(store *storage.Store, now time.Time, nodeID string) CapacityCollectionDiagnostic {
	diag := CapacityCollectionDiagnostic{}
	priorStale := false
	if latest, err := store.LatestNodeCapacitySampleAt(); err == nil {
		priorStale = !latest.IsZero() && now.Sub(latest) > 24*time.Hour
		diag.Stale = priorStale
	} else {
		diag.PersistError = "read capacity history: " + err.Error()
	}
	rep, err := perf.BuildClusterPerformanceReport(store, perf.DefaultOptions(), now)
	if err != nil {
		diag.ReportError = err.Error()
	} else {
		diag.Nodes = len(rep.NodeCapacities)
		diag.MissingMetrics = countIncompleteCapacity(rep.NodeCapacities)
	}
	var samples []storage.NodeCapacitySample
	for _, nc := range rep.NodeCapacities {
		// Preserve the upstream observation time instead of stamping every read with now.
		observedAt := firstMetricTimestamp(now, nc.CPUUtilization, nc.MemoryPressure, nc.NetworkUtilization, nc.NetworkThroughputMbps, nc.AvailableCapacity)
		sm := storage.NodeCapacitySample{NodeID: nc.NodeID, SourceKey: "node_health", ObservedAt: observedAt, Severity: nc.Severity}
		if nc.CPUUtilization.State == perf.StateMeasured && nc.CPUUtilization.Value != nil {
			v := *nc.CPUUtilization.Value
			sm.CPUUtilPct = &v
		}
		if nc.MemoryPressure.State == perf.StateMeasured && nc.MemoryPressure.Value != nil {
			v := *nc.MemoryPressure.Value
			sm.MemoryPressurePct = &v
		}
		if nc.NetworkUtilization.State == perf.StateMeasured && nc.NetworkUtilization.Value != nil {
			v := *nc.NetworkUtilization.Value
			sm.NetUtilPct = &v
		}
		if nc.NetworkThroughputMbps.State == perf.StateMeasured && nc.NetworkThroughputMbps.Value != nil {
			v := *nc.NetworkThroughputMbps.Value
			sm.NetThroughputMbps = &v
		}
		if nc.AvailableCapacity.State == perf.StateMeasured && nc.AvailableCapacity.Value != nil {
			v := *nc.AvailableCapacity.Value * 100
			sm.AvailableCapacityPct = &v
		}
		if sm.CPUUtilPct != nil || sm.MemoryPressurePct != nil || sm.NetUtilPct != nil || sm.NetThroughputMbps != nil || sm.AvailableCapacityPct != nil {
			samples = append(samples, sm)
		}
	}
	// The panel host does not report its own health over the agent HTTP API, so sample it
	// locally. This is the missing Master capacity history.
	if nodeID != "" {
		snap := localHostSnapshot(now)
		sm := storage.NodeCapacitySample{
			NodeID: nodeID, SourceKey: "local_host", ObservedAt: snap.CollectedAt,
			CPUUtilPct: snap.CPUPercent, MemoryPressurePct: snap.MemoryPercent,
			NetUtilPct: snap.NetUtilPercent, NetThroughputMbps: snap.NetTotalMbps,
			AvailableCapacityPct: localHostHeadroomPct(snap),
		}
		if sm.CPUUtilPct != nil || sm.MemoryPressurePct != nil || sm.NetUtilPct != nil || sm.NetThroughputMbps != nil || sm.AvailableCapacityPct != nil {
			samples = append(samples, sm)
			diag.LocalHostMetrics = 1
		}
	}
	diag.Samples = len(samples)
	if len(samples) > 0 {
		rec, err := store.RecordNodeCapacitySamplesCounted(samples)
		diag.Persisted, diag.Skipped = rec.Persisted, rec.Skipped
		if err != nil {
			diag.PersistError = err.Error()
		}
	}
	if n, err := store.PruneCapacityHistory(now.Add(-30 * 24 * time.Hour)); err != nil {
		diag.PruneError = err.Error()
	} else {
		diag.Pruned = n
	}
	// Report per node+metric series independently (fresh, stale, insufficient).
	if all, serr := store.ListNodeCapacitySamples(now.Add(-30*24*time.Hour), "", 5000); serr != nil {
		if diag.PersistError == "" {
			diag.PersistError = "read capacity series: " + serr.Error()
		}
	} else {
		series := learning.CapacitySeriesFromSamples(all)
		diag.SeriesTotal = len(series)
		for _, s := range series {
			latest := s.Points[len(s.Points)-1].At
			state := "fresh"
			switch {
			case now.Sub(latest) > 24*time.Hour:
				diag.SeriesStale++
				state = "stale"
			case len(s.Points) < 3:
				diag.SeriesInsufficient++
				state = "insufficient"
			default:
				diag.SeriesFresh++
			}
			if len(diag.Series) < 16 {
				diag.Series = append(diag.Series, CapacitySeriesState{
					NodeID: s.NodeID, Metric: s.Metric, State: state, Points: len(s.Points), LatestAt: latest,
				})
			}
		}
		diag.Stale = priorStale || diag.SeriesStale > 0
	}
	return diag
}

// countIncompleteCapacity counts nodes with at least one unmeasured capacity metric.
func countIncompleteCapacity(nodes []perf.NodeCapacityView) int {
	n := 0
	for _, nc := range nodes {
		if nc.CPUUtilization.State != perf.StateMeasured || nc.MemoryPressure.State != perf.StateMeasured ||
			nc.NetworkUtilization.State != perf.StateMeasured || nc.AvailableCapacity.State != perf.StateMeasured {
			n++
		}
	}
	return n
}

func BuildAIInput(store *storage.Store, since time.Duration) ai.Input {
	return BuildAIInputWithConfig(store, nil, since)
}

func BuildAIInputWithConfig(store *storage.Store, cfg *config.Config, since time.Duration) ai.Input {
	obj := ""
	if store != nil {
		obj, _ = store.Setting("operator_performance_objective")
	}
	if strings.TrimSpace(obj) == "" && cfg != nil {
		obj = cfg.Objective()
	}
	return automation.BuildAIInputWithPolicy(store, cfg, since, obj)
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
	RunAIDigestWithEvents(ctx, advisor, store, notifier, nil)
}

// RunAIDigestWithEvents executes RunAIDigest and asynchronously enqueues an advisory
// daily intelligence summary event into n8n when configured and unpaused.
func RunAIDigestWithEvents(ctx context.Context, advisor *ai.Advisor, store *storage.Store, notifier *notify.Notifier, rt *automation.Runtime) {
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
	enqueueRuntimeEvent(rt, orchestration.EventEnvelope{
		EventType:      orchestration.EventDailyIntelligenceSummary,
		CorrelationID:  fmt.Sprintf("digest-%s", now.Format("2006-01-02")),
		Source:         "ai_digest",
		Timestamp:      now,
		Scope:          orchestration.ResourceScope{Kind: "cluster"},
		Severity:       "info",
		Priority:       orchestration.PriorityRoutine,
		IdempotencyKey: fmt.Sprintf("daily-digest-%s", now.Format("2006-01-02")),
		Payload: map[string]any{
			"source":              res.Source,
			"fallback_reason":     res.FallbackReason,
			"evidence_confidence": res.Analysis.Confidence,
			"summary":             res.Analysis.SummaryFA,
			"issue_count":         len(res.Analysis.PrioritizedIssues),
			"advisory_only":       true,
		},
	})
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
	RunAnalysisWithEvents(store, az, notifier, nil)
}

// RunAnalysisWithEvents executes one analyzer pass and asynchronously publishes
// performance intelligence and node capacity alerts into n8n outbox when attached.
func RunAnalysisWithEvents(store *storage.Store, az *analyzer.Analyzer, notifier *notify.Notifier, rt *automation.Runtime) {
	if rt != nil && store != nil {
		now := time.Now().UTC()
		if nodes, nerr := store.Nodes(); nerr == nil {
			th := benchmark.DefaultResourcePressureThresholds()
			for _, n := range nodes {
				ps := benchmark.AssessNodeResourcePressure(n, now, th)
				if ps.Fresh && (ps.Overloaded || ps.Severity == "elevated") {
					sev := "warning"
					if ps.Overloaded {
						sev = "critical"
					}
					enqueueRuntimeEvent(rt, orchestration.EventEnvelope{
						EventType:      orchestration.EventServerCapacityAlert,
						CorrelationID:  fmt.Sprintf("cap-%s-%d", n.ID, now.Unix()/300),
						Source:         "capacity_monitor",
						Timestamp:      now,
						Scope:          orchestration.ResourceScope{Kind: "node", NodeID: n.ID},
						Severity:       sev,
						Priority:       orchestration.PriorityUrgent,
						IdempotencyKey: fmt.Sprintf("cap-%s-%d", n.ID, now.Unix()/300),
						Payload: map[string]any{
							"node_id":        n.ID,
							"severity":       ps.Severity,
							"overloaded":     ps.Overloaded,
							"headroom_state": ps.HeadroomState,
							"reasons":        ps.Reasons,
						},
					})
				}
			}
		}
	}
	ws, err := store.LatestWindowStart()
	if err != nil || ws.IsZero() {
		return
	}
	windows, err := store.RouteWindowsAt(ws)
	if err != nil || len(windows) == 0 {
		return
	}
	inbs, _ := store.Inbounds()
	localNodeID := ""
	if nodes, nerr := store.Nodes(); nerr == nil {
		for _, n := range nodes {
			if n.Addr == "local" {
				localNodeID = n.ID
				break
			}
		}
	}
	seenInfo := map[string]bool{}
	infos := make([]analyzer.InboundInfo, 0, len(inbs))
	for _, i := range inbs {
		k := fmt.Sprintf("%s|%d", i.NodeID, i.ID)
		if !seenInfo[k] {
			seenInfo[k] = true
			infos = append(infos, analyzer.InboundInfo{
				NodeID: i.NodeID, InboundID: i.ID, Direct: i.Direct, Tag: i.Tag,
				Protocol: i.Protocol, Transport: i.Transport, Security: i.Security,
			})
		}
		if (i.NodeID == storage.NodeUnresolved || i.NodeID == "") && localNodeID != "" {
			lk := fmt.Sprintf("%s|%d", localNodeID, i.ID)
			if !seenInfo[lk] {
				seenInfo[lk] = true
				infos = append(infos, analyzer.InboundInfo{
					NodeID: localNodeID, InboundID: i.ID, Direct: i.Direct, Tag: i.Tag,
					Protocol: i.Protocol, Transport: i.Transport, Security: i.Security,
				})
			}
		}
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
	if len(windows) > 0 {
		now := time.Now().UTC()
		sev := "info"
		if len(alerts) > 0 {
			sev = "warning"
		}
		enqueueRuntimeEvent(rt, orchestration.EventEnvelope{
			EventType:      orchestration.EventPerformanceAnalysisReport,
			CorrelationID:  fmt.Sprintf("perf-%d", ws.Unix()),
			Source:         "analyzer",
			Timestamp:      now,
			Scope:          orchestration.ResourceScope{Kind: "cluster"},
			Severity:       sev,
			Priority:       orchestration.PriorityRoutine,
			IdempotencyKey: fmt.Sprintf("perf-%d", ws.Unix()),
			Payload: map[string]any{
				"window_start":   ws.UTC().Format(time.RFC3339),
				"windows_count":  len(windows),
				"rankings_count": len(rankings),
				"alerts_count":   len(alerts),
			},
		})
	}
}

// AttachRemediationEvents wires Phase 5 safe remediation lifecycle milestones into the
// non-blocking Phase 6 n8n outbox without coupling user traffic or mutation locks to webhooks.
func AttachRemediationEvents(rt *automation.Runtime, eng *remediate.Engine) {
	if rt == nil || eng == nil {
		return
	}
	eng.SetOnChangeEvent(func(ev remediate.ChangeLifecycleEvent) {
		var eventType string
		sev := "info"
		prio := orchestration.PriorityNormal
		switch ev.State {
		case remediate.StateApplying:
			eventType = orchestration.EventChangeAuthorized
			sev = "warning"
			prio = orchestration.PriorityUrgent
		case remediate.StateApplied:
			eventType = orchestration.EventPostChangeVerified
		case remediate.StateRolledBack, remediate.StateRollbackFailed, remediate.StateVerificationFailed, remediate.StateManualInterventionNeeded:
			eventType = orchestration.EventRollbackReported
			sev = "warning"
			if ev.State != remediate.StateRolledBack {
				sev = "critical"
			}
			prio = orchestration.PriorityUrgent
		default:
			return
		}
		ts := ev.Timestamp.UTC()
		if ts.IsZero() {
			ts = time.Now().UTC()
		}
		enqueueRuntimeEvent(rt, orchestration.EventEnvelope{
			EventType:      eventType,
			CorrelationID:  ev.OperationID,
			OperationID:    ev.OperationID,
			Source:         "remediation_engine",
			Timestamp:      ts,
			Scope:          orchestration.ResourceScope{Kind: "inbound", NodeID: ev.NodeID, InboundID: ev.InboundID},
			Severity:       sev,
			Priority:       prio,
			IdempotencyKey: fmt.Sprintf("remed-%s-%s", ev.OperationID, ev.State),
			Payload: map[string]any{
				"operation_id":      ev.OperationID,
				"action":            ev.Action,
				"state":             string(ev.State),
				"lifecycle_stage":   ev.LifecycleStage,
				"actor":             ev.Actor,
				"error_code":        ev.ErrorCode,
				"detail":            ev.Detail,
				"rollback_verified": ev.RollbackVerified,
				"health_status":     ev.HealthStatus,
			},
		})
	})
}

func enqueueRuntimeEvent(rt *automation.Runtime, env orchestration.EventEnvelope) {
	if rt == nil || rt.N8N == nil || !rt.N8N.IsEnabled() || rt.Store == nil {
		return
	}
	if paused, err := rt.Store.Setting(automation.SettingN8NPaused); err == nil && strings.EqualFold(strings.TrimSpace(paused), "true") {
		return
	}
	if strings.TrimSpace(env.EventID) == "" {
		env.EventID = fmt.Sprintf("evt-%d", time.Now().UTC().UnixNano())
	}
	env.SchemaVersion = orchestration.EventSchemaVersion
	env.WorkflowVersion = orchestration.BundledWorkflowVersion
	_, _ = rt.N8N.EnqueueEvent(env)
}
