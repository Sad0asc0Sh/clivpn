package automation

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"time"

	"clivpn/internal/ai"
	"clivpn/internal/config"
	"clivpn/internal/dashboard"
	"clivpn/internal/dnsmanager"
	"clivpn/internal/orchestration"
	"clivpn/internal/storage"
)

// Runtime is the one shared assembly of the autopilot control plane. The panel daemon and the
// CLI both build it, so each process has exactly one DNS engine, one n8n client, one advisor,
// and one pause reader instead of a separately wired copy per entry point.
type Runtime struct {
	cfg *config.Config

	Store        *storage.Store
	DNS          *dnsmanager.Engine
	N8N          *orchestration.Client
	Advisor      *ai.Advisor
	Orchestrator *Orchestrator
	Sync         *SyncCoordinator

	dnsInitErr string

	// Warnings lists non-fatal assembly problems; healthy services are never affected by them.
	Warnings []string
}

// NewRuntime assembles the control plane from the loaded configuration.
func NewRuntime(cfg *config.Config, store *storage.Store) (*Runtime, error) {
	if cfg == nil {
		return nil, errors.New("config is required")
	}
	if store == nil {
		return nil, errors.New("store is required")
	}
	rt := &Runtime{cfg: cfg, Store: store}
	rt.DNS = rt.buildDNSEngine(cfg, store)

	n8n, err := orchestration.NewClient(cfg.N8N, store, nil)
	if err != nil {
		rt.warn("n8n client init failed (healthy services unaffected): %v", err)
	}
	rt.N8N = n8n

	rt.Advisor = ai.New(ai.Config{
		Enabled:                      cfg.AI.Enabled,
		APIBaseURL:                   cfg.AI.APIBaseURL,
		APIKey:                       cfg.AI.ResolveAPIKey(),
		Model:                        cfg.AI.Model,
		Language:                     cfg.AI.Language,
		DailyDigest:                  cfg.AI.DailyDigest,
		ProxyURL:                     cfg.AI.ProxyURL,
		MaxRequestsPerDay:            cfg.AI.MaxRequestsPerDay,
		MaxIncidentReportsPerEpisode: cfg.AI.MaxIncidentReportsPerEpisode,
	}, nil)
	rt.Advisor.SetLedger(store)

	rt.Orchestrator = NewOrchestrator(cfg, store, rt.DNS, rt.N8N, rt.Advisor, nil, nil)
	AttachDefaultPauseHooks(rt.Orchestrator, store)
	if _, rerr := rt.Orchestrator.ReconcilePersistedMode(); rerr != nil {
		rt.warn("automation persisted mode reconciliation failed: %v", rerr)
	}
	rt.Orchestrator.SetNodeStatusProvider(func() []NodeStatusSnapshot {
		nodes, _ := store.Nodes()
		out := make([]NodeStatusSnapshot, 0, len(nodes))
		for _, n := range nodes {
			out = append(out, NodeStatusSnapshot{NodeID: n.ID, Online: n.Online, Degraded: !n.Online})
		}
		return out
	})
	rt.Sync = NewSyncCoordinator(cfg, store, rt.DNS, nil, nil, nil)
	rt.Sync.SetN8NClient(rt.N8N)
	return rt, nil
}

// SetConfigPath records the config file path for contextual operator guidance.
func (rt *Runtime) SetConfigPath(path string) {
	if rt != nil && rt.Orchestrator != nil {
		rt.Orchestrator.SetConfigPath(path)
	}
}

// SetXUIChecker injects a read-only 3x-ui health checker (used in tests and custom wiring).
func (rt *Runtime) SetXUIChecker(fn func(context.Context) (bool, string)) {
	if rt != nil && rt.Orchestrator != nil {
		rt.Orchestrator.SetXUIChecker(fn)
	}
}

// Readiness returns the unified autopilot readiness report.
func (rt *Runtime) Readiness(ctx context.Context) ReadinessReport {
	if rt == nil || rt.Orchestrator == nil {
		var cfg *config.Config
		var store *storage.Store
		if rt != nil {
			cfg = rt.cfg
			store = rt.Store
		}
		return AssessReadiness(ctx, ReadinessInput{Config: cfg, Store: store})
	}
	return rt.Orchestrator.Readiness(ctx)
}

func (rt *Runtime) warn(format string, args ...any) {
	rt.Warnings = append(rt.Warnings, strings.TrimSpace(fmt.Sprintf(format, args...)))
}

// buildDNSEngine assembles the transactional DNS recovery engine with the one shared pause
// reader. It returns nil when no provider is configured or the provider cannot be initialized;
// the engine is also governed by dns_manager.enabled in its own configuration.
func (rt *Runtime) buildDNSEngine(cfg *config.Config, store *storage.Store) *dnsmanager.Engine {
	var provider dnsmanager.Provider
	switch strings.ToLower(strings.TrimSpace(cfg.DNSManager.Provider)) {
	case "mock":
		mp := dnsmanager.NewMockProvider(cfg.DNSManager.AllowedZones)
		// Hydrate seeded records from the local registry so CLI and panel mock state agree.
		if recs, err := store.ListManagedDNSRecords(); err == nil {
			for _, r := range recs {
				mp.SeedRecord(dnsmanager.DNSRecord{
					ID: r.ProviderRecordID, Zone: r.Zone, Name: r.Name, Type: r.RecordType,
					Content: r.Content, TTL: r.TTL, Proxied: r.Proxied, OwnerTag: r.OwnerTag,
				})
			}
		}
		provider = mp
	case "cloudflare":
		cf, err := dnsmanager.NewCloudflareProvider(dnsmanager.CloudflareConfig{
			BaseURL:               cfg.DNSManager.APIBaseURL,
			APIToken:              cfg.DNSManager.APIToken,
			APITokenEnv:           cfg.DNSManager.APITokenEnv,
			APITokenFile:          cfg.DNSManager.APITokenFile,
			AllowedZones:          cfg.DNSManager.AllowedZones,
			OwnerTag:              cfg.DNSManager.ManagedRecordOwner,
			AllowInsecureLoopback: cfg.DNSManager.AllowInsecureLoopback,
			Timeout:               time.Duration(cfg.DNSManager.VerifyTimeoutSeconds) * time.Second,
		})
		if err != nil {
			rt.dnsInitErr = err.Error()
			rt.warn("dnsmanager cloudflare init failed (healthy services unaffected): %v", err)
			return nil
		}
		provider = cf
	default:
		if cfg.DNSManager.Enabled {
			rt.dnsInitErr = fmt.Sprintf("unsupported or empty dns_manager.provider %q", cfg.DNSManager.Provider)
		}
		return nil
	}

	var authVer dnsmanager.AuthoritativeVerifier
	if len(cfg.DNSManager.AuthoritativeResolvers) > 0 || cfg.DNSManager.Provider == "cloudflare" {
		authVer = &dnsmanager.NetAuthoritativeVerifier{Resolvers: cfg.DNSManager.AuthoritativeResolvers}
	}
	snapKey := cfg.Automation.SnapshotKeyPath
	if snapKey == "" {
		snapKey = filepath.Join(filepath.Dir(cfg.Storage.DBPath), "dns_snapshot.key")
	}
	return dnsmanager.NewEngine(store, provider, authVer,
		&dnsmanager.HTTPServiceHealthChecker{
			Timeout: time.Duration(cfg.DNSManager.VerifyTimeoutSeconds) * time.Second,
			UseTLS:  true,
		},
		DNSEnginePauseCheck(store),
		dnsmanager.EngineConfig{
			Enabled:                    cfg.DNSManager.Enabled,
			ProviderName:               cfg.DNSManager.Provider,
			AllowedZones:               cfg.DNSManager.AllowedZones,
			ManagedRecordOwner:         cfg.DNSManager.ManagedRecordOwner,
			SnapshotKeyPath:            snapKey,
			LockLeaseDuration:          time.Duration(cfg.DNSManager.LockLeaseSeconds) * time.Second,
			LockAcquireTimeout:         time.Duration(cfg.DNSManager.LockAcquireTimeoutSeconds) * time.Second,
			VerifyTimeout:              time.Duration(cfg.DNSManager.VerifyTimeoutSeconds) * time.Second,
			AllowSubdomainProvisioning: cfg.Automation.AllowSubdomainProvisioning,
		}, nil)
}

func (rt *Runtime) dnsEngineConfig() dnsmanager.EngineConfig {
	if rt == nil || rt.cfg == nil {
		return dnsmanager.EngineConfig{}
	}
	return dnsmanager.EngineConfig{
		Enabled:                    rt.cfg.DNSManager.Enabled,
		ProviderName:               rt.cfg.DNSManager.Provider,
		AllowedZones:               rt.cfg.DNSManager.AllowedZones,
		ManagedRecordOwner:         rt.cfg.DNSManager.ManagedRecordOwner,
		LockLeaseDuration:          time.Duration(rt.cfg.DNSManager.LockLeaseSeconds) * time.Second,
		LockAcquireTimeout:         time.Duration(rt.cfg.DNSManager.LockAcquireTimeoutSeconds) * time.Second,
		VerifyTimeout:              time.Duration(rt.cfg.DNSManager.VerifyTimeoutSeconds) * time.Second,
		AllowSubdomainProvisioning: rt.cfg.Automation.AllowSubdomainProvisioning,
	}
}

// DiscoverDNS executes read-only DNS inventory discovery for configured allowed zones.
// If provider initialization failed, it records provider_unavailable while preserving prior snapshots.
func (rt *Runtime) DiscoverDNS(ctx context.Context, opts dnsmanager.DiscoveryOptions) (dnsmanager.DiscoveryReport, error) {
	if rt == nil {
		return dnsmanager.DiscoveryReport{}, errors.New("automation runtime is nil")
	}
	if rt.DNS != nil {
		return rt.DNS.DiscoverInventory(ctx, opts)
	}
	if opts.ProviderName == "" && rt.cfg != nil {
		opts.ProviderName = rt.cfg.DNSManager.Provider
	}
	if opts.ProviderReason == "" {
		opts.ProviderReason = rt.dnsInitErr
	}
	return dnsmanager.DiscoverInventory(ctx, rt.Store, nil, rt.dnsEngineConfig(), opts)
}

// DNSStatus inspects managed endpoints, managed records, and discovered provider inventory
// without mutating DNS or issuing unnecessary writes.
func (rt *Runtime) DNSStatus(_ context.Context, now time.Time) (dnsmanager.DNSStatusSummary, error) {
	if rt == nil {
		return dnsmanager.DNSStatusSummary{}, errors.New("automation runtime is nil")
	}
	var prov dnsmanager.Provider
	if rt.DNS != nil {
		prov = rt.DNS.Provider()
	}
	sum, err := dnsmanager.InspectInventoryStatus(rt.Store, rt.dnsEngineConfig(), prov, now, 0)
	if err == nil && rt.dnsInitErr != "" && !sum.ProviderAvailable {
		sum.DiscoveryReason = rt.dnsInitErr
	}
	return sum, err
}

// N8NHealth reports orchestration health without failing when n8n is not configured.
func (rt *Runtime) N8NHealth(ctx context.Context) orchestration.OrchestrationHealth {
	if rt == nil || rt.N8N == nil {
		return orchestration.OrchestrationHealth{Enabled: rt != nil && rt.cfg.N8N.Enabled}
	}
	return rt.N8N.HealthCheck(ctx)
}

// BuildDashboard constructs the unified operational picture from the shared control plane.
func (rt *Runtime) BuildDashboard(ctx context.Context, version string) dashboard.Model {
	if rt == nil || rt.cfg == nil {
		return dashboard.Build(ctx, dashboard.Sources{Version: version})
	}
	objective := rt.cfg.Objective()
	mode := rt.cfg.Automation.Mode
	var autoFacts dashboard.AutopilotFacts
	autoFacts.Enabled = rt.cfg.Automation.Enabled
	autoFacts.Mode = mode
	if rt.cfg.Automation.ProbeIntervalSeconds > 0 {
		autoFacts.ProbeInterval = time.Duration(rt.cfg.Automation.ProbeIntervalSeconds) * time.Second
	}
	if rt.Orchestrator != nil {
		mode = rt.Orchestrator.CurrentMode()
		autoFacts.Mode = mode
		if st, err := rt.Orchestrator.Status(); err == nil {
			autoFacts.Loaded = true
			autoFacts.GlobalPaused = st.GlobalPaused
			autoFacts.DNSPaused = st.DNSPaused
			autoFacts.N8NPaused = st.N8NPaused
			autoFacts.EmergencyStop = st.EmergencyStop
			autoFacts.EmergencyStopBy = st.EmergencyStopBy
			autoFacts.EmergencyStopWhy = st.EmergencyStopWhy
			autoFacts.EmergencyStopAt = st.EmergencyStopAt
			autoFacts.Coordinator = st.Coordinator
			autoFacts.LastEvaluatedAt = st.LastEvaluatedAt
			autoFacts.FrozenServices = append([]string(nil), st.FrozenServices...)
			autoFacts.ProtectedInbounds = st.ProtectedInbounds
			autoFacts.ComponentPaused = st.ComponentPaused
			autoFacts.PendingPlans = st.PendingPlans
			autoFacts.ActiveOperations = st.ActiveOperations
		}
	}

	var dnsFacts dashboard.DNSFacts
	dnsFacts.Enabled = rt.cfg.DNSManager.Enabled
	dnsFacts.Provider = rt.cfg.DNSManager.Provider
	if dSum, derr := rt.DNSStatus(ctx, time.Now().UTC()); derr == nil {
		dnsFacts.ManagedRecords = dSum.ManagedRecords
		dnsFacts.DiscoveredRecords = dSum.DiscoveredRecords
		dnsFacts.DiscoveryState = dSum.DiscoveryState
		dnsFacts.ProviderAvailable = dSum.ProviderAvailable
	}
	if rt.Store != nil {
		if eps, err := rt.Store.ListServiceEndpoints(); err == nil {
			dnsFacts.Endpoints = len(eps)
			for _, ep := range eps {
				if ep.Frozen {
					dnsFacts.Frozen++
				}
				hs := strings.ToLower(strings.TrimSpace(ep.HealthStatus))
				if hs != "" && hs != "unknown" {
					dnsFacts.HealthKnown++
					if hs == "healthy" || hs == "ok" {
						dnsFacts.Healthy++
					}
				}
			}
		}
	}

	n8nHealth := rt.N8NHealth(ctx)
	var readFacts dashboard.ReadinessFacts
	if rt.Orchestrator != nil {
		rep := rt.Orchestrator.ReadinessWithN8N(ctx, &n8nHealth)
		mode = rep.Mode.EffectiveMode
		autoFacts.Mode = mode
		autoFacts.ConfigMode = rep.Mode.ConfigMode
		autoFacts.PersistedMode = rep.Mode.PersistedMode
		autoFacts.ModeMismatch = rep.Mode.Mismatch
		autoFacts.AuthorizationRevoked = rep.Mode.AuthorizationRevoked
		if rep.LastCycleDiagnostic != nil && rep.LastCycleDiagnostic.Failed > 0 {
			autoFacts.LastCycleFailed = rep.LastCycleDiagnostic.Failed
			autoFacts.LastCycleError = rep.LastCycleDiagnostic.SummaryEN
		}
		readFacts = dashboard.ReadinessFacts{
			Evaluated:           true,
			OverallState:        rep.OverallState,
			MonitoringReady:     rep.MonitoringReady,
			ApprovalReady:       rep.ApprovalReady,
			ControlledAutoReady: rep.ControlledAutoReady,
			Authorized:          rep.Mode.Authorized,
			MandatoryMissing:    len(rep.MandatoryMissing),
			OptionalDegraded:    len(rep.OptionalDegraded),
			Summary:             readinessSummaryText(rep),
		}
	}

	n8nFacts := dashboard.N8NFacts{
		Enabled:          rt.cfg.N8N.Enabled,
		Paused:           n8nHealth.Paused,
		Reachable:        n8nHealth.Reachable,
		Mode:             firstNonEmpty(rt.cfg.N8N.Management, "none"),
		BaseURL:          firstNonEmpty(n8nHealth.BaseURL, rt.cfg.N8N.BaseURL),
		Version:          rt.cfg.N8N.ServerVersion,
		Error:            n8nHealth.Error,
		CheckedAt:        n8nHealth.CheckedAt,
		OutboxQueued:     n8nHealth.OutboxQueued,
		OutboxDeadLetter: n8nHealth.OutboxDeadLetter,
	}
	if rt.Store != nil {
		if workflows, err := rt.Store.ListN8NInstalledWorkflows(); err == nil && len(workflows) > 0 {
			templates, _ := orchestration.LoadWorkflowTemplates(rt.cfg.N8N.TemplateDir)
			sums := make(map[string]string, len(templates))
			for _, t := range templates {
				sums[t.Name] = t.Checksum
			}
			for _, wf := range workflows {
				state := orchestration.WorkflowStateCurrent
				if wantSum, ok := sums[wf.Name]; ok && wantSum != "" && wf.Checksum != wantSum {
					state = orchestration.WorkflowStateUpdate
				}
				n8nFacts.Workflows = append(n8nFacts.Workflows, dashboard.Workflow{
					Name:           wf.Name,
					State:          state,
					Published:      wf.Published,
					Registered:     wf.RemoteID != "",
					LastVerifiedAt: wf.LastVerifiedAt,
				})
			}
		}
	}

	var aiFacts dashboard.AIFacts
	aiFacts.Provider = rt.cfg.AI.APIBaseURL
	if rt.Advisor != nil {
		bs := rt.Advisor.BudgetStatus()
		lastOK, lastAt := rt.Advisor.LastProviderStatus()
		aiFacts.Enabled = bs.Enabled
		aiFacts.UsedToday = bs.UsedToday
		aiFacts.MaxPerDay = bs.MaxRequestsPerDay
		aiFacts.LastProviderOK = lastOK
		aiFacts.LastProviderAt = lastAt
		aiFacts.OfflineFallback = !bs.Enabled || (bs.MaxRequestsPerDay > 0 && bs.UsedToday >= bs.MaxRequestsPerDay) || (!lastAt.IsZero() && !lastOK)
	}

	truth := dashboard.TruthFlags{
		MonitoringEnabled: rt.cfg.Panel.LocalCollect || rt.cfg.Automation.Enabled || rt.cfg.Mode == "panel",
		IntegrationsTotal: 4,
	}
	if rt.Store != nil {
		now := time.Now().UTC()
		if nodes, err := rt.Store.Nodes(); err == nil {
			for _, n := range nodes {
				hb := storage.ResolveNodeHeartbeat(n, rt.cfg.Panel.NodeID, now, storage.NodeStaleThreshold)
				if !hb.Stale && (hb.Role == storage.NodeRoleLocalPanel || hb.Role == storage.NodeRoleRemoteAgent) {
					truth.IntegrationsConnected++
					break
				}
			}
		}
		if agents, err := rt.Store.ListBenchmarkAgents(); err == nil {
			truth.BenchmarkAgents = len(agents)
		}
		if invs, err := rt.Store.ListCoreInventory(); err == nil {
			truth.CoreInventoryCount = len(invs)
		}
		if profs, err := rt.Store.ListLabProfiles(); err == nil {
			truth.LabProfiles = len(profs)
		}
		if runs, err := rt.Store.ListLabRuns("", 50); err == nil {
			truth.LabRuns = len(runs)
		}
	}
	if rt.cfg.DNSManager.Enabled && rt.DNS != nil && len(rt.cfg.DNSManager.AllowedZones) > 0 {
		truth.IntegrationsConnected++
	}
	if n8nFacts.Enabled && n8nFacts.Reachable {
		truth.IntegrationsConnected++
	}
	if aiFacts.Enabled && !aiFacts.OfflineFallback {
		truth.IntegrationsConnected++
	}

	return dashboard.Build(ctx, dashboard.Sources{
		Version:     version,
		Mode:        mode,
		Objective:   objective,
		Store:       rt.Store,
		LocalNodeID: rt.cfg.Panel.NodeID,
		Autopilot:   autoFacts,
		Readiness:   readFacts,
		N8N:         n8nFacts,
		AI:          aiFacts,
		DNS:         dnsFacts,
		Truth:       truth,
	})
}

func readinessSummaryText(rep ReadinessReport) string {
	switch rep.OverallState {
	case "off":
		return "automation disabled"
	case "stopped":
		return "emergency stop engaged"
	case "blocked":
		if rep.MonitoringReady {
			return fmt.Sprintf("monitoring ready; controlled_auto blocked (%d mandatory missing)", len(rep.MandatoryMissing))
		}
		return fmt.Sprintf("blocked (%d mandatory missing)", len(rep.MandatoryMissing))
	case "degraded":
		return fmt.Sprintf("ready with %d optional/evidence warning(s)", len(rep.OptionalDegraded))
	default:
		return "all mandatory checks ready"
	}
}

// Close releases the coordination lease. The daemon calls it on shutdown.
func (rt *Runtime) Close() error {
	if rt == nil || rt.Orchestrator == nil {
		return nil
	}
	return rt.Orchestrator.ReleaseCoordination()
}

// ReconcileSyncRestart cleans dangling in-flight sync flags across restarts.
func (rt *Runtime) ReconcileSyncRestart(ctx context.Context) (int64, error) {
	if rt == nil || rt.Sync == nil {
		return 0, nil
	}
	return rt.Sync.ReconcileRestart(ctx)
}

// SyncAll executes a single-flight read-only sync across 3x-ui, DNS, graph, and service health.
func (rt *Runtime) SyncAll(ctx context.Context, opts SyncOptions) (SyncAllResult, error) {
	if rt == nil || rt.Sync == nil {
		return SyncAllResult{}, errors.New("sync coordinator unavailable")
	}
	return rt.Sync.SyncAll(ctx, opts)
}
