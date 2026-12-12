package automation

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"clivpn/internal/ai"
	"clivpn/internal/config"
	"clivpn/internal/dnsmanager"
	"clivpn/internal/optimizer"
	"clivpn/internal/orchestration"
	"clivpn/internal/storage"
	"clivpn/internal/xui"
)

// PanelClient abstracts read-only 3x-ui operations for the synchronization engine.
type PanelClient interface {
	PanelIdentity() string
	LoginContext(ctx context.Context) error
	ListInboundsContext(ctx context.Context) ([]xui.Inbound, error)
	ListNodesContext(ctx context.Context) ([]xui.Node, error)
	CheckChangeEventsContext(ctx context.Context, since time.Time, cursor string) (xui.PanelChangeFeed, error)
}

// PanelClientFactory constructs a read-only PanelClient for configured panel credentials.
type PanelClientFactory func(cfg *config.Config) (PanelClient, error)

// SyncOptions configures a single on-demand, startup, or periodic synchronization pass.
type SyncOptions struct {
	Trigger      string        // startup | periodic | on_demand | telegram | cli
	Zones        []string      // optional zone filter (defaults to dns_manager.allowed_zones)
	ForceFullDNS bool          // bypass DNS change-event fast-path when true
	Timeout      time.Duration // optional per-pass timeout bound
	// DryRun previews panel reconciliation and never writes inventory or sync status.
	DryRun bool
}

// SyncTargetOutcome captures the read-only synchronization result for one subsystem target.
type SyncTargetOutcome struct {
	TargetKey         string                           `json:"target_key"`
	TargetType        string                           `json:"target_type"`
	ProviderName      string                           `json:"provider_name"`
	SyncMode          string                           `json:"sync_mode"`
	Status            string                           `json:"status"`
	RecordsObserved   int                              `json:"records_observed"`
	CurrentRecords    int                              `json:"current_records"`
	StaleRecords      int                              `json:"stale_records"`
	PrunedRecords     int                              `json:"pruned_records"`
	DriftDetected     int                              `json:"drift_detected"`
	SkippedNoChanges  bool                             `json:"skipped_no_changes,omitempty"`
	DryRun            bool                             `json:"dry_run,omitempty"`
	TwinsWouldBeStale int                              `json:"twins_would_be_stale,omitempty"`
	Preview           *storage.InboundReconcilePreview `json:"preview,omitempty"`
	Error             string                           `json:"error,omitempty"`
	DurationMs        int64                            `json:"duration_ms"`
	LastSuccessAt     time.Time                        `json:"last_success_at,omitempty"`
}

// SyncAllResult summarizes a unified live synchronization pass across panel, DNS, graph, and health.
type SyncAllResult struct {
	SyncRunID     string                          `json:"sync_run_id"`
	Trigger       string                          `json:"trigger"`
	StartedAt     time.Time                       `json:"started_at"`
	CompletedAt   time.Time                       `json:"completed_at"`
	PanelOutcome  *SyncTargetOutcome              `json:"panel_outcome,omitempty"`
	DNSOutcome    *SyncTargetOutcome              `json:"dns_outcome,omitempty"`
	HealthOutcome *SyncTargetOutcome              `json:"health_outcome,omitempty"`
	GraphEdges    int                             `json:"graph_edges"`
	DriftEvents   []storage.InfraDriftEventRecord `json:"drift_events,omitempty"`
	Errors        []string                        `json:"errors,omitempty"`
}

type singleFlightCall struct {
	done chan struct{}
	res  any
	err  error
}

// SyncCoordinator executes single-flight, bounded-concurrency, read-only live synchronization
// across 3x-ui panels, DNS providers, infrastructure dependency graphs, and service health probes,
// recording persistent configuration drift without auto-reversing manual operator changes.
type SyncCoordinator struct {
	cfg          *config.Config
	store        *storage.Store
	dns          *dnsmanager.Engine
	panelFactory PanelClientFactory
	prober       ServiceProber
	n8n          *orchestration.Client
	now          func() time.Time

	concurrency int
	graphMu     sync.Mutex
	sfMu        sync.Mutex
	sfCalls     map[string]*singleFlightCall
	certStateMu sync.Mutex
	lastCertOK  map[string]bool
}

// NewSyncCoordinator constructs the unified live synchronization engine.
func NewSyncCoordinator(
	cfg *config.Config,
	store *storage.Store,
	dnsEng *dnsmanager.Engine,
	panelFactory PanelClientFactory,
	prober ServiceProber,
	nowFn func() time.Time,
) *SyncCoordinator {
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}
	if panelFactory == nil {
		panelFactory = defaultPanelClientFactory
	}
	if prober == nil {
		prober = &NetServiceProber{Timeout: 5 * time.Second, Now: nowFn}
	}
	conc := 2
	if cfg != nil && cfg.Automation.SyncConcurrency > 0 {
		conc = cfg.Automation.SyncConcurrency
	}
	if conc > 4 {
		conc = 4
	}
	return &SyncCoordinator{
		cfg:          cfg,
		store:        store,
		dns:          dnsEng,
		panelFactory: panelFactory,
		prober:       prober,
		now:          nowFn,
		concurrency:  conc,
		sfCalls:      make(map[string]*singleFlightCall),
		lastCertOK:   make(map[string]bool),
	}
}

// SetN8NClient attaches an optional orchestration client for non-blocking Phase 6
// asynchronous event publishing (sync cycles never wait on external webhooks).
func (s *SyncCoordinator) SetN8NClient(client *orchestration.Client) {
	if s == nil {
		return
	}
	s.n8n = client
}

func outcomeRecords(o *SyncTargetOutcome) int {
	if o == nil {
		return 0
	}
	return o.RecordsObserved
}

func (s *SyncCoordinator) emitEvent(
	eventType string,
	scope orchestration.ResourceScope,
	configRevision string,
	severity string,
	priority int,
	idemp string,
	payload map[string]any,
	refs ...string,
) {
	if s == nil || s.n8n == nil || s.cfg == nil || !s.cfg.N8N.Enabled {
		return
	}
	if s.store != nil {
		if paused, err := s.store.Setting(SettingN8NPaused); err == nil && strings.EqualFold(strings.TrimSpace(paused), "true") {
			return
		}
	}
	now := s.now().UTC()
	env := orchestration.EventEnvelope{
		SchemaVersion:   orchestration.EventSchemaVersion,
		WorkflowVersion: orchestration.BundledWorkflowVersion,
		EventID:         newID("evt"),
		CorrelationID:   firstNonEmpty(idemp, newID("corr")),
		EventType:       eventType,
		Source:          "sync_coordinator",
		Timestamp:       now,
		Scope:           scope,
		ConfigRevision:  configRevision,
		EvidenceRefs:    refs,
		Severity:        severity,
		Priority:        priority,
		Payload:         payload,
		IdempotencyKey:  idemp,
	}
	_, _ = s.n8n.EnqueueEvent(env)
}

func (s *SyncCoordinator) emitDriftEvents(runID string, scope orchestration.ResourceScope, rev string, drifts []storage.InfraDriftEventRecord) {
	if len(drifts) == 0 {
		return
	}
	sev := "warning"
	categories := make([]string, 0, len(drifts))
	seen := make(map[string]struct{}, len(drifts))
	for _, d := range drifts {
		if d.EntityType != "" && d.ChangeKind != "" {
			key := d.EntityType + ":" + d.ChangeKind
			if _, ok := seen[key]; !ok {
				seen[key] = struct{}{}
				categories = append(categories, key)
			}
		}
	}
	sort.Strings(categories)
	latest := drifts[len(drifts)-1]
	s.emitEvent(
		orchestration.EventConfigDriftDetected,
		scope,
		rev,
		sev,
		orchestration.PriorityNormal,
		"drift:"+runID,
		map[string]any{
			"run_id":          runID,
			"drift_count":     len(drifts),
			"drift_types":     categories,
			"latest_change":   latest.ChangeKind,
			"latest_label":    latest.EntityLabel,
			"latest_resource": latest.EntityKey,
		},
		runID,
	)
}

func defaultPanelClientFactory(cfg *config.Config) (PanelClient, error) {
	if cfg == nil || strings.TrimSpace(cfg.Panel.XUIURL) == "" {
		return nil, errors.New("3x-ui panel URL is not configured")
	}
	c, err := xui.NewClient(cfg.Panel.XUIURL, cfg.Panel.APIToken, cfg.Panel.Username, cfg.Panel.Password)
	if err != nil {
		return nil, err
	}
	timeout := time.Duration(cfg.Panel.SyncTimeoutSeconds) * time.Second
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	maxRetries := cfg.Panel.SyncMaxRetries
	if maxRetries < 0 {
		maxRetries = 0
	}
	c.SetRetryPolicy(timeout, maxRetries, 200*time.Millisecond, 3*time.Second)
	return c, nil
}

// ReconcileRestart cleans up dangling in-flight sync indicators after daemon crashes/restarts
// while strictly preserving last-known-good snapshots and revision history.
func (s *SyncCoordinator) ReconcileRestart(_ context.Context) (int64, error) {
	if s == nil || s.store == nil {
		return 0, errors.New("sync store unavailable")
	}
	return s.store.MarkInFlightInfraSyncsInterrupted(s.now().UTC())
}

func (s *SyncCoordinator) doSingleFlight(ctx context.Context, key string, fn func() (any, error)) (any, error) {
	s.sfMu.Lock()
	if active, ok := s.sfCalls[key]; ok {
		s.sfMu.Unlock()
		select {
		case <-active.done:
			return active.res, active.err
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	call := &singleFlightCall{done: make(chan struct{})}
	s.sfCalls[key] = call
	s.sfMu.Unlock()

	res, err := fn()
	call.res = res
	call.err = err
	close(call.done)

	s.sfMu.Lock()
	delete(s.sfCalls, key)
	s.sfMu.Unlock()
	return res, err
}

func (s *SyncCoordinator) withTimeout(ctx context.Context, fallback time.Duration) (context.Context, context.CancelFunc) {
	if ctx == nil {
		ctx = context.Background()
	}
	if _, hasDL := ctx.Deadline(); hasDL {
		return context.WithCancel(ctx)
	}
	if fallback <= 0 {
		fallback = 30 * time.Second
	}
	return context.WithTimeout(ctx, fallback)
}

// SyncAll executes bounded-concurrency single-flight synchronization across 3x-ui panel,
// DNS inventory, dependency graph rebuild, and lightweight service health checks.
func (s *SyncCoordinator) SyncAll(ctx context.Context, opts SyncOptions) (SyncAllResult, error) {
	if s == nil || s.store == nil {
		return SyncAllResult{}, errors.New("sync coordinator is not initialized")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	raw, err := s.doSingleFlight(ctx, "all", func() (any, error) {
		return s.syncAllInner(ctx, opts)
	})
	if err != nil && raw == nil {
		return SyncAllResult{}, err
	}
	res, _ := raw.(SyncAllResult)
	return res, err
}

func (s *SyncCoordinator) syncAllInner(ctx context.Context, opts SyncOptions) (SyncAllResult, error) {
	started := s.now().UTC()
	trigger := firstNonEmpty(opts.Trigger, "periodic")
	runID := newID("sync")
	out := SyncAllResult{
		SyncRunID: runID,
		Trigger:   trigger,
		StartedAt: started,
	}

	timeout := opts.Timeout
	if timeout <= 0 && s.cfg != nil && s.cfg.Panel.SyncTimeoutSeconds > 0 {
		timeout = time.Duration(s.cfg.Panel.SyncTimeoutSeconds) * time.Second
	}
	runCtx, cancel := s.withTimeout(ctx, maxSyncDuration(timeout, 45*time.Second))
	defer cancel()

	if opts.DryRun {
		po, _, perr := s.syncPanelDirect(runCtx, opts, trigger, runID)
		out.PanelOutcome = &po
		out.CompletedAt = s.now().UTC()
		return out, perr
	}

	sem := make(chan struct{}, s.concurrency)
	var wg sync.WaitGroup
	var mu sync.Mutex
	var errs []error

	// Run panel sync and DNS sync bounded by concurrency semaphore.
	wg.Add(2)
	go func() {
		defer wg.Done()
		select {
		case sem <- struct{}{}:
			defer func() { <-sem }()
		case <-runCtx.Done():
			mu.Lock()
			err := runCtx.Err()
			out.PanelOutcome = &SyncTargetOutcome{
				TargetKey: "panel", TargetType: storage.InfraSyncTargetPanel, ProviderName: "3x-ui",
				Status: storage.InfraSyncStatusError, Error: redactErr(err),
			}
			errs = append(errs, fmt.Errorf("panel sync: %w", err))
			out.Errors = append(out.Errors, "panel: "+redactErr(err))
			mu.Unlock()
			return
		}
		po, drifts, perr := s.syncPanelDirect(runCtx, opts, trigger, runID)
		mu.Lock()
		out.PanelOutcome = &po
		out.DriftEvents = append(out.DriftEvents, drifts...)
		if perr != nil {
			errs = append(errs, fmt.Errorf("panel sync: %w", perr))
			out.Errors = append(out.Errors, "panel: "+redactErr(perr))
		}
		mu.Unlock()
	}()

	go func() {
		defer wg.Done()
		select {
		case sem <- struct{}{}:
			defer func() { <-sem }()
		case <-runCtx.Done():
			mu.Lock()
			err := runCtx.Err()
			out.DNSOutcome = &SyncTargetOutcome{
				TargetKey: "dns", TargetType: storage.InfraSyncTargetDNS,
				Status: storage.InfraSyncStatusError, Error: redactErr(err),
			}
			errs = append(errs, fmt.Errorf("dns sync: %w", err))
			out.Errors = append(out.Errors, "dns: "+redactErr(err))
			mu.Unlock()
			return
		}
		do, drifts, derr := s.syncDNSDirect(runCtx, opts, trigger, runID)
		mu.Lock()
		out.DNSOutcome = &do
		out.DriftEvents = append(out.DriftEvents, drifts...)
		if derr != nil {
			errs = append(errs, fmt.Errorf("dns sync: %w", derr))
			out.Errors = append(out.Errors, "dns: "+redactErr(derr))
		}
		mu.Unlock()
	}()
	wg.Wait()

	// Run lightweight service health check concurrently bounded & update cert drift if detected.
	ho, hDrifts, herr := s.syncHealthDirect(runCtx, trigger, runID)
	out.HealthOutcome = &ho
	out.DriftEvents = append(out.DriftEvents, hDrifts...)
	if herr != nil {
		errs = append(errs, fmt.Errorf("health probe: %w", herr))
		out.Errors = append(out.Errors, "health: "+redactErr(herr))
	}

	// Rebuild dependency graph and record graph-level dependency drift safely.
	edges, gDrifts, gerr := s.rebuildGraphWithDrift(runID, s.now().UTC())
	out.GraphEdges = len(edges)
	out.DriftEvents = append(out.DriftEvents, gDrifts...)
	if gerr != nil {
		errs = append(errs, fmt.Errorf("graph rebuild: %w", gerr))
		out.Errors = append(out.Errors, "graph: "+redactErr(gerr))
	}

	out.CompletedAt = s.now().UTC()
	sev := "info"
	prio := orchestration.PriorityRoutine
	if len(errs) > 0 || len(out.DriftEvents) > 0 {
		sev = "warning"
		prio = orchestration.PriorityNormal
	}
	s.emitEvent(
		orchestration.EventInfraDiscoveryReport,
		orchestration.ResourceScope{Kind: "cluster"},
		runID,
		sev,
		prio,
		"discovery:"+runID,
		map[string]any{
			"run_id":        runID,
			"trigger":       trigger,
			"graph_edges":   out.GraphEdges,
			"drift_count":   len(out.DriftEvents),
			"error_count":   len(out.Errors),
			"panel_records": outcomeRecords(out.PanelOutcome),
			"dns_records":   outcomeRecords(out.DNSOutcome),
			"endpoints":     outcomeRecords(out.HealthOutcome),
		},
		runID,
	)
	return out, errors.Join(errs...)
}

// SyncPanel synchronizes 3x-ui inbounds and nodes under single-flight protection,
// updates digital twins and dependency graph, and records configuration drift.
func (s *SyncCoordinator) SyncPanel(ctx context.Context, opts SyncOptions) (SyncTargetOutcome, error) {
	if s == nil || s.store == nil {
		return SyncTargetOutcome{}, errors.New("sync coordinator is not initialized")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	raw, err := s.doSingleFlight(ctx, "panel", func() (any, error) {
		timeout := opts.Timeout
		if timeout <= 0 && s.cfg != nil && s.cfg.Panel.SyncTimeoutSeconds > 0 {
			timeout = time.Duration(s.cfg.Panel.SyncTimeoutSeconds) * time.Second
		}
		runCtx, cancel := s.withTimeout(ctx, maxSyncDuration(timeout, 30*time.Second))
		defer cancel()

		runID := newID("sync-panel")
		trigger := firstNonEmpty(opts.Trigger, "periodic")
		o, _, serr := s.syncPanelDirect(runCtx, opts, trigger, runID)
		if !opts.DryRun {
			_, _, _ = s.rebuildGraphWithDrift(runID, s.now().UTC())
		}
		return o, serr
	})
	if err != nil && raw == nil {
		return SyncTargetOutcome{}, err
	}
	o, _ := raw.(SyncTargetOutcome)
	return o, err
}

// SyncDNS synchronizes discovered DNS inventory across allowed zones using change-events if supported
// or clean polling fallback otherwise, preserving prior snapshots on errors and recording DNS drift.
func (s *SyncCoordinator) SyncDNS(ctx context.Context, opts SyncOptions) (SyncTargetOutcome, error) {
	if s == nil || s.store == nil {
		return SyncTargetOutcome{}, errors.New("sync coordinator is not initialized")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	raw, err := s.doSingleFlight(ctx, "dns", func() (any, error) {
		timeout := opts.Timeout
		if timeout <= 0 && s.cfg != nil && s.cfg.DNSManager.VerifyTimeoutSeconds > 0 {
			timeout = time.Duration(s.cfg.DNSManager.VerifyTimeoutSeconds) * 2 * time.Second
		}
		runCtx, cancel := s.withTimeout(ctx, maxSyncDuration(timeout, 30*time.Second))
		defer cancel()

		runID := newID("sync-dns")
		trigger := firstNonEmpty(opts.Trigger, "periodic")
		o, _, serr := s.syncDNSDirect(runCtx, opts, trigger, runID)
		_, _, _ = s.rebuildGraphWithDrift(runID, s.now().UTC())
		return o, serr
	})
	if err != nil && raw == nil {
		return SyncTargetOutcome{}, err
	}
	o, _ := raw.(SyncTargetOutcome)
	return o, err
}

// SyncServiceHealth executes lightweight bounded health checks on registered endpoints
// without delaying or triggering heavyweight automation remediation loops.
func (s *SyncCoordinator) SyncServiceHealth(ctx context.Context, trigger string) (SyncTargetOutcome, error) {
	if s == nil || s.store == nil {
		return SyncTargetOutcome{}, errors.New("sync coordinator is not initialized")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	raw, err := s.doSingleFlight(ctx, "health", func() (any, error) {
		runCtx, cancel := s.withTimeout(ctx, 20*time.Second)
		defer cancel()
		runID := newID("sync-health")
		o, _, herr := s.syncHealthDirect(runCtx, firstNonEmpty(trigger, "periodic"), runID)
		return o, herr
	})
	if err != nil && raw == nil {
		return SyncTargetOutcome{}, err
	}
	o, _ := raw.(SyncTargetOutcome)
	return o, err
}

func (s *SyncCoordinator) syncPanelDirect(ctx context.Context, opts SyncOptions, trigger, runID string) (SyncTargetOutcome, []storage.InfraDriftEventRecord, error) {
	start := s.now().UTC()
	client, err := s.panelFactory(s.cfg)
	if err != nil {
		targetKey := "panel:unconfigured"
		out := SyncTargetOutcome{
			TargetKey:    targetKey,
			TargetType:   storage.InfraSyncTargetPanel,
			ProviderName: "3x-ui",
			SyncMode:     trigger,
			Status:       storage.InfraSyncStatusUnavailable,
			Error:        redactErr(err),
			DurationMs:   elapsedMs(start, s.now().UTC()),
		}
		_ = s.store.FinishInfraSyncFailure(targetKey, storage.InfraSyncTargetPanel, "3x-ui", "3x-ui Panel", trigger, storage.InfraSyncStatusUnavailable, out.Error, out.DurationMs, s.now().UTC())
		return out, nil, err
	}

	panelID := client.PanelIdentity()
	targetKey := "panel:" + panelID
	if !opts.DryRun {
		_ = s.store.BeginInfraSyncAttempt(targetKey, storage.InfraSyncTargetPanel, "3x-ui", "3x-ui "+panelID, trigger, start)
	}

	prevStatus, hasPrevStatus, _ := s.store.GetInfraSyncStatus(targetKey)
	prevTwins, _ := s.store.ListInboundDigitalTwins(storage.InboundTwinFilter{PanelID: panelID, IncludeStale: true})
	prevNodes, _ := s.store.Nodes()

	if err := client.LoginContext(ctx); err != nil {
		now := s.now().UTC()
		// A transport/auth failure is not evidence that an inbound disappeared.
		// Keep the last-known-good twins current and expose the failure through
		// infra_sync_status (unavailable + preserved last_success_at) instead.
		msg := redactErr(err)
		dur := elapsedMs(start, now)
		_ = s.store.FinishInfraSyncFailure(targetKey, storage.InfraSyncTargetPanel, "3x-ui", "3x-ui "+panelID, "polling_fallback", storage.InfraSyncStatusUnavailable, msg, dur, now)
		return SyncTargetOutcome{
			TargetKey:     targetKey,
			TargetType:    storage.InfraSyncTargetPanel,
			ProviderName:  "3x-ui",
			SyncMode:      "polling_fallback",
			Status:        storage.InfraSyncStatusUnavailable,
			Error:         msg,
			DurationMs:    dur,
			LastSuccessAt: prevStatus.LastSuccessAt,
		}, nil, err
	}

	// Separate current identities from tombstones once: a stale twin is never a
	// current record even when the upstream change feed reports no changes.
	prevCurrent, prevStale, prevTotal := 0, 0, len(prevTwins)
	for _, tw := range prevTwins {
		if tw.Stale || !tw.PresentUpstream {
			prevStale++
		} else {
			prevCurrent++
		}
	}
	if c, st, tot, cerr := CountInboundIdentities(s.store); cerr == nil {
		prevCurrent, prevStale, prevTotal = c, st, tot
	}
	// Check change-event stream if enabled and panel already has a known good baseline (not on initial startup).
	syncMode := "polling_fallback"
	supportsEvents := false
	nextCursor := prevStatus.LastCursor
	preferEvents := s.cfg == nil || s.cfg.DNSManager.PreferChangeEvents
	if preferEvents && trigger != "startup" && hasPrevStatus && !prevStatus.LastSuccessAt.IsZero() && len(prevTwins) > 0 {
		feed, ferr := client.CheckChangeEventsContext(ctx, prevStatus.LastSuccessAt, prevStatus.LastCursor)
		if ferr == nil && feed.Supported {
			supportsEvents = true
			syncMode = "change_events"
			if feed.Cursor != "" {
				nextCursor = feed.Cursor
			}
			if !feed.HasChanges {
				now := s.now().UTC()
				dur := elapsedMs(start, now)
				_ = s.store.FinishInfraSyncSuccess(storage.InfraSyncStatusRecord{
					TargetKey:             targetKey,
					TargetType:            storage.InfraSyncTargetPanel,
					ProviderName:          "3x-ui",
					DisplayName:           "3x-ui " + panelID,
					SyncMode:              syncMode,
					Status:                storage.InfraSyncStatusOK,
					SupportsEvents:        true,
					RecordsObserved:       prevCurrent,
					CurrentRecords:        prevCurrent,
					StaleRecords:          prevStale,
					LastCursor:            nextCursor,
					LastKnownGoodRevision: prevStatus.LastKnownGoodRevision,
					LastKnownGoodSummary:  fmt.Sprintf("inbounds=%d current=%d stale=%d total=%d nodes=%d", prevCurrent, prevCurrent, prevStale, prevTotal, len(prevNodes)),
					LastDurationMs:        dur,
					LastAttemptAt:         now,
					LastSuccessAt:         now,
					UpdatedAt:             now,
				})
				return SyncTargetOutcome{
					TargetKey:        targetKey,
					TargetType:       storage.InfraSyncTargetPanel,
					ProviderName:     "3x-ui",
					SyncMode:         syncMode,
					Status:           storage.InfraSyncStatusOK,
					RecordsObserved:  prevCurrent,
					CurrentRecords:   prevCurrent,
					StaleRecords:     prevStale,
					SkippedNoChanges: true,
					DurationMs:       dur,
					LastSuccessAt:    now,
				}, nil, nil
			}
		}
	}

	inbs, err := client.ListInboundsContext(ctx)
	if err != nil {
		now := s.now().UTC()
		// Preserve the last successful snapshot; a failed fetch proves nothing
		// about upstream presence.
		msg := redactErr(err)
		dur := elapsedMs(start, now)
		_ = s.store.FinishInfraSyncFailure(targetKey, storage.InfraSyncTargetPanel, "3x-ui", "3x-ui "+panelID, syncMode, storage.InfraSyncStatusUnavailable, msg, dur, now)
		return SyncTargetOutcome{
			TargetKey:     targetKey,
			TargetType:    storage.InfraSyncTargetPanel,
			ProviderName:  "3x-ui",
			SyncMode:      syncMode,
			Status:        storage.InfraSyncStatusUnavailable,
			Error:         msg,
			DurationMs:    dur,
			LastSuccessAt: prevStatus.LastSuccessAt,
		}, nil, err
	}

	nodes, nerr := client.ListNodesContext(ctx)
	if nerr != nil {
		now := s.now().UTC()
		// Same as inbound fetch failure: retain last-known-good twins.
		msg := redactErr(nerr)
		dur := elapsedMs(start, now)
		_ = s.store.FinishInfraSyncFailure(targetKey, storage.InfraSyncTargetPanel, "3x-ui", "3x-ui "+panelID, syncMode, storage.InfraSyncStatusDegraded, msg, dur, now)
		return SyncTargetOutcome{
			TargetKey:     targetKey,
			TargetType:    storage.InfraSyncTargetPanel,
			ProviderName:  "3x-ui",
			SyncMode:      syncMode,
			Status:        storage.InfraSyncStatusDegraded,
			Error:         msg,
			DurationMs:    dur,
			LastSuccessAt: prevStatus.LastSuccessAt,
		}, nil, nerr
	}

	now := s.now().UTC()
	defaultNode := "master"
	if s.cfg != nil && strings.TrimSpace(s.cfg.Panel.NodeID) != "" {
		defaultNode = strings.TrimSpace(s.cfg.Panel.NodeID)
	}

	objectiveOverrides := map[string]optimizer.Purpose{}
	if s.cfg != nil {
		for title, purpose := range s.cfg.Optimizer.ObjectiveOverrides {
			switch strings.ToLower(strings.TrimSpace(purpose)) {
			case string(optimizer.Speed):
				objectiveOverrides[title] = optimizer.Speed
			case string(optimizer.Gaming):
				objectiveOverrides[title] = optimizer.Gaming
			}
		}
	}
	nodeNames := make(map[string]string, len(nodes))
	for _, n := range nodes {
		nodeNames[n.ID] = n.Name
	}
	// Registered fleet nodes also make "master" a guess when the panel exposes no
	// per-inbound node metadata.
	remoteNodeCount := 0
	if s.store != nil {
		if stored, serr := s.store.Nodes(); serr == nil {
			for _, n := range stored {
				if id := strings.TrimSpace(n.ID); id != "" && id != strings.TrimSpace(defaultNode) {
					remoteNodeCount++
				}
			}
		}
	}

	// Operator-reviewed associations may resolve a node attribution explicitly. They
	// are inventory evidence, never mutation authorization.
	assocNodeByTwin := map[string]string{}
	assocNodeByID := map[string]string{}
	idByTwinKey := map[string]string{}
	if existingTwins, terr := s.store.ListInboundDigitalTwins(storage.InboundTwinFilter{PanelID: panelID, IncludeStale: true}); terr == nil {
		for _, tw := range existingTwins {
			idByTwinKey[tw.TwinKey] = firstNonEmpty(tw.IdentityKey, storage.InboundIdentityKey(panelID, tw.InboundID))
		}
	}
	if assocs, aerr := s.store.ListInventoryAssociations(); aerr == nil {
		for _, a := range assocs {
			if key, node := strings.TrimSpace(a.TwinKey), strings.TrimSpace(a.NodeID); key != "" && node != "" {
				assocNodeByTwin[key] = node
				if idKey := idByTwinKey[key]; idKey != "" {
					assocNodeByID[idKey] = node
				}
			}
		}
	}
	sinbs := make([]storage.Inbound, 0, len(inbs))
	twins := make([]storage.InboundDigitalTwinRecord, 0, len(inbs))
	for _, inb := range inbs {
		nodeID, source, attribution := resolveInboundNode(inb, nodes, defaultNode, remoteNodeCount)
		assocNode := assocNodeByTwin[storage.InboundTwinKey(panelID, nodeID, inb.ID)]
		if assocNode == "" {
			assocNode = assocNodeByID[storage.InboundIdentityKey(panelID, inb.ID)]
		}
		if assocNode != "" {
			nodeID, source, attribution = assocNode, "operator_association", storage.NodeAttributionResolved
		}
		sinbs = append(sinbs, storage.Inbound{
			ID: inb.ID, NodeID: nodeID, Port: inb.Port, Protocol: inb.Protocol,
			Transport: inb.Transport, Security: inb.Security, Tag: inb.Tag, Direct: inb.Direct,
		})
		twins = append(twins, BuildInboundDigitalTwinWithAttribution(panelID, nodeID, nodeNames[nodeID], inb, attribution, source, objectiveOverrides))
	}
	// A snapshot is complete only when every panel node is online: an offline node may
	// hide inbounds, so its absence must never retire another observation's rows.
	snapshotComplete := true
	for _, n := range nodes {
		if !n.Online {
			snapshotComplete = false
			break
		}
	}
	scope := storage.InboundReconcileScope{
		SourceKey:   "panel:" + panelID,
		Complete:    snapshotComplete,
		AdoptLegacy: true,
	}
	if opts.DryRun {
		preview, perr := s.store.PreviewInboundReconcile(scope, sinbs)
		if perr != nil {
			return SyncTargetOutcome{TargetKey: targetKey, Status: storage.InfraSyncStatusError, Error: redactErr(perr)}, nil, perr
		}
		observedIDs := map[int]bool{}
		for _, tw := range twins {
			observedIDs[tw.InboundID] = true
		}
		twinsWouldBeStale := 0
		if existing, lerr := s.store.ListInboundDigitalTwins(storage.InboundTwinFilter{PanelID: panelID, IncludeStale: true}); lerr == nil {
			for _, tw := range existing {
				if (tw.Stale || !tw.PresentUpstream) || observedIDs[tw.InboundID] {
					continue
				}
				twinsWouldBeStale++
			}
		}
		return SyncTargetOutcome{
			TargetKey:         targetKey,
			TargetType:        storage.InfraSyncTargetPanel,
			ProviderName:      "3x-ui",
			SyncMode:          trigger,
			Status:            storage.InfraSyncStatusOK,
			RecordsObserved:   len(inbs),
			CurrentRecords:    prevCurrent,
			StaleRecords:      preview.Stale,
			DryRun:            true,
			TwinsWouldBeStale: twinsWouldBeStale,
			Preview:           &preview,
			LastSuccessAt:     prevStatus.LastSuccessAt,
		}, nil, nil
	}
	if err := s.store.ReconcileInbounds(scope, sinbs); err != nil {
		return SyncTargetOutcome{TargetKey: targetKey, Status: storage.InfraSyncStatusError, Error: redactErr(err)}, nil, err
	}
	for _, n := range nodes {
		_ = s.store.UpsertPanelDiscoveredNode(n.ID, n.Name, n.Addr, n.Online, now)
	}
	// The same evidence-derived completeness governs twin staleness: an offline node
	// must not make its inbounds look missing upstream.
	persistedTwins, err := s.store.ReconcileInboundTwinsSnapshot(panelID, snapshotComplete, twins, now)
	if err != nil {
		return SyncTargetOutcome{TargetKey: targetKey, Status: storage.InfraSyncStatusError, Error: redactErr(err)}, nil, err
	}

	afterNodes, _ := s.store.Nodes()
	allTwinsAfter, _ := s.store.ListInboundDigitalTwins(storage.InboundTwinFilter{PanelID: panelID, IncludeStale: true})
	currentTwins, staleTwins, totalTwins := 0, 0, len(allTwinsAfter)
	for _, tw := range allTwinsAfter {
		if tw.Stale || !tw.PresentUpstream {
			staleTwins++
		} else {
			currentTwins++
		}
	}
	if c, st, tot, cerr := CountInboundIdentities(s.store); cerr == nil {
		currentTwins, staleTwins, totalTwins = c, st, tot
	}
	drifts := detectInboundAndNodeDrift(runID, panelID, prevTwins, allTwinsAfter, prevNodes, afterNodes, nodes, s.store, now)
	if len(drifts) > 0 {
		_ = s.store.RecordInfraDriftEvents(drifts)
	}

	lkgRev := hashTwinSnapshot(persistedTwins)
	dur := elapsedMs(start, now)
	_ = s.store.FinishInfraSyncSuccess(storage.InfraSyncStatusRecord{
		TargetKey:             targetKey,
		TargetType:            storage.InfraSyncTargetPanel,
		ProviderName:          "3x-ui",
		DisplayName:           "3x-ui " + panelID,
		SyncMode:              syncMode,
		Status:                storage.InfraSyncStatusOK,
		SupportsEvents:        supportsEvents,
		RecordsObserved:       len(inbs),
		CurrentRecords:        currentTwins,
		StaleRecords:          staleTwins,
		PrunedRecords:         0,
		DriftDetectedCount:    len(drifts),
		LastCursor:            nextCursor,
		LastKnownGoodRevision: lkgRev,
		LastKnownGoodSummary:  fmt.Sprintf("inbounds=%d current=%d stale=%d total=%d nodes=%d", len(persistedTwins), currentTwins, staleTwins, totalTwins, len(nodes)),
		LastDurationMs:        dur,
		LastAttemptAt:         now,
		LastSuccessAt:         now,
		UpdatedAt:             now,
	})
	s.emitEvent(
		orchestration.EventInboundInventorySynced,
		orchestration.ResourceScope{Kind: "cluster", PanelID: panelID},
		lkgRev,
		"info",
		orchestration.PriorityRoutine,
		"inbound-sync:"+runID,
		map[string]any{
			"run_id":          runID,
			"trigger":         trigger,
			"panel_id":        panelID,
			"sync_mode":       syncMode,
			"inbounds_count":  len(persistedTwins),
			"nodes_count":     len(nodes),
			"drift_count":     len(drifts),
			"supports_events": supportsEvents,
			"revision_digest": lkgRev,
		},
		runID,
	)
	s.emitDriftEvents(runID, orchestration.ResourceScope{Kind: "cluster", PanelID: panelID}, lkgRev, drifts)
	return SyncTargetOutcome{
		TargetKey:       targetKey,
		TargetType:      storage.InfraSyncTargetPanel,
		ProviderName:    "3x-ui",
		SyncMode:        syncMode,
		Status:          storage.InfraSyncStatusOK,
		RecordsObserved: len(inbs),
		CurrentRecords:  currentTwins,
		StaleRecords:    staleTwins,
		PrunedRecords:   0,
		DriftDetected:   len(drifts),
		DurationMs:      dur,
		LastSuccessAt:   now,
	}, drifts, nil
}

// resolveInboundNode attributes one inbound to a node using authoritative read-only
// panel metadata only. When metadata is absent and more than one node identity is
// possible, attribution is explicitly unresolved instead of defaulting to master.
// Remarks, flags, tags, and shared ports are never used as identity evidence.
func resolveInboundNode(inb xui.Inbound, nodes []xui.Node, defaultNode string, remoteNodeCount int) (nodeID, source, attribution string) {
	local := strings.TrimSpace(defaultNode)
	singleIdentity := len(nodes) == 0 && remoteNodeCount == 0
	switch inb.NodeAssociation {
	case xui.NodeAssociationValue:
		id := strings.TrimSpace(inb.PanelNodeID)
		for _, n := range nodes {
			if strings.TrimSpace(n.ID) != id {
				continue
			}
			if id == local {
				return id, "panel_metadata_local", storage.NodeAttributionResolved
			}
			return id, "panel_metadata_remote", storage.NodeAttributionResolved
		}
		if id == local {
			return id, "panel_metadata_local", storage.NodeAttributionResolved
		}
		return storage.NodeUnresolved, "panel_metadata_unknown_node", storage.NodeAttributionUnresolved
	case xui.NodeAssociationNull:
		// Upstream documentation for null is not available in this environment, so it is
		// only treated as local when exactly one node identity can exist.
		if singleIdentity {
			return local, "panel_metadata_null_single_node", storage.NodeAttributionResolved
		}
		return storage.NodeUnresolved, "panel_metadata_null", storage.NodeAttributionUnresolved
	default: // missing, or empty from legacy callers
		if singleIdentity {
			return local, "single_node_default", storage.NodeAttributionResolved
		}
		return storage.NodeUnresolved, "panel_metadata_missing", storage.NodeAttributionUnresolved
	}
}

func (s *SyncCoordinator) syncDNSDirect(ctx context.Context, opts SyncOptions, trigger, runID string) (SyncTargetOutcome, []storage.InfraDriftEventRecord, error) {
	start := s.now().UTC()
	provName := ""
	var zones []string
	var enabled bool
	if s.cfg != nil {
		provName = strings.ToLower(strings.TrimSpace(s.cfg.DNSManager.Provider))
		zones = append([]string(nil), s.cfg.DNSManager.AllowedZones...)
		enabled = s.cfg.DNSManager.Enabled
	}
	if len(opts.Zones) > 0 {
		zones = append([]string(nil), opts.Zones...)
	}
	targetKey := "dns:" + firstNonEmpty(provName, "disabled")
	if !enabled || s.dns == nil || s.dns.Provider() == nil {
		now := s.now().UTC()
		reason := "dns discovery disabled or provider unconfigured"
		if s.cfg != nil && enabled && s.dns == nil {
			reason = "dns provider unavailable (check credentials/config)"
		}
		dur := elapsedMs(start, now)
		if enabled {
			_ = s.store.FinishInfraSyncFailure(targetKey, storage.InfraSyncTargetDNS, firstNonEmpty(provName, "none"), "DNS "+firstNonEmpty(provName, "none"), trigger, storage.InfraSyncStatusUnavailable, reason, dur, now)
			return SyncTargetOutcome{
				TargetKey:    targetKey,
				TargetType:   storage.InfraSyncTargetDNS,
				ProviderName: firstNonEmpty(provName, "none"),
				SyncMode:     trigger,
				Status:       storage.InfraSyncStatusUnavailable,
				Error:        reason,
				DurationMs:   dur,
			}, nil, fmt.Errorf("%w: %s", dnsmanager.ErrProviderUnavailable, reason)
		}
		return SyncTargetOutcome{
			TargetKey:    targetKey,
			TargetType:   storage.InfraSyncTargetDNS,
			ProviderName: "none",
			SyncMode:     trigger,
			Status:       storage.InfraSyncStatusNeverRun,
			Error:        reason,
			DurationMs:   dur,
		}, nil, nil
	}

	prov := s.dns.Provider()
	provName = prov.Name()
	targetKey = "dns:" + provName
	_ = s.store.BeginInfraSyncAttempt(targetKey, storage.InfraSyncTargetDNS, provName, "DNS "+provName, trigger, start)
	prevStatus, hasPrev, _ := s.store.GetInfraSyncStatus(targetKey)
	prevDNS, _ := s.store.ListDiscoveredDNSRecords(storage.DiscoveredDNSFilter{Provider: provName, IncludeMissingUpstream: true})

	// Check upstream change-event support when enabled and prior baseline exists.
	syncMode := "polling_fallback"
	supportsEvents := false
	nextCursor := prevStatus.LastCursor
	preferEvents := s.cfg == nil || s.cfg.DNSManager.PreferChangeEvents
	if cep, ok := prov.(dnsmanager.ChangeEventProvider); ok && preferEvents && !opts.ForceFullDNS && trigger != "startup" && hasPrev && !prevStatus.LastSuccessAt.IsZero() && cep.SupportsChangeEvents() {
		allSupported := true
		anyChanges := false
		zoneCursors := parseZoneCursors(prevStatus.LastCursor)
		for _, z := range zones {
			feed, ferr := cep.ListChangeEvents(ctx, z, prevStatus.LastSuccessAt, zoneCursors[z])
			if ferr != nil || !feed.Supported || feed.Partial {
				allSupported = false
				break
			}
			supportsEvents = true
			if feed.Cursor != "" {
				zoneCursors[z] = feed.Cursor
			}
			if feed.HasChanges {
				anyChanges = true
			}
		}
		if allSupported && supportsEvents {
			syncMode = "change_events"
			nextCursor = encodeZoneCursors(zoneCursors)
			if !anyChanges {
				now := s.now().UTC()
				dur := elapsedMs(start, now)
				activeRecs, _ := s.store.ListDiscoveredDNSRecords(storage.DiscoveredDNSFilter{Provider: provName})
				_ = s.store.FinishInfraSyncSuccess(storage.InfraSyncStatusRecord{
					TargetKey:             targetKey,
					TargetType:            storage.InfraSyncTargetDNS,
					ProviderName:          provName,
					DisplayName:           "DNS " + provName,
					SyncMode:              syncMode,
					Status:                storage.InfraSyncStatusOK,
					SupportsEvents:        true,
					RecordsObserved:       len(activeRecs),
					LastCursor:            nextCursor,
					LastKnownGoodRevision: prevStatus.LastKnownGoodRevision,
					LastKnownGoodSummary:  prevStatus.LastKnownGoodSummary,
					LastDurationMs:        dur,
					LastAttemptAt:         now,
					LastSuccessAt:         now,
					UpdatedAt:             now,
				})
				return SyncTargetOutcome{
					TargetKey:        targetKey,
					TargetType:       storage.InfraSyncTargetDNS,
					ProviderName:     provName,
					SyncMode:         syncMode,
					Status:           storage.InfraSyncStatusOK,
					RecordsObserved:  len(activeRecs),
					SkippedNoChanges: true,
					DurationMs:       dur,
					LastSuccessAt:    now,
				}, nil, nil
			}
		}
	}

	rep, err := s.dns.DiscoverInventory(ctx, dnsmanager.DiscoveryOptions{
		Zones:     zones,
		SyncRunID: runID,
		Now:       s.now,
	})
	now := s.now().UTC()
	dur := elapsedMs(start, now)

	syncedZones := make(map[string]bool)
	for _, zr := range rep.ZoneReports {
		if zr.Complete && zr.ProviderAvailable {
			syncedZones[strings.ToLower(strings.TrimSpace(zr.Zone))] = true
		}
	}
	afterDNS, _ := s.store.ListDiscoveredDNSRecords(storage.DiscoveredDNSFilter{Provider: provName, IncludeMissingUpstream: true})
	var drifts []storage.InfraDriftEventRecord
	if len(syncedZones) > 0 {
		drifts = detectDNSDrift(runID, prevDNS, afterDNS, syncedZones, s.store, now)
		if len(drifts) > 0 {
			_ = s.store.RecordInfraDriftEvents(drifts)
		}
	}

	if err != nil {
		failSt := storage.InfraSyncStatusUnavailable
		if rep.OverallStatus == storage.DNSZoneDiscoveryPartial {
			failSt = storage.InfraSyncStatusPartial
		} else if len(syncedZones) > 0 {
			failSt = storage.InfraSyncStatusDegraded
		}
		msg := redactErr(err)
		_ = s.store.FinishInfraSyncFailure(targetKey, storage.InfraSyncTargetDNS, provName, "DNS "+provName, syncMode, failSt, msg, dur, now)
		return SyncTargetOutcome{
			TargetKey:       targetKey,
			TargetType:      storage.InfraSyncTargetDNS,
			ProviderName:    provName,
			SyncMode:        syncMode,
			Status:          failSt,
			RecordsObserved: rep.TotalRecords,
			DriftDetected:   len(drifts),
			Error:           msg,
			DurationMs:      dur,
			LastSuccessAt:   prevStatus.LastSuccessAt,
		}, drifts, err
	}

	lkgDNSRev := hashDNSSnapshot(afterDNS)
	_ = s.store.FinishInfraSyncSuccess(storage.InfraSyncStatusRecord{
		TargetKey:             targetKey,
		TargetType:            storage.InfraSyncTargetDNS,
		ProviderName:          provName,
		DisplayName:           "DNS " + provName,
		SyncMode:              syncMode,
		Status:                storage.InfraSyncStatusOK,
		SupportsEvents:        supportsEvents,
		RecordsObserved:       rep.TotalRecords,
		DriftDetectedCount:    len(drifts),
		LastCursor:            nextCursor,
		LastKnownGoodRevision: lkgDNSRev,
		LastKnownGoodSummary:  fmt.Sprintf("zones=%d records=%d", len(rep.ZoneReports), rep.TotalRecords),
		LastDurationMs:        dur,
		LastAttemptAt:         now,
		LastSuccessAt:         now,
		UpdatedAt:             now,
	})
	zoneLabel := strings.Join(zones, ",")
	s.emitEvent(
		orchestration.EventDNSInventorySynced,
		orchestration.ResourceScope{Kind: "zone", Zone: zoneLabel},
		lkgDNSRev,
		"info",
		orchestration.PriorityRoutine,
		"dns-sync:"+runID,
		map[string]any{
			"run_id":          runID,
			"trigger":         trigger,
			"provider":        provName,
			"zones":           zones,
			"zone_count":      len(rep.ZoneReports),
			"records_count":   rep.TotalRecords,
			"drift_count":     len(drifts),
			"sync_mode":       syncMode,
			"supports_events": supportsEvents,
		},
		runID,
	)
	s.emitDriftEvents(runID, orchestration.ResourceScope{Kind: "zone", Zone: zoneLabel}, lkgDNSRev, drifts)
	return SyncTargetOutcome{
		TargetKey:       targetKey,
		TargetType:      storage.InfraSyncTargetDNS,
		ProviderName:    provName,
		SyncMode:        syncMode,
		Status:          storage.InfraSyncStatusOK,
		RecordsObserved: rep.TotalRecords,
		DriftDetected:   len(drifts),
		DurationMs:      dur,
		LastSuccessAt:   now,
	}, drifts, nil
}

func (s *SyncCoordinator) syncHealthDirect(ctx context.Context, trigger, runID string) (SyncTargetOutcome, []storage.InfraDriftEventRecord, error) {
	start := s.now().UTC()
	const targetKey = "health:service_endpoints"
	eps, err := s.store.ListServiceEndpoints()
	if err != nil {
		msg := redactErr(err)
		dur := elapsedMs(start, s.now().UTC())
		_ = s.store.FinishInfraSyncFailure(targetKey, storage.InfraSyncTargetHealth, "service-prober", "Service Health", trigger, storage.InfraSyncStatusError, msg, dur, s.now().UTC())
		return SyncTargetOutcome{TargetKey: targetKey, TargetType: storage.InfraSyncTargetHealth, Status: storage.InfraSyncStatusError, Error: msg, DurationMs: dur}, nil, err
	}

	_ = s.store.BeginInfraSyncAttempt(targetKey, storage.InfraSyncTargetHealth, "service-prober", "Service Health", trigger, start)

	sem := make(chan struct{}, s.concurrency)
	var wg sync.WaitGroup
	var mu sync.Mutex
	var drifts []storage.InfraDriftEventRecord
	var probeErrs []error

	for _, ep := range eps {
		wg.Add(1)
		go func(ep storage.ServiceEndpointRecord) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-ctx.Done():
				return
			}
			pctx, cancel := context.WithTimeout(ctx, 5*time.Second)
			defer cancel()
			obs, oerr := s.prober.Observe(pctx, ep)
			now := s.now().UTC()
			if oerr != nil {
				mu.Lock()
				probeErrs = append(probeErrs, oerr)
				mu.Unlock()
				_ = s.store.UpdateServiceEndpointHealth(ep.ServiceID, "unknown", now)
				return
			}
			status := classifyLightHealth(obs)
			_ = s.store.UpdateServiceEndpointHealth(ep.ServiceID, status, now)
			var probeSamples []storage.ServiceProbeSample
			for _, o := range obs {
				obsAt := o.ObservedAt
				if obsAt.IsZero() {
					obsAt = now
				}
				probeSamples = append(probeSamples, storage.ServiceProbeSample{
					ServiceID:            ep.ServiceID,
					NodeID:               ep.NodeID,
					InboundID:            ep.InboundID,
					RecordName:           ep.RecordName,
					DNSZone:              ep.DNSZone,
					SourceID:             o.SourceID,
					ISP:                  o.ISP,
					ObservedAt:           obsAt,
					ProbeInfraHealthy:    o.ProbeInfraHealthy,
					DNSResolvedOK:        o.DNSResolvedOK,
					DNSConsistent:        o.DNSConsistent,
					DNSLatencyMs:         o.DNSLatencyMs,
					DNSLatencyMeasured:   o.DNSLatencyMeasured,
					TLSHandshakeOK:       o.TLSHandshakeOK,
					TLSCertValid:         o.TLSCertValid,
					TLSCertExpiresAt:     o.TLSCertExpiresAt,
					TLSHandshakeMs:       o.TLSHandshakeMs,
					TLSHandshakeMeasured: o.TLSHandshakeMeasured,
					TLSError:             orchestration.RedactString(o.TLSError),
					TCPConnectOK:         o.TCPConnectOK,
					TCPConnectMs:         o.RTTP50Ms,
					HTTPHealthOK:         o.HTTPHealthOK,
					HTTPStatus:           o.HTTPStatus,
				})
			}
			_ = s.store.RecordServiceProbeSamples(probeSamples)

			if ev, changed := s.checkCertTransition(ep, obs, runID, now); changed {
				mu.Lock()
				drifts = append(drifts, ev)
				mu.Unlock()
			}
		}(ep)
	}
	wg.Wait()

	if len(drifts) > 0 {
		_ = s.store.RecordInfraDriftEvents(drifts)
	}
	now := s.now().UTC()
	dur := elapsedMs(start, now)
	if len(probeErrs) > 0 || len(drifts) > 0 || trigger == "manual" {
		sev := "info"
		if len(probeErrs) == len(eps) && len(eps) > 0 {
			sev = "critical"
		} else if len(probeErrs) > 0 || len(drifts) > 0 {
			sev = "warning"
		}
		s.emitEvent(
			orchestration.EventServiceQualityMonitored,
			orchestration.ResourceScope{Kind: "cluster"},
			runID,
			sev,
			orchestration.PriorityUrgent,
			"health:"+runID,
			map[string]any{
				"run_id":          runID,
				"trigger":         trigger,
				"endpoints_total": len(eps),
				"probe_errors":    len(probeErrs),
				"drift_count":     len(drifts),
				"duration_ms":     dur,
			},
			runID,
		)
	}
	s.emitDriftEvents(runID, orchestration.ResourceScope{Kind: "cluster"}, runID, drifts)
	if len(probeErrs) > 0 && len(probeErrs) == len(eps) && len(eps) > 0 {
		msg := redactErr(errors.Join(probeErrs...))
		_ = s.store.FinishInfraSyncFailure(targetKey, storage.InfraSyncTargetHealth, "service-prober", "Service Health", trigger, storage.InfraSyncStatusDegraded, msg, dur, now)
		return SyncTargetOutcome{
			TargetKey:       targetKey,
			TargetType:      storage.InfraSyncTargetHealth,
			ProviderName:    "service-prober",
			SyncMode:        trigger,
			Status:          storage.InfraSyncStatusDegraded,
			RecordsObserved: len(eps),
			DriftDetected:   len(drifts),
			Error:           msg,
			DurationMs:      dur,
		}, drifts, errors.Join(probeErrs...)
	}

	_ = s.store.FinishInfraSyncSuccess(storage.InfraSyncStatusRecord{
		TargetKey:            targetKey,
		TargetType:           storage.InfraSyncTargetHealth,
		ProviderName:         "service-prober",
		DisplayName:          "Service Health",
		SyncMode:             trigger,
		Status:               storage.InfraSyncStatusOK,
		RecordsObserved:      len(eps),
		DriftDetectedCount:   len(drifts),
		LastKnownGoodSummary: fmt.Sprintf("endpoints=%d", len(eps)),
		LastDurationMs:       dur,
		LastAttemptAt:        now,
		LastSuccessAt:        now,
		UpdatedAt:            now,
	})
	return SyncTargetOutcome{
		TargetKey:       targetKey,
		TargetType:      storage.InfraSyncTargetHealth,
		ProviderName:    "service-prober",
		SyncMode:        trigger,
		Status:          storage.InfraSyncStatusOK,
		RecordsObserved: len(eps),
		DriftDetected:   len(drifts),
		DurationMs:      dur,
		LastSuccessAt:   now,
	}, drifts, nil
}

func (s *SyncCoordinator) checkCertTransition(ep storage.ServiceEndpointRecord, obs []Observation, runID string, now time.Time) (storage.InfraDriftEventRecord, bool) {
	if len(obs) == 0 {
		return storage.InfraDriftEventRecord{}, false
	}
	var sawTLSCheck bool
	var certOK bool
	var tlsErr string
	for _, o := range obs {
		if o.TLSHandshakeOK || o.TLSError != "" || !o.TLSCertExpiresAt.IsZero() {
			sawTLSCheck = true
			if o.TLSCertValid {
				certOK = true
			} else if o.TLSError != "" && tlsErr == "" {
				tlsErr = o.TLSError
			}
		}
	}
	if !sawTLSCheck {
		return storage.InfraDriftEventRecord{}, false
	}

	s.certStateMu.Lock()
	prevOK, hadPrev := s.lastCertOK[ep.ServiceID]
	s.lastCertOK[ep.ServiceID] = certOK
	s.certStateMu.Unlock()

	if !hadPrev {
		if certOK == ep.CertCompatible {
			return storage.InfraDriftEventRecord{}, false
		}
		prevOK = ep.CertCompatible
	} else if prevOK == certOK {
		return storage.InfraDriftEventRecord{}, false
	}

	beforeJSON, _ := json.Marshal(map[string]any{"cert_valid": prevOK, "cert_sni": ep.CertSNI})
	afterJSON, _ := json.Marshal(map[string]any{"cert_valid": certOK, "cert_sni": ep.CertSNI, "tls_error": ai.Redact(orchestration.RedactString(tlsErr))})
	return storage.InfraDriftEventRecord{
		DriftID:               newID("drift"),
		EntityType:            "certificate",
		EntityKey:             "cert:" + ep.ServiceID,
		EntityLabel:           firstNonEmpty(ep.DisplayName, ep.RecordName, ep.ServiceID),
		Zone:                  ep.DNSZone,
		NodeID:                ep.NodeID,
		InboundID:             ep.InboundID,
		ChangeKind:            "certificate_status_changed",
		ChangedFields:         []string{"tls_cert_valid"},
		BeforeRevision:        fmt.Sprintf("valid=%v", prevOK),
		AfterRevision:         fmt.Sprintf("valid=%v", certOK),
		BeforeSummaryJSON:     string(beforeJSON),
		AfterSummaryJSON:      string(afterJSON),
		EvidenceSource:        "service_health_tls_probe",
		ChangeOrigin:          storage.DriftOriginRuntimeStateChange,
		ManualChangeSuspected: false,
		AutoReverted:          false,
		SyncRunID:             runID,
		ObservedAt:            now,
	}, true
}

func classifyLightHealth(obs []Observation) string {
	if len(obs) == 0 {
		return "unknown"
	}
	for _, o := range obs {
		if !o.ProbeInfraHealthy {
			return "unknown"
		}
		if o.DNSResolvedOK && o.TCPConnectOK && (o.HTTPHealthOK || o.TLSCertValid || o.AppError == "") {
			return "healthy"
		}
	}
	for _, o := range obs {
		if o.ProbeInfraHealthy && (!o.TCPConnectOK || !o.DNSResolvedOK || o.AppError != "" || o.TLSError != "") {
			return "degraded"
		}
	}
	return "unknown"
}

func (s *SyncCoordinator) rebuildGraphWithDrift(runID string, now time.Time) ([]storage.InfraDependencyEdgeRecord, []storage.InfraDriftEventRecord, error) {
	s.graphMu.Lock()
	defer s.graphMu.Unlock()

	prevEdges, _ := s.store.ListInfraDependencyEdges(storage.InfraEdgeFilter{})
	nextEdges, err := RebuildDependencyGraph(s.store, now)
	if err != nil {
		return nil, nil, err
	}
	drifts := detectGraphDrift(runID, prevEdges, nextEdges, now)
	if len(drifts) > 0 {
		_ = s.store.RecordInfraDriftEvents(drifts)
	}
	_ = s.store.FinishInfraSyncSuccess(storage.InfraSyncStatusRecord{
		TargetKey:            "graph:reconcile",
		TargetType:           storage.InfraSyncTargetGraph,
		ProviderName:         "clivpn-graph",
		DisplayName:          "Dependency Graph",
		SyncMode:             "reconcile",
		Status:               storage.InfraSyncStatusOK,
		RecordsObserved:      len(nextEdges),
		DriftDetectedCount:   len(drifts),
		LastKnownGoodSummary: fmt.Sprintf("edges=%d", len(nextEdges)),
		LastAttemptAt:        now,
		LastSuccessAt:        now,
		UpdatedAt:            now,
	})
	return nextEdges, drifts, nil
}

func detectInboundAndNodeDrift(
	runID, panelID string,
	prevTwins, nextTwins []storage.InboundDigitalTwinRecord,
	prevNodes, nextNodes []storage.Node,
	panelNodes []xui.Node,
	store *storage.Store,
	now time.Time,
) []storage.InfraDriftEventRecord {
	var drifts []storage.InfraDriftEventRecord
	hadTwins := len(prevTwins) > 0
	prevMap := make(map[string]storage.InboundDigitalTwinRecord, len(prevTwins))
	for _, t := range prevTwins {
		prevMap[t.TwinKey] = t
	}
	seen := make(map[string]bool, len(nextTwins))

	for _, cur := range nextTwins {
		seen[cur.TwinKey] = true
		prev, existed := prevMap[cur.TwinKey]
		if !existed {
			if !hadTwins {
				continue
			}
			curSum, _ := json.Marshal(redactInboundSummaryForDrift(cur))
			drifts = append(drifts, storage.InfraDriftEventRecord{
				DriftID:               newID("drift"),
				EntityType:            "inbound",
				EntityKey:             cur.TwinKey,
				EntityLabel:           fmt.Sprintf("%s/%d (%s)", cur.NodeID, cur.InboundID, ai.Redact(cur.DisplayName)),
				NodeID:                cur.NodeID,
				InboundID:             cur.InboundID,
				ChangeKind:            "inbound_added",
				ChangedFields:         []string{"inbound"},
				AfterRevision:         cur.ConfigRevision,
				AfterSummaryJSON:      string(curSum),
				EvidenceSource:        "xui_panel_sync",
				ChangeOrigin:          storage.DriftOriginExternalOperator,
				ManualChangeSuspected: true,
				AutoReverted:          false,
				SyncRunID:             runID,
				ObservedAt:            now,
			})
			continue
		}

		// Transition back upstream or missing upstream.
		if !prev.PresentUpstream && cur.PresentUpstream {
			drifts = append(drifts, buildInboundDrift(runID, prev, cur, "inbound_restored", []string{"present_upstream"}, store, now))
		} else if prev.PresentUpstream && !cur.PresentUpstream {
			drifts = append(drifts, buildInboundDrift(runID, prev, cur, "inbound_missing_upstream", []string{"present_upstream"}, store, now))
		}
		if prev.ConfigRevision == cur.ConfigRevision {
			continue
		}

		var nameFields, portFields, enableFields, protoFields, hostFields, certFields []string
		if prev.OriginalRemark != cur.OriginalRemark || prev.Tag != cur.Tag {
			nameFields = append(nameFields, "remark")
		}
		if prev.ListenerPort != cur.ListenerPort || prev.AdvertisedPort != cur.AdvertisedPort {
			portFields = append(portFields, "port")
		}
		if prev.Enable != cur.Enable {
			enableFields = append(enableFields, "enable")
		}
		if prev.Protocol != cur.Protocol || prev.Transport != cur.Transport || prev.Security != cur.Security ||
			prev.TransportHost != cur.TransportHost || prev.TransportPath != cur.TransportPath ||
			prev.TransportMode != cur.TransportMode || prev.ServiceName != cur.ServiceName ||
			prev.ListenAddr != cur.ListenAddr {
			protoFields = append(protoFields, "protocol_transport")
		}
		if strings.Join(prev.PublicHostnames, ",") != strings.Join(cur.PublicHostnames, ",") {
			hostFields = append(hostFields, "public_hostnames")
		}
		if prev.CertSNI != cur.CertSNI || prev.HasCertFile != cur.HasCertFile ||
			strings.Join(prev.CertNames, ",") != strings.Join(cur.CertNames, ",") ||
			strings.Join(prev.CertALPN, ",") != strings.Join(cur.CertALPN, ",") {
			certFields = append(certFields, "certificate")
		}

		if len(nameFields) > 0 {
			drifts = append(drifts, buildInboundDrift(runID, prev, cur, "inbound_renamed", nameFields, store, now))
		}
		if len(portFields) > 0 {
			drifts = append(drifts, buildInboundDrift(runID, prev, cur, "inbound_port_changed", portFields, store, now))
		}
		if len(enableFields) > 0 {
			drifts = append(drifts, buildInboundDrift(runID, prev, cur, "inbound_enable_changed", enableFields, store, now))
		}
		if len(protoFields) > 0 {
			drifts = append(drifts, buildInboundDrift(runID, prev, cur, "inbound_protocol_transport_changed", protoFields, store, now))
		}
		if len(hostFields) > 0 {
			drifts = append(drifts, buildInboundDrift(runID, prev, cur, "inbound_public_hostname_changed", hostFields, store, now))
		}
		if len(certFields) > 0 {
			drifts = append(drifts, buildInboundDrift(runID, prev, cur, "certificate_status_changed", certFields, store, now))
		}
	}

	// Node availability drift detection (covers both enrolled agent nodes and 3x-ui panel node online flags).
	emittedNodeDrift := make(map[string]bool)
	prevNodeMap := make(map[string]storage.Node, len(prevNodes))
	for _, n := range prevNodes {
		prevNodeMap[n.ID] = n
	}
	for _, cur := range nextNodes {
		prev, ok := prevNodeMap[cur.ID]
		if !ok {
			continue
		}
		if prev.Online != cur.Online {
			emittedNodeDrift[cur.ID] = true
			beforeJSON, _ := json.Marshal(map[string]any{"online": prev.Online, "name": ai.Redact(prev.Name)})
			afterJSON, _ := json.Marshal(map[string]any{"online": cur.Online, "name": ai.Redact(cur.Name)})
			drifts = append(drifts, storage.InfraDriftEventRecord{
				DriftID:               newID("drift"),
				EntityType:            "node",
				EntityKey:             "node:" + cur.ID,
				EntityLabel:           firstNonEmpty(ai.Redact(cur.Name), cur.ID),
				NodeID:                cur.ID,
				ChangeKind:            "node_availability_changed",
				ChangedFields:         []string{"online"},
				BeforeRevision:        fmt.Sprintf("online=%v", prev.Online),
				AfterRevision:         fmt.Sprintf("online=%v", cur.Online),
				BeforeSummaryJSON:     string(beforeJSON),
				AfterSummaryJSON:      string(afterJSON),
				EvidenceSource:        "node_agent_status",
				ChangeOrigin:          storage.DriftOriginRuntimeStateChange,
				ManualChangeSuspected: false,
				AutoReverted:          false,
				SyncRunID:             runID,
				ObservedAt:            now,
			})
		}
	}
	if store != nil && len(panelNodes) > 0 {
		panelKey := "panel_nodes_online:" + panelID
		prevPanelOnline := map[string]bool{}
		hasPrevPanel := false
		if raw, err := store.Setting(panelKey); err == nil && strings.TrimSpace(raw) != "" {
			if json.Unmarshal([]byte(raw), &prevPanelOnline) == nil {
				hasPrevPanel = true
			}
		}
		curPanelOnline := make(map[string]bool, len(panelNodes))
		for _, pn := range panelNodes {
			curPanelOnline[pn.ID] = pn.Online
			if hasPrevPanel && !emittedNodeDrift[pn.ID] {
				if wasOnline, ok := prevPanelOnline[pn.ID]; ok && wasOnline != pn.Online {
					beforeJSON, _ := json.Marshal(map[string]any{"panel_online": wasOnline, "name": ai.Redact(pn.Name)})
					afterJSON, _ := json.Marshal(map[string]any{"panel_online": pn.Online, "name": ai.Redact(pn.Name)})
					drifts = append(drifts, storage.InfraDriftEventRecord{
						DriftID:               newID("drift"),
						EntityType:            "node",
						EntityKey:             "node:" + pn.ID,
						EntityLabel:           firstNonEmpty(ai.Redact(pn.Name), pn.ID),
						NodeID:                pn.ID,
						ChangeKind:            "node_availability_changed",
						ChangedFields:         []string{"panel_online"},
						BeforeRevision:        fmt.Sprintf("online=%v", wasOnline),
						AfterRevision:         fmt.Sprintf("online=%v", pn.Online),
						BeforeSummaryJSON:     string(beforeJSON),
						AfterSummaryJSON:      string(afterJSON),
						EvidenceSource:        "xui_node_inventory",
						ChangeOrigin:          storage.DriftOriginRuntimeStateChange,
						ManualChangeSuspected: false,
						AutoReverted:          false,
						SyncRunID:             runID,
						ObservedAt:            now,
					})
				}
			}
		}
		if b, err := json.Marshal(curPanelOnline); err == nil {
			_ = store.SetSetting(panelKey, string(b))
		}
	}
	return drifts
}

func buildInboundDrift(runID string, prev, cur storage.InboundDigitalTwinRecord, kind string, fields []string, store *storage.Store, now time.Time) storage.InfraDriftEventRecord {
	prevSum, _ := json.Marshal(redactInboundSummaryForDrift(prev))
	curSum, _ := json.Marshal(redactInboundSummaryForDrift(cur))
	actor, trusted, src := resolveTrustedInboundActor(store, cur.NodeID, cur.InboundID, now)
	origin := storage.DriftOriginExternalOperator
	if trusted {
		origin = storage.DriftOriginCLIVPNAutomation
	}
	return storage.InfraDriftEventRecord{
		DriftID:               newID("drift"),
		EntityType:            "inbound",
		EntityKey:             cur.TwinKey,
		EntityLabel:           fmt.Sprintf("%s/%d (%s)", cur.NodeID, cur.InboundID, ai.Redact(firstNonEmpty(cur.DisplayName, prev.DisplayName))),
		NodeID:                cur.NodeID,
		InboundID:             cur.InboundID,
		ChangeKind:            kind,
		ChangedFields:         fields,
		BeforeRevision:        prev.ConfigRevision,
		AfterRevision:         cur.ConfigRevision,
		BeforeSummaryJSON:     string(prevSum),
		AfterSummaryJSON:      string(curSum),
		Actor:                 actor,
		ActorTrustworthy:      trusted,
		EvidenceSource:        firstNonEmpty(src, "xui_panel_sync_diff"),
		ChangeOrigin:          origin,
		ManualChangeSuspected: !trusted,
		AutoReverted:          false,
		SyncRunID:             runID,
		ObservedAt:            now,
	}
}

func redactInboundSummaryForDrift(t storage.InboundDigitalTwinRecord) map[string]any {
	return map[string]any{
		"remark":           ai.Redact(orchestration.RedactString(t.OriginalRemark)),
		"listener_port":    t.ListenerPort,
		"advertised_port":  t.AdvertisedPort,
		"enable":           t.Enable,
		"protocol":         t.Protocol,
		"transport":        t.Transport,
		"security":         t.Security,
		"public_hostnames": t.PublicHostnames,
		"cert_sni":         t.CertSNI,
		"has_cert_file":    t.HasCertFile,
		"present_upstream": t.PresentUpstream,
	}
}

func detectDNSDrift(
	runID string,
	prevDNS, nextDNS []storage.DiscoveredDNSRecord,
	syncedZones map[string]bool,
	store *storage.Store,
	now time.Time,
) []storage.InfraDriftEventRecord {
	var drifts []storage.InfraDriftEventRecord
	zoneHadBaseline := make(map[string]bool)
	prevMap := make(map[string]storage.DiscoveredDNSRecord, len(prevDNS))
	for _, r := range prevDNS {
		z := strings.ToLower(strings.TrimSpace(r.Zone))
		zoneHadBaseline[z] = true
		prevMap[r.InventoryKey] = r
	}

	for _, cur := range nextDNS {
		z := strings.ToLower(strings.TrimSpace(cur.Zone))
		if !syncedZones[z] {
			continue
		}
		prev, existed := prevMap[cur.InventoryKey]
		if !existed {
			if !zoneHadBaseline[z] {
				continue
			}
			curSum, _ := json.Marshal(redactDNSSummaryForDrift(cur))
			actor, trusted, src := resolveTrustedDNSActor(store, cur, now)
			origin := storage.DriftOriginExternalOperator
			if trusted {
				origin = storage.DriftOriginCLIVPNAutomation
			}
			drifts = append(drifts, storage.InfraDriftEventRecord{
				DriftID:               newID("drift"),
				EntityType:            "dns_record",
				EntityKey:             cur.InventoryKey,
				EntityLabel:           fmt.Sprintf("%s (%s)", cur.Name, cur.RecordType),
				Zone:                  z,
				ChangeKind:            "dns_record_added",
				ChangedFields:         []string{"record"},
				AfterRevision:         cur.RevisionHash,
				AfterSummaryJSON:      string(curSum),
				Actor:                 actor,
				ActorTrustworthy:      trusted,
				EvidenceSource:        firstNonEmpty(src, "dns_discovery_diff"),
				ChangeOrigin:          origin,
				ManualChangeSuspected: !trusted,
				AutoReverted:          false,
				SyncRunID:             runID,
				ObservedAt:            now,
			})
			continue
		}

		if !prev.MissingUpstream && cur.MissingUpstream {
			prevSum, _ := json.Marshal(redactDNSSummaryForDrift(prev))
			curSum, _ := json.Marshal(redactDNSSummaryForDrift(cur))
			drifts = append(drifts, storage.InfraDriftEventRecord{
				DriftID:               newID("drift"),
				EntityType:            "dns_record",
				EntityKey:             cur.InventoryKey,
				EntityLabel:           fmt.Sprintf("%s (%s)", cur.Name, cur.RecordType),
				Zone:                  z,
				ChangeKind:            "dns_record_removed",
				ChangedFields:         []string{"missing_upstream"},
				BeforeRevision:        prev.RevisionHash,
				AfterRevision:         "missing_upstream",
				BeforeSummaryJSON:     string(prevSum),
				AfterSummaryJSON:      string(curSum),
				EvidenceSource:        "dns_discovery_diff",
				ChangeOrigin:          storage.DriftOriginExternalOperator,
				ManualChangeSuspected: true,
				AutoReverted:          false,
				SyncRunID:             runID,
				ObservedAt:            now,
			})
			continue
		}

		if prev.RevisionHash == cur.RevisionHash && prev.OwnershipVerified == cur.OwnershipVerified && prev.MissingUpstream == cur.MissingUpstream {
			continue
		}

		prevSum, _ := json.Marshal(redactDNSSummaryForDrift(prev))
		curSum, _ := json.Marshal(redactDNSSummaryForDrift(cur))
		actor, trusted, src := resolveTrustedDNSActor(store, cur, now)
		mkDrift := func(kind string, fields []string) storage.InfraDriftEventRecord {
			origin := storage.DriftOriginExternalOperator
			if trusted {
				origin = storage.DriftOriginCLIVPNAutomation
			}
			return storage.InfraDriftEventRecord{
				DriftID:               newID("drift"),
				EntityType:            "dns_record",
				EntityKey:             cur.InventoryKey,
				EntityLabel:           fmt.Sprintf("%s (%s)", cur.Name, cur.RecordType),
				Zone:                  z,
				ChangeKind:            kind,
				ChangedFields:         fields,
				BeforeRevision:        prev.RevisionHash,
				AfterRevision:         cur.RevisionHash,
				BeforeSummaryJSON:     string(prevSum),
				AfterSummaryJSON:      string(curSum),
				Actor:                 actor,
				ActorTrustworthy:      trusted,
				EvidenceSource:        firstNonEmpty(src, "dns_discovery_diff"),
				ChangeOrigin:          origin,
				ManualChangeSuspected: !trusted,
				AutoReverted:          false,
				SyncRunID:             runID,
				ObservedAt:            now,
			}
		}
		if prev.Content != cur.Content {
			drifts = append(drifts, mkDrift("dns_destination_changed", []string{"content"}))
		}
		if prev.TTL != cur.TTL {
			drifts = append(drifts, mkDrift("dns_ttl_changed", []string{"ttl"}))
		}
		if prev.Proxied != cur.Proxied {
			drifts = append(drifts, mkDrift("dns_proxy_changed", []string{"proxied"}))
		}
		if prev.OwnerTag != cur.OwnerTag || prev.OwnershipVerified != cur.OwnershipVerified {
			drifts = append(drifts, mkDrift("dns_ownership_changed", []string{"owner_tag", "ownership_verified"}))
		}
		if prev.Name != cur.Name || prev.RecordType != cur.RecordType {
			drifts = append(drifts, mkDrift("dns_record_changed", []string{"name", "record_type"}))
		}
	}
	return drifts
}

func redactDNSSummaryForDrift(r storage.DiscoveredDNSRecord) map[string]any {
	return map[string]any{
		"name":               r.Name,
		"type":               r.RecordType,
		"content":            ai.Redact(orchestration.RedactString(r.Content)),
		"ttl":                r.TTL,
		"proxied":            r.Proxied,
		"owner_tag":          ai.Redact(r.OwnerTag),
		"ownership_verified": r.OwnershipVerified,
		"missing_upstream":   r.MissingUpstream,
	}
}

func detectGraphDrift(runID string, prevEdges, nextEdges []storage.InfraDependencyEdgeRecord, now time.Time) []storage.InfraDriftEventRecord {
	if len(prevEdges) == 0 {
		return nil
	}
	var drifts []storage.InfraDriftEventRecord
	prevMap := make(map[string]storage.InfraDependencyEdgeRecord, len(prevEdges))
	for _, e := range prevEdges {
		prevMap[e.EdgeKey] = e
	}
	nextMap := make(map[string]storage.InfraDependencyEdgeRecord, len(nextEdges))
	for _, e := range nextEdges {
		nextMap[e.EdgeKey] = e
		prev, existed := prevMap[e.EdgeKey]
		if !existed {
			curJSON, _ := json.Marshal(edgeSummaryMap(e))
			drifts = append(drifts, storage.InfraDriftEventRecord{
				DriftID:               newID("drift"),
				EntityType:            "dependency_edge",
				EntityKey:             e.EdgeKey,
				EntityLabel:           fmt.Sprintf("%s -> %s", e.SourceLabel, e.TargetLabel),
				Zone:                  e.Zone,
				NodeID:                e.NodeID,
				InboundID:             e.InboundID,
				ChangeKind:            "dependency_added",
				ChangedFields:         []string{"edge"},
				AfterRevision:         e.VerificationStatus,
				AfterSummaryJSON:      string(curJSON),
				EvidenceSource:        "dependency_graph_reconcile",
				ChangeOrigin:          storage.DriftOriginInternalReconcile,
				ManualChangeSuspected: false,
				AutoReverted:          false,
				SyncRunID:             runID,
				ObservedAt:            now,
			})
			continue
		}
		if prev.VerificationStatus != e.VerificationStatus || prev.Ambiguous != e.Ambiguous || prev.Stale != e.Stale {
			prevJSON, _ := json.Marshal(edgeSummaryMap(prev))
			curJSON, _ := json.Marshal(edgeSummaryMap(e))
			drifts = append(drifts, storage.InfraDriftEventRecord{
				DriftID:               newID("drift"),
				EntityType:            "dependency_edge",
				EntityKey:             e.EdgeKey,
				EntityLabel:           fmt.Sprintf("%s -> %s", e.SourceLabel, e.TargetLabel),
				Zone:                  e.Zone,
				NodeID:                e.NodeID,
				InboundID:             e.InboundID,
				ChangeKind:            "dependency_status_changed",
				ChangedFields:         []string{"verification_status", "ambiguous", "stale"},
				BeforeRevision:        prev.VerificationStatus,
				AfterRevision:         e.VerificationStatus,
				BeforeSummaryJSON:     string(prevJSON),
				AfterSummaryJSON:      string(curJSON),
				EvidenceSource:        "dependency_graph_reconcile",
				ChangeOrigin:          storage.DriftOriginInternalReconcile,
				ManualChangeSuspected: false,
				AutoReverted:          false,
				SyncRunID:             runID,
				ObservedAt:            now,
			})
		}
	}
	for k, prev := range prevMap {
		if _, ok := nextMap[k]; ok {
			continue
		}
		prevJSON, _ := json.Marshal(edgeSummaryMap(prev))
		drifts = append(drifts, storage.InfraDriftEventRecord{
			DriftID:               newID("drift"),
			EntityType:            "dependency_edge",
			EntityKey:             prev.EdgeKey,
			EntityLabel:           fmt.Sprintf("%s -> %s", prev.SourceLabel, prev.TargetLabel),
			Zone:                  prev.Zone,
			NodeID:                prev.NodeID,
			InboundID:             prev.InboundID,
			ChangeKind:            "dependency_removed",
			ChangedFields:         []string{"edge"},
			BeforeRevision:        prev.VerificationStatus,
			BeforeSummaryJSON:     string(prevJSON),
			EvidenceSource:        "dependency_graph_reconcile",
			ChangeOrigin:          storage.DriftOriginInternalReconcile,
			ManualChangeSuspected: false,
			AutoReverted:          false,
			SyncRunID:             runID,
			ObservedAt:            now,
		})
	}
	return drifts
}

func edgeSummaryMap(e storage.InfraDependencyEdgeRecord) map[string]any {
	return map[string]any{
		"edge_kind": e.EdgeKind,
		"source":    e.SourceLabel,
		"target":    e.TargetLabel,
		"status":    e.VerificationStatus,
		"ambiguous": e.Ambiguous,
		"stale":     e.Stale,
	}
}

// resolveTrustedDNSActor identifies a CLIVPN automation actor ONLY when a verified recent operation
// matches the target record AND resulting revision hash; otherwise returns untrusted/empty so manual edits are never misattributed.
func resolveTrustedDNSActor(store *storage.Store, cur storage.DiscoveredDNSRecord, now time.Time) (actor string, trusted bool, evidence string) {
	if store == nil {
		return "", false, ""
	}
	ops, err := store.ListAutomationOperations("", 20)
	if err != nil {
		return "", false, ""
	}
	cleanFQDN := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(cur.Name), "."))
	curRev := strings.TrimSpace(cur.RevisionHash)
	for _, op := range ops {
		if op.Status != storage.AutoStateRecovered && op.Status != storage.AutoStateRolledBack {
			continue
		}
		if now.Sub(op.UpdatedAt) > 15*time.Minute {
			continue
		}
		if !op.DNSReadbackOK && !op.RollbackVerified {
			continue
		}
		targetMatch := (cleanFQDN != "" && strings.Contains(strings.ToLower(op.RecordKey), "|"+cleanFQDN+"|")) ||
			(cur.MatchedServiceID != "" && op.ServiceID == cur.MatchedServiceID)
		if !targetMatch {
			continue
		}
		revMatch := curRev != "" && (curRev == op.ObservedRevision || curRev == op.ExpectedRevision || curRev == op.RestoredRevision)
		if !revMatch {
			continue
		}
		who := firstNonEmpty(op.Actor, "clivpn-automation")
		return who, true, "automation_operation:" + op.OperationID
	}
	return "", false, ""
}

// resolveTrustedInboundActor identifies a CLIVPN remediation actor ONLY when a verified recent operation
// targeted the exact (nodeID, inboundID) pair cleanly.
func resolveTrustedInboundActor(store *storage.Store, nodeID string, inboundID int, now time.Time) (actor string, trusted bool, evidence string) {
	if store == nil || nodeID == "" || inboundID <= 0 {
		return "", false, ""
	}
	ops, err := store.Operations(20)
	if err != nil {
		return "", false, ""
	}
	for _, op := range ops {
		if op.NodeID != nodeID || op.InboundID != inboundID {
			continue
		}
		if op.State != "applied" && op.State != "rolled_back" {
			continue
		}
		if now.Sub(op.UpdatedAt) > 15*time.Minute {
			continue
		}
		who := firstNonEmpty(op.Actor, op.AppliedBy, "clivpn-remediation")
		return who, true, "operation:" + op.OperationID
	}
	return "", false, ""
}

func parseZoneCursors(raw string) map[string]string {
	out := map[string]string{}
	if strings.TrimSpace(raw) == "" {
		return out
	}
	_ = json.Unmarshal([]byte(raw), &out)
	return out
}

func encodeZoneCursors(m map[string]string) string {
	b, _ := json.Marshal(m)
	return string(b)
}

func hashTwinSnapshot(twins []storage.InboundDigitalTwinRecord) string {
	cp := make([]string, 0, len(twins))
	for _, t := range twins {
		cp = append(cp, t.TwinKey+":"+t.ConfigRevision)
	}
	sort.Strings(cp)
	sum := sha256.Sum256([]byte(strings.Join(cp, "|")))
	return hex.EncodeToString(sum[:12])
}

func hashDNSSnapshot(recs []storage.DiscoveredDNSRecord) string {
	cp := make([]string, 0, len(recs))
	for _, r := range recs {
		cp = append(cp, r.InventoryKey+":"+r.RevisionHash)
	}
	sort.Strings(cp)
	sum := sha256.Sum256([]byte(strings.Join(cp, "|")))
	return hex.EncodeToString(sum[:12])
}

func redactErr(err error) string {
	if err == nil {
		return ""
	}
	return ai.Redact(orchestration.RedactString(err.Error()))
}

func elapsedMs(start, end time.Time) int64 {
	d := end.Sub(start).Milliseconds()
	if d < 0 {
		return 0
	}
	return d
}

func maxSyncDuration(a, b time.Duration) time.Duration {
	if a > b {
		return a
	}
	return b
}
