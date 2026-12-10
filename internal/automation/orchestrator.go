package automation

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"time"

	"clivpn/internal/ai"
	"clivpn/internal/benchmark"
	"clivpn/internal/config"
	"clivpn/internal/dnsmanager"
	"clivpn/internal/orchestration"
	"clivpn/internal/storage"
)

type CycleResult struct {
	ServiceID      string                             `json:"service_id"`
	Detected       bool                               `json:"detected"`
	Incident       *storage.ServiceIncidentRecord     `json:"incident,omitempty"`
	Plan           *storage.RecoveryPlanRecord        `json:"plan,omitempty"`
	Operation      *storage.AutomationOperationRecord `json:"operation,omitempty"`
	AdvisoryReport *ai.AdvisoryIncidentReport         `json:"advisory_report,omitempty"`
	SkippedReason  string                             `json:"skipped_reason,omitempty"`
	EvalError      string                             `json:"eval_error,omitempty"`
	StatusFA       string                             `json:"status_fa,omitempty"`
	N8NDispatched  bool                               `json:"n8n_dispatched,omitempty"`
	N8NWorkflow    string                             `json:"n8n_workflow,omitempty"`
	N8NError       string                             `json:"n8n_error,omitempty"`
	Reliability    *ReliabilityAssessment             `json:"reliability,omitempty"`
	Supervision    *SupervisionReport                 `json:"supervision,omitempty"`
}

// Orchestrator ties unified incident detection, deterministic policy, persistent safety
// controls, transactional DNS recovery, advisory AI reporting, and self-hosted n8n together.
// It is the single coordination point of the autopilot control plane: nothing else (AI, n8n,
// MCP) may initiate a recovery operation, and every cycle runs under one single-writer lease.
type Orchestrator struct {
	mu              sync.Mutex
	cfg             *config.Config
	store           *storage.Store
	dns             *dnsmanager.Engine
	n8n             *orchestration.Client
	advisor         *ai.Advisor
	safety          *SafetyController
	prober          ServiceProber
	nodeProvider    func() []NodeStatusSnapshot
	xuiChecker      func(context.Context) (bool, string)
	now             func() time.Time
	yamlMode        string
	lastRuntimeMode string
	operatorMode    string
	configPath      string
	lastEvaluatedAt time.Time

	hooks         []PauseHook
	coordinator   string
	holderOnce    sync.Once
	defaultHolder string
}

func NewOrchestrator(
	cfg *config.Config,
	store *storage.Store,
	dns *dnsmanager.Engine,
	n8n *orchestration.Client,
	advisor *ai.Advisor,
	prober ServiceProber,
	nowFn func() time.Time,
) *Orchestrator {
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}
	if prober == nil {
		prober = &NetServiceProber{Now: nowFn}
	}
	yamlMode := ModeShadow
	opMode := ""
	if cfg != nil {
		yamlMode = normalizeMode(cfg.Automation.Mode)
		opMode = strings.TrimSpace(cfg.Operator.AutomationMode)
	}
	return &Orchestrator{
		cfg:     cfg,
		store:   store,
		dns:     dns,
		n8n:     n8n,
		advisor: advisor,
		safety: NewDynamicSafetyController(store, func() config.AutomationConfig {
			if cfg == nil {
				return config.AutomationConfig{}
			}
			return cfg.Automation
		}, nowFn),
		prober:          prober,
		now:             nowFn,
		yamlMode:        yamlMode,
		lastRuntimeMode: yamlMode,
		operatorMode:    opMode,
	}
}

func (o *Orchestrator) SetNodeStatusProvider(fn func() []NodeStatusSnapshot) {
	o.nodeProvider = fn
}

func (o *Orchestrator) SetXUIChecker(fn func(context.Context) (bool, string)) {
	o.mu.Lock()
	o.xuiChecker = fn
	o.mu.Unlock()
}

func (o *Orchestrator) SetConfigPath(path string) {
	o.mu.Lock()
	o.configPath = strings.TrimSpace(path)
	o.mu.Unlock()
}

func (o *Orchestrator) Reconcile(ctx context.Context) error {
	if o.dns == nil {
		return nil
	}
	return o.dns.Reconcile(ctx)
}

// Status is the read-only unified status of the autopilot control plane.
func (o *Orchestrator) Status() (SafetyState, error) {
	st, err := o.safety.State()
	o.mu.Lock()
	lastEval := o.lastEvaluatedAt
	o.mu.Unlock()
	if lastEval.IsZero() {
		if diag := o.LastCycleDiagnostic(); diag != nil && !diag.At.IsZero() {
			lastEval = diag.At
		}
	}
	st.LastEvaluatedAt = lastEval
	if o.store == nil {
		return st, err
	}
	if es, eerr := readEmergencyStop(o.store); eerr == nil && es.Engaged {
		st.EmergencyStop, st.EmergencyStopBy, st.EmergencyStopAt, st.EmergencyStopWhy = true, es.By, es.At, es.Reason
	} else if eerr != nil {
		st.EmergencyStop, st.EmergencyStopBy = true, "unreadable stop record"
	}
	if holder, expiresAt, found, _ := o.store.GetCoordinationLease(CoordinationLeaseName); found && o.now().UTC().Before(expiresAt) {
		st.Coordinator = holder
	}
	if protections, perr := o.store.ListInboundProtections(); perr == nil {
		st.ProtectedInbounds = len(protections)
	}
	hooks := o.hooksSnapshot()
	if len(hooks) > 0 {
		st.ComponentPaused = map[string]bool{}
		for _, h := range hooks {
			if h.Paused != nil {
				st.ComponentPaused[h.Name], _ = h.Paused()
			}
		}
	}
	return st, err
}

func (o *Orchestrator) PauseGlobal(actor, reason string) error {
	return o.safety.PauseGlobal(actor, reason)
}

// ResumeGlobal lifts the global pause. While the emergency stop is engaged the stop is the
// only way out, so a partially resumed state can never be left behind by accident.
func (o *Orchestrator) ResumeGlobal(actor string) error {
	if err := o.assertNotEmergencyStopped(); err != nil {
		return err
	}
	return o.safety.ResumeGlobal(actor)
}
func (o *Orchestrator) PauseDNS(actor, reason string) error {
	return o.safety.PauseDNS(actor, reason)
}
func (o *Orchestrator) ResumeDNS(actor string) error {
	if err := o.assertNotEmergencyStopped(); err != nil {
		return err
	}
	return o.safety.ResumeDNS(actor)
}
func (o *Orchestrator) PauseN8N(actor, reason string) error { return o.safety.PauseN8N(actor, reason) }
func (o *Orchestrator) ResumeN8N(actor string) error {
	if err := o.assertNotEmergencyStopped(); err != nil {
		return err
	}
	return o.safety.ResumeN8N(actor)
}
func (o *Orchestrator) FreezeService(serviceID, actor, reason string) error {
	return o.safety.FreezeService(serviceID, actor, reason)
}
func (o *Orchestrator) UnfreezeService(serviceID, actor string) error {
	return o.safety.UnfreezeService(serviceID, actor)
}

func (o *Orchestrator) SetMode(mode, actor string) error {
	m, err := config.ValidateAutomationMode(mode)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidMode, err)
	}
	o.mu.Lock()
	cfgExists := o.cfg != nil
	enabled := cfgExists && o.cfg.Automation.Enabled
	rawAuth := ""
	if cfgExists {
		rawAuth = o.cfg.Automation.ControlledAutoAuthorizedBy
	}
	cfgPath := strings.TrimSpace(o.configPath)
	o.mu.Unlock()

	if m == ModeControlledAuto {
		if !cfgExists {
			return ErrControlledAutoUnauthorized
		}
		if _, aerr := config.ValidateControlledAutoAuthorizer(rawAuth); aerr != nil {
			return fmt.Errorf("%w: %v", ErrControlledAutoUnauthorized, aerr)
		}
		// Autonomous recovery cannot be re-armed while the emergency stop is engaged.
		if err := o.assertNotEmergencyStopped(); err != nil {
			return err
		}
		if !enabled {
			return ErrAutomationDisabled
		}
	}

	var (
		diskCfg   *config.Config
		origBytes []byte
		haveOrig  bool
	)
	if cfgPath != "" && config.Exists(cfgPath) {
		if raw, rerr := os.ReadFile(cfgPath); rerr == nil {
			origBytes = raw
			haveOrig = true
		}
		loaded, lerr := config.Load(cfgPath)
		if lerr != nil {
			return fmt.Errorf("%w: load %s: %s", ErrModePersistenceFailed, cfgPath, orchestration.RedactString(lerr.Error()))
		}
		loaded.Automation.Mode = m
		loaded.Operator.AutomationMode = m
		if verr := config.Validate(loaded); verr != nil {
			return fmt.Errorf("%w: validate %s: %s", ErrModePersistenceFailed, cfgPath, orchestration.RedactString(verr.Error()))
		}
		diskCfg = loaded
	}

	actorName := firstNonEmpty(actor, "operator")
	now := o.now().UTC()
	var (
		prevMode string
		prevDown string
	)
	if o.store != nil {
		prevMode, _ = o.store.Setting(SettingAutomationMode)
		prevDown, _ = o.store.Setting(SettingAutomationModeDowngrade)
		if err := o.store.SetAutomationModeTx(m, "", storage.AutomationAuditEvent{
			EventID:   newID("aud"),
			Actor:     actorName,
			EventType: "automation_mode_changed",
			Summary:   fmt.Sprintf("automation mode set to %s by %s", m, actorName),
			CreatedAt: now,
		}); err != nil {
			return fmt.Errorf("%w: %s", ErrModePersistenceFailed, orchestration.RedactString(err.Error()))
		}
	}

	if diskCfg != nil {
		if serr := config.Save(cfgPath, diskCfg); serr != nil {
			if haveOrig {
				_ = os.WriteFile(cfgPath, origBytes, 0o600)
			}
			if o.store != nil {
				_ = o.store.SetAutomationModeTx(prevMode, prevDown, storage.AutomationAuditEvent{
					EventID:   newID("aud"),
					Actor:     actorName,
					EventType: "automation_mode_rollback",
					Summary:   fmt.Sprintf("reverted SQLite automation mode after YAML save failure: %s", orchestration.RedactString(serr.Error())),
					CreatedAt: o.now().UTC(),
				})
			}
			return fmt.Errorf("%w: save %s: %s", ErrModePersistenceFailed, cfgPath, orchestration.RedactString(serr.Error()))
		}
	}

	o.mu.Lock()
	if o.cfg != nil {
		o.cfg.Automation.Mode = m
		o.lastRuntimeMode = m
		if diskCfg != nil {
			o.cfg.Operator.AutomationMode = m
			o.yamlMode = m
			o.operatorMode = m
		}
	}
	o.mu.Unlock()
	return nil
}

// SyncModeToConfig resolves YAML/SQLite mode inconsistency safely (never escalating to
// unauthorized controlled_auto) and aligns both SQLite and the config file when present.
func (o *Orchestrator) SyncModeToConfig(actor string) (ModeState, error) {
	ms := o.ModeState()
	target := ms.EffectiveMode
	if target == "" {
		target = ModeShadow
	}
	if target == ModeControlledAuto && !ms.Authorized {
		target = ModeApproval
	}
	o.mu.Lock()
	cfgDisabled := o.cfg != nil && !o.cfg.Automation.Enabled
	o.mu.Unlock()
	if target == ModeControlledAuto && cfgDisabled {
		target = ModeApproval
	}
	if err := o.SetMode(target, actor); err != nil {
		return o.ModeState(), err
	}
	return o.ModeState(), nil
}

// ModeState resolves effective mode, YAML/SQLite consistency, and authorization state fail-closed.
func (o *Orchestrator) ModeState() ModeState {
	o.mu.Lock()
	var cfgCopy *config.Config
	if o.cfg != nil {
		c := *o.cfg
		cfgCopy = &c
		if strings.TrimSpace(o.cfg.Automation.Mode) != "" {
			cur := normalizeMode(o.cfg.Automation.Mode)
			if cur != o.lastRuntimeMode {
				o.yamlMode = cur
				o.lastRuntimeMode = cur
			}
		}
	}
	yamlMode := o.yamlMode
	opMode := o.operatorMode
	o.mu.Unlock()
	return ResolveModeState(cfgCopy, yamlMode, opMode, o.store)
}

// ReconcilePersistedMode ensures stale persisted SQLite mode cannot bypass revoked
// controlled_auto authorization or invalid state across restarts.
func (o *Orchestrator) ReconcilePersistedMode() (ModeState, error) {
	if o.store == nil {
		return o.ModeState(), nil
	}
	raw, err := o.store.Setting(SettingAutomationMode)
	if err != nil {
		return o.ModeState(), err
	}
	trimmed := strings.TrimSpace(raw)
	if trimmed != "" {
		pm, perr := config.ValidateAutomationMode(trimmed)
		if perr != nil {
			if serr := o.store.SetAutomationModeTx(ModeShadow, "invalid:"+trimmed, storage.AutomationAuditEvent{
				EventID:   newID("aud"),
				Actor:     "autopilot",
				EventType: "automation_mode_downgraded_invalid",
				Summary:   fmt.Sprintf("invalid persisted automation_mode %q reset to %s", trimmed, ModeShadow),
				CreatedAt: o.now().UTC(),
			}); serr != nil {
				return o.ModeState(), fmt.Errorf("%w: %w", ErrModePersistenceFailed, serr)
			}
		} else if pm == ModeControlledAuto {
			o.mu.Lock()
			rawAuth := ""
			if o.cfg != nil {
				rawAuth = o.cfg.Automation.ControlledAutoAuthorizedBy
			}
			o.mu.Unlock()
			if _, aerr := config.ValidateControlledAutoAuthorizer(rawAuth); aerr != nil {
				if serr := o.store.SetAutomationModeTx(ModeApproval, "revoked_controlled_auto", storage.AutomationAuditEvent{
					EventID:   newID("aud"),
					Actor:     "autopilot",
					EventType: "automation_mode_downgraded_auth_revoked",
					Summary:   "persisted controlled_auto downgraded to approval because controlled_auto_authorized_by is missing or invalid",
					CreatedAt: o.now().UTC(),
				}); serr != nil {
					return o.ModeState(), fmt.Errorf("%w: %w", ErrModePersistenceFailed, serr)
				}
				o.mu.Lock()
				if o.cfg != nil && normalizeMode(o.cfg.Automation.Mode) == ModeControlledAuto {
					o.cfg.Automation.Mode = ModeApproval
					o.lastRuntimeMode = ModeApproval
				}
				o.mu.Unlock()
			}
		}
	}
	return o.ModeState(), nil
}

// LastCycleDiagnostic returns the persisted sanitized diagnostic summary of the latest RunCycle.
func (o *Orchestrator) LastCycleDiagnostic() *CycleDiagnostic {
	if o.store == nil {
		return nil
	}
	raw, err := o.store.Setting(SettingLastCycleDiagnostic)
	if err != nil {
		return nil
	}
	return decodeCycleDiagnostic(raw)
}

// Readiness evaluates unified autopilot readiness using shared runtime state.
func (o *Orchestrator) Readiness(ctx context.Context) ReadinessReport {
	return o.ReadinessWithN8N(ctx, nil)
}

// ReadinessWithN8N evaluates unified autopilot readiness while reusing an existing n8n health probe.
func (o *Orchestrator) ReadinessWithN8N(ctx context.Context, preN8N *orchestration.OrchestrationHealth) ReadinessReport {
	o.mu.Lock()
	cfg := o.cfg
	cfgPath := o.configPath
	xuiChecker := o.xuiChecker
	o.mu.Unlock()

	ms := o.ModeState()
	st, _ := o.Status()

	var dnsZones []string
	dnsProvider := ""
	if cfg != nil {
		dnsProvider = cfg.DNSManager.Provider
		dnsZones = cfg.DNSManager.AllowedZones
	}
	dnsReady := o.dns != nil && o.dns.Provider() != nil && cfg != nil && cfg.DNSManager.Enabled

	return AssessReadiness(ctx, ReadinessInput{
		Config:          cfg,
		ConfigPath:      cfgPath,
		Store:           o.store,
		ModeState:       ms,
		Safety:          st,
		DNSReady:        dnsReady,
		DNSProvider:     dnsProvider,
		DNSAllowedZones: dnsZones,
		N8NHealth:       preN8N,
		N8NClient:       o.n8n,
		Advisor:         o.advisor,
		XUIChecker:      xuiChecker,
		LastCycle:       o.LastCycleDiagnostic(),
		Now:             o.now().UTC(),
	})
}

func (o *Orchestrator) CurrentMode() string {
	return o.ModeState().EffectiveMode
}

// RunCycle observes every registered service endpoint and evaluates incidents/plans safely.
// It runs under the single-writer coordination lease, so two coordinators (for example the
// panel daemon and a CLI evaluation) can never act on the same incident at the same time.
func (o *Orchestrator) RunCycle(ctx context.Context) ([]CycleResult, error) {
	if o.store == nil {
		return nil, errors.New("store is required")
	}
	if err := o.holdCoordinationLease(); err != nil {
		return nil, err
	}
	eps, err := o.store.ListServiceEndpoints()
	if err != nil {
		return nil, err
	}
	now := o.now().UTC()
	fr, _, frErr := BuildFieldReadinessFromStore(o.store, now)
	if frErr != nil {
		o.audit(storage.AutomationAuditEvent{
			Actor:     "autopilot",
			EventType: "automation_evidence_load_error",
			Summary:   orchestration.RedactString(frErr.Error()),
			CreatedAt: now,
		})
		fr = nil
	}

	var out []CycleResult
	var evalErrs []error
	nodesByID := map[string]storage.Node{}
	localNodeID := ""
	if o.cfg != nil {
		localNodeID = o.cfg.Panel.NodeID
	}
	if nodes, nerr := o.store.Nodes(); nerr == nil {
		for _, n := range nodes {
			nodesByID[n.ID] = n
		}
	}
	for _, ep := range eps {
		obs, perr := o.prober.Observe(ctx, ep)
		if perr != nil {
			obs = []Observation{{
				SourceID:          "panel-prober",
				ObservedAt:        o.now().UTC(),
				ProbeInfraHealthy: false,
				DNSNote:           orchestration.RedactString(perr.Error()),
				EvidenceRef:       "probe-err://" + ep.ServiceID,
			}}
		}
		// Persisted probe samples are an independent source from a different
		// time and process, so one live probe is no longer the only witness.
		samples, _ := o.store.ListServiceProbeSamples(now.Add(-reliabilityProbeHistory), ep.ServiceID, 60)
		if histObs, ok := latestProbeSampleObservation(samples, now); ok {
			obs = append(obs, histObs)
		}
		extraObs, relAss := o.collectReliabilityEvidence(ep, now, nodesByID, localNodeID, samples)
		obs = append(obs, extraObs...)
		res, evalErr := o.EvaluateObservations(ctx, ep, obs, fr)
		res.Reliability = &relAss
		if evalErr != nil {
			safeErr := orchestration.RedactString(evalErr.Error())
			res.EvalError = safeErr
			res.StatusFA = "خطا در ارزیابی سرویس — جزئیات تشخیصی ثبت شد"
			evalErrs = append(evalErrs, fmt.Errorf("service %s: %w", ep.ServiceID, evalErr))
			o.audit(storage.AutomationAuditEvent{
				ServiceID: ep.ServiceID,
				Actor:     "autopilot",
				EventType: "automation_cycle_eval_error",
				Summary:   fmt.Sprintf("evaluation failed for %s: %s", ep.ServiceID, safeErr),
				CreatedAt: o.now().UTC(),
			})
		} else {
			res.StatusFA = cycleResultStatusFA(res)
		}
		out = append(out, res)
	}

	endNow := o.now().UTC()
	o.mu.Lock()
	o.lastEvaluatedAt = endNow
	o.mu.Unlock()

	diag := CycleDiagnostic{
		At:    endNow,
		Total: len(eps),
	}
	if len(evalErrs) > 0 {
		diag.Failed = len(evalErrs)
		for _, r := range out {
			if r.EvalError != "" {
				diag.ServiceID = r.ServiceID
				diag.SummaryEN = fmt.Sprintf("%d/%d endpoint(s) failed evaluation (latest: %s: %s)", len(evalErrs), len(eps), r.ServiceID, r.EvalError)
				diag.SummaryFA = fmt.Sprintf("خطا در ارزیابی %d از %d سرویس (نمونه %s: %s)", len(evalErrs), len(eps), r.ServiceID, r.EvalError)
				break
			}
		}
	} else {
		diag.SummaryEN = fmt.Sprintf("evaluated %d endpoint(s) without error", len(eps))
		diag.SummaryFA = fmt.Sprintf("%d سرویس بدون خطای داخلی ارزیابی شد", len(eps))
	}
	if raw, encErr := encodeCycleDiagnostic(diag); encErr == nil {
		if serr := o.store.SetSetting(SettingLastCycleDiagnostic, raw); serr != nil {
			evalErrs = append(evalErrs, fmt.Errorf("persist cycle diagnostic: %w", serr))
		}
	}

	return out, errors.Join(evalErrs...)
}

func cycleResultStatusFA(res CycleResult) string {
	if !res.Detected {
		return "بدون حادثه تاییدشده"
	}
	if res.Operation != nil {
		return fmt.Sprintf("عملیات بازیابی ثبت شد (%s)", res.Operation.Status)
	}
	if res.Plan != nil && res.Plan.Status == "awaiting_approval" {
		return "حادثه شناسایی شد — در انتظار تایید مدیر"
	}
	return "حادثه شناسایی شد — فقط پایش/تشخیص"
}

// EvaluateObservations runs classification, policy planning, advisory AI reporting, optional n8n
// orchestration, and strictly gated recovery execution on supplied observations.
// Monitoring and read-only reporting continue even while automation is paused.
func (o *Orchestrator) EvaluateObservations(
	ctx context.Context,
	ep storage.ServiceEndpointRecord,
	obs []Observation,
	fr *benchmark.FieldReadinessReport,
) (CycleResult, error) {
	res := CycleResult{ServiceID: ep.ServiceID}
	now := o.now().UTC()
	defer func() {
		o.mu.Lock()
		o.lastEvaluatedAt = now
		o.mu.Unlock()
	}()
	var autoCfg config.AutomationConfig
	var dnsCfg config.DNSManagerConfig
	if o.cfg != nil {
		autoCfg = o.cfg.Automation
		dnsCfg = o.cfg.DNSManager
	}
	autoCfg.Mode = o.CurrentMode()

	var nodeHealth []NodeStatusSnapshot
	if o.nodeProvider != nil {
		nodeHealth = o.nodeProvider()
	}
	det := ClassifyIncident(autoCfg, IncidentInput{
		Endpoint:         ep,
		Observations:     obs,
		GlobalNodeHealth: nodeHealth,
		FieldReadiness:   fr,
		Now:              now,
	})
	if o.store != nil {
		// Superseded plans never linger in the pending-approval list.
		if err := o.store.ExpireStaleRecoveryPlans(now); err != nil {
			return res, err
		}
		if !det.Detected {
			return res, o.closeRecoveredEpisodes(ep, det, autoCfg, now)
		}
	}

	inc := det.Incident
	res.Detected = true

	// Durable episode identity: a fault that persists across probe cycles keeps one incident,
	// and with it one notification key, one retry budget, and one audit trail.
	var prev *storage.ServiceIncidentRecord
	if o.store != nil {
		if open, found, ferr := o.store.FindOpenServiceIncident(ep.ServiceID, inc.Category); ferr != nil {
			return res, ferr
		} else if found {
			p := open
			prev = &p
			inc.IncidentID = open.IncidentID
			inc.FirstDetectedAt = open.FirstDetectedAt
			inc.Status = open.Status
			inc.Quarantined = open.Quarantined
			inc.QuarantineReason = open.QuarantineReason
		}
	}

	// Build deterministic recovery plan first so policy context (without allowing AI
	// to influence eligibility) informs the advisory incident report.
	inboundProtected, protectionReason := o.inboundProtectionFor(ep)
	plan := BuildRecoveryPlanWithProtection(autoCfg, dnsCfg, ep, inc, now, inboundProtected, protectionReason)

	// Advisory incident brief (strictly non-authorizing). The AI provider is consulted only
	// when an episode opens or escalates; a steady episode reuses its last brief so a routine
	// health check never calls the provider.
	icmpReach := true
	if inc.ICMPOnly {
		icmpReach = false
	}
	input := buildSupervisorIncidentInput(o.store, ep, inc, det, fr, nodeHealth, plan, autoCfg.Mode, now, &icmpReach, inboundProtected, protectionReason)
	if prev == nil || severityRank(inc.Severity) > severityRank(prev.Severity) {
		adv := o.advisorReport(ctx, input)
		inc.AISummary = adv.Summary
		res.AdvisoryReport = &adv
		o.audit(storage.AutomationAuditEvent{
			IncidentID: inc.IncidentID,
			ServiceID:  ep.ServiceID,
			Actor:      "ai-supervisor",
			EventType:  "ai_incident_brief",
			Summary:    fmt.Sprintf("incident brief source=%s fallback_reason=%s", adv.Source, adv.FallbackReason),
		})
		o.enqueueEvent(orchestration.EventEnvelope{
			EventType:      orchestration.EventAIDiagnosticRequested,
			CorrelationID:  inc.IncidentID,
			OperationID:    inc.IncidentID,
			Scope:          scopeForEndpoint(ep),
			ConfigRevision: ep.ConfigRevision,
			EvidenceRefs:   inc.EvidenceRefs,
			Severity:       normalizeSeverityForEvent(inc.Severity),
			Priority:       orchestration.PriorityNormal,
			IdempotencyKey: fmt.Sprintf("ai-diag-%s-%s", inc.IncidentID, inc.Severity),
			Payload: map[string]any{
				"incident_id":     inc.IncidentID,
				"service_id":      ep.ServiceID,
				"category":        inc.Category,
				"source":          adv.Source,
				"fallback_reason": adv.FallbackReason,
				"proposed_action": plan.ProposedAction,
			},
		})
	} else {
		inc.AISummary = prev.AISummary
		brief := ai.DeterministicFallbackReport(input)
		brief.FallbackReason = ai.FallbackNotRequested
		if inc.AISummary != "" {
			brief.Summary = inc.AISummary
		}
		res.AdvisoryReport = &brief
	}

	if o.store != nil {
		if err := o.store.UpsertServiceIncident(inc); err != nil {
			return res, err
		}
		healthStatus := classifyEndpointHealth(inc)
		if herr := o.store.UpdateServiceEndpointHealth(ep.ServiceID, healthStatus, now); herr != nil {
			return res, herr
		}
		if prev == nil {
			o.audit(storage.AutomationAuditEvent{
				IncidentID: inc.IncidentID,
				ServiceID:  ep.ServiceID,
				Actor:      "autopilot",
				EventType:  "incident_opened",
				Summary:    fmt.Sprintf("incident opened: %s (%s) %s", inc.Category, inc.Severity, inc.Summary),
			})
		}
	}
	res.Incident = &inc

	plan.AIReviewNote = res.AdvisoryReport.Summary
	if o.store != nil {
		last, found, perr := o.store.FindLatestRecoveryPlanForIncident(inc.IncidentID)
		if perr != nil {
			return res, perr
		}
		sameCore := found && samePlanCore(plan, last)
		switch {
		case sameCore && last.Status == "rejected":
			// The operator already declined this exact decision for this episode: it is not re-proposed.
			plan = last
		case sameCore && plan.RejectionReason == last.RejectionReason &&
			reusablePlanStatus(last.Status) && !now.After(last.ExpiresAt):
			// An equivalent plan keeps its identity and expiry, so the approval queue shows one
			// decision per episode instead of one new plan per probe cycle. The decision itself,
			// including a refusal reason, always comes from this cycle's evaluation.
			plan.PlanID, plan.CreatedAt, plan.ExpiresAt = last.PlanID, last.CreatedAt, last.ExpiresAt
			plan.ApprovedBy, plan.ApprovedAt = last.ApprovedBy, last.ApprovedAt
			plan.Status = last.Status
			if strings.TrimSpace(plan.AIReviewNote) == "" {
				plan.AIReviewNote = last.AIReviewNote
			}
		}
		if err := o.store.UpsertRecoveryPlan(plan); err != nil {
			return res, err
		}
	}
	res.Plan = &plan

	// Notify n8n asynchronously/safely if enabled; outages never interrupt services.
	primaryEventType := orchestration.EventIncidentClassified
	if strings.EqualFold(inc.Severity, "critical") {
		primaryEventType = orchestration.EventCriticalIncidentEscalated
	} else if inc.Category == CatResourceExhaustion {
		primaryEventType = orchestration.EventServerCapacityAlert
	}
	incEnv := orchestration.EventEnvelope{
		EventType:      primaryEventType,
		CorrelationID:  inc.IncidentID,
		OperationID:    inc.IncidentID,
		Scope:          scopeForEndpoint(ep),
		ConfigRevision: ep.ConfigRevision,
		EvidenceRefs:   inc.EvidenceRefs,
		Severity:       normalizeSeverityForEvent(inc.Severity),
		Priority:       priorityForSeverity(inc.Severity),
		IdempotencyKey: "notify-" + inc.IncidentID,
		Payload: map[string]any{
			"incident_id":     inc.IncidentID,
			"plan_id":         plan.PlanID,
			"category":        inc.Category,
			"severity":        inc.Severity,
			"summary":         inc.Summary,
			"proposed_action": plan.ProposedAction,
			"policy_mode":     autoCfg.Mode,
		},
	}
	if dispatched, wfName, derr := o.dispatchEventEnvelope(ctx, incEnv); derr != nil {
		res.N8NError = derr.Error()
	} else if dispatched {
		res.N8NDispatched = true
		res.N8NWorkflow = wfName
	}

	// Event-driven structured supervision: advisory only, deduplicated by
	// diagnosis identity, and bounded per episode.
	o.maybeAutoSupervise(ctx, inc, ep)
	if rep, rerr := o.latestSupervisionReport(inc.IncidentID); rerr == nil && rep.IncidentID != "" {
		res.Supervision = &rep
	}

	// Only controlled_auto + eligible low-risk + passing safety guard triggers autonomous execution.
	if autoCfg.Mode != ModeControlledAuto {
		res.SkippedReason = fmt.Sprintf("mode=%s does not auto-execute", autoCfg.Mode)
		return res, nil
	}
	if !plan.PolicyEligible || plan.Status != "approved" {
		res.SkippedReason = firstNonEmpty(plan.RejectionReason, "plan not eligible for controlled_auto")
		return res, nil
	}
	if err := o.safety.CheckExecutionGuard(ep.ServiceID, inc.IncidentID, det.LatestObservedAt); err != nil {
		res.SkippedReason = err.Error()
		return res, nil
	}

	op, err := o.ExecutePlan(ctx, plan.PlanID, plan.ApprovedBy)
	if op.OperationID != "" {
		res.Operation = &op
	}
	return res, err
}

func (o *Orchestrator) ApprovePlan(ctx context.Context, planID, actor string, executeNow bool) (storage.RecoveryPlanRecord, *storage.AutomationOperationRecord, error) {
	if o.store == nil {
		return storage.RecoveryPlanRecord{}, nil, errors.New("store is required")
	}
	if strings.TrimSpace(actor) == "" {
		return storage.RecoveryPlanRecord{}, nil, errors.New("approving actor is required")
	}
	plan, err := o.store.GetRecoveryPlan(planID)
	if err != nil {
		return storage.RecoveryPlanRecord{}, nil, err
	}
	now := o.now().UTC()
	if !plan.ExpiresAt.IsZero() && now.After(plan.ExpiresAt) {
		return plan, nil, errors.New("recovery plan has expired; re-evaluate service before approving")
	}
	if !plan.PolicyEligible || plan.ProposedAction == ActionDiagnosticOnly {
		return plan, nil, fmt.Errorf("plan %s is not eligible for execution (%s)", plan.PlanID, plan.RejectionReason)
	}
	plan.Status = "approved"
	plan.ApprovedBy = actor
	plan.ApprovedAt = now
	if err := o.store.UpsertRecoveryPlan(plan); err != nil {
		return plan, nil, err
	}
	_ = o.store.InsertAutomationAuditEvent(storage.AutomationAuditEvent{
		EventID:    newID("aud"),
		IncidentID: plan.IncidentID,
		ServiceID:  plan.ServiceID,
		Actor:      actor,
		EventType:  "plan_approved",
		Summary:    fmt.Sprintf("approved recovery plan %s (%s -> %s)", plan.PlanID, plan.ProposedAction, plan.TargetDestination),
		CreatedAt:  now,
	})
	if !executeNow {
		return plan, nil, nil
	}
	op, eerr := o.ExecutePlan(ctx, plan.PlanID, actor)
	return plan, &op, eerr
}

func (o *Orchestrator) RejectPlan(planID, actor, reason string) (storage.RecoveryPlanRecord, error) {
	if o.store == nil {
		return storage.RecoveryPlanRecord{}, errors.New("store is required")
	}
	plan, err := o.store.GetRecoveryPlan(planID)
	if err != nil {
		return storage.RecoveryPlanRecord{}, err
	}
	plan.Status = "rejected"
	plan.RejectionReason = firstNonEmpty(reason, "rejected by "+actor)
	if err := o.store.UpsertRecoveryPlan(plan); err != nil {
		return plan, err
	}
	if recErr := RecordPlanRejection(o.store, plan, actor, plan.RejectionReason, o.now().UTC()); recErr != nil {
		return plan, recErr
	}
	_ = o.store.InsertAutomationAuditEvent(storage.AutomationAuditEvent{
		EventID:    newID("aud"),
		IncidentID: plan.IncidentID,
		ServiceID:  plan.ServiceID,
		Actor:      actor,
		EventType:  "plan_rejected",
		Summary:    plan.RejectionReason,
		CreatedAt:  o.now().UTC(),
	})
	return plan, nil
}

// ExecutePlan runs transactional DNS recovery under SafetyController guards and notifies n8n
// of verification or failure/rollback outcome cleanly.
func (o *Orchestrator) ExecutePlan(ctx context.Context, planID, actor string) (storage.AutomationOperationRecord, error) {
	if o.store == nil || o.dns == nil {
		return storage.AutomationOperationRecord{}, errors.New("dnsmanager engine and store are required")
	}
	plan, err := o.store.GetRecoveryPlan(planID)
	if err != nil {
		return storage.AutomationOperationRecord{}, err
	}
	inc, ierr := o.store.GetServiceIncident(plan.IncidentID)
	latestObs := plan.CreatedAt
	if ierr == nil && !inc.LastObservedAt.IsZero() {
		latestObs = inc.LastObservedAt
	}
	if err := o.safety.CheckExecutionGuard(plan.ServiceID, plan.IncidentID, latestObs); err != nil {
		return storage.AutomationOperationRecord{}, err
	}

	var ep storage.ServiceEndpointRecord
	if sep, serr := o.store.GetServiceEndpoint(plan.ServiceID); serr == nil {
		ep = sep
	} else {
		ep = storage.ServiceEndpointRecord{
			ServiceID:  plan.ServiceID,
			DNSZone:    inc.IncidentID,
			RecordName: plan.TargetHostname,
		}
	}
	if ierr != nil {
		return storage.AutomationOperationRecord{}, fmt.Errorf("%w: incident %s unreadable: %v", ErrProductionMutationBlocked, plan.IncidentID, ierr)
	}
	// Closed-loop gate: ownership, authorization, allowlist, fresh evidence, and
	// an independent verifier are mandatory before any production mutation.
	if err := o.validateProductionMutation(plan, inc, ep, o.now().UTC()); err != nil {
		return storage.AutomationOperationRecord{}, err
	}

	// Optional pre-execution n8n workflow orchestration (failures never block safe local recovery unless strict).
	_, _, _ = o.dispatchEventEnvelope(ctx, orchestration.EventEnvelope{
		EventType:      orchestration.EventDNSRecoveryAuthorized,
		CorrelationID:  plan.IncidentID,
		OperationID:    plan.PlanID,
		Scope:          scopeForEndpoint(ep),
		ConfigRevision: ep.ConfigRevision,
		EvidenceRefs:   plan.EvidenceRefs,
		Severity:       "warning",
		Priority:       orchestration.PriorityUrgent,
		IdempotencyKey: "exec-" + plan.PlanID,
		Payload: map[string]any{
			"incident_id":        plan.IncidentID,
			"plan_id":            plan.PlanID,
			"authorized":         plan.Status == "approved" && plan.PolicyEligible,
			"proposed_action":    plan.ProposedAction,
			"target_hostname":    plan.TargetHostname,
			"target_destination": plan.TargetDestination,
			"approved_by":        plan.ApprovedBy,
		},
	})

	op, execErr := o.dns.ExecuteRecoveryPlan(ctx, plan, actor)
	if op.OperationID != "" {
		diagID := ""
		if rep, rerr := o.latestSupervisionReport(plan.IncidentID); rerr == nil {
			diagID = rep.AI.Diagnosis.DiagnosisID
		}
		if recErr := RecordPlanDecision(o.store, plan, inc, ep, op, diagID, o.now().UTC()); recErr != nil {
			o.audit(storage.AutomationAuditEvent{
				IncidentID: plan.IncidentID,
				ServiceID:  plan.ServiceID,
				Actor:      "decision-memory",
				EventType:  "decision_memory_write_failed",
				Summary:    recErr.Error(),
			})
			execErr = errors.Join(execErr, recErr)
		}
	}

	// Notify n8n verification or failure report workflow based on verified outcome.
	if execErr == nil && op.Status == storage.AutoStateRecovered {
		_, _, _ = o.dispatchEventEnvelope(ctx, orchestration.EventEnvelope{
			EventType:      orchestration.EventRecoveryVerified,
			CorrelationID:  op.IncidentID,
			OperationID:    op.OperationID,
			Scope:          scopeForEndpoint(ep),
			ConfigRevision: ep.ConfigRevision,
			Severity:       "info",
			Priority:       orchestration.PriorityNormal,
			IdempotencyKey: "verify-" + op.OperationID,
			Payload: map[string]any{
				"incident_id":        op.IncidentID,
				"plan_id":            op.PlanID,
				"record_name":        plan.TargetHostname,
				"target_destination": plan.TargetDestination,
				"dns_readback_ok":    op.DNSReadbackOK,
				"service_health_ok":  op.ServiceHealthOK,
			},
		})
	} else if op.OperationID != "" {
		_, _, _ = o.dispatchEventEnvelope(ctx, orchestration.EventEnvelope{
			EventType:      orchestration.EventRecoveryFailed,
			CorrelationID:  op.IncidentID,
			OperationID:    op.OperationID,
			Scope:          scopeForEndpoint(ep),
			ConfigRevision: ep.ConfigRevision,
			Severity:       "critical",
			Priority:       orchestration.PriorityUrgent,
			IdempotencyKey: "failrep-" + op.OperationID,
			Payload: map[string]any{
				"incident_id":       op.IncidentID,
				"plan_id":           op.PlanID,
				"outcome":           op.Status,
				"error_code":        op.ErrorCode,
				"error_detail":      op.ErrorDetail,
				"rollback_verified": op.RollbackVerified,
			},
		})
	}
	return op, execErr
}

// RollbackOperation executes a verified operator-initiated rollback. Always works even when paused.
func (o *Orchestrator) RollbackOperation(ctx context.Context, opID, actor string) (storage.AutomationOperationRecord, error) {
	if o.dns == nil {
		return storage.AutomationOperationRecord{}, errors.New("dnsmanager engine is required")
	}
	op, err := o.dns.RollbackOperation(ctx, opID, actor)
	if err == nil {
		if recErr := RecordRollbackDecision(o.store, op, o.now().UTC()); recErr != nil {
			err = recErr
		}
		ep := storage.ServiceEndpointRecord{ServiceID: op.ServiceID}
		if o.store != nil {
			if sep, serr := o.store.GetServiceEndpoint(op.ServiceID); serr == nil {
				ep = sep
			}
		}
		_, _, _ = o.dispatchEventEnvelope(ctx, orchestration.EventEnvelope{
			EventType:      orchestration.EventRollbackReported,
			CorrelationID:  op.IncidentID,
			OperationID:    op.OperationID,
			Scope:          scopeForEndpoint(ep),
			ConfigRevision: ep.ConfigRevision,
			Severity:       "warning",
			Priority:       orchestration.PriorityUrgent,
			IdempotencyKey: "manualrb-" + op.OperationID,
			Payload: map[string]any{
				"incident_id":       op.IncidentID,
				"plan_id":           op.PlanID,
				"outcome":           op.Status,
				"rollback_verified": op.RollbackVerified,
				"actor":             actor,
			},
		})
	}
	return op, err
}

// HandleN8NCallback records validated n8n callback events safely without ever granting mutation permission.
func (o *Orchestrator) HandleN8NCallback(_ context.Context, cb orchestration.WorkflowCallbackPayload) error {
	if o.store == nil {
		return nil
	}
	return o.store.InsertAutomationAuditEvent(storage.AutomationAuditEvent{
		EventID:     newID("aud"),
		OperationID: cb.OperationID,
		Actor:       "n8n:" + cb.WorkflowName,
		EventType:   "orchestrator_callback_correlated",
		Summary:     fmt.Sprintf("n8n %s status=%s summary=%s", cb.WorkflowName, cb.Status, cb.Summary),
		CreatedAt:   o.now().UTC(),
	})
}

// SummarizeIncidentReport answers an explicit operator request for an incident brief. It is
// not subject to the automatic per-episode cadence limit and stays strictly advisory.
func (o *Orchestrator) SummarizeIncidentReport(ctx context.Context, incidentID string) (ai.AdvisoryIncidentReport, error) {
	if o.store == nil {
		return ai.AdvisoryIncidentReport{}, errors.New("store is required")
	}
	inc, err := o.store.GetServiceIncident(incidentID)
	if err != nil {
		return ai.AdvisoryIncidentReport{}, err
	}
	ep, _ := o.store.GetServiceEndpoint(inc.ServiceID)
	if ep.ServiceID == "" {
		ep.ServiceID = inc.ServiceID
	}
	var protected bool
	var protReason string
	if ep.NodeID != "" && ep.InboundID > 0 {
		if prots, err := o.store.ListInboundProtections(); err == nil {
			for _, pr := range prots {
				if pr.NodeID == ep.NodeID && pr.InboundID == ep.InboundID {
					protected = true
					protReason = pr.Reason
					break
				}
			}
		}
	}
	var nodeHealth []NodeStatusSnapshot
	if nodes, err := o.store.Nodes(); err == nil {
		now := o.now().UTC()
		localNodeID := ""
		if o.cfg != nil {
			localNodeID = o.cfg.Panel.NodeID
		}
		for _, n := range nodes {
			hb := storage.ResolveNodeHeartbeat(n, localNodeID, now, storage.NodeStaleThreshold)
			nodeHealth = append(nodeHealth, NodeStatusSnapshot{
				NodeID: n.ID,
				Online: !hb.Stale && (hb.Role == storage.NodeRoleLocalPanel || hb.Role == storage.NodeRoleRemoteAgent),
			})
		}
	}
	det := DetectionResult{
		ObservationsCount:  inc.ConfirmationCount,
		IndependentSources: 1,
		LatestObservedAt:   inc.LastObservedAt,
	}
	var frPtr *benchmark.FieldReadinessReport
	if fr, _, frErr := BuildFieldReadinessFromStore(o.store, o.now().UTC()); frErr == nil {
		frPtr = fr
	}
	in := buildSupervisorIncidentInput(o.store, ep, inc, det, frPtr, nodeHealth, storage.RecoveryPlanRecord{}, o.CurrentMode(), o.now().UTC(), nil, protected, protReason)
	adv := o.advisorReport(ctx, in, true)
	o.enqueueEvent(orchestration.EventEnvelope{
		EventType:      orchestration.EventAIDiagnosticRequested,
		CorrelationID:  inc.IncidentID,
		OperationID:    inc.IncidentID,
		Source:         "operator_request",
		Scope:          scopeForEndpoint(ep),
		ConfigRevision: ep.ConfigRevision,
		EvidenceRefs:   inc.EvidenceRefs,
		Severity:       normalizeSeverityForEvent(inc.Severity),
		Priority:       orchestration.PriorityNormal,
		IdempotencyKey: fmt.Sprintf("ai-manual-%s-%d", inc.IncidentID, o.now().UTC().Unix()),
		Payload: map[string]any{
			"incident_id":     inc.IncidentID,
			"service_id":      ep.ServiceID,
			"category":        inc.Category,
			"source":          adv.Source,
			"fallback_reason": adv.FallbackReason,
		},
	})
	return adv, nil
}

// advisorReport builds an advisory brief, falling back to the deterministic report when no
// advisor is configured. manual marks an explicit operator request.
func (o *Orchestrator) advisorReport(ctx context.Context, in ai.IncidentReportInput, manual ...bool) ai.AdvisoryIncidentReport {
	if o.advisor == nil {
		return ai.DeterministicFallbackReport(in)
	}
	if len(manual) > 0 && manual[0] {
		return o.advisor.SummarizeIncidentManual(ctx, in)
	}
	return o.advisor.SummarizeIncident(ctx, in)
}

// closeRecoveredEpisodes resolves open incidents of a service only on positive fresh healthy
// evidence. Missing, stale, or failed probes never resolve anything.
func (o *Orchestrator) closeRecoveredEpisodes(
	ep storage.ServiceEndpointRecord,
	det DetectionResult,
	cfg config.AutomationConfig,
	now time.Time,
) error {
	if o.store == nil {
		return nil
	}
	maxAge := time.Duration(cfg.MaxEvidenceAgeSeconds) * time.Second
	if maxAge <= 0 {
		maxAge = 5 * time.Minute
	}
	if det.ObservationsCount == 0 || det.LatestObservedAt.IsZero() || now.Sub(det.LatestObservedAt) > maxAge {
		return nil
	}
	resolved, err := o.store.ResolveServiceIncidents(ep.ServiceID, now, "")
	if err != nil {
		return err
	}
	if ep.ServiceID != "" {
		if herr := o.store.UpdateServiceEndpointHealth(ep.ServiceID, "healthy", now); herr != nil {
			return herr
		}
	}
	if resolved > 0 {
		o.audit(storage.AutomationAuditEvent{
			ServiceID: ep.ServiceID,
			Actor:     "autopilot",
			EventType: "incident_resolved",
			Summary:   fmt.Sprintf("%d open incident(s) resolved: service observed healthy again", resolved),
		})
	}
	return nil
}

func classifyEndpointHealth(inc storage.ServiceIncidentRecord) string {
	if inc.Category == CatInsufficientEvidence || inc.ICMPOnly {
		return "unknown"
	}
	if inc.Severity == "critical" {
		switch inc.Category {
		case CatEndpointUnavailable, CatTLSCertFailure, CatDNSResolutionFailure, CatDNSRecordInconsistency, CatNodeOffline, CatAppHealthFailure:
			return "down"
		}
	}
	return "degraded"
}

func buildSupervisorIncidentInput(
	store *storage.Store,
	ep storage.ServiceEndpointRecord,
	inc storage.ServiceIncidentRecord,
	det DetectionResult,
	fr *benchmark.FieldReadinessReport,
	nodeHealth []NodeStatusSnapshot,
	plan storage.RecoveryPlanRecord,
	mode string,
	now time.Time,
	icmpReach *bool,
	inboundProtected bool,
	protectionReason string,
) ai.IncidentReportInput {
	in := ai.IncidentReportInput{
		IncidentID:         inc.IncidentID,
		ServiceID:          ep.ServiceID,
		Category:           inc.Category,
		Severity:           inc.Severity,
		Summary:            inc.Summary,
		EvidenceRefs:       inc.EvidenceRefs,
		ObservationCount:   det.ObservationsCount,
		IndependentSources: det.IndependentSources,
		ICMPReachable:      icmpReach,
		AppHealthy:         inc.ICMPOnly,
		DNSConsistent:      inc.Category != CatDNSRecordInconsistency && inc.Category != CatDNSResolutionFailure,
		TLSCertValid:       inc.Category != CatTLSCertFailure,
		ProposedAction:     plan.ProposedAction,
		AffectedISPs:       det.AffectedISPs,
		PolicyMode:         mode,
		EvidenceAgeSeconds: int64(maxDurationZero(now.Sub(det.LatestObservedAt)).Seconds()),
	}
	in.EvidenceQuality = "fresh"
	if inc.Category == CatInsufficientEvidence || det.ObservationsCount == 0 {
		in.EvidenceQuality = "insufficient"
	} else if in.EvidenceAgeSeconds > 300 {
		in.EvidenceQuality = "stale"
	}
	if len(nodeHealth) > 0 {
		online := 0
		for _, n := range nodeHealth {
			if n.Online {
				online++
			}
		}
		in.ResourceUtilization = fmt.Sprintf("%d/%d nodes online", online, len(nodeHealth))
	}
	if inboundProtected {
		in.ExplicitLimitations = append(in.ExplicitLimitations, "protected_inbound:"+protectionReason)
	}
	if fr != nil && !fr.AnyISPFieldVerified {
		in.ExplicitLimitations = append(in.ExplicitLimitations, "zero_field_isp_agents_verified")
	}
	if store != nil {
		if hist, err := store.ListServiceIncidents(ep.ServiceID, 30); err == nil {
			for _, h := range hist {
				if h.Category == inc.Category {
					in.HistoricalFaultCount++
				}
			}
		}
		if ops, err := store.ListAutomationOperations(ep.ServiceID, 5); err == nil {
			for idx, op := range ops {
				if idx == 0 {
					in.OperationStatus = op.Status
					in.RollbackVerified = op.RollbackVerified
				}
				in.PreviousRecoveries = append(in.PreviousRecoveries, fmt.Sprintf("%s:%s(rollback_verified=%v)", op.Action, op.Status, op.RollbackVerified))
			}
		}
		if invs, err := store.ListCoreInventory(); err == nil {
			for _, c := range invs {
				if c.Available {
					in.KnownCapabilities = append(in.KnownCapabilities, fmt.Sprintf("%s:%s", c.ComponentName, c.Version))
				}
			}
		}
	}
	return in
}

func severityRank(severity string) int {
	switch severity {
	case "critical":
		return 2
	case "warning":
		return 1
	default:
		return 0
	}
}

// samePlanCore reports whether two plans concern the same root cause and propose the same
// action, target, risk, and eligibility.
func samePlanCore(a, b storage.RecoveryPlanRecord) bool {
	return a.RootCause == b.RootCause &&
		a.ProposedAction == b.ProposedAction &&
		a.TargetDestination == b.TargetDestination &&
		a.TargetHostname == b.TargetHostname &&
		a.RiskLevel == b.RiskLevel &&
		a.PolicyEligible == b.PolicyEligible &&
		a.AutomationMode == b.AutomationMode
}

// reusablePlanStatus lists the plan states that may carry their identity into a later cycle.
func reusablePlanStatus(status string) bool {
	switch status {
	case "proposed", "awaiting_approval", "approved":
		return true
	default:
		return false
	}
}

func maxDurationZero(d time.Duration) time.Duration {
	if d < 0 {
		return 0
	}
	return d
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

func scopeForEndpoint(ep storage.ServiceEndpointRecord) orchestration.ResourceScope {
	kind := "service_endpoint"
	if strings.TrimSpace(ep.ServiceID) == "" {
		if ep.NodeID != "" && ep.InboundID > 0 {
			kind = "inbound"
		} else if ep.DNSZone != "" {
			kind = "zone"
		} else {
			kind = "cluster"
		}
	}
	return orchestration.ResourceScope{
		Kind:      kind,
		NodeID:    ep.NodeID,
		InboundID: ep.InboundID,
		ServiceID: ep.ServiceID,
		Zone:      ep.DNSZone,
		FQDN:      ep.RecordName,
	}
}

func normalizeSeverityForEvent(sev string) string {
	switch strings.ToLower(strings.TrimSpace(sev)) {
	case "critical":
		return "critical"
	case "warning", "high", "medium":
		return "warning"
	default:
		return "info"
	}
}

func priorityForSeverity(sev string) int {
	switch normalizeSeverityForEvent(sev) {
	case "critical":
		return orchestration.PriorityUrgent
	case "warning":
		return orchestration.PriorityNormal
	default:
		return orchestration.PriorityRoutine
	}
}

func (o *Orchestrator) prepareEventEnvelope(env orchestration.EventEnvelope) orchestration.EventEnvelope {
	env.SchemaVersion = orchestration.EventSchemaVersion
	if strings.TrimSpace(env.WorkflowVersion) == "" {
		env.WorkflowVersion = orchestration.BundledWorkflowVersion
	}
	if strings.TrimSpace(env.EventID) == "" {
		env.EventID = newID("evt")
	}
	if strings.TrimSpace(env.CorrelationID) == "" {
		env.CorrelationID = firstNonEmpty(env.OperationID, env.EventID)
	}
	if strings.TrimSpace(env.Source) == "" {
		env.Source = "orchestrator"
	}
	if env.Timestamp.IsZero() {
		env.Timestamp = o.now().UTC()
	}
	env.Severity = normalizeSeverityForEvent(env.Severity)
	if env.Priority <= 0 || env.Priority > orchestration.PriorityRoutine {
		env.Priority = priorityForSeverity(env.Severity)
	}
	if strings.TrimSpace(env.Scope.Kind) == "" {
		env.Scope.Kind = "cluster"
	}
	return env
}

func (o *Orchestrator) enqueueEvent(env orchestration.EventEnvelope) {
	if o == nil || o.n8n == nil || o.cfg == nil || !o.cfg.N8N.Enabled || o.safety.IsN8NPaused() {
		return
	}
	env = o.prepareEventEnvelope(env)
	_, _ = o.n8n.EnqueueEvent(env)
}

func (o *Orchestrator) dispatchEventEnvelope(ctx context.Context, env orchestration.EventEnvelope) (bool, string, error) {
	if o == nil || o.n8n == nil || o.cfg == nil || !o.cfg.N8N.Enabled || o.safety.IsN8NPaused() {
		return false, "", nil
	}
	env = o.prepareEventEnvelope(env)
	wfName, _ := orchestration.WorkflowForEventType(env.EventType)
	res, err := o.n8n.DispatchEvent(ctx, env)
	if err != nil {
		_, _ = o.n8n.EnqueueEvent(env)
		return false, wfName, err
	}
	return res.Accepted || res.Deduplicated, firstNonEmpty(res.WorkflowName, wfName), nil
}
