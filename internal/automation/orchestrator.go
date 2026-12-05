package automation

import (
	"context"
	"errors"
	"fmt"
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
	N8NDispatched  bool                               `json:"n8n_dispatched,omitempty"`
	N8NWorkflow    string                             `json:"n8n_workflow,omitempty"`
	N8NError       string                             `json:"n8n_error,omitempty"`
}

// Orchestrator ties unified incident detection, deterministic policy, persistent safety
// controls, transactional DNS recovery, advisory AI reporting, and self-hosted n8n together.
type Orchestrator struct {
	mu           sync.Mutex
	cfg          *config.Config
	store        *storage.Store
	dns          *dnsmanager.Engine
	n8n          *orchestration.Client
	advisor      *ai.Advisor
	safety       *SafetyController
	prober       ServiceProber
	nodeProvider func() []NodeStatusSnapshot
	now          func() time.Time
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
		prober: prober,
		now:    nowFn,
	}
}

func (o *Orchestrator) SetNodeStatusProvider(fn func() []NodeStatusSnapshot) {
	o.nodeProvider = fn
}

func (o *Orchestrator) Reconcile(ctx context.Context) error {
	if o.dns == nil {
		return nil
	}
	return o.dns.Reconcile(ctx)
}

func (o *Orchestrator) Status() (SafetyState, error) {
	st, err := o.safety.State()
	st.LastEvaluatedAt = o.now().UTC()
	return st, err
}

func (o *Orchestrator) PauseGlobal(actor, reason string) error {
	return o.safety.PauseGlobal(actor, reason)
}
func (o *Orchestrator) ResumeGlobal(actor string) error { return o.safety.ResumeGlobal(actor) }
func (o *Orchestrator) PauseDNS(actor, reason string) error {
	return o.safety.PauseDNS(actor, reason)
}
func (o *Orchestrator) ResumeDNS(actor string) error        { return o.safety.ResumeDNS(actor) }
func (o *Orchestrator) PauseN8N(actor, reason string) error { return o.safety.PauseN8N(actor, reason) }
func (o *Orchestrator) ResumeN8N(actor string) error        { return o.safety.ResumeN8N(actor) }
func (o *Orchestrator) FreezeService(serviceID, actor, reason string) error {
	return o.safety.FreezeService(serviceID, actor, reason)
}
func (o *Orchestrator) UnfreezeService(serviceID, actor string) error {
	return o.safety.UnfreezeService(serviceID, actor)
}

func (o *Orchestrator) SetMode(mode, actor string) error {
	m := normalizeMode(mode)
	if m == ModeControlledAuto && (o.cfg == nil || strings.TrimSpace(o.cfg.Automation.ControlledAutoAuthorizedBy) == "") {
		return errors.New("controlled_auto requires non-empty automation.controlled_auto_authorized_by in config")
	}
	o.mu.Lock()
	if o.cfg != nil {
		o.cfg.Automation.Mode = m
	}
	o.mu.Unlock()
	if o.store != nil {
		_ = o.store.SetSetting("automation_mode", m)
		return o.store.InsertAutomationAuditEvent(storage.AutomationAuditEvent{
			EventID:   newID("aud"),
			Actor:     actor,
			EventType: "automation_mode_changed",
			Summary:   fmt.Sprintf("automation mode set to %s by %s", m, actor),
			CreatedAt: o.now().UTC(),
		})
	}
	return nil
}

func (o *Orchestrator) CurrentMode() string {
	if o.store != nil {
		if v, err := o.store.Setting("automation_mode"); err == nil && strings.TrimSpace(v) != "" {
			return normalizeMode(v)
		}
	}
	if o.cfg != nil {
		return normalizeMode(o.cfg.Automation.Mode)
	}
	return ModeShadow
}

// RunCycle observes every registered service endpoint and evaluates incidents/plans safely.
func (o *Orchestrator) RunCycle(ctx context.Context) ([]CycleResult, error) {
	if o.store == nil {
		return nil, errors.New("store is required")
	}
	eps, err := o.store.ListServiceEndpoints()
	if err != nil {
		return nil, err
	}
	var out []CycleResult
	for _, ep := range eps {
		obs, perr := o.prober.Observe(ctx, ep)
		if perr != nil {
			obs = []Observation{{
				SourceID:          "panel-prober",
				ObservedAt:        o.now().UTC(),
				ProbeInfraHealthy: false,
				DNSNote:           perr.Error(),
				EvidenceRef:       "probe-err://" + ep.ServiceID,
			}}
		}
		res, _ := o.EvaluateObservations(ctx, ep, obs, nil)
		out = append(out, res)
	}
	return out, nil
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
	if !det.Detected {
		return res, nil
	}

	inc := det.Incident
	res.Detected = true

	// Build advisory incident brief (strictly non-authorizing; falls back cleanly if AI fails).
	icmpReach := true
	if inc.ICMPOnly {
		icmpReach = false
	}
	adv := o.advisor.SummarizeIncident(ctx, ai.IncidentReportInput{
		IncidentID:         inc.IncidentID,
		ServiceID:          ep.ServiceID,
		Category:           inc.Category,
		Severity:           inc.Severity,
		Summary:            inc.Summary,
		EvidenceRefs:       inc.EvidenceRefs,
		ObservationCount:   det.ObservationsCount,
		IndependentSources: det.IndependentSources,
		ICMPReachable:      &icmpReach,
		AppHealthy:         inc.ICMPOnly,
		DNSConsistent:      inc.Category != CatDNSRecordInconsistency && inc.Category != CatDNSResolutionFailure,
		TLSCertValid:       inc.Category != CatTLSCertFailure,
		AffectedISPs:       det.AffectedISPs,
		PolicyMode:         autoCfg.Mode,
		EvidenceAgeSeconds: int64(maxDurationZero(now.Sub(det.LatestObservedAt)).Seconds()),
	})
	inc.AISummary = adv.Summary
	res.AdvisoryReport = &adv

	if o.store != nil {
		if err := o.store.UpsertServiceIncident(inc); err != nil {
			return res, err
		}
	}
	res.Incident = &inc

	// Build deterministic recovery plan (ALL 11 required fields).
	plan := BuildRecoveryPlan(autoCfg, dnsCfg, ep, inc, now)
	plan.AIReviewNote = adv.Summary
	if o.store != nil {
		if err := o.store.UpsertRecoveryPlan(plan); err != nil {
			return res, err
		}
	}
	res.Plan = &plan

	// Notify n8n asynchronously/safely if enabled; outages never interrupt services.
	if o.n8n != nil && o.cfg != nil && o.cfg.N8N.Enabled && !o.safety.IsN8NPaused() {
		req := orchestration.WorkflowDispatchRequest{
			OperationID:    inc.IncidentID,
			WorkflowName:   orchestration.WorkflowIncidentNotification,
			IdempotencyKey: "notify-" + inc.IncidentID,
			IncidentID:     inc.IncidentID,
			PlanID:         plan.PlanID,
			ServiceID:      ep.ServiceID,
			Payload: map[string]any{
				"category":        inc.Category,
				"severity":        inc.Severity,
				"summary":         inc.Summary,
				"proposed_action": plan.ProposedAction,
				"policy_mode":     autoCfg.Mode,
			},
		}
		if _, derr := o.n8n.DispatchWorkflow(ctx, req); derr != nil {
			_, _ = o.n8n.EnqueueWorkflow(req)
			res.N8NError = derr.Error()
		} else {
			res.N8NDispatched = true
			res.N8NWorkflow = orchestration.WorkflowIncidentNotification
		}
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

	// Optional pre-execution n8n workflow orchestration (failures never block safe local recovery unless strict).
	if o.n8n != nil && o.cfg != nil && o.cfg.N8N.Enabled && !o.safety.IsN8NPaused() {
		req := orchestration.WorkflowDispatchRequest{
			OperationID:    plan.PlanID,
			WorkflowName:   orchestration.WorkflowAuthorizedDNSRecovery,
			IdempotencyKey: "exec-" + plan.PlanID,
			IncidentID:     plan.IncidentID,
			PlanID:         plan.PlanID,
			ServiceID:      plan.ServiceID,
			Payload: map[string]any{
				"authorized":         plan.Status == "approved" && plan.PolicyEligible,
				"proposed_action":    plan.ProposedAction,
				"target_hostname":    plan.TargetHostname,
				"target_destination": plan.TargetDestination,
				"approved_by":        plan.ApprovedBy,
			},
		}
		if _, derr := o.n8n.DispatchWorkflow(ctx, req); derr != nil {
			_, _ = o.n8n.EnqueueWorkflow(req)
		}
	}

	op, execErr := o.dns.ExecuteRecoveryPlan(ctx, plan, actor)

	// Notify n8n verification or failure report workflow based on verified outcome.
	if o.n8n != nil && o.cfg != nil && o.cfg.N8N.Enabled && !o.safety.IsN8NPaused() {
		if execErr == nil && op.Status == storage.AutoStateRecovered {
			req := orchestration.WorkflowDispatchRequest{
				OperationID:    op.OperationID,
				WorkflowName:   orchestration.WorkflowRecoveryVerification,
				IdempotencyKey: "verify-" + op.OperationID,
				IncidentID:     op.IncidentID,
				PlanID:         op.PlanID,
				ServiceID:      op.ServiceID,
				Payload: map[string]any{
					"record_name":        plan.TargetHostname,
					"target_destination": plan.TargetDestination,
					"dns_readback_ok":    op.DNSReadbackOK,
					"service_health_ok":  op.ServiceHealthOK,
				},
			}
			if _, derr := o.n8n.DispatchWorkflow(ctx, req); derr != nil {
				_, _ = o.n8n.EnqueueWorkflow(req)
			}
		} else if op.OperationID != "" {
			req := orchestration.WorkflowDispatchRequest{
				OperationID:    op.OperationID,
				WorkflowName:   orchestration.WorkflowRecoveryFailureReport,
				IdempotencyKey: "failrep-" + op.OperationID,
				IncidentID:     op.IncidentID,
				PlanID:         op.PlanID,
				ServiceID:      op.ServiceID,
				Payload: map[string]any{
					"outcome":           op.Status,
					"error_code":        op.ErrorCode,
					"error_detail":      op.ErrorDetail,
					"rollback_verified": op.RollbackVerified,
				},
			}
			if _, derr := o.n8n.DispatchWorkflow(ctx, req); derr != nil {
				_, _ = o.n8n.EnqueueWorkflow(req)
			}
		}
	}
	return op, execErr
}

// RollbackOperation executes a verified operator-initiated rollback. Always works even when paused.
func (o *Orchestrator) RollbackOperation(ctx context.Context, opID, actor string) (storage.AutomationOperationRecord, error) {
	if o.dns == nil {
		return storage.AutomationOperationRecord{}, errors.New("dnsmanager engine is required")
	}
	op, err := o.dns.RollbackOperation(ctx, opID, actor)
	if err == nil && o.n8n != nil && o.cfg != nil && o.cfg.N8N.Enabled && !o.safety.IsN8NPaused() {
		req := orchestration.WorkflowDispatchRequest{
			OperationID:    op.OperationID,
			WorkflowName:   orchestration.WorkflowRecoveryFailureReport,
			IdempotencyKey: "manualrb-" + op.OperationID,
			IncidentID:     op.IncidentID,
			PlanID:         op.PlanID,
			ServiceID:      op.ServiceID,
			Payload: map[string]any{
				"outcome":           op.Status,
				"rollback_verified": op.RollbackVerified,
				"actor":             actor,
			},
		}
		if _, derr := o.n8n.DispatchWorkflow(ctx, req); derr != nil {
			_, _ = o.n8n.EnqueueWorkflow(req)
		}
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

func (o *Orchestrator) SummarizeIncidentReport(ctx context.Context, incidentID string) (ai.AdvisoryIncidentReport, error) {
	if o.store == nil {
		return ai.AdvisoryIncidentReport{}, errors.New("store is required")
	}
	inc, err := o.store.GetServiceIncident(incidentID)
	if err != nil {
		return ai.AdvisoryIncidentReport{}, err
	}
	return o.advisor.SummarizeIncident(ctx, ai.IncidentReportInput{
		IncidentID:         inc.IncidentID,
		ServiceID:          inc.ServiceID,
		Category:           inc.Category,
		Severity:           inc.Severity,
		Summary:            inc.Summary,
		EvidenceRefs:       inc.EvidenceRefs,
		ObservationCount:   inc.ConfirmationCount,
		AppHealthy:         inc.ICMPOnly,
		DNSConsistent:      inc.Category != CatDNSRecordInconsistency && inc.Category != CatDNSResolutionFailure,
		TLSCertValid:       inc.Category != CatTLSCertFailure,
		PolicyMode:         o.CurrentMode(),
		EvidenceAgeSeconds: int64(maxDurationZero(o.now().UTC().Sub(inc.LastObservedAt)).Seconds()),
	}), nil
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
