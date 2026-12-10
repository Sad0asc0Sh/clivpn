package automation

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"clivpn/internal/ai"
	"clivpn/internal/config"
	"clivpn/internal/learning"
	"clivpn/internal/storage"
)

// AI supervision policy decisions. The AI can never widen these outcomes: the decision is
// derived exclusively from deterministic CLIVPN policy, live operator gates, and the
// endpoint's own authorization state.
const (
	SupervisionDecisionDiagnostic      = "diagnostic_only"
	SupervisionDecisionBlocked         = "blocked"
	SupervisionDecisionOperatorApprove = "requires_operator_approval"
	SupervisionDecisionOptInAuto       = "eligible_for_opt_in_auto_recovery"

	AIReportKindIncidentSupervision = "incident_supervision"
)

// LatestOperationSummary is the operator-facing outcome of the most recent change.
type LatestOperationSummary struct {
	OperationID      string `json:"operation_id,omitempty"`
	Action           string `json:"action,omitempty"`
	Status           string `json:"status,omitempty"`
	DNSReadbackOK    bool   `json:"dns_readback_ok"`
	ServiceHealthOK  bool   `json:"service_health_ok"`
	RollbackVerified bool   `json:"rollback_verified"`
}

// AIActionPolicyDecision is the deterministic verdict on one AI-proposed typed action.
type AIActionPolicyDecision struct {
	Decision                 string   `json:"decision"`
	Allowed                  bool     `json:"allowed"`
	Reasons                  []string `json:"reasons,omitempty"`
	MappedPolicyAction       string   `json:"mapped_policy_action,omitempty"`
	DeterministicAction      string   `json:"deterministic_action,omitempty"`
	DeterministicTarget      string   `json:"deterministic_target,omitempty"`
	DeterministicEligible    bool     `json:"deterministic_eligible"`
	RequiresOperatorApproval bool     `json:"requires_operator_approval"`
	AIAutoRecoveryOptIn      bool     `json:"ai_auto_recovery_opt_in"`
	AutoExecutionEligible    bool     `json:"auto_execution_eligible"`
}

// SupervisionReport is the complete Phase 7 advisory review for one incident plus the
// deterministic policy verdict and the latest verified/rollback outcome.
type SupervisionReport struct {
	IncidentID       string                       `json:"incident_id"`
	ServiceID        string                       `json:"service_id"`
	IncidentCategory string                       `json:"incident_category"`
	IncidentSeverity string                       `json:"incident_severity"`
	IncidentStatus   string                       `json:"incident_status"`
	GeneratedAt      time.Time                    `json:"generated_at"`
	AI               ai.StructuredDiagnosisResult `json:"ai"`
	Policy           AIActionPolicyDecision       `json:"policy"`
	LatestOperation  *LatestOperationSummary      `json:"latest_operation,omitempty"`
	Offline          bool                         `json:"offline"`
}

// SuperviseIncident runs one explicit, budgeted structured supervision of an incident. It
// gathers sanitized context, asks the advisory provider, validates the response against
// the resource/evidence catalogs, evaluates the deterministic policy boundary, persists
// the report, and returns it. AI unavailability degrades cleanly to a deterministic report.
func (o *Orchestrator) SuperviseIncident(ctx context.Context, incidentID string) (SupervisionReport, error) {
	if o.store == nil {
		return SupervisionReport{}, errors.New("store is required")
	}
	inc, err := o.store.GetServiceIncident(incidentID)
	if err != nil {
		return SupervisionReport{}, err
	}
	ep, _ := o.store.GetServiceEndpoint(inc.ServiceID)
	if ep.ServiceID == "" {
		ep.ServiceID = inc.ServiceID
	}
	now := o.now().UTC()

	// Copy the configuration while holding the orchestrator lock: SetMode and the mode
	// reconciler mutate o.cfg under the same lock, so reading fields from the shared
	// pointer afterwards would race with a concurrent mode change.
	o.mu.Lock()
	var cfg *config.Config
	if o.cfg != nil {
		c := *o.cfg
		cfg = &c
	}
	o.mu.Unlock()
	objective := ""
	if cfg != nil {
		objective = cfg.Objective()
	}
	// Refresh the persistent decision projection before reading it. Sync is idempotent and
	// only writes the local decision_memory table; it never touches infrastructure.
	_, _ = learning.SyncDecisionMemory(o.store, objective, now)
	in := BuildAIInputWithPolicyAt(o.store, cfg, time.Hour, objective, now)

	diagID := supervisionDiagnosisID(inc, ep)
	if in.Supervision == nil {
		in.Supervision = &ai.SupervisionContext{SchemaVersion: ai.SupervisionInputSchemaVersion}
	}
	known := make(map[string]bool, len(in.Supervision.Resources))
	for _, r := range in.Supervision.Resources {
		known[r.ID] = true
	}
	// The incident's own identities must always be citable, even when discovery has not
	// populated a twin or an edge for them yet.
	ensureResource := func(id, kind, state string) {
		if id == "" || known[id] {
			return
		}
		known[id] = true
		in.Supervision.Resources = append(in.Supervision.Resources, ai.ResourceRef{
			ID: id, Kind: kind, State: state, EvidenceFresh: true,
		})
	}
	ensureResource(ai.IncidentResourceID(inc.IncidentID), ai.ResourceKindIncident, ai.ResourceStateDegraded)
	ensureResource(ai.EndpointResourceID(ep.ServiceID), ai.ResourceKindEndpoint, ai.ResourceStateDegraded)
	if ep.NodeID != "" && ep.InboundID > 0 {
		ensureResource(ai.InboundResourceID(ep.NodeID, ep.InboundID), ai.ResourceKindInbound, ai.ResourceStateUnknown)
	}
	if ep.DNSZone != "" && ep.RecordName != "" {
		ensureResource(ai.DNSRecordResourceID(ep.DNSZone, ep.RecordName), ai.ResourceKindDNSRecord, ai.ResourceStateUnknown)
	}

	var requestResources []string
	for _, id := range []string{
		ai.EndpointResourceID(ep.ServiceID),
		ai.IncidentResourceID(inc.IncidentID),
		ai.InboundResourceID(ep.NodeID, ep.InboundID),
		ai.DNSRecordResourceID(ep.DNSZone, ep.RecordName),
	} {
		if known[id] {
			requestResources = append(requestResources, id)
		}
	}
	var requestEvidence []string
	for _, e := range in.Supervision.Evidence {
		if e.Fresh {
			requestEvidence = append(requestEvidence, e.ID)
			if len(requestEvidence) >= 12 {
				break
			}
		}
	}
	lang := "fa"
	if cfg != nil && strings.TrimSpace(cfg.AI.Language) != "" {
		lang = cfg.AI.Language
	}
	in.Supervision.Request = &ai.DiagnosisRequest{
		DiagnosisID:      diagID,
		IncidentCategory: inc.Category,
		ResourceIDs:      requestResources,
		EvidenceIDs:      requestEvidence,
		OperatorLanguage: lang,
	}

	facts := buildDiagnosisFacts(o.store, in, inc, ep)
	vctx := ai.BuildDiagnosisValidationContext(in, facts, now)
	res := o.advisor.Supervise(ctx, in, vctx, ai.RequestKindIncidentReport)

	autoCfg := config.AutomationConfig{}
	dnsCfg := config.DNSManagerConfig{}
	if cfg != nil {
		autoCfg = cfg.Automation
		dnsCfg = cfg.DNSManager
	}
	autoCfg.Mode = o.CurrentMode()
	gate, _ := o.Status()
	protected, protectionReason := o.inboundProtectionFor(ep)
	decision := EvaluateAIActionPolicy(autoCfg, dnsCfg, ep, inc, res.Diagnosis, now, gate, protected, protectionReason, o.safety.IsEmergencyStopped())

	rep := SupervisionReport{
		IncidentID:       inc.IncidentID,
		ServiceID:        inc.ServiceID,
		IncidentCategory: inc.Category,
		IncidentSeverity: inc.Severity,
		IncidentStatus:   inc.Status,
		GeneratedAt:      now,
		AI:               res,
		Policy:           decision,
		Offline:          res.Source != "ai",
	}
	if ops, oerr := o.store.ListAutomationOperations(inc.ServiceID, 1); oerr == nil && len(ops) > 0 {
		op := ops[0]
		rep.LatestOperation = &LatestOperationSummary{
			OperationID:      op.OperationID,
			Action:           op.Action,
			Status:           op.Status,
			DNSReadbackOK:    op.DNSReadbackOK,
			ServiceHealthOK:  op.ServiceHealthOK,
			RollbackVerified: op.RollbackVerified,
		}
	}

	raw, _ := jsonMarshalSupervision(rep)
	_ = o.store.InsertAIReport(storage.AIReportRecord{
		Timestamp:          now,
		Kind:               AIReportKindIncidentSupervision,
		Source:             res.Source,
		FallbackReason:     res.FallbackReason,
		SummaryFA:          res.Diagnosis.ExplanationFA,
		ReportJSON:         raw,
		EvidenceConfidence: res.Diagnosis.Confidence,
		IncidentID:         inc.IncidentID,
	})
	o.audit(storage.AutomationAuditEvent{
		IncidentID: inc.IncidentID,
		ServiceID:  inc.ServiceID,
		Actor:      "ai-supervisor",
		EventType:  "ai_structured_supervision",
		Summary:    fmt.Sprintf("diagnosis=%s source=%s policy=%s auto_eligible=%v", diagID, res.Source, decision.Decision, decision.AutoExecutionEligible),
	})
	return rep, nil
}

func supervisionDiagnosisID(inc storage.ServiceIncidentRecord, ep storage.ServiceEndpointRecord) string {
	// Stable per episode stage: the same incident at the same severity and
	// configuration revision is the same diagnosis request. Raw timestamps are
	// deliberately excluded so routine cycles dedupe instead of re-spending the
	// AI budget; an escalation changes the identity.
	basis := strings.Join([]string{inc.IncidentID, inc.Category, inc.Severity, ep.ConfigRevision}, "|")
	sum := sha256.Sum256([]byte(basis))
	return "diag-" + hex.EncodeToString(sum[:8])
}

func jsonMarshalSupervision(rep SupervisionReport) (string, error) {
	raw, err := json.Marshal(rep)
	if err != nil {
		return "", err
	}
	return string(raw), nil
}

// buildDiagnosisFacts derives independent, non-circular observations for contradiction
// checks from the stored incident, the sanitized input catalogs, and recent outcomes.
func buildDiagnosisFacts(store *storage.Store, in ai.Input, inc storage.ServiceIncidentRecord, ep storage.ServiceEndpointRecord) ai.DiagnosisFacts {
	facts := ai.DiagnosisFacts{ICMPOnly: inc.ICMPOnly}
	cat, _ := ai.CanonicalDiagnosisCategory(inc.Category)

	ptr := func(v bool) *bool { return &v }
	switch cat {
	case ai.CategoryDNSSyncFailure, ai.CategoryDNSInconsistency:
		facts.DNSHealthy = ptr(false)
	case ai.CategoryCertificateProblem:
		facts.TLSHealthy = ptr(false)
	case ai.CategoryNodeOutage:
		facts.NodeOnline = ptr(false)
	case ai.CategoryMeasurementFailure:
		facts.MeasurementInfraFailed = true
	case ai.CategoryWidespreadIncident:
		facts.WidespreadDegradation = true
	case ai.CategoryResourceExhaustion, ai.CategoryCapacitySaturation:
		facts.ResourcePressureObserved = in.ResourcePressure != nil && in.ResourcePressure.OverloadedNodes > 0
	}
	if inc.ICMPOnly {
		facts.AppHealthy = ptr(true)
	}
	if facts.DNSHealthy == nil && in.Inventory != nil {
		for _, ss := range in.Inventory.SyncStatuses {
			if strings.EqualFold(ss.TargetType, "dns") && strings.EqualFold(ss.Status, "ok") {
				facts.DNSHealthy = ptr(true)
				break
			}
		}
	}
	if facts.TLSHealthy == nil {
		for _, iq := range in.InboundQualities {
			if iq.NodeID != ep.NodeID || iq.InboundID != ep.InboundID {
				continue
			}
			if iq.TLSCertValid && iq.TLSHealthState != "" && !strings.EqualFold(iq.TLSHealthState, "missing") {
				facts.TLSHealthy = ptr(true)
			}
			break
		}
	}
	if facts.NodeOnline == nil && ep.NodeID != "" && in.Inventory != nil {
		for _, ib := range in.Inventory.Inbounds {
			if ib.NodeID != ep.NodeID || ib.InboundID != ep.InboundID {
				continue
			}
			if !ib.Stale && ib.PresentUpstream {
				facts.NodeOnline = ptr(true)
			}
			break
		}
	}
	facts.PerformanceEvidencePresent = len(in.BenchmarkEvidence) > 0 || len(in.Routes) > 0
	if in.EvidenceFreshness != nil {
		facts.EvidenceConfidence = in.EvidenceFreshness.Confidence
	}
	if store != nil {
		if ops, err := store.ListAutomationOperations(ep.ServiceID, 5); err == nil {
			for _, op := range ops {
				if rollbackRequiredStatus(op.Status) || (op.Status == storage.AutoStateRolledBack && !op.RollbackVerified) {
					facts.RollbackCandidate = true
					break
				}
			}
		}
	}
	return facts
}

func mapAIActionToPolicyAction(action string) string {
	switch action {
	case ai.ProposedActionDNSFailover:
		return ActionFailoverDNS
	case ai.ProposedActionDNSRestore:
		return ActionRestoreDNS
	case ai.ProposedActionAlternateHostname:
		return ActionFailoverApprovedAltHost
	default:
		return ""
	}
}

// EvaluateAIActionPolicy is the execution boundary between AI advice and CLIVPN's
// deterministic policy engine. It never executes anything. A remediation proposal is only
// allowed to remain on the table when the deterministic engine independently reaches an
// eligible plan for the same typed action; all other proposals are blocked or explicitly
// routed to operator approval.
func EvaluateAIActionPolicy(
	cfg config.AutomationConfig,
	dnsCfg config.DNSManagerConfig,
	ep storage.ServiceEndpointRecord,
	inc storage.ServiceIncidentRecord,
	diagnosis ai.StructuredDiagnosis,
	now time.Time,
	gate SafetyState,
	protected bool,
	protectionReason string,
	emergencyStop bool,
) AIActionPolicyDecision {
	dec := AIActionPolicyDecision{
		Decision:                 SupervisionDecisionDiagnostic,
		Allowed:                  true,
		AIAutoRecoveryOptIn:      cfg.AIAutoRecoveryOptIn,
		RequiresOperatorApproval: true,
	}
	action, ok := ai.CanonicalProposedAction(diagnosis.ProposedActionType)
	if !ok {
		dec.Decision = SupervisionDecisionBlocked
		dec.Allowed = false
		dec.Reasons = append(dec.Reasons, "unknown_or_untyped_action")
		return dec
	}
	if !ai.IsRemediationAction(action) {
		dec.MappedPolicyAction = ActionDiagnosticOnly
		dec.RequiresOperatorApproval = false
		dec.Reasons = append(dec.Reasons, "typed action is non-mutating diagnostics only")
		return dec
	}
	dec.MappedPolicyAction = mapAIActionToPolicyAction(action)
	if dec.MappedPolicyAction == "" {
		dec.MappedPolicyAction = action
	}

	// Defense in depth: even if a malformed diagnosis bypassed validation, these causes
	// never authorize an infrastructure mutation from AI advice.
	if cat, ok := ai.CanonicalDiagnosisCategory(diagnosis.IncidentCategory); ok {
		switch cat {
		case ai.CategoryPerformanceRegression, ai.CategoryMeasurementFailure,
			ai.CategoryWidespreadIncident, ai.CategoryInsufficientEvidence, ai.CategoryUnknownRootCause:
			dec.Decision = SupervisionDecisionBlocked
			dec.Allowed = false
			dec.Reasons = append(dec.Reasons, "category "+cat+" never authorizes an infrastructure mutation from AI advice")
		}
	}

	// Live operator gates always dominate AI advice.
	if emergencyStop || gate.EmergencyStop {
		dec.Decision = SupervisionDecisionBlocked
		dec.Allowed = false
		dec.Reasons = append(dec.Reasons, "emergency stop is engaged")
	}
	if gate.GlobalPaused {
		dec.Decision = SupervisionDecisionBlocked
		dec.Allowed = false
		dec.Reasons = append(dec.Reasons, "automation is paused by the operator")
	}
	if protected {
		dec.Decision = SupervisionDecisionBlocked
		dec.Allowed = false
		msg := "target inbound is under manual operator protection"
		if strings.TrimSpace(protectionReason) != "" {
			msg += " (" + protectionReason + ")"
		}
		dec.Reasons = append(dec.Reasons, msg)
	}
	if ep.Frozen {
		dec.Decision = SupervisionDecisionBlocked
		dec.Allowed = false
		dec.Reasons = append(dec.Reasons, "target service is frozen")
	}

	if ai.IsDNSAction(action) {
		if gate.DNSPaused {
			dec.Decision = SupervisionDecisionBlocked
			dec.Allowed = false
			dec.Reasons = append(dec.Reasons, "DNS automation is paused by the operator")
		}
		plan := BuildRecoveryPlanWithProtection(cfg, dnsCfg, ep, inc, now, protected, protectionReason)
		dec.DeterministicAction = plan.ProposedAction
		dec.DeterministicTarget = firstNonEmpty(plan.TargetHostname, plan.TargetDestination)
		dec.DeterministicEligible = plan.PolicyEligible
		if !plan.PolicyEligible {
			dec.Decision = SupervisionDecisionBlocked
			dec.Allowed = false
			dec.Reasons = append(dec.Reasons, "deterministic policy rejected the plan: "+firstNonEmpty(plan.RejectionReason, "not eligible"))
		} else if plan.ProposedAction != dec.MappedPolicyAction {
			dec.Decision = SupervisionDecisionBlocked
			dec.Allowed = false
			dec.Reasons = append(dec.Reasons, fmt.Sprintf("AI action %s does not match deterministic plan action %s", dec.MappedPolicyAction, plan.ProposedAction))
		} else if dec.Allowed {
			dec.RequiresOperatorApproval = plan.Status != "approved"
			dec.Reasons = append(dec.Reasons, "deterministic plan is eligible for "+plan.ProposedAction)
			if cfg.Mode == ModeControlledAuto && cfg.AIAutoRecoveryOptIn && plan.Status == "approved" && plan.RiskLevel == "low" &&
				!emergencyStop && !gate.EmergencyStop && !gate.GlobalPaused && !gate.DNSPaused && !protected && !ep.Frozen {
				dec.Decision = SupervisionDecisionOptInAuto
				dec.RequiresOperatorApproval = false
				dec.AutoExecutionEligible = true
				dec.Reasons = append(dec.Reasons, "operator opted in and all deterministic gates passed; execution still runs only through ExecutePlan")
			} else {
				dec.Decision = SupervisionDecisionOperatorApprove
				dec.Reasons = append(dec.Reasons, "explicit operator approval is required before production recovery")
			}
		}
	} else if dec.Allowed {
		// Panel/subscription/rollback/capacity intents have no autonomous path here. They can
		// only be considered through the remediation preflight and explicit operator approval.
		dec.Decision = SupervisionDecisionOperatorApprove
		dec.RequiresOperatorApproval = true
		dec.Reasons = append(dec.Reasons, "typed change requires remediation preflight, revision CAS, and explicit operator authorization")
	}
	if !dec.Allowed {
		dec.RequiresOperatorApproval = false
		dec.AutoExecutionEligible = false
	}
	return dec
}

// RenderSupervisionFA renders the Persian diagnostic report delivered to Telegram/CLI.
func RenderSupervisionFA(rep SupervisionReport) string {
	var b strings.Builder
	b.WriteString("🤖 گزارش تشخیصی هوش مصنوعی (فقط مشورتی)\n")
	fmt.Fprintf(&b, "• حادثه: %s | سرویس: %s\n", rep.IncidentID, rep.ServiceID)
	fmt.Fprintf(&b, "• دسته حادثه: %s (%s/%s)\n", rep.IncidentCategory, rep.IncidentSeverity, rep.IncidentStatus)
	if rep.Offline {
		reason := rep.AI.FallbackReason
		if reason == "" {
			reason = "provider_unavailable"
		}
		fmt.Fprintf(&b, "• وضعیت دسترسی AI: کاهش‌یافته (منبع: %s، دلیل: %s)\n", rep.AI.Source, reason)
	} else {
		b.WriteString("• وضعیت دسترسی AI: فعال (منبع: ai)\n")
	}
	d := rep.AI.Diagnosis
	fmt.Fprintf(&b, "\n۱) چه اتفاقی افتاده: دسته %s با اطمینان مشورتی %s تشخیص داده شد.\n", d.IncidentCategory, d.Confidence)
	if len(d.AffectedResourceIDs) > 0 {
		fmt.Fprintf(&b, "۲) منابع تحت تأثیر: %s\n", strings.Join(d.AffectedResourceIDs, "، "))
	} else {
		b.WriteString("۲) منابع تحت تأثیر: مشخص نشده\n")
	}
	if len(d.EvidenceReferences) > 0 {
		fmt.Fprintf(&b, "۳) شواهد موجود: %s\n", strings.Join(d.EvidenceReferences, "، "))
	} else {
		b.WriteString("۳) شواهد موجود: شاهد تازه‌ای در دسترس نیست\n")
	}
	if len(d.MissingEvidence) > 0 {
		fmt.Fprintf(&b, "۴) آنچه هنوز ناشناخته است: %s\n", strings.Join(d.MissingEvidence, "، "))
	} else {
		b.WriteString("۴) آنچه هنوز ناشناخته است: شواهد ناقص ثبت نشده است\n")
	}
	fmt.Fprintf(&b, "۵) اقدام پیشنهادی: %s (ریسک %s)\n", d.ProposedActionType, d.RiskClassification)
	fmt.Fprintf(&b, "   سود مورد انتظار: %s\n   تأثیر بالقوه: %s\n", d.ExpectedBenefit, d.PotentialImpact)
	fmt.Fprintf(&b, "۶) ارزیابی سیاست قطعی: %s (مجاز=%v، تایید اپراتور=%v، واجد اجرای خودکار=%v)\n",
		rep.Policy.Decision, rep.Policy.Allowed, rep.Policy.RequiresOperatorApproval, rep.Policy.AutoExecutionEligible)
	if rep.Policy.MappedPolicyAction != "" {
		fmt.Fprintf(&b, "   اقدام سیاست: %s | برنامه قطعی: %s\n", rep.Policy.MappedPolicyAction, rep.Policy.DeterministicAction)
	}
	if len(rep.Policy.Reasons) > 0 {
		fmt.Fprintf(&b, "   دلیل امن یا مسدود بودن: %s\n", strings.Join(rep.Policy.Reasons, "؛ "))
	}
	if rep.LatestOperation != nil {
		op := rep.LatestOperation
		fmt.Fprintf(&b, "۷) آخرین نتیجه تغییر/بازگشت: %s (%s) وضعیت=%s خواندن مجدد DNS=%v سلامت سرویس=%v بازگشت تاییدشده=%v\n",
			op.OperationID, op.Action, op.Status, op.DNSReadbackOK, op.ServiceHealthOK, op.RollbackVerified)
	} else {
		b.WriteString("۷) آخرین نتیجه تغییر/بازگشت: عملیاتی ثبت نشده است\n")
	}
	fmt.Fprintf(&b, "\nتوضیح: %s\n", d.ExplanationFA)
	if len(rep.AI.Rejections) > 0 {
		fmt.Fprintf(&b, "⚠️ خروجی AI رد شد: %s\n", strings.Join(rep.AI.Rejections, "، "))
	}
	b.WriteString("⚠️ اطمینان هوش مصنوعی مشورتی است و جای راستی‌آزمایی مستقل را نمی‌گیرد؛ مجوز تغییر خودکار: خیر.")
	return strings.TrimSpace(b.String())
}
