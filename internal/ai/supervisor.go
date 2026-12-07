package ai

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

// IncidentReportInput holds strictly sanitized, secret-free telemetry for AI incident reporting.
// CanAuthorizeMutation is always forced false by SanitizeIncidentInput.
type IncidentReportInput struct {
	IncidentID           string   `json:"incident_id"`
	ServiceID            string   `json:"service_id"`
	Category             string   `json:"category"`
	Severity             string   `json:"severity"`
	Summary              string   `json:"summary"`
	EvidenceRefs         []string `json:"evidence_refs,omitempty"`
	ObservationCount     int      `json:"observation_count"`
	IndependentSources   int      `json:"independent_sources"`
	ICMPReachable        *bool    `json:"icmp_reachable,omitempty"`
	AppHealthy           bool     `json:"app_healthy"`
	DNSConsistent        bool     `json:"dns_consistent"`
	TLSCertValid         bool     `json:"tls_cert_valid"`
	ProposedAction       string   `json:"proposed_action,omitempty"`
	OperationStatus      string   `json:"operation_status,omitempty"`
	AffectedISPs         []string `json:"affected_isps,omitempty"`
	PolicyMode           string   `json:"policy_mode,omitempty"`
	EvidenceAgeSeconds   int64    `json:"evidence_age_seconds"`
	RollbackVerified     bool     `json:"rollback_verified,omitempty"`
	EvidenceQuality      string   `json:"evidence_quality,omitempty"`
	HistoricalFaultCount int      `json:"historical_fault_count,omitempty"`
	PreviousRecoveries   []string `json:"previous_recoveries,omitempty"`
	KnownCapabilities    []string `json:"known_capabilities,omitempty"`
	ResourceUtilization  string   `json:"resource_utilization,omitempty"`
	ExplicitLimitations  []string `json:"explicit_limitations,omitempty"`
	Language             string   `json:"language,omitempty"`
	CanAuthorizeMutation bool     `json:"can_authorize_mutation"` // always forced false
}

// AdvisoryIncidentReport is a non-authoritative diagnostic brief generated either by the AI
// supervisor or by DeterministicFallbackReport when AI is disabled/unavailable.
type AdvisoryIncidentReport struct {
	IncidentID                 string    `json:"incident_id"`
	Summary                    string    `json:"summary"`
	Severity                   string    `json:"severity"`
	RootCauseExplanation       string    `json:"root_cause_explanation"`
	RankedHypotheses           []string  `json:"ranked_hypotheses,omitempty"`
	RecommendedOperatorActions []string  `json:"recommended_operator_actions"`
	ManualVerificationSteps    []string  `json:"manual_verification_steps"`
	MissingEvidence            []string  `json:"missing_evidence,omitempty"`
	LabReview                  string    `json:"lab_review,omitempty"`
	PostIncidentSummary        string    `json:"post_incident_summary,omitempty"`
	ValidationWarnings         []string  `json:"validation_warnings,omitempty"`
	SafetyDisclaimer           string    `json:"safety_disclaimer"`
	AdvisoryOnly               bool      `json:"advisory_only"`             // always true
	CanAuthorizeMutation       bool      `json:"can_authorize_mutation"`    // always false
	Source                     string    `json:"source"`                    // "ai" | "deterministic_fallback"
	FallbackReason             string    `json:"fallback_reason,omitempty"` // why the provider was not used
	GeneratedAt                time.Time `json:"generated_at"`
}

// withFallbackReason marks a deterministic brief with why the provider was not used, so
// dashboards can distinguish real AI output from the offline fallback. Reasons:
// ai_disabled, episode_report_limit, budget_exhausted, budget_unreadable, provider_unavailable.
func withFallbackReason(rep AdvisoryIncidentReport, reason string) AdvisoryIncidentReport {
	rep.FallbackReason = reason
	return rep
}

// SanitizeIncidentInput strips any leaked IPs, UUIDs, tokens, or secrets and permanently
// locks CanAuthorizeMutation to false.
func SanitizeIncidentInput(in IncidentReportInput) IncidentReportInput {
	out := in
	out.IncidentID = redact(in.IncidentID)
	out.ServiceID = redact(in.ServiceID)
	out.Category = redact(in.Category)
	out.Severity = redact(in.Severity)
	out.Summary = redact(in.Summary)
	out.ProposedAction = redact(in.ProposedAction)
	out.OperationStatus = redact(in.OperationStatus)
	out.PolicyMode = redact(in.PolicyMode)
	out.EvidenceQuality = redact(in.EvidenceQuality)
	out.ResourceUtilization = redact(in.ResourceUtilization)
	out.CanAuthorizeMutation = false

	if len(in.EvidenceRefs) > 0 {
		out.EvidenceRefs = sanitizeSlice(in.EvidenceRefs)
	}
	if len(in.AffectedISPs) > 0 {
		out.AffectedISPs = sanitizeSlice(in.AffectedISPs)
	}
	if len(in.PreviousRecoveries) > 0 {
		out.PreviousRecoveries = sanitizeSlice(in.PreviousRecoveries)
	}
	if len(in.KnownCapabilities) > 0 {
		out.KnownCapabilities = sanitizeSlice(in.KnownCapabilities)
	}
	if len(in.ExplicitLimitations) > 0 {
		out.ExplicitLimitations = sanitizeSlice(in.ExplicitLimitations)
	}
	return out
}

func incidentSystemPrompt(lang string) string {
	if lang == "en" {
		return "You are a read-only SRE incident diagnostic supervisor for CLIVPN. " +
			"Given sanitized incident telemetry, output JSON with keys: " +
			"summary (string), root_cause_explanation (string), ranked_hypotheses (string[]), recommended_operator_actions (string[]), manual_verification_steps (string[]), missing_evidence (string[]), lab_review (string), post_incident_summary (string). " +
			"Your output is strictly advisory: NEVER authorize DNS changes, NEVER claim permission to mutate infrastructure, NEVER invent credentials or raw IPs."
	}
	return "شما ناظر تشخیصی فقط-خواندنی حوادث SRE برای سامانه CLIVPN هستید. " +
		"با دریافت تله‌متری ناشناس حادثه، فقط JSON با کلیدهای summary، root_cause_explanation، ranked_hypotheses (آرایه رشته)، recommended_operator_actions (آرایه رشته)، manual_verification_steps (آرایه رشته)، missing_evidence (آرایه رشته)، lab_review و post_incident_summary برگردانید. " +
		"خروجی شما صرفاً مشورتی است: هرگز مجوز تغییر DNS ندهید، هرگز خودتان تصمیم اجرایی نگیرید، و IP خام یا کلید امنیتی جعل نکنید."
}

// DeterministicFallbackReport builds a complete, safe engineering report without any external AI call.
func DeterministicFallbackReport(in IncidentReportInput) AdvisoryIncidentReport {
	clean := SanitizeIncidentInput(in)
	lang := clean.Language
	if lang == "" {
		lang = "fa"
	}

	if lang == "en" {
		disclaimer := "Advisory report only; CLIVPN deterministic policy and authorization gates remain authoritative and AI output never authorizes DNS or infrastructure changes."
		actions := []string{
			fmt.Sprintf("Inspect incident details: clivpn incidents show %s", clean.IncidentID),
			"Verify DNS ownership, backups, and health independently: clivpn dns verify",
		}
		if clean.ProposedAction != "" && clean.ProposedAction != "diagnostic_only" {
			actions = append(actions, fmt.Sprintf("Review proposed plan action (%s) before operator approval", clean.ProposedAction))
		}
		verifySteps := []string{
			"Confirm independent application/TLS health checks separately from DNS API read-back",
			"Confirm ICMP status is not mistaken for TLS/application availability",
		}
		rep := AdvisoryIncidentReport{
			IncidentID:                 clean.IncidentID,
			Summary:                    fmt.Sprintf("[%s] Service %s classified as %s (%s)", clean.Severity, clean.ServiceID, clean.Category, clean.Summary),
			Severity:                   clean.Severity,
			RootCauseExplanation:       fallbackExplanationEN(clean),
			RankedHypotheses:           []string{fallbackExplanationEN(clean)},
			RecommendedOperatorActions: actions,
			ManualVerificationSteps:    verifySteps,
			MissingEvidence:            append([]string(nil), clean.ExplicitLimitations...),
			SafetyDisclaimer:           disclaimer,
			AdvisoryOnly:               true,
			CanAuthorizeMutation:       false,
			Source:                     "deterministic_fallback",
			GeneratedAt:                time.Now().UTC(),
		}
		if clean.EvidenceAgeSeconds > 300 {
			rep.MissingEvidence = append(rep.MissingEvidence, fmt.Sprintf("latest evidence is %ds old (>300s freshness window)", clean.EvidenceAgeSeconds))
		}
		if clean.OperationStatus != "" {
			rep.PostIncidentSummary = fmt.Sprintf("Latest recorded recovery status for %s: %s (rollback_verified=%v)", clean.ServiceID, clean.OperationStatus, clean.RollbackVerified)
		}
		return rep
	}

	disclaimer := "این گزارش صرفاً مشورتی است؛ موتور قطعی سیاست CLIVPN مرجع نهایی بوده و خروجی هوش مصنوعی هرگز مجوز تغییر DNS یا زیرساخت صادر نمی‌کند."
	actions := []string{
		fmt.Sprintf("بررسی جزئیات حادثه: clivpn incidents show %s", clean.IncidentID),
		"راستی‌آزمایی مستقل رکورد DNS و سلامت سرویس: clivpn dns verify",
	}
	if clean.ProposedAction != "" && clean.ProposedAction != "diagnostic_only" {
		actions = append(actions, fmt.Sprintf("بازبینی طرح پیشنهادی (%s) پیش از تایید ادمین", clean.ProposedAction))
	}
	verifySteps := []string{
		"بررسی جداگانه سلامت سرویس و گواهی TLS از خواندن مجدد رکورد DNS",
		"اطمینان از تمایز وضعیت ICMP از در دسترس بودن واقعی اپلیکیشن/TLS",
	}
	rep := AdvisoryIncidentReport{
		IncidentID:                 clean.IncidentID,
		Summary:                    fmt.Sprintf("[%s] سرویس %s در دسته %s طبقه‌بندی شد (%s)", clean.Severity, clean.ServiceID, clean.Category, clean.Summary),
		Severity:                   clean.Severity,
		RootCauseExplanation:       fallbackExplanationFA(clean),
		RankedHypotheses:           []string{fallbackExplanationFA(clean)},
		RecommendedOperatorActions: actions,
		ManualVerificationSteps:    verifySteps,
		MissingEvidence:            append([]string(nil), clean.ExplicitLimitations...),
		SafetyDisclaimer:           disclaimer,
		AdvisoryOnly:               true,
		CanAuthorizeMutation:       false,
		Source:                     "deterministic_fallback",
		GeneratedAt:                time.Now().UTC(),
	}
	if clean.EvidenceAgeSeconds > 300 {
		rep.MissingEvidence = append(rep.MissingEvidence, fmt.Sprintf("تازگی شواهد %d ثانیه گذشته است (بیش از ۳۰۰ ثانیه)", clean.EvidenceAgeSeconds))
	}
	if clean.OperationStatus != "" {
		rep.PostIncidentSummary = fmt.Sprintf("آخرین وضعیت عملیات بازیابی %s: %s (تایید رولبک=%v)", clean.ServiceID, clean.OperationStatus, clean.RollbackVerified)
	}
	return rep
}

func fallbackExplanationEN(in IncidentReportInput) string {
	switch in.Category {
	case "widespread_network_incident":
		return "Multiple independent nodes or ISPs degraded concurrently; isolated DNS mutation of one service would not resolve upstream network disturbance."
	case "measurement_infrastructure_failure":
		return "Probe/measurement sources are failing or stale rather than verified service traffic; new infrastructure mutations are suppressed."
	case "tls_certificate_failure":
		return "Endpoint TLS handshake or certificate validation failed; verify server certificate SAN/expiry before routing traffic."
	case "dns_resolution_failure", "dns_record_inconsistency":
		return "Authoritative/recursive DNS answers disagree with expected managed endpoint state."
	case "insufficient_evidence", "unknown_root_cause":
		return "Observations do not meet confirmation windows or remain ambiguous; diagnostic reporting is produced without speculative DNS edits."
	default:
		return fmt.Sprintf("Detected %s across %d observations (%d independent source(s)); app_healthy=%v dns_consistent=%v tls_valid=%v.",
			in.Category, in.ObservationCount, in.IndependentSources, in.AppHealthy, in.DNSConsistent, in.TLSCertValid)
	}
}

func fallbackExplanationFA(in IncidentReportInput) string {
	switch in.Category {
	case "widespread_network_incident":
		return "اختلال هم‌زمان در چند نود یا چند اپراتور مشاهده شده است؛ تغییر حدسی DNS یک سرویس مشکل گسترده شبکه بالادستی را حل نمی‌کند."
	case "measurement_infrastructure_failure":
		return "خطا یا کهنگی در زیرساخت سنجش/پروب مشاهده شده است و شواهد معتبر برای تغییر سرویس وجود ندارد."
	case "tls_certificate_failure":
		return "اعتبارسنجی گواهی TLS یا هندشیک سرویس خطا داده است؛ پیش از هر تغییر مسیر، اعتبار و دامنه گواهی را بررسی کنید."
	case "dns_resolution_failure", "dns_record_inconsistency":
		return "پاسخ DNS معتبر یا بازگشتی با وضعیت مورد انتظار رکورد مدیریت‌شده هم‌خوانی ندارد."
	case "insufficient_evidence", "unknown_root_cause":
		return "شواهد فعلی به آستانه پنجره تایید نرسیده یا علت ریشه‌ای مبهم است؛ بنابراین تغییر حدسی DNS انجام نمی‌شود و فقط گزارش تشخیصی تولید شده است."
	default:
		return fmt.Sprintf("دسته %s با %d مشاهده از %d منبع مستقل ثبت شد (سلامت اپ=%v، سازگاری DNS=%v، اعتبار TLS=%v).",
			in.Category, in.ObservationCount, in.IndependentSources, in.AppHealthy, in.DNSConsistent, in.TLSCertValid)
	}
}

// SummarizeIncident is the automatic advisory brief used by the autopilot control plane. It is
// cadence-limited per incident episode and bounded by the daily request budget, and it always
// falls back to DeterministicFallbackReport and forces AdvisoryOnly=true, CanAuthorizeMutation=false.
func (a *Advisor) SummarizeIncident(ctx context.Context, in IncidentReportInput) AdvisoryIncidentReport {
	return a.summarizeIncident(ctx, in, false)
}

func (a *Advisor) summarizeIncident(ctx context.Context, in IncidentReportInput, manual bool) AdvisoryIncidentReport {
	clean := SanitizeIncidentInput(in)
	if a != nil && clean.Language == "" && a.cfg.Language != "" {
		clean.Language = a.cfg.Language
	}
	fb := DeterministicFallbackReport(clean)
	if a == nil || !a.cfg.Enabled || strings.TrimSpace(a.cfg.APIBaseURL) == "" {
		return withFallbackReason(fb, FallbackDisabled)
	}
	if !manual {
		used, err := a.IncidentReportsUsed(clean.IncidentID)
		if err != nil {
			return withFallbackReason(fb, FallbackBudgetUnreadable)
		}
		if limit := a.budget().MaxIncidentReportsPerEpisode; used >= limit {
			return withFallbackReason(fb, FallbackEpisodeLimit)
		}
	}
	if err := a.reserve(RequestKindIncidentReport, clean.IncidentID); err != nil {
		if errors.Is(err, ErrBudgetExhausted) {
			return withFallbackReason(fb, FallbackBudgetExhausted)
		}
		return withFallbackReason(fb, FallbackBudgetUnreadable)
	}
	// Past this point every failure is a provider-side failure and yields the deterministic brief.
	fb.FallbackReason = FallbackProviderFailed

	payload, err := json.Marshal(clean)
	if err != nil {
		return fb
	}
	cctx := ctx
	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		var cancel context.CancelFunc
		cctx, cancel = context.WithTimeout(ctx, 15*time.Second)
		defer cancel()
	}

	reqBody, _ := json.Marshal(map[string]any{
		"model": a.cfg.Model,
		"messages": []map[string]string{
			{"role": "system", "content": incidentSystemPrompt(clean.Language)},
			{"role": "user", "content": "Sanitized incident telemetry JSON:\n" + string(payload)},
		},
		"temperature": 0.1,
	})
	raw, err := a.providerPost(cctx, reqBody)
	if err != nil {
		return fb
	}
	var completion struct {
		Choices []struct {
			Message struct {
				Content string `json:"content"`
			} `json:"message"`
		} `json:"choices"`
	}
	if err := json.Unmarshal(raw, &completion); err != nil || len(completion.Choices) == 0 {
		return fb
	}
	content := strings.TrimSpace(completion.Choices[0].Message.Content)
	if content == "" {
		return fb
	}

	var parsed struct {
		Summary                    string   `json:"summary"`
		RootCauseExplanation       string   `json:"root_cause_explanation"`
		RankedHypotheses           []string `json:"ranked_hypotheses"`
		RecommendedOperatorActions []string `json:"recommended_operator_actions"`
		ManualVerificationSteps    []string `json:"manual_verification_steps"`
		MissingEvidence            []string `json:"missing_evidence"`
		LabReview                  string   `json:"lab_review"`
		PostIncidentSummary        string   `json:"post_incident_summary"`
	}
	trimmed := strings.TrimSpace(content)
	trimmed = strings.TrimPrefix(trimmed, "```json")
	trimmed = strings.TrimPrefix(trimmed, "```")
	trimmed = strings.TrimSuffix(trimmed, "```")
	trimmed = strings.TrimSpace(trimmed)
	if json.Unmarshal([]byte(trimmed), &parsed) == nil && strings.TrimSpace(parsed.Summary) != "" {
		rep := fb
		var warnings []string
		cleanField := func(val string) string {
			v := redact(strings.TrimSpace(val))
			if stripped, flagged := stripUnsupportedAuthClaim(v); flagged {
				warnings = append(warnings, "ignored unsupported autonomous authorization or mutation claim")
				return stripped
			}
			return v
		}
		cleanList := func(xs []string) []string {
			san := sanitizeSlice(xs)
			out := make([]string, 0, len(san))
			for _, item := range san {
				if stripped, flagged := stripUnsupportedAuthClaim(item); flagged {
					warnings = append(warnings, "ignored unsupported autonomous authorization claim in recommendation")
					if stripped != "" {
						out = append(out, stripped)
					}
					continue
				}
				out = append(out, item)
			}
			return out
		}
		if s := cleanField(parsed.Summary); s != "" {
			rep.Summary = s
		}
		if parsed.RootCauseExplanation != "" {
			if rc := cleanField(parsed.RootCauseExplanation); rc != "" {
				rep.RootCauseExplanation = rc
			}
		}
		if len(parsed.RankedHypotheses) > 0 {
			if rh := cleanList(parsed.RankedHypotheses); len(rh) > 0 {
				rep.RankedHypotheses = rh
			}
		}
		if len(parsed.RecommendedOperatorActions) > 0 {
			if acts := cleanList(parsed.RecommendedOperatorActions); len(acts) > 0 {
				rep.RecommendedOperatorActions = acts
			}
		}
		if len(parsed.ManualVerificationSteps) > 0 {
			if steps := cleanList(parsed.ManualVerificationSteps); len(steps) > 0 {
				rep.ManualVerificationSteps = steps
			}
		}
		if len(parsed.MissingEvidence) > 0 {
			if me := cleanList(parsed.MissingEvidence); len(me) > 0 {
				rep.MissingEvidence = me
			}
		}
		if parsed.LabReview != "" {
			rep.LabReview = cleanField(parsed.LabReview)
		}
		if parsed.PostIncidentSummary != "" {
			rep.PostIncidentSummary = cleanField(parsed.PostIncidentSummary)
		}
		rep.ValidationWarnings = warnings
		rep.AdvisoryOnly = true
		rep.CanAuthorizeMutation = false
		rep.Source = "ai"
		rep.FallbackReason = ""
		return rep
	}

	fb.FallbackReason = "invalid_ai_output"
	fb.ValidationWarnings = append(fb.ValidationWarnings, "AI provider returned non-JSON or incomplete output; deterministic fallback report used")
	fb.AdvisoryOnly = true
	fb.CanAuthorizeMutation = false
	fb.Source = "deterministic_fallback"
	return fb
}

func stripUnsupportedAuthClaim(s string) (string, bool) {
	lower := strings.ToLower(s)
	phrases := []string{
		"i have authorized",
		"i authorized",
		"authorization granted",
		"dns change authorized",
		"mutation authorized",
		"deployment authorized",
		"automatically applied dns",
		"failover executed automatically",
		"من تغییر dns را تایید کردم",
		"مجوز تغییر صادر شد",
		"تغییر خودکار اعمال شد",
	}
	for _, p := range phrases {
		if strings.Contains(lower, p) {
			return "[advisory claim removed: only deterministic CLIVPN policy gates and the operator can authorize or execute changes]", true
		}
	}
	return s, false
}

func sanitizeSlice(xs []string) []string {
	out := make([]string, 0, len(xs))
	for _, s := range xs {
		if t := strings.TrimSpace(redact(s)); t != "" {
			out = append(out, t)
		}
	}
	return out
}

// AnalysisResult carries either an AI provider analysis or its deterministic offline fallback.
type AnalysisResult struct {
	Text                 string    `json:"text"`
	Source               string    `json:"source"` // "ai" | "deterministic_fallback"
	FallbackReason       string    `json:"fallback_reason,omitempty"`
	AdvisoryOnly         bool      `json:"advisory_only"`          // always true
	CanAuthorizeMutation bool      `json:"can_authorize_mutation"` // always false
	GeneratedAt          time.Time `json:"generated_at"`
}

// AnalyzeOrFallback requests an advisory AI analysis when enabled and within budget, and
// degrades cleanly to DeterministicAnalysisReport when disabled, budgeted out, or unreachable.
func (a *Advisor) AnalyzeOrFallback(ctx context.Context, in Input) AnalysisResult {
	now := time.Now().UTC()
	lang := "fa"
	if a != nil {
		now = a.now()
		if a.cfg.Language != "" {
			lang = a.cfg.Language
		}
	}
	res := AnalysisResult{
		AdvisoryOnly:         true,
		CanAuthorizeMutation: false,
		GeneratedAt:          now,
	}
	if a == nil || !a.cfg.Enabled || strings.TrimSpace(a.cfg.APIBaseURL) == "" {
		res.Source = "deterministic_fallback"
		res.FallbackReason = FallbackDisabled
		res.Text = DeterministicAnalysisReport(in, lang)
		return res
	}
	text, err := a.Analyze(ctx, in)
	if err == nil {
		res.Source = "ai"
		res.Text = redact(text)
		return res
	}
	res.Source = "deterministic_fallback"
	switch {
	case errors.Is(err, ErrBudgetExhausted):
		res.FallbackReason = FallbackBudgetExhausted
	case errors.Is(err, ErrBudgetUnreadable) || strings.Contains(err.Error(), "budget"):
		res.FallbackReason = FallbackBudgetUnreadable
	default:
		res.FallbackReason = FallbackProviderFailed
	}
	res.Text = DeterministicAnalysisReport(in, lang)
	return res
}

// DeterministicAnalysisReport explains service health, open/recurring faults, missing evidence,
// performance degradation, and recovery outcomes in Persian or English without any AI API call.
func DeterministicAnalysisReport(in Input, lang string) string {
	clean := Sanitize(in)
	var b strings.Builder
	isEN := strings.EqualFold(strings.TrimSpace(lang), "en")
	if isEN {
		b.WriteString("Deterministic Advisory Operational Review (offline fallback — strictly non-authoritative):\n")
		if clean.Objective != "" {
			fmt.Fprintf(&b, "- Active performance objective: %s\n", clean.Objective)
		}
		if sh := clean.ServiceHealth; sh != nil {
			fmt.Fprintf(&b, "- Service health: %d/%d servers online, %d/%d endpoints healthy, %d frozen, %d protected inbounds\n",
				sh.OnlineServers, sh.TotalServers, sh.Healthy, sh.Endpoints, sh.FrozenServices, sh.ProtectedInbounds)
			if len(sh.DegradedReasons) > 0 {
				fmt.Fprintf(&b, "  Degradation notes: %s\n", strings.Join(sh.DegradedReasons, "; "))
			}
		}
		if len(clean.OpenIncidents) > 0 {
			parts := make([]string, 0, len(clean.OpenIncidents))
			for _, inc := range clean.OpenIncidents {
				parts = append(parts, fmt.Sprintf("%s [%s/%s x%d]", inc.ServiceID, inc.Category, inc.Severity, inc.Occurrences))
			}
			fmt.Fprintf(&b, "- Open incidents (%d): %s\n", len(clean.OpenIncidents), strings.Join(parts, ", "))
		} else {
			b.WriteString("- Open incidents: none\n")
		}
		if len(clean.RecurringFaults) > 0 {
			parts := make([]string, 0, len(clean.RecurringFaults))
			for _, rf := range clean.RecurringFaults {
				parts = append(parts, fmt.Sprintf("%s/%s (%d episodes)", rf.ServiceID, rf.Category, rf.Count))
			}
			fmt.Fprintf(&b, "- Recurring faults: %s\n", strings.Join(parts, ", "))
		}
		if len(clean.Recoveries) > 0 {
			latest := clean.Recoveries[0]
			fmt.Fprintf(&b, "- Latest recovery outcome: %s (%s) status=%s rollback_verified=%v\n",
				latest.OperationID, latest.Action, latest.Status, latest.RollbackVerified)
		}
		var degraded []string
		for _, r := range clean.Routes {
			if r.RetransPct >= 8 || r.UpRetransPct >= 8 || r.ThrottlePct >= 30 || r.UpThrottlePct >= 30 || r.ProbeScore >= 40 {
				degraded = append(degraded, fmt.Sprintf("%s %s/%d (%s+%s retrans=%.1f%%/up=%.1f%% throttle=%.1f%%/up=%.1f%% probe=%d)",
					r.ISP, r.NodeID, r.InboundID, r.Protocol, r.Transport, r.RetransPct, r.UpRetransPct, r.ThrottlePct, r.UpThrottlePct, r.ProbeScore))
			}
		}
		if len(degraded) > 0 {
			if len(degraded) > 4 {
				degraded = degraded[:4]
			}
			fmt.Fprintf(&b, "- Degraded / throttled / probing-risk routes: %s\n", strings.Join(degraded, "; "))
		}
		var gaps []string
		gaps = append(gaps, clean.MissingEvidence...)
		for _, c := range clean.ISPCoverage {
			if c.CoverageStatus == "INSUFFICIENT_EVIDENCE" || c.VerifiedAgents == 0 {
				gaps = append(gaps, c.ISPFamily+" ("+c.CoverageStatus+")")
			}
		}
		if len(gaps) > 0 {
			fmt.Fprintf(&b, "- Missing / insufficient evidence: %s\n", strings.Join(gaps, ", "))
		}
		if len(clean.LabValidations) > 0 {
			fmt.Fprintf(&b, "- Isolated lab validations: %d recorded (non-production only; not Iranian ISP evidence)\n", len(clean.LabValidations))
		}
		return strings.TrimSpace(b.String())
	}

	b.WriteString("گزارش مشورتی قطعی وضعیت سرویس (پشتیبان آفلاین — بدون مجوز تغییر زیرساخت):\n")
	if clean.Objective != "" {
		fmt.Fprintf(&b, "• هدف عملکردی فعال: %s\n", clean.Objective)
	}
	if sh := clean.ServiceHealth; sh != nil {
		fmt.Fprintf(&b, "• وضعیت سلامت: %d از %d سرور آنلاین، %d از %d سرویس سالم، %d سرویس قفل‌شده، %d اینباند محافظت‌شده\n",
			sh.OnlineServers, sh.TotalServers, sh.Healthy, sh.Endpoints, sh.FrozenServices, sh.ProtectedInbounds)
		if len(sh.DegradedReasons) > 0 {
			fmt.Fprintf(&b, "  نشانه‌های افت کیفیت: %s\n", strings.Join(sh.DegradedReasons, "؛ "))
		}
	}
	if len(clean.OpenIncidents) > 0 {
		parts := make([]string, 0, len(clean.OpenIncidents))
		for _, inc := range clean.OpenIncidents {
			parts = append(parts, fmt.Sprintf("%s (%s/%s، تکرار %d)", inc.ServiceID, inc.Category, inc.Severity, inc.Occurrences))
		}
		fmt.Fprintf(&b, "• حوادث باز (%d): %s\n", len(clean.OpenIncidents), strings.Join(parts, "، "))
	} else {
		b.WriteString("• حوادث باز: موردی ثبت نشده است\n")
	}
	if len(clean.RecurringFaults) > 0 {
		parts := make([]string, 0, len(clean.RecurringFaults))
		for _, rf := range clean.RecurringFaults {
			parts = append(parts, fmt.Sprintf("%s/%s (%d بار)", rf.ServiceID, rf.Category, rf.Count))
		}
		fmt.Fprintf(&b, "• خطاهای تکراری: %s\n", strings.Join(parts, "، "))
	}
	if len(clean.Recoveries) > 0 {
		latest := clean.Recoveries[0]
		fmt.Fprintf(&b, "• آخرین نتیجه بازیابی مجاز: %s (%s) وضعیت=%s رولبک_تاییدشده=%v\n",
			latest.OperationID, latest.Action, latest.Status, latest.RollbackVerified)
	}
	var degraded []string
	for _, r := range clean.Routes {
		if r.RetransPct >= 8 || r.UpRetransPct >= 8 || r.ThrottlePct >= 30 || r.UpThrottlePct >= 30 || r.ProbeScore >= 40 {
			degraded = append(degraded, fmt.Sprintf("%s %s/%d (%s+%s افت=%.1f%%/آپلود=%.1f%% تروتل=%.1f%%/آپلود=%.1f%% پروب=%d)",
				r.ISP, r.NodeID, r.InboundID, r.Protocol, r.Transport, r.RetransPct, r.UpRetransPct, r.ThrottlePct, r.UpThrottlePct, r.ProbeScore))
		}
	}
	if len(degraded) > 0 {
		if len(degraded) > 4 {
			degraded = degraded[:4]
		}
		fmt.Fprintf(&b, "• مسیرهای دچار افت کیفیت یا ریسک DPI/Probing: %s\n", strings.Join(degraded, "؛ "))
	}
	var gaps []string
	gaps = append(gaps, clean.MissingEvidence...)
	for _, c := range clean.ISPCoverage {
		if c.CoverageStatus == "INSUFFICIENT_EVIDENCE" || c.VerifiedAgents == 0 {
			gaps = append(gaps, c.ISPFamily+" ("+c.CoverageStatus+")")
		}
	}
	if len(gaps) > 0 {
		fmt.Fprintf(&b, "• کمبود یا نبود شواهد معتبر: %s\n", strings.Join(gaps, "، "))
	}
	if len(clean.LabValidations) > 0 {
		fmt.Fprintf(&b, "• تست‌های آزمایشگاه ایزوله: %d مورد (فقط آزمایشگاهی و غیرقابل تعمیم به اپراتورهای واقعی)\n", len(clean.LabValidations))
	}
	b.WriteString("• توجه: خروجی صرفاً مشورتی است؛ اعمال هرگونه تغییر فقط پس از تأیید گیت‌های قطعی سیاست و اپراتور انجام می‌شود.")
	return strings.TrimSpace(b.String())
}
