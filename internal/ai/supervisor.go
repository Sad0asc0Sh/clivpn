package ai

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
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
	RecommendedOperatorActions []string  `json:"recommended_operator_actions"`
	ManualVerificationSteps    []string  `json:"manual_verification_steps"`
	SafetyDisclaimer           string    `json:"safety_disclaimer"`
	AdvisoryOnly               bool      `json:"advisory_only"`          // always true
	CanAuthorizeMutation       bool      `json:"can_authorize_mutation"` // always false
	Source                     string    `json:"source"`                 // "ai" | "deterministic_fallback"
	GeneratedAt                time.Time `json:"generated_at"`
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
	out.CanAuthorizeMutation = false

	if len(in.EvidenceRefs) > 0 {
		out.EvidenceRefs = make([]string, len(in.EvidenceRefs))
		for i, ref := range in.EvidenceRefs {
			out.EvidenceRefs[i] = redact(ref)
		}
	}
	if len(in.AffectedISPs) > 0 {
		out.AffectedISPs = make([]string, len(in.AffectedISPs))
		for i, isp := range in.AffectedISPs {
			out.AffectedISPs[i] = redact(isp)
		}
	}
	return out
}

func incidentSystemPrompt(lang string) string {
	if lang == "en" {
		return "You are a read-only SRE incident diagnostic supervisor for CLIVPN. " +
			"Given sanitized incident telemetry, output JSON with keys: " +
			"summary (string), root_cause_explanation (string), recommended_operator_actions (string[]), manual_verification_steps (string[]). " +
			"Your output is strictly advisory: NEVER authorize DNS changes, NEVER claim permission to mutate infrastructure, NEVER invent credentials or raw IPs."
	}
	return "شما ناظر تشخیصی فقط-خواندنی حوادث SRE برای سامانه CLIVPN هستید. " +
		"با دریافت تله‌متری ناشناس حادثه، فقط JSON با کلیدهای summary، root_cause_explanation، recommended_operator_actions (آرایه رشته) و manual_verification_steps (آرایه رشته) برگردانید. " +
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
		return AdvisoryIncidentReport{
			IncidentID:                 clean.IncidentID,
			Summary:                    fmt.Sprintf("[%s] Service %s classified as %s (%s)", clean.Severity, clean.ServiceID, clean.Category, clean.Summary),
			Severity:                   clean.Severity,
			RootCauseExplanation:       fallbackExplanationEN(clean),
			RecommendedOperatorActions: actions,
			ManualVerificationSteps:    verifySteps,
			SafetyDisclaimer:           disclaimer,
			AdvisoryOnly:               true,
			CanAuthorizeMutation:       false,
			Source:                     "deterministic_fallback",
			GeneratedAt:                time.Now().UTC(),
		}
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
	return AdvisoryIncidentReport{
		IncidentID:                 clean.IncidentID,
		Summary:                    fmt.Sprintf("[%s] سرویس %s در دسته %s طبقه‌بندی شد (%s)", clean.Severity, clean.ServiceID, clean.Category, clean.Summary),
		Severity:                   clean.Severity,
		RootCauseExplanation:       fallbackExplanationFA(clean),
		RecommendedOperatorActions: actions,
		ManualVerificationSteps:    verifySteps,
		SafetyDisclaimer:           disclaimer,
		AdvisoryOnly:               true,
		CanAuthorizeMutation:       false,
		Source:                     "deterministic_fallback",
		GeneratedAt:                time.Now().UTC(),
	}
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

// SummarizeIncident requests an advisory summary from the configured AI endpoint using
// strictly sanitized metadata, always falling back safely to DeterministicFallbackReport on
// disabled/offline/malformed responses and always forcing AdvisoryOnly=true, CanAuthorizeMutation=false.
func (a *Advisor) SummarizeIncident(ctx context.Context, in IncidentReportInput) AdvisoryIncidentReport {
	clean := SanitizeIncidentInput(in)
	if a != nil && clean.Language == "" && a.cfg.Language != "" {
		clean.Language = a.cfg.Language
	}
	fb := DeterministicFallbackReport(clean)
	if a == nil || !a.cfg.Enabled || strings.TrimSpace(a.cfg.APIBaseURL) == "" {
		return fb
	}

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
	req, err := http.NewRequestWithContext(cctx, http.MethodPost, a.endpoint(), bytes.NewReader(reqBody))
	if err != nil {
		return fb
	}
	req.Header.Set("Content-Type", "application/json")
	if a.cfg.APIKey != "" {
		req.Header.Set("Authorization", "Bearer "+a.cfg.APIKey)
	}
	resp, err := a.hc.Do(req)
	if err != nil {
		return fb
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return fb
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 512*1024))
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
		RecommendedOperatorActions []string `json:"recommended_operator_actions"`
		ManualVerificationSteps    []string `json:"manual_verification_steps"`
	}
	trimmed := strings.TrimPrefix(strings.TrimSuffix(content, "```"), "```json")
	trimmed = strings.TrimSpace(trimmed)
	if json.Unmarshal([]byte(trimmed), &parsed) == nil && parsed.Summary != "" {
		rep := fb
		rep.Summary = redact(parsed.Summary)
		if parsed.RootCauseExplanation != "" {
			rep.RootCauseExplanation = redact(parsed.RootCauseExplanation)
		}
		if len(parsed.RecommendedOperatorActions) > 0 {
			rep.RecommendedOperatorActions = sanitizeSlice(parsed.RecommendedOperatorActions)
		}
		if len(parsed.ManualVerificationSteps) > 0 {
			rep.ManualVerificationSteps = sanitizeSlice(parsed.ManualVerificationSteps)
		}
		rep.AdvisoryOnly = true
		rep.CanAuthorizeMutation = false
		rep.Source = "ai"
		return rep
	}

	rep := fb
	rep.Summary = redact(content)
	rep.AdvisoryOnly = true
	rep.CanAuthorizeMutation = false
	rep.Source = "ai"
	return rep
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
