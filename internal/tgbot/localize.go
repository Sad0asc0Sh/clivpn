package tgbot

import (
	"fmt"
	"regexp"
	"strings"

	"clivpn/internal/automation"
	"clivpn/internal/benchmark"
	"clivpn/internal/dashboard"
	"clivpn/internal/orchestration"
)

const (
	missingMeasurementFA = "هنوز اندازه‌گیری معتبر ثبت نشده است."
	missingMeasurementEN = "No valid measurement has been recorded yet."
)

var secretMessagePatterns = []*regexp.Regexp{
	regexp.MustCompile(`(?i)\b(?:bearer\s+[A-Za-z0-9._\-]{12,}|sk-[A-Za-z0-9\-_]{12,}|clivpn_ba_[A-Za-z0-9\-_]{8,}|-----BEGIN [A-Z ]+-----)`),
	regexp.MustCompile(`\b\d{6,12}:[A-Za-z0-9_\-]{25,}\b`),
	regexp.MustCompile(`(?i)\b(?:api_key|api_token|bot_token|cloudflare_token|signing_secret|password)\s*[:=]\s*\S{8,}`),
}

// looksLikeSecretMessage reports whether an incoming ordinary Telegram message
// appears to contain an API token, bot secret, or password so the bot warns
// against plaintext chat secrets without echoing or persisting them.
func looksLikeSecretMessage(text string) bool {
	trimmed := strings.TrimSpace(text)
	if trimmed == "" || strings.HasPrefix(trimmed, "/") {
		return false
	}
	for _, re := range secretMessagePatterns {
		if re.MatchString(trimmed) {
			return true
		}
	}
	return false
}

func localizeYesNo(lang string, v bool) string {
	if lang == "en" {
		if v {
			return "yes"
		}
		return "no"
	}
	if v {
		return "بله"
	}
	return "خیر"
}

func localizeCompState(lang, st string) string {
	s := strings.ToLower(strings.TrimSpace(st))
	if lang == "en" {
		switch s {
		case dashboard.StateOK:
			return "healthy / active"
		case "enabled":
			return "enabled"
		case "disabled":
			return "disabled"
		case "unauthorized":
			return "unauthorized (needs admin scope)"
		case "error":
			return "connection error"
		case dashboard.StateDegraded:
			return "degraded / warning"
		case dashboard.StateDown:
			return "down"
		case dashboard.StateBlocked:
			return "blocked (missing prerequisite)"
		case dashboard.StatePaused:
			return "paused"
		case dashboard.StateStopped:
			return "emergency stopped"
		case dashboard.StateOff:
			return "disabled"
		default:
			return "unknown"
		}
	}
	switch s {
	case dashboard.StateOK:
		return "سالم / فعال"
	case "enabled":
		return "متصل / فعال"
	case "disabled":
		return "غیرفعال"
	case "unauthorized":
		return "غیرمجاز (نیاز به دسترسی ادمین)"
	case "error":
		return "خطا در اتصال"
	case dashboard.StateDegraded:
		return "ناپایدار / نیازمند بررسی"
	case dashboard.StateDown:
		return "قطع / خطا"
	case dashboard.StateBlocked:
		return "مسدود (پیش‌نیاز ناقص)"
	case dashboard.StatePaused:
		return "متوقف موقت"
	case dashboard.StateStopped:
		return "توقف اضطراری"
	case dashboard.StateOff:
		return "غیرفعال"
	default:
		return "نامشخص"
	}
}

func localizeEvidenceGrade(lang, grade string) string {
	g := strings.ToLower(strings.TrimSpace(grade))
	if lang == "en" {
		switch g {
		case dashboard.GradeMeasured:
			return "measured (verified)"
		case dashboard.GradeStale:
			return "stale (expired)"
		case dashboard.GradeUnattributed:
			return "unattributed"
		case dashboard.GradeSynthetic:
			return "synthetic fixture"
		case dashboard.GradeLabOnly:
			return "isolated lab only"
		default:
			return "missing"
		}
	}
	switch g {
	case dashboard.GradeMeasured:
		return "اندازه‌گیری معتبر"
	case dashboard.GradeStale:
		return "قدیمی / منقضی"
	case dashboard.GradeUnattributed:
		return "بدون انتساب اپراتور"
	case dashboard.GradeSynthetic:
		return "داده آزمایشی/مصنوعی"
	case dashboard.GradeLabOnly:
		return "صرفاً آزمایشگاه ایزوله"
	default:
		return "ثبت‌نشده"
	}
}

func localizeCoverageStatus(lang, raw string) string {
	v := strings.ToUpper(strings.TrimSpace(raw))
	if lang == "en" {
		switch v {
		case string(benchmark.CoverageVerified):
			return "verified field coverage"
		case string(benchmark.CoverageMultiAgentPartial):
			return "partial multi-agent coverage"
		case string(benchmark.CoverageSingleAgentLimited):
			return "limited single-agent sample"
		case "", string(benchmark.CoverageInsufficient):
			return missingMeasurementEN
		default:
			return localizeRawText(lang, raw)
		}
	}
	switch v {
	case string(benchmark.CoverageVerified):
		return "پوشش میدانی تاییدشده"
	case string(benchmark.CoverageMultiAgentPartial):
		return "پوشش نسبی (چند عامل؛ شواهد ناکامل)"
	case string(benchmark.CoverageSingleAgentLimited):
		return "محدود (تنها یک عامل)"
	case "", string(benchmark.CoverageInsufficient):
		return missingMeasurementFA
	default:
		return localizeRawText(lang, raw)
	}
}

func localizeFieldReadinessStatus(lang string, st benchmark.FieldReadinessStatus) string {
	if lang == "en" {
		switch st {
		case benchmark.ReadinessFieldVerified:
			return "field verified (review eligible)"
		case benchmark.ReadinessPartialFieldEvidence:
			return "partial field evidence"
		case benchmark.ReadinessLabOnlyInsufficientField:
			return "lab tested only — no real ISP measurement yet"
		default:
			return missingMeasurementEN
		}
	}
	switch st {
	case benchmark.ReadinessFieldVerified:
		return "تایید میدانی اپراتور"
	case benchmark.ReadinessPartialFieldEvidence:
		return "شواهد میدانی ناقص"
	case benchmark.ReadinessLabOnlyInsufficientField:
		return "تست آزمایشگاه انجام شده — بدون اندازه‌گیری واقعی اپراتور"
	default:
		return missingMeasurementFA
	}
}

func localizeCapabilityState(lang, st string) string {
	s := strings.ToUpper(strings.TrimSpace(st))
	if lang == "en" {
		switch s {
		case "SUPPORTED", "AVAILABLE":
			return "available"
		case "UNSUPPORTED", "UNAVAILABLE":
			return "unavailable"
		case "CONFLICTING_EVIDENCE":
			return "conflicting evidence"
		case "UNKNOWN", "":
			return "unknown"
		default:
			return strings.ToLower(s)
		}
	}
	switch s {
	case "SUPPORTED", "AVAILABLE":
		return "موجود / پشتیبانی‌شده"
	case "UNSUPPORTED", "UNAVAILABLE":
		return "ناموجود / بدون پشتیبانی"
	case "CONFLICTING_EVIDENCE":
		return "شواهد متناقض"
	case "UNKNOWN", "":
		return "نامشخص (بررسی نشده)"
	default:
		return strings.ToLower(s)
	}
}

func localizeRawText(lang, text string) string {
	cleaned := orchestration.RedactString(strings.TrimSpace(text))
	if cleaned == "" {
		return ""
	}
	replacementsFA := strings.NewReplacer(
		"INSUFFICIENT_EVIDENCE", missingMeasurementFA,
		"RuntimeUnavailable", "محیط اجرا در دسترس نیست",
		"runtime_unavailable", "محیط اجرا در دسترس نیست",
		"ValidationRejected", "نامعتبر / ردشده در اعتبارسنجی",
		"PartitionKey", "کلید تفکیک",
		"CapabilityRegistry", "فهرست قابلیت‌ها",
		"no telemetry observation recorded", "هنوز ترافیک پایش ثبت نشده است",
		"no verified field measurements stored yet", missingMeasurementFA,
		"no verified application checks; fresh telemetry alone does not confirm user connectivity", "پایش ترافیک برقرار است اما سلامت واقعی اتصال کاربر هنوز آزمایش نشده است",
		"no application health checks recorded", "هنوز بررسی سلامت سرویس ثبت نشده است",
		"no servers registered", "هنوز سروری همگام‌سازی نشده است",
		"automation disabled", "اتوپایلت غیرفعال است",
		"no evaluation cycle completed yet", "هنوز چرخه ارزیابی کامل نشده است",
		"no action recorded", "عملیاتی ثبت نشده است",
		"DNS manager disabled", "مدیریت DNS غیرفعال است",
		"n8n disabled", "یکپارچه‌سازی n8n غیرفعال است",
		"advisory AI disabled", "دستیار هوش مصنوعی غیرفعال است",
		"no manual lock", "بدون قفل دستی",
	)
	replacementsEN := strings.NewReplacer(
		"INSUFFICIENT_EVIDENCE", missingMeasurementEN,
		"RuntimeUnavailable", "runtime unavailable",
		"ValidationRejected", "validation rejected",
		"PartitionKey", "partition",
		"CapabilityRegistry", "capability catalog",
	)
	if lang == "en" {
		return replacementsEN.Replace(cleaned)
	}
	return replacementsFA.Replace(cleaned)
}

func localizeAutopilotStatusDetail(lang string, m dashboard.Model, rep automation.ReadinessReport) string {
	if m.AutopilotFacts.EmergencyStop || rep.OverallState == "stopped" {
		return localized(lang, "توقف اضطراری فعال است", "Emergency stop engaged")
	}
	if !m.AutopilotFacts.Enabled || rep.OverallState == "off" {
		return localized(lang, "غیرفعال (برای پایش یا تایید خودکار فعال کنید)", "Disabled")
	}
	if m.AutopilotFacts.GlobalPaused {
		return localized(lang, "متوقف‌شده موقت توسط مدیر", "Paused by operator")
	}
	if rep.OverallState == "blocked" || (len(rep.MandatoryMissing) > 0 && !rep.ApprovalReady) {
		return localized(lang,
			fmt.Sprintf("مسدود به دلیل پیش‌نیاز ناقص (%d مورد)", len(rep.MandatoryMissing)),
			fmt.Sprintf("Blocked by %d missing prerequisite(s)", len(rep.MandatoryMissing)))
	}
	switch strings.ToLower(strings.TrimSpace(m.Mode)) {
	case automation.ModeControlledAuto:
		if rep.Mode.Authorized {
			return localized(lang, "بازیابی خودکار مجاز و فعال", "Authorized controlled auto active")
		}
		return localized(lang, "در انتظار تایید مدیر (مجوز کامل صادر نشده)", "Awaiting authorization")
	case automation.ModeApproval:
		return localized(lang, "پایش فعال — بازیابی نیازمند تایید اپراتور", "Monitoring active — recovery requires approval")
	default:
		return localized(lang, "پایش فقط-خواندنی فعال (بدون تغییر خودکار)", "Read-only monitoring active")
	}
}
