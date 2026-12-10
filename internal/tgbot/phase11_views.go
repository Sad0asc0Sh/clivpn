package tgbot

import (
	"context"
	"fmt"
	"html"
	"sort"
	"strings"
	"time"

	"clivpn/internal/automation"
	"clivpn/internal/storage"
)

func phase11Keyboard(lang string) *InlineKeyboardMarkup {
	return &InlineKeyboardMarkup{InlineKeyboard: [][]InlineKeyboardButton{
		{
			button(localized(lang, "🚨 حوادث", "🚨 Incidents"), "auto:incidents"),
			button(localized(lang, "📋 طرح‌ها", "📋 Plans"), "auto:plans"),
		},
		{
			button(localized(lang, "📈 گزارش کارایی", "📈 Performance"), "perf:list"),
			button(localized(lang, "📜 ممیزی و عملیات", "📜 Audit & Ops"), "auto:audit"),
		},
		{
			button(localized(lang, "♻️ بروزرسانی", "♻️ Refresh"), "auto:phase11"),
			button(localized(lang, "🏠 منوی اتوماسیون", "🏠 Automation Menu"), "auto:menu"),
		},
	}}
}

// autoPhase11View renders the cohesive Persian operator control center for the
// continuous reliability lifecycle. Every section reports what is actually
// available, what is missing, and what blocks an operation; unavailable
// functions are never shown as operational.
func (b *Bot) autoPhase11View(ctx context.Context) (string, *InlineKeyboardMarkup, error) {
	if b.deps.Store == nil {
		return "", nil, fmt.Errorf("panel store is unavailable")
	}
	now := time.Now().UTC()
	lang := b.cfg.Language
	var sb strings.Builder
	sb.WriteString("<b>🛰️ مرکز کنترل پیوسته اتوپایلوت — فاز ۱۱</b>\n\n")

	// 0. Safety gate state.
	var state automation.SafetyState
	haveState := false
	if b.deps.Automation != nil {
		if st, err := b.deps.Automation.Status(); err == nil {
			state, haveState = st, true
		}
	}
	rep := b.readinessReport(ctx)
	fmt.Fprintf(&sb, "• حالت سیاست: <code>%s</code> | آمادگی: <b>%s</b>\n",
		html.EscapeString(nonEmptyStr(rep.Mode.EffectiveMode, b.deps.AutomationConfig.Mode)),
		html.EscapeString(readinessStateLabelFA(rep.OverallState)))

	// 1. Continuous monitoring.
	sb.WriteString("\n<b>۱) پایش پیوسته</b>\n")
	snap, haveSnap := automation.LoadReliabilitySnapshot(b.deps.Store)
	if !haveSnap {
		sb.WriteString("• وضعیت: <b>هنوز اجرا نشده</b> (چرخه پایش هیچ ارزیابی قابلیت‌اطمینان ذخیره نکرده است)\n")
	} else {
		counts := map[string]int{}
		for _, s := range snap.Signals {
			counts[s.State]++
		}
		last := "نامشخص"
		if !snap.GeneratedAt.IsZero() {
			last = formatSyncTimeLabel(lang, snap.GeneratedAt)
		}
		fmt.Fprintf(&sb, "• آخرین ارزیابی: %s | سرویس: <code>%s</code>\n",
			html.EscapeString(last), html.EscapeString(nonEmptyStr(snap.ServiceID, "-")))
		fmt.Fprintf(&sb, "• سیگنال‌ها: اخطار=<b>%d</b> | سالم=<b>%d</b> | ناشناخته=<b>%d</b>\n",
			counts[automation.RelSignalAnomaly], counts[automation.RelSignalOK], counts[automation.RelSignalUnknown])
		fmt.Fprintf(&sb, "• نامزدهای حادثه پایدار: <b>%d</b>\n", len(snap.Candidates))
		for i, c := range snap.Candidates {
			if i >= 4 {
				break
			}
			fmt.Fprintf(&sb, "   - <code>%s</code> دامنه=<code>%s</code> شدت=%s\n",
				html.EscapeString(c.Category), html.EscapeString(c.Domain), html.EscapeString(c.Severity))
		}
		if len(snap.Blockers) > 0 {
			fmt.Fprintf(&sb, "• موانع: %s\n", html.EscapeString(strings.Join(snap.Blockers, "، ")))
		}
		if len(snap.MissingEvidence) > 0 {
			fmt.Fprintf(&sb, "• شواهد ناقص: %s\n", html.EscapeString(strings.Join(boundStrings(snap.MissingEvidence, 4), "، ")))
		}
		sb.WriteString("• علت‌یابی: اعلام نمی‌شود؛ همبستگی منفعل به‌تنهایی علت خارجی را اثبات نمی‌کند.\n")
	}

	// 2. Active incidents.
	sb.WriteString("\n<b>۲) حوادث فعال</b>\n")
	incs, ierr := b.deps.Store.ListServiceIncidents("open", 10)
	switch {
	case ierr != nil:
		sb.WriteString("• وضعیت: <b>خواندن ناموفق</b>\n")
	case len(incs) == 0:
		sb.WriteString("• حادثه باز ثبت نشده است.\n")
	default:
		for i, inc := range incs {
			if i >= 5 {
				break
			}
			stale := !inc.EvidenceExpiresAt.IsZero() && now.After(inc.EvidenceExpiresAt)
			fmt.Fprintf(&sb, "• <code>%s</code> [%s/%s] دسته=<code>%s</code> شواهد=%s\n",
				html.EscapeString(inc.ServiceID), html.EscapeString(inc.Severity), html.EscapeString(inc.Status),
				html.EscapeString(inc.Category), map[bool]string{true: "<b>کهنه</b>", false: "تازه"}[stale])
		}
	}

	// 3. Evidence quality and freshness.
	sb.WriteString("\n<b>۳) کیفیت و تازگی شواهد</b>\n")
	if ws, err := b.deps.Store.LatestWindowStart(); err != nil {
		sb.WriteString("• شواهد passive: <b>خواندن ناموفق</b>\n")
	} else if ws.IsZero() {
		sb.WriteString("• شواهد passive: <b>موجود نیست</b> (صفر تلقی نمی‌شود)\n")
	} else {
		fmt.Fprintf(&sb, "• تازه‌ترین پنجره passive: %s\n", html.EscapeString(formatSyncTimeLabel(lang, ws)))
	}
	if samples, err := b.deps.Store.ListServiceProbeSamples(now.Add(-6*time.Hour), "", 1); err != nil {
		sb.WriteString("• نمونه‌های probe: <b>خواندن ناموفق</b>\n")
	} else if len(samples) == 0 {
		sb.WriteString("• نمونه‌های probe: <b>موجود نیست</b>\n")
	} else {
		fmt.Fprintf(&sb, "• آخرین نمونه probe: %s | DNS=%v TLS=%v TCP=%v HTTP=%v\n",
			html.EscapeString(formatSyncTimeLabel(lang, samples[0].ObservedAt)),
			samples[0].DNSResolvedOK, samples[0].TLSHandshakeOK, samples[0].TCPConnectOK, samples[0].HTTPHealthOK)
	}
	if b.deps.AIConfig.Enabled {
		sb.WriteString("• AI: فعال (مشورتی؛ هرگز مجوز تغییر نمی‌دهد)\n")
	} else {
		sb.WriteString("• AI: غیرفعال — گزارش قطعی جایگزین فعال است\n")
	}

	// 4. Performance reports availability.
	sb.WriteString("\n<b>۴) گزارش کارایی</b>\n")
	if agents, err := b.deps.Store.ListBenchmarkAgents(); err != nil {
		sb.WriteString("• عامل‌های بنچمارک: <b>خواندن ناموفق</b>\n")
	} else if len(agents) == 0 {
		sb.WriteString("• عامل‌های بنچمارک: <b>0</b> — اندازه‌گیری میدانی در دسترس نیست (آزمایشگاه جایگزین شواهد میدانی نیست)\n")
	} else {
		fmt.Fprintf(&sb, "• عامل‌های بنچمارک: %d\n", len(agents))
	}
	fmt.Fprintf(&sb, "• آزمایشگاه ایزوله: %s\n", localizeYesNo(lang, b.deps.LabConfig.Enabled))

	// 5. AI diagnoses.
	sb.WriteString("\n<b>۵) تشخیص‌های ساختاریافته AI (مشورتی)</b>\n")
	if reports, err := b.deps.Store.ListAIReports("incident_supervision", 5); err != nil {
		sb.WriteString("• وضعیت: <b>خواندن ناموفق</b>\n")
	} else if len(reports) == 0 {
		sb.WriteString("• تشخیصی ثبت نشده است.\n")
	} else {
		for i, r := range reports {
			if i >= 3 {
				break
			}
			fmt.Fprintf(&sb, "• %s | منبع=<code>%s</code> | جایگزین=<code>%s</code> | اطمینان=<code>%s</code>\n",
				html.EscapeString(formatSyncTimeLabel(lang, r.Timestamp)), html.EscapeString(r.Source),
				html.EscapeString(nonEmptyStr(r.FallbackReason, "-")), html.EscapeString(nonEmptyStr(r.EvidenceConfidence, "-")))
		}
		sb.WriteString("• مرز: AI فقط پیشنهاد می‌دهد؛ هر عملیات باید به نوع اقدام از پیش تعریف‌شده نگاشت و مستقلاً اعتبارسنجی شود.\n")
	}

	// 6. Authorized resource scope.
	sb.WriteString("\n<b>۶) دامنه منابع مجاز</b>\n")
	fmt.Fprintf(&sb, "• DNS: provider=<code>%s</code> | zones=<code>%s</code>\n",
		html.EscapeString(nonEmptyStr(b.deps.DNSConfig.Provider, "disabled")),
		html.EscapeString(nonEmptyStr(strings.Join(b.deps.DNSConfig.AllowedZones, ", "), "-")))
	fmt.Fprintf(&sb, "• اقدامات allowlist: <code>%s</code>\n",
		html.EscapeString(nonEmptyStr(strings.Join(b.deps.AutomationConfig.AllowlistedActions, ", "), "-")))
	fmt.Fprintf(&sb, "• سرورهای مجاز: %d | سرویس‌های مجاز: %d\n",
		len(b.deps.AutomationConfig.AuthorizedServers), len(b.deps.AutomationConfig.AuthorizedServices))
	if haveState {
		fmt.Fprintf(&sb, "• حفاظت inbound: %d | سرویس فریز: %d\n", state.ProtectedInbounds, len(state.FrozenServices))
	}

	// 7. Pending recovery plans.
	sb.WriteString("\n<b>۷) طرح‌های بازیابی در انتظار</b>\n")
	if plans, err := b.deps.Store.ListRecoveryPlans("awaiting_approval", 10); err != nil {
		sb.WriteString("• وضعیت: <b>خواندن ناموفق</b>\n")
	} else if len(plans) == 0 {
		sb.WriteString("• طرحی در انتظار تایید نیست.\n")
	} else {
		for i, p := range plans {
			if i >= 5 {
				break
			}
			fmt.Fprintf(&sb, "• <code>%s</code> اقدام=<code>%s</code> ریسک=%s انقضا=%s\n",
				html.EscapeString(p.PlanID), html.EscapeString(p.ProposedAction), html.EscapeString(p.RiskLevel),
				html.EscapeString(formatSyncTimeLabel(lang, p.ExpiresAt)))
		}
		sb.WriteString("• هر تغییر تولیدی نیازمند مالکیت منبع، مجوز مستند اپراتور، نوع اقدام allowlist، پیش‌شرط تاییدشده و راستی‌آزما مستقل است.\n")
	}

	// 8. Lab and field validation.
	sb.WriteString("\n<b>۸) اعتبارسنجی آزمایشگاهی و میدانی</b>\n")
	labRuns, _ := b.deps.Store.ListLabRuns("", 5)
	fieldAgents := 0
	if agents, err := b.deps.Store.ListBenchmarkAgents(); err == nil {
		fieldAgents = len(agents)
	}
	fmt.Fprintf(&sb, "• آزمایشگاه: اجراهای اخیر=<b>%d</b> | ایزوله=%s\n", len(labRuns), localizeYesNo(lang, b.deps.LabConfig.Enabled))
	if fieldAgents == 0 {
		sb.WriteString("• میدانی: <b>BLOCKED</b> — عامل ISP ثبت‌نام‌نشده؛ ادعای بهبود کاربر نهایی ممنوع است.\n")
	} else {
		fmt.Fprintf(&sb, "• میدانی: %d عامل ثبت‌شده؛ ادعای بهبود فقط با شواهد تازه و نماینده ممکن است.\n", fieldAgents)
	}

	// 9. Execution and rollback history.
	sb.WriteString("\n<b>۹) تاریخچه اجرا و بازگشت</b>\n")
	if ops, err := b.deps.Store.ListAutomationOperations("", 5); err != nil {
		sb.WriteString("• وضعیت: <b>خواندن ناموفق</b>\n")
	} else if len(ops) == 0 {
		sb.WriteString("• عملیاتی ثبت نشده است.\n")
	} else {
		for i, op := range ops {
			if i >= 4 {
				break
			}
			fmt.Fprintf(&sb, "• <code>%s</code> %s وضعیت=<code>%s</code> بازگشت‌تاییدشده=%v\n",
				html.EscapeString(op.OperationID), html.EscapeString(op.Action),
				html.EscapeString(op.Status), op.RollbackVerified)
		}
	}

	// 10. Decision memory: proposed vs verified is never conflated.
	sb.WriteString("\n<b>۱۰) حافظه تصمیم</b>\n")
	if recs, err := b.deps.Store.ListDecisionMemory(storage.DecisionMemoryFilter{Limit: 500}); err != nil {
		sb.WriteString("• وضعیت: <b>خواندن ناموفق</b>\n")
	} else {
		counts := map[string]int{}
		verified := 0
		for _, r := range recs {
			counts[r.ImprovementState]++
			if r.OutcomeVerified {
				verified++
			}
		}
		fmt.Fprintf(&sb, "• کل: %d | پیشنهادی=<b>%d</b> | تاییدشده=<b>%d</b> | ردشده=%d | بی‌اثر=%d | بازگشت‌داده‌شده=%d\n",
			len(recs), counts[storage.DecisionImprovementProposed], verified,
			counts[storage.DecisionImprovementRejected], counts[storage.DecisionImprovementIneffective],
			counts[storage.DecisionImprovementRolledBack])
		sb.WriteString("• «تاییدشده» فقط نتیجه اندازه‌گیری مستقل است؛ موفقیت DNS یا n8n به‌تنهایی بهبود کارایی محسوب نمی‌شود.\n")
	}

	// 11. Emergency stop.
	sb.WriteString("\n<b>۱۱) توقف اضطراری</b>\n")
	if haveState {
		if state.EmergencyStop {
			fmt.Fprintf(&sb, "• وضعیت: <b>فعال</b> (توسط <code>%s</code> در %s)\n",
				html.EscapeString(nonEmptyStr(state.EmergencyStopBy, "unknown")),
				html.EscapeString(formatSyncTimeLabel(lang, state.EmergencyStopAt)))
		} else {
			sb.WriteString("• وضعیت: غیرفعال | آزادسازی/فعال‌سازی از دستورهای امنیتی ربات در دسترس است.\n")
		}
	} else {
		sb.WriteString("• وضعیت: <b>نامعلوم</b> — کنترل‌کننده اتوماسیون در این نشست متصل نیست.\n")
	}
	sb.WriteString("\n🔒 هیچ تغییر خودکار روی پیکربندی زنده در این نسخه فعال نمی‌شود؛ حالت shadow و auto_apply=false حفظ می‌شوند.")
	return sb.String(), phase11Keyboard(lang), nil
}

func boundStrings(xs []string, max int) []string {
	if len(xs) <= max {
		return xs
	}
	out := append([]string(nil), xs[:max]...)
	out = append(out, "…")
	return out
}

// phase11DecisionStates is a stable ordering helper for tests and views.
func phase11DecisionStates(counts map[string]int) []string {
	keys := make([]string, 0, len(counts))
	for k := range counts {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
