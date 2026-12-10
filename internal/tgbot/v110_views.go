package tgbot

import (
	"context"
	"encoding/json"
	"fmt"
	"html"
	"strings"
	"time"
	"unicode/utf8"

	"clivpn/internal/ai"
	"clivpn/internal/config"
	"clivpn/internal/lifecycle"
	"clivpn/internal/orchestration"
	"clivpn/internal/storage"
	xuisync "clivpn/internal/sync"
)

type repairActionSpec struct {
	ID      string
	LabelFA string
	LabelEN string
	DescFA  string
	DescEN  string
}

var repairActions = []repairActionSpec{
	{
		ID:      "verify_setup",
		LabelFA: "🩺 بررسی جامع وضعیت نصب",
		LabelEN: "🩺 Verify Setup & Reconcile",
		DescFA:  "اجرای همگام‌سازی استارت‌آپ بدون تغییر مخرب برای تطبیق توکن‌ها، n8n، قابلیت‌ها و نودها.",
		DescEN:  "Run non-destructive startup reconciliation across legacy tokens, n8n, capabilities, and fleet nodes.",
	},
	{
		ID:      "reconcile_n8n",
		LabelFA: "🔗 بازگردانی و تطبیق n8n",
		LabelEN: "🔗 Reconcile n8n Workflows",
		DescFA:  "بررسی قالب‌ها و بازیابی صف یا ورک‌فلوهای n8n در صورت آماده بودن سرویس.",
		DescEN:  "Verify templates and reconcile n8n workflows and outbox state.",
	},
	{
		ID:      "refresh_caps",
		LabelFA: "🧬 بروزرسانی رجیستری قابلیت‌ها",
		LabelEN: "🧬 Refresh Capability Registry",
		DescFA:  "بروزرسانی فقط-خواندنی رجیستری قابلیت‌های 3x-ui از پنل متصل.",
		DescEN:  "Refresh read-only capability registry entries from the connected 3x-ui panel.",
	},
	{
		ID:      "sync_mode",
		LabelFA: "🎛️ همگام‌سازی حالت سیاست",
		LabelEN: "🎛️ Sync Policy Mode",
		DescFA:  "هم‌تراز کردن حالت سیاست SQLite و فایل پیکربندی بدون اعطای مجوز جدید.",
		DescEN:  "Align persisted SQLite automation mode with YAML config safely.",
	},
	{
		ID:      "sweep_nodes",
		LabelFA: "🧹 بررسی نودهای منقضی",
		LabelEN: "🧹 Sweep Stale Nodes",
		DescFA:  "علامت‌گذاری نودهایی که بیش از ۳ دقیقه تپش قلب ارسال نکرده‌اند و بررسی سازگاری نسخه.",
		DescEN:  "Mark nodes missing heartbeats past the stale threshold and check agent version compatibility.",
	},
}

func findRepairAction(id string) (repairActionSpec, bool) {
	for _, a := range repairActions {
		if a.ID == id {
			return a, true
		}
	}
	return repairActionSpec{}, false
}

func (b *Bot) effectiveConfig() *config.Config {
	if b.deps.Config != nil {
		return b.deps.Config
	}
	cfg := config.Default()
	cfg.Mode = "panel"
	cfg.Automation = b.deps.AutomationConfig
	cfg.DNSManager = b.deps.DNSConfig
	cfg.N8N = b.deps.N8NConfig
	cfg.AI = b.deps.AIConfig
	cfg.Benchmark = b.deps.BenchmarkConfig
	cfg.Capability = b.deps.CapabilityConfig
	cfg.Lab = b.deps.LabConfig
	cfg.SubProxy = b.deps.SubProxyConfig
	if b.deps.Store != nil {
		if inbs, err := b.deps.Store.Inbounds(); err == nil && len(inbs) > 0 {
			cfg.Panel.XUIURL = "configured://panel"
		}
	}
	return cfg
}

func sanitizeTGText(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	s = ai.Redact(orchestration.RedactString(s))
	return s
}

func localizeLifecycleState(lang, s string) string {
	v := strings.ToLower(strings.TrimSpace(s))
	if lang == "en" {
		switch v {
		case lifecycle.StateOperational:
			return "operational"
		case lifecycle.StateReady:
			return "ready"
		case lifecycle.StateConfigured:
			return "configured"
		case lifecycle.StateEnabled:
			return "enabled"
		case lifecycle.StateReachable:
			return "reachable"
		case lifecycle.StateDegraded:
			return "degraded"
		case lifecycle.StateInsufficientEvidence:
			return "insufficient evidence"
		case lifecycle.StateAwaitingAuthorization:
			return "awaiting authorization"
		case lifecycle.StateDisabled:
			return "disabled"
		case lifecycle.StateFailed:
			return "failed"
		default:
			return v
		}
	}
	switch v {
	case lifecycle.StateOperational:
		return "عملیاتی و فعال"
	case lifecycle.StateReady:
		return "آماده"
	case lifecycle.StateConfigured:
		return "پیکربندی‌شده"
	case lifecycle.StateEnabled:
		return "فعال"
	case lifecycle.StateReachable:
		return "در دسترس"
	case lifecycle.StateDegraded:
		return "ناپایدار / نیازمند توجه"
	case lifecycle.StateInsufficientEvidence:
		return "شواهد میدانی هنوز کافی نیست"
	case lifecycle.StateAwaitingAuthorization:
		return "در انتظار مجوز اپراتور"
	case lifecycle.StateDisabled:
		return "غیرفعال"
	case lifecycle.StateFailed:
		return "ناموفق"
	default:
		return v
	}
}

func localizeNodeStatus(lang, st string, online bool) string {
	v := strings.ToLower(strings.TrimSpace(st))
	if v == "" {
		if online {
			v = storage.NodeStatusOnline
		} else {
			v = "offline"
		}
	}
	if lang == "en" {
		return v
	}
	switch v {
	case storage.NodeStatusOnline:
		return "آنلاین"
	case storage.NodeStatusRegistered:
		return "ثبت‌شده"
	case storage.NodeStatusStale:
		return "قطع ارتباط (Stale)"
	case storage.NodeStatusIncompatible:
		return "نسخه ناسازگار"
	case storage.NodeStatusActionRequired:
		return "نیازمند اقدام اپراتور"
	case storage.NodeStatusUpgrading:
		return "در حال ارتقا"
	case storage.NodeStatusRollback:
		return "بازگشت نسخه (Rollback)"
	default:
		return "آفلاین"
	}
}

func localizeFallbackReason(lang, reason string) string {
	r := strings.ToLower(strings.TrimSpace(reason))
	if r == "" {
		return ""
	}
	if lang == "en" {
		return r
	}
	switch r {
	case "ai_disabled":
		return "هوش مصنوعی غیرفعال است (تحلیل قطعی آفلاین)"
	case "budget_exhausted":
		return "سقف بودجه روزانه AI تکمیل شده است"
	case "budget_unreadable":
		return "خطا در خواندن بودجه AI"
	case "provider_failed":
		return "ارائه‌دهنده AI در دسترس نبود (تحلیل آفلاین جایگزین)"
	case "invalid_ai_output":
		return "خروجی AI معتبر نبود (تحلیل آفلاین جایگزین)"
	default:
		return r
	}
}

func boundTelegramHTML(text string, limit int) string {
	if limit <= 0 || limit > MaxMessageBytes-128 {
		limit = MaxMessageBytes - 128
	}
	if len(text) <= limit && utf8.ValidString(text) {
		return text
	}
	pages := SplitMessage(text)
	if len(pages) == 0 {
		return ""
	}
	first := pages[0]
	if len(first) <= limit {
		return first
	}
	cut := safeMessageCut(first, limit)
	return strings.TrimSpace(first[:cut]) + "\n…"
}

func truncateField(s string, maxRunes int) string {
	s = strings.TrimSpace(sanitizeTGText(s))
	if maxRunes <= 0 {
		maxRunes = 120
	}
	r := []rune(s)
	if len(r) <= maxRunes {
		return s
	}
	return string(r[:maxRunes]) + "…"
}

func (b *Bot) uxSetupView(ctx context.Context) (string, *InlineKeyboardMarkup, error) {
	cfg := b.effectiveConfig()
	det := lifecycle.DetectInstallState(b.deps.ConfigPath, cfg, b.deps.Store, b.cfg.Version)
	m := b.buildDashboardModel(ctx)

	var sb strings.Builder
	sb.WriteString(localized(b.cfg.Language, "<b>🛠️ وضعیت نصب و چرخه عمر کنترل‌پلین</b>\n\n", "<b>🛠️ Installation & Lifecycle Status</b>\n\n"))
	fmt.Fprintf(&sb, "• %s: <code>%s</code> | %s: <code>%s</code>\n",
		localized(b.cfg.Language, "نوع استقرار", "Install kind"), html.EscapeString(det.InstallKind),
		localized(b.cfg.Language, "حالت", "Mode"), html.EscapeString(det.Mode))
	prev := nonEmptyStr(det.PreviousVersion, "-")
	fmt.Fprintf(&sb, "• %s: <code>%s</code> → <code>%s</code>\n",
		localized(b.cfg.Language, "نسخه", "Version"), html.EscapeString(prev), html.EscapeString(nonEmptyStr(det.TargetVersion, b.cfg.Version)))
	fmt.Fprintf(&sb, "• %s: %s\n",
		localized(b.cfg.Language, "راه‌اندازی ناتمام", "Interrupted"), localizeYesNo(b.cfg.Language, det.Interrupted))

	if b.deps.Store != nil {
		if sr, err := b.deps.Store.LatestSetupRun(); err == nil {
			var stages []struct {
				ID    string `json:"id"`
				State string `json:"state"`
			}
			_ = json.Unmarshal([]byte(sr.StagesJSON), &stages)
			okCount, failCount := 0, 0
			for _, st := range stages {
				if st.State == "failed" {
					failCount++
				} else if st.State != "skipped" {
					okCount++
				}
			}
			fmt.Fprintf(&sb, "• %s: <code>%s</code> (%s | %s)\n",
				localized(b.cfg.Language, "آخرین اجرا", "Latest run"),
				html.EscapeString(sr.RunID),
				html.EscapeString(localizeLifecycleState(b.cfg.Language, sr.State)),
				sr.UpdatedAt.Local().Format("2006-01-02 15:04"))
			if len(stages) > 0 {
				fmt.Fprintf(&sb, "• %s: %d ok / %d failed (%d total)\n",
					localized(b.cfg.Language, "مراحل", "Stages"), okCount, failCount, len(stages))
			}
		}
	}
	if len(det.ConfigDrift) > 0 {
		fmt.Fprintf(&sb, "• %s: %s\n", localized(b.cfg.Language, "انحراف تنظیمات", "Config drift"), html.EscapeString(truncateField(strings.Join(det.ConfigDrift, ", "), 120)))
	}
	if len(det.IncompleteComponents) > 0 {
		fmt.Fprintf(&sb, "• %s: %s\n", localized(b.cfg.Language, "اجزای ناقص", "Incomplete"), html.EscapeString(truncateField(strings.Join(det.IncompleteComponents, ", "), 120)))
	}
	sb.WriteString(localized(b.cfg.Language,
		"\nℹ️ برای ادامه یا تعمیر نصب در سرور: <code>clivpn setup --all --resume</code>",
		"\nℹ️ To resume or repair setup on host: <code>clivpn setup --all --resume</code>"))

	rows := [][]InlineKeyboardButton{
		{button(localized(b.cfg.Language, "🧩 پیش‌نیازهای ناقص", "🧩 Prerequisites"), "ux:prereqs"), button(localized(b.cfg.Language, "🧬 سلامت اجزا", "🧬 Component Health"), "ux:health:components")},
		{button(localized(b.cfg.Language, "🔧 تعمیر و تطبیق", "🔧 Guided Repair"), "ux:repair"), button(localized(b.cfg.Language, "🔙 تنظیمات", "🔙 Settings"), "ux:settings")},
	}
	rows = append(rows, b.uxSectionNavRowsWithStop(m.AutopilotFacts.EmergencyStop)...)
	return boundTelegramHTML(sb.String(), 3900), &InlineKeyboardMarkup{InlineKeyboard: rows}, nil
}

func (b *Bot) uxPrereqsView(ctx context.Context) (string, *InlineKeyboardMarkup, error) {
	cfg := b.effectiveConfig()
	snap := lifecycle.EvaluatePlatformHealth(cfg, b.deps.Store, b.cfg.Version, time.Now().UTC())
	m := b.buildDashboardModel(ctx)

	var sb strings.Builder
	sb.WriteString(localized(b.cfg.Language, "<b>🧩 پیش‌نیازها و آمادگی سنجش واقعی</b>\n\n", "<b>🧩 Prerequisites & Measurement Readiness</b>\n\n"))
	fmt.Fprintf(&sb, "• %s: <b>%s</b>\n",
		localized(b.cfg.Language, "وضعیت کلی پلتفرم", "Overall state"),
		html.EscapeString(localizeLifecycleState(b.cfg.Language, snap.OverallState)))
	fmt.Fprintf(&sb, "• %s: %s | %s: %s\n",
		localized(b.cfg.Language, "پایش آماده", "Monitoring ready"), localizeYesNo(b.cfg.Language, snap.MonitoringReady),
		localized(b.cfg.Language, "آماده تایید", "Approval ready"), localizeYesNo(b.cfg.Language, snap.ApprovalReady))

	if len(snap.IncompletePrerequisites) == 0 {
		sb.WriteString(localized(b.cfg.Language, "\n✅ پیش‌نیاز مسدودکننده‌ای ثبت نشده است.\n", "\n✅ No blocking incomplete prerequisites.\n"))
	} else {
		sb.WriteString(localized(b.cfg.Language, "\n<b>موارد نیازمند تکمیل:</b>\n", "\n<b>Incomplete prerequisites:</b>\n"))
		limit := len(snap.IncompletePrerequisites)
		if limit > 6 {
			limit = 6
		}
		for i := 0; i < limit; i++ {
			fmt.Fprintf(&sb, "• %s\n", html.EscapeString(truncateField(localizeRawText(b.cfg.Language, snap.IncompletePrerequisites[i]), 140)))
		}
	}

	br := snap.BenchmarkReadiness
	sb.WriteString(localized(b.cfg.Language, "\n<b>آمادگی بنچمارک میدانی:</b>\n", "\n<b>Field Benchmark Readiness:</b>\n"))
	fmt.Fprintf(&sb, "• %s: %d | %s: %d/%d\n",
		localized(b.cfg.Language, "Endpoint فعال", "Enabled endpoints"), br.EnabledEndpoints,
		localized(b.cfg.Language, "عامل‌های آنلاین/ثبت‌شده", "Online/Enrolled agents"), br.OnlineAgents, br.EnrolledAgents)
	if len(br.MissingISPs) > 0 {
		fmt.Fprintf(&sb, "• %s: <code>%s</code>\n",
			localized(b.cfg.Language, "اپراتورهای بدون عامل", "Missing ISP agents"), html.EscapeString(strings.Join(br.MissingISPs, ", ")))
	}
	fmt.Fprintf(&sb, "• %s: %s\n",
		localized(b.cfg.Language, "وضعیت شواهد", "Evidence state"),
		html.EscapeString(localizeLifecycleState(b.cfg.Language, br.EvidenceState)))

	rows := [][]InlineKeyboardButton{
		{button(localized(b.cfg.Language, "🧬 سلامت اجزا", "🧬 Component Health"), "ux:health:components"), button(localized(b.cfg.Language, "🔧 تعمیر سریع", "🔧 Repair"), "ux:repair")},
		{button(localized(b.cfg.Language, "🛠️ وضعیت نصب", "🛠️ Setup Status"), "ux:setup"), button(localized(b.cfg.Language, "📡 کیفیت و سلامت", "📡 Quality"), "ux:quality")},
	}
	rows = append(rows, b.uxSectionNavRowsWithStop(m.AutopilotFacts.EmergencyStop)...)
	return boundTelegramHTML(sb.String(), 3900), &InlineKeyboardMarkup{InlineKeyboard: rows}, nil
}

func (b *Bot) uxHealthComponentsView(ctx context.Context) (string, *InlineKeyboardMarkup, error) {
	cfg := b.effectiveConfig()
	snap := lifecycle.EvaluatePlatformHealth(cfg, b.deps.Store, b.cfg.Version, time.Now().UTC())
	m := b.buildDashboardModel(ctx)

	var sb strings.Builder
	sb.WriteString(localized(b.cfg.Language, "<b>🧬 وضعیت سلامت تک‌تک اجزا (حقیقی)</b>\n\n", "<b>🧬 Truthful Component Health</b>\n\n"))
	fmt.Fprintf(&sb, "• %s: <b>%s</b>\n\n",
		localized(b.cfg.Language, "وضعیت کل", "Overall"),
		html.EscapeString(localizeLifecycleState(b.cfg.Language, snap.OverallState)))

	for _, c := range snap.Components {
		badge := "ℹ️"
		switch c.State {
		case lifecycle.StateOperational, lifecycle.StateReady, lifecycle.StateReachable, lifecycle.StateEnabled:
			badge = "✅"
		case lifecycle.StateDegraded, lifecycle.StateInsufficientEvidence, lifecycle.StateAwaitingAuthorization:
			badge = "⚠️"
		case lifecycle.StateFailed:
			badge = "❌"
		case lifecycle.StateDisabled:
			badge = "⚪"
		}
		fmt.Fprintf(&sb, "%s <b>%s</b>: %s\n", badge, html.EscapeString(c.Name), html.EscapeString(localizeLifecycleState(b.cfg.Language, c.State)))
		if d := truncateField(localizeRawText(b.cfg.Language, c.Detail), 90); d != "" {
			fmt.Fprintf(&sb, "   <i>%s</i>\n", html.EscapeString(d))
		}
	}

	rows := [][]InlineKeyboardButton{
		{button(localized(b.cfg.Language, "🧩 پیش‌نیازها", "🧩 Prerequisites"), "ux:prereqs"), button(localized(b.cfg.Language, "🔧 تعمیر و تطبیق", "🔧 Repair"), "ux:repair")},
		{button(localized(b.cfg.Language, "📡 کیفیت و سلامت", "📡 Quality & Health"), "ux:quality"), button(localized(b.cfg.Language, "🖥️ ناوگان سرورها", "🖥️ Fleet Status"), "ux:fleet")},
	}
	rows = append(rows, b.uxSectionNavRowsWithStop(m.AutopilotFacts.EmergencyStop)...)
	return boundTelegramHTML(sb.String(), 3900), &InlineKeyboardMarkup{InlineKeyboard: rows}, nil
}

func (b *Bot) uxFleetViewPage(ctx context.Context, page int) (string, *InlineKeyboardMarkup, error) {
	if b.deps.Store == nil {
		return "", nil, fmt.Errorf("panel store is unavailable")
	}
	nodes, err := b.deps.Store.Nodes()
	if err != nil {
		return "", nil, err
	}
	m := b.buildDashboardModel(ctx)
	const pageSize = 5
	totalPages := (len(nodes) + pageSize - 1) / pageSize
	if totalPages == 0 {
		totalPages = 1
	}
	if page < 0 {
		page = 0
	}
	if page >= totalPages {
		page = totalPages - 1
	}
	startIdx := page * pageSize
	endIdx := startIdx + pageSize
	if endIdx > len(nodes) {
		endIdx = len(nodes)
	}

	onlineCount := 0
	for _, n := range nodes {
		if n.Online && (n.Status == "" || n.Status == storage.NodeStatusOnline) {
			onlineCount++
		}
	}

	var sb strings.Builder
	sb.WriteString(localized(b.cfg.Language, "<b>🧭 ناوگان سرورها، نسخه‌ها و سلامت عامل‌ها</b>\n\n", "<b>🧭 Fleet Nodes, Versions & Agent Health</b>\n\n"))
	fmt.Fprintf(&sb, "• %s: <b>%d/%d</b>", localized(b.cfg.Language, "نودهای آنلاین", "Online nodes"), onlineCount, len(nodes))
	if totalPages > 1 {
		fmt.Fprintf(&sb, " | %s: %d/%d", localized(b.cfg.Language, "صفحه", "Page"), page+1, totalPages)
	}
	sb.WriteString("\n\n")

	if len(nodes) == 0 {
		sb.WriteString(localized(b.cfg.Language,
			"نودی ثبت نشده است. برای افزودن امن نود از <code>clivpn fleet enroll-token</code> در پنل استفاده کنید.",
			"No fleet nodes registered yet. Run <code>clivpn fleet enroll-token</code> on the panel."))
	} else {
		now := time.Now().UTC()
		localNodeID := ""
		if b.deps.Config != nil {
			localNodeID = b.deps.Config.Panel.NodeID
		}
		for _, n := range nodes[startIdx:endIdx] {
			hb := storage.ResolveNodeHeartbeat(n, localNodeID, now, storage.NodeStaleThreshold)
			stLabel := localizeNodeStatus(b.cfg.Language, hb.Status, !hb.Stale && (hb.Role == storage.NodeRoleLocalPanel || hb.Role == storage.NodeRoleRemoteAgent))
			ver := nonEmptyStr(hb.AgentVersion, localized(b.cfg.Language, "نامشخص", "unknown"))
			hbStr := localized(b.cfg.Language, "هرگز", "never")
			if hb.AgeSeconds >= 0 {
				hbStr = fmt.Sprintf("%s %ds", hb.HeartbeatSource, hb.AgeSeconds)
			}
			fmt.Fprintf(&sb, "• <b>%s</b> — %s\n  role=<code>%s</code> | hb=%s | ver=<code>%s</code>",
				html.EscapeString(b.nodeDisplay(n.ID)), html.EscapeString(stLabel), html.EscapeString(hb.Role),
				html.EscapeString(hbStr), html.EscapeString(ver))
			if n.DesiredVersion != "" && n.UpgradeState != "" {
				fmt.Fprintf(&sb, " | upg=<code>%s→%s</code>", html.EscapeString(n.DesiredVersion), html.EscapeString(n.UpgradeState))
			}
			sb.WriteString("\n")
			if reason := truncateField(firstNonEmptyString(hb.StatusReason, hb.Reason), 80); reason != "" {
				fmt.Fprintf(&sb, "  <i>%s</i>\n", html.EscapeString(reason))
			}
		}
	}

	var rows [][]InlineKeyboardButton
	if totalPages > 1 {
		var nav []InlineKeyboardButton
		if page > 0 {
			nav = append(nav, button(localized(b.cfg.Language, "⬅️ صفحه قبل", "⬅️ Prev"), fmt.Sprintf("ux:fleet:page:%d", page-1)))
		}
		if page+1 < totalPages {
			nav = append(nav, button(localized(b.cfg.Language, "صفحه بعد ➡️", "Next ➡️"), fmt.Sprintf("ux:fleet:page:%d", page+1)))
		}
		if len(nav) > 0 {
			rows = append(rows, nav)
		}
	}
	rows = append(rows,
		[]InlineKeyboardButton{button(localized(b.cfg.Language, "🖥️ جزئیات تله‌متری", "🖥️ Node Telemetry"), "nodes"), button(localized(b.cfg.Language, "🧹 بررسی نودهای قطع", "🧹 Sweep Stale"), "ux:repair:confirm:sweep_nodes")},
		[]InlineKeyboardButton{button(localized(b.cfg.Language, "🔙 اینباندها و سرورها", "🔙 Inbounds & Servers"), "ux:infra")},
	)
	rows = append(rows, b.uxSectionNavRowsWithStop(m.AutopilotFacts.EmergencyStop)...)
	return boundTelegramHTML(sb.String(), 3900), &InlineKeyboardMarkup{InlineKeyboard: rows}, nil
}

func (b *Bot) uxAIReportView(ctx context.Context) (string, *InlineKeyboardMarkup, error) {
	m := b.buildDashboardModel(ctx)
	var sb strings.Builder
	sb.WriteString(localized(b.cfg.Language, "<b>🧠 آخرین تحلیل ذخیره‌شده هوش مصنوعی (بدون مصرف بودجه)</b>\n\n", "<b>🧠 Latest Persisted AI Report (No API Spend)</b>\n\n"))

	if b.deps.Store == nil {
		sb.WriteString(localized(b.cfg.Language, "دیتابیس در دسترس نیست.", "Panel store unavailable."))
	} else if rec, err := b.deps.Store.LatestAIReport(""); err != nil {
		sb.WriteString(localized(b.cfg.Language,
			"هنوز گزارشی در دیتابیس ذخیره نشده است.\nمی‌توانید یک تحلیل جدید درخواست کنید یا منتظر گزارش روزانه بمانید.",
			"No persisted AI report yet. Run an on-demand analysis or wait for the scheduled daily digest."))
	} else {
		fmt.Fprintf(&sb, "• %s: <code>%s</code> | %s: <b>%s</b>\n",
			localized(b.cfg.Language, "نوع", "Kind"), html.EscapeString(rec.Kind),
			localized(b.cfg.Language, "منبع", "Source"), html.EscapeString(rec.Source))
		if rec.FallbackReason != "" {
			fmt.Fprintf(&sb, "• %s: %s\n",
				localized(b.cfg.Language, "دلیل جایگزین", "Fallback"),
				html.EscapeString(localizeFallbackReason(b.cfg.Language, rec.FallbackReason)))
		}
		if rec.EvidenceConfidence != "" {
			fmt.Fprintf(&sb, "• %s: %s\n",
				localized(b.cfg.Language, "اعتماد شواهد", "Evidence confidence"),
				html.EscapeString(localizeLifecycleState(b.cfg.Language, rec.EvidenceConfidence)))
		}
		fmt.Fprintf(&sb, "• %s: %s\n\n",
			localized(b.cfg.Language, "زمان تولید", "Generated at"),
			rec.Timestamp.Local().Format("2006-01-02 15:04"))
		sb.WriteString(html.EscapeString(truncateField(rec.SummaryFA, 2400)))
	}

	rows := [][]InlineKeyboardButton{
		{button(localized(b.cfg.Language, "📆 گزارش‌های روزانه", "📆 Daily Digests"), "ux:reports:daily"), button(localized(b.cfg.Language, "🤖 اجرای تحلیل جدید AI", "🤖 Run New AI Brief"), "ai")},
		{button(localized(b.cfg.Language, "🔙 اتوپایلت", "🔙 Autopilot"), "ux:autopilot")},
	}
	rows = append(rows, b.uxSectionNavRowsWithStop(m.AutopilotFacts.EmergencyStop)...)
	return boundTelegramHTML(sb.String(), 3900), &InlineKeyboardMarkup{InlineKeyboard: rows}, nil
}

func (b *Bot) uxDailyReportView(ctx context.Context) (string, *InlineKeyboardMarkup, error) {
	m := b.buildDashboardModel(ctx)
	var sb strings.Builder
	sb.WriteString(localized(b.cfg.Language, "<b>📆 گزارش‌های روزانه ذخیره‌شده AI (فقط-خواندنی)</b>\n\n", "<b>📆 Persisted Daily AI Digests (Read-Only)</b>\n\n"))

	if b.deps.Store == nil {
		sb.WriteString(localized(b.cfg.Language, "دیتابیس در دسترس نیست.", "Panel store unavailable."))
	} else if reps, err := b.deps.Store.ListAIReports("daily_digest", 3); err != nil || len(reps) == 0 {
		sb.WriteString(localized(b.cfg.Language,
			"هنوز خلاصه روزانه AI ثبت نشده است. پنل هر ۲۴ ساعت یک‌بار خلاصه وضعیت را اینجا ذخیره و ارسال می‌کند.",
			"No daily digest has been recorded yet. The panel saves and delivers one every 24h."))
	} else {
		latest := reps[0]
		fmt.Fprintf(&sb, "• %s: <b>%s</b> | %s: %s\n",
			localized(b.cfg.Language, "آخرین گزارش", "Latest"), latest.Timestamp.Local().Format("2006-01-02 15:04"),
			localized(b.cfg.Language, "منبع", "Source"), html.EscapeString(latest.Source))
		if latest.FallbackReason != "" {
			fmt.Fprintf(&sb, "• %s: %s\n",
				localized(b.cfg.Language, "دلیل جایگزین", "Fallback"),
				html.EscapeString(localizeFallbackReason(b.cfg.Language, latest.FallbackReason)))
		}
		if latest.EvidenceConfidence != "" {
			fmt.Fprintf(&sb, "• %s: %s\n",
				localized(b.cfg.Language, "اعتماد شواهد", "Confidence"),
				html.EscapeString(localizeLifecycleState(b.cfg.Language, latest.EvidenceConfidence)))
		}
		sb.WriteString("\n" + html.EscapeString(truncateField(latest.SummaryFA, 2100)))
		if len(reps) > 1 {
			sb.WriteString(localized(b.cfg.Language, "\n\n<b>گزارش‌های قبلی:</b>\n", "\n\n<b>Previous digests:</b>\n"))
			for _, r := range reps[1:] {
				fmt.Fprintf(&sb, "• %s (%s)\n", r.Timestamp.Local().Format("2006-01-02 15:04"), html.EscapeString(r.Source))
			}
		}
	}

	rows := [][]InlineKeyboardButton{
		{button(localized(b.cfg.Language, "🧠 آخرین تحلیل AI", "🧠 Latest AI Report"), "ux:ai"), button(localized(b.cfg.Language, "🔔 اعلان‌ها", "🔔 Notifications"), "ux:notifications")},
		{button(localized(b.cfg.Language, "🔙 اتوپایلت", "🔙 Autopilot"), "ux:autopilot")},
	}
	rows = append(rows, b.uxSectionNavRowsWithStop(m.AutopilotFacts.EmergencyStop)...)
	return boundTelegramHTML(sb.String(), 3900), &InlineKeyboardMarkup{InlineKeyboard: rows}, nil
}

func (b *Bot) uxRepairMenuView(ctx context.Context) (string, *InlineKeyboardMarkup, error) {
	m := b.buildDashboardModel(ctx)
	var sb strings.Builder
	sb.WriteString(localized(b.cfg.Language, "<b>🔧 مرکز تعمیر و تطبیق کنترل‌شده</b>\n\n", "<b>🔧 Bounded Repair & Reconciliation Center</b>\n\n"))
	if m.AutopilotFacts.EmergencyStop {
		sb.WriteString(localized(b.cfg.Language,
			"🛑 <b>توقف اضطراری فعال است:</b> اجرای تعمیرات تا زمان خروج از توقف اضطراری مسدود است.\n\n",
			"🛑 <b>Emergency Stop active:</b> Repair executions are blocked until Emergency Stop is released.\n\n"))
	}
	sb.WriteString(localized(b.cfg.Language,
		"هر اقدام زیر ایمن و محدود به کنترل‌پلین است و پیش از اجرا از شما تایید دوم می‌خواهد:",
		"Each action below is bounded to the control plane and requires explicit second-step confirmation:"))

	var rows [][]InlineKeyboardButton
	for _, a := range repairActions {
		rows = append(rows, []InlineKeyboardButton{
			button(localized(b.cfg.Language, a.LabelFA, a.LabelEN), "ux:repair:confirm:"+a.ID),
		})
	}
	rows = append(rows, []InlineKeyboardButton{
		button(localized(b.cfg.Language, "🛠️ وضعیت نصب", "🛠️ Setup Status"), "ux:setup"),
		button(localized(b.cfg.Language, "📜 گزارش عملیات", "📜 Ops Log"), "ux:ops"),
	})
	rows = append(rows, b.uxSectionNavRowsWithStop(m.AutopilotFacts.EmergencyStop)...)
	return boundTelegramHTML(sb.String(), 3900), &InlineKeyboardMarkup{InlineKeyboard: rows}, nil
}

func (b *Bot) uxRepairConfirmView(ctx context.Context, action string) (string, *InlineKeyboardMarkup, error) {
	spec, ok := findRepairAction(action)
	if !ok {
		return "", nil, fmt.Errorf("unknown repair action %q", action)
	}
	m := b.buildDashboardModel(ctx)
	var sb strings.Builder
	sb.WriteString(localized(b.cfg.Language, "<b>⚠️ تایید اجرای تعمیر کنترل‌پلین</b>\n\n", "<b>⚠️ Confirm Bounded Repair Action</b>\n\n"))
	fmt.Fprintf(&sb, "• %s: <b>%s</b>\n", localized(b.cfg.Language, "عملیات", "Action"), html.EscapeString(localized(b.cfg.Language, spec.LabelFA, spec.LabelEN)))
	fmt.Fprintf(&sb, "• %s\n", html.EscapeString(localized(b.cfg.Language, spec.DescFA, spec.DescEN)))
	if m.AutopilotFacts.EmergencyStop {
		sb.WriteString(localized(b.cfg.Language,
			"\n🛑 توجه: توقف اضطراری هم‌اکنون فعال است و اجرای این تعمیر تا زمان لغو توقف اضطراری رد خواهد شد.",
			"\n🛑 Note: Emergency Stop is active; running this action will be rejected until released."))
	}
	rows := [][]InlineKeyboardButton{
		{button(localized(b.cfg.Language, "✅ تایید و اجرا", "✅ Confirm & Run"), "ux:repair:run:"+spec.ID)},
		{button(localized(b.cfg.Language, "🔙 بازگشت به لیست تعمیرات", "🔙 Back to Repair Menu"), "ux:repair")},
	}
	return boundTelegramHTML(sb.String(), 3900), &InlineKeyboardMarkup{InlineKeyboard: rows}, nil
}

func (b *Bot) uxRepairRun(ctx context.Context, action, actor string) (string, *InlineKeyboardMarkup, error) {
	spec, ok := findRepairAction(action)
	if !ok {
		return "", nil, fmt.Errorf("unknown repair action %q", action)
	}
	m := b.buildDashboardModel(ctx)
	if m.AutopilotFacts.EmergencyStop {
		return "", nil, fmt.Errorf("emergency stop is engaged")
	}

	b.actionMu.Lock()
	defer b.actionMu.Unlock()

	var (
		summary string
		err     error
	)
	if b.deps.Repair != nil {
		rctx, cancel := context.WithTimeout(ctx, 90*time.Second)
		summary, err = b.deps.Repair(rctx, spec.ID)
		cancel()
	} else {
		summary, err = b.runBuiltinRepair(ctx, spec.ID, actor)
	}

	status := "ok"
	if err != nil {
		status = "failed"
		summary = err.Error()
	}
	if b.deps.Store != nil {
		_ = b.deps.Store.RecordMaintenanceEvent(storage.MaintenanceEventRecord{
			Timestamp: time.Now().UTC(),
			Kind:      "tg_repair",
			Target:    spec.ID,
			Status:    status,
			Summary:   truncateField(summary, 240),
			Detail:    "actor=" + sanitizeTGText(actor),
		})
	}
	if err != nil {
		return "", nil, err
	}

	var sb strings.Builder
	sb.WriteString(localized(b.cfg.Language, "<b>✅ تعمیر با موفقیت انجام شد</b>\n\n", "<b>✅ Repair completed</b>\n\n"))
	fmt.Fprintf(&sb, "• %s: <b>%s</b>\n", localized(b.cfg.Language, "عملیات", "Action"), html.EscapeString(localized(b.cfg.Language, spec.LabelFA, spec.LabelEN)))
	fmt.Fprintf(&sb, "• %s: <code>%s</code>\n", localized(b.cfg.Language, "نتیجه", "Result"), html.EscapeString(truncateField(summary, 300)))

	rows := [][]InlineKeyboardButton{
		{button(localized(b.cfg.Language, "🔧 بازگشت به تعمیرات", "🔧 Repair Menu"), "ux:repair"), button(localized(b.cfg.Language, "📜 گزارش عملیات", "📜 Ops Log"), "ux:ops")},
	}
	rows = append(rows, b.uxSectionNavRows(ctx)...)
	return boundTelegramHTML(sb.String(), 3900), &InlineKeyboardMarkup{InlineKeyboard: rows}, nil
}

func (b *Bot) runBuiltinRepair(_ context.Context, action, actor string) (string, error) {
	switch action {
	case "sync_mode":
		if b.deps.Automation == nil {
			return "", fmt.Errorf("automation controller unavailable")
		}
		if b.deps.Store != nil {
			cfgMode := strings.ToLower(strings.TrimSpace(b.deps.AutomationConfig.Mode))
			if cfgMode != "" {
				if err := b.deps.Automation.SetMode(cfgMode, actor); err != nil {
					return "", err
				}
				return "mode synchronized to " + cfgMode, nil
			}
		}
		return "mode=" + b.deps.Automation.CurrentMode(), nil
	case "sweep_nodes":
		if b.deps.Store == nil {
			return "", fmt.Errorf("panel store is unavailable")
		}
		localNodeID := ""
		if b.deps.Config != nil {
			localNodeID = b.deps.Config.Panel.NodeID
		}
		n, err := b.deps.Store.SweepStaleNodesWithPolicy(time.Now().UTC(), localNodeID, storage.NodeStaleThreshold, xuisync.DefaultMinCompatibleNodeVersion)
		if err != nil {
			return "", err
		}
		return fmt.Sprintf("swept %d stale/incompatible node(s)", n), nil
	case "verify_setup":
		snap := lifecycle.EvaluatePlatformHealth(b.effectiveConfig(), b.deps.Store, b.cfg.Version, time.Now().UTC())
		return fmt.Sprintf("overall=%s monitoring=%v approval=%v", snap.OverallState, snap.MonitoringReady, snap.ApprovalReady), nil
	case "reconcile_n8n":
		if b.deps.Store == nil {
			return "", fmt.Errorf("panel store is unavailable")
		}
		n, err := b.deps.Store.RecoverStuckOutbox(time.Now().UTC(), 5*time.Minute)
		if err != nil {
			return "", err
		}
		return fmt.Sprintf("recovered %d outbox dispatch(es)", n), nil
	case "refresh_caps":
		return "", fmt.Errorf("3x-ui runtime client unavailable for capability refresh")
	default:
		return "", fmt.Errorf("unknown repair action %q", action)
	}
}
