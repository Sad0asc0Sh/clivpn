package tgbot

import (
	"context"
	"fmt"
	"html"
	"strconv"
	"strings"
	"time"

	"clivpn/internal/automation"
	"clivpn/internal/benchmark"
	"clivpn/internal/config"
	"clivpn/internal/dashboard"
	"clivpn/internal/orchestration"
)

const settingOperatorObjective = "operator_performance_objective"

func (b *Bot) currentObjective() string {
	if b.deps.Store != nil {
		if v, err := b.deps.Store.Setting(settingOperatorObjective); err == nil {
			switch strings.ToLower(strings.TrimSpace(v)) {
			case config.ObjectiveSpeed, config.ObjectiveGaming, config.ObjectiveBalanced:
				return strings.ToLower(strings.TrimSpace(v))
			}
		}
	}
	switch strings.ToLower(strings.TrimSpace(b.deps.Objective)) {
	case config.ObjectiveSpeed, config.ObjectiveGaming:
		return strings.ToLower(strings.TrimSpace(b.deps.Objective))
	default:
		return config.ObjectiveBalanced
	}
}

func (b *Bot) buildDashboardModel(ctx context.Context) dashboard.Model {
	if b.deps.Dashboard != nil {
		m := b.deps.Dashboard(ctx)
		if m.Version == "" {
			m.Version = b.cfg.Version
		}
		m.Objective = b.currentObjective()
		return m
	}

	var autoFacts dashboard.AutopilotFacts
	autoFacts.Enabled = b.deps.AutomationConfig.Enabled
	autoFacts.Mode = nonEmptyStr(b.deps.AutomationConfig.Mode, automation.ModeShadow)
	if b.deps.Automation != nil {
		rep := b.readinessReport(ctx)
		autoFacts.Mode = rep.Mode.EffectiveMode
		autoFacts.ConfigMode = rep.Mode.ConfigMode
		autoFacts.PersistedMode = rep.Mode.PersistedMode
		autoFacts.ModeMismatch = rep.Mode.Mismatch
		autoFacts.AuthorizationRevoked = rep.Mode.AuthorizationRevoked
		if rep.LastCycleDiagnostic != nil && rep.LastCycleDiagnostic.Failed > 0 {
			autoFacts.LastCycleFailed = rep.LastCycleDiagnostic.Failed
			autoFacts.LastCycleError = rep.LastCycleDiagnostic.SummaryEN
		}
		if st, err := b.deps.Automation.Status(); err == nil {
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
			autoFacts.FrozenServices = st.FrozenServices
			autoFacts.ProtectedInbounds = st.ProtectedInbounds
			autoFacts.ComponentPaused = st.ComponentPaused
			autoFacts.PendingPlans = st.PendingPlans
			autoFacts.ActiveOperations = st.ActiveOperations
		}
	} else if b.deps.Store != nil {
		p := orchestration.ReadPauseFlags(b.deps.Store)
		autoFacts.GlobalPaused = p.Automation
		autoFacts.DNSPaused = p.DNS
		autoFacts.N8NPaused = p.N8N
		if prots, err := b.deps.Store.ListInboundProtections(); err == nil {
			autoFacts.ProtectedInbounds = len(prots)
		}
	}
	rep := b.readinessReport(ctx)
	readFacts := dashboard.ReadinessFacts{
		Evaluated:           true,
		OverallState:        rep.OverallState,
		MonitoringReady:     rep.MonitoringReady,
		ApprovalReady:       rep.ApprovalReady,
		ControlledAutoReady: rep.ControlledAutoReady,
		Authorized:          rep.Mode.Authorized,
		MandatoryMissing:    len(rep.MandatoryMissing),
		OptionalDegraded:    len(rep.OptionalDegraded),
	}

	var n8nFacts dashboard.N8NFacts
	if b.deps.N8NHealth != nil {
		h := b.deps.N8NHealth(ctx)
		n8nFacts = dashboard.N8NFacts{
			Enabled:          h.Enabled,
			Paused:           h.Paused,
			Reachable:        h.Reachable,
			Mode:             nonEmptyStr(b.deps.N8NConfig.Management, "none"),
			BaseURL:          h.BaseURL,
			Version:          b.deps.N8NConfig.ServerVersion,
			Error:            h.Error,
			CheckedAt:        h.CheckedAt,
			OutboxQueued:     h.OutboxQueued,
			OutboxDeadLetter: h.OutboxDeadLetter,
		}
	} else {
		n8nFacts.Enabled = b.deps.N8NConfig.Enabled
		n8nFacts.BaseURL = b.deps.N8NConfig.BaseURL
		n8nFacts.Mode = nonEmptyStr(b.deps.N8NConfig.Management, "none")
	}

	var dnsFacts dashboard.DNSFacts
	dnsFacts.Enabled = b.deps.DNSConfig.Enabled
	dnsFacts.Provider = b.deps.DNSConfig.Provider
	if b.deps.Store != nil {
		if eps, err := b.deps.Store.ListServiceEndpoints(); err == nil {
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

	return dashboard.Build(ctx, dashboard.Sources{
		Version:   b.cfg.Version,
		Mode:      autoFacts.Mode,
		Objective: b.currentObjective(),
		Store:     b.deps.Store,
		Autopilot: autoFacts,
		Readiness: readFacts,
		N8N:       n8nFacts,
		AI: dashboard.AIFacts{
			Enabled:   b.deps.AIConfig.Enabled,
			Provider:  b.deps.AIConfig.APIBaseURL,
			MaxPerDay: b.deps.AIConfig.MaxRequestsPerDay,
		},
		DNS: dnsFacts,
	})
}

func formatISPSummary(cov []dashboard.ISPCoverage, lang string) string {
	if len(cov) == 0 {
		return localized(lang, "بدون داده اپراتور", "no ISP data")
	}
	parts := make([]string, 0, len(cov))
	for _, c := range cov {
		icon := "⚪"
		if c.Coverage == string(benchmark.CoverageVerified) && c.Fresh {
			icon = "🟢"
		} else if c.Coverage == string(benchmark.CoverageMultiAgentPartial) || c.Coverage == string(benchmark.CoverageSingleAgentLimited) || c.Workloads > 0 {
			icon = "🟡"
		}
		parts = append(parts, fmt.Sprintf("%s%s", icon, c.ISP))
	}
	return strings.Join(parts, " ")
}

func (b *Bot) renderUnifiedDashboardText(
	_ context.Context,
	m dashboard.Model,
	verdict string,
	onlineNodes, totalNodes, directInbounds int,
	mcpStatus string,
	alerts int,
) string {
	var sb strings.Builder
	isEN := b.cfg.Language == "en"
	if isEN {
		fmt.Fprintf(&sb, "<b>clivpn %s — Admin Panel</b>\n", html.EscapeString(b.cfg.Version))
	} else {
		fmt.Fprintf(&sb, "<b>clivpn %s — پنل مدیریت یکپارچه</b>\n", html.EscapeString(b.cfg.Version))
	}
	if m.AutopilotFacts.EmergencyStop {
		sb.WriteString(localized(b.cfg.Language,
			"🛑 <b>توقف اضطراری فعال است</b> — تمام تغییرات خودکار متوقف شده‌اند (پایش و بازگشت دستی فعال است).\n",
			"🛑 <b>EMERGENCY STOP ENGAGED</b> — automated changes halted (monitoring & rollback stay active).\n"))
	}
	if verdict != "" {
		sb.WriteString(verdict + "\n")
	}
	sb.WriteString("\n")
	if isEN {
		fmt.Fprintf(&sb, "• Monitoring infra: <b>%s</b> (%s)\n", html.EscapeString(m.Monitoring.State), html.EscapeString(m.Monitoring.Detail))
		fmt.Fprintf(&sb, "• Servers: <b>Nodes online: %d/%d</b> | Direct inbounds: <b>%d</b> | MCP: <b>%s</b>\n", onlineNodes, totalNodes, directInbounds, html.EscapeString(mcpStatus))
		fmt.Fprintf(&sb, "• App health: <b>%s</b> (%s)\n", html.EscapeString(m.AppHealth.State), html.EscapeString(m.AppHealth.Detail))
		fmt.Fprintf(&sb, "• Measurement freshness: <b>%s</b> (%s) | Trust: <b>%s</b> (%s)\n",
			html.EscapeString(m.MeasurementFreshness.State), html.EscapeString(m.MeasurementFreshness.Detail),
			html.EscapeString(m.MeasurementTrust.State), html.EscapeString(m.MeasurementTrust.Detail))
		fmt.Fprintf(&sb, "• Automation readiness: <b>%s</b> | Mode: <code>%s</code> | Objective: <code>%s</code> (%s)\n",
			html.EscapeString(m.AutomationReadiness.State), html.EscapeString(m.Mode), html.EscapeString(m.Objective), html.EscapeString(m.AutomationReadiness.Detail))
		fmt.Fprintf(&sb, "• Incidents: <b>%d</b> | Recovery: %s\n", len(m.Incidents), html.EscapeString(m.Recovery.Detail))
		fmt.Fprintf(&sb, "• Optional integrations: n8n <b>%s</b> | AI <b>%s</b>\n", html.EscapeString(m.N8N.State), html.EscapeString(m.AI.State))
		if m.Quality.DownloadMbps != nil || m.Quality.UploadMbps != nil {
			dl, ul := 0.0, 0.0
			if m.Quality.DownloadMbps != nil {
				dl = *m.Quality.DownloadMbps
			}
			if m.Quality.UploadMbps != nil {
				ul = *m.Quality.UploadMbps
			}
			fmt.Fprintf(&sb, "• Quality (measured): ⬇️ %.1f / ⬆️ %.1f Mbps (%d samples)\n", dl, ul, m.Quality.Samples)
		} else {
			fmt.Fprintf(&sb, "• Quality: unmeasured (evidence=<code>%s</code>)\n", html.EscapeString(m.Quality.Grade))
		}
		fmt.Fprintf(&sb, "• ISPs: %s | Alerts (24h): <b>%d</b>", html.EscapeString(formatISPSummary(m.ISPCoverage, "en")), alerts)
	} else {
		fmt.Fprintf(&sb, "• زیرساخت پایش: <b>%s</b> (%s)\n", html.EscapeString(m.Monitoring.State), html.EscapeString(m.Monitoring.Detail))
		fmt.Fprintf(&sb, "• سرورها: <b>%d از %d آنلاین</b> | اینباند Direct: <b>%d</b> | MCP: <b>%s</b>\n", onlineNodes, totalNodes, directInbounds, html.EscapeString(mcpStatus))
		fmt.Fprintf(&sb, "• سلامت واقعی سرویس/اپ: <b>%s</b> (%s)\n", html.EscapeString(m.AppHealth.State), html.EscapeString(m.AppHealth.Detail))
		fmt.Fprintf(&sb, "• تازگی شواهد: <b>%s</b> | اعتبار و انتساب: <b>%s</b> (%s)\n",
			html.EscapeString(m.MeasurementFreshness.State), html.EscapeString(m.MeasurementTrust.State), html.EscapeString(m.MeasurementTrust.Detail))
		fmt.Fprintf(&sb, "• آمادگی اتوپایلت: <b>%s</b> | حالت: <code>%s</code> | هدف: <code>%s</code>\n",
			html.EscapeString(m.AutomationReadiness.State), html.EscapeString(m.Mode), html.EscapeString(m.Objective))
		fmt.Fprintf(&sb, "• حوادث باز: <b>%d</b> | نتیجه بازیابی: %s\n", len(m.Incidents), html.EscapeString(m.Recovery.Detail))
		fmt.Fprintf(&sb, "• یکپارچه‌سازی (اختیاری): n8n <b>%s</b> | AI <b>%s</b>\n", html.EscapeString(m.N8N.State), html.EscapeString(m.AI.State))
		if m.Quality.DownloadMbps != nil || m.Quality.UploadMbps != nil {
			dl, ul := 0.0, 0.0
			if m.Quality.DownloadMbps != nil {
				dl = *m.Quality.DownloadMbps
			}
			if m.Quality.UploadMbps != nil {
				ul = *m.Quality.UploadMbps
			}
			fmt.Fprintf(&sb, "• کیفیت واقعی (دانلود/آپلود): ⬇️ %.1f / ⬆️ %.1f Mbps (%d نمونه)\n", dl, ul, m.Quality.Samples)
		} else {
			fmt.Fprintf(&sb, "• کیفیت دانلود/آپلود: فاقد اندازه‌گیری واقعی تازه (شواهد: <code>%s</code>)\n", html.EscapeString(m.Quality.Grade))
		}
		fmt.Fprintf(&sb, "• پوشش ۴ اپراتور: %s | هشدار ۲۴ساعت: <b>%d</b>", html.EscapeString(formatISPSummary(m.ISPCoverage, "fa")), alerts)
	}
	if len(m.RecentRecoveries) > 0 {
		latest := m.RecentRecoveries[0]
		fmt.Fprintf(&sb, "\n• %s: <code>%s</code> (%s)",
			localized(b.cfg.Language, "آخرین بازیابی", "Latest recovery"),
			html.EscapeString(latest.Status), html.EscapeString(latest.ServiceID))
	}
	if len(m.Attention) > 0 {
		sb.WriteString(localized(b.cfg.Language, "\n\n<b>⚠️ موارد نیازمند توجه:</b>\n", "\n\n<b>⚠️ Attention required:</b>\n"))
		limit := 3
		if len(m.Attention) < limit {
			limit = len(m.Attention)
		}
		for i := 0; i < limit; i++ {
			fmt.Fprintf(&sb, "• %s\n", html.EscapeString(m.Attention[i].Detail))
		}
	}
	return strings.TrimSpace(sb.String())
}

func (b *Bot) persistentStopButton(ctx context.Context) InlineKeyboardButton {
	m := b.buildDashboardModel(ctx)
	if m.AutopilotFacts.EmergencyStop {
		return button(localized(b.cfg.Language, "▶️ خروج از توقف اضطراری", "▶️ Release Emergency Stop"), "ux:estop:release_confirm")
	}
	return button(localized(b.cfg.Language, "🛑 توقف اضطراری", "🛑 Emergency Stop"), "ux:estop:confirm")
}

func (b *Bot) uxSectionNavRows(ctx context.Context) [][]InlineKeyboardButton {
	return [][]InlineKeyboardButton{
		{
			button(localized(b.cfg.Language, "🏠 بازگشت به داشبورد", "🏠 Dashboard"), "ux:dash"),
			b.persistentStopButton(ctx),
		},
	}
}

func (b *Bot) handleMilestone6Callback(ctx context.Context, chatID int64, messageID int, data string) error {
	actor := fmt.Sprintf("tg-admin:%d", chatID)
	var (
		text     string
		keyboard *InlineKeyboardMarkup
		err      error
	)
	switch {
	case data == "ux:dash":
		text, keyboard, err = b.dashboard(ctx)
	case data == "ux:autopilot":
		text, keyboard, err = b.uxAutopilotView(ctx)
	case data == "ux:infra":
		text, keyboard, err = b.uxInfraView(ctx)
	case data == "ux:isp":
		text, keyboard, err = b.uxISPView(ctx)
	case data == "ux:ops":
		text, keyboard, err = b.uxOpsView(ctx)
	case data == "ux:settings":
		text, keyboard, err = b.uxSettingsView(ctx)
	case data == "ux:advanced":
		text, keyboard, err = b.uxAdvancedView(ctx)
	case data == "ux:estop:confirm":
		text, keyboard, err = b.uxEmergencyConfirmView(ctx)
	case data == "ux:estop:engage":
		if b.deps.Automation != nil {
			err = b.deps.Automation.EngageEmergencyStop(actor, "telegram emergency stop")
		} else if b.deps.Store != nil {
			if serr := b.deps.Store.SetSetting(automation.SettingAutomationPaused, "true"); serr != nil {
				err = serr
			} else if serr := b.deps.Store.SetSetting(automation.SettingDNSPaused, "true"); serr != nil {
				err = serr
			} else if serr := b.deps.Store.SetSetting(automation.SettingN8NPaused, "true"); serr != nil {
				err = serr
			}
		} else {
			err = fmt.Errorf("automation controller unavailable")
		}
		if err == nil {
			text, keyboard, err = b.dashboard(ctx)
		}
	case data == "ux:estop:release_confirm":
		text, keyboard, err = b.uxEmergencyReleaseConfirmView(ctx)
	case data == "ux:estop:release":
		if b.deps.Automation == nil {
			err = fmt.Errorf("automation controller unavailable")
		} else {
			err = b.deps.Automation.ReleaseEmergencyStop(actor, true)
			if err == nil {
				text, keyboard, err = b.dashboard(ctx)
			}
		}
	case strings.HasPrefix(data, "ux:obj:"):
		obj := strings.TrimPrefix(data, "ux:obj:")
		switch obj {
		case config.ObjectiveBalanced, config.ObjectiveSpeed, config.ObjectiveGaming:
			if b.deps.Store == nil {
				err = fmt.Errorf("panel store is unavailable")
			} else if serr := b.deps.Store.SetSetting(settingOperatorObjective, obj); serr != nil {
				err = serr
			} else {
				text, keyboard, err = b.uxSettingsView(ctx)
			}
		default:
			err = fmt.Errorf("invalid objective %q", obj)
		}
	case strings.HasPrefix(data, "ux:protect:") || strings.HasPrefix(data, "ux:unprotect:"):
		if b.deps.Automation == nil {
			err = fmt.Errorf("automation controller unavailable")
		} else {
			protect := strings.HasPrefix(data, "ux:protect:")
			rest := strings.TrimPrefix(strings.TrimPrefix(data, "ux:protect:"), "ux:unprotect:")
			parts := strings.SplitN(rest, ":", 2)
			if len(parts) != 2 {
				err = fmt.Errorf("invalid inbound reference")
			} else if id, perr := strconv.Atoi(parts[1]); perr != nil || id <= 0 {
				err = fmt.Errorf("invalid inbound id")
			} else {
				if protect {
					err = b.deps.Automation.ProtectInbound(parts[0], id, "protected via Telegram admin", actor)
				} else {
					err = b.deps.Automation.UnprotectInbound(parts[0], id, actor)
				}
				if err == nil {
					text, keyboard, err = b.uxInfraView(ctx)
				}
			}
		}
	default:
		err = fmt.Errorf("unknown callback")
	}
	if err != nil {
		msg := localizeAutomationError(b.cfg.Language, err)
		title := localized(b.cfg.Language, "<b>⚠️ عملیات ناموفق بود</b>\n", "<b>⚠️ Operation failed</b>\n")
		return b.reply(ctx, chatID, messageID, title+html.EscapeString(msg), backKeyboard(b.cfg.Language), nil)
	}
	return b.reply(ctx, chatID, messageID, text, keyboard, nil)
}

func (b *Bot) uxAutopilotView(ctx context.Context) (string, *InlineKeyboardMarkup, error) {
	m := b.buildDashboardModel(ctx)
	rep := b.readinessReport(ctx)
	var sb strings.Builder
	sb.WriteString(localized(b.cfg.Language, "<b>🤖 اتوپایلت هوشمند و بازیابی سرویس</b>\n\n", "<b>🤖 Smart Autopilot & Service Recovery</b>\n\n"))
	fmt.Fprintf(&sb, "• %s: <code>%s</code> | %s: <b>%s</b>\n",
		localized(b.cfg.Language, "حالت فعال", "Effective mode"), html.EscapeString(rep.Mode.EffectiveMode),
		localized(b.cfg.Language, "وضعیت کلی", "Readiness"), html.EscapeString(readinessStateLabelFA(rep.OverallState)))
	fmt.Fprintf(&sb, "• %s: <code>%v</code> | %s: <code>%v</code> | <code>controlled_auto</code>: <code>%v</code>\n",
		localized(b.cfg.Language, "پایش قطعی", "Monitoring"), rep.MonitoringReady,
		localized(b.cfg.Language, "تایید دستی", "Approval"), rep.ApprovalReady, rep.ControlledAutoReady)
	fmt.Fprintf(&sb, "• %s: <b>%d</b> | %s: <b>%d</b> | %s: <b>%d</b>\n",
		localized(b.cfg.Language, "حوادث باز", "Open incidents"), len(m.Incidents),
		localized(b.cfg.Language, "طرح‌های در انتظار تایید", "Pending plans"), m.AutopilotFacts.PendingPlans,
		localized(b.cfg.Language, "عملیات فعال", "Active ops"), m.AutopilotFacts.ActiveOperations)
	fmt.Fprintf(&sb, "• DNS: <b>%s</b> | %s: n8n <b>%s</b>, AI <b>%s</b>\n",
		html.EscapeString(m.DNS.State), localized(b.cfg.Language, "اختیاری", "Optional"),
		html.EscapeString(m.N8N.State), html.EscapeString(m.AI.State))
	if rep.Mode.AuthorizationRevoked || rep.Mode.Mismatch {
		fmt.Fprintf(&sb, "⚠️ %s\n", html.EscapeString(rep.Mode.ReasonFA))
	}
	if !rep.ControlledAutoReady && len(rep.MandatoryMissingFA) > 0 {
		fmt.Fprintf(&sb, "🔒 <b>پیش‌نیاز ناقص برای controlled_auto (%d):</b> %s\n", len(rep.MandatoryMissingFA), html.EscapeString(rep.MandatoryMissingFA[0]))
	}
	if rep.LastCycleDiagnostic != nil && rep.LastCycleDiagnostic.Failed > 0 {
		fmt.Fprintf(&sb, "⚠️ <b>خطای آخرین چرخه پایش:</b> %s\n", html.EscapeString(rep.LastCycleDiagnostic.SummaryFA))
	}

	pauseBtn := button(localized(b.cfg.Language, "⏸️ توقف موقت اتوپایلت", "⏸️ Pause Autopilot"), "auto:pause:global")
	if m.AutopilotFacts.GlobalPaused {
		pauseBtn = button(localized(b.cfg.Language, "▶️ ادامه اتوپایلت", "▶️ Resume Autopilot"), "auto:resume:global")
	}
	rows := [][]InlineKeyboardButton{
		{button(localized(b.cfg.Language, "📋 صف تایید طرح‌ها", "📋 Approval Queue"), "auto:plans"), button(localized(b.cfg.Language, "🚨 حوادث باز", "🚨 Incidents"), "auto:incidents")},
		{button(localized(b.cfg.Language, "🌐 سرویس‌ها و DNS", "🌐 DNS & Services"), "auto:dns"), button(localized(b.cfg.Language, "🤖 تحلیل مشورتی AI", "🤖 AI Brief"), "ai")},
		{pauseBtn, button(localized(b.cfg.Language, "🎛️ تغییر حالت سیاست", "🎛️ Policy Mode"), "auto:mode")},
	}
	rows = append(rows, b.uxSectionNavRows(ctx)...)
	return sb.String(), &InlineKeyboardMarkup{InlineKeyboard: rows}, nil
}

func (b *Bot) uxInfraView(ctx context.Context) (string, *InlineKeyboardMarkup, error) {
	if b.deps.Store == nil {
		return "", nil, fmt.Errorf("panel store is unavailable")
	}
	nodes, _ := b.deps.Store.Nodes()
	inbs, _ := b.deps.Store.Inbounds()
	prots, _ := b.deps.Store.ListInboundProtections()
	protMap := map[string]bool{}
	for _, p := range prots {
		protMap[fmt.Sprintf("%s|%d", p.NodeID, p.InboundID)] = true
	}

	var sb strings.Builder
	sb.WriteString(localized(b.cfg.Language, "<b>🖥️ اینباندها، سرورها و قفل‌های حفاظتی</b>\n\n", "<b>🖥️ Inbounds, Servers & Protection Locks</b>\n\n"))
	online := 0
	now := time.Now()
	for _, n := range nodes {
		if n.Online && now.Sub(n.LastHeartbeat) < 3*time.Minute {
			online++
		}
	}
	fmt.Fprintf(&sb, "• %s: <b>%d/%d</b> | %s: <b>%d</b>\n",
		localized(b.cfg.Language, "سرورهای آنلاین", "Online servers"), online, len(nodes),
		localized(b.cfg.Language, "اینباندهای قفل‌شده", "Protected inbounds"), len(prots))

	var rows [][]InlineKeyboardButton
	for _, ib := range inbs {
		key := fmt.Sprintf("%s|%d", ib.NodeID, ib.ID)
		isProt := protMap[key]
		badge := "🔓"
		if isProt {
			badge = "🔒"
		}
		fmt.Fprintf(&sb, "%s <b>%s</b> (%s+%s:%d)\n", badge, html.EscapeString(b.routeDisplay(ib.NodeID, ib.ID)), html.EscapeString(ib.Protocol), html.EscapeString(ib.Transport), ib.Port)
		if b.deps.Automation != nil && len(rows) < 4 {
			if isProt {
				rows = append(rows, []InlineKeyboardButton{button(localized(b.cfg.Language, "🔓 آزادسازی ", "🔓 Unprotect ")+b.routeDisplay(ib.NodeID, ib.ID), fmt.Sprintf("ux:unprotect:%s:%d", ib.NodeID, ib.ID))})
			} else {
				rows = append(rows, []InlineKeyboardButton{button(localized(b.cfg.Language, "🔒 محافظت ", "🔒 Protect ")+b.routeDisplay(ib.NodeID, ib.ID), fmt.Sprintf("ux:protect:%s:%d", ib.NodeID, ib.ID))})
			}
		}
	}
	rows = append(rows,
		[]InlineKeyboardButton{button(localized(b.cfg.Language, "🔧 طرح‌های ضد-DPI", "🔧 Anti-DPI Plans"), "plan"), button(localized(b.cfg.Language, "🔄 سینک 3x-ui", "🔄 Sync 3x-ui"), "sync")},
		[]InlineKeyboardButton{button(localized(b.cfg.Language, "🖥️ جزئیات سرورها", "🖥️ Nodes"), "nodes"), button(localized(b.cfg.Language, "🛡️ وضعیت Probing", "🛡️ Probing"), "probes")},
	)
	rows = append(rows, b.uxSectionNavRows(ctx)...)
	return sb.String(), &InlineKeyboardMarkup{InlineKeyboard: rows}, nil
}

func (b *Bot) uxISPView(ctx context.Context) (string, *InlineKeyboardMarkup, error) {
	m := b.buildDashboardModel(ctx)
	var sb strings.Builder
	sb.WriteString(localized(b.cfg.Language, "<b>📡 کیفیت اپراتورها و شواهد عملکردی</b>\n\n", "<b>📡 ISP Performance Quality & Evidence</b>\n\n"))
	fmt.Fprintf(&sb, "• %s: <code>%s</code> | %s: <code>%s</code>\n",
		localized(b.cfg.Language, "هدف عملکردی", "Objective"), html.EscapeString(m.Objective),
		localized(b.cfg.Language, "درجه شواهد بنچمارک", "Benchmark evidence grade"), html.EscapeString(m.Quality.Grade))
	if m.Quality.DownloadMbps != nil || m.Quality.UploadMbps != nil {
		dl, ul := 0.0, 0.0
		if m.Quality.DownloadMbps != nil {
			dl = *m.Quality.DownloadMbps
		}
		if m.Quality.UploadMbps != nil {
			ul = *m.Quality.UploadMbps
		}
		fmt.Fprintf(&sb, "• ⬇️ Download: <b>%.2f Mbps</b> | ⬆️ Upload: <b>%.2f Mbps</b> (%s)\n", dl, ul, html.EscapeString(m.Quality.Cohort))
	} else {
		sb.WriteString(localized(b.cfg.Language,
			"• اندازه‌گیری مستقل دانلود/آپلود معتبری هنوز موجود نیست (شواهد کافی ثبت نشده است).\n",
			"• No independent real-runtime download/upload measurement available yet.\n"))
	}
	sb.WriteString(localized(b.cfg.Language, "\n<b>پوشش ۴ اپراتور اصلی:</b>\n", "\n<b>Coverage across 4 target ISPs:</b>\n"))
	for _, c := range m.ISPCoverage {
		fmt.Fprintf(&sb, "• <b>%s</b>: <code>%s</code> (%s | %d agents)\n",
			html.EscapeString(c.ISP), html.EscapeString(c.Coverage), html.EscapeString(c.Quality), c.VerifiedAgents)
	}
	rows := [][]InlineKeyboardButton{
		{button("📊 ماتریس سلامت", "matrix"), button("⬇️⬆️ دانلود و آپلود", "updown")},
		{button("📍 مقایسه لوکیشن‌ها", "locations"), button("🎮 کیفیت Gaming", "bench:gaming")},
		{button("🛡️ اعتبار داده‌ها", "bench:validity"), button("🧬 آزمایشگاه ایزوله", "m3:menu")},
	}
	rows = append(rows, b.uxSectionNavRows(ctx)...)
	return sb.String(), &InlineKeyboardMarkup{InlineKeyboard: rows}, nil
}

func (b *Bot) uxOpsView(ctx context.Context) (string, *InlineKeyboardMarkup, error) {
	m := b.buildDashboardModel(ctx)
	var sb strings.Builder
	sb.WriteString(localized(b.cfg.Language, "<b>📜 گزارش یکپارچه عملیات و رویدادها</b>\n\n", "<b>📜 Unified Operations & Audit Log</b>\n\n"))
	if len(m.RecentRecoveries) == 0 {
		sb.WriteString(localized(b.cfg.Language, "• عملیات بازیابی DNS ثبت نشده است.\n", "• No DNS recovery operations recorded.\n"))
	} else {
		sb.WriteString(localized(b.cfg.Language, "<b>بازیابی‌های اخیر:</b>\n", "<b>Recent Recoveries:</b>\n"))
		for _, r := range m.RecentRecoveries {
			fmt.Fprintf(&sb, "• <code>%s</code> | %s | <b>%s</b> (rollback=%v)\n",
				html.EscapeString(r.OperationID), html.EscapeString(r.ServiceID), html.EscapeString(r.Status), r.RollbackVerified)
		}
	}
	if b.deps.Store != nil {
		if alerts, err := b.deps.Store.Alerts(4); err == nil && len(alerts) > 0 {
			sb.WriteString(localized(b.cfg.Language, "\n<b>هشدارهای اخیر:</b>\n", "\n<b>Recent Alerts:</b>\n"))
			for _, a := range alerts {
				fmt.Fprintf(&sb, "• [%s] %s\n", html.EscapeString(a.Kind), html.EscapeString(orchestration.RedactString(a.Message)))
			}
		}
		if aud, err := b.deps.Store.ListAutomationAuditEvents(5); err == nil && len(aud) > 0 {
			sb.WriteString(localized(b.cfg.Language, "\n<b>ممیزی کنترل‌پلین:</b>\n", "\n<b>Control-Plane Audit:</b>\n"))
			for _, ev := range aud {
				fmt.Fprintf(&sb, "• <code>%s</code> [%s] %s\n", html.EscapeString(ev.EventType), html.EscapeString(ev.Actor), html.EscapeString(orchestration.RedactString(ev.Summary)))
			}
		}
	}
	rows := [][]InlineKeyboardButton{
		{button(localized(b.cfg.Language, "🔔 تمام هشدارها", "🔔 Alerts"), "alerts"), button(localized(b.cfg.Language, "📜 تاریخچه رمدیاسیون", "📜 Remediation History"), "history")},
		{button(localized(b.cfg.Language, "📋 گزارش ممیزی کامل", "📋 Full Audit Log"), "auto:audit"), button(localized(b.cfg.Language, "🔄 بازگردانی وضعیت", "🔄 Reconcile"), "reconcile")},
	}
	rows = append(rows, b.uxSectionNavRows(ctx)...)
	return sb.String(), &InlineKeyboardMarkup{InlineKeyboard: rows}, nil
}

func (b *Bot) uxSettingsView(ctx context.Context) (string, *InlineKeyboardMarkup, error) {
	m := b.buildDashboardModel(ctx)
	obj := b.currentObjective()
	var sb strings.Builder
	sb.WriteString(localized(b.cfg.Language, "<b>⚙️ تنظیمات ساده اپراتور</b>\n\n", "<b>⚙️ Simplified Operator Settings</b>\n\n"))
	fmt.Fprintf(&sb, "1️⃣ %s: <code>%s</code>\n", localized(b.cfg.Language, "حالت اتوپایلت", "Automation mode"), html.EscapeString(m.Mode))
	if m.AutopilotFacts.AuthorizationRevoked {
		sb.WriteString(localized(b.cfg.Language, "⚠️ مجوز controlled_auto حذف شده و حالت به approval تنزل یافته است.\n", "⚠️ controlled_auto authorization revoked; downgraded to approval.\n"))
	} else if m.AutopilotFacts.ModeMismatch {
		fmt.Fprintf(&sb, "⚠️ %s: config=<code>%s</code> vs sqlite=<code>%s</code>\n",
			localized(b.cfg.Language, "عدم تطابق حالت", "Mode mismatch"),
			html.EscapeString(m.AutopilotFacts.ConfigMode), html.EscapeString(m.AutopilotFacts.PersistedMode))
	}
	fmt.Fprintf(&sb, "2️⃣ %s: <code>%s</code>\n", localized(b.cfg.Language, "هدف عملکردی", "Objective"), html.EscapeString(obj))
	fmt.Fprintf(&sb, "3️⃣ %s: <b>%s</b> (%s)\n", localized(b.cfg.Language, "هوش مصنوعی (فقط مشورتی)", "AI Supervisor (advisory)"), html.EscapeString(m.AI.State), html.EscapeString(m.AI.Detail))
	fmt.Fprintf(&sb, "4️⃣ %s: <b>%s</b> (%s)\n", localized(b.cfg.Language, "اتصال n8n", "n8n Connection"), html.EscapeString(m.N8N.State), html.EscapeString(m.N8N.Detail))
	fmt.Fprintf(&sb, "5️⃣ %s: %s\n", localized(b.cfg.Language, "قفل‌های دستی و ایمنی", "Manual Locks"), html.EscapeString(m.Locks.Detail))
	fmt.Fprintf(&sb, "6️⃣ %s: stopped=%v global_pause=%v dns_pause=%v", localized(b.cfg.Language, "وضعیت توقف اضطراری", "Emergency Pause"), m.AutopilotFacts.EmergencyStop, m.AutopilotFacts.GlobalPaused, m.AutopilotFacts.DNSPaused)

	objBtn := func(id, fa, en string) InlineKeyboardButton {
		lbl := localized(b.cfg.Language, fa, en)
		if obj == id {
			lbl = "✓ " + lbl
		}
		return button(lbl, "ux:obj:"+id)
	}
	rows := [][]InlineKeyboardButton{
		{objBtn(config.ObjectiveBalanced, "⚖️ متعادل", "⚖️ Balanced"), objBtn(config.ObjectiveSpeed, "⚡ سرعت", "⚡ Speed"), objBtn(config.ObjectiveGaming, "🎮 گیمینگ", "🎮 Gaming")},
		{button(localized(b.cfg.Language, "🎛️ حالت اتوپایلت", "🎛️ Autopilot Mode"), "auto:mode"), button(localized(b.cfg.Language, "🔗 جزئیات n8n", "🔗 n8n Status"), "auto:n8n")},
		{button(localized(b.cfg.Language, "🔬 عیب‌یابی فنی و کرنل (پیشرفته)", "🔬 Advanced Diagnostics & Kernel"), "ux:advanced")},
	}
	rows = append(rows, b.uxSectionNavRows(ctx)...)
	return sb.String(), &InlineKeyboardMarkup{InlineKeyboard: rows}, nil
}

func (b *Bot) uxAdvancedView(ctx context.Context) (string, *InlineKeyboardMarkup, error) {
	var sb strings.Builder
	sb.WriteString(localized(b.cfg.Language,
		"<b>🔬 نمای پیشرفته و ابزارهای عیب‌یابی فنی</b>\n\nدسترسی به عیب‌یابی سیستم، تنظیم کرنل، رجیستری قابلیت‌ها، آزمایشگاه ایزوله و وضعیت n8n:",
		"<b>🔬 Advanced Diagnostics & Subsystem Tools</b>\n\nContextual access to system doctor, kernel sysctl, capability registry, isolated lab, and n8n internals:"))
	rows := [][]InlineKeyboardButton{
		{button(localized(b.cfg.Language, "🩺 دکتر سیستم (Doctor)", "🩺 System Doctor"), "doctor"), button(localized(b.cfg.Language, "⚙️ کرنل (BBR)", "⚙️ Kernel (BBR)"), "kernel")},
		{button(localized(b.cfg.Language, "🧪 بنچمارک و منابع", "🧪 Benchmark Menu"), "bench:menu"), button(localized(b.cfg.Language, "🧬 رجیستری و آزمایشگاه", "🧬 Capability & Lab"), "m3:menu")},
		{button(localized(b.cfg.Language, "🔗 وضعیت n8n", "🔗 n8n Details"), "auto:n8n"), button(localized(b.cfg.Language, "🔒 وضعیت ایمنی MCP", "🔒 Safety Status"), "safety")},
		{button(localized(b.cfg.Language, "🔙 بازگشت به تنظیمات", "🔙 Back to Settings"), "ux:settings"), button(localized(b.cfg.Language, "🏠 داشبورد", "🏠 Dashboard"), "ux:dash")},
	}
	return sb.String(), &InlineKeyboardMarkup{InlineKeyboard: rows}, nil
}

func (b *Bot) uxEmergencyConfirmView(_ context.Context) (string, *InlineKeyboardMarkup, error) {
	text := localized(b.cfg.Language,
		"<b>🛑 تایید توقف اضطراری سراسری</b>\n\nبا فعال‌سازی توقف اضطراری:\n• تمام تغییرات خودکار DNS و اینباندها (MCP/Remediation/n8n/Benchmark) فوراً متوقف می‌شوند.\n• پایش سلامت، گزارش فقط-خواندنی و بازگشت دستی (Rollback) فعال باقی می‌مانند.\n\nآیا مطمئن هستید؟",
		"<b>🛑 Confirm Global Emergency Stop</b>\n\nEngaging Emergency Stop immediately halts all automated DNS, remediation, benchmark scheduler, and n8n mutations while keeping monitoring and manual rollback active.\n\nProceed?")
	kb := &InlineKeyboardMarkup{InlineKeyboard: [][]InlineKeyboardButton{
		{button(localized(b.cfg.Language, "🛑 تایید و توقف فوری", "🛑 Confirm Emergency Stop"), "ux:estop:engage")},
		{button(localized(b.cfg.Language, "🔙 انصراف و بازگشت", "🔙 Cancel"), "ux:dash")},
	}}
	return text, kb, nil
}

func (b *Bot) uxEmergencyReleaseConfirmView(_ context.Context) (string, *InlineKeyboardMarkup, error) {
	text := localized(b.cfg.Language,
		"<b>▶️ خروج از توقف اضطراری</b>\n\nپس از خروج، وضعیت توقف قبلی هر زیرسیستم دقیقاً به حالت پیش از توقف اضطراری بازمی‌گردد (توقف‌های دستی قبلی همچنان حفظ می‌شوند).\n\nآیا خروج را تایید می‌کنید؟",
		"<b>▶️ Confirm Emergency Stop Release</b>\n\nReleasing Emergency Stop restores prior pause flags for each subsystem without lifting manually set pauses.\n\nConfirm release?")
	kb := &InlineKeyboardMarkup{InlineKeyboard: [][]InlineKeyboardButton{
		{button(localized(b.cfg.Language, "✅ تایید خروج از توقف اضطراری", "✅ Confirm Release"), "ux:estop:release")},
		{button(localized(b.cfg.Language, "🔙 بازگشت به داشبورد", "🔙 Back to Dashboard"), "ux:dash")},
	}}
	return text, kb, nil
}
