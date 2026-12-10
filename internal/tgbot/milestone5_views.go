package tgbot

import (
	"context"
	"errors"
	"fmt"
	"html"
	"strings"
	"time"

	"clivpn/internal/automation"
	"clivpn/internal/config"
	"clivpn/internal/orchestration"
	"clivpn/internal/storage"
)

func milestone5MenuKeyboard(lang string, state automation.SafetyState) *InlineKeyboardMarkup {
	pGlobalLbl := localized(lang, "⏸️ توقف سراسری", "⏸️ Pause Global")
	pGlobalCB := "auto:pause:global"
	if state.GlobalPaused {
		pGlobalLbl = localized(lang, "▶️ ادامه سراسری", "▶️ Resume Global")
		pGlobalCB = "auto:resume:global"
	}
	pDNSLbl := localized(lang, "⏸️ توقف DNS", "⏸️ Pause DNS")
	pDNSCB := "auto:pause:dns"
	if state.DNSPaused {
		pDNSLbl = localized(lang, "▶️ ادامه DNS", "▶️ Resume DNS")
		pDNSCB = "auto:resume:dns"
	}
	pN8NLbl := localized(lang, "⏸️ توقف n8n", "⏸️ Pause n8n")
	pN8NCB := "auto:pause:n8n"
	if state.N8NPaused {
		pN8NLbl = localized(lang, "▶️ ادامه n8n", "▶️ Resume n8n")
		pN8NCB = "auto:resume:n8n"
	}
	return &InlineKeyboardMarkup{InlineKeyboard: [][]InlineKeyboardButton{
		{button(localized(lang, "🛰️ مرکز کنترل پیوسته فاز ۱۱", "🛰️ Continuous Reliability Center"), "auto:phase11")},
		{button(localized(lang, "🚨 حوادث باز", "🚨 Open Incidents"), "auto:incidents"), button(localized(lang, "📋 طرح‌های تایید و بازیابی", "📋 Recovery Plans"), "auto:plans")},
		{button(localized(lang, "🌐 سلامت سرویس و DNS", "🌐 DNS & Endpoints"), "auto:dns"), button(localized(lang, "🔗 وضعیت n8n و گردش‌کار", "🔗 n8n Orchestration"), "auto:n8n")},
		{button(localized(lang, "⚙️ حالت سیاست اتوماسیون", "⚙️ Policy Mode"), "auto:mode"), button(localized(lang, "📜 گزارش ممیزی و تاریخچه", "📜 Audit & Ops"), "auto:audit")},
		{button(pGlobalLbl, pGlobalCB), button(pDNSLbl, pDNSCB), button(pN8NLbl, pN8NCB)},
		{button(localized(lang, "🏠 منوی اصلی", "🏠 Main Menu"), "menu"), button(localized(lang, "♻️ بروزرسانی", "♻️ Refresh"), "auto:menu")},
	}}
}

func milestone5BackKeyboard(lang, refresh string) *InlineKeyboardMarkup {
	return &InlineKeyboardMarkup{InlineKeyboard: [][]InlineKeyboardButton{
		{button(localized(lang, "🤖 اتوپایلت هوشمند", "🤖 Smart Autopilot"), "ux:autopilot"), button(localized(lang, "♻️ بروزرسانی", "♻️ Refresh"), refresh)},
		{button(localized(lang, "🏠 بازگشت به داشبورد", "🏠 Dashboard"), "ux:dash")},
	}}
}

func (b *Bot) handleMilestone5Callback(ctx context.Context, chatID int64, messageID int, data string) error {
	actor := fmt.Sprintf("tg-admin:%d", chatID)
	var (
		text     string
		keyboard *InlineKeyboardMarkup
		err      error
	)
	switch {
	case data == "auto:menu":
		text, keyboard, err = b.autoMenuView(ctx)
	case data == "auto:phase11":
		text, keyboard, err = b.autoPhase11View(ctx)
	case data == "auto:incidents":
		text, keyboard, err = b.autoIncidentsView(ctx)
	case data == "auto:plans":
		text, keyboard, err = b.autoPlansView(ctx)
	case data == "auto:dns":
		text, keyboard, err = b.autoDNSView(ctx)
	case data == "auto:inventory":
		text, keyboard, err = b.autoInventoryView(ctx)
	case data == "auto:n8n":
		text, keyboard, err = b.autoN8NView(ctx)
	case data == "auto:n8n:requeue":
		var n int
		var rerr error
		if b.deps.N8NRequeue != nil {
			n, rerr = b.deps.N8NRequeue(ctx, actor)
		} else if b.deps.Store != nil {
			n, rerr = b.deps.Store.RequeueAllDeadLetters(100, "", time.Now().UTC())
			if rerr == nil && n > 0 {
				_ = b.deps.Store.InsertAutomationAuditEvent(storage.AutomationAuditEvent{
					EventID:   fmt.Sprintf("aud-%d", time.Now().UTC().UnixNano()),
					Actor:     actor,
					EventType: "n8n_dead_letter_requeued",
					Summary:   fmt.Sprintf("requeued %d dead-lettered n8n outbox item(s)", n),
					CreatedAt: time.Now().UTC(),
				})
			}
		} else {
			rerr = fmt.Errorf("n8n store is unavailable")
		}
		notice := ""
		if rerr != nil {
			notice = "⚠️ " + html.EscapeString(sanitizeTGText(rerr.Error()))
		} else {
			notice = localized(b.cfg.Language,
				fmt.Sprintf("♻️ تعداد <b>%d</b> مورد ناموفق دائمی دوباره به صف ارسال بازگردانده شد.", n),
				fmt.Sprintf("♻️ Requeued <b>%d</b> dead-lettered outbox item(s).", n))
		}
		text, keyboard, err = b.autoN8NViewWithNotice(ctx, notice)
	case data == "auto:n8n:flush":
		if b.deps.N8NFlush == nil {
			text, keyboard, err = b.autoN8NViewWithNotice(ctx, localized(b.cfg.Language,
				"⚠️ سرویس ارسال صف n8n در این نشست متصل نیست.",
				"⚠️ Outbox flush dispatcher is unavailable in this session."))
		} else {
			sentCount, deferredCount, dead, ferr := b.deps.N8NFlush(ctx)
			notice := ""
			if ferr != nil {
				notice = "⚠️ " + html.EscapeString(sanitizeTGText(ferr.Error()))
			} else {
				notice = localized(b.cfg.Language,
					fmt.Sprintf("📤 پردازش صف انجام شد: ارسال‌شده=<b>%d</b> | معوق=<b>%d</b> | ناموفق دائمی=<b>%d</b>", sentCount, deferredCount, dead),
					fmt.Sprintf("📤 Outbox flushed: sent=<b>%d</b> | deferred=<b>%d</b> | dead_letter=<b>%d</b>", sentCount, deferredCount, dead))
			}
			text, keyboard, err = b.autoN8NViewWithNotice(ctx, notice)
		}
	case data == "auto:mode":
		text, keyboard, err = b.autoModeView(ctx)
	case data == "auto:syncmode":
		if syncer, ok := b.deps.Automation.(interface {
			SyncModeToConfig(string) (automation.ModeState, error)
		}); ok {
			ms, serr := syncer.SyncModeToConfig(actor)
			if serr != nil {
				notice := "⚠️ " + html.EscapeString(localizeAutomationError(b.cfg.Language, serr))
				text, keyboard, err = b.autoModeViewWithNotice(ctx, notice)
			} else {
				notice := localized(b.cfg.Language,
					fmt.Sprintf("✅ حالت پیکربندی و پایگاه‌داده روی <code>%s</code> همگام شد.", html.EscapeString(ms.EffectiveMode)),
					fmt.Sprintf("✅ Config and SQLite mode synchronized to <code>%s</code>.", html.EscapeString(ms.EffectiveMode)))
				text, keyboard, err = b.autoModeViewWithNotice(ctx, notice)
			}
		} else {
			text, keyboard, err = b.autoModeViewWithNotice(ctx, localized(b.cfg.Language,
				"⚠️ همگام‌سازی خودکار حالت در این کنترل‌کننده پشتیبانی نمی‌شود؛ دستور <code>clivpn settings set --mode ...</code> را اجرا کنید.",
				"⚠️ Direct mode sync is unavailable on this controller; run <code>clivpn settings set --mode ...</code>."))
		}
	case strings.HasPrefix(data, "auto:modeinfo:"):
		target := strings.TrimPrefix(data, "auto:modeinfo:")
		text, keyboard, err = b.autoModeInfoView(ctx, target)
	case strings.HasPrefix(data, "auto:confirmmode:"):
		target := strings.TrimPrefix(data, "auto:confirmmode:")
		text, keyboard, err = b.autoModeConfirmView(ctx, target)
	case data == "auto:audit":
		text, keyboard, err = b.autoAuditView(ctx)
	case strings.HasPrefix(data, "auto:pause:"):
		if b.deps.Automation == nil {
			err = fmt.Errorf("automation controller unavailable")
		} else {
			scope := strings.TrimPrefix(data, "auto:pause:")
			switch scope {
			case "dns":
				err = b.deps.Automation.PauseDNS(actor, "telegram admin pause")
			case "n8n":
				err = b.deps.Automation.PauseN8N(actor, "telegram admin pause")
			default:
				err = b.deps.Automation.PauseGlobal(actor, "telegram admin pause")
			}
			if err == nil {
				text, keyboard, err = b.autoMenuView(ctx)
			}
		}
	case strings.HasPrefix(data, "auto:resume:"):
		if b.deps.Automation == nil {
			err = fmt.Errorf("automation controller unavailable")
		} else {
			scope := strings.TrimPrefix(data, "auto:resume:")
			switch scope {
			case "dns":
				err = b.deps.Automation.ResumeDNS(actor)
			case "n8n":
				err = b.deps.Automation.ResumeN8N(actor)
			default:
				err = b.deps.Automation.ResumeGlobal(actor)
			}
			if err == nil {
				text, keyboard, err = b.autoMenuView(ctx)
			}
		}
	case strings.HasPrefix(data, "auto:setmode:"):
		mode := strings.TrimPrefix(data, "auto:setmode:")
		if b.deps.Automation == nil {
			notice := "⚠️ " + html.EscapeString(localizeAutomationError(b.cfg.Language, errors.New("automation controller unavailable")))
			text, keyboard, err = b.autoModeViewWithNotice(ctx, notice)
		} else {
			if strings.EqualFold(strings.TrimSpace(mode), automation.ModeControlledAuto) {
				rep := b.readinessReport(ctx)
				if info, ok := rep.ModeInfo(automation.ModeControlledAuto); ok && !info.Eligible {
					notice := b.blockedControlledAutoNotice(rep, info)
					text, keyboard, err = b.autoModeViewWithNotice(ctx, notice)
					break
				}
			}
			if serr := b.deps.Automation.SetMode(mode, actor); serr != nil {
				notice := "⚠️ <b>تغییر حالت انجام نشد:</b> " + html.EscapeString(localizeAutomationError(b.cfg.Language, serr))
				if b.cfg.Language == "en" {
					notice = "⚠️ <b>Mode change blocked:</b> " + html.EscapeString(localizeAutomationError(b.cfg.Language, serr))
				}
				text, keyboard, err = b.autoModeViewWithNotice(ctx, notice)
			} else {
				eff := b.deps.Automation.CurrentMode()
				notice := fmt.Sprintf("✅ حالت سیاست اتوماسیون به <code>%s</code> تغییر یافت و ذخیره شد.", html.EscapeString(eff))
				if b.cfg.Language == "en" {
					notice = fmt.Sprintf("✅ Automation policy mode updated and persisted to <code>%s</code>.", html.EscapeString(eff))
				}
				text, keyboard, err = b.autoModeViewWithNotice(ctx, notice)
			}
		}
	case strings.HasPrefix(data, "auto:freeze:"):
		if b.deps.Automation == nil {
			err = fmt.Errorf("automation controller unavailable")
		} else {
			svc := strings.TrimPrefix(data, "auto:freeze:")
			err = b.deps.Automation.FreezeService(svc, actor, "telegram admin freeze")
			if err == nil {
				text, keyboard, err = b.autoDNSView(ctx)
			}
		}
	case strings.HasPrefix(data, "auto:unfreeze:"):
		if b.deps.Automation == nil {
			err = fmt.Errorf("automation controller unavailable")
		} else {
			svc := strings.TrimPrefix(data, "auto:unfreeze:")
			err = b.deps.Automation.UnfreezeService(svc, actor)
			if err == nil {
				text, keyboard, err = b.autoDNSView(ctx)
			}
		}
	case strings.HasPrefix(data, "auto:approve:"):
		if b.deps.Automation == nil {
			err = fmt.Errorf("automation controller unavailable")
		} else {
			planID := strings.TrimPrefix(data, "auto:approve:")
			pl, op, aerr := b.deps.Automation.ApprovePlan(ctx, planID, actor, true)
			if aerr != nil {
				err = aerr
			} else {
				var sb strings.Builder
				sb.WriteString("<b>✅ طرح بازیابی تایید و اجرا شد</b>\n")
				fmt.Fprintf(&sb, "• طرح: <code>%s</code> (%s)\n", html.EscapeString(pl.PlanID), html.EscapeString(pl.ProposedAction))
				if op != nil {
					fmt.Fprintf(&sb, "• عملیات: <code>%s</code> | وضعیت: <b>%s</b>\n", html.EscapeString(op.OperationID), html.EscapeString(op.Status))
					fmt.Fprintf(&sb, "• خواندن مجدد DNS: <code>%v</code> | سلامت سرویس: <code>%v</code>\n", op.DNSReadbackOK, op.ServiceHealthOK)
				}
				text = sb.String()
				keyboard = milestone5BackKeyboard(b.cfg.Language, "auto:plans")
			}
		}
	case strings.HasPrefix(data, "auto:reject:"):
		if b.deps.Automation == nil {
			err = fmt.Errorf("automation controller unavailable")
		} else {
			planID := strings.TrimPrefix(data, "auto:reject:")
			_, rerr := b.deps.Automation.RejectPlan(planID, actor, "rejected via telegram panel")
			err = rerr
			if err == nil {
				text, keyboard, err = b.autoPlansView(ctx)
			}
		}
	case strings.HasPrefix(data, "auto:rollback:"):
		if b.deps.Automation == nil {
			err = fmt.Errorf("automation controller unavailable")
		} else {
			opID := strings.TrimPrefix(data, "auto:rollback:")
			op, rerr := b.deps.Automation.RollbackOperation(ctx, opID, actor)
			if rerr != nil {
				err = rerr
			} else {
				text = fmt.Sprintf("<b>↩️ بازگشت رکورد DNS انجام و تایید شد</b>\n• عملیات: <code>%s</code>\n• وضعیت: <b>%s</b> | تایید بازگشت: <code>%v</code>",
					html.EscapeString(op.OperationID), html.EscapeString(op.Status), op.RollbackVerified)
				keyboard = milestone5BackKeyboard(b.cfg.Language, "auto:audit")
			}
		}
	case strings.HasPrefix(data, "auto:ai:"):
		if b.deps.Automation == nil {
			err = fmt.Errorf("automation controller unavailable")
		} else {
			incID := strings.TrimPrefix(data, "auto:ai:")
			rep, rerr := b.deps.Automation.SuperviseIncident(ctx, incID)
			if rerr != nil {
				err = rerr
			} else {
				const header = "🤖 گزارش تشخیصی هوش مصنوعی (فقط مشورتی)"
				rendered := automation.RenderSupervisionFA(rep)
				rendered = strings.TrimPrefix(rendered, header)
				text = "<b>" + header + "</b>\n" + html.EscapeString(strings.TrimSpace(rendered))
				keyboard = milestone5BackKeyboard(b.cfg.Language, "auto:incidents")
			}
		}
	default:
		err = fmt.Errorf("unknown automation callback")
	}
	if err != nil {
		msg := localizeAutomationError(b.cfg.Language, err)
		title := localized(b.cfg.Language, "<b>⚠️ عملیات اتوپایلت انجام نشد</b>\n", "<b>⚠️ Autopilot operation failed</b>\n")
		return b.reply(ctx, chatID, messageID, title+html.EscapeString(msg), milestone5BackKeyboard(b.cfg.Language, "auto:menu"), nil)
	}
	return b.reply(ctx, chatID, messageID, text, keyboard, nil)
}

func (b *Bot) autoMenuView(ctx context.Context) (string, *InlineKeyboardMarkup, error) {
	var state automation.SafetyState
	mode := b.deps.AutomationConfig.Mode
	if mode == "" {
		mode = automation.ModeShadow
	}
	if b.deps.Automation != nil {
		if st, err := b.deps.Automation.Status(); err == nil {
			state = st
		}
		if m := b.deps.Automation.CurrentMode(); m != "" {
			mode = m
		}
	} else if b.deps.Store != nil {
		p1, err := b.deps.Store.Setting(automation.SettingAutomationPaused)
		if err != nil {
			return "", nil, fmt.Errorf("read automation pause state: %w", err)
		}
		p2, err := b.deps.Store.Setting(automation.SettingDNSPaused)
		if err != nil {
			return "", nil, fmt.Errorf("read DNS pause state: %w", err)
		}
		p3, err := b.deps.Store.Setting(automation.SettingN8NPaused)
		if err != nil {
			return "", nil, fmt.Errorf("read n8n pause state: %w", err)
		}
		state.GlobalPaused = p1 == "true"
		state.DNSPaused = p2 == "true"
		state.N8NPaused = p3 == "true"
		incs, err := b.deps.Store.ListServiceIncidents("open", 100)
		if err != nil {
			return "", nil, fmt.Errorf("read open incidents: %w", err)
		}
		state.OpenIncidents = len(incs)
		plans, err := b.deps.Store.ListRecoveryPlans("awaiting_approval", 100)
		if err != nil {
			return "", nil, fmt.Errorf("read pending recovery plans: %w", err)
		}
		state.PendingPlans = len(plans)
	}
	rep := b.readinessReport(ctx)

	var sb strings.Builder
	fmt.Fprintf(&sb, "<b>🤖 مرکز اتوماسیون، بازیابی سرویس و DNS (%s)</b>\n\n", html.EscapeString(nonEmptyStr(b.cfg.Version, defaultVersion)))
	fmt.Fprintf(&sb, "• حالت سیاست: <code>%s</code> | آمادگی: <b>%s</b> | DNS: <code>%s</code>\n",
		html.EscapeString(mode), html.EscapeString(readinessStateLabelFA(rep.OverallState)), html.EscapeString(nonEmptyStr(b.deps.DNSConfig.Provider, "disabled")))
	fmt.Fprintf(&sb, "• توقف سراسری: <b>%s</b> | توقف DNS: <b>%s</b> | توقف n8n: <b>%s</b>\n",
		localizeYesNo(b.cfg.Language, state.GlobalPaused), localizeYesNo(b.cfg.Language, state.DNSPaused), localizeYesNo(b.cfg.Language, state.N8NPaused))
	fmt.Fprintf(&sb, "• حوادث باز: <b>%d</b> | طرح‌های در انتظار تایید: <b>%d</b> | عملیات فعال: <b>%d</b>\n",
		state.OpenIncidents, state.PendingPlans, state.ActiveOperations)
	if rep.Mode.AuthorizationRevoked || rep.Mode.Mismatch {
		fmt.Fprintf(&sb, "⚠️ %s\n", html.EscapeString(rep.Mode.ReasonFA))
	}
	if rep.LastCycleDiagnostic != nil && rep.LastCycleDiagnostic.Failed > 0 {
		fmt.Fprintf(&sb, "⚠️ <b>خطای چرخه پایش:</b> %s\n", html.EscapeString(rep.LastCycleDiagnostic.SummaryFA))
	}
	if len(state.FrozenServices) > 0 {
		fmt.Fprintf(&sb, "• سرویس‌های فریز شده: <code>%s</code>\n", html.EscapeString(strings.Join(state.FrozenServices, ", ")))
	}

	// Autopilot control-center summary: every line reports availability honestly.
	sb.WriteString("\n<b>📊 مرکز کنترل Autopilot</b>\n")
	if state.EmergencyStop {
		fmt.Fprintf(&sb, "• ⛔ توقف اضطراری: <b>فعال</b> (توسط <code>%s</code> در %s) — %s\n",
			html.EscapeString(nonEmptyStr(state.EmergencyStopBy, "unknown")),
			html.EscapeString(formatSyncTimeLabel(b.cfg.Language, state.EmergencyStopAt)),
			html.EscapeString(nonEmptyStr(state.EmergencyStopWhy, "-")))
	} else {
		sb.WriteString("• توقف اضطراری: غیرفعال\n")
	}
	if ws, err := b.deps.Store.LatestWindowStart(); err != nil {
		sb.WriteString("• شواهد passive: <b>خواندن ناموفق</b>\n")
	} else if ws.IsZero() {
		sb.WriteString("• شواهد passive: <b>موجود نیست</b>\n")
	} else {
		fmt.Fprintf(&sb, "• تازه‌ترین پنجره passive: %s\n", html.EscapeString(formatSyncTimeLabel(b.cfg.Language, ws)))
	}
	if n, err := b.deps.Store.CountDecisionMemory(); err != nil {
		sb.WriteString("• حافظه تصمیم: <b>خواندن ناموفق</b>\n")
	} else {
		fmt.Fprintf(&sb, "• حافظه تصمیم: %d تصمیم ثبت‌شده\n", n)
	}
	if last, err := b.deps.Store.LatestAIReport(""); err != nil {
		sb.WriteString("• آخرین گزارش AI: موجود نیست (تحلیل قطعی آفلاین فعال است)\n")
	} else {
		fmt.Fprintf(&sb, "• آخرین گزارش AI: منبع=<code>%s</code> دلیل=<code>%s</code>\n",
			html.EscapeString(last.Source), html.EscapeString(nonEmptyStr(last.FallbackReason, "ok")))
	}
	agentsAvailable := false
	if agents, err := b.deps.Store.ListBenchmarkAgents(); err != nil {
		sb.WriteString("• عامل‌های بنچمارک: <b>خواندن ناموفق</b>\n")
	} else {
		agentsAvailable = len(agents) > 0
		fmt.Fprintf(&sb, "• عامل‌های بنچمارک: %d | آزمایشگاه ایزوله: %s\n",
			len(agents), localizeYesNo(b.cfg.Language, b.deps.LabConfig.Enabled))
	}
	var blockers []string
	if state.EmergencyStop {
		blockers = append(blockers, "توقف اضطراری")
	}
	if state.GlobalPaused {
		blockers = append(blockers, "اتوماسیون متوقف")
	}
	if strings.TrimSpace(b.deps.DNSConfig.Provider) == "" {
		blockers = append(blockers, "ارائه‌دهنده DNS تنظیم نشده")
	}
	if !b.deps.AIConfig.Enabled {
		blockers = append(blockers, "AI غیرفعال (گزارش قطعی جایگزین)")
	}
	if !agentsAvailable {
		blockers = append(blockers, "شواهد میدانی ISP تایید نشده")
	}
	if len(blockers) > 0 {
		fmt.Fprintf(&sb, "• موانع فعلی: %s\n", html.EscapeString(strings.Join(blockers, "، ")))
	} else {
		sb.WriteString("• مانع فعالی گزارش نشده است.\n")
	}
	sb.WriteString("\n🔒 پایش و گزارش فقط-خواندنی در زمان توقف نیز فعال می‌مانند و بازگشت دستی همواره در دسترس است.")
	return sb.String(), milestone5MenuKeyboard(b.cfg.Language, state), nil
}

func (b *Bot) autoIncidentsView(_ context.Context) (string, *InlineKeyboardMarkup, error) {
	if b.deps.Store == nil {
		return "", nil, fmt.Errorf("panel store is unavailable")
	}
	incs, err := b.deps.Store.ListServiceIncidents("", 10)
	if err != nil {
		return "", nil, err
	}
	var sb strings.Builder
	sb.WriteString("<b>🚨 حوادث شناسایی‌شده سرویس‌ها</b>\n\n")
	var rows [][]InlineKeyboardButton
	if len(incs) == 0 {
		sb.WriteString("هیچ حادثه‌ای ثبت نشده است.\n")
	} else {
		for _, inc := range incs {
			fmt.Fprintf(&sb, "• <code>%s</code> | <b>%s</b> [%s/%s]\n  دسته: <code>%s</code> | %s\n",
				html.EscapeString(inc.IncidentID), html.EscapeString(inc.ServiceID),
				html.EscapeString(inc.Severity), html.EscapeString(inc.Status),
				html.EscapeString(inc.Category), html.EscapeString(orchestration.RedactString(inc.Summary)))
			if len(rows) < 4 {
				rows = append(rows, []InlineKeyboardButton{
					button("🤖 گزارش AI: "+inc.ServiceID, "auto:ai:"+inc.IncidentID),
				})
			}
		}
	}
	rows = append(rows, []InlineKeyboardButton{
		button(localized(b.cfg.Language, "🤖 مرکز اتوماسیون", "🤖 Automation Center"), "auto:menu"),
		button(localized(b.cfg.Language, "♻️ بروزرسانی", "♻️ Refresh"), "auto:incidents"),
	})
	return sb.String(), &InlineKeyboardMarkup{InlineKeyboard: rows}, nil
}

func (b *Bot) autoPlansView(_ context.Context) (string, *InlineKeyboardMarkup, error) {
	if b.deps.Store == nil {
		return "", nil, fmt.Errorf("panel store is unavailable")
	}
	plans, err := b.deps.Store.ListRecoveryPlans("", 10)
	if err != nil {
		return "", nil, err
	}
	var sb strings.Builder
	sb.WriteString("<b>📋 طرح‌های بازیابی و صف تایید</b>\n\n")
	var rows [][]InlineKeyboardButton
	if len(plans) == 0 {
		sb.WriteString("طرح بازیابی ثبت نشده است.\n")
	} else {
		for _, p := range plans {
			fmt.Fprintf(&sb, "• <code>%s</code> | سرویس: <b>%s</b> | حالت: <code>%s</code>\n",
				html.EscapeString(p.PlanID), html.EscapeString(p.ServiceID), html.EscapeString(p.AutomationMode))
			fmt.Fprintf(&sb, "  اقدام: <code>%s</code> -> <code>%s</code> | وضعیت: <b>%s</b>\n",
				html.EscapeString(p.ProposedAction), html.EscapeString(nonEmptyStr(p.TargetDestination, "-")), html.EscapeString(p.Status))
			if p.PolicyEligible && p.Status == "awaiting_approval" && len(rows) < 4 {
				rows = append(rows, []InlineKeyboardButton{
					button("✅ تایید و اجرا ("+p.ServiceID+")", "auto:approve:"+p.PlanID),
					button("❌ رد طرح", "auto:reject:"+p.PlanID),
				})
			}
		}
	}
	rows = append(rows, []InlineKeyboardButton{
		button(localized(b.cfg.Language, "🤖 مرکز اتوماسیون", "🤖 Automation Center"), "auto:menu"),
		button(localized(b.cfg.Language, "♻️ بروزرسانی", "♻️ Refresh"), "auto:plans"),
	})
	return sb.String(), &InlineKeyboardMarkup{InlineKeyboard: rows}, nil
}

func (b *Bot) autoDNSView(_ context.Context) (string, *InlineKeyboardMarkup, error) {
	if b.deps.Store == nil {
		return "", nil, fmt.Errorf("panel store is unavailable")
	}
	eps, err := b.deps.Store.ListServiceEndpoints()
	if err != nil {
		return "", nil, err
	}
	recs, err := b.deps.Store.ListManagedDNSRecords()
	if err != nil {
		return "", nil, fmt.Errorf("read managed DNS records: %w", err)
	}
	discRecs, err := b.deps.Store.ListDiscoveredDNSRecords(storage.DiscoveredDNSFilter{IncludeMissingUpstream: true})
	if err != nil {
		return "", nil, fmt.Errorf("read discovered DNS records: %w", err)
	}
	zones, err := b.deps.Store.ListZoneDiscoveryStatuses("")
	if err != nil {
		return "", nil, fmt.Errorf("read DNS zone status: %w", err)
	}
	locks, err := b.deps.Store.ListDNSLocks()
	if err != nil {
		return "", nil, fmt.Errorf("read DNS locks: %w", err)
	}
	staleRecs := 0
	for _, r := range discRecs {
		if r.Stale {
			staleRecs++
		}
	}
	var sb strings.Builder
	sb.WriteString("<b>🌐 وضعیت سرویس‌ها و رکوردهای مدیریت‌شده DNS</b>\n")
	fmt.Fprintf(&sb, "زون‌های مجاز: <code>%s</code> | قفل‌های فعال: <b>%d</b> | رکوردهای مدیریت‌شده: <b>%d</b> | رکوردهای کشف‌شده: <b>%d</b> (کهنه=%d)\n",
		html.EscapeString(strings.Join(b.deps.DNSConfig.AllowedZones, ", ")), len(locks), len(recs), len(discRecs), staleRecs)
	if len(zones) == 0 {
		sb.WriteString(localized(b.cfg.Language,
			"کشف خودکار زون‌ها هنوز اجرا نشده است.\n\n",
			"Zone discovery has not been executed yet.\n\n"))
	} else {
		for _, z := range zones {
			fmt.Fprintf(&sb, "• زون <code>%s</code>: کشف‌شده=<b>%d</b> | وضعیت=<b>%s</b> | آخرین‌موفق=%s\n",
				html.EscapeString(z.Zone), z.TotalRecords,
				html.EscapeString(localizeSyncStatus(b.cfg.Language, z.Status)),
				html.EscapeString(formatSyncTimeLabel(b.cfg.Language, z.LastSuccessAt)))
		}
		sb.WriteString("\n")
	}
	var rows [][]InlineKeyboardButton
	if len(eps) == 0 {
		sb.WriteString("سرویس مدیریت‌شده‌ای در رجیستری ثبت نشده است.\n")
	} else {
		for _, ep := range eps {
			fmt.Fprintf(&sb, "• <b>%s</b> (<code>%s</code> -> <code>%s</code>)\n  مالکیت: <b>%s</b> | گواهی سازگار: <b>%s</b> | فریز: <b>%s</b>\n",
				html.EscapeString(ep.ServiceID), html.EscapeString(ep.RecordName), html.EscapeString(ep.CurrentDestination),
				localizeYesNo(b.cfg.Language, ep.OwnershipVerified), localizeYesNo(b.cfg.Language, ep.CertCompatible), localizeYesNo(b.cfg.Language, ep.Frozen))
			if len(rows) < 4 {
				if ep.Frozen {
					rows = append(rows, []InlineKeyboardButton{button("🔥 رفع فریز "+ep.ServiceID, "auto:unfreeze:"+ep.ServiceID)})
				} else {
					rows = append(rows, []InlineKeyboardButton{button("🧊 فریز "+ep.ServiceID, "auto:freeze:"+ep.ServiceID)})
				}
			}
		}
	}
	rows = append(rows,
		[]InlineKeyboardButton{
			button(localized(b.cfg.Language, "🔄 همگام‌سازی اکنون", "🔄 Synchronize Now"), "infra:sync:now"),
			button(localized(b.cfg.Language, "🌍 زون‌های DNS", "🌍 Browse Zones"), "infra:zones:0"),
			button(localized(b.cfg.Language, "🧾 رکوردها", "🧾 Records"), "infra:records:0"),
		},
		[]InlineKeyboardButton{
			button(localized(b.cfg.Language, "🧬 موجودی زیرساخت", "🧬 Infra Inventory"), "auto:inventory"),
			button(localized(b.cfg.Language, "🤖 مرکز اتوماسیون", "🤖 Automation Center"), "auto:menu"),
			button(localized(b.cfg.Language, "♻️ بروزرسانی", "♻️ Refresh"), "auto:dns"),
		},
	)
	return sb.String(), &InlineKeyboardMarkup{InlineKeyboard: rows}, nil
}

func (b *Bot) autoN8NView(ctx context.Context) (string, *InlineKeyboardMarkup, error) {
	return b.autoN8NViewWithNotice(ctx, "")
}

func (b *Bot) autoN8NViewWithNotice(ctx context.Context, notice string) (string, *InlineKeyboardMarkup, error) {
	if b.deps.Store == nil {
		return "", nil, fmt.Errorf("panel store is unavailable")
	}
	var h orchestration.OrchestrationHealth
	if b.deps.N8NHealth != nil {
		h = b.deps.N8NHealth(ctx)
	} else {
		h.Enabled = b.deps.N8NConfig.Enabled
		h.BaseURL = b.deps.N8NConfig.BaseURL
		p, err := b.deps.Store.Setting(automation.SettingN8NPaused)
		if err != nil {
			return "", nil, fmt.Errorf("read n8n pause state: %w", err)
		}
		h.Paused = p == "true"
		h.SchemaVersion = orchestration.EventSchemaVersion
		h.BundledWorkflowVersion = orchestration.BundledWorkflowVersion
	}
	if stats, serr := b.deps.Store.OutboxStats(); serr == nil {
		if h.OutboxQueued == 0 && stats.Queued > 0 {
			h.OutboxQueued = stats.Queued
		}
		if h.OutboxPriorityQueued == 0 && stats.PriorityQueued > 0 {
			h.OutboxPriorityQueued = stats.PriorityQueued
		}
		if h.OutboxCoalescedTotal == 0 && stats.CoalescedTotal > 0 {
			h.OutboxCoalescedTotal = stats.CoalescedTotal
		}
		if h.OutboxDeadLetter == 0 && stats.DeadLetter > 0 {
			h.OutboxDeadLetter = stats.DeadLetter
		}
	}
	execs, err := b.deps.Store.ListWorkflowExecutions(8)
	if err != nil {
		return "", nil, fmt.Errorf("read n8n executions: %w", err)
	}
	execOK, execFailed := 0, 0
	for _, w := range execs {
		switch strings.ToLower(strings.TrimSpace(w.Status)) {
		case "succeeded", "success", "completed":
			execOK++
		case "failed", "error", "dead_letter":
			execFailed++
		}
	}
	execOther := len(execs) - execOK - execFailed
	var sb strings.Builder
	if b.cfg.Language == "en" {
		sb.WriteString("<b>🔗 Self-Hosted n8n Orchestration</b>\n")
		if strings.TrimSpace(notice) != "" {
			sb.WriteString("\n" + notice + "\n")
		}
		fmt.Fprintf(&sb, "• Enabled: <b>%s</b> | Paused: <b>%s</b> | Reachable: <b>%s</b>\n",
			localizeYesNo(b.cfg.Language, h.Enabled), localizeYesNo(b.cfg.Language, h.Paused), localizeYesNo(b.cfg.Language, h.Reachable))
		fmt.Fprintf(&sb, "• Contract: schema <code>%s</code> | bundled workflow <code>%s</code>\n",
			html.EscapeString(firstNonEmptyString(h.SchemaVersion, orchestration.EventSchemaVersion)),
			html.EscapeString(firstNonEmptyString(h.BundledWorkflowVersion, orchestration.BundledWorkflowVersion)))
		fmt.Fprintf(&sb, "• Outbox: queued <b>%d</b> (urgent: <b>%d</b>) | coalesced: <b>%d</b> | dead-letter: <b>%d</b>\n",
			h.OutboxQueued, h.OutboxPriorityQueued, h.OutboxCoalescedTotal, h.OutboxDeadLetter)
		fmt.Fprintf(&sb, "• Recent executions: succeeded <b>%d</b> | failed <b>%d</b> | running/other <b>%d</b>\n", execOK, execFailed, execOther)
		if h.WorkflowVersionMismatches > 0 {
			fmt.Fprintf(&sb, "• ⚠️ Version mismatch detected on <b>%d</b> installed workflow(s); run <code>clivpn n8n setup --install</code>\n", h.WorkflowVersionMismatches)
		}
		sb.WriteString("\n<b>Recent Dispatches</b>\n")
		for _, w := range execs {
			evtInfo := w.EventType
			if evtInfo == "" {
				evtInfo = w.WorkflowName
			}
			fmt.Fprintf(&sb, "• <code>%s</code> | %s (<code>%s</code> v%s) | <b>%s</b>\n",
				html.EscapeString(w.ExecutionID), html.EscapeString(w.WorkflowName), html.EscapeString(evtInfo),
				html.EscapeString(firstNonEmptyString(w.WorkflowVersion, orchestration.BundledWorkflowVersion)), html.EscapeString(w.Status))
		}
		if len(execs) == 0 {
			sb.WriteString("No workflow executions recorded yet.\n")
		}
	} else {
		sb.WriteString("<b>🔗 وضعیت یکپارچه‌سازی n8n خودمیزبان</b>\n")
		if strings.TrimSpace(notice) != "" {
			sb.WriteString("\n" + notice + "\n")
		}
		fmt.Fprintf(&sb, "• فعال: <b>%s</b> | متوقف: <b>%s</b> | دسترس‌پذیر: <b>%s</b>\n",
			localizeYesNo(b.cfg.Language, h.Enabled), localizeYesNo(b.cfg.Language, h.Paused), localizeYesNo(b.cfg.Language, h.Reachable))
		fmt.Fprintf(&sb, "• قرارداد: اسکیما <code>%s</code> | نسخه گردش‌کار <code>%s</code>\n",
			html.EscapeString(firstNonEmptyString(h.SchemaVersion, orchestration.EventSchemaVersion)),
			html.EscapeString(firstNonEmptyString(h.BundledWorkflowVersion, orchestration.BundledWorkflowVersion)))
		fmt.Fprintf(&sb, "• صف Outbox: در انتظار <b>%d</b> (فوری: <b>%d</b>) | تجمیع‌شده: <b>%d</b> | ناموفق دائمی: <b>%d</b>\n",
			h.OutboxQueued, h.OutboxPriorityQueued, h.OutboxCoalescedTotal, h.OutboxDeadLetter)
		fmt.Fprintf(&sb, "• اجراهای اخیر: موفق <b>%d</b> | ناموفق <b>%d</b> | در جریان/سایر <b>%d</b>\n", execOK, execFailed, execOther)
		if h.WorkflowVersionMismatches > 0 {
			fmt.Fprintf(&sb, "• ⚠️ ناهماهنگی نسخه در <b>%d</b> گردش‌کار نصب‌شده؛ دستور <code>clivpn n8n setup --install</code> را اجرا کنید.\n", h.WorkflowVersionMismatches)
		}
		sb.WriteString("\n<b>اجراهای اخیر</b>\n")
		for _, w := range execs {
			evtInfo := w.EventType
			if evtInfo == "" {
				evtInfo = w.WorkflowName
			}
			fmt.Fprintf(&sb, "• <code>%s</code> | %s (<code>%s</code> v%s) | <b>%s</b>\n",
				html.EscapeString(w.ExecutionID), html.EscapeString(w.WorkflowName), html.EscapeString(evtInfo),
				html.EscapeString(firstNonEmptyString(w.WorkflowVersion, orchestration.BundledWorkflowVersion)), html.EscapeString(w.Status))
		}
		if len(execs) == 0 {
			sb.WriteString("هنوز گردش‌کاری اجرا نشده است.\n")
		}
	}

	var rows [][]InlineKeyboardButton
	var actionRow []InlineKeyboardButton
	if h.OutboxDeadLetter > 0 {
		actionRow = append(actionRow, InlineKeyboardButton{
			Text:         localized(b.cfg.Language, "♻️ ارسال مجدد ناموفق‌ها", "♻️ Requeue Dead-Letters"),
			CallbackData: "auto:n8n:requeue",
		})
	}
	if h.OutboxQueued > 0 || b.deps.N8NFlush != nil {
		actionRow = append(actionRow, InlineKeyboardButton{
			Text:         localized(b.cfg.Language, "📤 پردازش صف", "📤 Flush Outbox"),
			CallbackData: "auto:n8n:flush",
		})
	}
	if len(actionRow) > 0 {
		rows = append(rows, actionRow)
	}
	rows = append(rows, []InlineKeyboardButton{
		{Text: localized(b.cfg.Language, "🔄 بازنگری", "🔄 Refresh"), CallbackData: "auto:n8n"},
		{Text: localized(b.cfg.Language, "⬅️ منوی خودکارسازی", "⬅️ Automation Menu"), CallbackData: "auto:menu"},
	})
	return sb.String(), &InlineKeyboardMarkup{InlineKeyboard: rows}, nil
}

func firstNonEmptyString(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

func (b *Bot) autoModeView(ctx context.Context) (string, *InlineKeyboardMarkup, error) {
	return b.autoModeViewWithNotice(ctx, "")
}

func (b *Bot) autoModeInfoView(ctx context.Context, mode string) (string, *InlineKeyboardMarkup, error) {
	rep := b.readinessReport(ctx)
	info, ok := rep.ModeInfo(mode)
	if !ok {
		return b.autoModeViewWithNotice(ctx, "⚠️ "+html.EscapeString(localizeAutomationError(b.cfg.Language, automation.ErrInvalidMode)))
	}
	if info.Eligible {
		notice := fmt.Sprintf("ℹ️ حالت <code>%s</code> آماده انتخاب است و پیش‌نیازهای اجباری آن تکمیل هستند.", html.EscapeString(info.Mode))
		if b.cfg.Language == "en" {
			notice = fmt.Sprintf("ℹ️ Mode <code>%s</code> satisfies all mandatory prerequisites.", html.EscapeString(info.Mode))
		}
		return b.autoModeViewWithNotice(ctx, notice)
	}
	return b.autoModeViewWithNotice(ctx, b.blockedControlledAutoNotice(rep, info))
}

func (b *Bot) autoModeConfirmView(ctx context.Context, mode string) (string, *InlineKeyboardMarkup, error) {
	if strings.ToLower(strings.TrimSpace(mode)) != automation.ModeControlledAuto {
		return b.autoModeView(ctx)
	}
	rep := b.readinessReport(ctx)
	if info, ok := rep.ModeInfo(automation.ModeControlledAuto); !ok || !info.Eligible {
		return b.autoModeViewWithNotice(ctx, b.blockedControlledAutoNotice(rep, info))
	}
	var sb strings.Builder
	if b.cfg.Language == "en" {
		sb.WriteString("<b>⚡ Confirm Activation: controlled_auto</b>\n\n")
		fmt.Fprintf(&sb, "• Authorized by: <code>%s</code>\n", html.EscapeString(rep.Mode.AuthorizedBy))
		sb.WriteString("• Scope: low-risk allowlisted DNS failover only on verified service-side faults.\n")
		sb.WriteString("• Safety boundaries: production inbound auto-mutation stays disabled, protected inbounds are honored, and Emergency Stop remains active.\n\nConfirm switching mode to <code>controlled_auto</code>?")
	} else {
		sb.WriteString("<b>⚡ تایید فعال‌سازی حالت خودکار کنترل‌شده (controlled_auto)</b>\n\n")
		fmt.Fprintf(&sb, "• تاییدکننده پیکربندی: <code>%s</code>\n", html.EscapeString(rep.Mode.AuthorizedBy))
		sb.WriteString("• محدوده اجرا: صرفاً جابجایی کم‌ریسک DNS در سرویس‌های مجاز با شواهد معتبر.\n")
		sb.WriteString("• مرزهای ایمنی: تغییر خودکار اینباندهای تولید غیرفعال می‌ماند، قفل‌های حفاظتی رعایت می‌شوند و توقف اضطراری فعال است.\n\nآیا فعال‌سازی <code>controlled_auto</code> را تایید می‌کنید؟")
	}
	kb := &InlineKeyboardMarkup{InlineKeyboard: [][]InlineKeyboardButton{
		{
			button(localized(b.cfg.Language, "✅ تایید فعال‌سازی controlled_auto", "✅ Confirm controlled_auto"), "auto:setmode:controlled_auto"),
			button(localized(b.cfg.Language, "🔙 انصراف", "🔙 Cancel"), "auto:mode"),
		},
		{
			button(localized(b.cfg.Language, "🤖 بازگشت به اتوپایلت", "🤖 Back to Autopilot"), "ux:autopilot"),
			b.persistentStopButton(ctx),
		},
	}}
	return sb.String(), kb, nil
}

func (b *Bot) blockedControlledAutoNotice(rep automation.ReadinessReport, info automation.ModeEligibility) string {
	var sb strings.Builder
	if b.cfg.Language == "en" {
		sb.WriteString("🔒 <b>controlled_auto cannot be activated yet</b>\n")
		for i, item := range info.BlockersEN {
			if i >= 4 {
				break
			}
			fmt.Fprintf(&sb, "• %s\n", html.EscapeString(item))
		}
		if rep.GuidanceEN != "" {
			fmt.Fprintf(&sb, "📌 <i>%s</i>", html.EscapeString(rep.GuidanceEN))
		}
		return strings.TrimSpace(sb.String())
	}
	sb.WriteString("🔒 <b>حالت controlled_auto در حال حاضر قابل فعال‌سازی نیست</b>\nپیش‌نیازهای اجباری زیر تکمیل نشده‌اند:\n")
	for i, item := range info.BlockersFA {
		if i >= 4 {
			break
		}
		fmt.Fprintf(&sb, "• %s\n", html.EscapeString(item))
	}
	if !rep.Mode.Authorized {
		cfgPath := nonEmptyStr(rep.ConfigPath, config.DefaultConfigPath)
		fmt.Fprintf(&sb, "\n📌 <b>راهنمای تنظیم مجوز مدیر:</b>\nدر فایل <code>%s</code> مقدار زیر را اضافه کنید و سرویس را مجدداً راه‌اندازی کنید:\n<pre>automation:\n  controlled_auto_authorized_by: \"&lt;شناسه-مدیر&gt;\"</pre>\nتلگرام برای حفظ امنیت هرگز این مجوز را خودکار صادر نمی‌کند.", html.EscapeString(cfgPath))
	}
	return strings.TrimSpace(sb.String())
}

func (b *Bot) autoModeViewWithNotice(ctx context.Context, notice string) (string, *InlineKeyboardMarkup, error) {
	rep := b.readinessReport(ctx)
	mode := rep.Mode.EffectiveMode
	if mode == "" {
		mode = automation.ModeShadow
	}

	var sb strings.Builder
	if b.cfg.Language == "en" {
		sb.WriteString("<b>⚙️ Automation Policy Mode &amp; Readiness</b>\n\n")
	} else {
		sb.WriteString("<b>⚙️ حالت سیاست اتوماسیون و وضعیت آمادگی</b>\n\n")
	}
	if notice != "" {
		sb.WriteString(notice + "\n\n")
	}

	authLabel := localized(b.cfg.Language, "ثبت‌نشده / نامعتبر (غیرفعال)", "not configured (disabled)")
	if rep.Mode.Authorized {
		authLabel = rep.Mode.AuthorizedBy
	}
	fmt.Fprintf(&sb, "• %s: <b><code>%s</code></b>\n", localized(b.cfg.Language, "حالت فعال", "Effective mode"), html.EscapeString(mode))
	fmt.Fprintf(&sb, "• %s: <code>%s</code>\n", localized(b.cfg.Language, "مجوز controlled_auto", "controlled_auto authorizer"), html.EscapeString(authLabel))
	if rep.Mode.AuthorizationRevoked || rep.Mode.Mismatch {
		msg := rep.Mode.ReasonFA
		if b.cfg.Language == "en" {
			msg = rep.Mode.ReasonEN
		}
		fmt.Fprintf(&sb, "⚠️ <b>%s:</b> %s\n", localized(b.cfg.Language, "هشدار همگام‌سازی", "Sync warning"), html.EscapeString(msg))
	}

	sb.WriteString(localized(b.cfg.Language, "\n<b>ارزیابی آمادگی حالت‌ها:</b>\n", "\n<b>Mode Eligibility:</b>\n"))
	for _, m := range rep.Modes {
		badge := "✅"
		if !m.Eligible {
			badge = "🔒"
		} else if len(m.WarningsFA) > 0 && m.Mode == automation.ModeControlledAuto {
			badge = "🟡"
		}
		if m.Current {
			badge = "✓ " + badge
		}
		label := m.LabelFA
		if b.cfg.Language == "en" {
			label = m.LabelEN
		}
		statusText := localized(b.cfg.Language, "آماده", "ready")
		if !m.Eligible {
			statusText = localized(b.cfg.Language, "غیرفعال — پیش‌نیاز ناقص", "blocked")
		} else if m.Current {
			statusText = localized(b.cfg.Language, "فعال", "active")
		}
		fmt.Fprintf(&sb, "%s <code>%s</code> — <b>%s</b> (%s)\n", badge, html.EscapeString(m.Mode), html.EscapeString(statusText), html.EscapeString(label))
		if !m.Eligible {
			blockers := m.BlockersFA
			if b.cfg.Language == "en" {
				blockers = m.BlockersEN
			}
			limit := len(blockers)
			if limit > 3 {
				limit = 3
			}
			for i := 0; i < limit; i++ {
				fmt.Fprintf(&sb, "   ↳ %s\n", html.EscapeString(blockers[i]))
			}
		} else if m.Mode == automation.ModeControlledAuto && len(m.WarningsFA) > 0 {
			warnings := m.WarningsFA
			if b.cfg.Language == "en" {
				warnings = m.WarningsEN
			}
			fmt.Fprintf(&sb, "   ↳ <i>%s</i>\n", html.EscapeString(warnings[0]))
		}
	}

	// Optional integrations status (explicitly non-blocking for routine deterministic monitoring).
	var optParts []string
	for _, c := range rep.Checks {
		if c.Mandatory || c.Key == "measurement_evidence" {
			continue
		}
		optParts = append(optParts, fmt.Sprintf("%s=%s", c.Key, c.Status))
	}
	if len(optParts) > 0 {
		fmt.Fprintf(&sb, "\n• %s: <code>%s</code>\n",
			localized(b.cfg.Language, "سرویس‌های اختیاری (غیرمسدودکننده)", "Optional integrations (non-blocking)"),
			html.EscapeString(strings.Join(optParts, ", ")))
	}
	if !rep.Mode.Authorized && !strings.Contains(notice, "controlled_auto_authorized_by") {
		cfgPath := nonEmptyStr(rep.ConfigPath, config.DefaultConfigPath)
		if b.cfg.Language == "en" {
			fmt.Fprintf(&sb, "\n📌 To authorize controlled_auto, set <code>automation.controlled_auto_authorized_by</code> in <code>%s</code> and restart clivpn.", html.EscapeString(cfgPath))
		} else {
			fmt.Fprintf(&sb, "\n📌 برای مجوز <code>controlled_auto</code>، فیلد <code>automation.controlled_auto_authorized_by</code> را در <code>%s</code> تنظیم و سرویس را ریستارت کنید.", html.EscapeString(cfgPath))
		}
	}

	modeBtn := func(id, baseLbl string) InlineKeyboardButton {
		if mode == id {
			return button("✓ "+baseLbl, "auto:setmode:"+id)
		}
		return button(baseLbl, "auto:setmode:"+id)
	}
	caBtn := button(localized(b.cfg.Language, "🔒 controlled_auto (پیش‌نیاز ناقص)", "🔒 controlled_auto (blocked)"), "auto:modeinfo:controlled_auto")
	if caInfo, ok := rep.ModeInfo(automation.ModeControlledAuto); ok && caInfo.Eligible {
		if mode == automation.ModeControlledAuto {
			caBtn = button("✓ ⚡ controlled_auto", "auto:mode")
		} else {
			caBtn = button(localized(b.cfg.Language, "⚡ controlled_auto (آماده)", "⚡ controlled_auto (ready)"), "auto:confirmmode:controlled_auto")
		}
	}

	rows := [][]InlineKeyboardButton{
		{modeBtn(automation.ModeMonitor, "👁️ monitor"), modeBtn(automation.ModeShadow, "🌒 shadow")},
		{modeBtn(automation.ModeApproval, "✋ approval"), caBtn},
	}
	if rep.Mode.Mismatch {
		rows = append(rows, []InlineKeyboardButton{
			button(localized(b.cfg.Language, "🔄 همگام‌سازی حالت فایل و دیتابیس", "🔄 Sync YAML & DB Mode"), "auto:syncmode"),
		})
	}
	rows = append(rows, []InlineKeyboardButton{
		button(localized(b.cfg.Language, "🔙 بازگشت به اتوپایلت", "🔙 Back to Autopilot"), "ux:autopilot"), button(localized(b.cfg.Language, "♻️ بروزرسانی", "♻️ Refresh"), "auto:mode"),
	})
	rows = append(rows, b.uxSectionNavRows(ctx)...)
	return sb.String(), &InlineKeyboardMarkup{InlineKeyboard: rows}, nil
}

func (b *Bot) readinessReport(ctx context.Context) automation.ReadinessReport {
	if b.deps.Readiness != nil {
		return b.deps.Readiness(ctx)
	}
	if rp, ok := b.deps.Automation.(interface {
		Readiness(context.Context) automation.ReadinessReport
	}); ok {
		return rp.Readiness(ctx)
	}
	var st automation.SafetyState
	mode := nonEmptyStr(b.deps.AutomationConfig.Mode, automation.ModeShadow)
	if b.deps.Automation != nil {
		if s, err := b.deps.Automation.Status(); err == nil {
			st = s
		}
		if m := b.deps.Automation.CurrentMode(); m != "" {
			mode = m
		}
	} else if b.deps.Store != nil {
		p := orchestration.ReadPauseFlags(b.deps.Store)
		st.GlobalPaused = p.Automation
		st.DNSPaused = p.DNS
		st.N8NPaused = p.N8N
	}
	cfg := &config.Config{
		Storage:    config.StorageConfig{DBPath: ""},
		Automation: b.deps.AutomationConfig,
		DNSManager: b.deps.DNSConfig,
		N8N:        b.deps.N8NConfig,
		AI:         b.deps.AIConfig,
	}
	cfg.Automation.Mode = mode
	ms := automation.ResolveModeState(cfg, b.deps.AutomationConfig.Mode, "", b.deps.Store)
	var nh *orchestration.OrchestrationHealth
	if b.deps.N8NHealth != nil {
		h := b.deps.N8NHealth(ctx)
		nh = &h
	}
	dnsReady := b.deps.DNSConfig.Enabled && strings.TrimSpace(b.deps.DNSConfig.Provider) != "" && len(b.deps.DNSConfig.AllowedZones) > 0
	return automation.AssessReadiness(ctx, automation.ReadinessInput{
		Config:          cfg,
		ConfigPath:      b.deps.ConfigPath,
		Store:           b.deps.Store,
		ModeState:       ms,
		Safety:          st,
		DNSReady:        dnsReady,
		DNSProvider:     b.deps.DNSConfig.Provider,
		DNSAllowedZones: b.deps.DNSConfig.AllowedZones,
		N8NHealth:       nh,
	})
}

func readinessStateLabelFA(state string) string {
	switch state {
	case "ready":
		return "آماده"
	case "degraded":
		return "فعال با هشدار"
	case "blocked":
		return "محدود / نیازمند پیش‌نیاز"
	case "stopped":
		return "توقف اضطراری"
	case "off":
		return "غیرفعال"
	default:
		return state
	}
}

func localizeAutomationError(lang string, err error) string {
	if err == nil {
		return ""
	}
	raw := orchestration.RedactString(err.Error())
	low := strings.ToLower(raw)
	isEN := lang == "en"

	switch {
	case errors.Is(err, automation.ErrControlledAutoUnauthorized):
		if isEN {
			return "controlled_auto requires a valid automation.controlled_auto_authorized_by entry in config.yaml."
		}
		return "حالت controlled_auto نیاز به مجوز صریح مدیر در فایل پیکربندی (automation.controlled_auto_authorized_by) دارد."
	case errors.Is(err, automation.ErrEmergencyStop):
		if isEN {
			return "Emergency Stop is active. Release Emergency Stop with explicit confirmation first."
		}
		return "توقف اضطراری فعال است؛ ابتدا با تایید صریح از توقف اضطراری خارج شوید."
	case errors.Is(err, automation.ErrAutomationDisabled):
		if isEN {
			return "Autopilot is disabled in config (automation.enabled=false)."
		}
		return "اتوپایلت در فایل پیکربندی غیرفعال است (automation.enabled=false)."
	case errors.Is(err, automation.ErrInvalidMode):
		if isEN {
			return "Invalid automation policy mode."
		}
		return "حالت سیاست اتوماسیون انتخاب‌شده معتبر نیست."
	case errors.Is(err, automation.ErrModePersistenceFailed):
		if isEN {
			return "Failed to persist mode change in SQLite; previous state was preserved: " + raw
		}
		return "ذخیره تغییر حالت در پایگاه‌داده ناموفق بود و وضعیت قبلی حفظ شد: " + raw
	case errors.Is(err, automation.ErrGuardPaused):
		if isEN {
			return "Execution blocked by persistent pause or emergency stop control."
		}
		return "اجرای خودکار به دلیل توقف ایمنی یا توقف اضطراری مسدود است."
	case errors.Is(err, automation.ErrGuardFrozen):
		if isEN {
			return "Target service or inbound is protected by freeze or manual lock."
		}
		return "سرویس یا اینباند هدف توسط فریز یا قفل دستی محافظت می‌شود و تغییر خودکار مسدود است."
	case errors.Is(err, automation.ErrGuardStale):
		if isEN {
			return "Measurement evidence is missing or stale; automated mutation refused."
		}
		return "شواهد اندازه‌گیری قدیمی یا ناقص هستند؛ تغییر خودکار مجاز نیست."
	case errors.Is(err, automation.ErrGuardCooldown):
		if isEN {
			return "Action blocked by cooldown window."
		}
		return "اجرای مجدد به دلیل پنجره انتظار (Cooldown) فعلاً مسدود است."
	case errors.Is(err, automation.ErrGuardOscillation):
		if isEN {
			return "Action blocked to prevent route oscillation."
		}
		return "اقدام برای جلوگیری از نوسان پی‌درپی (Oscillation) مسدود شد."
	case errors.Is(err, automation.ErrGuardRetryBudget):
		if isEN {
			return "Incident retry budget exhausted."
		}
		return "سقف مجاز تلاش مجدد برای این حادثه به پایان رسیده است."
	case errors.Is(err, automation.ErrGuardConcurrency):
		if isEN {
			return "Maximum concurrent recovery operations reached."
		}
		return "حداکثر تعداد عملیات هم‌زمان بازیابی در حال اجراست."
	case strings.Contains(low, "automation controller unavailable"):
		if isEN {
			return "Automation controller is currently unavailable."
		}
		return "کنترل‌کننده اتوپایلت در حال حاضر در دسترس نیست."
	case strings.Contains(low, "panel store is unavailable") || strings.Contains(low, "store is required"):
		if isEN {
			return "State database is currently unavailable."
		}
		return "پایگاه‌داده وضعیت پنل در دسترس نیست."
	case strings.Contains(low, "has expired"):
		if isEN {
			return "Recovery plan has expired; run a fresh evaluation cycle first."
		}
		return "مهلت اعتبار طرح بازیابی به پایان رسیده است؛ پس از ارزیابی جدید اقدام کنید."
	case strings.Contains(low, "not eligible"):
		if isEN {
			return "Recovery plan is not eligible for automated execution."
		}
		return "این طرح از نظر سیاست‌های ایمنی مجاز به اجرا نیست."
	default:
		if isEN {
			return raw
		}
		return "خطا در اجرای عملیات اتوپایلت: " + raw
	}
}

func (b *Bot) autoAuditView(_ context.Context) (string, *InlineKeyboardMarkup, error) {
	if b.deps.Store == nil {
		return "", nil, fmt.Errorf("panel store is unavailable")
	}
	ops, err := b.deps.Store.ListAutomationOperations("", 8)
	if err != nil {
		return "", nil, fmt.Errorf("read automation operations: %w", err)
	}
	aud, err := b.deps.Store.ListAutomationAuditEvents(8)
	if err != nil {
		return "", nil, fmt.Errorf("read automation audit events: %w", err)
	}
	var sb strings.Builder
	sb.WriteString("<b>📜 عملیات تراکنشی DNS و گزارش‌های ممیزی</b>\n\n")
	var rows [][]InlineKeyboardButton
	for _, op := range ops {
		fmt.Fprintf(&sb, "• <code>%s</code> | سرویس: %s | وضعیت: <b>%s</b>\n",
			html.EscapeString(op.OperationID), html.EscapeString(op.ServiceID), html.EscapeString(op.Status))
		if op.Status == storage.AutoStateRecovered && len(rows) < 3 {
			rows = append(rows, []InlineKeyboardButton{
				button("↩️ بازگشت دستی "+op.ServiceID, "auto:rollback:"+op.OperationID),
			})
		}
	}
	sb.WriteString("\n<b>رویدادهای ممیزی اخیر:</b>\n")
	for _, ev := range aud {
		fmt.Fprintf(&sb, "• <code>%s</code> [%s] %s\n",
			html.EscapeString(ev.EventType), html.EscapeString(ev.Actor),
			html.EscapeString(orchestration.RedactString(ev.Summary)))
	}
	rows = append(rows, []InlineKeyboardButton{
		button(localized(b.cfg.Language, "🤖 مرکز اتوماسیون", "🤖 Automation Center"), "auto:menu"),
		button(localized(b.cfg.Language, "♻️ بروزرسانی", "♻️ Refresh"), "auto:audit"),
	})
	return sb.String(), &InlineKeyboardMarkup{InlineKeyboard: rows}, nil
}

func nonEmptyStr(a, b string) string {
	if strings.TrimSpace(a) != "" {
		return a
	}
	return b
}
