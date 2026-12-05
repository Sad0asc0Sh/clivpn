package tgbot

import (
	"context"
	"fmt"
	"html"
	"strings"

	"clivpn/internal/automation"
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
		{button(localized(lang, "🚨 حوادث باز", "🚨 Open Incidents"), "auto:incidents"), button(localized(lang, "📋 طرح‌های تایید و بازیابی", "📋 Recovery Plans"), "auto:plans")},
		{button(localized(lang, "🌐 سلامت سرویس و DNS", "🌐 DNS & Endpoints"), "auto:dns"), button(localized(lang, "🔗 وضعیت n8n و گردش‌کار", "🔗 n8n Orchestration"), "auto:n8n")},
		{button(localized(lang, "⚙️ حالت سیاست اتوماسیون", "⚙️ Policy Mode"), "auto:mode"), button(localized(lang, "📜 گزارش ممیزی و تاریخچه", "📜 Audit & Ops"), "auto:audit")},
		{button(pGlobalLbl, pGlobalCB), button(pDNSLbl, pDNSCB), button(pN8NLbl, pN8NCB)},
		{button(localized(lang, "🏠 منوی اصلی", "🏠 Main Menu"), "menu"), button(localized(lang, "♻️ بروزرسانی", "♻️ Refresh"), "auto:menu")},
	}}
}

func milestone5BackKeyboard(lang, refresh string) *InlineKeyboardMarkup {
	return &InlineKeyboardMarkup{InlineKeyboard: [][]InlineKeyboardButton{
		{button(localized(lang, "🤖 مرکز اتوماسیون", "🤖 Automation Center"), "auto:menu"), button(localized(lang, "♻️ بروزرسانی", "♻️ Refresh"), refresh)},
		{button(localized(lang, "🏠 منوی اصلی", "🏠 Main Menu"), "menu")},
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
	case data == "auto:incidents":
		text, keyboard, err = b.autoIncidentsView(ctx)
	case data == "auto:plans":
		text, keyboard, err = b.autoPlansView(ctx)
	case data == "auto:dns":
		text, keyboard, err = b.autoDNSView(ctx)
	case data == "auto:n8n":
		text, keyboard, err = b.autoN8NView(ctx)
	case data == "auto:mode":
		text, keyboard, err = b.autoModeView(ctx)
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
		if b.deps.Automation == nil {
			err = fmt.Errorf("automation controller unavailable")
		} else {
			mode := strings.TrimPrefix(data, "auto:setmode:")
			err = b.deps.Automation.SetMode(mode, actor)
			if err == nil {
				text, keyboard, err = b.autoModeView(ctx)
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
			rep, rerr := b.deps.Automation.SummarizeIncidentReport(ctx, incID)
			if rerr != nil {
				err = rerr
			} else {
				var sb strings.Builder
				sb.WriteString("<b>🤖 گزارش تشخیصی هوش مصنوعی (فقط مشورتی)</b>\n")
				fmt.Fprintf(&sb, "• حادثه: <code>%s</code> | منبع: <code>%s</code>\n", html.EscapeString(rep.IncidentID), html.EscapeString(rep.Source))
				fmt.Fprintf(&sb, "• مجوز تغییر خودکار: <code>%v</code> (<code>advisory_only=%v</code>)\n\n", rep.CanAuthorizeMutation, rep.AdvisoryOnly)
				fmt.Fprintf(&sb, "<b>خلاصه:</b> %s\n", html.EscapeString(rep.Summary))
				fmt.Fprintf(&sb, "<b>تحلیل علت:</b> %s\n", html.EscapeString(rep.RootCauseExplanation))
				if len(rep.RecommendedOperatorActions) > 0 {
					sb.WriteString("\n<b>پیشنهادهای اپراتور:</b>\n")
					for _, a := range rep.RecommendedOperatorActions {
						fmt.Fprintf(&sb, "• %s\n", html.EscapeString(a))
					}
				}
				fmt.Fprintf(&sb, "\n⚠️ %s", html.EscapeString(rep.SafetyDisclaimer))
				text = sb.String()
				keyboard = milestone5BackKeyboard(b.cfg.Language, "auto:incidents")
			}
		}
	default:
		err = fmt.Errorf("unknown automation callback")
	}
	return b.reply(ctx, chatID, messageID, text, keyboard, err)
}

func (b *Bot) autoMenuView(_ context.Context) (string, *InlineKeyboardMarkup, error) {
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
		p1, _ := b.deps.Store.Setting(automation.SettingAutomationPaused)
		p2, _ := b.deps.Store.Setting(automation.SettingDNSPaused)
		p3, _ := b.deps.Store.Setting(automation.SettingN8NPaused)
		state.GlobalPaused = p1 == "true"
		state.DNSPaused = p2 == "true"
		state.N8NPaused = p3 == "true"
		if incs, err := b.deps.Store.ListServiceIncidents("open", 100); err == nil {
			state.OpenIncidents = len(incs)
		}
		if plans, err := b.deps.Store.ListRecoveryPlans("awaiting_approval", 100); err == nil {
			state.PendingPlans = len(plans)
		}
	}

	var sb strings.Builder
	sb.WriteString("<b>🤖 مرکز اتوماسیون، بازیابی سرویس و DNS (v1.9.0)</b>\n\n")
	fmt.Fprintf(&sb, "• حالت سیاست: <code>%s</code> | ارائه‌دهنده DNS: <code>%s</code>\n",
		html.EscapeString(mode), html.EscapeString(nonEmptyStr(b.deps.DNSConfig.Provider, "disabled")))
	fmt.Fprintf(&sb, "• توقف سراسری: <code>%v</code> | توقف DNS: <code>%v</code> | توقف n8n: <code>%v</code>\n",
		state.GlobalPaused, state.DNSPaused, state.N8NPaused)
	fmt.Fprintf(&sb, "• حوادث باز: <b>%d</b> | طرح‌های در انتظار تایید: <b>%d</b> | عملیات فعال: <b>%d</b>\n",
		state.OpenIncidents, state.PendingPlans, state.ActiveOperations)
	if len(state.FrozenServices) > 0 {
		fmt.Fprintf(&sb, "• سرویس‌های فریز شده: <code>%s</code>\n", html.EscapeString(strings.Join(state.FrozenServices, ", ")))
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
	recs, _ := b.deps.Store.ListManagedDNSRecords()
	locks, _ := b.deps.Store.ListDNSLocks()
	var sb strings.Builder
	sb.WriteString("<b>🌐 وضعیت سرویس‌ها و رکوردهای مدیریت‌شده DNS</b>\n")
	fmt.Fprintf(&sb, "زون‌های مجاز: <code>%s</code> | قفل‌های فعال: <b>%d</b> | رکوردها: <b>%d</b>\n\n",
		html.EscapeString(strings.Join(b.deps.DNSConfig.AllowedZones, ", ")), len(locks), len(recs))
	var rows [][]InlineKeyboardButton
	if len(eps) == 0 {
		sb.WriteString("سرویس مدیریت‌شده‌ای در رجیستری ثبت نشده است.\n")
	} else {
		for _, ep := range eps {
			fmt.Fprintf(&sb, "• <b>%s</b> (<code>%s</code> -> <code>%s</code>)\n  مالکیت: <code>%v</code> | گواهی سازگار: <code>%v</code> | فریز: <code>%v</code>\n",
				html.EscapeString(ep.ServiceID), html.EscapeString(ep.RecordName), html.EscapeString(ep.CurrentDestination),
				ep.OwnershipVerified, ep.CertCompatible, ep.Frozen)
			if len(rows) < 4 {
				if ep.Frozen {
					rows = append(rows, []InlineKeyboardButton{button("🔥 رفع فریز "+ep.ServiceID, "auto:unfreeze:"+ep.ServiceID)})
				} else {
					rows = append(rows, []InlineKeyboardButton{button("🧊 فریز "+ep.ServiceID, "auto:freeze:"+ep.ServiceID)})
				}
			}
		}
	}
	rows = append(rows, []InlineKeyboardButton{
		button(localized(b.cfg.Language, "🤖 مرکز اتوماسیون", "🤖 Automation Center"), "auto:menu"),
		button(localized(b.cfg.Language, "♻️ بروزرسانی", "♻️ Refresh"), "auto:dns"),
	})
	return sb.String(), &InlineKeyboardMarkup{InlineKeyboard: rows}, nil
}

func (b *Bot) autoN8NView(ctx context.Context) (string, *InlineKeyboardMarkup, error) {
	if b.deps.Store == nil {
		return "", nil, fmt.Errorf("panel store is unavailable")
	}
	var h orchestration.OrchestrationHealth
	if b.deps.N8NHealth != nil {
		h = b.deps.N8NHealth(ctx)
	} else {
		h.Enabled = b.deps.N8NConfig.Enabled
		h.BaseURL = b.deps.N8NConfig.BaseURL
		p, _ := b.deps.Store.Setting(automation.SettingN8NPaused)
		h.Paused = p == "true"
	}
	execs, _ := b.deps.Store.ListWorkflowExecutions(8)
	obx, _ := b.deps.Store.ListOutbox(8)
	var sb strings.Builder
	sb.WriteString("<b>🔗 وضعیت یکپارچه‌سازی n8n خودمیزبان</b>\n")
	fmt.Fprintf(&sb, "• فعال: <code>%v</code> | متوقف: <code>%v</code> | دسترس‌پذیر: <code>%v</code>\n", h.Enabled, h.Paused, h.Reachable)
	fmt.Fprintf(&sb, "• صف Outbox: <b>%d</b> | ناموفق دائمی: <b>%d</b>\n\n", len(obx), h.OutboxDeadLetter)
	for _, w := range execs {
		fmt.Fprintf(&sb, "• <code>%s</code> | %s | <b>%s</b>\n",
			html.EscapeString(w.ExecutionID), html.EscapeString(w.WorkflowName), html.EscapeString(w.Status))
	}
	if len(execs) == 0 {
		sb.WriteString("هنوز گردش‌کاری اجرا نشده است.\n")
	}
	return sb.String(), milestone5BackKeyboard(b.cfg.Language, "auto:n8n"), nil
}

func (b *Bot) autoModeView(_ context.Context) (string, *InlineKeyboardMarkup, error) {
	mode := automation.ModeShadow
	if b.deps.Automation != nil {
		mode = b.deps.Automation.CurrentMode()
	} else if b.deps.AutomationConfig.Mode != "" {
		mode = b.deps.AutomationConfig.Mode
	}
	authBy := nonEmptyStr(b.deps.AutomationConfig.ControlledAutoAuthorizedBy, "تنظیم‌نشده (غیرفعال)")
	var sb strings.Builder
	sb.WriteString("<b>⚙️ حالت سیاست اتوماسیون</b>\n\n")
	fmt.Fprintf(&sb, "• حالت فعلی: <b><code>%s</code></b>\n", html.EscapeString(mode))
	fmt.Fprintf(&sb, "• تاییدکننده حالت خودکار کنترل‌شده: <code>%s</code>\n", html.EscapeString(authBy))
	sb.WriteString("\n• <code>monitor</code>: پایش فقط-خواندنی\n• <code>shadow</code>: تولید طرح و اعلان بدون تغییر DNS (پیش‌فرض)\n• <code>approval</code>: اجرای تغییر صرفاً با تایید صریح ادمین\n• <code>controlled_auto</code>: اجرای محدود اقدامات کم‌ریسک با مجوز پیکربندی\n")
	kb := &InlineKeyboardMarkup{InlineKeyboard: [][]InlineKeyboardButton{
		{button("👁️ monitor", "auto:setmode:monitor"), button("🌒 shadow", "auto:setmode:shadow")},
		{button("✋ approval", "auto:setmode:approval"), button("⚡ controlled_auto", "auto:setmode:controlled_auto")},
		{button(localized(b.cfg.Language, "🤖 مرکز اتوماسیون", "🤖 Automation Center"), "auto:menu")},
	}}
	return sb.String(), kb, nil
}

func (b *Bot) autoAuditView(_ context.Context) (string, *InlineKeyboardMarkup, error) {
	if b.deps.Store == nil {
		return "", nil, fmt.Errorf("panel store is unavailable")
	}
	ops, _ := b.deps.Store.ListAutomationOperations("", 8)
	aud, _ := b.deps.Store.ListAutomationAuditEvents(8)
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
