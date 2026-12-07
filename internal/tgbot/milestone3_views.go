package tgbot

import (
	"context"
	"fmt"
	"html"
	"strings"
	"time"

	"clivpn/internal/benchmark"
	"clivpn/internal/benchmark/aggregate"
	"clivpn/internal/capability"
	"clivpn/internal/profile"
)

func milestone3SubmenuKeyboard(language string) *InlineKeyboardMarkup {
	if language == "en" {
		return &InlineKeyboardMarkup{InlineKeyboard: [][]InlineKeyboardButton{
			{button("🧩 Core & Panel Inventory", "m3:inventory"), button("📚 Capability Registry", "m3:caps")},
			{button("🗺️ Protocol Support Matrix", "m3:matrix"), button("📏 MTU & Overhead Guide", "m3:mtu")},
			{button("🧬 Lab Profiles & Revisions", "m3:profiles"), button("🔬 Isolated Lab Validation", "m3:lab")},
			{button("🛡️ Real Container Lab", "m4:menu"), button("🧭 Measurement Provenance", "m3:provenance")},
			{button("🇮🇷 Real-ISP Readiness", "m3:readiness"), button("🧪 Benchmark Menu", "bench:menu")},
			{button("🏠 Main Menu", "menu")},
		}}
	}
	return &InlineKeyboardMarkup{InlineKeyboard: [][]InlineKeyboardButton{
		{button("🧩 موجودی هسته و پنل", "m3:inventory"), button("📚 فهرست قابلیت‌ها", "m3:caps")},
		{button("🗺️ ماتریس پشتیبانی پروتکل", "m3:matrix"), button("📏 معنای MTU و سربار", "m3:mtu")},
		{button("🧬 پروفایل‌های آزمایشگاه", "m3:profiles"), button("🔬 وضعیت آزمایشگاه ایزوله", "m3:lab")},
		{button("🛡️ آزمایشگاه واقعی کانتینری", "m4:menu"), button("🧭 اصالت و مسیر اندازه‌گیری", "m3:provenance")},
		{button("🇮🇷 آمادگی پوشش واقعی ISP", "m3:readiness"), button("🧪 منوی اندازه‌گیری", "bench:menu")},
		{button("🏠 منوی اصلی", "menu")},
	}}
}

func milestone3BackKeyboard(language, refresh string) *InlineKeyboardMarkup {
	return &InlineKeyboardMarkup{InlineKeyboard: [][]InlineKeyboardButton{
		{
			button(localized(language, "🧬 منوی رجیستری و آزمایشگاه", "🧬 Registry & Lab menu"), "m3:menu"),
			button(localized(language, "♻️ بروزرسانی", "♻️ Refresh"), refresh),
		},
		{button(localized(language, "🏠 منوی اصلی", "🏠 Main menu"), "menu")},
	}}
}

func (b *Bot) handleMilestone3Callback(ctx context.Context, chatID int64, messageID int, data string) error {
	var (
		text     string
		keyboard *InlineKeyboardMarkup
		err      error
	)
	switch data {
	case "m3:menu":
		text, keyboard, err = b.m3MenuView(ctx)
	case "m3:inventory":
		text, keyboard, err = b.m3InventoryView(ctx)
	case "m3:caps":
		text, keyboard, err = b.m3CapabilitiesView(ctx)
	case "m3:matrix":
		text, keyboard, err = b.m3MatrixView(ctx)
	case "m3:mtu":
		text, keyboard, err = b.m3MTUView(ctx)
	case "m3:profiles":
		text, keyboard, err = b.m3ProfilesView(ctx)
	case "m3:lab":
		text, keyboard, err = b.m3LabValidationView(ctx)
	case "m3:provenance":
		text, keyboard, err = b.m3ProvenanceView(ctx)
	case "m3:readiness":
		text, keyboard, err = b.m3ISPReadinessView(ctx)
	default:
		err = fmt.Errorf("unknown milestone 3 callback %q", data)
	}
	return b.reply(ctx, chatID, messageID, text, keyboard, err)
}

func (b *Bot) m3MenuView(_ context.Context) (string, *InlineKeyboardMarkup, error) {
	if b.deps.Store == nil {
		return "", nil, fmt.Errorf("panel store is unavailable")
	}
	invs, _ := b.deps.Store.ListCoreInventory()
	profs, _ := b.deps.Store.ListLabProfiles()
	runs, _ := b.deps.Store.ListLabRuns("", 20)

	var sb strings.Builder
	sb.WriteString("<b>🧬 هوش پروتکل، قابلیت‌ها و آزمایشگاه ایزوله</b>\n")
	sb.WriteString("🔒 صرفاً خواندنی و مشورتی — <b>بدون مجوز اعمال در تولید</b>\n\n")
	fmt.Fprintf(&sb, "• کشف قابلیت‌ها فعال: <b>%s</b> (حالت: فقط‌خواندنی)\n",
		localizeYesNo(b.cfg.Language, b.deps.CapabilityConfig.Enabled))
	fmt.Fprintf(&sb, "• آزمایشگاه ایزوله فعال: <b>%s</b> (ایزوله | دسترسی به تولید: <b>خیر</b>)\n",
		localizeYesNo(b.cfg.Language, b.deps.LabConfig.Enabled))
	fmt.Fprintf(&sb, "• موجودی هسته/پنل: <b>%d</b> | پروفایل آزمایشگاهی: <b>%d</b> | اجراهای آزمایشگاه: <b>%d</b>\n\n",
		len(invs), len(profs), len(runs))
	sb.WriteString("نتایج آزمایشگاه هرگز جایگزین شواهد واقعی ISPهای ایران نمی‌شوند.")
	return sb.String(), milestone3SubmenuKeyboard(b.cfg.Language), nil
}

// View 1: Core & Panel Inventory
func (b *Bot) m3InventoryView(_ context.Context) (string, *InlineKeyboardMarkup, error) {
	if b.deps.Store == nil {
		return "", nil, fmt.Errorf("panel store is unavailable")
	}
	invs, err := b.deps.Store.ListCoreInventory()
	if err != nil {
		return "", nil, err
	}
	var sb strings.Builder
	sb.WriteString("<b>🧩 موجودی هسته و پنل (فقط خواندنی)</b>\n\n")
	if len(invs) == 0 {
		sb.WriteString("هنوز هیچ موجودی محلی ثبت نشده است (ناموجود).\n")
		sb.WriteString("برای کشف فقط-خواندنی هسته/پنل دستور <code>clivpn init</code> یا <code>clivpn capability discover</code> را اجرا کنید.\n")
	} else {
		for _, inv := range invs {
			state := "ناموجود"
			if inv.Available {
				state = "موجود"
			}
			ver := inv.Version
			if ver == "" {
				ver = "نامشخص"
			}
			shaShort := "-"
			if len(inv.BinarySHA256) >= 12 {
				shaShort = inv.BinarySHA256[:12] + "…"
			}
			fmt.Fprintf(&sb, "• <b>%s</b> (%s): وضعیت=<b>%s</b> نسخه=<code>%s</code> SHA=<code>%s</code>\n",
				html.EscapeString(inv.InventoryID), html.EscapeString(inv.ComponentKind), state,
				html.EscapeString(ver), html.EscapeString(shaShort))
			if inv.UnavailableReason != "" {
				fmt.Fprintf(&sb, "  دلیل عدم دسترس: %s\n", html.EscapeString(localizeRawText(b.cfg.Language, inv.UnavailableReason)))
			}
		}
	}
	sb.WriteString("\n🔒 این نما صرفاً خواندنی است و هیچ تغییری در سرور تولید ایجاد نمی‌کند.")
	return sb.String(), milestone3BackKeyboard(b.cfg.Language, "m3:inventory"), nil
}

// View 2: Capability Registry Summary
func (b *Bot) m3CapabilitiesView(_ context.Context) (string, *InlineKeyboardMarkup, error) {
	if b.deps.Store == nil {
		return "", nil, fmt.Errorf("panel store is unavailable")
	}
	now := time.Now().UTC()
	reg := capability.DefaultRegistry(now)
	rev := reg.BuildRevision(now)
	storedRevs, _ := b.deps.Store.ListCapabilityRegistryRevisions(5)
	obs, _ := b.deps.Store.ListCapabilityObservations("", 50)

	var sb strings.Builder
	sb.WriteString("<b>📚 خلاصه فهرست قابلیت‌های پروتکل</b>\n\n")
	fmt.Fprintf(&sb, "• نسخه اسکیما: <code>%s</code>\n", html.EscapeString(rev.SchemaVersion))
	fmt.Fprintf(&sb, "• شناسه فهرست فعلی: <code>%s</code>\n", html.EscapeString(rev.RevisionID))
	fmt.Fprintf(&sb, "• تعداد تعاریف ثبت‌شده: <b>%d</b> | مشاهدات ذخیره‌شده: <b>%d</b> | اسنپ‌شات‌ها: <b>%d</b>\n",
		rev.DefinitionCount, len(obs), len(storedRevs))
	sb.WriteString("• حالت کشف: فقط‌خواندنی | مجوز اعمال خودکار: <b>خیر</b>\n\n")
	sb.WriteString("قانون ایمنی: قابلیت‌های تاییدنشده یا دارای شواهد متناقض همیشه مسدود (fail-closed) می‌مانند.")
	return sb.String(), milestone3BackKeyboard(b.cfg.Language, "m3:caps"), nil
}

// View 3: Protocol/Transport Support Matrix
func (b *Bot) m3MatrixView(_ context.Context) (string, *InlineKeyboardMarkup, error) {
	if b.deps.Store == nil {
		return "", nil, fmt.Errorf("panel store is unavailable")
	}
	now := time.Now().UTC()
	reg := capability.DefaultRegistry(now)
	if invs, err := b.deps.Store.ListCoreInventory(); err == nil {
		for _, r := range invs {
			reg.AddInventory(capability.CoreInventory{
				InventoryID:       r.InventoryID,
				ComponentKind:     r.ComponentKind,
				CoreFamily:        capability.NormalizeCore(r.CoreFamily),
				Version:           r.Version,
				BinarySHA256:      r.BinarySHA256,
				DigestVerified:    r.DigestVerified,
				ExposedProtocols:  r.ExposedProtocols,
				ExposedTransports: r.ExposedTransports,
				Available:         r.Available,
				UnavailableReason: r.UnavailableReason,
				DiscoveredAt:      r.DiscoveredAt,
				ExpiresAt:         r.ExpiresAt,
			})
		}
	}
	var sb strings.Builder
	sb.WriteString("<b>🗺️ ماتریس پشتیبانی پروتکل/ترنسپورت</b>\n")
	sb.WriteString("تفکیک دقیق: مشخصات بالادستی، هسته محلی، پنل، کلاینت و آزمایشگاه\n\n")
	defs := reg.ListDefinitions()
	limit := len(defs)
	if limit > 12 {
		limit = 12
	}
	for _, d := range defs[:limit] {
		ev := reg.Evaluate(capability.EvaluationQuery{
			CoreFamily:  d.CoreFamily,
			CoreVersion: d.MinCoreVersion,
			Protocol:    d.Protocol,
			Transport:   d.Transport,
		}, now)
		fmt.Fprintf(&sb, "• <code>%s</code>: موثر=<b>%s</b> | مشخصات=%s | هسته=%s | پنل=%s | لب=%s\n",
			html.EscapeString(d.CapabilityID),
			html.EscapeString(localizeCapabilityState(b.cfg.Language, string(ev.EffectiveState))),
			html.EscapeString(localizeCapabilityState(b.cfg.Language, string(ev.SpecState))),
			html.EscapeString(localizeCapabilityState(b.cfg.Language, string(ev.LocalCoreSupported))),
			html.EscapeString(localizeCapabilityState(b.cfg.Language, string(ev.PanelExposed))),
			localizeYesNo(b.cfg.Language, ev.LabValidated))
	}
	sb.WriteString("\n🔒 وجود پشتیبانی در مشخصات، جایگزین اعتبارسنجی آزمایشگاه یا تایید هسته محلی نیست.")
	return sb.String(), milestone3BackKeyboard(b.cfg.Language, "m3:matrix"), nil
}

// View 4: MTU & Encapsulation Overhead Guidance
func (b *Bot) m3MTUView(_ context.Context) (string, *InlineKeyboardMarkup, error) {
	ctrls := capability.DefaultMTUControls()
	ov4 := capability.EstimateEncapsulationOverhead(false, capability.ProtoWireGuard, capability.TransQUIC)
	ov6 := capability.EstimateEncapsulationOverhead(true, capability.ProtoVLESS, capability.TransXHTTP)

	var sb strings.Builder
	sb.WriteString("<b>📏 معنای فنی MTU و سربار انکپسولیشن</b>\n\n")
	sb.WriteString("⚠️ <b>هیچ تنظیم سراسری MTU اینباند برای همه پروتکل‌ها وجود ندارد.</b>\n")
	sb.WriteString("پروتکل‌های مبتنی بر TCP/WS/gRPC/XHTTP فاقد فیلد L3 MTU اینباند هستند و تغییر MTU رابط سیستم‌عامل کل میزبان را متاثر می‌کند.\n\n")
	for _, c := range ctrls {
		if len(sb.String()) > 2600 {
			break
		}
		fmt.Fprintf(&sb, "• <code>%s</code> [%s]: وضعیت=%s موجود=%s تغییرتولید=<b>خیر</b>\n",
			html.EscapeString(c.ControlID), html.EscapeString(string(c.Scope)),
			html.EscapeString(localizeCapabilityState(b.cfg.Language, string(c.State))),
			localizeYesNo(b.cfg.Language, c.ExistsInImplementation))
	}
	fmt.Fprintf(&sb, "\nبرآورد تشخیصی سربار (لینک ۱۵۰۰ بایت؛ نه نسخه ISP):\n• WireGuard/IPv4: ~%dB سربار (حداکثر payload ≈ %dB)\n• VLESS-XHTTP/IPv6: ~%dB سربار (حداکثر payload ≈ %dB)",
		ov4.ApproxHeaderBytes, ov4.MaxPayloadEstimate, ov6.ApproxHeaderBytes, ov6.MaxPayloadEstimate)
	return sb.String(), milestone3BackKeyboard(b.cfg.Language, "m3:mtu"), nil
}

// View 5: Immutable Lab Profiles & Revisions
func (b *Bot) m3ProfilesView(_ context.Context) (string, *InlineKeyboardMarkup, error) {
	if b.deps.Store == nil {
		return "", nil, fmt.Errorf("panel store is unavailable")
	}
	profs, err := b.deps.Store.ListLabProfiles()
	if err != nil {
		return "", nil, err
	}
	var sb strings.Builder
	sb.WriteString("<b>🧬 پروفایل‌های تغییرناپذیر آزمایشگاه</b>\n")
	sb.WriteString("🔒 بدون کپی اعتبارنامه تولید و بدون مجوز استقرار (<code>production_deployable=false</code>)\n\n")
	if len(profs) == 0 {
		_, examples := profile.FixtureExamples(time.Now().UTC())
		fmt.Fprintf(&sb, "هنوز پروفایلی در پایگاه‌داده ثبت نشده است. (%d نمونه آزمایشگاهی آماده در CLI موجود است.)\n", len(examples))
	} else {
		for _, p := range profs {
			fmt.Fprintf(&sb, "• <code>%s</code> (%s) | هسته=<code>%s</code> %s/%s | نسخه=<b>r%d</b> | وضعیت=<b>%s</b>\n",
				html.EscapeString(p.ProfileID), html.EscapeString(p.Label),
				html.EscapeString(p.CoreFamily), html.EscapeString(p.Protocol),
				html.EscapeString(p.Transport), p.CurrentRevision, html.EscapeString(p.Status))
		}
	}
	return sb.String(), milestone3BackKeyboard(b.cfg.Language, "m3:profiles"), nil
}

// View 6: Isolated Lab Validation Status & 7 Stages
func (b *Bot) m3LabValidationView(_ context.Context) (string, *InlineKeyboardMarkup, error) {
	if b.deps.Store == nil {
		return "", nil, fmt.Errorf("panel store is unavailable")
	}
	runs, err := b.deps.Store.ListLabRuns("", 5)
	if err != nil {
		return "", nil, err
	}
	var sb strings.Builder
	sb.WriteString("<b>🔬 وضعیت آزمایشگاه ایزوله و ۷ مرحله اعتبارسنجی</b>\n")
	fmt.Fprintf(&sb, "فعال: <b>%s</b> | حالت: ایزوله | دسترسی به تولید: <b>خیر</b>\n\n",
		localizeYesNo(b.cfg.Language, b.deps.LabConfig.Enabled))
	if len(runs) == 0 {
		sb.WriteString("هیچ اجرای آزمایشگاهی ثبت نشده است. نتایج آزمایشگاه هرگز به پوشش عملیاتی ISP ارتقا نمی‌یابند.\n")
	} else {
		for _, r := range runs {
			fmt.Fprintf(&sb, "• <code>%s</code> (%s@r%d): وضعیت=<b>%s</b> | نوع=<code>%s</code> | هسته‌واقعی=%s | فیکسچر=%s | پاکسازی=%s\n",
				html.EscapeString(r.LabRunID), html.EscapeString(r.ProfileID), r.ProfileRevision,
				html.EscapeString(r.Status), html.EscapeString(r.ExecutionKind),
				localizeYesNo(b.cfg.Language, r.RealRuntimeValidated),
				localizeYesNo(b.cfg.Language, r.SyntheticFixturePassed),
				localizeYesNo(b.cfg.Language, r.CleanupVerified))
		}
	}
	sb.WriteString("\n🔒 واجد شرایط تولید: <b>خیر</b> | مجوز استقرار خودکار: <b>خیر</b>")
	return sb.String(), milestone3BackKeyboard(b.cfg.Language, "m3:lab"), nil
}

// View 7: Measurement Provenance & Path Classification
func (b *Bot) m3ProvenanceView(_ context.Context) (string, *InlineKeyboardMarkup, error) {
	var sb strings.Builder
	sb.WriteString("<b>🧭 اصالت و طبقه‌بندی مسیر اندازه‌گیری</b>\n\n")
	for _, pc := range []benchmark.PathClassification{
		benchmark.PathDirect,
		benchmark.PathUnverified,
		benchmark.PathControlledLab,
		benchmark.PathOperatorAttested,
		benchmark.PathEndpointAuthenticated,
		benchmark.PathIndependentlyCorroborated,
	} {
		fmt.Fprintf(&sb, "• <code>%s</code> (مجاز برای اینباند عملیاتی: <b>%s</b>)\n  %s\n",
			html.EscapeString(string(pc)), localizeYesNo(b.cfg.Language, pc.EligibleForInboundOperational()), html.EscapeString(pc.TrustAssumption()))
	}
	sb.WriteString("\n⚠️ امضای متادیتای job هرگز اثبات رمزنگاری مسیر شبکه نیست و شواهد آزمایشگاه از آمار اپراتورها جدا هستند.")
	return sb.String(), milestone3BackKeyboard(b.cfg.Language, "m3:provenance"), nil
}

// View 8: Real-ISP Coverage & Enrollment Readiness
func (b *Bot) m3ISPReadinessView(_ context.Context) (string, *InlineKeyboardMarkup, error) {
	if b.deps.Store == nil {
		return "", nil, fmt.Errorf("panel store is unavailable")
	}
	now := time.Now().UTC()
	aggs, _ := b.loadCurrentAggregates()
	covs := aggregate.BuildISPCoverage(aggs, now)

	var sb strings.Builder
	sb.WriteString("<b>🇮🇷 آمادگی و پوشش واقعی ISPهای ایران</b>\n")
	sb.WriteString("نتایج آزمایشگاه و داده‌های مصنوعی در این پوشش محاسبه نمی‌شوند.\n\n")
	for _, c := range covs {
		fmt.Fprintf(&sb, "• <b>%s</b> (%s): <b>%s</b> | عامل تاییدشده=<b>%d</b> | پنجره مستقل=<b>%d</b>\n",
			html.EscapeString(c.ISPFamily), html.EscapeString(c.DisplayCode),
			html.EscapeString(localizeCoverageStatus(b.cfg.Language, string(c.CoverageStatus))), c.VerifiedAgents, c.IndependentWindows)
	}
	sb.WriteString("\n<b>چک‌لیست ثبت عامل واقعی مجاز:</b>\n")
	sb.WriteString("۱) ثبت عامل مجاز با توکن مستقل روی شبکه هر اپراتور (مخابرات، ایرانسل، همراه اول، شاتل)\n")
	sb.WriteString("۲) تایید مسیر توسط اپراتور یا راستی‌آزمایی مستقل\n")
	sb.WriteString("۳) حداقل ۲ عامل مستقل یا ۳ پنجره زمانی مجزا برای پوشش معتبر\n")
	sb.WriteString("🔒 بدون مجوز اعمال خودکار در تولید")
	return sb.String(), milestone3BackKeyboard(b.cfg.Language, "m3:readiness"), nil
}

func nonEmptyOr(val, fallback string) string {
	if strings.TrimSpace(val) == "" {
		return fallback
	}
	return val
}
