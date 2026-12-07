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
)

func milestone4SubmenuKeyboard(language string) *InlineKeyboardMarkup {
	if language == "en" {
		return &InlineKeyboardMarkup{InlineKeyboard: [][]InlineKeyboardButton{
			{button("📦 Verified Runtimes", "m4:runtimes"), button("📈 Lab Knowledge", "m4:knowledge")},
			{button("📐 Lab MTU Verdicts", "m4:mtu"), button("🇮🇷 Field Readiness", "m4:readiness")},
			{button("🧬 Lab & Capabilities", "m3:menu"), button("🏠 Main Menu", "menu")},
		}}
	}
	return &InlineKeyboardMarkup{InlineKeyboard: [][]InlineKeyboardButton{
		{button("📦 باینری‌های تاییدشده هسته", "m4:runtimes"), button("📈 دانش پژوهشی آزمایشگاه", "m4:knowledge")},
		{button("📐 ارزیابی سازگاری MTU", "m4:mtu"), button("🇮🇷 آمادگی واقعی در برابر آزمایشگاه", "m4:readiness")},
		{button("🧬 منوی آزمایشگاه و قابلیت", "m3:menu"), button("🏠 منوی اصلی", "menu")},
	}}
}

func milestone4BackKeyboard(language, refresh string) *InlineKeyboardMarkup {
	return &InlineKeyboardMarkup{InlineKeyboard: [][]InlineKeyboardButton{
		{
			button(localized(language, "🛡️ منوی آزمایشگاه واقعی", "🛡️ Real Lab Menu"), "m4:menu"),
			button(localized(language, "♻️ بروزرسانی", "♻️ Refresh"), refresh),
		},
		{button(localized(language, "🏠 منوی اصلی", "🏠 Main menu"), "menu")},
	}}
}

func (b *Bot) handleMilestone4Callback(ctx context.Context, chatID int64, messageID int, data string) error {
	var (
		text     string
		keyboard *InlineKeyboardMarkup
		err      error
	)
	switch data {
	case "m4:menu":
		text, keyboard, err = b.m4MenuView(ctx)
	case "m4:runtimes":
		text, keyboard, err = b.m4RuntimesView(ctx)
	case "m4:knowledge":
		text, keyboard, err = b.m4KnowledgeView(ctx)
	case "m4:mtu":
		text, keyboard, err = b.m4MTUView(ctx)
	case "m4:readiness":
		text, keyboard, err = b.m4FieldReadinessView(ctx)
	default:
		err = fmt.Errorf("unknown milestone 4 callback %q", data)
	}
	return b.reply(ctx, chatID, messageID, text, keyboard, err)
}

func (b *Bot) m4MenuView(_ context.Context) (string, *InlineKeyboardMarkup, error) {
	if b.deps.Store == nil {
		return "", nil, fmt.Errorf("panel store is unavailable")
	}
	arts, _ := b.deps.Store.ListLabRuntimeArtifacts(true)
	kn, _ := b.deps.Store.ListLabKnowledge("", false, 20)
	jobs, _ := b.deps.Store.ListLabResearchJobs("", 20)
	realCount := 0
	for _, k := range kn {
		if k.RealRuntimeValidated {
			realCount++
		}
	}

	var sb strings.Builder
	sb.WriteString("<b>🛡️ آزمایشگاه اعتبارسنجی واقعی و پژوهش ایزوله</b>\n")
	sb.WriteString("🔒 صرفاً خواندنی و مشورتی — <b>بدون اعمال خودکار در تولید</b>\n\n")
	fmt.Fprintf(&sb, "• باینری‌های ثبت‌شده هسته: <b>%d</b> | صف پژوهش: <b>%d</b>\n", len(arts), len(jobs))
	fmt.Fprintf(&sb, "• نتایج دانش آزمایشگاهی: <b>%d</b> (اعتبارسنجی واقعی کانتینری: <b>%d</b>)\n", len(kn), realCount)
	fmt.Fprintf(&sb, "• بک‌اند ایزوله تنظیم‌شده: <code>%s</code> | حالت: <code>%s</code>\n\n",
		html.EscapeString(nonEmptyOr(b.deps.LabConfig.Backend, "auto")),
		html.EscapeString(nonEmptyOr(b.deps.LabConfig.Mode, "isolated")))
	sb.WriteString("⚠️ اعتبارسنجی واقعی کانتینری فقط سازگاری و تونل محلی را ثابت می‌کند و جایگزین اندازه‌گیری میدانی ISPهای ایران نیست.")
	return sb.String(), milestone4SubmenuKeyboard(b.cfg.Language), nil
}

func (b *Bot) m4RuntimesView(_ context.Context) (string, *InlineKeyboardMarkup, error) {
	if b.deps.Store == nil {
		return "", nil, fmt.Errorf("panel store is unavailable")
	}
	cat := capability.ApprovedUpstreamCatalog()
	arts, err := b.deps.Store.ListLabRuntimeArtifacts(true)
	if err != nil {
		return "", nil, err
	}
	var sb strings.Builder
	sb.WriteString("<b>📦 باینری‌های هسته آزمایشگاهی و کاتالوگ تاییدشده بالادستی</b>\n\n")
	sb.WriteString("<b>کاتالوگ رسمی پین‌شده:</b>\n")
	for _, e := range cat {
		shortSHA := e.ArchiveSHA256
		if len(shortSHA) > 12 {
			shortSHA = shortSHA[:12]
		}
		fmt.Fprintf(&sb, "• <code>%s</code> v<code>%s</code> (%s/%s) SHA: <code>%s...</code>\n",
			html.EscapeString(string(e.Core)), html.EscapeString(e.Version),
			html.EscapeString(e.Platform), html.EscapeString(e.Arch), html.EscapeString(shortSHA))
	}
	sb.WriteString("\n<b>آرتیفکت‌های ثبت‌شده محلی:</b>\n")
	if len(arts) == 0 {
		sb.WriteString("هنوز باینری تاییدشده‌ای در پایگاه‌داده ثبت نشده است.\n")
	} else {
		for _, a := range arts {
			short := a.SHA256
			if len(short) > 12 {
				short = short[:12]
			}
			fmt.Fprintf(&sb, "• <code>%s</code> v<code>%s</code> | تایید=<code>%v</code> | لغو=<code>%v</code> | %s | <code>%s...</code>\n",
				html.EscapeString(a.CoreFamily), html.EscapeString(a.Version), a.Verified, a.Revoked,
				html.EscapeString(a.SourceType), html.EscapeString(short))
		}
	}
	return sb.String(), milestone4BackKeyboard(b.cfg.Language, "m4:runtimes"), nil
}

func (b *Bot) m4KnowledgeView(_ context.Context) (string, *InlineKeyboardMarkup, error) {
	if b.deps.Store == nil {
		return "", nil, fmt.Errorf("panel store is unavailable")
	}
	kn, err := b.deps.Store.ListLabKnowledge("", false, 8)
	if err != nil {
		return "", nil, err
	}
	var sb strings.Builder
	sb.WriteString("<b>📈 دانش آزمایشگاه پژوهش پروفایل‌ها</b>\n")
	sb.WriteString("تمام رکوردها با برچسب <code>lab_validation</code> و <code>production_approved=false</code> ذخیره می‌شوند.\n\n")
	if len(kn) == 0 {
		sb.WriteString("هنوز نتیجه آزمایشگاهی ثبت نشده است.\n")
	} else {
		for _, k := range kn {
			fmt.Fprintf(&sb, "• <code>%s@r%d</code> (%s %s) | کانتینر واقعی: <b>%v</b> | نتیجه: <code>%s</code>\n",
				html.EscapeString(k.ProfileID), k.ProfileRevision,
				html.EscapeString(k.CoreFamily), html.EscapeString(k.CoreVersion),
				k.RealRuntimeValidated, html.EscapeString(k.Verdict))
			if k.DLGoodputMbps > 0 || k.ULGoodputMbps > 0 {
				fmt.Fprintf(&sb, "  DL=<code>%.2f Mbps</code> UL=<code>%.2f Mbps</code> RTT P50=<code>%.2f ms</code> Jitter=<code>%.2f ms</code> MTU=<code>%s</code>\n",
					k.DLGoodputMbps, k.ULGoodputMbps, k.RTTP50Ms, k.JitterMs, html.EscapeString(k.MTUVerdict))
			}
		}
	}
	return sb.String(), milestone4BackKeyboard(b.cfg.Language, "m4:knowledge"), nil
}

func (b *Bot) m4MTUView(_ context.Context) (string, *InlineKeyboardMarkup, error) {
	if b.deps.Store == nil {
		return "", nil, fmt.Errorf("panel store is unavailable")
	}
	recs, err := b.deps.Store.ListLabMTUAssessments(10)
	if err != nil {
		return "", nil, err
	}
	var sb strings.Builder
	sb.WriteString("<b>📐 ارزیابی سازگاری MTU در آزمایشگاه</b>\n")
	sb.WriteString("بدون تغییر MTU رابط کرنل میزبان (<code>production_mutation_allowed=false</code>)\n\n")
	if len(recs) == 0 {
		sb.WriteString("هنوز ارزیابی MTU آزمایشگاهی ثبت نشده است.\n")
	} else {
		for _, m := range recs {
			fmt.Fprintf(&sb, "• <code>%s</code> %s/%s | حکم: <b>%s</b> | سقف پیشنهادی: <code>%dB</code> | تست عملی: <code>%v</code>\n",
				html.EscapeString(m.CoreFamily), html.EscapeString(m.Protocol), html.EscapeString(m.Transport),
				html.EscapeString(m.Verdict), m.RecommendedCeiling, m.ProbeVerified)
		}
	}
	return sb.String(), milestone4BackKeyboard(b.cfg.Language, "m4:mtu"), nil
}

func (b *Bot) m4FieldReadinessView(_ context.Context) (string, *InlineKeyboardMarkup, error) {
	if b.deps.Store == nil {
		return "", nil, fmt.Errorf("panel store is unavailable")
	}
	now := time.Now().UTC()
	aggs, _ := b.loadCurrentAggregates()
	covs := aggregate.BuildISPCoverage(aggs, now)
	runs, _ := b.deps.Store.ListLabRuns("", 50)

	var labSum benchmark.LabRuntimeEvidenceSummary
	labSum.LabRunCount = len(runs)
	labSum.MaxLabEvidenceAge = benchmark.DefaultMaxLabEvidenceAge
	for _, r := range runs {
		runTS := r.CompletedAt
		if runTS.IsZero() {
			runTS = r.StartedAt
		}
		fresh := !runTS.IsZero() && !now.Before(runTS) && now.Sub(runTS) <= benchmark.DefaultMaxLabEvidenceAge
		if r.RealRuntimeValidated {
			if fresh {
				labSum.RealRuntimePassCount++
				if labSum.LatestLabRunAt.IsZero() || runTS.After(labSum.LatestLabRunAt) {
					labSum.LatestLabRunAt = runTS
				}
			} else {
				labSum.StaleLabRunCount++
			}
		} else if r.SyntheticFixturePassed {
			labSum.SyntheticOnlyCount++
		} else if r.Status == "FAILED" {
			labSum.FailedCount++
		}
	}
	snaps := make([]benchmark.ISPFieldSnapshot, 0, len(covs))
	for _, c := range covs {
		snaps = append(snaps, benchmark.ISPFieldSnapshot{
			ISPFamily:          c.ISPFamily,
			DisplayCode:        c.DisplayCode,
			CoverageStatus:     c.CoverageStatus,
			EvidenceQuality:    c.EvidenceQuality,
			VerifiedAgents:     c.VerifiedAgents,
			IndependentWindows: c.IndependentWindows,
			ObservedASNs:       c.ObservedASNs,
			Caveats:            c.Caveats,
		})
	}
	rep := benchmark.BuildFieldReadinessReport(labSum, snaps, now)

	var sb strings.Builder
	sb.WriteString("<b>🇮🇷 تفکیک آزمایشگاه کانتینری و آمادگی واقعی ISPها</b>\n")
	fmt.Fprintf(&sb, "• تست واقعی هسته در کانتینر: <b>%d</b> از <b>%d</b> | مصنوعی: <b>%d</b>\n",
		rep.LabSummary.RealRuntimePassCount, rep.LabSummary.LabRunCount, rep.LabSummary.SyntheticOnlyCount)
	fmt.Fprintf(&sb, "• اعمال خودکار تولید: <b>%s</b> | تایید میدانی ISP: <b>%s</b>\n\n",
		localizeYesNo(b.cfg.Language, rep.ProductionAutoApply), localizeYesNo(b.cfg.Language, rep.AnyISPFieldVerified))
	for _, isp := range rep.ISPs {
		fmt.Fprintf(&sb, "• <b>%s</b> (%s): <b>%s</b> | آزمایشگاه: %s | شواهد واقعی: %s\n",
			html.EscapeString(isp.ISPFamily), html.EscapeString(isp.DisplayCode),
			html.EscapeString(localizeFieldReadinessStatus(b.cfg.Language, isp.ReadinessStatus)),
			localizeYesNo(b.cfg.Language, isp.LabRuntimeValidated),
			localizeYesNo(b.cfg.Language, isp.LiveFieldVerified))
	}
	sb.WriteString("\n🔒 داده‌های آزمایشگاه هرگز جایگزین اندازه‌گیری واقعی اپراتورها بدون عامل مستقل فعال نمی‌شوند.")
	return sb.String(), milestone4BackKeyboard(b.cfg.Language, "m4:readiness"), nil
}
