package tgbot

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"html"
	"strconv"
	"strings"
	"time"

	"clivpn/internal/ai"
	"clivpn/internal/automation"
	"clivpn/internal/storage"
)

func (b *Bot) handleInfraCallback(ctx context.Context, chatID int64, messageID int, data string) error {
	var (
		text     string
		keyboard *InlineKeyboardMarkup
		err      error
	)
	switch {
	case data == "infra:sync:now":
		text, keyboard, err = b.infraSyncNowView(ctx)
	case data == "infra:ai":
		text, keyboard, err = b.infraAIDiagnosticView(ctx)
	case strings.HasPrefix(data, "infra:zones:"):
		p := parseInfraPage(strings.TrimPrefix(data, "infra:zones:"))
		text, keyboard, err = b.infraZonesViewPage(ctx, p)
	case strings.HasPrefix(data, "infra:records:"):
		p := parseInfraPage(strings.TrimPrefix(data, "infra:records:"))
		text, keyboard, err = b.infraRecordsViewPage(ctx, "", p)
	case strings.HasPrefix(data, "infra:zr:"):
		rest := strings.TrimPrefix(data, "infra:zr:")
		parts := strings.SplitN(rest, ":", 2)
		ref := parts[0]
		p := 0
		if len(parts) == 2 {
			p = parseInfraPage(parts[1])
		}
		text, keyboard, err = b.infraRecordsViewPage(ctx, ref, p)
	case strings.HasPrefix(data, "infra:inbounds:"):
		p := parseInfraPage(strings.TrimPrefix(data, "infra:inbounds:"))
		text, keyboard, err = b.infraInboundsViewPage(ctx, p)
	case strings.HasPrefix(data, "infra:d:"):
		rest := strings.TrimPrefix(data, "infra:d:")
		parts := strings.SplitN(rest, ":", 2)
		ref := parts[0]
		backPage := 0
		if len(parts) == 2 {
			backPage = parseInfraPage(parts[1])
		}
		text, keyboard, err = b.infraInboundDetailView(ctx, ref, backPage)
	case strings.HasPrefix(data, "infra:unmatched:"):
		p := parseInfraPage(strings.TrimPrefix(data, "infra:unmatched:"))
		text, keyboard, err = b.infraUnmatchedViewPage(ctx, p)
	case strings.HasPrefix(data, "infra:ambiguous:"):
		p := parseInfraPage(strings.TrimPrefix(data, "infra:ambiguous:"))
		text, keyboard, err = b.infraAmbiguousViewPage(ctx, p)
	case strings.HasPrefix(data, "infra:history:"):
		p := parseInfraPage(strings.TrimPrefix(data, "infra:history:"))
		text, keyboard, err = b.infraHistoryViewPage(ctx, p)
	default:
		err = fmt.Errorf("unknown infrastructure dashboard callback")
	}
	if err != nil {
		msg := localizeAutomationError(b.cfg.Language, err)
		title := localized(b.cfg.Language, "<b>⚠️ بارگذاری داشبورد زیرساخت ناموفق بود</b>\n", "<b>⚠️ Infrastructure view failed</b>\n")
		return b.reply(ctx, chatID, messageID, title+html.EscapeString(sanitizeTGText(msg)), milestone5BackKeyboard(b.cfg.Language, "auto:inventory"), nil)
	}
	return b.reply(ctx, chatID, messageID, text, keyboard, nil)
}

func parseInfraPage(raw string) int {
	p, err := strconv.Atoi(strings.TrimSpace(raw))
	if err != nil || p < 0 {
		return 0
	}
	return p
}

func shortInfraRef(key string) string {
	sum := sha256.Sum256([]byte(strings.TrimSpace(key)))
	return hex.EncodeToString(sum[:6])
}

func formatSyncTimeLabel(lang string, t time.Time) string {
	if t.IsZero() {
		return localized(lang, "هنوز همگام‌سازی نشده (نامشخص)", "never synced (unavailable)")
	}
	return t.UTC().Format("2006-01-02 15:04 UTC")
}

func paginateBounds(total, page, pageSize int) (safePage, totalPages, start, end int) {
	if pageSize <= 0 {
		pageSize = 5
	}
	totalPages = (total + pageSize - 1) / pageSize
	if totalPages == 0 {
		totalPages = 1
	}
	safePage = page
	if safePage < 0 {
		safePage = 0
	}
	if safePage >= totalPages {
		safePage = totalPages - 1
	}
	start = safePage * pageSize
	end = start + pageSize
	if end > total {
		end = total
	}
	return safePage, totalPages, start, end
}

func appendPaginationRow(rows [][]InlineKeyboardButton, lang, prefix string, page, totalPages int) [][]InlineKeyboardButton {
	if totalPages <= 1 {
		return rows
	}
	var nav []InlineKeyboardButton
	if page > 0 {
		nav = append(nav, button(localized(lang, "⬅️ صفحه قبل", "⬅️ Prev"), fmt.Sprintf("%s%d", prefix, page-1)))
	}
	if page+1 < totalPages {
		nav = append(nav, button(localized(lang, "صفحه بعد ➡️", "Next ➡️"), fmt.Sprintf("%s%d", prefix, page+1)))
	}
	if len(nav) > 0 {
		rows = append(rows, nav)
	}
	return rows
}

func (b *Bot) infraHubNavRow(refreshCB string) []InlineKeyboardButton {
	return []InlineKeyboardButton{
		button(localized(b.cfg.Language, "🧬 داشبورد زیرساخت", "🧬 Infra Hub"), "auto:inventory"),
		button(localized(b.cfg.Language, "♻️ بروزرسانی", "♻️ Refresh"), refreshCB),
		button(localized(b.cfg.Language, "🏠 داشبورد اصلی", "🏠 Main"), "ux:dash"),
	}
}

func (b *Bot) inboundAuthStateMap() map[string]string {
	res := map[string]string{}
	if b.deps.Store == nil {
		return res
	}
	eps, _ := b.deps.Store.ListServiceEndpoints()
	for _, ep := range eps {
		if ep.NodeID == "" || ep.InboundID <= 0 {
			continue
		}
		k := fmt.Sprintf("%s|%d", ep.NodeID, ep.InboundID)
		state := "registered_unverified"
		if ep.Authorized && ep.OwnershipVerified {
			state = "authorized"
		} else if ep.OwnershipVerified {
			state = "ownership_verified_only"
		}
		if cur, exists := res[k]; !exists || cur != "authorized" {
			res[k] = state
		}
	}
	return res
}

func localizeAuthState(lang, auth string) string {
	switch auth {
	case "authorized":
		return localized(lang, "مجاز+مالکیت‌تایید", "authorized")
	case "ownership_verified_only":
		return localized(lang, "مالکیت‌تایید(بدون‌مجوز)", "ownership-only")
	case "registered_unverified":
		return localized(lang, "ثبت‌شده(تاییدنشده)", "unverified")
	default:
		return localized(lang, "بدون‌سرویس‌مجاز", "unregistered")
	}
}

func localizeSyncStatus(lang, st string) string {
	switch strings.ToLower(strings.TrimSpace(st)) {
	case storage.InfraSyncStatusOK:
		return localized(lang, "متصل و به‌روز", "connected")
	case storage.InfraSyncStatusDegraded:
		return localized(lang, "ناپایدار", "degraded")
	case storage.InfraSyncStatusPartial:
		return localized(lang, "ناقص (اسنپ‌شات قبلی حفظ شد)", "partial (prior preserved)")
	case storage.InfraSyncStatusUnavailable:
		return localized(lang, "قطع / خارج از دسترس", "unavailable")
	case storage.InfraSyncStatusInterrupted:
		return localized(lang, "قطع‌شده حین ریستارت", "interrupted")
	case storage.InfraSyncStatusError:
		return localized(lang, "خطا", "error")
	case storage.InfraSyncStatusNeverRun, "":
		return localized(lang, "همگام‌سازی نشده", "never synced")
	default:
		return st
	}
}

// autoInventoryView renders the upgraded Phase 3 sanitized Infrastructure Intelligence hub.
func (b *Bot) autoInventoryView(_ context.Context) (string, *InlineKeyboardMarkup, error) {
	if b.deps.Store == nil {
		return "", nil, fmt.Errorf("panel store is unavailable")
	}
	now := time.Now().UTC()
	rep, err := automation.BuildInfraInventoryReport(b.deps.Store, now)
	if err != nil {
		return "", nil, err
	}
	zones, err := b.deps.Store.ListZoneDiscoveryStatuses("")
	if err != nil {
		return "", nil, fmt.Errorf("read DNS zone status: %w", err)
	}
	discRecs, err := b.deps.Store.ListDiscoveredDNSRecords(storage.DiscoveredDNSFilter{IncludeMissingUpstream: true})
	if err != nil {
		return "", nil, fmt.Errorf("read discovered DNS records: %w", err)
	}
	managedRecs, err := b.deps.Store.ListManagedDNSRecords()
	if err != nil {
		return "", nil, fmt.Errorf("read managed DNS records: %w", err)
	}
	syncStatuses, err := b.deps.Store.ListInfraSyncStatuses("")
	if err != nil {
		return "", nil, fmt.Errorf("read infrastructure sync status: %w", err)
	}
	driftCount, err := b.deps.Store.CountInfraDriftEvents(now.Add(-24 * time.Hour))
	if err != nil {
		return "", nil, fmt.Errorf("count infrastructure drift: %w", err)
	}

	staleDNS := 0
	for _, r := range discRecs {
		if r.Stale {
			staleDNS++
		}
	}
	matchedInbounds := rep.InboundCount - rep.UnmatchedInboundCnt
	if matchedInbounds < 0 {
		matchedInbounds = 0
	}

	var sb strings.Builder
	isEN := b.cfg.Language == "en"
	if isEN {
		sb.WriteString("<b>🧬 Sanitized Infrastructure Inventory &amp; Dependency Graph</b>\n\n")
		fmt.Fprintf(&sb, "• <b>DNS Inventory:</b> total discovered=<b>%d</b> | managed=<b>%d</b> | stale=<b>%d</b>\n",
			len(discRecs), len(managedRecs), staleDNS)
	} else {
		sb.WriteString("<b>🧬 موجودی همزاد دیجیتال و گراف وابستگی زیرساخت (پاک‌سازی‌شده)</b>\n\n")
		fmt.Fprintf(&sb, "• <b>موجودی DNS:</b> کل کشف‌شده=<b>%d</b> | مدیریت‌شده=<b>%d</b> | کهنه(stale)=<b>%d</b>\n",
			len(discRecs), len(managedRecs), staleDNS)
	}

	if len(zones) == 0 {
		sb.WriteString(localized(b.cfg.Language,
			"  ↳ کشف زون‌ها هنوز اجرا نشده است (متمایز از صفر واقعی).\n",
			"  ↳ Zone discovery has not been executed yet (distinct from verified zero).\n"))
	} else {
		for _, z := range zones {
			if isEN {
				fmt.Fprintf(&sb, "  ↳ <code>%s</code>: discovered=<b>%d</b> status=<b>%s</b> sync=%s\n",
					html.EscapeString(z.Zone), z.TotalRecords, html.EscapeString(localizeSyncStatus("en", z.Status)),
					html.EscapeString(formatSyncTimeLabel("en", z.LastSuccessAt)))
			} else {
				fmt.Fprintf(&sb, "  ↳ <code>%s</code>: کشف‌شده=<b>%d</b> وضعیت=<b>%s</b> آخرین‌موفق=%s\n",
					html.EscapeString(z.Zone), z.TotalRecords, html.EscapeString(localizeSyncStatus("fa", z.Status)),
					html.EscapeString(formatSyncTimeLabel("fa", z.LastSuccessAt)))
			}
		}
	}

	if isEN {
		fmt.Fprintf(&sb, "• <b>Inbounds:</b> current=<b>%d</b> (matched=<b>%d</b>, unmatched=<b>%d</b>, stale_unmatched=%d, enabled=%d, stale=%d, total records=%d, unique names=%d, duplicate-name rows=%d, sub_eligible=%d, sub_excluded=%d, sub_unknown=%d, client_attachments=%d in %d inbounds, protected=%d, frozen=%d)\n",
			rep.InboundCount, matchedInbounds, rep.UnmatchedInboundCnt, rep.StaleUnmatchedInboundCnt, rep.EnabledCount, rep.StaleInbounds,
			rep.TotalInboundRecords, rep.UniqueInboundNames, rep.DuplicateInboundRows,
			rep.SubEligibleInbounds, rep.SubExcludedInbounds, rep.SubEligibilityUnknown,
			rep.ClientAttachments, rep.ClientAttachmentsKnown, rep.ProtectedInbounds, rep.FrozenInbounds)
		fmt.Fprintf(&sb, "• <b>Objectives &amp; Graph:</b> Speed=%d | Gaming=%d | Unknown=%d | Edges=<b>%d</b> (verified=%d, ambiguous=<b>%d</b>)\n",
			rep.SpeedInbounds, rep.GamingInbounds, rep.UnknownObjectiveCnt, rep.EdgeCount, rep.VerifiedEdges, rep.AmbiguousCount)
		fmt.Fprintf(&sb, "• <b>Drift Events (24h):</b> <b>%d</b>\n", driftCount)
		fmt.Fprintf(&sb, "• <b>Diagnostics:</b> %d (details: <code>clivpn inventory diagnose</code>)\n", len(rep.Diagnostics))
		sb.WriteString("• <b>Provider &amp; Panel Connectivity:</b>\n")
	} else {
		fmt.Fprintf(&sb, "• <b>اینباندها:</b> جاری=<b>%d</b> (تطبیق‌یافته=<b>%d</b>، بدون‌نگاشت=<b>%d</b>، بدون‌نگاشت کهنه=%d، فعال=%d، کهنه=%d، کل رکورد=%d، نام یکتا=%d، رکورد با نام تکراری=%d، واجد ساب=%d، مستثنا=%d، نامشخص=%d، اتصال کلاینت=%d در %d اینباند، قفل=%d، فریز=%d)\n",
			rep.InboundCount, matchedInbounds, rep.UnmatchedInboundCnt, rep.StaleUnmatchedInboundCnt, rep.EnabledCount, rep.StaleInbounds,
			rep.TotalInboundRecords, rep.UniqueInboundNames, rep.DuplicateInboundRows,
			rep.SubEligibleInbounds, rep.SubExcludedInbounds, rep.SubEligibilityUnknown,
			rep.ClientAttachments, rep.ClientAttachmentsKnown, rep.ProtectedInbounds, rep.FrozenInbounds)
		fmt.Fprintf(&sb, "• <b>اهداف و گراف:</b> Speed=%d | Gaming=%d | نامشخص=%d | یال=<b>%d</b> (تایید=%d، مبهم=<b>%d</b>)\n",
			rep.SpeedInbounds, rep.GamingInbounds, rep.UnknownObjectiveCnt, rep.EdgeCount, rep.VerifiedEdges, rep.AmbiguousCount)
		fmt.Fprintf(&sb, "• <b>تغییرات پیکربندی (۲۴ساعت):</b> <b>%d</b>\n", driftCount)
		fmt.Fprintf(&sb, "• <b>تشخیص‌ها:</b> %d مورد (جزئیات: <code>clivpn inventory diagnose</code>)\n", len(rep.Diagnostics))
		sb.WriteString("• <b>اتصال پنل و ارائه‌دهنده:</b>\n")
	}

	if len(syncStatuses) == 0 {
		sb.WriteString(localized(b.cfg.Language,
			"  ↳ هنوز چرخه همگام‌سازی زنده‌ای ثبت نشده است.\n",
			"  ↳ No live sync runs recorded yet (unavailable).\n"))
	} else {
		for _, ss := range syncStatuses {
			modeTxt := nonEmptyStr(ss.SyncMode, "-")
			fmt.Fprintf(&sb, "  ↳ <code>%s</code>: <b>%s</b> (mode=%s, obs=%d, current=%d, stale=%d, pruned=%d, drift=%d, last=%s)\n",
				html.EscapeString(sanitizeTGText(ss.ProviderName+"/"+ss.TargetType)),
				html.EscapeString(localizeSyncStatus(b.cfg.Language, ss.Status)),
				html.EscapeString(modeTxt),
				ss.RecordsObserved, ss.CurrentRecords, ss.StaleRecords, ss.PrunedRecords, ss.DriftDetectedCount,
				html.EscapeString(formatSyncTimeLabel(b.cfg.Language, ss.LastSuccessAt)))
		}
	}

	shown := 0
	if len(rep.Inbounds) > 0 {
		sb.WriteString("\n")
	}
	for _, tw := range rep.Inbounds {
		if shown >= 5 {
			fmt.Fprintf(&sb, "… (+%d more)\n", len(rep.Inbounds)-shown)
			break
		}
		name := html.EscapeString(sanitizeTGText(tw.DisplayName))
		hosts := html.EscapeString(sanitizeTGText(strings.Join(tw.PublicHostnames, ",")))
		if hosts == "" {
			hosts = "-"
		}
		fmt.Fprintf(&sb, "• <code>%s/%d</code> <b>%s</b> [%s/%s/%s] port=%d obj=%s rev=%d dns=%d prot=%v\n",
			html.EscapeString(sanitizeTGText(tw.NodeID)), tw.InboundID, name,
			html.EscapeString(tw.Protocol), html.EscapeString(nonEmptyStr(tw.Transport, "-")), html.EscapeString(nonEmptyStr(tw.Security, "-")),
			tw.ListenerPort, html.EscapeString(tw.ObjectiveClass), tw.RevisionNumber, len(tw.RelatedRecordKeys), tw.Protected)
		if hosts != "-" {
			fmt.Fprintf(&sb, "  hosts: <code>%s</code>\n", hosts)
		}
		shown++
	}

	kb := &InlineKeyboardMarkup{InlineKeyboard: [][]InlineKeyboardButton{
		{
			button(localized(b.cfg.Language, "🔄 همگام‌سازی اکنون", "🔄 Synchronize Now"), "infra:sync:now"),
			button(localized(b.cfg.Language, "🤖 خلاصه تشخیصی AI", "🤖 AI Diagnostic"), "infra:ai"),
		},
		{
			button(localized(b.cfg.Language, "🌍 مرور زون‌ها", "🌍 Browse Zones"), "infra:zones:0"),
			button(localized(b.cfg.Language, "🧾 مرور رکوردها", "🧾 Browse Records"), "infra:records:0"),
		},
		{
			button(localized(b.cfg.Language, "🚪 مرور اینباندها", "🚪 Browse Inbounds"), "infra:inbounds:0"),
			button(localized(b.cfg.Language, "📜 تاریخچه تغییرات", "📜 Change History"), "infra:history:0"),
		},
		{
			button(localized(b.cfg.Language, "⚠️ بدون‌نگاشت‌ها", "⚠️ Unmatched"), "infra:unmatched:0"),
			button(localized(b.cfg.Language, "🔀 نگاشت‌های مبهم", "🔀 Ambiguous"), "infra:ambiguous:0"),
		},
		{
			button(localized(b.cfg.Language, "🌐 سرویس‌ها و DNS", "🌐 DNS & Services"), "auto:dns"),
			button(localized(b.cfg.Language, "🖥️ اینباندها و قفل‌ها", "🖥️ Inbounds & Locks"), "ux:infra"),
			button(localized(b.cfg.Language, "♻️ بروزرسانی", "♻️ Refresh"), "auto:inventory"),
		},
		{
			button(localized(b.cfg.Language, "🏠 بازگشت به داشبورد", "🏠 Dashboard"), "ux:dash"),
		},
	}}
	return sb.String(), kb, nil
}

func (b *Bot) infraSyncNowView(ctx context.Context) (string, *InlineKeyboardMarkup, error) {
	var sb strings.Builder
	isEN := b.cfg.Language == "en"
	if b.deps.InfraSync != nil {
		res, err := b.deps.InfraSync(ctx)
		if isEN {
			sb.WriteString("<b>🔄 Read-Only Infrastructure Synchronization</b>\n\n")
		} else {
			sb.WriteString("<b>🔄 همگام‌سازی زنده فقط‌خواندنی زیرساخت</b>\n\n")
		}
		if res.PanelOutcome != nil {
			fmt.Fprintf(&sb, "• Panel (3x-ui): <b>%s</b> (mode=%s, observed=%d, current=%d, stale=%d, pruned=%d, drift=%d)\n",
				html.EscapeString(localizeSyncStatus(b.cfg.Language, res.PanelOutcome.Status)),
				html.EscapeString(res.PanelOutcome.SyncMode),
				res.PanelOutcome.RecordsObserved, res.PanelOutcome.CurrentRecords, res.PanelOutcome.StaleRecords,
				res.PanelOutcome.PrunedRecords, res.PanelOutcome.DriftDetected)
			if res.PanelOutcome.Error != "" {
				fmt.Fprintf(&sb, "  ⚠️ %s\n", html.EscapeString(sanitizeTGText(res.PanelOutcome.Error)))
			}
		}
		if res.DNSOutcome != nil {
			fmt.Fprintf(&sb, "• DNS (%s): <b>%s</b> (mode=%s, records=%d, drift=%d)\n",
				html.EscapeString(res.DNSOutcome.ProviderName),
				html.EscapeString(localizeSyncStatus(b.cfg.Language, res.DNSOutcome.Status)),
				html.EscapeString(res.DNSOutcome.SyncMode),
				res.DNSOutcome.RecordsObserved, res.DNSOutcome.DriftDetected)
			if res.DNSOutcome.Error != "" {
				fmt.Fprintf(&sb, "  ⚠️ %s\n", html.EscapeString(sanitizeTGText(res.DNSOutcome.Error)))
			}
		}
		if res.HealthOutcome != nil {
			fmt.Fprintf(&sb, "• Health: <b>%s</b> (endpoints=%d, cert_drift=%d)\n",
				html.EscapeString(localizeSyncStatus(b.cfg.Language, res.HealthOutcome.Status)),
				res.HealthOutcome.RecordsObserved, res.HealthOutcome.DriftDetected)
		}
		fmt.Fprintf(&sb, "• Graph Edges: <b>%d</b> | Drift Events: <b>%d</b>\n", res.GraphEdges, len(res.DriftEvents))
		if err != nil {
			sb.WriteString(localized(b.cfg.Language,
				"\nℹ️ در صورت خطا، آخرین اسنپ‌شات معتبر حفظ و با برچسب کهنه نمایش داده می‌شود.",
				"\nℹ️ On upstream error, last-known-good snapshots are preserved and marked stale."))
		}
	} else if b.deps.Sync != nil {
		msg, err := b.deps.Sync(ctx)
		if err != nil {
			return "", nil, err
		}
		sb.WriteString(localized(b.cfg.Language, "<b>🔄 همگام‌سازی پنل انجام شد</b>\n\n", "<b>🔄 Panel Sync Complete</b>\n\n"))
		sb.WriteString(html.EscapeString(sanitizeTGText(msg)))
	} else {
		return "", nil, fmt.Errorf("synchronization engine unavailable")
	}
	kb := &InlineKeyboardMarkup{InlineKeyboard: [][]InlineKeyboardButton{
		{
			button(localized(b.cfg.Language, "📜 مشاهده تغییرات", "📜 Change History"), "infra:history:0"),
			button(localized(b.cfg.Language, "🧬 داشبورد زیرساخت", "🧬 Infra Hub"), "auto:inventory"),
		},
		b.infraHubNavRow("infra:sync:now"),
	}}
	return sb.String(), kb, nil
}

func (b *Bot) infraZonesViewPage(_ context.Context, page int) (string, *InlineKeyboardMarkup, error) {
	if b.deps.Store == nil {
		return "", nil, fmt.Errorf("panel store is unavailable")
	}
	zones, err := b.deps.Store.ListZoneDiscoveryStatuses("")
	if err != nil {
		return "", nil, err
	}
	managedRecs, err := b.deps.Store.ListManagedDNSRecords()
	if err != nil {
		return "", nil, fmt.Errorf("read managed DNS records: %w", err)
	}
	managedByZone := map[string]int{}
	for _, r := range managedRecs {
		managedByZone[strings.ToLower(strings.TrimSpace(r.Zone))]++
	}

	safePage, totalPages, start, end := paginateBounds(len(zones), page, 4)
	var sb strings.Builder
	sb.WriteString(localized(b.cfg.Language, "<b>🌍 زون‌های مجاز DNS و وضعیت کشف</b>\n", "<b>🌍 Authorized DNS Zones &amp; Discovery</b>\n"))
	fmt.Fprintf(&sb, "%s: %d/%d\n\n", localized(b.cfg.Language, "صفحه", "Page"), safePage+1, totalPages)

	var rows [][]InlineKeyboardButton
	if len(zones) == 0 {
		sb.WriteString(localized(b.cfg.Language,
			"کشف DNS هنوز اجرا نشده است (وضعیت نامشخص، نه صفر تاییدشده).\n",
			"DNS discovery has not been executed yet (not conflated with zero records).\n"))
	} else {
		for _, z := range zones[start:end] {
			lz := strings.ToLower(strings.TrimSpace(z.Zone))
			fmt.Fprintf(&sb, "• <b>%s</b> — <b>%s</b> (complete=%v)\n",
				html.EscapeString(z.Zone), html.EscapeString(localizeSyncStatus(b.cfg.Language, z.Status)), z.Complete)
			fmt.Fprintf(&sb, "  Discovered=<b>%d</b> (A=%d AAAA=%d CNAME=%d Other=%d) | Managed=<b>%d</b>\n",
				z.TotalRecords, z.ACount, z.AAAACount, z.CNAMECount, z.OtherCount, managedByZone[lz])
			fmt.Fprintf(&sb, "  Matched=%d Unmatched=%d Ambig=%d Missing=%d | Sync=%s\n",
				z.MatchedCount, z.UnmatchedCount, z.AmbiguousCount, z.MissingUpstreamCount,
				html.EscapeString(formatSyncTimeLabel(b.cfg.Language, z.LastSuccessAt)))
			rows = append(rows, []InlineKeyboardButton{
				button(fmt.Sprintf("🧾 %s (%d)", z.Zone, z.TotalRecords), fmt.Sprintf("infra:zr:%s:0", shortInfraRef(lz))),
			})
		}
	}
	rows = appendPaginationRow(rows, b.cfg.Language, "infra:zones:", safePage, totalPages)
	rows = append(rows,
		[]InlineKeyboardButton{button(localized(b.cfg.Language, "🧾 همه رکوردها", "🧾 All Records"), "infra:records:0"), button(localized(b.cfg.Language, "🔄 همگام‌سازی اکنون", "🔄 Sync Now"), "infra:sync:now")},
		b.infraHubNavRow(fmt.Sprintf("infra:zones:%d", safePage)),
	)
	return sb.String(), &InlineKeyboardMarkup{InlineKeyboard: rows}, nil
}

func (b *Bot) infraRecordsViewPage(_ context.Context, zoneRef string, page int) (string, *InlineKeyboardMarkup, error) {
	if b.deps.Store == nil {
		return "", nil, fmt.Errorf("panel store is unavailable")
	}
	zoneFilter := ""
	if zoneRef != "" {
		zones, err := b.deps.Store.ListZoneDiscoveryStatuses("")
		if err != nil {
			return "", nil, fmt.Errorf("read DNS zone status: %w", err)
		}
		for _, z := range zones {
			if shortInfraRef(strings.ToLower(strings.TrimSpace(z.Zone))) == zoneRef {
				zoneFilter = z.Zone
				break
			}
		}
	}
	recs, err := b.deps.Store.ListDiscoveredDNSRecords(storage.DiscoveredDNSFilter{
		Zone:                   zoneFilter,
		IncludeMissingUpstream: true,
	})
	if err != nil {
		return "", nil, err
	}
	safePage, totalPages, start, end := paginateBounds(len(recs), page, 6)
	var sb strings.Builder
	title := localized(b.cfg.Language, "<b>🧾 رکوردهای کشف‌شده DNS</b>", "<b>🧾 Discovered DNS Records</b>")
	if zoneFilter != "" {
		title += fmt.Sprintf(" (<code>%s</code>)", html.EscapeString(zoneFilter))
	}
	fmt.Fprintf(&sb, "%s — %s %d/%d (%d)\n\n", title, localized(b.cfg.Language, "صفحه", "Page"), safePage+1, totalPages, len(recs))
	if len(recs) == 0 {
		sb.WriteString(localized(b.cfg.Language,
			"رکوردی در این دامنه ذخیره نشده است؛ ابتدا همگام‌سازی را اجرا کنید.\n",
			"No discovered records persisted in this scope.\n"))
	} else {
		for _, r := range recs[start:end] {
			flags := r.InventoryState
			if r.Authorized {
				flags += ",auth"
			} else if r.OwnershipVerified {
				flags += ",owned"
			}
			if r.Stale {
				flags += ",stale"
			}
			if r.MissingUpstream {
				flags += ",missing"
			}
			fmt.Fprintf(&sb, "• <code>%s</code> <b>%s</b> -> <code>%s</code>\n  TTL=%d Proxy=%v [%s]\n",
				html.EscapeString(r.RecordType),
				html.EscapeString(r.Name),
				html.EscapeString(sanitizeTGText(r.Content)),
				r.TTL, r.Proxied, html.EscapeString(flags))
		}
	}

	prefix := "infra:records:"
	refresh := fmt.Sprintf("infra:records:%d", safePage)
	if zoneRef != "" {
		prefix = fmt.Sprintf("infra:zr:%s:", zoneRef)
		refresh = fmt.Sprintf("infra:zr:%s:%d", zoneRef, safePage)
	}
	var rows [][]InlineKeyboardButton
	rows = appendPaginationRow(rows, b.cfg.Language, prefix, safePage, totalPages)
	rows = append(rows,
		[]InlineKeyboardButton{button(localized(b.cfg.Language, "🌍 زون‌ها", "🌍 Zones"), "infra:zones:0"), button(localized(b.cfg.Language, "⚠️ بدون‌نگاشت‌ها", "⚠️ Unmatched"), "infra:unmatched:0")},
		b.infraHubNavRow(refresh),
	)
	return sb.String(), &InlineKeyboardMarkup{InlineKeyboard: rows}, nil
}

func (b *Bot) infraInboundsViewPage(_ context.Context, page int) (string, *InlineKeyboardMarkup, error) {
	if b.deps.Store == nil {
		return "", nil, fmt.Errorf("panel store is unavailable")
	}
	twins, err := b.deps.Store.ListInboundDigitalTwins(storage.InboundTwinFilter{IncludeStale: true})
	if err != nil {
		return "", nil, err
	}
	authMap := b.inboundAuthStateMap()
	safePage, totalPages, start, end := paginateBounds(len(twins), page, 5)
	var sb strings.Builder
	sb.WriteString(localized(b.cfg.Language, "<b>🚪 همزادهای دیجیتال اینباندها</b>", "<b>🚪 Inbound Digital Twins</b>"))
	fmt.Fprintf(&sb, " — %s %d/%d (%d)\n\n", localized(b.cfg.Language, "صفحه", "Page"), safePage+1, totalPages, len(twins))

	var rows [][]InlineKeyboardButton
	if len(twins) == 0 {
		sb.WriteString(localized(b.cfg.Language,
			"هنوز همزاد اینباندی ثبت نشده است؛ همگام‌سازی پنل را اجرا کنید.\n",
			"No inbound digital twins persisted yet; run Synchronize Now.\n"))
	} else {
		for _, tw := range twins[start:end] {
			hosts := sanitizeTGText(strings.Join(tw.PublicHostnames, ", "))
			if hosts == "" {
				hosts = "-"
			}
			ports := fmt.Sprintf("%d", tw.ListenerPort)
			if tw.AdvertisedPort > 0 && tw.AdvertisedPort != tw.ListenerPort {
				ports = fmt.Sprintf("%d (pub:%d)", tw.ListenerPort, tw.AdvertisedPort)
			}
			authSt := localizeAuthState(b.cfg.Language, authMap[fmt.Sprintf("%s|%d", tw.NodeID, tw.InboundID)])
			stateTag := "ok"
			if tw.Stale || !tw.PresentUpstream {
				stateTag = "stale"
			} else if !tw.Enable {
				stateTag = "disabled"
			}
			fmt.Fprintf(&sb, "• <code>%s/%d</code> <b>%s</b> [%s/%s/%s]\n  port=%s obj=%s state=%s prot=%v auth=%s sub_eligible=%v sub_reason=%s clients=%d hosts=%s\n",
				html.EscapeString(sanitizeTGText(tw.NodeID)), tw.InboundID,
				html.EscapeString(sanitizeTGText(tw.DisplayName)),
				html.EscapeString(tw.Protocol), html.EscapeString(nonEmptyStr(tw.Transport, "-")), html.EscapeString(nonEmptyStr(tw.Security, "-")),
				html.EscapeString(ports), html.EscapeString(tw.ObjectiveClass), html.EscapeString(stateTag),
				tw.Protected, html.EscapeString(authSt), tw.SubEligible, html.EscapeString(nonEmptyStr(tw.SubExclusionReason, "-")),
				tw.ClientCount, html.EscapeString(hosts))
			lbl := fmt.Sprintf("🔍 %s/%d %s", sanitizeTGText(tw.NodeID), tw.InboundID, truncateField(sanitizeTGText(tw.DisplayName), 20))
			rows = append(rows, []InlineKeyboardButton{
				button(lbl, fmt.Sprintf("infra:d:%s:%d", shortInfraRef(tw.TwinKey), safePage)),
			})
		}
	}
	rows = appendPaginationRow(rows, b.cfg.Language, "infra:inbounds:", safePage, totalPages)
	rows = append(rows,
		[]InlineKeyboardButton{button(localized(b.cfg.Language, "📜 تاریخچه تغییرات", "📜 Change History"), "infra:history:0"), button(localized(b.cfg.Language, "🔄 همگام‌سازی اکنون", "🔄 Sync Now"), "infra:sync:now")},
		b.infraHubNavRow(fmt.Sprintf("infra:inbounds:%d", safePage)),
	)
	return sb.String(), &InlineKeyboardMarkup{InlineKeyboard: rows}, nil
}

func (b *Bot) infraInboundDetailView(_ context.Context, twinRef string, backPage int) (string, *InlineKeyboardMarkup, error) {
	if b.deps.Store == nil {
		return "", nil, fmt.Errorf("panel store is unavailable")
	}
	twins, err := b.deps.Store.ListInboundDigitalTwins(storage.InboundTwinFilter{IncludeStale: true})
	if err != nil {
		return "", nil, err
	}
	var found *storage.InboundDigitalTwinRecord
	for i := range twins {
		if shortInfraRef(twins[i].TwinKey) == twinRef {
			found = &twins[i]
			break
		}
	}
	if found == nil {
		return "", nil, fmt.Errorf("inbound digital twin not found")
	}
	tw := *found
	authMap := b.inboundAuthStateMap()
	authSt := localizeAuthState(b.cfg.Language, authMap[fmt.Sprintf("%s|%d", tw.NodeID, tw.InboundID)])
	edges, err := b.deps.Store.ListInfraDependencyEdges(storage.InfraEdgeFilter{TwinKey: tw.TwinKey})
	if err != nil {
		return "", nil, fmt.Errorf("read dependency edges: %w", err)
	}
	hist, err := b.deps.Store.ListInboundRevisionHistory(tw.TwinKey, 5)
	if err != nil {
		return "", nil, fmt.Errorf("read revision history: %w", err)
	}
	drifts, err := b.deps.Store.ListInfraDriftEvents(storage.InfraDriftFilter{EntityKey: tw.TwinKey, Limit: 5})
	if err != nil {
		return "", nil, fmt.Errorf("read drift events: %w", err)
	}

	var sb strings.Builder
	fmt.Fprintf(&sb, "<b>🔍 %s (<code>%s/%d</code>)</b>\n\n",
		html.EscapeString(sanitizeTGText(tw.DisplayName)),
		html.EscapeString(sanitizeTGText(tw.NodeID)), tw.InboundID)
	fmt.Fprintf(&sb, "• Node: <code>%s</code> (%s) | Objective: <code>%s</code>\n",
		html.EscapeString(sanitizeTGText(tw.NodeID)),
		html.EscapeString(nonEmptyStr(sanitizeTGText(tw.ServerName), tw.NodeID)),
		html.EscapeString(tw.ObjectiveClass))
	fmt.Fprintf(&sb, "• Proto/Transport/Sec: <code>%s/%s/%s</code> | Enabled: <b>%v</b> | Stale: <b>%v</b>\n",
		html.EscapeString(tw.Protocol), html.EscapeString(nonEmptyStr(tw.Transport, "-")), html.EscapeString(nonEmptyStr(tw.Security, "-")),
		tw.Enable, tw.Stale)
	fmt.Fprintf(&sb, "• Node attribution: <b>%s</b> (source=%s) | Metadata complete: <b>%v</b> | Identity: <code>%s</code>\n",
		html.EscapeString(nonEmptyStr(tw.NodeAttribution, "unknown")),
		html.EscapeString(nonEmptyStr(tw.NodeAttributionSource, "unknown")),
		!tw.MetadataIncomplete, html.EscapeString(shortInfraRef(nonEmptyStr(tw.IdentityKey, tw.TwinKey))))
	fmt.Fprintf(&sb, "• Ports: listener=<b>%d</b> | advertised=<b>%d</b>\n", tw.ListenerPort, tw.AdvertisedPort)
	hosts := sanitizeTGText(strings.Join(tw.PublicHostnames, ", "))
	if hosts == "" {
		hosts = "-"
	}
	fmt.Fprintf(&sb, "• Associated Subdomains: <code>%s</code>\n", html.EscapeString(hosts))
	fmt.Fprintf(&sb, "• Protection &amp; Auth: protected=<b>%v</b> | frozen=<b>%v</b> | auth=<b>%s</b>\n",
		tw.Protected, tw.Frozen, html.EscapeString(authSt))
	if tw.CertSNI != "" {
		fmt.Fprintf(&sb, "• Cert SNI: <code>%s</code> | CertFile=%v\n", html.EscapeString(sanitizeTGText(tw.CertSNI)), tw.HasCertFile)
	}
	if tw.RealityTarget != "" {
		fmt.Fprintf(&sb, "• Reality Decoy: <code>%s</code>\n", html.EscapeString(sanitizeTGText(tw.RealityTarget)))
	}
	fmt.Fprintf(&sb, "• Last Sync: %s | Revision: #%d\n",
		html.EscapeString(formatSyncTimeLabel(b.cfg.Language, tw.LastSyncedAt)), tw.RevisionNumber)

	if len(edges) > 0 {
		sb.WriteString("\n<b>Dependency Links:</b>\n")
		for i, e := range edges {
			if i >= 4 {
				break
			}
			fmt.Fprintf(&sb, "  • [%s] %s -> %s (%s)\n",
				html.EscapeString(e.EdgeKind),
				html.EscapeString(sanitizeTGText(e.SourceLabel)),
				html.EscapeString(sanitizeTGText(e.TargetLabel)),
				html.EscapeString(e.VerificationStatus))
		}
	}
	if len(drifts) > 0 || len(hist) > 0 {
		sb.WriteString("\n<b>Change History:</b>\n")
		for _, d := range drifts {
			fmt.Fprintf(&sb, "  • %s <code>%s</code> (%v)\n",
				d.ObservedAt.UTC().Format("01-02 15:04"), html.EscapeString(d.ChangeKind), d.ChangedFields)
		}
		if len(drifts) == 0 {
			for _, h := range hist {
				fmt.Fprintf(&sb, "  • #%d %s <code>%s</code> (%v)\n",
					h.RevisionNumber, h.ObservedAt.UTC().Format("01-02 15:04"), html.EscapeString(h.ChangeKind), h.ChangedFields)
			}
		}
	}

	var rows [][]InlineKeyboardButton
	if b.deps.Automation != nil {
		if tw.Protected {
			rows = append(rows, []InlineKeyboardButton{button(localized(b.cfg.Language, "🔓 آزادسازی محافظت", "🔓 Unprotect Inbound"), fmt.Sprintf("ux:unprotect:%s:%d", tw.NodeID, tw.InboundID))})
		} else {
			rows = append(rows, []InlineKeyboardButton{button(localized(b.cfg.Language, "🔒 محافظت از اینباند", "🔒 Protect Inbound"), fmt.Sprintf("ux:protect:%s:%d", tw.NodeID, tw.InboundID))})
		}
	}
	rows = append(rows,
		[]InlineKeyboardButton{
			button(localized(b.cfg.Language, "📈 گزارش کیفیت اینباند", "📈 Inbound Quality Report"), fmt.Sprintf("perf:d:%s:0", shortInfraRef(tw.TwinKey))),
		},
		[]InlineKeyboardButton{
			button(localized(b.cfg.Language, "⬅️ بازگشت به اینباندها", "⬅️ Back to Inbounds"), fmt.Sprintf("infra:inbounds:%d", backPage)),
			button(localized(b.cfg.Language, "🤖 خلاصه AI", "🤖 AI Brief"), "infra:ai"),
		},
		b.infraHubNavRow(fmt.Sprintf("infra:d:%s:%d", twinRef, backPage)),
	)
	return sb.String(), &InlineKeyboardMarkup{InlineKeyboard: rows}, nil
}

func (b *Bot) infraUnmatchedViewPage(_ context.Context, page int) (string, *InlineKeyboardMarkup, error) {
	if b.deps.Store == nil {
		return "", nil, fmt.Errorf("panel store is unavailable")
	}
	rep, err := automation.BuildInfraInventoryReport(b.deps.Store, time.Now().UTC())
	if err != nil {
		return "", nil, err
	}
	type unmatchedEntry struct {
		line string
	}
	var items []unmatchedEntry
	for _, r := range rep.UnmatchedDNSRecords {
		items = append(items, unmatchedEntry{
			line: fmt.Sprintf("🌐 DNS [<code>%s</code>] <b>%s</b> -> <code>%s</code> (zone=%s, state=%s)",
				html.EscapeString(r.RecordType), html.EscapeString(r.Name),
				html.EscapeString(sanitizeTGText(r.Content)), html.EscapeString(r.Zone), html.EscapeString(r.InventoryState)),
		})
	}
	for _, tw := range rep.UnmatchedInbounds {
		items = append(items, unmatchedEntry{
			line: fmt.Sprintf("🚪 Inbound <code>%s/%d</code> <b>%s</b> (%s/%s:%d, obj=%s)",
				html.EscapeString(sanitizeTGText(tw.NodeID)), tw.InboundID,
				html.EscapeString(sanitizeTGText(tw.DisplayName)),
				html.EscapeString(tw.Protocol), html.EscapeString(nonEmptyStr(tw.Transport, "-")),
				tw.ListenerPort, html.EscapeString(tw.ObjectiveClass)),
		})
	}
	safePage, totalPages, start, end := paginateBounds(len(items), page, 6)
	var sb strings.Builder
	sb.WriteString(localized(b.cfg.Language, "<b>⚠️ منابع تطبیق‌نیافته (DNS و اینباندها)</b>", "<b>⚠️ Unmatched Resources (DNS &amp; Inbounds)</b>"))
	fmt.Fprintf(&sb, " — %s %d/%d (%d)\n\n", localized(b.cfg.Language, "صفحه", "Page"), safePage+1, totalPages, len(items))
	if len(items) == 0 {
		sb.WriteString(localized(b.cfg.Language,
			"منبع بدون‌نگاشتی ثبت نشده است (یا همه تطبیق یافته‌اند یا همگام‌سازی انجام نشده).\n",
			"No unmatched resources currently recorded.\n"))
	} else {
		for _, it := range items[start:end] {
			sb.WriteString("• " + it.line + "\n")
		}
	}
	var rows [][]InlineKeyboardButton
	rows = appendPaginationRow(rows, b.cfg.Language, "infra:unmatched:", safePage, totalPages)
	rows = append(rows,
		[]InlineKeyboardButton{button(localized(b.cfg.Language, "🔀 نگاشت‌های مبهم", "🔀 Ambiguous Mappings"), "infra:ambiguous:0"), button(localized(b.cfg.Language, "🚪 اینباندها", "🚪 Inbounds"), "infra:inbounds:0")},
		b.infraHubNavRow(fmt.Sprintf("infra:unmatched:%d", safePage)),
	)
	return sb.String(), &InlineKeyboardMarkup{InlineKeyboard: rows}, nil
}

func (b *Bot) infraAmbiguousViewPage(_ context.Context, page int) (string, *InlineKeyboardMarkup, error) {
	if b.deps.Store == nil {
		return "", nil, fmt.Errorf("panel store is unavailable")
	}
	rep, err := automation.BuildInfraInventoryReport(b.deps.Store, time.Now().UTC())
	if err != nil {
		return "", nil, err
	}
	safePage, totalPages, start, end := paginateBounds(len(rep.AmbiguousEdges), page, 5)
	var sb strings.Builder
	sb.WriteString(localized(b.cfg.Language, "<b>🔀 نگاشت‌های مبهم (نیازمند اتصال صریح)</b>", "<b>🔀 Ambiguous Associations (Explicit Binding Required)</b>"))
	fmt.Fprintf(&sb, " — %s %d/%d (%d)\n\n", localized(b.cfg.Language, "صفحه", "Page"), safePage+1, totalPages, len(rep.AmbiguousEdges))
	if len(rep.AmbiguousEdges) == 0 {
		sb.WriteString(localized(b.cfg.Language, "هیچ نگاشت مبهمی یافت نشد.\n", "No ambiguous associations detected.\n"))
	} else {
		for _, e := range rep.AmbiguousEdges[start:end] {
			fmt.Fprintf(&sb, "• [%s] <b>%s</b> -> <b>%s</b>\n  evidence=<code>%s</code> | reason=<code>%s</code>\n",
				html.EscapeString(e.EdgeKind),
				html.EscapeString(sanitizeTGText(e.SourceLabel)),
				html.EscapeString(sanitizeTGText(e.TargetLabel)),
				html.EscapeString(e.EvidenceSource),
				html.EscapeString(e.MatchReason))
		}
	}
	var rows [][]InlineKeyboardButton
	rows = appendPaginationRow(rows, b.cfg.Language, "infra:ambiguous:", safePage, totalPages)
	rows = append(rows,
		[]InlineKeyboardButton{button(localized(b.cfg.Language, "⚠️ بدون‌نگاشت‌ها", "⚠️ Unmatched"), "infra:unmatched:0"), button(localized(b.cfg.Language, "🚪 اینباندها", "🚪 Inbounds"), "infra:inbounds:0")},
		b.infraHubNavRow(fmt.Sprintf("infra:ambiguous:%d", safePage)),
	)
	return sb.String(), &InlineKeyboardMarkup{InlineKeyboard: rows}, nil
}

func (b *Bot) infraHistoryViewPage(_ context.Context, page int) (string, *InlineKeyboardMarkup, error) {
	if b.deps.Store == nil {
		return "", nil, fmt.Errorf("panel store is unavailable")
	}
	events, err := b.deps.Store.ListInfraDriftEvents(storage.InfraDriftFilter{Limit: 100})
	if err != nil {
		return "", nil, err
	}
	safePage, totalPages, start, end := paginateBounds(len(events), page, 6)
	var sb strings.Builder
	sb.WriteString(localized(b.cfg.Language, "<b>📜 تاریخچه تغییرات و انحراف پیکربندی (Drift)</b>", "<b>📜 Infrastructure Configuration Drift &amp; Change History</b>"))
	fmt.Fprintf(&sb, " — %s %d/%d (%d)\n\n", localized(b.cfg.Language, "صفحه", "Page"), safePage+1, totalPages, len(events))
	if len(events) == 0 {
		sb.WriteString(localized(b.cfg.Language,
			"تغییر پیکربندی ثبت نشده است. تغییرات دستی هرگز به‌طور خودکار برگردانده نمی‌شوند.\n",
			"No configuration drift events recorded yet. Manual edits never trigger automatic reversal.\n"))
	} else {
		for _, ev := range events[start:end] {
			actorLabel := localized(b.cfg.Language, "دستی/نامشخص", "manual/unattributed")
			if ev.ActorTrustworthy && ev.Actor != "" {
				actorLabel = sanitizeTGText(ev.Actor)
			}
			revDiff := ""
			if ev.BeforeRevision != "" || ev.AfterRevision != "" {
				bShort := truncateField(ev.BeforeRevision, 10)
				aShort := truncateField(ev.AfterRevision, 10)
				revDiff = fmt.Sprintf(" rev:%s->%s", nonEmptyStr(bShort, "-"), nonEmptyStr(aShort, "-"))
			}
			fmt.Fprintf(&sb, "• %s [<code>%s</code>] <b>%s</b>\n  kind=<code>%s</code>%s actor=<i>%s</i> auto_revert=%v\n",
				ev.ObservedAt.UTC().Format("01-02 15:04"),
				html.EscapeString(ev.EntityType),
				html.EscapeString(sanitizeTGText(ev.EntityLabel)),
				html.EscapeString(ev.ChangeKind),
				html.EscapeString(revDiff),
				html.EscapeString(actorLabel),
				ev.AutoReverted)
		}
	}
	var rows [][]InlineKeyboardButton
	rows = appendPaginationRow(rows, b.cfg.Language, "infra:history:", safePage, totalPages)
	rows = append(rows,
		[]InlineKeyboardButton{button(localized(b.cfg.Language, "🔄 همگام‌سازی اکنون", "🔄 Sync Now"), "infra:sync:now"), button(localized(b.cfg.Language, "🤖 خلاصه AI", "🤖 AI Diagnostic"), "infra:ai")},
		b.infraHubNavRow(fmt.Sprintf("infra:history:%d", safePage)),
	)
	return sb.String(), &InlineKeyboardMarkup{InlineKeyboard: rows}, nil
}

func (b *Bot) infraAIDiagnosticView(ctx context.Context) (string, *InlineKeyboardMarkup, error) {
	if b.deps.Store == nil {
		return "", nil, fmt.Errorf("panel store is unavailable")
	}
	var (
		input ai.Input
		err   error
	)
	if b.deps.AIInput != nil {
		input, err = b.deps.AIInput()
	} else {
		input = automation.BuildAIInputWithPolicy(b.deps.Store, b.deps.Config, time.Hour, b.currentObjective())
	}
	if err != nil {
		return "", nil, err
	}
	san := ai.Sanitize(input)

	source := "deterministic_fallback"
	fallbackReason := ai.FallbackDisabled
	report := ai.DeterministicAnalysisReport(san, b.cfg.Language)
	if b.deps.Advisor != nil {
		actx, cancel := context.WithTimeout(ctx, 45*time.Second)
		if fa, ok := b.deps.Advisor.(interface {
			AnalyzeOrFallback(context.Context, ai.Input) ai.AnalysisResult
		}); ok {
			res := fa.AnalyzeOrFallback(actx, san)
			report = res.Text
			source = res.Source
			fallbackReason = res.FallbackReason
		} else if r, aerr := b.deps.Advisor.Analyze(actx, san); aerr == nil && strings.TrimSpace(r) != "" {
			report = r
			source = "ai"
			fallbackReason = ""
		} else if aerr != nil {
			fallbackReason = ai.FallbackProviderFailed
		}
		cancel()
	}

	var sb strings.Builder
	sb.WriteString(localized(b.cfg.Language,
		"<b>🤖 خلاصه تشخیصی هوشمند زیرساخت (فقط مشورتی)</b>\n\n",
		"<b>🤖 Infrastructure AI Diagnostic Summary (Advisory Only)</b>\n\n"))
	if san.Inventory != nil {
		fmt.Fprintf(&sb, "• Inventory: inbounds=<b>%d</b> (enabled=%d, Speed=%d, Gaming=%d) | unmatched_dns=<b>%d</b> | unmatched_inb=<b>%d</b> | ambig=<b>%d</b> | drift(24h)=<b>%d</b>\n\n",
			san.Inventory.InboundCount, san.Inventory.EnabledCount, san.Inventory.SpeedInbounds, san.Inventory.GamingInbounds,
			san.Inventory.UnmatchedRecords, san.Inventory.UnmatchedInbounds, san.Inventory.AmbiguousRelations, san.Inventory.RecentDriftCount)
	}
	sb.WriteString(html.EscapeString(sanitizeTGText(truncateField(report, 2400))))
	fmt.Fprintf(&sb, "\n\n<i>%s: %s", localized(b.cfg.Language, "منبع", "Source"), html.EscapeString(source))
	if fallbackReason != "" {
		fmt.Fprintf(&sb, " | fallback=%s", html.EscapeString(fallbackReason))
	}
	sb.WriteString(localized(b.cfg.Language, " | تغییر خودکار مجاز نیست</i>", " | advisory_only=true</i>"))

	kb := &InlineKeyboardMarkup{InlineKeyboard: [][]InlineKeyboardButton{
		{
			button(localized(b.cfg.Language, "📜 تاریخچه تغییرات", "📜 Change History"), "infra:history:0"),
			button(localized(b.cfg.Language, "🧬 داشبورد زیرساخت", "🧬 Infra Hub"), "auto:inventory"),
		},
		b.infraHubNavRow("infra:ai"),
	}}
	return sb.String(), kb, nil
}
