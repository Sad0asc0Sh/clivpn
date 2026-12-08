package tgbot

import (
	"context"
	"fmt"
	"html"
	"strconv"
	"strings"
	"time"

	"clivpn/internal/benchmark/perf"
)

func (b *Bot) handlePerfCallback(ctx context.Context, chatID int64, messageID int, data string) error {
	var (
		text     string
		keyboard *InlineKeyboardMarkup
		err      error
	)
	switch {
	case data == "perf:list" || strings.HasPrefix(data, "perf:list:"):
		page := 0
		if strings.HasPrefix(data, "perf:list:") {
			if p, perr := strconv.Atoi(strings.TrimPrefix(data, "perf:list:")); perr == nil && p >= 0 {
				page = p
			}
		}
		text, keyboard, err = b.perfListViewPage(ctx, page)
	case data == "perf:nodes":
		text, keyboard, err = b.perfNodesView(ctx)
	case strings.HasPrefix(data, "perf:d:"):
		rest := strings.TrimPrefix(data, "perf:d:")
		parts := strings.SplitN(rest, ":", 2)
		ref := parts[0]
		backPage := 0
		if len(parts) == 2 {
			if p, perr := strconv.Atoi(parts[1]); perr == nil && p >= 0 {
				backPage = p
			}
		}
		text, keyboard, err = b.perfDetailByRefView(ctx, ref, backPage)
	case strings.HasPrefix(data, "perf:inb:"):
		rest := strings.TrimPrefix(data, "perf:inb:")
		parts := strings.Split(rest, ":")
		if len(parts) < 2 {
			err = fmt.Errorf("invalid perf inbound callback %q", data)
		} else {
			nodeID := parts[0]
			inbID, ierr := strconv.Atoi(parts[1])
			backPage := 0
			if len(parts) >= 3 {
				if p, perr := strconv.Atoi(parts[2]); perr == nil && p >= 0 {
					backPage = p
				}
			}
			if ierr != nil || inbID <= 0 {
				err = fmt.Errorf("invalid inbound id in %q", data)
			} else {
				text, keyboard, err = b.perfInboundDetailView(ctx, nodeID, inbID, backPage)
			}
		}
	default:
		err = fmt.Errorf("unknown perf callback %q", data)
	}
	return b.reply(ctx, chatID, messageID, text, keyboard, err)
}

func formatMetricEnvelope(lang string, e perf.MetricEnvelope, dec int) string {
	switch e.State {
	case perf.StateMeasured:
		if e.Value == nil {
			return localized(lang, "ناموجود", "missing")
		}
		valFmt := fmt.Sprintf("%.*f", dec, *e.Value)
		if e.Unit != "" && e.Unit != "fraction" {
			valFmt += " " + e.Unit
		} else if e.Unit == "fraction" {
			valFmt = fmt.Sprintf("%.1f%%", *e.Value*100.0)
		}
		meta := fmt.Sprintf("n=%d", e.SampleCount)
		if e.OutlierCount > 0 {
			meta += fmt.Sprintf(", outliers=%d", e.OutlierCount)
		}
		if e.MisleadingAverage {
			meta += ", skew!"
		}
		return valFmt + " (" + meta + ")"
	case perf.StateStale:
		return localized(lang, "کهنه (stale)", "stale")
	case perf.StateUnsupported:
		return localized(lang, "پشتیبانی‌نشده", "unsupported")
	case perf.StateInvalid:
		return localized(lang, "نامعتبر", "invalid")
	default:
		return localized(lang, "اندازه‌گیری‌نشده", "missing")
	}
}

func (b *Bot) perfListViewPage(_ context.Context, page int) (string, *InlineKeyboardMarkup, error) {
	if b.deps.Store == nil {
		return "", nil, fmt.Errorf("panel store is unavailable")
	}
	now := time.Now().UTC()
	rep, err := perf.BuildClusterPerformanceReport(b.deps.Store, perf.DefaultOptions(), now)
	if err != nil {
		return "", nil, err
	}

	const pageSize = 5
	total := len(rep.InboundReports)
	totalPages := (total + pageSize - 1) / pageSize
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
	if endIdx > total {
		endIdx = total
	}

	var sb strings.Builder
	sb.WriteString(localized(b.cfg.Language,
		"<b>📊 گزارش کیفیت هر اینباند (AII Phase 4)</b>\n",
		"<b>📊 Per-Inbound Quality Intelligence (AII Phase 4)</b>\n"))
	sb.WriteString(localized(b.cfg.Language,
		"تفکیک کامل آزمایش فعال میدانی از تله‌متری غیرتهاجمی کاربران و ظرفیت میزبان.\n\n",
		"Active benchmarks, passive user telemetry, DNS/TLS probes, and host headroom kept strictly separate.\n\n"))

	fmt.Fprintf(&sb, "• %s: <b>%d</b> | %s: <b>%d</b> | %s: <b>%d/%d</b>\n",
		localized(b.cfg.Language, "اینباندها", "Inbounds"), total,
		localized(b.cfg.Language, "سرورها", "Nodes"), len(rep.NodeCapacities),
		localized(b.cfg.Language, "آزمایشگرهای آنلاین", "Online bench agents"), rep.AgentHealth.OnlineAgents, rep.AgentHealth.TotalAgents)
	if totalPages > 1 {
		fmt.Fprintf(&sb, "• %s: <b>%d/%d</b>\n", localized(b.cfg.Language, "صفحه", "Page"), page+1, totalPages)
	}
	sb.WriteString("\n")

	var rows [][]InlineKeyboardButton
	if total == 0 {
		sb.WriteString(localized(b.cfg.Language,
			"هنوز هیچ اینباندی در همگام‌سازی کشف نشده است.\n",
			"No inbound twins discovered yet.\n"))
	} else {
		for _, inb := range rep.InboundReports[startIdx:endIdx] {
			objBadge := "⚡Speed"
			if inb.ObjectiveClass == "gaming" {
				objBadge = "🎮Gaming"
			}
			warn := ""
			if inb.ServerOverloadDetected {
				warn = " 🔥"
			}
			fmt.Fprintf(&sb, "• <b>%s</b> (<code>%s#%d</code>) | <code>%s</code>%s\n",
				html.EscapeString(truncateField(sanitizeTGText(inb.DisplayName), 28)),
				html.EscapeString(inb.NodeID), inb.InboundID, objBadge, warn)

			actSummary := localized(b.cfg.Language, "فعال: ناموجود", "Active: missing")
			if inb.ActiveOverall != nil {
				actSummary = fmt.Sprintf("Active(%s): DL %s | UL %s | P95 %s",
					html.EscapeString(inb.ActiveOverall.ISPCode),
					html.EscapeString(formatMetricEnvelope(b.cfg.Language, inb.ActiveOverall.DLGoodput, 1)),
					html.EscapeString(formatMetricEnvelope(b.cfg.Language, inb.ActiveOverall.ULGoodput, 1)),
					html.EscapeString(formatMetricEnvelope(b.cfg.Language, inb.ActiveOverall.RTTP95, 1)))
			}
			passSummary := localized(b.cfg.Language, "غیرتهاجمی: ناموجود", "Passive: missing")
			if inb.PassiveOverall != nil {
				passSummary = fmt.Sprintf("Passive(%s): att=%d | SR %s | P50 %s",
					localizeYesNo(b.cfg.Language, inb.PassiveOverall.Fresh),
					inb.PassiveOverall.Attempts,
					html.EscapeString(formatMetricEnvelope(b.cfg.Language, inb.PassiveOverall.SuccessRate, 1)),
					html.EscapeString(formatMetricEnvelope(b.cfg.Language, inb.PassiveOverall.RTTP50, 1)))
			}
			capStr := formatMetricEnvelope(b.cfg.Language, inb.NodeCapacity.AvailableCapacity, 1)
			dnsStr := formatMetricEnvelope(b.cfg.Language, inb.ServiceProbe.DNSResolutionMs, 1)
			fmt.Fprintf(&sb, "  %s\n  %s\n  DNS: %s | Cap: %s\n",
				actSummary, passSummary, html.EscapeString(dnsStr), html.EscapeString(capStr))

			lbl := fmt.Sprintf("📈 %s/%d %s", sanitizeTGText(inb.NodeID), inb.InboundID, truncateField(sanitizeTGText(inb.DisplayName), 18))
			rows = append(rows, []InlineKeyboardButton{
				button(lbl, fmt.Sprintf("perf:d:%s:%d", shortInfraRef(inb.TwinKey), page)),
			})
		}
	}

	rows = appendPaginationRow(rows, b.cfg.Language, "perf:list:", page, totalPages)
	rows = append(rows,
		[]InlineKeyboardButton{
			button(localized(b.cfg.Language, "🖥️ فشار منابع و ظرفیت سرورها", "🖥️ Node Capacity & Pressure"), "perf:nodes"),
			button(localized(b.cfg.Language, "📡 کیفیت شبکه و ISP", "📡 Network & ISP Quality"), "ux:quality"),
		},
		[]InlineKeyboardButton{
			button(localized(b.cfg.Language, "♻️ بروزرسانی", "♻️ Refresh"), fmt.Sprintf("perf:list:%d", page)),
			button(localized(b.cfg.Language, "🏠 منوی اصلی", "🏠 Main menu"), "menu"),
		},
	)
	return boundTelegramHTML(sb.String(), 3900), &InlineKeyboardMarkup{InlineKeyboard: rows}, nil
}

func (b *Bot) perfDetailByRefView(ctx context.Context, ref string, backPage int) (string, *InlineKeyboardMarkup, error) {
	if b.deps.Store == nil {
		return "", nil, fmt.Errorf("panel store is unavailable")
	}
	now := time.Now().UTC()
	rep, err := perf.BuildClusterPerformanceReport(b.deps.Store, perf.DefaultOptions(), now)
	if err != nil {
		return "", nil, err
	}
	for _, inb := range rep.InboundReports {
		if shortInfraRef(inb.TwinKey) == ref {
			return b.renderPerfInboundDetail(inb, backPage), b.perfDetailKeyboard(inb, backPage), nil
		}
	}
	return "", nil, fmt.Errorf("inbound quality report reference %q not found", ref)
}

func (b *Bot) perfInboundDetailView(_ context.Context, nodeID string, inboundID, backPage int) (string, *InlineKeyboardMarkup, error) {
	if b.deps.Store == nil {
		return "", nil, fmt.Errorf("panel store is unavailable")
	}
	now := time.Now().UTC()
	rep, err := perf.BuildClusterPerformanceReport(b.deps.Store, perf.DefaultOptions(), now)
	if err != nil {
		return "", nil, err
	}
	for _, inb := range rep.InboundReports {
		if inb.NodeID == nodeID && inb.InboundID == inboundID {
			return b.renderPerfInboundDetail(inb, backPage), b.perfDetailKeyboard(inb, backPage), nil
		}
	}
	return "", nil, fmt.Errorf("inbound quality report %s#%d not found", nodeID, inboundID)
}

func (b *Bot) perfDetailKeyboard(inb perf.InboundQualityReport, backPage int) *InlineKeyboardMarkup {
	rows := [][]InlineKeyboardButton{
		{
			button(localized(b.cfg.Language, "⬅️ بازگشت به فهرست", "⬅️ Back to list"), fmt.Sprintf("perf:list:%d", backPage)),
			button(localized(b.cfg.Language, "🧬 نمای همزاد (Twin)", "🧬 Digital Twin"), fmt.Sprintf("infra:d:%s:0", shortInfraRef(inb.TwinKey))),
		},
		{
			button(localized(b.cfg.Language, "🖥️ ظرفیت سرورها", "🖥️ Node Capacity"), "perf:nodes"),
			button(localized(b.cfg.Language, "♻️ بروزرسانی", "♻️ Refresh"), fmt.Sprintf("perf:d:%s:%d", shortInfraRef(inb.TwinKey), backPage)),
		},
		{button(localized(b.cfg.Language, "🏠 منوی اصلی", "🏠 Main menu"), "menu")},
	}
	return &InlineKeyboardMarkup{InlineKeyboard: rows}
}

func (b *Bot) renderPerfInboundDetail(inb perf.InboundQualityReport, _ int) string {
	lang := b.cfg.Language
	var sb strings.Builder
	fmt.Fprintf(&sb, "<b>📈 %s — %s</b>\n",
		localized(lang, "گزارش جامع کیفیت اینباند", "Per-Inbound Quality Intelligence"),
		html.EscapeString(sanitizeTGText(inb.DisplayName)))
	fmt.Fprintf(&sb, "• ID: <code>%s#%d</code> | Stack: <code>%s+%s+%s</code> | Port: <code>%d</code>\n",
		html.EscapeString(inb.NodeID), inb.InboundID,
		html.EscapeString(inb.Protocol), html.EscapeString(inb.Transport), html.EscapeString(inb.Security), inb.ListenerPort)
	fmt.Fprintf(&sb, "• %s: <b>%s</b> | Rev: <code>%s</code> | Locks: prot=%s frozen=%s\n",
		localized(lang, "هدف", "Objective"), html.EscapeString(inb.ObjectiveClass),
		html.EscapeString(inb.ConfigRevision),
		localizeYesNo(lang, inb.Protected), localizeYesNo(lang, inb.Frozen))
	if inb.Objective.NoGeographicRTTPenalty {
		sb.WriteString(localized(lang,
			"• قانون Speed: بدون جریمه کاذب RTT برای سرورهای سالم مسافت دور.\n",
			"• Speed rule: healthy distant nodes never penalized for geographic RTT.\n"))
	}

	if inb.ServerOverloadDetected {
		fmt.Fprintf(&sb, "\n🔥 <b>%s:</b> %s\n",
			localized(lang, "فشار هم‌زمان منابع سرور تشخیص داده شد", "Simultaneous Server Overload Detected"),
			html.EscapeString(strings.Join(inb.OverloadReasons, ", ")))
	}

	sb.WriteString(localized(lang, "\n<b>۱) آزمایش فعال میدانی (Active Benchmarks — عملیاتی):</b>\n", "\n<b>1) Active Benchmarks (Operational Evidence):</b>\n"))
	if len(inb.ActiveISPs) == 0 {
		fmt.Fprintf(&sb, "• %s\n", localized(lang, "شاهد فعال تاییدشده برای این اینباند ثبت نشده است (missing).", "No active benchmark evidence recorded (missing)."))
	} else {
		for _, a := range inb.ActiveISPs {
			fmt.Fprintf(&sb, "• <b>%s (%s)</b> | %s | att=%d wl=%d/%d | Fresh=%s\n",
				html.EscapeString(a.ISPFamily), html.EscapeString(a.ISPCode),
				html.EscapeString(string(a.CoverageStatus)),
				a.Attempts, a.CompletedWorkloads, a.CompletedWorkloads+a.FailedWorkloads,
				localizeYesNo(lang, a.Fresh))
			fmt.Fprintf(&sb, "  DL: %s | UL: %s\n",
				html.EscapeString(formatMetricEnvelope(lang, a.DLGoodput, 2)),
				html.EscapeString(formatMetricEnvelope(lang, a.ULGoodput, 2)))
			fmt.Fprintf(&sb, "  SR: %s | Disc: %s | Handshake: %s | Dur: %s\n",
				html.EscapeString(formatMetricEnvelope(lang, a.SuccessRate, 1)),
				html.EscapeString(formatMetricEnvelope(lang, a.DisconnectRate, 1)),
				html.EscapeString(formatMetricEnvelope(lang, a.HandshakeLatency, 1)),
				html.EscapeString(formatMetricEnvelope(lang, a.SessionDuration, 1)))
			fmt.Fprintf(&sb, "  P50: %s | P95: %s | P99: %s | Loaded: %s | Jitter(IPDV): %s\n",
				html.EscapeString(formatMetricEnvelope(lang, a.RTTP50, 1)),
				html.EscapeString(formatMetricEnvelope(lang, a.RTTP95, 1)),
				html.EscapeString(formatMetricEnvelope(lang, a.RTTP99, 1)),
				html.EscapeString(formatMetricEnvelope(lang, a.LoadedLatency, 1)),
				html.EscapeString(formatMetricEnvelope(lang, a.JitterIPDV, 2)))
			fmt.Fprintf(&sb, "  Loss: %s | Retrans: %s\n",
				html.EscapeString(formatMetricEnvelope(lang, a.PacketLossRate, 2)),
				html.EscapeString(formatMetricEnvelope(lang, a.RetransmissionRate, 2)))
		}
	}

	sb.WriteString(localized(lang, "\n<b>۲) تله‌متری غیرتهاجمی کاربران (Passive Collector — غیرعملیاتی):</b>\n", "\n<b>2) Passive Collector Telemetry (User Demand Only):</b>\n"))
	if len(inb.PassiveISPs) == 0 {
		fmt.Fprintf(&sb, "• %s\n", localized(lang, "ترافیک غیرتهاجمی اخیر برای این اینباند ثبت نشده است (missing).", "No recent passive flow telemetry recorded (missing)."))
	} else {
		for _, p := range inb.PassiveISPs {
			fmt.Fprintf(&sb, "• <b>%s</b> | win=%d att=%d | Fresh=%s\n",
				html.EscapeString(p.ISPFamily), p.WindowCount, p.Attempts, localizeYesNo(lang, p.Fresh))
			fmt.Fprintf(&sb, "  DL: %s | UL: %s | Conns: %s\n",
				html.EscapeString(formatMetricEnvelope(lang, p.DLGoodput, 2)),
				html.EscapeString(formatMetricEnvelope(lang, p.ULGoodput, 2)),
				html.EscapeString(formatMetricEnvelope(lang, p.ConcurrentConnections, 0)))
			fmt.Fprintf(&sb, "  SR: %s | EarlyDrop: %s | Handshake: %s | Dur: %s\n",
				html.EscapeString(formatMetricEnvelope(lang, p.SuccessRate, 1)),
				html.EscapeString(formatMetricEnvelope(lang, p.EarlyDropRate, 1)),
				html.EscapeString(formatMetricEnvelope(lang, p.HandshakeLatency, 1)),
				html.EscapeString(formatMetricEnvelope(lang, p.SessionDuration, 1)))
			fmt.Fprintf(&sb, "  P50: %s | P95: %s | P99: %s | Retrans(DL/UL): %s / %s\n",
				html.EscapeString(formatMetricEnvelope(lang, p.RTTP50, 1)),
				html.EscapeString(formatMetricEnvelope(lang, p.RTTP95, 1)),
				html.EscapeString(formatMetricEnvelope(lang, p.RTTP99, 1)),
				html.EscapeString(formatMetricEnvelope(lang, p.DLRetransmissionRate, 2)),
				html.EscapeString(formatMetricEnvelope(lang, p.ULRetransmissionRate, 2)))
		}
	}

	sb.WriteString(localized(lang, "\n<b>۳) سلامت DNS / TLS و ظرفیت میزبان:</b>\n", "\n<b>3) DNS / TLS Probes & Host Capacity Headroom:</b>\n"))
	fmt.Fprintf(&sb, "• DNS Latency: %s | TLS Health: %s\n",
		html.EscapeString(formatMetricEnvelope(lang, inb.ServiceProbe.DNSResolutionMs, 1)),
		html.EscapeString(formatMetricEnvelope(lang, inb.ServiceProbe.TLSHealth, 1)))
	fmt.Fprintf(&sb, "• CPU: %s | Steal: %s | Mem: %s\n",
		html.EscapeString(formatMetricEnvelope(lang, inb.NodeCapacity.CPUUtilization, 1)),
		html.EscapeString(formatMetricEnvelope(lang, inb.NodeCapacity.CPUSteal, 1)),
		html.EscapeString(formatMetricEnvelope(lang, inb.NodeCapacity.MemoryPressure, 1)))
	fmt.Fprintf(&sb, "• FD/Socket: %s (%s) | Net: %s | NetRate: %s | Headroom: <b>%s</b>\n",
		html.EscapeString(formatMetricEnvelope(lang, inb.NodeCapacity.SocketFDPressure, 2)),
		html.EscapeString(formatMetricEnvelope(lang, inb.NodeCapacity.SocketsInUse, 0)),
		html.EscapeString(formatMetricEnvelope(lang, inb.NodeCapacity.NetworkUtilization, 1)),
		html.EscapeString(formatMetricEnvelope(lang, inb.NodeCapacity.NetworkThroughputMbps, 1)),
		html.EscapeString(formatMetricEnvelope(lang, inb.NodeCapacity.AvailableCapacity, 1)))

	if len(inb.Caveats) > 0 {
		sb.WriteString(localized(lang, "\n<b>⚠️ نکات و محدودیت‌ها:</b>\n", "\n<b>⚠️ Caveats & Guardrails:</b>\n"))
		for i, c := range inb.Caveats {
			if i >= 6 {
				break
			}
			fmt.Fprintf(&sb, "• %s\n", html.EscapeString(c))
		}
	}
	return boundTelegramHTML(sb.String(), 3900)
}

func (b *Bot) perfNodesView(_ context.Context) (string, *InlineKeyboardMarkup, error) {
	if b.deps.Store == nil {
		return "", nil, fmt.Errorf("panel store is unavailable")
	}
	now := time.Now().UTC()
	rep, err := perf.BuildClusterPerformanceReport(b.deps.Store, perf.DefaultOptions(), now)
	if err != nil {
		return "", nil, err
	}
	var sb strings.Builder
	sb.WriteString(localized(b.cfg.Language,
		"<b>🖥️ فشار منابع سرورها و ظرفیت در دسترس</b>\n",
		"<b>🖥️ Host Resource Pressure & Available Server Capacity</b>\n"))
	sb.WriteString(localized(b.cfg.Language,
		"ظرفیت صرفاً از منابع سخت‌افزاری/سیستمی محاسبه می‌شود (نه ترافیک کاربران).\n\n",
		"Derived strictly from CPU/Steal/Mem/FD/NIC headroom (never extrapolated from passive user traffic).\n\n"))

	if len(rep.NodeCapacities) == 0 {
		sb.WriteString(localized(b.cfg.Language, "هیچ سروری ثبت نشده است.\n", "No nodes registered.\n"))
	}
	for _, nc := range rep.NodeCapacities {
		icon := "🟢"
		if nc.Overloaded {
			icon = "🔥"
		} else if !nc.Online {
			icon = "⚪"
		} else if nc.Severity == "elevated" || nc.Severity == "stale" {
			icon = "🟡"
		}
		fmt.Fprintf(&sb, "%s <b>%s</b> (%s)\n", icon, html.EscapeString(nc.NodeID), html.EscapeString(nc.Severity))
		fmt.Fprintf(&sb, "  CPU: %s | Steal: %s | Mem: %s\n",
			html.EscapeString(formatMetricEnvelope(b.cfg.Language, nc.CPUUtilization, 1)),
			html.EscapeString(formatMetricEnvelope(b.cfg.Language, nc.CPUSteal, 1)),
			html.EscapeString(formatMetricEnvelope(b.cfg.Language, nc.MemoryPressure, 1)))
		fmt.Fprintf(&sb, "  FD: %s | Sockets: %s | Conns: %s | Net: %s (%s)\n",
			html.EscapeString(formatMetricEnvelope(b.cfg.Language, nc.SocketFDPressure, 2)),
			html.EscapeString(formatMetricEnvelope(b.cfg.Language, nc.SocketsInUse, 0)),
			html.EscapeString(formatMetricEnvelope(b.cfg.Language, nc.ConcurrentFlows, 0)),
			html.EscapeString(formatMetricEnvelope(b.cfg.Language, nc.NetworkUtilization, 1)),
			html.EscapeString(formatMetricEnvelope(b.cfg.Language, nc.NetworkThroughputMbps, 1)))
		fmt.Fprintf(&sb, "  Capacity Headroom: <b>%s</b>\n",
			html.EscapeString(formatMetricEnvelope(b.cfg.Language, nc.AvailableCapacity, 1)))
		if len(nc.OverloadReasons) > 0 {
			fmt.Fprintf(&sb, "  ⚠️ Overload: <code>%s</code>\n", html.EscapeString(strings.Join(nc.OverloadReasons, ", ")))
		}
	}
	kb := &InlineKeyboardMarkup{InlineKeyboard: [][]InlineKeyboardButton{
		{
			button(localized(b.cfg.Language, "📊 کیفیت هر اینباند", "📊 Per-Inbound Quality"), "perf:list:0"),
			button(localized(b.cfg.Language, "♻️ بروزرسانی", "♻️ Refresh"), "perf:nodes"),
		},
		{button(localized(b.cfg.Language, "🏠 منوی اصلی", "🏠 Main menu"), "menu")},
	}}
	return boundTelegramHTML(sb.String(), 3900), kb, nil
}
