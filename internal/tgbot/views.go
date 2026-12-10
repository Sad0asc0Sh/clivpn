package tgbot

import (
	"context"
	"fmt"
	"html"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"clivpn/internal/analyzer"
	"clivpn/internal/config"
	"clivpn/internal/doctor"
	"clivpn/internal/geoip"
	"clivpn/internal/remediate"
	"clivpn/internal/stats"
	"clivpn/internal/storage"
	"clivpn/internal/tuner"
)

func localized(language, fa, en string) string {
	if language == "en" {
		return en
	}
	return fa
}

func button(text, data string) InlineKeyboardButton {
	return InlineKeyboardButton{Text: text, CallbackData: data}
}

func backKeyboard(language string) *InlineKeyboardMarkup {
	return &InlineKeyboardMarkup{InlineKeyboard: [][]InlineKeyboardButton{{
		button(localized(language, "🏠 منوی اصلی", "🏠 Main menu"), "menu"),
	}}}
}

func navigationKeyboard(language, refresh string) *InlineKeyboardMarkup {
	return &InlineKeyboardMarkup{InlineKeyboard: [][]InlineKeyboardButton{{
		button(localized(language, "🏠 منو", "🏠 Menu"), "menu"),
		button(localized(language, "♻️ بروزرسانی", "♻️ Refresh"), refresh),
	}}}
}

func ispFilterKeyboard(language, view, active string) *InlineKeyboardMarkup {
	if active == "" {
		active = "all"
	}
	lbl := func(code, fa, en string) string {
		text := localized(language, fa, en)
		if active == code {
			return "✓ " + text
		}
		return text
	}
	return &InlineKeyboardMarkup{InlineKeyboard: [][]InlineKeyboardButton{
		{
			button(lbl("mci", "همراه اول", "MCI"), view+":mci"),
			button(lbl("irancell", "ایرانسل", "Irancell"), view+":irancell"),
			button(lbl("tci", "مخابرات", "TCI"), view+":tci"),
		},
		{
			button(lbl("shatel", "شاتل", "Shatel"), view+":shatel"),
			button(lbl("all", "همه", "All"), view+":all"),
		},
		{
			button(localized(language, "🏠 منو", "🏠 Menu"), "menu"),
			button(localized(language, "♻️ بروزرسانی", "♻️ Refresh"), view+":"+active),
		},
	}}
}

func mainKeyboard(language string) *InlineKeyboardMarkup {
	return mainKeyboardWithStop(language, false)
}

func mainKeyboardWithStop(language string, emergencyStopped bool) *InlineKeyboardMarkup {
	stopBtn := button(localized(language, "🛑 توقف اضطراری", "🛑 Emergency Stop"), "ux:estop:confirm")
	if emergencyStopped {
		stopBtn = button(localized(language, "▶️ خروج از توقف اضطراری", "▶️ Release Emergency Stop"), "ux:estop:release_confirm")
	}
	return &InlineKeyboardMarkup{InlineKeyboard: [][]InlineKeyboardButton{
		{
			button(localized(language, "🤖 اتوپایلت هوشمند", "🤖 Smart Autopilot"), "ux:autopilot"),
			button(localized(language, "📡 کیفیت و سلامت", "📡 Quality & Health"), "ux:quality"),
		},
		{
			button(localized(language, "🖥️ اینباندها و سرورها", "🖥️ Inbounds & Servers"), "ux:infra"),
			button(localized(language, "⚙️ تنظیمات", "⚙️ Settings"), "ux:settings"),
		},
		{stopBtn},
	}}
}

var decorativeHTMLTags = strings.NewReplacer(
	"<b>", "", "</b>", "", "<code>", "", "</code>", "", "<pre>", "", "</pre>", "",
)

func stripDecorativeHTML(text string) string { return decorativeHTMLTags.Replace(text) }

func safeMessageCut(text string, limit int) int {
	cut := limit
	for cut > 0 && !utf8.RuneStart(text[cut]) {
		cut--
	}
	// Do not split an HTML entity such as &amp; or &#39; across pages.
	if amp := strings.LastIndexByte(text[:cut], '&'); amp >= 0 && !strings.Contains(text[amp:cut], ";") && cut-amp <= 8 {
		cut = amp
	}
	if cut == 0 {
		cut = limit
	}
	return cut
}

// SplitMessage paginates at line, entity and UTF-8 boundaries. Oversized
// messages degrade decorative tags to plain text so every page is valid HTML.
func SplitMessage(text string) []string {
	if text == "" {
		text = " "
	}
	if !utf8.ValidString(text) {
		text = strings.ToValidUTF8(text, "\ufffd")
	}
	if len(text) <= MaxMessageBytes {
		return []string{text}
	}
	text = stripDecorativeHTML(text)
	var pages []string
	var current strings.Builder
	flush := func() {
		if current.Len() > 0 {
			pages = append(pages, current.String())
			current.Reset()
		}
	}
	for len(text) > 0 {
		line := text
		if newline := strings.IndexByte(text, '\n'); newline >= 0 {
			line = text[:newline+1]
		}
		text = text[len(line):]
		if len(line) > MaxMessageBytes {
			flush()
			for len(line) > MaxMessageBytes {
				cut := safeMessageCut(line, MaxMessageBytes)
				pages = append(pages, line[:cut])
				line = line[cut:]
			}
			current.WriteString(line)
			continue
		}
		if current.Len()+len(line) > MaxMessageBytes {
			flush()
		}
		current.WriteString(line)
	}
	flush()
	return pages
}

func (b *Bot) errorView(err error) string {
	if err == nil {
		return ""
	}
	if b.cfg.Language == "en" {
		return "<b>⚠️ Operation failed</b>\n" + html.EscapeString(err.Error())
	}
	return "<b>⚠️ عملیات ناموفق بود</b>\n" + html.EscapeString(err.Error())
}

func (b *Bot) routeDisplay(nodeID string, inboundID int) string {
	return config.NodeInboundLabel(b.cfg.NodeLabels, nodeID, inboundID)
}

func (b *Bot) nodeDisplay(nodeID string) string {
	lbl := config.NodeLabel(b.cfg.NodeLabels, nodeID)
	if lbl != nodeID {
		return fmt.Sprintf("%s (%s)", lbl, nodeID)
	}
	return nodeID
}

func formatGoodput(_ int, kbps float64) string {
	if kbps <= 0 {
		return "-"
	}
	return fmt.Sprintf("%.0f KB/s", kbps)
}

func formatRTT(ms float64) string {
	if ms <= 0 {
		return "-"
	}
	return fmt.Sprintf("%.0fms", ms)
}

func stackLabel(protocol, transport, security string) string {
	parts := make([]string, 0, 3)
	for _, p := range []string{protocol, transport, security} {
		if p != "" {
			parts = append(parts, p)
		}
	}
	if len(parts) == 0 {
		return "?+?"
	}
	return strings.Join(parts, "+")
}

func statusBadge(language string, success, earlyDrop, retrans, upRetrans, throttle, upThrottle, p50, p95 float64, probeScore int) string {
	level, probed := analyzer.ClassifyRoute(analyzer.QualityInput{
		SuccessPct:    success,
		EarlyDropPct:  earlyDrop,
		RetransPct:    retrans,
		UpRetransPct:  upRetrans,
		ThrottlePct:   throttle,
		UpThrottlePct: upThrottle,
		P50RTT:        p50,
		P95RTT:        p95,
		ProbeScore:    probeScore,
	})
	var badge string
	switch level {
	case analyzer.StatusDisrupted:
		badge = localized(language, "🔴 مختل", "🔴 Disrupted")
	case analyzer.StatusUploadThrottled:
		badge = localized(language, "🟡 تروتل آپلود", "🟡 Upload Throttled")
	case analyzer.StatusThrottled:
		badge = localized(language, "🟡 تروتل", "🟡 Throttled")
	default:
		badge = localized(language, "🟢 عالی", "🟢 Excellent")
	}
	if probed {
		badge += " 🛡️"
	}
	return badge
}

func cleanCellISPLabel(cell storage.Cell) string {
	return geoip.FormatISPLabel(geoip.NormalizeISP(cell.ASN, cell.ISP, ""), cell.Province)
}

func isCellUnknownISP(cell storage.Cell) bool {
	return geoip.IsUnknownISP(geoip.NormalizeISP(cell.ASN, cell.ISP, ""))
}

func matchesISPFilter(cell storage.Cell, filter string) bool {
	f := strings.ToLower(strings.TrimSpace(filter))
	if f == "" || f == "all" {
		return true
	}
	norm := strings.ToLower(geoip.NormalizeISP(cell.ASN, cell.ISP, ""))
	switch f {
	case "mci":
		return cell.ASN == 197207 || cell.ASN == 49666 || strings.Contains(norm, "mci") || strings.Contains(norm, "همراه اول")
	case "irancell":
		return cell.ASN == 44244 || strings.Contains(norm, "irancell") || strings.Contains(norm, "ایرانسل")
	case "tci":
		return cell.ASN == 58224 || cell.ASN == 12880 || cell.ASN == 48159 || cell.ASN == 25124 || strings.Contains(norm, "tci") || strings.Contains(norm, "مخابرات")
	case "shatel":
		return cell.ASN == 31549 || strings.Contains(norm, "shatel") || strings.Contains(norm, "شاتل")
	default:
		return strings.Contains(norm, f)
	}
}

func (b *Bot) loadTelemetryContext(since time.Duration) (recent, baseline []storage.Cell, inbounds []storage.Inbound, probeScores map[string]int, err error) {
	now := time.Now()
	recent, err = b.deps.Store.Cells(now.Add(-since))
	if err != nil {
		return nil, nil, nil, nil, err
	}
	baseline, _ = b.deps.Store.CellsRange(now.Add(-25*time.Hour), now.Add(-since))
	inbounds, _ = b.deps.Store.Inbounds()
	probeScores = map[string]int{}
	if sums, err := b.deps.Store.ProbeSummaries(now.Add(-6 * time.Hour)); err == nil {
		for _, ps := range sums {
			probeScores[fmt.Sprintf("%s|%d", ps.NodeID, ps.InboundID)] = ps.Score
		}
	}
	return recent, baseline, inbounds, probeScores, nil
}

// executiveVerdict renders the 2-line plain-language summary at the top of
// dashboard, matrix, speed, locations, and updown views.
func (b *Bot) executiveVerdict(recent, baseline []storage.Cell, inbounds []storage.Inbound, probeScores map[string]int) string {
	direct := map[string]bool{}
	secByKey := map[string]string{}
	for _, ib := range inbounds {
		k := fmt.Sprintf("%s|%d", ib.NodeID, ib.ID)
		secByKey[k] = ib.Security
		if ib.Direct {
			direct[k] = true
		}
	}
	hasKnown := false
	for _, c := range recent {
		if (c.Attempts > 0 || c.DataPkts > 0 || c.UpDataPkts > 0 || c.ActiveFlows > 0) && !isCellUnknownISP(c) {
			hasKnown = true
			break
		}
	}
	nodeTrends := analyzer.ComputeNodeTrends(recent, baseline)

	type candidate struct {
		cell       storage.Cell
		sec        string
		score      float64
		success    float64
		early      float64
		retrans    float64
		upRetrans  float64
		throttle   float64
		upThrottle float64
		direct     bool
	}
	var bestDirect, bestAny *candidate
	var uploadWarn, downWarn *candidate
	for _, c := range recent {
		if c.Attempts == 0 && c.DataPkts == 0 && c.UpDataPkts == 0 && c.ActiveFlows == 0 {
			continue
		}
		if hasKnown && isCellUnknownISP(c) {
			continue
		}
		ibKey := fmt.Sprintf("%s|%d", c.NodeID, c.InboundID)
		sec := c.Security
		if sec == "" {
			sec = secByKey[ibKey]
		}
		s := percentage(c.OK, c.Attempts)
		e := percentage(c.EarlyDrops, c.Attempts)
		r := percentage(c.RetransPkts, c.DataPkts)
		ur := percentage(c.UpRetransPkts, c.UpDataPkts)
		th := percentage(c.ThrottledFlows, c.ActiveFlows)
		uth := percentage(c.UpThrottledFlows, c.ActiveFlows)
		sc := analyzer.ScoreRoute(analyzer.QualityInput{
			SuccessPct: s, EarlyDropPct: e,
			RetransPct: r, UpRetransPct: ur,
			ThrottlePct: th, UpThrottlePct: uth,
			P50RTT: c.P50, P95RTT: c.P95, ProbeScore: probeScores[ibKey],
			Attempts: c.Attempts, DataPkts: c.DataPkts, UpDataPkts: c.UpDataPkts,
		})
		cand := candidate{
			cell: c, sec: sec, score: sc,
			success: s, early: e, retrans: r, upRetrans: ur,
			throttle: th, upThrottle: uth, direct: direct[ibKey],
		}
		if cand.direct && (bestDirect == nil || cand.score > bestDirect.score) {
			cp := cand
			bestDirect = &cp
		}
		if bestAny == nil || cand.score > bestAny.score {
			cp := cand
			bestAny = &cp
		}
		if ((c.UpDataPkts >= 20 && ur >= 8) || uth >= 30) && (uploadWarn == nil || ur > uploadWarn.upRetrans) {
			cp := cand
			uploadWarn = &cp
		}
		if ((c.Attempts >= 5 && (s < 60 || e >= 25)) || (c.DataPkts >= 20 && r >= 8) || th >= 30) && (downWarn == nil || cand.score < downWarn.score) {
			cp := cand
			downWarn = &cp
		}
	}
	best := bestDirect
	if best == nil {
		best = bestAny
	}
	if best == nil {
		return ""
	}
	stack := stackLabel(best.cell.Protocol, best.cell.Transport, best.sec)
	route := b.routeDisplay(best.cell.NodeID, best.cell.InboundID)
	trend := analyzer.FormatTrendBadge(nodeTrends[best.cell.NodeID], b.cfg.Language)
	if trend != "" {
		trend = " " + trend
	}
	line1 := fmt.Sprintf(
		localized(b.cfg.Language,
			"🏆 <b>بهترین مسیر الان:</b> %s (%s) — ⬇️ %s | ⬆️ %s | RTT %s%s",
			"🏆 <b>Best route now:</b> %s (%s) — ⬇️ %s | ⬆️ %s | RTT %s%s"),
		html.EscapeString(route), html.EscapeString(stack),
		formatGoodput(best.cell.ActiveFlows, best.cell.GoodputKBps),
		formatGoodput(best.cell.ActiveFlows, best.cell.UpGoodputKBps),
		formatRTT(best.cell.P50), trend,
	)

	var line2 string
	switch {
	case uploadWarn != nil:
		isp := cleanCellISPLabel(uploadWarn.cell)
		wRoute := b.routeDisplay(uploadWarn.cell.NodeID, uploadWarn.cell.InboundID)
		upDiag := analyzer.DiagnoseRetransmission(uploadWarn.cell.UpDataPkts, uploadWarn.cell.UpRetransPkts, uploadWarn.cell.ActiveFlows, uploadWarn.cell.UpGoodputKBps, "upload", b.cfg.Language)
		line2 = fmt.Sprintf(
			localized(b.cfg.Language,
				"⚠️ <b>هشدار آپلود:</b> %s روی %s — %s (%d بسته)",
				"⚠️ <b>Upload alert:</b> %s on %s — %s (%d pkts)"),
			html.EscapeString(isp), html.EscapeString(wRoute), html.EscapeString(upDiag.Summary), uploadWarn.cell.UpDataPkts,
		)
	case downWarn != nil:
		isp := cleanCellISPLabel(downWarn.cell)
		wRoute := b.routeDisplay(downWarn.cell.NodeID, downWarn.cell.InboundID)
		downDiag := analyzer.DiagnoseRetransmission(downWarn.cell.DataPkts, downWarn.cell.RetransPkts, downWarn.cell.ActiveFlows, downWarn.cell.GoodputKBps, "download", b.cfg.Language)
		line2 = fmt.Sprintf(
			localized(b.cfg.Language,
				"⚠️ <b>هشدار مسیر:</b> افت/نوسان در %s روی %s — %s (موفقیت %.0f%%، %d بسته)",
				"⚠️ <b>Route alert:</b> issue for %s on %s — %s (Success %.0f%%, %d pkts)"),
			html.EscapeString(isp), html.EscapeString(wRoute), html.EscapeString(downDiag.Summary), downWarn.success, downWarn.cell.DataPkts,
		)
	default:
		var probedRoute string
		var maxProbe int
		for k, sc := range probeScores {
			if sc >= 40 && sc > maxProbe {
				maxProbe = sc
				probedRoute = k
			}
		}
		if probedRoute != "" {
			parts := strings.SplitN(probedRoute, "|", 2)
			var ib int
			fmt.Sscanf(parts[1], "%d", &ib)
			line2 = fmt.Sprintf(
				localized(b.cfg.Language,
					"🛡️ <b>وضعیت کلی:</b> ترافیک دانلود و آپلود سالم است؛ %s پایش probing (%d/100) دارد.",
					"🛡️ <b>Overall:</b> Download & Upload are healthy; %s has probing score %d/100."),
				html.EscapeString(b.routeDisplay(parts[0], ib)), maxProbe,
			)
		} else {
			line2 = localized(b.cfg.Language,
				"✅ <b>وضعیت کلی:</b> همه مسیرهای فعال در دانلود و آپلود پایدار و بدون تروتل هستند.",
				"✅ <b>Overall:</b> all active routes are stable with zero Download/Upload throttling.")
		}
	}
	return line1 + "\n" + line2
}

func (b *Bot) dashboard(ctx context.Context) (string, *InlineKeyboardMarkup, error) {
	if b.deps.Store == nil {
		return "", nil, fmt.Errorf("panel store is unavailable")
	}
	nodes, err := b.deps.Store.Nodes()
	if err != nil {
		return "", nil, err
	}
	inbounds, err := b.deps.Store.Inbounds()
	if err != nil {
		return "", nil, err
	}
	alerts, err := b.deps.Store.AlertCountSince(time.Now().Add(-24 * time.Hour))
	if err != nil {
		return "", nil, err
	}
	online, direct := 0, 0
	now := time.Now().UTC()
	for _, node := range nodes {
		hb := storage.ResolveNodeHeartbeat(node, b.localNodeID(), now, storage.NodeStaleThreshold)
		if !hb.Stale && (hb.Role == storage.NodeRoleLocalPanel || hb.Role == storage.NodeRoleRemoteAgent) {
			online++
		}
	}
	for _, inbound := range inbounds {
		if inbound.Direct {
			direct++
		}
	}
	mcpStatus := "disabled"
	if b.deps.MCPStatus != nil {
		statusCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		mcpStatus = b.deps.MCPStatus(statusCtx)
		cancel()
		if mcpStatus == "" {
			mcpStatus = "disabled"
		}
	}
	recent, base, _, probeScores, _ := b.loadTelemetryContext(time.Hour)
	verdict := b.executiveVerdict(recent, base, inbounds, probeScores)
	model := b.buildDashboardModel(ctx)
	return b.renderUnifiedDashboardText(ctx, model, verdict, online, len(nodes), direct, mcpStatus, alerts), mainKeyboardWithStop(b.cfg.Language, model.AutopilotFacts.EmergencyStop), nil
}

func (b *Bot) matrix(ctx context.Context) (string, *InlineKeyboardMarkup, error) {
	return b.matrixFiltered(ctx, "all")
}

func (b *Bot) matrixFiltered(ctx context.Context, filter string) (string, *InlineKeyboardMarkup, error) {
	if b.deps.Store == nil {
		return "", nil, fmt.Errorf("panel store is unavailable")
	}
	cells, baseCells, inbounds, probeScores, err := b.loadTelemetryContext(time.Hour)
	if err != nil {
		return "", nil, err
	}
	secByKey := map[string]string{}
	for _, ib := range inbounds {
		secByKey[fmt.Sprintf("%s|%d", ib.NodeID, ib.ID)] = ib.Security
	}
	hasKnown := false
	for _, cell := range cells {
		if (cell.Attempts > 0 || cell.DataPkts > 0 || cell.UpDataPkts > 0 || cell.ActiveFlows > 0) && !isCellUnknownISP(cell) {
			hasKnown = true
			break
		}
	}
	ispTrends := analyzer.ComputeISPTrends(cells, baseCells)
	type matrixRow struct {
		ispLabel                                              string
		cell                                                  storage.Cell
		sec                                                   string
		success, early, retrans, upRetrans, throttle, upThrot float64
		score                                                 float64
		probeScore                                            int
	}
	rows := make([]matrixRow, 0, len(cells))
	for _, cell := range cells {
		if cell.Attempts == 0 && cell.DataPkts == 0 && cell.UpDataPkts == 0 && cell.ActiveFlows == 0 {
			continue
		}
		if hasKnown && isCellUnknownISP(cell) {
			continue
		}
		if !matchesISPFilter(cell, filter) {
			continue
		}
		ibKey := fmt.Sprintf("%s|%d", cell.NodeID, cell.InboundID)
		sec := cell.Security
		if sec == "" {
			sec = secByKey[ibKey]
		}
		success, early := percentage(cell.OK, cell.Attempts), percentage(cell.EarlyDrops, cell.Attempts)
		retrans, upRetrans := percentage(cell.RetransPkts, cell.DataPkts), percentage(cell.UpRetransPkts, cell.UpDataPkts)
		throttle, upThrot := percentage(cell.ThrottledFlows, cell.ActiveFlows), percentage(cell.UpThrottledFlows, cell.ActiveFlows)
		ps := probeScores[ibKey]
		score := analyzer.ScoreRoute(analyzer.QualityInput{
			SuccessPct: success, EarlyDropPct: early,
			RetransPct: retrans, UpRetransPct: upRetrans,
			ThrottlePct: throttle, UpThrottlePct: upThrot,
			P50RTT: cell.P50, P95RTT: cell.P95, ProbeScore: ps,
		})
		rows = append(rows, matrixRow{
			ispLabel: cleanCellISPLabel(cell), cell: cell, sec: sec,
			success: success, early: early, retrans: retrans, upRetrans: upRetrans,
			throttle: throttle, upThrot: upThrot, score: score, probeScore: ps,
		})
	}
	sort.Slice(rows, func(i, j int) bool {
		if rows[i].ispLabel != rows[j].ispLabel {
			return rows[i].ispLabel < rows[j].ispLabel
		}
		if rows[i].score != rows[j].score {
			return rows[i].score > rows[j].score
		}
		if rows[i].cell.NodeID != rows[j].cell.NodeID {
			return rows[i].cell.NodeID < rows[j].cell.NodeID
		}
		return rows[i].cell.InboundID < rows[j].cell.InboundID
	})
	var out strings.Builder
	out.WriteString(localized(b.cfg.Language, "<b>📊 ماتریس سلامت — ۱ ساعت اخیر</b>\n", "<b>📊 Health matrix — last hour</b>\n"))
	if verdict := b.executiveVerdict(cells, baseCells, inbounds, probeScores); verdict != "" {
		out.WriteString(verdict + "\n")
	}
	out.WriteString("<code>Success% | RTT p50 | Retrans% | Throttle% | Goodput | Score</code>")
	if len(rows) == 0 {
		out.WriteString("\n\n")
		out.WriteString(localized(b.cfg.Language, "داده‌ای برای این فیلتر یافت نشد.", "No telemetry found for this filter yet."))
	}
	lastRoute := ""
	for _, r := range rows {
		if r.ispLabel != lastRoute {
			trend := analyzer.FormatTrendBadge(ispTrends[r.ispLabel], b.cfg.Language)
			if trend != "" {
				fmt.Fprintf(&out, "\n\n<b>%s</b>  %s", html.EscapeString(r.ispLabel), trend)
			} else {
				fmt.Fprintf(&out, "\n\n<b>%s</b>", html.EscapeString(r.ispLabel))
			}
			lastRoute = r.ispLabel
		}
		badge := statusBadge(b.cfg.Language, r.success, r.early, r.retrans, r.upRetrans, r.throttle, r.upThrot, r.cell.P50, r.cell.P95, r.probeScore)
		stack := stackLabel(r.cell.Protocol, r.cell.Transport, r.sec)
		goodputStr := formatGoodput(r.cell.ActiveFlows, r.cell.GoodputKBps)
		if r.cell.UpGoodputKBps > 0 {
			if r.cell.GoodputKBps > 0 {
				goodputStr = fmt.Sprintf("⬇️%s / ⬆️%s", formatGoodput(r.cell.ActiveFlows, r.cell.GoodputKBps), formatGoodput(r.cell.ActiveFlows, r.cell.UpGoodputKBps))
			} else {
				goodputStr = fmt.Sprintf("- / ⬆️%s", formatGoodput(r.cell.ActiveFlows, r.cell.UpGoodputKBps))
			}
		}
		retransStr := fmt.Sprintf("%.1f%%", r.retrans)
		if r.upRetrans > 0 {
			retransStr = fmt.Sprintf("%.1f%%/⬆️%.1f%%", r.retrans, r.upRetrans)
		}
		fmt.Fprintf(&out, "\n• %s <b>%s</b> (%s)\n  %.0f%% | %s | %s | %.0f%% | %s | %.1f",
			badge, html.EscapeString(b.routeDisplay(r.cell.NodeID, r.cell.InboundID)), html.EscapeString(stack),
			r.success, formatRTT(r.cell.P50), retransStr, r.throttle, goodputStr, r.score)
	}
	return out.String(), ispFilterKeyboard(b.cfg.Language, "matrix", filter), nil
}

func percentage(value, total int) float64 {
	if total <= 0 {
		return 0
	}
	return float64(value) / float64(total) * 100
}

type speedRow struct {
	ispLabel                                     string
	nodeID                                       string
	inboundID                                    int
	protocol, transport, security                string
	activeFlows                                  int
	success, p50, p95, early, retrans, upRetrans float64
	throttle, upThrottle                         float64
	goodputKBps, upGoodputKBps                   float64
	score                                        float64
	probeScore                                   int
}

type protocolSummary struct {
	name                                      string
	attempts, ok, earlyDrops                  int
	dataPkts, retransPkts                     int
	upDataPkts, upRetransPkts                 int
	activeFlows, throttledFlows, upThrotFlows int
	weightedP50, weightedP95, weightedTotal   float64
	goodputs, upGoodputs                      []float64
	maxProbeScore                             int
	isps                                      map[string]bool
}

func (b *Bot) speed(ctx context.Context) (string, *InlineKeyboardMarkup, error) {
	return b.speedFiltered(ctx, "all")
}

func (b *Bot) speedFiltered(ctx context.Context, filter string) (string, *InlineKeyboardMarkup, error) {
	if b.deps.Store == nil {
		return "", nil, fmt.Errorf("panel store is unavailable")
	}
	cells, baseCells, inbounds, probeScores, err := b.loadTelemetryContext(time.Hour)
	if err != nil {
		return "", nil, err
	}
	direct := map[string]bool{}
	secByKey := map[string]string{}
	for _, inbound := range inbounds {
		k := fmt.Sprintf("%s|%d", inbound.NodeID, inbound.ID)
		secByKey[k] = inbound.Security
		if inbound.Direct {
			direct[k] = true
		}
	}
	hasKnown := false
	for _, cell := range cells {
		ibKey := fmt.Sprintf("%s|%d", cell.NodeID, cell.InboundID)
		if direct[ibKey] && (cell.Attempts > 0 || cell.DataPkts > 0 || cell.UpDataPkts > 0 || cell.ActiveFlows > 0) && !isCellUnknownISP(cell) {
			hasKnown = true
			break
		}
	}
	best := map[string]speedRow{}
	aggregates := map[string]*protocolSummary{}
	for _, cell := range cells {
		ibKey := fmt.Sprintf("%s|%d", cell.NodeID, cell.InboundID)
		if !direct[ibKey] || (cell.Attempts == 0 && cell.DataPkts == 0 && cell.UpDataPkts == 0 && cell.ActiveFlows == 0) {
			continue
		}
		if hasKnown && isCellUnknownISP(cell) {
			continue
		}
		if !matchesISPFilter(cell, filter) {
			continue
		}
		sec := cell.Security
		if sec == "" {
			sec = secByKey[ibKey]
		}
		success, early := percentage(cell.OK, cell.Attempts), percentage(cell.EarlyDrops, cell.Attempts)
		retrans, upRetrans := percentage(cell.RetransPkts, cell.DataPkts), percentage(cell.UpRetransPkts, cell.UpDataPkts)
		throttle, upThrottle := percentage(cell.ThrottledFlows, cell.ActiveFlows), percentage(cell.UpThrottledFlows, cell.ActiveFlows)
		ps := probeScores[ibKey]
		score := analyzer.ScoreRoute(analyzer.QualityInput{
			SuccessPct: success, EarlyDropPct: early,
			RetransPct: retrans, UpRetransPct: upRetrans,
			ThrottlePct: throttle, UpThrottlePct: upThrottle,
			P50RTT: cell.P50, P95RTT: cell.P95, ProbeScore: ps,
		})
		ispLabel := cleanCellISPLabel(cell)
		row := speedRow{
			ispLabel: ispLabel, nodeID: cell.NodeID, inboundID: cell.InboundID,
			protocol: cell.Protocol, transport: cell.Transport, security: sec,
			activeFlows: cell.ActiveFlows, success: success, p50: cell.P50, p95: cell.P95, early: early,
			retrans: retrans, upRetrans: upRetrans, throttle: throttle, upThrottle: upThrottle,
			goodputKBps: cell.GoodputKBps, upGoodputKBps: cell.UpGoodputKBps,
			score: score, probeScore: ps,
		}
		if current, ok := best[ispLabel]; !ok || row.score > current.score {
			best[ispLabel] = row
		}
		stack := stackLabel(cell.Protocol, cell.Transport, sec)
		aggregate := aggregates[stack]
		if aggregate == nil {
			aggregate = &protocolSummary{name: stack, isps: map[string]bool{}}
			aggregates[stack] = aggregate
		}
		aggregate.attempts += cell.Attempts
		aggregate.ok += cell.OK
		aggregate.earlyDrops += cell.EarlyDrops
		aggregate.dataPkts += cell.DataPkts
		aggregate.retransPkts += cell.RetransPkts
		aggregate.upDataPkts += cell.UpDataPkts
		aggregate.upRetransPkts += cell.UpRetransPkts
		aggregate.activeFlows += cell.ActiveFlows
		aggregate.throttledFlows += cell.ThrottledFlows
		aggregate.upThrotFlows += cell.UpThrottledFlows
		if cell.P50 > 0 {
			weight := float64(cell.Attempts)
			if weight == 0 {
				weight = 1
			}
			aggregate.weightedP50 += cell.P50 * weight
			aggregate.weightedP95 += cell.P95 * weight
			aggregate.weightedTotal += weight
		}
		if cell.GoodputKBps > 0 {
			aggregate.goodputs = append(aggregate.goodputs, cell.GoodputKBps)
		}
		if cell.UpGoodputKBps > 0 {
			aggregate.upGoodputs = append(aggregate.upGoodputs, cell.UpGoodputKBps)
		}
		if ps > aggregate.maxProbeScore {
			aggregate.maxProbeScore = ps
		}
		aggregate.isps[ispLabel] = true
	}
	rows := make([]speedRow, 0, len(best))
	for _, row := range best {
		rows = append(rows, row)
	}
	sort.Slice(rows, func(i, j int) bool {
		if rows[i].score != rows[j].score {
			return rows[i].score > rows[j].score
		}
		return rows[i].ispLabel < rows[j].ispLabel
	})
	type aggregateRow struct {
		name                                                string
		activeFlows                                         int
		success, p50, p95, early, retrans, upRetrans, throt float64
		upThrot, goodputKBps, upGoodputKBps, score          float64
		maxProbeScore                                       int
		isps                                                int
	}
	summaries := make([]aggregateRow, 0, len(aggregates))
	for _, aggregate := range aggregates {
		success, early := percentage(aggregate.ok, aggregate.attempts), percentage(aggregate.earlyDrops, aggregate.attempts)
		retrans, upRetrans := percentage(aggregate.retransPkts, aggregate.dataPkts), percentage(aggregate.upRetransPkts, aggregate.upDataPkts)
		throt, upThrot := percentage(aggregate.throttledFlows, aggregate.activeFlows), percentage(aggregate.upThrotFlows, aggregate.activeFlows)
		var p50, p95 float64
		if aggregate.weightedTotal > 0 {
			p50 = aggregate.weightedP50 / aggregate.weightedTotal
			p95 = aggregate.weightedP95 / aggregate.weightedTotal
		}
		score := analyzer.ScoreRoute(analyzer.QualityInput{
			SuccessPct: success, EarlyDropPct: early,
			RetransPct: retrans, UpRetransPct: upRetrans,
			ThrottlePct: throt, UpThrottlePct: upThrot,
			P50RTT: p50, P95RTT: p95, ProbeScore: aggregate.maxProbeScore,
		})
		summaries = append(summaries, aggregateRow{
			name: aggregate.name, activeFlows: aggregate.activeFlows,
			success: success, p50: p50, p95: p95, early: early, retrans: retrans, upRetrans: upRetrans,
			throt: throt, upThrot: upThrot,
			goodputKBps:   stats.Percentile(aggregate.goodputs, 50),
			upGoodputKBps: stats.Percentile(aggregate.upGoodputs, 50),
			score:         score, maxProbeScore: aggregate.maxProbeScore, isps: len(aggregate.isps),
		})
	}
	sort.Slice(summaries, func(i, j int) bool {
		if summaries[i].score != summaries[j].score {
			return summaries[i].score > summaries[j].score
		}
		return summaries[i].name < summaries[j].name
	})
	var out strings.Builder
	out.WriteString(localized(b.cfg.Language,
		"<b>⚡ مقایسه Direct پروتکل/ترنسپورت — ۱ ساعت اخیر</b>\n",
		"<b>⚡ Direct protocol/transport comparison — last hour</b>\n"))
	if verdict := b.executiveVerdict(cells, baseCells, inbounds, probeScores); verdict != "" {
		out.WriteString(verdict + "\n")
	}
	out.WriteString("<code>Success% | RTT p50 | Retrans% | Throttle% | Down / Up | Score</code>")
	if len(rows) == 0 {
		out.WriteString("\n\n")
		out.WriteString(localized(b.cfg.Language, "داده Direct کافی برای مقایسه وجود ندارد.", "No Direct telemetry is available for comparison."))
	}
	out.WriteString(localized(b.cfg.Language, "\n\n<b>بهترین مسیر هر ISP</b>", "\n\n<b>Best route per ISP</b>"))
	for _, row := range rows {
		badge := statusBadge(b.cfg.Language, row.success, row.early, row.retrans, row.upRetrans, row.throttle, row.upThrottle, row.p50, row.p95, row.probeScore)
		stack := stackLabel(row.protocol, row.transport, row.security)
		fmt.Fprintf(&out, "\n\n<b>%s</b>\n%s <b>%s</b> (%s)\nSuccess %.0f%% | p50 %s | Retrans %.1f%% (⬆️%.1f%%) | Throttle %.0f%% | ⬇️ %s | ⬆️ %s | Score %.1f",
			html.EscapeString(row.ispLabel), badge, html.EscapeString(b.routeDisplay(row.nodeID, row.inboundID)), html.EscapeString(stack),
			row.success, formatRTT(row.p50), row.retrans, row.upRetrans, row.throttle,
			formatGoodput(row.activeFlows, row.goodputKBps), formatGoodput(row.activeFlows, row.upGoodputKBps), row.score)
	}
	if len(summaries) > 0 {
		out.WriteString(localized(b.cfg.Language, "\n\n<b>جمع‌بندی کارایی پروتکل‌ها بین ISPها</b>\np50 میانگین وزنی مسیرهاست.", "\n\n<b>Protocol efficiency across ISPs</b>\np50 is attempt-weighted across routes."))
		for i, summary := range summaries {
			badge := statusBadge(b.cfg.Language, summary.success, summary.early, summary.retrans, summary.upRetrans, summary.throt, summary.upThrot, summary.p50, summary.p95, summary.maxProbeScore)
			fmt.Fprintf(&out, "\n%d. %s <b>%s</b> — Score %.1f\nSuccess %.0f%% | p50~%s | Retrans %.1f%% (⬆️%.1f%%) | Throttle %.0f%% | ⬇️ %s | ⬆️ %s | ISPs %d",
				i+1, badge, html.EscapeString(summary.name), summary.score, summary.success, formatRTT(summary.p50),
				summary.retrans, summary.upRetrans, summary.throt,
				formatGoodput(summary.activeFlows, summary.goodputKBps), formatGoodput(summary.activeFlows, summary.upGoodputKBps), summary.isps)
		}
	}
	return out.String(), ispFilterKeyboard(b.cfg.Language, "speed", filter), nil
}

// locations renders side-by-side node/location comparison with 24h trend deltas.
func (b *Bot) locations(ctx context.Context) (string, *InlineKeyboardMarkup, error) {
	if b.deps.Store == nil {
		return "", nil, fmt.Errorf("panel store is unavailable")
	}
	cells, baseCells, inbounds, probeScores, err := b.loadTelemetryContext(time.Hour)
	if err != nil {
		return "", nil, err
	}
	nodes, _ := b.deps.Store.Nodes()
	nodeOnline := map[string]bool{}
	nowTime := time.Now().UTC()
	for _, n := range nodes {
		hb := storage.ResolveNodeHeartbeat(n, b.localNodeID(), nowTime, storage.NodeStaleThreshold)
		nodeOnline[n.ID] = !hb.Stale && (hb.Role == storage.NodeRoleLocalPanel || hb.Role == storage.NodeRoleRemoteAgent)
	}
	direct := map[string]bool{}
	secByKey := map[string]string{}
	for _, ib := range inbounds {
		k := fmt.Sprintf("%s|%d", ib.NodeID, ib.ID)
		secByKey[k] = ib.Security
		if ib.Direct {
			direct[k] = true
		}
	}
	hasKnown := false
	for _, c := range cells {
		if (c.Attempts > 0 || c.DataPkts > 0 || c.UpDataPkts > 0 || c.ActiveFlows > 0) && !isCellUnknownISP(c) {
			hasKnown = true
			break
		}
	}
	byNode := map[string][]storage.Cell{}
	for _, c := range cells {
		if c.Attempts == 0 && c.DataPkts == 0 && c.UpDataPkts == 0 && c.ActiveFlows == 0 {
			continue
		}
		if hasKnown && isCellUnknownISP(c) {
			continue
		}
		byNode[c.NodeID] = append(byNode[c.NodeID], c)
	}
	nodeTrends := analyzer.ComputeNodeTrends(cells, baseCells)

	type locRow struct {
		nodeID      string
		label       string
		online      bool
		summary     analyzer.MetricSummary
		trend       analyzer.TrendDelta
		bestProto   string
		bestInbound int
	}
	var locs []locRow
	for nodeID, nCells := range byNode {
		sum := analyzer.SummarizeCells(nCells)
		if !sum.HasData {
			continue
		}
		var bestScore float64 = -1
		var bestProto string
		var bestIB int
		for _, c := range nCells {
			ibKey := fmt.Sprintf("%s|%d", c.NodeID, c.InboundID)
			if len(direct) > 0 && !direct[ibKey] && bestIB != 0 {
				continue
			}
			sec := c.Security
			if sec == "" {
				sec = secByKey[ibKey]
			}
			sc := analyzer.ScoreRoute(analyzer.QualityInput{
				SuccessPct: percentage(c.OK, c.Attempts), EarlyDropPct: percentage(c.EarlyDrops, c.Attempts),
				RetransPct: percentage(c.RetransPkts, c.DataPkts), UpRetransPct: percentage(c.UpRetransPkts, c.UpDataPkts),
				ThrottlePct: percentage(c.ThrottledFlows, c.ActiveFlows), UpThrottlePct: percentage(c.UpThrottledFlows, c.ActiveFlows),
				P50RTT: c.P50, P95RTT: c.P95, ProbeScore: probeScores[ibKey],
			})
			if bestIB == 0 || sc > bestScore {
				bestScore = sc
				bestProto = stackLabel(c.Protocol, c.Transport, sec)
				bestIB = c.InboundID
			}
		}
		locs = append(locs, locRow{
			nodeID: nodeID, label: b.nodeDisplay(nodeID), online: nodeOnline[nodeID],
			summary: sum, trend: nodeTrends[nodeID], bestProto: bestProto, bestInbound: bestIB,
		})
	}
	sort.Slice(locs, func(i, j int) bool {
		if locs[i].summary.Score != locs[j].summary.Score {
			return locs[i].summary.Score > locs[j].summary.Score
		}
		return locs[i].nodeID < locs[j].nodeID
	})

	var out strings.Builder
	out.WriteString(localized(b.cfg.Language, "<b>📍 مقایسه لوکیشن‌ها — ۱ ساعت اخیر در برابر ۲۴ ساعت گذشته</b>\n", "<b>📍 Location comparison — last 1h vs prior 24h</b>\n"))
	if verdict := b.executiveVerdict(cells, baseCells, inbounds, probeScores); verdict != "" {
		out.WriteString(verdict + "\n")
	}
	if len(locs) == 0 {
		out.WriteString("\n" + localized(b.cfg.Language, "هنوز داده لوکیشنی ثبت نشده است.", "No location telemetry recorded yet."))
	}
	for _, loc := range locs {
		stateIcon := "🟢"
		if _, known := nodeOnline[loc.nodeID]; known && !loc.online {
			stateIcon = "🔴"
		}
		trendStr := analyzer.FormatTrendBadge(loc.trend, b.cfg.Language)
		if trendStr == "" {
			trendStr = localized(b.cfg.Language, "➖ بدون سابقه ۲۴س", "➖ no 24h baseline")
		}
		fmt.Fprintf(&out, "\n\n%s <b>%s</b> — Score <b>%.1f</b> | %s\n⬇️ %s | ⬆️ %s | RTT %s\nRetrans ⬇️ %.1f%% / ⬆️ %.1f%% | Success %.0f%%",
			stateIcon, html.EscapeString(loc.label), loc.summary.Score, trendStr,
			formatGoodput(1, loc.summary.DownKBps), formatGoodput(1, loc.summary.UpKBps),
			formatRTT(loc.summary.P50RTT), loc.summary.DownRetransPct, loc.summary.UpRetransPct, loc.summary.SuccessPct)
		if loc.bestProto != "" {
			fmt.Fprintf(&out, "\n%s: #%d (%s)",
				localized(b.cfg.Language, "بهترین پروتکل", "Best stack"),
				loc.bestInbound, html.EscapeString(loc.bestProto))
		}
	}
	return out.String(), navigationKeyboard(b.cfg.Language, "locations"), nil
}

// updown renders per-ISP symmetric Download & Upload telemetry.
func (b *Bot) updown(ctx context.Context) (string, *InlineKeyboardMarkup, error) {
	if b.deps.Store == nil {
		return "", nil, fmt.Errorf("panel store is unavailable")
	}
	cells, baseCells, inbounds, probeScores, err := b.loadTelemetryContext(time.Hour)
	if err != nil {
		return "", nil, err
	}
	secByKey := map[string]string{}
	for _, ib := range inbounds {
		secByKey[fmt.Sprintf("%s|%d", ib.NodeID, ib.ID)] = ib.Security
	}
	hasKnown := false
	for _, c := range cells {
		if (c.Attempts > 0 || c.DataPkts > 0 || c.UpDataPkts > 0 || c.ActiveFlows > 0) && !isCellUnknownISP(c) {
			hasKnown = true
			break
		}
	}
	ispTrends := analyzer.ComputeISPTrends(cells, baseCells)
	type row struct {
		ispLabel                                              string
		cell                                                  storage.Cell
		sec                                                   string
		success, early, retrans, upRetrans, throttle, upThrot float64
		score                                                 float64
		probeScore                                            int
	}
	var rows []row
	for _, c := range cells {
		if c.Attempts == 0 && c.DataPkts == 0 && c.UpDataPkts == 0 && c.ActiveFlows == 0 {
			continue
		}
		if hasKnown && isCellUnknownISP(c) {
			continue
		}
		ibKey := fmt.Sprintf("%s|%d", c.NodeID, c.InboundID)
		sec := c.Security
		if sec == "" {
			sec = secByKey[ibKey]
		}
		s := percentage(c.OK, c.Attempts)
		e := percentage(c.EarlyDrops, c.Attempts)
		r := percentage(c.RetransPkts, c.DataPkts)
		ur := percentage(c.UpRetransPkts, c.UpDataPkts)
		th := percentage(c.ThrottledFlows, c.ActiveFlows)
		uth := percentage(c.UpThrottledFlows, c.ActiveFlows)
		ps := probeScores[ibKey]
		sc := analyzer.ScoreRoute(analyzer.QualityInput{
			SuccessPct: s, EarlyDropPct: e,
			RetransPct: r, UpRetransPct: ur,
			ThrottlePct: th, UpThrottlePct: uth,
			P50RTT: c.P50, P95RTT: c.P95, ProbeScore: ps,
		})
		rows = append(rows, row{
			ispLabel: cleanCellISPLabel(c), cell: c, sec: sec,
			success: s, early: e, retrans: r, upRetrans: ur, throttle: th, upThrot: uth,
			score: sc, probeScore: ps,
		})
	}
	sort.Slice(rows, func(i, j int) bool {
		if rows[i].ispLabel != rows[j].ispLabel {
			return rows[i].ispLabel < rows[j].ispLabel
		}
		if rows[i].score != rows[j].score {
			return rows[i].score > rows[j].score
		}
		return rows[i].cell.NodeID < rows[j].cell.NodeID
	})

	var out strings.Builder
	out.WriteString(localized(b.cfg.Language, "<b>⬆️⬇️ وضعیت آپلود و دانلود به تفکیک ISP</b>\n", "<b>⬆️⬇️ Symmetric Upload & Download by ISP</b>\n"))
	if verdict := b.executiveVerdict(cells, baseCells, inbounds, probeScores); verdict != "" {
		out.WriteString(verdict + "\n")
	}
	out.WriteString("<code>⬇️ Down KB/s | ⬆️ Up KB/s | Retrans ⬇️/⬆️ | Status</code>")
	if len(rows) == 0 {
		out.WriteString("\n\n" + localized(b.cfg.Language, "هنوز داده آپلود/دانلود ثبت نشده است.", "No Download/Upload telemetry recorded yet."))
	}
	lastISP := ""
	for _, r := range rows {
		if r.ispLabel != lastISP {
			trend := analyzer.FormatTrendBadge(ispTrends[r.ispLabel], b.cfg.Language)
			if trend != "" {
				fmt.Fprintf(&out, "\n\n<b>%s</b>  %s", html.EscapeString(r.ispLabel), trend)
			} else {
				fmt.Fprintf(&out, "\n\n<b>%s</b>", html.EscapeString(r.ispLabel))
			}
			lastISP = r.ispLabel
		}
		badge := statusBadge(b.cfg.Language, r.success, r.early, r.retrans, r.upRetrans, r.throttle, r.upThrot, r.cell.P50, r.cell.P95, r.probeScore)
		stack := stackLabel(r.cell.Protocol, r.cell.Transport, r.sec)
		fmt.Fprintf(&out, "\n• <b>%s</b> (%s) — RTT %s\n  ⬇️ %s | ⬆️ %s | Retrans %.1f%%/%.1f%% | %s",
			html.EscapeString(b.routeDisplay(r.cell.NodeID, r.cell.InboundID)),
			html.EscapeString(stack), formatRTT(r.cell.P50),
			formatGoodput(r.cell.ActiveFlows, r.cell.GoodputKBps),
			formatGoodput(r.cell.ActiveFlows, r.cell.UpGoodputKBps),
			r.retrans, r.upRetrans, badge)
	}
	return out.String(), navigationKeyboard(b.cfg.Language, "updown"), nil
}

// kernelView renders `clivpn tune check` summary directly in Telegram.
func (b *Bot) kernelView(ctx context.Context) (string, *InlineKeyboardMarkup, error) {
	checkFn := b.deps.KernelCheck
	if checkFn == nil {
		checkFn = tuner.Check
	}
	rep := checkFn()
	var out strings.Builder
	out.WriteString(localized(b.cfg.Language, "<b>⚙️ وضعیت بهینه‌سازی کرنل (BBR &amp; Upload)</b>\n", "<b>⚙️ Kernel Tuning Status (BBR &amp; Upload)</b>\n"))
	if !rep.Supported {
		out.WriteString("\n" + html.EscapeString(localized(b.cfg.Language, "این قابلیت فقط روی سرورهای لینوکس فعال است.", rep.Err)))
		return out.String(), navigationKeyboard(b.cfg.Language, "kernel"), nil
	}
	bbrBadge := "✅"
	if !rep.BBRAvailable {
		bbrBadge = "⚠️"
	}
	fmt.Fprintf(&out, "\n%s BBR: <b>%v</b> | Drop-in: <b>%v</b> | Backup: <b>%v</b>\n",
		bbrBadge, rep.BBRAvailable, rep.ConfigExists, rep.BackupExists)
	for _, p := range rep.Params {
		icon := "⚠️"
		if p.OK {
			icon = "✅"
		}
		fmt.Fprintf(&out, "\n%s <code>%s</code>\n   cur: <code>%s</code> | target: <code>%s</code>",
			icon, html.EscapeString(p.Key), html.EscapeString(p.Current), html.EscapeString(p.Recommended))
	}
	if rep.AllOK() {
		out.WriteString(localized(b.cfg.Language,
			"\n\n✅ همه تنظیمات کرنل برای سرعت دانلود و آپلود Direct بهینه هستند.",
			"\n\n✅ All kernel parameters are optimal for high-BDP Direct Upload & Download."))
	} else {
		fmt.Fprintf(&out, localized(b.cfg.Language,
			"\n\n⚠️ %d مورد بهینه نیست. روی سرور اجرا کنید:\n<code>clivpn tune apply --yes</code>",
			"\n\n⚠️ %d suboptimal parameter(s). Run on the host:\n<code>clivpn tune apply --yes</code>"),
			rep.SuboptimalCount())
	}
	return out.String(), navigationKeyboard(b.cfg.Language, "kernel"), nil
}

func (b *Bot) probes(ctx context.Context) (string, *InlineKeyboardMarkup, error) {
	if b.deps.Store == nil {
		return "", nil, fmt.Errorf("panel store is unavailable")
	}
	summaries, err := b.deps.Store.ProbeSummaries(time.Now().Add(-6 * time.Hour))
	if err != nil {
		return "", nil, err
	}
	inbounds, err := b.deps.Store.Inbounds()
	if err != nil {
		return "", nil, err
	}
	labels := map[string]string{}
	for _, inbound := range inbounds {
		labels[fmt.Sprintf("%s|%d", inbound.NodeID, inbound.ID)] = stackLabel(inbound.Protocol, inbound.Transport, inbound.Security)
	}
	sort.Slice(summaries, func(i, j int) bool { return summaries[i].Score > summaries[j].Score })
	var out strings.Builder
	out.WriteString(localized(b.cfg.Language, "<b>🛡️ وضعیت Probing — ۶ ساعت اخیر</b>", "<b>🛡️ Probing status — rolling 6h</b>"))
	if len(summaries) == 0 {
		out.WriteString("\n\n")
		out.WriteString(localized(b.cfg.Language, "فعالیت probing مشاهده نشده است.", "No probing activity detected."))
	}
	for _, summary := range summaries {
		status := localized(b.cfg.Language, "پایش", "watch")
		if summary.Score >= 40 {
			status = localized(b.cfg.Language, "هشدار: چرخش Port/SNI/REALITY", "WARN: rotate Port/SNI/REALITY")
		} else if summary.Score == 0 {
			status = "OK"
		}
		protocol := labels[fmt.Sprintf("%s|%d", summary.NodeID, summary.InboundID)]
		if protocol == "" {
			protocol = "?+?"
		}
		fmt.Fprintf(&out, "\n\n<b>%s</b> — %s\nScore %d/100 | Replays %d | Bursts %d\n%s",
			html.EscapeString(b.routeDisplay(summary.NodeID, summary.InboundID)), html.EscapeString(protocol),
			summary.Score, summary.Replays, summary.Bursts, html.EscapeString(status))
	}
	return out.String(), navigationKeyboard(b.cfg.Language, "probes"), nil
}

func (b *Bot) nodes(ctx context.Context) (string, *InlineKeyboardMarkup, error) {
	if b.deps.Store == nil {
		return "", nil, fmt.Errorf("panel store is unavailable")
	}
	nodes, err := b.deps.Store.Nodes()
	if err != nil {
		return "", nil, err
	}
	var out strings.Builder
	out.WriteString(localized(b.cfg.Language, "<b>🖥️ وضعیت نودها</b>", "<b>🖥️ Node status</b>"))
	if len(nodes) == 0 {
		out.WriteString("\n\n")
		out.WriteString(localized(b.cfg.Language, "نودی ثبت نشده است؛ ابتدا 3x-ui را سینک کنید.", "No nodes registered. Sync 3x-ui first."))
	}
	now := time.Now().UTC()
	for _, node := range nodes {
		hb := storage.ResolveNodeHeartbeat(node, b.localNodeID(), now, storage.NodeStaleThreshold)
		online := !hb.Stale && (hb.Role == storage.NodeRoleLocalPanel || hb.Role == storage.NodeRoleRemoteAgent)
		status := localized(b.cfg.Language, "آفلاین", "offline")
		if online {
			status = localized(b.cfg.Language, "آنلاین", "online")
		}
		heartbeat := localized(b.cfg.Language, "هرگز", "never")
		if hb.AgeSeconds >= 0 {
			heartbeat = fmt.Sprintf("%s %ds", hb.HeartbeatSource, hb.AgeSeconds)
		}
		fmt.Fprintf(&out, "\n\n<b>%s</b> — %s (role=%s)\nHeartbeat: %s | Ports: %d | %.1f pkt/s | %s: %d\n%s",
			html.EscapeString(b.nodeDisplay(node.ID)), status, html.EscapeString(hb.Role), heartbeat,
			node.PortsObserved, node.PPS,
			localized(b.cfg.Language, "اسکنر فیلترشده", "Scanner filtered"), node.ScannerPacketsFiltered,
			html.EscapeString(node.CollectorStatus))
	}
	return out.String(), navigationKeyboard(b.cfg.Language, "nodes"), nil
}

func (b *Bot) alerts(ctx context.Context) (string, *InlineKeyboardMarkup, error) {
	if b.deps.Store == nil {
		return "", nil, fmt.Errorf("panel store is unavailable")
	}
	records, err := b.deps.Store.Alerts(20)
	if err != nil {
		return "", nil, err
	}
	var out strings.Builder
	out.WriteString(localized(b.cfg.Language, "<b>🔔 آخرین هشدارها</b>", "<b>🔔 Recent alerts</b>"))
	if len(records) == 0 {
		out.WriteString("\n\n")
		out.WriteString(localized(b.cfg.Language, "هشداری ثبت نشده است.", "No alerts recorded."))
	}
	for _, record := range records {
		firstLine, _, _ := strings.Cut(record.Message, "\n")
		isp := geoip.NormalizeISP(record.ASN, "", "")
		if isp == "unknown" && record.ASN != 0 {
			isp = fmt.Sprintf("AS%d", record.ASN)
		}
		loc := geoip.FormatISPLabel(isp, record.Province)
		fmt.Fprintf(&out, "\n\n<b>%s</b> — %s\n%s | %s\n%s",
			html.EscapeString(record.Kind), record.Time.Format("2006-01-02 15:04:05"),
			html.EscapeString(b.routeDisplay(record.NodeID, record.InboundID)), html.EscapeString(loc), html.EscapeString(firstLine))
	}
	return out.String(), navigationKeyboard(b.cfg.Language, "alerts"), nil
}

func (b *Bot) doctorView(ctx context.Context) (string, *InlineKeyboardMarkup, error) {
	if b.deps.Doctor == nil {
		return "", nil, fmt.Errorf("system doctor is unavailable")
	}
	doctorCtx, cancel := context.WithTimeout(ctx, 60*time.Second)
	checks := b.deps.Doctor(doctorCtx)
	cancel()
	var out strings.Builder
	out.WriteString(localized(b.cfg.Language, "<b>🩺 چک سلامت سیستم</b>", "<b>🩺 System health check</b>"))
	passed, warned, failed := 0, 0, 0
	for _, check := range checks {
		icon := "✅"
		switch check.Status {
		case doctor.Pass:
			passed++
		case doctor.Warn:
			warned++
			icon = "⚠️"
		case doctor.Fail:
			failed++
			icon = "❌"
		}
		fmt.Fprintf(&out, "\n%s <b>%s</b>: %s", icon, html.EscapeString(check.Name), html.EscapeString(check.Detail))
	}
	fmt.Fprintf(&out, "\n\nPASS %d | WARN %d | FAIL %d", passed, warned, failed)
	return out.String(), navigationKeyboard(b.cfg.Language, "doctor"), nil
}

func (b *Bot) aiStatusView() string {
	return localized(b.cfg.Language, "🤖 در حال تحلیل داده‌های ناشناس…", "🤖 Analyzing anonymized aggregates…")
}

func (b *Bot) syncStatusView() string {
	return localized(b.cfg.Language, "🔄 در حال سینک با 3x-ui…", "🔄 Syncing with 3x-ui…")
}

func (b *Bot) syncResultView(result string) string {
	return localized(b.cfg.Language, "<b>✅ سینک 3x-ui کامل شد</b>\n", "<b>✅ 3x-ui sync complete</b>\n") + html.EscapeString(result)
}

func remediationPlansView(language string, plans []remediate.Plan, tokens []string) (string, *InlineKeyboardMarkup, error) {
	var out strings.Builder
	out.WriteString(localized(language, "<b>🔧 پلن ضد-DPI — Dry-run</b>\nهیچ تغییری پیش از تایید اعمال نمی‌شود.", "<b>🔧 Anti-DPI plan — Dry-run</b>\nNo change is applied before confirmation."))
	keyboard := &InlineKeyboardMarkup{}
	if len(plans) == 0 {
		out.WriteString("\n\n")
		out.WriteString(localized(language, "در حال حاضر اقدام پیشنهادی وجود ندارد.", "No remediation actions are currently recommended."))
	}
	for i, plan := range plans {
		fmt.Fprintf(&out, "\n\n<b>#%d %s</b>\n%s/%d\n%s", plan.Index, html.EscapeString(plan.Action), html.EscapeString(plan.NodeID), plan.InboundID, html.EscapeString(plan.Reason))
		keyboard.InlineKeyboard = append(keyboard.InlineKeyboard, []InlineKeyboardButton{
			button(localized(language, fmt.Sprintf("👁️ پیش‌نمایش Diff #%d", plan.Index), fmt.Sprintf("👁️ Preview Diff #%d", plan.Index)), "diff:"+tokens[i]),
			button(localized(language, fmt.Sprintf("✅ تایید و اعمال #%d", plan.Index), fmt.Sprintf("✅ Confirm & Apply #%d", plan.Index)), "apply:"+tokens[i]),
		})
	}
	keyboard.InlineKeyboard = append(keyboard.InlineKeyboard,
		[]InlineKeyboardButton{button(localized(language, "📜 تاریخچه و Rollback", "📜 History & Rollback"), "history")},
		[]InlineKeyboardButton{
			button(localized(language, "⏸ توقف تغییرات خودکار", "⏸ Pause mutations"), "pause"),
			button(localized(language, "▶️ ادامه تغییرات خودکار", "▶️ Resume mutations"), "resume"),
		},
		[]InlineKeyboardButton{
			button(localized(language, "📋 وضعیت سیستم", "📋 System status"), "safety"),
			button(localized(language, "🔄 بازگردانی عملیات", "🔄 Reconcile operations"), "reconcile"),
		},
		[]InlineKeyboardButton{button(localized(language, "🏠 منوی اصلی", "🏠 Main menu"), "menu")},
	)
	return out.String(), keyboard, nil
}

func remediationDiffView(language string, plan remediate.Plan, token string, before, after map[string]any) (string, *InlineKeyboardMarkup) {
	return remediationDiffWithPreflightView(language, plan, token, before, after, nil)
}

func remediationDiffWithPreflightView(language string, plan remediate.Plan, token string, before, after map[string]any, pf *remediate.PreflightReport) (string, *InlineKeyboardMarkup) {
	var out strings.Builder
	fmt.Fprintf(&out, "%s\n\n<b>#%d %s</b> — %s/%d\n%s\n\n<b>Diff</b>\n%s",
		localized(language, "<b>👁️ پیش‌نمایش تغییر</b>", "<b>👁️ Change preview</b>"),
		plan.Index, html.EscapeString(plan.Action), html.EscapeString(plan.NodeID), plan.InboundID,
		html.EscapeString(plan.Reason), html.EscapeString(remediate.Diff(before, after)))
	if pf != nil {
		pp := pf.PortPlan
		fmt.Fprintf(&out, "\n\n<b>%s</b>\nstage=<code>%s</code> | allowed=<b>%v</b>",
			localized(language, "🛡️ گزارش پیش‌پردازش و وابستگی‌ها", "🛡️ Preflight &amp; dependency impact"),
			html.EscapeString(pf.LifecycleStage), pf.Allowed)
		if pp.CurrentListenerPort > 0 || pp.TargetListenerPort > 0 {
			fmt.Fprintf(&out, "\nlistener_port=%d→%d | advertised_port=%d→%d",
				pp.CurrentListenerPort, pp.TargetListenerPort,
				pp.CurrentAdvertisedPort, pp.TargetAdvertisedPort)
		}
		fmt.Fprintf(&out, "\nclients=%d (active=%d) | sub_sync=%v",
			pf.Impact.Disruption.TotalClients, pf.Impact.Disruption.ActiveClients, pp.SubscriptionSyncNeeded)
		if len(pp.DNSRecords) > 0 {
			var dnsNames []string
			for _, d := range pp.DNSRecords {
				dnsNames = append(dnsNames, fmt.Sprintf("%s[%s]", d.FQDN, d.RecordType))
			}
			fmt.Fprintf(&out, "\ndns=%s (%s)",
				html.EscapeString(strings.Join(dnsNames, ", ")),
				localized(language, "رکورد DNS پورت ندارد", "DNS A/AAAA/CNAME carries no port"))
		}
		if pf.Impact.Disruption.WillDisruptActiveUsers {
			fmt.Fprintf(&out, "\n⚠️ %s",
				localized(language, "تغییر باعث اختلال کاربران فعال می‌شود و نیازمند تایید صریح اپراتور است.",
					"Change disrupts active users and requires explicit operator approval."))
		}
		if !pf.Allowed && pf.RejectionReason != "" {
			fmt.Fprintf(&out, "\n⛔ <b>%s:</b> %s",
				html.EscapeString(pf.RejectionCode), html.EscapeString(pf.RejectionReason))
		}
	}
	fmt.Fprintf(&out, "\n\n%s",
		localized(language, "Snapshot کامل بلافاصله پیش از اعمال ذخیره می‌شود.", "A full snapshot is saved immediately before apply."))
	keyboard := &InlineKeyboardMarkup{InlineKeyboard: [][]InlineKeyboardButton{
		{button(localized(language, fmt.Sprintf("✅ تایید و اعمال #%d", plan.Index), fmt.Sprintf("✅ Confirm & Apply #%d", plan.Index)), "apply:"+token)},
		{button(localized(language, "🔙 بازگشت به پلن", "🔙 Back to plan"), "plan")},
	}}
	return out.String(), keyboard
}

func remediationAppliedView(language string, plan remediate.Plan, logID int64, operationID string) (string, *InlineKeyboardMarkup) {
	return remediationAppliedOperationView(language, plan, &storage.Operation{
		ID:          logID,
		OperationID: operationID,
		State:       remediate.StateApplied,
	})
}

func remediationAppliedOperationView(language string, plan remediate.Plan, op *storage.Operation) (string, *InlineKeyboardMarkup) {
	stage := remediate.LifecycleStageOf(*op)
	disclaimer := localized(language,
		"تایید فقط خواندن مجدد پیکربندی را نشان می‌دهد؛ سلامت سرویس یا کیفیت واقعی VPN را اثبات نمی‌کند.",
		"Verification covers configuration read-back only; it does not prove service health or real VPN quality.")
	healthLine := ""
	if op.ServiceHealthStatus == "healthy" && !op.ServiceHealthVerifiedAt.IsZero() {
		disclaimer = localized(language,
			"تایید شامل خواندن مجدد پیکربندی و بررسی مستقل سلامت اتصال سرویس پس از تغییر است.",
			"Verified via configuration read-back and independent post-change service health check.")
		healthLine = fmt.Sprintf("\nhealth=<b>healthy</b> (%s)", op.ServiceHealthVerifiedAt.UTC().Format("15:04:05Z"))
	}
	text := fmt.Sprintf("%s\n%s/%d — %s\nremediation_log id=%d\noperation=%s\nstatus=<b>applied</b> | stage=<code>%s</code>%s\n\n%s",
		localized(language, "<b>✅ اقدام با موفقیت اعمال شد</b>", "<b>✅ Remediation applied successfully</b>"),
		html.EscapeString(plan.NodeID), plan.InboundID, html.EscapeString(plan.Action), op.ID,
		html.EscapeString(op.OperationID), html.EscapeString(stage), healthLine, disclaimer)
	keyboard := &InlineKeyboardMarkup{InlineKeyboard: [][]InlineKeyboardButton{
		{button(localized(language, fmt.Sprintf("↩️ بازگشت فوری (Rollback #%d)", op.ID), fmt.Sprintf("↩️ Immediate Rollback #%d", op.ID)), fmt.Sprintf("rollback:%d", op.ID))},
		{button(localized(language, "📜 تاریخچه", "📜 History"), "history"), button(localized(language, "🏠 منو", "🏠 Menu"), "menu")},
	}}
	return text, keyboard
}

func remediationApplyErrorView(language string, plan remediate.Plan, logID int64, token, state string, applyErr error) (string, *InlineKeyboardMarkup) {
	text := fmt.Sprintf("%s\n%s/%d — %s\nremediation_log id=%d\nstate=<b>%s</b>\n%s\n\n%s",
		localized(language, "<b>⚠️ نتیجه اعمال قطعی نیست</b>", "<b>⚠️ Apply outcome is uncertain</b>"),
		html.EscapeString(plan.NodeID), plan.InboundID, html.EscapeString(plan.Action), logID,
		html.EscapeString(state),
		html.EscapeString(applyErr.Error()),
		localized(language,
			"Snapshot و شناسه عملیات حفظ شد. هیچ درخواست تکراری کورکورانه‌ای ارسال نمی‌شود؛ همین اقدام را دوباره تلاش کنید تا وضعیت با سرور تطبیق داده شود.",
			"The snapshot and operation ID were retained. No blind retry is sent; retry this exact action to reconcile its status against the server."))
	keyboard := &InlineKeyboardMarkup{InlineKeyboard: [][]InlineKeyboardButton{
		{button(localized(language, "🔁 تلاش مجدد اعمال", "🔁 Retry apply"), "apply:"+token)},
		{button(localized(language, "🔄 بازگردانی عملیات", "🔄 Reconcile"), "reconcile"), button(localized(language, "📜 تاریخچه", "📜 History"), "history")},
		{button(localized(language, "🏠 داشبورد", "🏠 Dashboard"), "menu")},
	}}
	return text, keyboard
}

func remediationHistoryView(language string, ops []storage.Operation) (string, *InlineKeyboardMarkup, error) {
	var out strings.Builder
	out.WriteString(localized(language, "<b>📜 تاریخچه Remediation</b>", "<b>📜 Remediation history</b>"))
	if len(ops) == 0 {
		out.WriteString("\n\n")
		out.WriteString(localized(language, "تاریخچه‌ای وجود ندارد.", "No remediation history."))
	}
	keyboard := &InlineKeyboardMarkup{}
	for _, op := range ops {
		fmt.Fprintf(&out, "\n\n<b>#%d %s</b> — %s/%d\n%s\noperation=<code>%s</code>\nstate=<b>%s</b> | stage=<code>%s</code>",
			op.ID, html.EscapeString(op.Action), html.EscapeString(op.NodeID), op.InboundID,
			op.CreatedAt.Format("2006-01-02 15:04:05"), html.EscapeString(op.OperationID),
			html.EscapeString(op.State), html.EscapeString(remediate.LifecycleStageOf(op)))
		if op.ErrorCode != "" {
			fmt.Fprintf(&out, "\nerror=<code>%s</code>", html.EscapeString(op.ErrorCode))
		}
		if op.State == remediate.StateApplied {
			keyboard.InlineKeyboard = append(keyboard.InlineKeyboard, []InlineKeyboardButton{
				button(localized(language, fmt.Sprintf("↩️ Rollback #%d", op.ID), fmt.Sprintf("↩️ Rollback #%d", op.ID)), fmt.Sprintf("rollback:%d", op.ID)),
			})
		}
	}
	keyboard.InlineKeyboard = append(keyboard.InlineKeyboard,
		[]InlineKeyboardButton{button(localized(language, "🔧 پلن", "🔧 Plan"), "plan")},
		[]InlineKeyboardButton{
			button(localized(language, "⏸ توقف تغییرات خودکار", "⏸ Pause mutations"), "pause"),
			button(localized(language, "▶️ ادامه تغییرات خودکار", "▶️ Resume mutations"), "resume"),
		},
		[]InlineKeyboardButton{
			button(localized(language, "📋 وضعیت سیستم", "📋 System status"), "safety"),
			button(localized(language, "🔄 بازگردانی عملیات", "🔄 Reconcile operations"), "reconcile"),
		},
		[]InlineKeyboardButton{button(localized(language, "🏠 منوی اصلی", "🏠 Main menu"), "menu")},
	)
	return out.String(), keyboard, nil
}

// remediationSafetyView renders the read-only remediation safety status.
func remediationSafetyView(language string, st remediate.Status) (string, *InlineKeyboardMarkup) {
	var out strings.Builder
	out.WriteString(localized(language, "<b>📋 وضعیت ایمنی Remediation</b>", "<b>📋 Remediation safety status</b>"))
	paused := localized(language, "بله ⏸", "yes ⏸")
	running := localized(language, "خیر ▶️", "no ▶️")
	state := running
	if st.Pause.Paused {
		state = paused
	}
	fmt.Fprintf(&out, "\n\n%s: <b>%s</b>", localized(language, "توقف تغییرات", "Mutations paused"), state)
	if st.Pause.Paused && st.Pause.By != "" {
		fmt.Fprintf(&out, "\n%s: %s", localized(language, "توسط", "by"), html.EscapeString(st.Pause.By))
	}
	fmt.Fprintf(&out, "\nauto_apply: <b>%v</b>", st.AutoApply)
	fmt.Fprintf(&out, "\n%s: <b>%v</b>", localized(language, "بررسی سلامت پس از تغییر", "Health check armed"), st.HealthCheckArmed)
	fmt.Fprintf(&out, "\n%s: %d", localized(language, "قفل‌های فعال", "Active locks"), len(st.ActiveLocks))
	fmt.Fprintf(&out, "\n%s: %d", localized(language, "عملیات ناتمام", "Unfinished operations"), len(st.Unfinished))
	fmt.Fprintf(&out, "\n%s: %d", localized(language, "عملیات مسدودکننده", "Blocking operations"), len(st.Blocking))
	fmt.Fprintf(&out, "\n%s: <code>%s</code>", localized(language, "کلید Snapshot", "Snapshot key"), html.EscapeString(orUnknown(st.SnapshotKeyID)))
	fmt.Fprintf(&out, "\n%s: v%d", localized(language, "نسخهٔ Snapshot", "Snapshot schema"), st.SnapshotSchema)
	fmt.Fprintf(&out, "\n%s: %s", localized(language, "پروتکل‌های مجاز", "Eligible protocols"),
		html.EscapeString(strings.Join(st.SupportedProtos, ", ")))
	for _, op := range st.Blocking {
		fmt.Fprintf(&out, "\n\n⚠️ <code>%s</code> — %s/%d — <b>%s</b>",
			html.EscapeString(op.OperationID), html.EscapeString(op.NodeID), op.InboundID, html.EscapeString(op.State))
	}
	keyboard := &InlineKeyboardMarkup{InlineKeyboard: [][]InlineKeyboardButton{
		{
			button(localized(language, "⏸ توقف تغییرات خودکار", "⏸ Pause mutations"), "pause"),
			button(localized(language, "▶️ ادامه تغییرات خودکار", "▶️ Resume mutations"), "resume"),
		},
		{button(localized(language, "🔄 بازگردانی عملیات", "🔄 Reconcile operations"), "reconcile")},
		{button(localized(language, "📜 تاریخچه", "📜 History"), "history"), button(localized(language, "🏠 منو", "🏠 Menu"), "menu")},
	}}
	return out.String(), keyboard
}

func orUnknown(s string) string {
	if strings.TrimSpace(s) == "" {
		return "unavailable"
	}
	return s
}

// remediationReconcileView renders the outcome of a reconciliation pass.
func remediationReconcileView(language string, ops []storage.Operation) (string, *InlineKeyboardMarkup) {
	var out strings.Builder
	out.WriteString(localized(language, "<b>🔄 نتیجهٔ بازگردانی عملیات</b>", "<b>🔄 Reconciliation result</b>"))
	if len(ops) == 0 {
		out.WriteString("\n\n")
		out.WriteString(localized(language, "هیچ عملیات ناتمامی وجود نداشت.", "There were no unfinished operations."))
	}
	for _, op := range ops {
		fmt.Fprintf(&out, "\n\n<code>%s</code> — %s/%d\n%s → <b>%s</b>",
			html.EscapeString(op.OperationID), html.EscapeString(op.NodeID), op.InboundID,
			html.EscapeString(op.Action), html.EscapeString(op.State))
		if op.ErrorCode != "" {
			fmt.Fprintf(&out, "\nerror=<code>%s</code>", html.EscapeString(op.ErrorCode))
		}
	}
	keyboard := &InlineKeyboardMarkup{InlineKeyboard: [][]InlineKeyboardButton{
		{button(localized(language, "📋 وضعیت سیستم", "📋 System status"), "safety")},
		{button(localized(language, "📜 تاریخچه", "📜 History"), "history"), button(localized(language, "🏠 منو", "🏠 Menu"), "menu")},
	}}
	return out.String(), keyboard
}

func remediationRolledBackView(language string, id int64, state string) (string, *InlineKeyboardMarkup) {
	text := fmt.Sprintf("%s\nremediation_log id=%d\nstatus=<b>rolled_back</b>",
		localized(language, "<b>↩️ Before-snapshot با موفقیت بازیابی شد</b>", "<b>↩️ Before-snapshot restored successfully</b>"), id)
	keyboard := &InlineKeyboardMarkup{InlineKeyboard: [][]InlineKeyboardButton{{
		button(localized(language, "📜 تاریخچه", "📜 History"), "history"),
		button(localized(language, "🏠 منو", "🏠 Menu"), "menu"),
	}}}
	return text, keyboard
}
