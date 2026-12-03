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
	"clivpn/internal/doctor"
	"clivpn/internal/geoip"
	"clivpn/internal/remediate"
	"clivpn/internal/stats"
	"clivpn/internal/storage"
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

func mainKeyboard(language string) *InlineKeyboardMarkup {
	if language == "en" {
		return &InlineKeyboardMarkup{InlineKeyboard: [][]InlineKeyboardButton{
			{button("📊 Health matrix", "matrix"), button("⚡ Protocol speed", "speed")},
			{button("🛡️ Probing", "probes"), button("🖥️ Nodes", "nodes")},
			{button("🤖 AI analysis", "ai"), button("🔧 Anti-DPI (MCP)", "plan")},
			{button("🔔 Alerts", "alerts"), button("🩺 Health check", "doctor")},
			{button("🔄 Sync 3x-ui", "sync"), button("♻️ Refresh", "refresh")},
		}}
	}
	return &InlineKeyboardMarkup{InlineKeyboard: [][]InlineKeyboardButton{
		{button("📊 ماتریس سلامت", "matrix"), button("⚡ سرعت پروتکل‌ها", "speed")},
		{button("🛡️ Probing", "probes"), button("🖥️ وضعیت نودها", "nodes")},
		{button("🤖 تحلیل هوش مصنوعی", "ai"), button("🔧 ضد-DPI (MCP)", "plan")},
		{button("🔔 هشدارها", "alerts"), button("🩺 چک سلامت", "doctor")},
		{button("🔄 سینک 3x-ui", "sync"), button("♻️ بروزرسانی", "refresh")},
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
		text = strings.ToValidUTF8(text, "�")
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
	now := time.Now().Unix()
	for _, node := range nodes {
		if node.Online && now-node.LastHeartbeat.Unix() < 180 {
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
	var text string
	if b.cfg.Language == "en" {
		text = fmt.Sprintf("<b>clivpn %s — Admin Panel</b>\n\n🟢 Nodes online: <b>%d/%d</b>\n📡 Direct inbounds: <b>%d</b>\n🔧 MCP: <b>%s</b>\n🔔 Alerts (24h): <b>%d</b>",
			html.EscapeString(b.cfg.Version), online, len(nodes), direct, html.EscapeString(mcpStatus), alerts)
	} else {
		text = fmt.Sprintf("<b>clivpn %s — پنل مدیریت</b>\n\n🟢 نودهای آنلاین: <b>%d/%d</b>\n📡 اینباند Direct: <b>%d</b>\n🔧 وضعیت MCP: <b>%s</b>\n🔔 هشدارهای ۲۴ ساعت: <b>%d</b>",
			html.EscapeString(b.cfg.Version), online, len(nodes), direct, html.EscapeString(mcpStatus), alerts)
	}
	return text, mainKeyboard(b.cfg.Language), nil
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

func statusBadge(language string, success, earlyDrop, retrans, throttle, score float64) string {
	if success < 60 || earlyDrop >= 25 || score < 50 {
		return localized(language, "🔴 مختل", "🔴 Disrupted")
	}
	if retrans >= 8 || throttle >= 30 || score < 75 {
		return localized(language, "🟡 تروتل", "🟡 Throttled")
	}
	return localized(language, "🟢 عالی", "🟢 Excellent")
}

func formatGoodput(_ int, kbps float64) string {
	if kbps <= 0 {
		return "-"
	}
	return fmt.Sprintf("%.0f KB/s", kbps)
}

func cleanCellISPLabel(cell storage.Cell) string {
	return geoip.FormatISPLabel(geoip.NormalizeISP(cell.ASN, cell.ISP, ""), cell.Province)
}

func isCellUnknownISP(cell storage.Cell) bool {
	return geoip.IsUnknownISP(geoip.NormalizeISP(cell.ASN, cell.ISP, ""))
}

func (b *Bot) matrix(ctx context.Context) (string, *InlineKeyboardMarkup, error) {
	if b.deps.Store == nil {
		return "", nil, fmt.Errorf("panel store is unavailable")
	}
	cells, err := b.deps.Store.Cells(time.Now().Add(-time.Hour))
	if err != nil {
		return "", nil, err
	}
	secByKey := map[string]string{}
	if inbounds, err := b.deps.Store.Inbounds(); err == nil {
		for _, ib := range inbounds {
			secByKey[fmt.Sprintf("%s|%d", ib.NodeID, ib.ID)] = ib.Security
		}
	}
	probeScores := map[string]int{}
	if sums, err := b.deps.Store.ProbeSummaries(time.Now().Add(-6 * time.Hour)); err == nil {
		for _, ps := range sums {
			probeScores[fmt.Sprintf("%s|%d", ps.NodeID, ps.InboundID)] = ps.Score
		}
	}
	hasKnown := false
	for _, cell := range cells {
		if (cell.Attempts > 0 || cell.DataPkts > 0 || cell.ActiveFlows > 0) && !isCellUnknownISP(cell) {
			hasKnown = true
			break
		}
	}
	type matrixRow struct {
		ispLabel                                 string
		cell                                     storage.Cell
		sec                                      string
		success, early, retrans, throttle, score float64
	}
	rows := make([]matrixRow, 0, len(cells))
	for _, cell := range cells {
		if cell.Attempts == 0 && cell.DataPkts == 0 && cell.ActiveFlows == 0 {
			continue
		}
		if hasKnown && isCellUnknownISP(cell) {
			continue
		}
		ibKey := fmt.Sprintf("%s|%d", cell.NodeID, cell.InboundID)
		sec := cell.Security
		if sec == "" {
			sec = secByKey[ibKey]
		}
		success, early := percentage(cell.OK, cell.Attempts), percentage(cell.EarlyDrops, cell.Attempts)
		retrans, throttle := percentage(cell.RetransPkts, cell.DataPkts), percentage(cell.ThrottledFlows, cell.ActiveFlows)
		score := analyzer.ScoreRoute(analyzer.QualityInput{
			SuccessPct: success, EarlyDropPct: early, RetransPct: retrans, ThrottlePct: throttle,
			P50RTT: cell.P50, P95RTT: cell.P95, ProbeScore: probeScores[ibKey],
		})
		rows = append(rows, matrixRow{
			ispLabel: cleanCellISPLabel(cell), cell: cell, sec: sec,
			success: success, early: early, retrans: retrans, throttle: throttle, score: score,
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
	out.WriteString("<code>Success% | RTT p50 | Retrans% | Throttle% | Goodput | Score</code>")
	if len(rows) == 0 {
		out.WriteString("\n\n")
		out.WriteString(localized(b.cfg.Language, "هنوز داده‌ای ثبت نشده است؛ اولین flush پس از حدود ۶۰ ثانیه انجام می‌شود.", "No telemetry yet. The first flush arrives after about 60 seconds."))
	}
	lastRoute := ""
	for _, r := range rows {
		if r.ispLabel != lastRoute {
			fmt.Fprintf(&out, "\n\n<b>%s</b>", html.EscapeString(r.ispLabel))
			lastRoute = r.ispLabel
		}
		badge := statusBadge(b.cfg.Language, r.success, r.early, r.retrans, r.throttle, r.score)
		stack := stackLabel(r.cell.Protocol, r.cell.Transport, r.sec)
		fmt.Fprintf(&out, "\n• %s <b>%s/%d</b> (%s)\n  %.0f%% | %.0fms | %.1f%% | %.0f%% | %s | %.1f",
			badge, html.EscapeString(r.cell.NodeID), r.cell.InboundID, html.EscapeString(stack),
			r.success, r.cell.P50, r.retrans, r.throttle, formatGoodput(r.cell.ActiveFlows, r.cell.GoodputKBps), r.score)
	}
	return out.String(), navigationKeyboard(b.cfg.Language, "matrix"), nil
}

func percentage(value, total int) float64 {
	if total <= 0 {
		return 0
	}
	return float64(value) / float64(total) * 100
}

type speedRow struct {
	ispLabel                                 string
	nodeID                                   string
	inboundID                                int
	protocol, transport, security            string
	activeFlows                              int
	success, p50, early, retrans, throttle   float64
	goodputKBps                              float64
	score                                    float64
}

type protocolSummary struct {
	name                                       string
	attempts, ok, earlyDrops                   int
	dataPkts, retransPkts                      int
	activeFlows, throttledFlows                int
	weightedP50, weightedP95, weightedTotal    float64
	goodputs                                   []float64
	maxProbeScore                              int
	isps                                       map[string]bool
}

func (b *Bot) speed(ctx context.Context) (string, *InlineKeyboardMarkup, error) {
	if b.deps.Store == nil {
		return "", nil, fmt.Errorf("panel store is unavailable")
	}
	cells, err := b.deps.Store.Cells(time.Now().Add(-time.Hour))
	if err != nil {
		return "", nil, err
	}
	inbounds, err := b.deps.Store.Inbounds()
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
	probeScores := map[string]int{}
	if sums, err := b.deps.Store.ProbeSummaries(time.Now().Add(-6 * time.Hour)); err == nil {
		for _, ps := range sums {
			probeScores[fmt.Sprintf("%s|%d", ps.NodeID, ps.InboundID)] = ps.Score
		}
	}
	hasKnown := false
	for _, cell := range cells {
		ibKey := fmt.Sprintf("%s|%d", cell.NodeID, cell.InboundID)
		if direct[ibKey] && (cell.Attempts > 0 || cell.DataPkts > 0 || cell.ActiveFlows > 0) && !isCellUnknownISP(cell) {
			hasKnown = true
			break
		}
	}
	best := map[string]speedRow{}
	aggregates := map[string]*protocolSummary{}
	for _, cell := range cells {
		ibKey := fmt.Sprintf("%s|%d", cell.NodeID, cell.InboundID)
		if !direct[ibKey] || (cell.Attempts == 0 && cell.DataPkts == 0 && cell.ActiveFlows == 0) {
			continue
		}
		if hasKnown && isCellUnknownISP(cell) {
			continue
		}
		sec := cell.Security
		if sec == "" {
			sec = secByKey[ibKey]
		}
		success, early := percentage(cell.OK, cell.Attempts), percentage(cell.EarlyDrops, cell.Attempts)
		retrans, throttle := percentage(cell.RetransPkts, cell.DataPkts), percentage(cell.ThrottledFlows, cell.ActiveFlows)
		ps := probeScores[ibKey]
		score := analyzer.ScoreRoute(analyzer.QualityInput{
			SuccessPct: success, EarlyDropPct: early, RetransPct: retrans, ThrottlePct: throttle,
			P50RTT: cell.P50, P95RTT: cell.P95, ProbeScore: ps,
		})
		ispLabel := cleanCellISPLabel(cell)
		row := speedRow{
			ispLabel: ispLabel, nodeID: cell.NodeID, inboundID: cell.InboundID,
			protocol: cell.Protocol, transport: cell.Transport, security: sec,
			activeFlows: cell.ActiveFlows, success: success, p50: cell.P50, early: early,
			retrans: retrans, throttle: throttle, goodputKBps: cell.GoodputKBps, score: score,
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
		aggregate.activeFlows += cell.ActiveFlows
		aggregate.throttledFlows += cell.ThrottledFlows
		weight := float64(cell.Attempts)
		if weight == 0 {
			weight = 1
		}
		aggregate.weightedP50 += cell.P50 * weight
		aggregate.weightedP95 += cell.P95 * weight
		aggregate.weightedTotal += weight
		if cell.GoodputKBps > 0 {
			aggregate.goodputs = append(aggregate.goodputs, cell.GoodputKBps)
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
		name                                string
		activeFlows                         int
		success, p50, early, retrans, throt float64
		goodputKBps, score                  float64
		isps                                int
	}
	summaries := make([]aggregateRow, 0, len(aggregates))
	for _, aggregate := range aggregates {
		success, early := percentage(aggregate.ok, aggregate.attempts), percentage(aggregate.earlyDrops, aggregate.attempts)
		retrans, throt := percentage(aggregate.retransPkts, aggregate.dataPkts), percentage(aggregate.throttledFlows, aggregate.activeFlows)
		p50 := aggregate.weightedP50 / aggregate.weightedTotal
		p95 := aggregate.weightedP95 / aggregate.weightedTotal
		score := analyzer.ScoreRoute(analyzer.QualityInput{
			SuccessPct: success, EarlyDropPct: early, RetransPct: retrans, ThrottlePct: throt,
			P50RTT: p50, P95RTT: p95, ProbeScore: aggregate.maxProbeScore,
		})
		summaries = append(summaries, aggregateRow{
			name: aggregate.name, activeFlows: aggregate.activeFlows,
			success: success, p50: p50, early: early, retrans: retrans, throt: throt,
			goodputKBps: stats.Percentile(aggregate.goodputs, 50), score: score, isps: len(aggregate.isps),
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
		"<b>⚡ مقایسه Direct پروتکل/ترنسپورت — ۱ ساعت اخیر</b>\n<code>Success% | RTT p50 | Retrans% | Throttle% | Goodput | Score</code>",
		"<b>⚡ Direct protocol/transport comparison — last hour</b>\n<code>Success% | RTT p50 | Retrans% | Throttle% | Goodput | Score</code>"))
	if len(rows) == 0 {
		out.WriteString("\n\n")
		out.WriteString(localized(b.cfg.Language, "داده Direct کافی برای مقایسه وجود ندارد.", "No Direct telemetry is available for comparison."))
	}
	out.WriteString(localized(b.cfg.Language, "\n\n<b>بهترین مسیر هر ISP</b>", "\n\n<b>Best route per ISP</b>"))
	for _, row := range rows {
		badge := statusBadge(b.cfg.Language, row.success, row.early, row.retrans, row.throttle, row.score)
		stack := stackLabel(row.protocol, row.transport, row.security)
		fmt.Fprintf(&out, "\n\n<b>%s</b>\n%s <b>%s/%d</b> (%s)\nSuccess %.0f%% | p50 %.0fms | Retrans %.1f%% | Throttle %.0f%% | %s | Score %.1f",
			html.EscapeString(row.ispLabel), badge, html.EscapeString(row.nodeID), row.inboundID, html.EscapeString(stack),
			row.success, row.p50, row.retrans, row.throttle, formatGoodput(row.activeFlows, row.goodputKBps), row.score)
	}
	if len(summaries) > 0 {
		out.WriteString(localized(b.cfg.Language, "\n\n<b>جمع‌بندی کارایی پروتکل‌ها بین ISPها</b>\np50 میانگین وزنی مسیرهاست.", "\n\n<b>Protocol efficiency across ISPs</b>\np50 is attempt-weighted across routes."))
		for i, summary := range summaries {
			badge := statusBadge(b.cfg.Language, summary.success, summary.early, summary.retrans, summary.throt, summary.score)
			fmt.Fprintf(&out, "\n%d. %s <b>%s</b> — Score %.1f\nSuccess %.0f%% | p50~%.0fms | Retrans %.1f%% | Throttle %.0f%% | %s | ISPs %d",
				i+1, badge, html.EscapeString(summary.name), summary.score, summary.success, summary.p50, summary.retrans, summary.throt,
				formatGoodput(summary.activeFlows, summary.goodputKBps), summary.isps)
		}
	}
	return out.String(), navigationKeyboard(b.cfg.Language, "speed"), nil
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
		fmt.Fprintf(&out, "\n\n<b>%s/%d</b> — %s\nScore %d/100 | Replays %d | Bursts %d\n%s",
			html.EscapeString(summary.NodeID), summary.InboundID, html.EscapeString(protocol),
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
	now := time.Now().Unix()
	for _, node := range nodes {
		online := node.Online && now-node.LastHeartbeat.Unix() < 180
		status := localized(b.cfg.Language, "آفلاین", "offline")
		if online {
			status = localized(b.cfg.Language, "آنلاین", "online")
		}
		heartbeat := localized(b.cfg.Language, "هرگز", "never")
		if node.LastHeartbeat.Unix() > 0 {
			heartbeat = fmt.Sprintf("%ds", now-node.LastHeartbeat.Unix())
		}
		fmt.Fprintf(&out, "\n\n<b>%s</b> — %s\nHeartbeat: %s | Ports: %d | %.1f pkt/s | %s: %d\n%s",
			html.EscapeString(node.ID), status, heartbeat, node.PortsObserved, node.PPS,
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
		fmt.Fprintf(&out, "\n\n<b>%s</b> — %s\n%s/%d | %s\n%s",
			html.EscapeString(record.Kind), record.Time.Format("2006-01-02 15:04:05"),
			html.EscapeString(record.NodeID), record.InboundID, html.EscapeString(loc), html.EscapeString(firstLine))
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
		[]InlineKeyboardButton{button(localized(language, "🏠 منوی اصلی", "🏠 Main menu"), "menu")},
	)
	return out.String(), keyboard, nil
}

func remediationDiffView(language string, plan remediate.Plan, token string, before, after map[string]any) (string, *InlineKeyboardMarkup) {
	var out strings.Builder
	fmt.Fprintf(&out, "%s\n\n<b>#%d %s</b> — %s/%d\n%s\n\n<b>Diff</b>\n%s\n%s",
		localized(language, "<b>👁️ پیش‌نمایش تغییر</b>", "<b>👁️ Change preview</b>"),
		plan.Index, html.EscapeString(plan.Action), html.EscapeString(plan.NodeID), plan.InboundID,
		html.EscapeString(plan.Reason), html.EscapeString(remediate.Diff(before, after)),
		localized(language, "Snapshot کامل بلافاصله پیش از اعمال ذخیره می‌شود.", "A full snapshot is saved immediately before apply."))
	keyboard := &InlineKeyboardMarkup{InlineKeyboard: [][]InlineKeyboardButton{
		{button(localized(language, fmt.Sprintf("✅ تایید و اعمال #%d", plan.Index), fmt.Sprintf("✅ Confirm & Apply #%d", plan.Index)), "apply:"+token)},
		{button(localized(language, "🔙 بازگشت به پلن", "🔙 Back to plan"), "plan")},
	}}
	return out.String(), keyboard
}

func remediationAppliedView(language string, plan remediate.Plan, logID int64) (string, *InlineKeyboardMarkup) {
	text := fmt.Sprintf("%s\n%s/%d — %s\nremediation_log id=%d\nstatus=<b>applied</b>",
		localized(language, "<b>✅ اقدام با موفقیت اعمال شد</b>", "<b>✅ Remediation applied successfully</b>"),
		html.EscapeString(plan.NodeID), plan.InboundID, html.EscapeString(plan.Action), logID)
	keyboard := &InlineKeyboardMarkup{InlineKeyboard: [][]InlineKeyboardButton{
		{button(localized(language, fmt.Sprintf("↩️ بازگشت فوری (Rollback #%d)", logID), fmt.Sprintf("↩️ Immediate Rollback #%d", logID)), fmt.Sprintf("rollback:%d", logID))},
		{button(localized(language, "📜 تاریخچه", "📜 History"), "history"), button(localized(language, "🏠 منو", "🏠 Menu"), "menu")},
	}}
	return text, keyboard
}

func remediationApplyErrorView(language string, plan remediate.Plan, logID int64, token string, applyErr error) (string, *InlineKeyboardMarkup) {
	text := fmt.Sprintf("%s\n%s/%d — %s\nremediation_log id=%d\n%s\n\n%s",
		localized(language, "<b>⚠️ نتیجه اعمال قطعی نیست</b>", "<b>⚠️ Apply outcome is uncertain</b>"),
		html.EscapeString(plan.NodeID), plan.InboundID, html.EscapeString(plan.Action), logID,
		html.EscapeString(applyErr.Error()),
		localized(language,
			"Snapshot و شناسه لاگ حفظ شد. برای تطبیق وضعیت و فعال‌شدن Rollback، همین اقدام را دوباره تلاش کنید.",
			"The snapshot and log ID were retained. Retry this exact action to reconcile its status and enable rollback."))
	keyboard := &InlineKeyboardMarkup{InlineKeyboard: [][]InlineKeyboardButton{
		{button(localized(language, "🔁 تلاش مجدد اعمال", "🔁 Retry apply"), "apply:"+token)},
		{button(localized(language, "📜 تاریخچه", "📜 History"), "history")},
	}}
	return text, keyboard
}

func remediationHistoryView(language string, entries []storage.RemediationEntry) (string, *InlineKeyboardMarkup, error) {
	var out strings.Builder
	out.WriteString(localized(language, "<b>📜 تاریخچه Remediation</b>", "<b>📜 Remediation history</b>"))
	if len(entries) == 0 {
		out.WriteString("\n\n")
		out.WriteString(localized(language, "تاریخچه‌ای وجود ندارد.", "No remediation history."))
	}
	keyboard := &InlineKeyboardMarkup{}
	for _, entry := range entries {
		fmt.Fprintf(&out, "\n\n<b>#%d %s</b> — %s/%d\n%s\nstatus=<b>%s</b>",
			entry.ID, html.EscapeString(entry.Action), html.EscapeString(entry.NodeID), entry.InboundID,
			entry.CreatedAt.Format("2006-01-02 15:04:05"), html.EscapeString(entry.Status))
		if entry.Status == "applied" {
			keyboard.InlineKeyboard = append(keyboard.InlineKeyboard, []InlineKeyboardButton{
				button(localized(language, fmt.Sprintf("↩️ Rollback #%d", entry.ID), fmt.Sprintf("↩️ Rollback #%d", entry.ID)), fmt.Sprintf("rollback:%d", entry.ID)),
			})
		}
	}
	keyboard.InlineKeyboard = append(keyboard.InlineKeyboard,
		[]InlineKeyboardButton{button(localized(language, "🔧 پلن", "🔧 Plan"), "plan")},
		[]InlineKeyboardButton{button(localized(language, "🏠 منوی اصلی", "🏠 Main menu"), "menu")},
	)
	return out.String(), keyboard, nil
}

func remediationRolledBackView(language string, id int64) (string, *InlineKeyboardMarkup) {
	text := fmt.Sprintf("%s\nremediation_log id=%d\nstatus=<b>rolled_back</b>",
		localized(language, "<b>↩️ Before-snapshot با موفقیت بازیابی شد</b>", "<b>↩️ Before-snapshot restored successfully</b>"), id)
	keyboard := &InlineKeyboardMarkup{InlineKeyboard: [][]InlineKeyboardButton{{
		button(localized(language, "📜 تاریخچه", "📜 History"), "history"),
		button(localized(language, "🏠 منو", "🏠 Menu"), "menu"),
	}}}
	return text, keyboard
}
