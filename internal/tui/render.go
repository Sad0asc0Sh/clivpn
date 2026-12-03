// Package tui renders clean ANSI terminal tables (no external deps) and the
// x-ui-style numbered interactive menu.
package tui

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
	"unicode/utf8"

	"clivpn/internal/analyzer"
	"clivpn/internal/geoip"
	"clivpn/internal/storage"
)

// ansiRe matches CSI color escape sequences so display width ignores them.
var ansiRe = regexp.MustCompile(`\x1b\[[0-9;]*m`)

// displayWidth returns the terminal column width of s, ignoring ANSI escape
// codes and counting Unicode runes (not bytes) so Persian/CJK text and colored
// cells align cleanly inside box borders.
func displayWidth(s string) int {
	return utf8.RuneCountInString(ansiRe.ReplaceAllString(s, ""))
}

// padRight pads s with spaces to reach column width w (ANSI-aware).
func padRight(s string, w int) string {
	gap := w - displayWidth(s)
	if gap <= 0 {
		return s
	}
	return s + strings.Repeat(" ", gap)
}

// ANSI colors.
const (
	Reset  = "\x1b[0m"
	Bold   = "\x1b[1m"
	Green  = "\x1b[32m"
	Yellow = "\x1b[33m"
	Red    = "\x1b[31m"
	Cyan   = "\x1b[36m"
)

func successColor(pct float64) string {
	switch {
	case pct >= 85:
		return Green
	case pct >= 60:
		return Yellow
	default:
		return Red
	}
}

func statusBadge(success, earlyDrop, retrans, throttle, score float64) (string, string) {
	if success < 60 || earlyDrop >= 25 || score < 50 {
		return "🔴 مختل", Red
	}
	if retrans >= 8 || throttle >= 30 || score < 75 {
		return "🟡 تروتل", Yellow
	}
	return "🟢 عالی", Green
}

func formatGoodput(_ int, kbps float64) string {
	if kbps <= 0 {
		return "-"
	}
	return fmt.Sprintf("%.0f KB/s", kbps)
}

func pct(n, d int) float64 {
	if d == 0 {
		return 0
	}
	return float64(n) / float64(d) * 100
}

type table struct {
	headers []string
	rows    [][]string
	colors  [][]string // per-cell ANSI code, "" for none
}

func (t table) String() string {
	widths := make([]int, len(t.headers))
	for i, h := range t.headers {
		widths[i] = displayWidth(h)
	}
	for _, r := range t.rows {
		for i, c := range r {
			if i < len(widths) && displayWidth(c) > widths[i] {
				widths[i] = displayWidth(c)
			}
		}
	}
	var b strings.Builder
	sep := "+"
	for _, w := range widths {
		sep += strings.Repeat("-", w+2) + "+"
	}
	line := func(cells []string, colors []string, header bool) {
		b.WriteString("|")
		for i, c := range cells {
			pad := widths[i] - displayWidth(c)
			if pad < 0 {
				pad = 0
			}
			col := ""
			if colors != nil && i < len(colors) {
				col = colors[i]
			}
			if header {
				col = Bold + Cyan
			}
			if col != "" {
				b.WriteString(" " + col + c + Reset + strings.Repeat(" ", pad) + " |")
			} else {
				b.WriteString(" " + c + strings.Repeat(" ", pad) + " |")
			}
		}
		b.WriteString("\n")
	}
	b.WriteString(sep + "\n")
	line(t.headers, nil, true)
	b.WriteString(sep + "\n")
	for i, r := range t.rows {
		var colors []string
		if i < len(t.colors) {
			colors = t.colors[i]
		}
		line(r, colors, false)
	}
	b.WriteString(sep + "\n")
	return b.String()
}

func inboundLabel(nodeID string, id int, protocol, transport, security string) string {
	parts := make([]string, 0, 3)
	for _, p := range []string{protocol, transport, security} {
		if p != "" {
			parts = append(parts, p)
		}
	}
	stack := strings.Join(parts, "+")
	if stack == "" {
		stack = "?"
	}
	return fmt.Sprintf("%s/%d (%s)", nodeID, id, stack)
}

func cleanISPLabel(asn uint, isp, province string) string {
	return geoip.FormatISPLabel(geoip.NormalizeISP(asn, isp, ""), province)
}

func isCellUnknownISP(c storage.Cell) bool {
	return geoip.IsUnknownISP(geoip.NormalizeISP(c.ASN, c.ISP, ""))
}

// Matrix renders the Health Matrix with clean Iranian ISP labels, security tags,
// Retrans%, Throttle%, Goodput KB/s, composite Score, and traffic-light badges.
func Matrix(cells []storage.Cell) string {
	if len(cells) == 0 {
		return "No telemetry yet. Wait for the first 60s flush or run: clivpn sync\n"
	}
	hasKnown := false
	for _, c := range cells {
		if (c.Attempts > 0 || c.DataPkts > 0 || c.ActiveFlows > 0) && !isCellUnknownISP(c) {
			hasKnown = true
			break
		}
	}
	type matrixRow struct {
		ispLabel                                 string
		route                                    string
		badge, color                             string
		success, p50, retrans, throttle, score   float64
		goodput                                  string
	}
	rows := make([]matrixRow, 0, len(cells))
	for _, c := range cells {
		if c.Attempts == 0 && c.DataPkts == 0 && c.ActiveFlows == 0 {
			continue
		}
		if hasKnown && isCellUnknownISP(c) {
			continue
		}
		s := pct(c.OK, c.Attempts)
		e := pct(c.EarlyDrops, c.Attempts)
		r := pct(c.RetransPkts, c.DataPkts)
		th := pct(c.ThrottledFlows, c.ActiveFlows)
		sc := analyzer.ScoreRoute(analyzer.QualityInput{
			SuccessPct: s, EarlyDropPct: e, RetransPct: r, ThrottlePct: th,
			P50RTT: c.P50, P95RTT: c.P95,
		})
		badge, col := statusBadge(s, e, r, th, sc)
		rows = append(rows, matrixRow{
			ispLabel: cleanISPLabel(c.ASN, c.ISP, c.Province),
			route:    inboundLabel(c.NodeID, c.InboundID, c.Protocol, c.Transport, c.Security),
			badge:    badge, color: col,
			success: s, p50: c.P50, retrans: r, throttle: th, score: sc,
			goodput: formatGoodput(c.ActiveFlows, c.GoodputKBps),
		})
	}
	if len(rows) == 0 {
		return "No telemetry yet. Wait for the first 60s flush or run: clivpn sync\n"
	}
	sort.Slice(rows, func(i, j int) bool {
		if rows[i].ispLabel != rows[j].ispLabel {
			return rows[i].ispLabel < rows[j].ispLabel
		}
		if rows[i].score != rows[j].score {
			return rows[i].score > rows[j].score
		}
		return rows[i].route < rows[j].route
	})
	t := table{headers: []string{"ISP", "Route", "Status", "Success%", "p50 RTT", "Retrans%", "Throttle%", "Goodput", "Score"}}
	for _, r := range rows {
		t.rows = append(t.rows, []string{
			r.ispLabel,
			r.route,
			r.badge,
			fmt.Sprintf("%.0f%%", r.success),
			fmt.Sprintf("%.0fms", r.p50),
			fmt.Sprintf("%.1f%%", r.retrans),
			fmt.Sprintf("%.0f%%", r.throttle),
			r.goodput,
			fmt.Sprintf("%.1f", r.score),
		})
		t.colors = append(t.colors, []string{"", "", r.color, successColor(r.success), "", "", "", "", r.color})
	}
	return Bold + "Health Matrix (last window)" + Reset + "\n" + t.String()
}

// SpeedRow is one ISP's best Direct inbound.
type SpeedRow struct {
	ISP, Province string
	ISPLabel      string
	NodeID        string
	InboundID     int
	Protocol      string
	Transport     string
	Security      string
	ActiveFlows   int
	Success       float64
	P50           float64
	P95           float64
	EarlyDrop     float64
	RetransPct    float64
	ThrottlePct   float64
	GoodputKBps   float64
	Score         float64
}

// BuildSpeedRows picks the best Direct inbound per ISP using the Phase 6
// anti-DPI composite score.
func BuildSpeedRows(cells []storage.Cell, inbounds []storage.Inbound) []SpeedRow {
	direct := map[string]bool{}
	secByKey := map[string]string{}
	for _, i := range inbounds {
		k := fmt.Sprintf("%s|%d", i.NodeID, i.ID)
		secByKey[k] = i.Security
		if i.Direct {
			direct[k] = true
		}
	}
	hasKnown := false
	for _, c := range cells {
		k := fmt.Sprintf("%s|%d", c.NodeID, c.InboundID)
		if direct[k] && (c.Attempts > 0 || c.DataPkts > 0 || c.ActiveFlows > 0) && !isCellUnknownISP(c) {
			hasKnown = true
			break
		}
	}
	best := map[string]SpeedRow{}
	for _, c := range cells {
		k := fmt.Sprintf("%s|%d", c.NodeID, c.InboundID)
		if !direct[k] || (c.Attempts == 0 && c.DataPkts == 0 && c.ActiveFlows == 0) {
			continue
		}
		if hasKnown && isCellUnknownISP(c) {
			continue
		}
		sec := c.Security
		if sec == "" {
			sec = secByKey[k]
		}
		s := pct(c.OK, c.Attempts)
		e := pct(c.EarlyDrops, c.Attempts)
		r := pct(c.RetransPkts, c.DataPkts)
		th := pct(c.ThrottledFlows, c.ActiveFlows)
		sc := analyzer.ScoreRoute(analyzer.QualityInput{
			SuccessPct: s, EarlyDropPct: e, RetransPct: r, ThrottlePct: th,
			P50RTT: c.P50, P95RTT: c.P95,
		})
		normISP := geoip.NormalizeISP(c.ASN, c.ISP, "")
		cleanProv := geoip.CleanProvince(c.Province)
		label := geoip.FormatISPLabel(normISP, cleanProv)
		row := SpeedRow{
			ISP: normISP, Province: cleanProv, ISPLabel: label,
			NodeID: c.NodeID, InboundID: c.InboundID,
			Protocol: c.Protocol, Transport: c.Transport, Security: sec,
			ActiveFlows: c.ActiveFlows,
			Success: s, P50: c.P50, P95: c.P95, EarlyDrop: e,
			RetransPct: r, ThrottlePct: th, GoodputKBps: c.GoodputKBps,
			Score: sc,
		}
		if cur, ok := best[label]; !ok || row.Score > cur.Score {
			best[label] = row
		}
	}
	out := make([]SpeedRow, 0, len(best))
	for _, r := range best {
		out = append(out, r)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Score != out[j].Score {
			return out[i].Score > out[j].Score
		}
		return out[i].ISPLabel < out[j].ISPLabel
	})
	return out
}

// SpeedRanking renders the Direct Speed/RTT/Anti-DPI ranking table.
func SpeedRanking(rows []SpeedRow) string {
	if len(rows) == 0 {
		return "No Direct-inbound telemetry yet.\n"
	}
	t := table{headers: []string{"#", "ISP", "Best Direct Route", "Status", "Success%", "p50 RTT", "Retrans%", "Throttle%", "Goodput", "Score"}}
	for i, r := range rows {
		label := r.ISPLabel
		if label == "" {
			label = geoip.FormatISPLabel(r.ISP, r.Province)
		}
		badge, col := statusBadge(r.Success, r.EarlyDrop, r.RetransPct, r.ThrottlePct, r.Score)
		t.rows = append(t.rows, []string{
			fmt.Sprint(i + 1),
			label,
			inboundLabel(r.NodeID, r.InboundID, r.Protocol, r.Transport, r.Security),
			badge,
			fmt.Sprintf("%.0f%%", r.Success),
			fmt.Sprintf("%.0fms", r.P50),
			fmt.Sprintf("%.1f%%", r.RetransPct),
			fmt.Sprintf("%.0f%%", r.ThrottlePct),
			formatGoodput(r.ActiveFlows, r.GoodputKBps),
			fmt.Sprintf("%.1f", r.Score),
		})
		t.colors = append(t.colors, []string{"", "", "", col, successColor(r.Success), "", "", "", "", col})
	}
	return Bold + "Direct Speed Ranking (anti-DPI score: Success%, Retrans%, Throttle%, RTT, Jitter)" + Reset + "\n" + t.String()
}

// Probes renders the Probing Watchlist.
func Probes(summaries []storage.ProbeSummary, inbounds []storage.Inbound) string {
	if len(summaries) == 0 {
		return "No probing activity detected in the rolling 6h window.\n"
	}
	labels := map[string]string{}
	for _, i := range inbounds {
		labels[fmt.Sprintf("%s|%d", i.NodeID, i.ID)] = inboundLabel(i.NodeID, i.ID, i.Protocol, i.Transport, i.Security)
	}
	t := table{headers: []string{"Inbound", "Score", "Replays", "Bursts", "Status / Recommendation"}}
	for _, s := range summaries {
		label := labels[fmt.Sprintf("%s|%d", s.NodeID, s.InboundID)]
		if label == "" {
			label = inboundLabel(s.NodeID, s.InboundID, "?", "?", "")
		}
		status := "ok"
		color := Green
		if s.Score >= 40 {
			status = "WARN: rotate Port/SNI/REALITY target"
			color = Red
		} else if s.Score > 0 {
			status = "watch"
			color = Yellow
		}
		t.rows = append(t.rows, []string{
			label, fmt.Sprint(s.Score), fmt.Sprint(s.Replays), fmt.Sprint(s.Bursts), status,
		})
		t.colors = append(t.colors, []string{"", color, "", "", color})
	}
	return Bold + "Probing Watchlist (rolling 6h, passive only)" + Reset + "\n" + t.String()
}

// Nodes renders the Nodes Overview.
func Nodes(nodes []storage.Node, nowUnix int64) string {
	if len(nodes) == 0 {
		return "No nodes registered.\n"
	}
	t := table{headers: []string{"Node", "Address", "Last Heartbeat", "Status", "Ports", "Packets/s", "Filtered", "Collector"}}
	for _, n := range nodes {
		status := "offline"
		color := Red
		age := nowUnix - n.LastHeartbeat.Unix()
		if n.Online && age < 180 {
			status = "online"
			color = Green
		}
		hb := "never"
		if n.LastHeartbeat.Unix() > 0 {
			hb = fmt.Sprintf("%ds ago", age)
		}
		t.rows = append(t.rows, []string{
			n.ID, n.Addr, hb, status, fmt.Sprint(n.PortsObserved), fmt.Sprintf("%.1f", n.PPS),
			fmt.Sprint(n.ScannerPacketsFiltered), n.CollectorStatus,
		})
		t.colors = append(t.colors, []string{"", "", "", color, "", "", "", ""})
	}
	return Bold + "Connected Nodes" + Reset + "\n" + t.String()
}
