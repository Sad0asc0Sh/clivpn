// Package tui renders clean ANSI terminal tables (no external deps) and the
// x-ui-style numbered interactive menu.
package tui

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
	"unicode/utf8"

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

func inboundLabel(nodeID string, id int, protocol, transport string) string {
	return fmt.Sprintf("%s/%d (%s+%s)", nodeID, id, protocol, transport)
}

// Matrix renders the Health Matrix: rows = ISP (Province), columns =
// Node/Inbound (Protocol+Transport), cells = Success% | p50 RTT | EarlyDrop%.
func Matrix(cells []storage.Cell) string {
	if len(cells) == 0 {
		return "No telemetry yet. Wait for the first 60s flush or run: clivpn sync\n"
	}
	colSet := map[string]bool{}
	rowSet := map[string]bool{}
	for _, c := range cells {
		colSet[inboundLabel(c.NodeID, c.InboundID, c.Protocol, c.Transport)] = true
		rowSet[fmt.Sprintf("%s (%s)", c.ISP, c.Province)] = true
	}
	cols := sortedKeys(colSet)
	rows := sortedKeys(rowSet)
	byKey := map[string]storage.Cell{}
	for _, c := range cells {
		byKey[fmt.Sprintf("%s (%s)|%s", c.ISP, c.Province, inboundLabel(c.NodeID, c.InboundID, c.Protocol, c.Transport))] = c
	}
	t := table{headers: append([]string{"ISP (Province)"}, cols...)}
	for _, r := range rows {
		row := []string{r}
		colors := []string{""}
		for _, col := range cols {
			c, ok := byKey[r+"|"+col]
			if !ok || c.Attempts == 0 {
				row = append(row, "-")
				colors = append(colors, "")
				continue
			}
			s := pct(c.OK, c.Attempts)
			e := pct(c.EarlyDrops, c.Attempts)
			row = append(row, fmt.Sprintf("%.0f%%|%.0fms|%.0f%%", s, c.P50, e))
			colors = append(colors, successColor(s))
		}
		t.rows = append(t.rows, row)
		t.colors = append(t.colors, colors)
	}
	return Bold + "Health Matrix (last window)" + Reset + "\n" + t.String()
}

// SpeedRow is one ISP's best Direct inbound.
type SpeedRow struct {
	ISP, Province string
	NodeID        string
	InboundID     int
	Protocol      string
	Transport     string
	Success       float64
	P50           float64
	EarlyDrop     float64
	Score         float64
}

// BuildSpeedRows picks the best Direct inbound per ISP by composite score:
// Success% - 0.1*p50ms - 2*EarlyDrop%.
func BuildSpeedRows(cells []storage.Cell, inbounds []storage.Inbound) []SpeedRow {
	direct := map[string]bool{}
	for _, i := range inbounds {
		if i.Direct {
			direct[fmt.Sprintf("%s|%d", i.NodeID, i.ID)] = true
		}
	}
	best := map[string]SpeedRow{}
	for _, c := range cells {
		if !direct[fmt.Sprintf("%s|%d", c.NodeID, c.InboundID)] || c.Attempts == 0 {
			continue
		}
		s := pct(c.OK, c.Attempts)
		e := pct(c.EarlyDrops, c.Attempts)
		row := SpeedRow{
			ISP: c.ISP, Province: c.Province, NodeID: c.NodeID, InboundID: c.InboundID,
			Protocol: c.Protocol, Transport: c.Transport,
			Success: s, P50: c.P50, EarlyDrop: e,
			Score: s - 0.1*c.P50 - 2*e,
		}
		key := c.ISP + " (" + c.Province + ")"
		if cur, ok := best[key]; !ok || row.Score > cur.Score {
			best[key] = row
		}
	}
	out := make([]SpeedRow, 0, len(best))
	for _, r := range best {
		out = append(out, r)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Score > out[j].Score })
	return out
}

// SpeedRanking renders the Direct Speed/RTT ranking table.
func SpeedRanking(rows []SpeedRow) string {
	if len(rows) == 0 {
		return "No Direct-inbound telemetry yet.\n"
	}
	t := table{headers: []string{"#", "ISP (Province)", "Best Direct Inbound", "Success%", "p50 RTT", "EarlyDrop%", "Score"}}
	for i, r := range rows {
		t.rows = append(t.rows, []string{
			fmt.Sprint(i + 1),
			fmt.Sprintf("%s (%s)", r.ISP, r.Province),
			inboundLabel(r.NodeID, r.InboundID, r.Protocol, r.Transport),
			fmt.Sprintf("%.0f%%", r.Success),
			fmt.Sprintf("%.0fms", r.P50),
			fmt.Sprintf("%.0f%%", r.EarlyDrop),
			fmt.Sprintf("%.1f", r.Score),
		})
		t.colors = append(t.colors, []string{"", "", "", successColor(r.Success), "", "", ""})
	}
	return Bold + "Direct Speed Ranking (composite: Success% - 0.1*p50 - 2*EarlyDrop%)" + Reset + "\n" + t.String()
}

// Probes renders the Probing Watchlist.
func Probes(summaries []storage.ProbeSummary, inbounds []storage.Inbound) string {
	if len(summaries) == 0 {
		return "No probing activity detected in the rolling 6h window.\n"
	}
	labels := map[string]string{}
	for _, i := range inbounds {
		labels[fmt.Sprintf("%s|%d", i.NodeID, i.ID)] = inboundLabel(i.NodeID, i.ID, i.Protocol, i.Transport)
	}
	t := table{headers: []string{"Inbound", "Score", "Replays", "Bursts", "Status / Recommendation"}}
	for _, s := range summaries {
		label := labels[fmt.Sprintf("%s|%d", s.NodeID, s.InboundID)]
		if label == "" {
			label = inboundLabel(s.NodeID, s.InboundID, "?", "?")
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
	t := table{headers: []string{"Node", "Address", "Last Heartbeat", "Status", "Ports", "Packets/s", "Collector"}}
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
			n.ID, n.Addr, hb, status, fmt.Sprint(n.PortsObserved), fmt.Sprintf("%.1f", n.PPS), n.CollectorStatus,
		})
		t.colors = append(t.colors, []string{"", "", "", color, "", "", ""})
	}
	return Bold + "Connected Nodes" + Reset + "\n" + t.String()
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}