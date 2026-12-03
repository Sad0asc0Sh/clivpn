package analyzer

import (
	"fmt"

	"clivpn/internal/geoip"
	"clivpn/internal/stats"
	"clivpn/internal/storage"
)

// MetricSummary holds aggregated metrics for a slice of route cells (1h recent or 24h baseline).
type MetricSummary struct {
	HasData        bool
	Score          float64
	SuccessPct     float64
	P50RTT         float64
	P95RTT         float64
	DownKBps       float64
	UpKBps         float64
	DownRetransPct float64
	UpRetransPct   float64
	DownThrotPct   float64
	UpThrotPct     float64
}

// TrendDelta compares a recent window (e.g. last 1h) against a baseline window (e.g. prior 24h).
type TrendDelta struct {
	HasBaseline bool
	ScorePct    float64
	RTTPct      float64
	DownPct     float64
	UpPct       float64
}

// SummarizeCells aggregates a slice of storage.Cell rows into a MetricSummary.
func SummarizeCells(cells []storage.Cell) MetricSummary {
	var attempts, ok, early int
	var downData, downRetrans, upData, upRetrans int
	var activeFlows, downThrot, upThrot int
	var rttWeight, p50Sum, p95Sum float64
	var downGoodputs, upGoodputs []float64

	for _, c := range cells {
		if c.Attempts == 0 && c.DataPkts == 0 && c.UpDataPkts == 0 && c.ActiveFlows == 0 {
			continue
		}
		attempts += c.Attempts
		ok += c.OK
		early += c.EarlyDrops
		downData += c.DataPkts
		downRetrans += c.RetransPkts
		upData += c.UpDataPkts
		upRetrans += c.UpRetransPkts
		activeFlows += c.ActiveFlows
		downThrot += c.ThrottledFlows
		upThrot += c.UpThrottledFlows
		if c.P50 > 0 {
			w := float64(c.Attempts)
			if w <= 0 {
				w = 1
			}
			p50Sum += c.P50 * w
			p95 := c.P95
			if p95 < c.P50 {
				p95 = c.P50
			}
			p95Sum += p95 * w
			rttWeight += w
		}
		if c.GoodputKBps > 0 {
			downGoodputs = append(downGoodputs, c.GoodputKBps)
		}
		if c.UpGoodputKBps > 0 {
			upGoodputs = append(upGoodputs, c.UpGoodputKBps)
		}
	}
	if attempts == 0 && downData == 0 && upData == 0 && activeFlows == 0 {
		return MetricSummary{}
	}
	s := MetricSummary{
		HasData:        true,
		SuccessPct:     rate(ok, attempts),
		DownKBps:       stats.Percentile(downGoodputs, 50),
		UpKBps:         stats.Percentile(upGoodputs, 50),
		DownRetransPct: rate(downRetrans, downData),
		UpRetransPct:   rate(upRetrans, upData),
		DownThrotPct:   rate(downThrot, activeFlows),
		UpThrotPct:     rate(upThrot, activeFlows),
	}
	if rttWeight > 0 {
		s.P50RTT = p50Sum / rttWeight
		s.P95RTT = p95Sum / rttWeight
	}
	s.Score = HealthScore(QualityInput{
		SuccessPct:    s.SuccessPct,
		EarlyDropPct:  rate(early, attempts),
		RetransPct:    s.DownRetransPct,
		UpRetransPct:  s.UpRetransPct,
		ThrottlePct:   s.DownThrotPct,
		UpThrottlePct: s.UpThrotPct,
		P50RTT:        s.P50RTT,
		P95RTT:        s.P95RTT,
	})
	return s
}

func pctDelta(cur, base float64) float64 {
	if base <= 0 || cur <= 0 {
		return 0
	}
	return (cur - base) / base * 100
}

// ComputeTrend compares recent metrics against a historical baseline.
func ComputeTrend(recent, baseline MetricSummary) TrendDelta {
	if !recent.HasData || !baseline.HasData {
		return TrendDelta{}
	}
	d := TrendDelta{
		HasBaseline: true,
		RTTPct:      pctDelta(recent.P50RTT, baseline.P50RTT),
		DownPct:     pctDelta(recent.DownKBps, baseline.DownKBps),
		UpPct:       pctDelta(recent.UpKBps, baseline.UpKBps),
	}
	if baseline.Score > 0 {
		d.ScorePct = (recent.Score - baseline.Score) / baseline.Score * 100
	}
	return d
}

// ComputeNodeTrends returns per-node 24h trend deltas between recent and baseline cells.
func ComputeNodeTrends(recent, baseline []storage.Cell) map[string]TrendDelta {
	recByNode := groupCellsByNode(filterKnownISPCells(recent))
	baseByNode := groupCellsByNode(filterKnownISPCells(baseline))
	out := make(map[string]TrendDelta, len(recByNode))
	for nodeID, rCells := range recByNode {
		bCells := baseByNode[nodeID]
		if len(bCells) == 0 {
			continue
		}
		out[nodeID] = ComputeTrend(SummarizeCells(rCells), SummarizeCells(bCells))
	}
	return out
}

// ComputeISPTrends returns per-ISP label 24h trend deltas between recent and baseline cells.
func ComputeISPTrends(recent, baseline []storage.Cell) map[string]TrendDelta {
	recByISP := groupCellsByISP(filterKnownISPCells(recent))
	baseByISP := groupCellsByISP(filterKnownISPCells(baseline))
	out := make(map[string]TrendDelta, len(recByISP))
	for label, rCells := range recByISP {
		bCells := baseByISP[label]
		if len(bCells) == 0 {
			continue
		}
		out[label] = ComputeTrend(SummarizeCells(rCells), SummarizeCells(bCells))
	}
	return out
}

func filterKnownISPCells(cells []storage.Cell) []storage.Cell {
	hasKnown := false
	for _, c := range cells {
		if (c.Attempts > 0 || c.DataPkts > 0 || c.UpDataPkts > 0 || c.ActiveFlows > 0) &&
			!geoip.IsUnknownISP(geoip.NormalizeISP(c.ASN, c.ISP, "")) {
			hasKnown = true
			break
		}
	}
	if !hasKnown {
		return cells
	}
	out := make([]storage.Cell, 0, len(cells))
	for _, c := range cells {
		if !geoip.IsUnknownISP(geoip.NormalizeISP(c.ASN, c.ISP, "")) {
			out = append(out, c)
		}
	}
	return out
}

func groupCellsByNode(cells []storage.Cell) map[string][]storage.Cell {
	m := map[string][]storage.Cell{}
	for _, c := range cells {
		m[c.NodeID] = append(m[c.NodeID], c)
	}
	return m
}

func groupCellsByISP(cells []storage.Cell) map[string][]storage.Cell {
	m := map[string][]storage.Cell{}
	for _, c := range cells {
		label := geoip.FormatISPLabel(geoip.NormalizeISP(c.ASN, c.ISP, ""), c.Province)
		m[label] = append(m[label], c)
	}
	return m
}

// FormatTrendBadge renders a concise trend indicator (e.g. "📈 +15%", "📉 -28%", "➖ پایدار").
// When HasBaseline is false, it returns "".
func FormatTrendBadge(d TrendDelta, lang string) string {
	if !d.HasBaseline {
		return ""
	}
	if d.ScorePct >= 5 {
		return fmt.Sprintf("📈 +%.0f%%", d.ScorePct)
	}
	if d.ScorePct <= -5 {
		return fmt.Sprintf("📉 %.0f%%", d.ScorePct)
	}
	if lang == "en" {
		return "➖ stable"
	}
	return "➖ پایدار"
}
