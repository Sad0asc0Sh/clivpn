// Package analyzer implements the time-aware baseline & anomaly engine:
// 2-consecutive-window confirmation, mass-outage vs tunnel vs per-route
// classification, and live ISP Direct-quality rankings with a 6-hour TTL.
package analyzer

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"xui-insight/internal/storage"
)

// Alert kinds.
const (
	KindRouteDisrupted = "ROUTE_DISRUPTED"
	KindNetworkOutage  = "NETWORK_OUTAGE"
	KindTunnelDown     = "TUNNEL_LINK_DOWN"
	KindRecovered      = "RECOVERED"
	KindProbingWarning = "PROBING_WARNING"
)

// RouteKey identifies one analyzed route (no IP material).
type RouteKey struct {
	NodeID    string
	InboundID int
	ASN       uint
	Province  string
}

func (k RouteKey) String() string {
	return fmt.Sprintf("%s/%d|AS%d|%s", k.NodeID, k.InboundID, k.ASN, k.Province)
}

func keyOf(w storage.RouteWindow) RouteKey {
	return RouteKey{NodeID: w.NodeID, InboundID: w.InboundID, ASN: w.ASN, Province: w.Province}
}

// Baseline is the expected behavior for a route at a given time slot.
// Slots is the number of matching historical (DayOfWeek, HourOfDay) windows.
type Baseline struct {
	Success float64
	P50     float64
	Early   float64
	Slots   int
}

// BaselineFunc resolves the baseline for a route at a window time.
type BaselineFunc func(k RouteKey, at time.Time) Baseline

// InboundInfo carries the Direct/relay classification from 3x-ui sync.
type InboundInfo struct {
	NodeID    string
	InboundID int
	Direct    bool
	Tag       string
}

// Config holds analyzer tunables.
type Config struct {
	MinSamples   int           // min attempts per 5m window before alerting (default 10)
	HistoryDays  int           // baseline lookback (default 30)
	SuccessFloor float64       // safe default: success < 60%
	EarlyCeil    float64       // safe default: early_drop >= 25%
	RTTFactor    float64       // safe default: p50 > 2.5x baseline
	RankingTTL   time.Duration // default 6h
}

func DefaultConfig() Config {
	return Config{MinSamples: 10, HistoryDays: 30, SuccessFloor: 60, EarlyCeil: 25, RTTFactor: 2.5, RankingTTL: 6 * time.Hour}
}

// Alternative is one healthy Direct route suggested for a disrupted ISP.
type Alternative struct {
	NodeID    string  `json:"node_id"`
	InboundID int     `json:"inbound_id"`
	Score     float64 `json:"score"`
	Success   float64 `json:"success_rate"`
	P50       float64 `json:"p50_rtt"`
	EarlyDrop float64 `json:"early_drop_rate"`
}

// Alert is one engine decision (persisted to alerts_log, sent via notify).
type Alert struct {
	Time         time.Time
	Kind         string
	NodeID       string
	InboundID    int
	ASN          uint
	Province     string
	ISP          string
	Success      float64
	P50          float64
	EarlyDrop    float64
	Nodes        int // NETWORK_OUTAGE: number of affected distinct nodes
	Alternatives []Alternative
}

type routeState struct {
	badStreak  int
	goodStreak int
	alerted    bool
}

// Analyzer keeps per-route confirmation state across 5-minute evaluations.
type Analyzer struct {
	cfg        Config
	baseline   BaselineFunc
	state      map[RouteKey]*routeState
	lastWindow time.Time
}

func New(cfg Config, baseline BaselineFunc) *Analyzer {
	if cfg.MinSamples <= 0 {
		cfg.MinSamples = 10
	}
	if cfg.SuccessFloor <= 0 {
		cfg.SuccessFloor = 60
	}
	if cfg.EarlyCeil <= 0 {
		cfg.EarlyCeil = 25
	}
	if cfg.RTTFactor <= 0 {
		cfg.RTTFactor = 2.5
	}
	if cfg.RankingTTL <= 0 {
		cfg.RankingTTL = 6 * time.Hour
	}
	if baseline == nil {
		baseline = func(RouteKey, time.Time) Baseline { return Baseline{} }
	}
	return &Analyzer{cfg: cfg, baseline: baseline, state: make(map[RouteKey]*routeState)}
}

func rate(n, d int) float64 {
	if d == 0 {
		return 0
	}
	return float64(n) / float64(d) * 100
}

// QualityScore is the normalized 0..100 Direct composite score:
// 0.6*success + 0.2*(100-4*earlyDrop) + 0.2*(100-p50/5), minus 25 when the
// inbound's probe score is >= 40.
func QualityScore(success, earlyDrop, p50 float64, probeScore int) float64 {
	earlyPart := 100 - 4*earlyDrop
	if earlyPart < 0 {
		earlyPart = 0
	}
	rttPart := 100 - p50/5
	if rttPart < 0 {
		rttPart = 0
	}
	s := 0.6*success + 0.2*earlyPart + 0.2*rttPart
	if probeScore >= 40 {
		s -= 25
	}
	if s < 0 {
		s = 0
	}
	if s > 100 {
		s = 100
	}
	return s
}

// Evaluate processes one 5-minute window (call in chronological order).
// It returns alerts and fresh ISP rankings (6h TTL).
func (a *Analyzer) Evaluate(windows []storage.RouteWindow, inbounds []InboundInfo, probeScores map[string]int, now time.Time) ([]Alert, []storage.Ranking) {
	if len(windows) == 0 {
		return nil, nil
	}
	ws := windows[0].WindowStart
	if !a.lastWindow.IsZero() && !ws.After(a.lastWindow) {
		return nil, nil // already processed
	}
	a.lastWindow = ws

	direct := map[string]bool{}
	tunnel := map[string]bool{}
	for _, i := range inbounds {
		k := fmt.Sprintf("%s|%d", i.NodeID, i.InboundID)
		direct[k] = i.Direct
		if !i.Direct {
			tag := strings.ToLower(i.Tag)
			if strings.Contains(tag, "relay") || strings.Contains(tag, "tunnel") || strings.Contains(tag, "chain") || strings.Contains(tag, "bridge") {
				tunnel[k] = true
			}
		}
	}

	type eval = routeEval
	var active []eval
	newlyBad := map[RouteKey]bool{}
	var alerts []Alert

	for _, w := range windows {
		if w.Attempts < a.cfg.MinSamples {
			continue
		}
		k := keyOf(w)
		base := a.baseline(k, ws)
		success := rate(w.OK, w.Attempts)
		early := rate(w.EarlyDrops, w.Attempts)

		successBad := success < a.cfg.SuccessFloor || (base.Slots > 0 && success < base.Success-25)
		earlyBad := early >= a.cfg.EarlyCeil || (base.Slots > 0 && early > base.Early+20)
		rttBad := base.P50 > 0 && w.P50 > a.cfg.RTTFactor*base.P50
		bad := successBad || earlyBad || rttBad

		st := a.state[k]
		if st == nil {
			st = &routeState{}
			a.state[k] = st
		}
		if bad {
			st.badStreak++
			st.goodStreak = 0
		} else {
			st.goodStreak++
			st.badStreak = 0
		}
		if st.badStreak >= 2 && !st.alerted {
			st.alerted = true
			newlyBad[k] = true
		}
		if st.alerted && st.goodStreak >= 2 {
			st.alerted = false
			alerts = append(alerts, Alert{
				Time: now, Kind: KindRecovered, NodeID: k.NodeID, InboundID: k.InboundID,
				ASN: k.ASN, Province: k.Province, Success: success, P50: w.P50, EarlyDrop: early,
			})
		}
		active = append(active, eval{w: w, success: success, early: early, bad: bad})
	}

	// --- classification of newly degraded routes ---
	type groupKey struct {
		asn      uint
		province string
	}
	groups := map[groupKey][]eval{}
	for _, e := range active {
		gk := groupKey{e.w.ASN, e.w.Province}
		groups[gk] = append(groups[gk], e)
	}

	handled := map[RouteKey]bool{}
	// 1) NETWORK_OUTAGE: ALL active routes of (ASN, Province) degraded across >=2 nodes.
	for gk, es := range groups {
		allBad := true
		nodes := map[string]bool{}
		for _, e := range es {
			if !newlyBad[keyOf(e.w)] && !a.state[keyOf(e.w)].alerted {
				allBad = false
			}
			if newlyBad[keyOf(e.w)] {
				nodes[e.w.NodeID] = true
			}
		}
		if allBad && len(nodes) >= 2 {
			alerts = append(alerts, Alert{
				Time: now, Kind: KindNetworkOutage, ASN: gk.asn, Province: gk.province, Nodes: len(nodes),
			})
			for _, e := range es {
				handled[keyOf(e.w)] = true
			}
		}
	}
	// 2) TUNNEL_LINK_DOWN: relay/tunnel inbound degraded across all observed ISPs (>=2).
	tunnelGroups := map[string][]eval{}
	for _, e := range active {
		k := fmt.Sprintf("%s|%d", e.w.NodeID, e.w.InboundID)
		if tunnel[k] && newlyBad[keyOf(e.w)] {
			tunnelGroups[k] = append(tunnelGroups[k], e)
		}
	}
	for k, es := range tunnelGroups {
		asns := map[uint]bool{}
		allObservedBad := true
		for _, e := range active {
			if fmt.Sprintf("%s|%d", e.w.NodeID, e.w.InboundID) == k {
				asns[e.w.ASN] = true
				if !newlyBad[keyOf(e.w)] && !a.state[keyOf(e.w)].alerted {
					allObservedBad = false
				}
			}
		}
		if allObservedBad && len(asns) >= 2 {
			parts := strings.SplitN(k, "|", 2)
			var ib int
			fmt.Sscanf(parts[1], "%d", &ib)
			alerts = append(alerts, Alert{Time: now, Kind: KindTunnelDown, NodeID: parts[0], InboundID: ib})
			for _, e := range es {
				handled[keyOf(e.w)] = true
			}
		}
	}
	// 3) ROUTE_DISRUPTED with top healthy Direct alternatives for the same ISP.
	for _, e := range active {
		k := keyOf(e.w)
		if !newlyBad[k] || handled[k] {
			continue
		}
		var alts []Alternative
		for _, h := range active {
			hk := keyOf(h.w)
			if hk.ASN != k.ASN || hk.Province != k.Province || hk == k || h.bad {
				continue
			}
			if !direct[fmt.Sprintf("%s|%d", h.w.NodeID, h.w.InboundID)] {
				continue
			}
			ps := probeScores[fmt.Sprintf("%s|%d", h.w.NodeID, h.w.InboundID)]
			alts = append(alts, Alternative{
				NodeID: h.w.NodeID, InboundID: h.w.InboundID,
				Score: QualityScore(h.success, h.early, h.w.P50, ps),
				Success: h.success, P50: h.w.P50, EarlyDrop: h.early,
			})
		}
		sort.Slice(alts, func(i, j int) bool { return alts[i].Score > alts[j].Score })
		if len(alts) > 3 {
			alts = alts[:3]
		}
		alerts = append(alerts, Alert{
			Time: now, Kind: KindRouteDisrupted, NodeID: k.NodeID, InboundID: k.InboundID,
			ASN: k.ASN, Province: k.Province, Success: e.success, P50: e.w.P50, EarlyDrop: e.early,
			Alternatives: alts,
		})
	}

	// 4) Probing warnings (cooldown/dedup handled by notify).
	for ibKey, score := range probeScores {
		if score < 40 {
			continue
		}
		parts := strings.SplitN(ibKey, "|", 2)
		var ib int
		fmt.Sscanf(parts[1], "%d", &ib)
		alerts = append(alerts, Alert{Time: now, Kind: KindProbingWarning, NodeID: parts[0], InboundID: ib, Success: float64(score)})
	}

	rankings := a.rankings(active, direct, probeScores, now)
	return alerts, rankings
}

// routeEval is one evaluated route window.
type routeEval struct {
	w       storage.RouteWindow
	success float64
	early   float64
	bad     bool
}

// rankings publishes ISP-specific rankings only when the ISP is observed
// across >= 2 distinct inbounds/nodes; also an ASN-level fallback (province "").
func (a *Analyzer) rankings(active []routeEval, direct map[string]bool, probeScores map[string]int, now time.Time) []storage.Ranking {
	type gk struct {
		asn      uint
		province string
	}
	groups := map[gk][]routeEval{}
	for _, e := range active {
		if !direct[fmt.Sprintf("%s|%d", e.w.NodeID, e.w.InboundID)] {
			continue
		}
		groups[gk{e.w.ASN, e.w.Province}] = append(groups[gk{e.w.ASN, e.w.Province}], e)
		groups[gk{e.w.ASN, ""}] = append(groups[gk{e.w.ASN, ""}], e)
	}
	var out []storage.Ranking
	for k, es := range groups {
		seen := map[string]bool{}
		for _, e := range es {
			seen[fmt.Sprintf("%s|%d", e.w.NodeID, e.w.InboundID)] = true
		}
		if len(seen) < 2 {
			continue // keep default order for barely-observed ISPs
		}
		for _, e := range es {
			ps := probeScores[fmt.Sprintf("%s|%d", e.w.NodeID, e.w.InboundID)]
			out = append(out, storage.Ranking{
				ASN: k.asn, Province: k.province, NodeID: e.w.NodeID, InboundID: e.w.InboundID,
				Score: QualityScore(e.success, e.early, e.w.P50, ps),
				Success: e.success, P50: e.w.P50, EarlyDrop: e.early,
				UpdatedAt: now, ExpiresAt: now.Add(a.cfg.RankingTTL),
			})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Score > out[j].Score })
	return out
}