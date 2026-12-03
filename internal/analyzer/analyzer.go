// Package analyzer implements the time-aware baseline & anomaly engine:
// 2-consecutive-window confirmation, mass-outage vs tunnel vs per-route vs
// DPI-throttling classification, and live ISP Direct-quality rankings (6h TTL).
package analyzer

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"clivpn/internal/geoip"
	"clivpn/internal/storage"
)

// Alert kinds.
const (
	KindRouteDisrupted = "ROUTE_DISRUPTED"
	KindDPIThrottling  = "DPI_THROTTLING"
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

// InboundInfo carries the Direct/relay classification and stack labels from 3x-ui sync.
type InboundInfo struct {
	NodeID    string
	InboundID int
	Direct    bool
	Tag       string
	Protocol  string
	Transport string
	Security  string
}

// Config holds analyzer tunables.
type Config struct {
	MinSamples     int           // min attempts per 5m window before disruption alerting (default 10)
	HistoryDays    int           // baseline lookback (default 30)
	SuccessFloor   float64       // safe default: success < 60%
	EarlyCeil      float64       // safe default: early_drop >= 25%
	RTTFactor      float64       // safe default: p50 > 2.5x baseline
	RetransCeil    float64       // safe default: retransmit_pct >= 8%
	ThrottleCeil   float64       // safe default: throttle_pct >= 30%
	MinDataPkts    int           // min downstream data packets for retransmission trigger (default 20)
	MinActiveFlows int           // min active flows for throttle_pct trigger (default 3)
	RankingTTL     time.Duration // default 6h
}

func DefaultConfig() Config {
	return Config{
		MinSamples:     10,
		HistoryDays:    30,
		SuccessFloor:   60,
		EarlyCeil:      25,
		RTTFactor:      2.5,
		RetransCeil:    8.0,
		ThrottleCeil:   30.0,
		MinDataPkts:    20,
		MinActiveFlows: 3,
		RankingTTL:     6 * time.Hour,
	}
}

// Alternative is one healthy, non-throttled Direct route suggested for a disrupted/throttled ISP.
type Alternative struct {
	NodeID      string  `json:"node_id"`
	InboundID   int     `json:"inbound_id"`
	Protocol    string  `json:"protocol,omitempty"`
	Transport   string  `json:"transport,omitempty"`
	Security    string  `json:"security,omitempty"`
	Score       float64 `json:"score"`
	Success     float64 `json:"success_rate"`
	P50         float64 `json:"p50_rtt"`
	EarlyDrop   float64 `json:"early_drop_rate"`
	RetransPct  float64 `json:"retrans_pct,omitempty"`
	ThrottlePct float64 `json:"throttle_pct,omitempty"`
	GoodputKBps float64 `json:"goodput_kbps,omitempty"`
}

// Alert is one engine decision (persisted to alerts_log, sent via notify).
type Alert struct {
	Time         time.Time
	Kind         string
	NodeID       string
	InboundID    int
	Protocol     string
	Transport    string
	Security     string
	ASN          uint
	Province     string
	ISP          string
	Success      float64
	P50          float64
	P95          float64
	EarlyDrop    float64
	RetransPct   float64
	ThrottlePct  float64
	GoodputKBps  float64
	Nodes        int // NETWORK_OUTAGE: number of affected distinct nodes
	Alternatives []Alternative
}

type routeState struct {
	badStreak       int
	throttleStreak  int
	goodStreak      int
	alerted         bool
	throttleAlerted bool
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
	if cfg.RetransCeil <= 0 {
		cfg.RetransCeil = 8.0
	}
	if cfg.ThrottleCeil <= 0 {
		cfg.ThrottleCeil = 30.0
	}
	if cfg.MinDataPkts <= 0 {
		cfg.MinDataPkts = 20
	}
	if cfg.MinActiveFlows <= 0 {
		cfg.MinActiveFlows = 3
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
	if d <= 0 {
		return 0
	}
	return float64(n) / float64(d) * 100
}

// QualityInput holds the telemetry metrics used to score a Direct route.
type QualityInput struct {
	SuccessPct   float64
	EarlyDropPct float64
	RetransPct   float64
	ThrottlePct  float64
	P50RTT       float64
	P95RTT       float64
	ProbeScore   int
}

// ScoreRoute computes the Phase 6 anti-DPI Direct quality score in [0, 100].
func ScoreRoute(in QualityInput) float64 {
	s := in.SuccessPct
	s -= 3.0 * in.RetransPct
	s -= 1.5 * in.ThrottlePct
	s -= 2.0 * in.EarlyDropPct
	s -= 0.08 * in.P50RTT
	if jitter := in.P95RTT - in.P50RTT; jitter > 0 {
		s -= 0.05 * jitter
	}
	if in.ProbeScore >= 40 {
		s -= 25
	}
	if s < 0 {
		return 0
	}
	if s > 100 {
		return 100
	}
	return s
}

// QualityScore is the normalized 0..100 Direct composite score prioritizing
// anti-DPI packet integrity, throttling resistance, latency, and jitter.
func QualityScore(success, earlyDrop, retransPct, throttlePct, p50, p95 float64, probeScore int) float64 {
	return ScoreRoute(QualityInput{
		SuccessPct:   success,
		EarlyDropPct: earlyDrop,
		RetransPct:   retransPct,
		ThrottlePct:  throttlePct,
		P50RTT:       p50,
		P95RTT:       p95,
		ProbeScore:   probeScore,
	})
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
	metaByKey := map[string]InboundInfo{}
	for _, i := range inbounds {
		k := fmt.Sprintf("%s|%d", i.NodeID, i.InboundID)
		direct[k] = i.Direct
		metaByKey[k] = i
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
	newlyThrottled := map[RouteKey]bool{}
	var alerts []Alert

	for _, w := range windows {
		hasAttempts := w.Attempts >= a.cfg.MinSamples
		hasThrottleSample := (w.DataPkts >= a.cfg.MinDataPkts && (hasAttempts || w.ActiveFlows >= a.cfg.MinActiveFlows || w.DataPkts >= 50)) ||
			w.ActiveFlows >= a.cfg.MinActiveFlows
		if !hasAttempts && !hasThrottleSample {
			continue
		}
		k := keyOf(w)
		base := a.baseline(k, ws)
		success := rate(w.OK, w.Attempts)
		early := rate(w.EarlyDrops, w.Attempts)
		retrans := rate(w.RetransPkts, w.DataPkts)
		throttle := rate(w.ThrottledFlows, w.ActiveFlows)

		bad := false
		if hasAttempts {
			successBad := success < a.cfg.SuccessFloor || (base.Slots > 0 && success < base.Success-25)
			earlyBad := early >= a.cfg.EarlyCeil || (base.Slots > 0 && early > base.Early+20)
			rttBad := base.P50 > 0 && w.P50 > a.cfg.RTTFactor*base.P50
			bad = successBad || earlyBad || rttBad
		}
		retransBad := w.DataPkts >= a.cfg.MinDataPkts && retrans >= a.cfg.RetransCeil
		throttleBad := w.ActiveFlows >= a.cfg.MinActiveFlows && throttle >= a.cfg.ThrottleCeil
		throttled := retransBad || throttleBad

		ibMeta := metaByKey[fmt.Sprintf("%s|%d", k.NodeID, k.InboundID)]
		sec := w.Security
		if sec == "" {
			sec = ibMeta.Security
		}
		isp := geoip.NormalizeISP(w.ASN, w.ISP, "")
		if isp == "unknown" {
			isp = ""
		}
		prov := geoip.CleanProvince(w.Province)

		st := a.state[k]
		if st == nil {
			st = &routeState{}
			a.state[k] = st
		}
		switch {
		case bad:
			st.badStreak++
			st.throttleStreak = 0
			st.goodStreak = 0
			if st.badStreak >= 2 && !st.alerted {
				st.alerted = true
				newlyBad[k] = true
			}
		case throttled:
			st.throttleStreak++
			st.badStreak = 0
			st.goodStreak = 0
			if st.throttleStreak >= 2 && !st.throttleAlerted && !st.alerted {
				st.throttleAlerted = true
				newlyThrottled[k] = true
			}
		default:
			st.goodStreak++
			st.badStreak = 0
			st.throttleStreak = 0
			if (st.alerted || st.throttleAlerted) && st.goodStreak >= 2 {
				st.alerted = false
				st.throttleAlerted = false
				alerts = append(alerts, Alert{
					Time: now, Kind: KindRecovered, NodeID: k.NodeID, InboundID: k.InboundID,
					Protocol: ibMeta.Protocol, Transport: ibMeta.Transport, Security: sec,
					ASN: k.ASN, Province: prov, ISP: isp,
					Success: success, P50: w.P50, P95: w.P95, EarlyDrop: early,
					RetransPct: retrans, ThrottlePct: throttle, GoodputKBps: w.GoodputKBps,
				})
			}
		}
		active = append(active, eval{
			w: w, success: success, early: early, retrans: retrans, throttle: throttle,
			bad: bad, throttled: throttled, isp: isp, province: prov,
			protocol: ibMeta.Protocol, transport: ibMeta.Transport, security: sec,
		})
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
		var groupISP, groupProv string
		for _, e := range es {
			if groupISP == "" && e.isp != "" {
				groupISP = e.isp
			}
			if groupProv == "" && e.province != "" {
				groupProv = e.province
			}
			if !newlyBad[keyOf(e.w)] && !a.state[keyOf(e.w)].alerted {
				allBad = false
			}
			if newlyBad[keyOf(e.w)] {
				nodes[e.w.NodeID] = true
			}
		}
		if allBad && len(nodes) >= 2 {
			alerts = append(alerts, Alert{
				Time: now, Kind: KindNetworkOutage, ASN: gk.asn, Province: groupProv, ISP: groupISP, Nodes: len(nodes),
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
			ibMeta := metaByKey[k]
			alerts = append(alerts, Alert{
				Time: now, Kind: KindTunnelDown, NodeID: parts[0], InboundID: ib,
				Protocol: ibMeta.Protocol, Transport: ibMeta.Transport, Security: ibMeta.Security,
			})
			for _, e := range es {
				handled[keyOf(e.w)] = true
			}
		}
	}
	// 3) ROUTE_DISRUPTED with top healthy non-throttled Direct alternatives for the same ISP.
	for _, e := range active {
		k := keyOf(e.w)
		if !newlyBad[k] || handled[k] {
			continue
		}
		alts := healthyAlternatives(active, k, direct, probeScores)
		alerts = append(alerts, Alert{
			Time: now, Kind: KindRouteDisrupted, NodeID: k.NodeID, InboundID: k.InboundID,
			Protocol: e.protocol, Transport: e.transport, Security: e.security,
			ASN: k.ASN, Province: e.province, ISP: e.isp,
			Success: e.success, P50: e.w.P50, P95: e.w.P95, EarlyDrop: e.early,
			RetransPct: e.retrans, ThrottlePct: e.throttle, GoodputKBps: e.w.GoodputKBps,
			Alternatives: alts,
		})
	}
	// 4) DPI_THROTTLING: mid-stream retransmit loss or burst-then-throttle even when handshake is 100%.
	for _, e := range active {
		k := keyOf(e.w)
		if !newlyThrottled[k] || handled[k] {
			continue
		}
		alts := healthyAlternatives(active, k, direct, probeScores)
		alerts = append(alerts, Alert{
			Time: now, Kind: KindDPIThrottling, NodeID: k.NodeID, InboundID: k.InboundID,
			Protocol: e.protocol, Transport: e.transport, Security: e.security,
			ASN: k.ASN, Province: e.province, ISP: e.isp,
			Success: e.success, P50: e.w.P50, P95: e.w.P95, EarlyDrop: e.early,
			RetransPct: e.retrans, ThrottlePct: e.throttle, GoodputKBps: e.w.GoodputKBps,
			Alternatives: alts,
		})
	}

	// 5) Probing warnings (cooldown/dedup handled by notify).
	for ibKey, score := range probeScores {
		if score < 40 {
			continue
		}
		parts := strings.SplitN(ibKey, "|", 2)
		var ib int
		fmt.Sscanf(parts[1], "%d", &ib)
		ibMeta := metaByKey[ibKey]
		alerts = append(alerts, Alert{
			Time: now, Kind: KindProbingWarning, NodeID: parts[0], InboundID: ib,
			Protocol: ibMeta.Protocol, Transport: ibMeta.Transport, Security: ibMeta.Security,
			Success: float64(score),
		})
	}

	rankings := a.rankings(active, direct, probeScores, now)
	return alerts, rankings
}

func healthyAlternatives(active []routeEval, k RouteKey, direct map[string]bool, probeScores map[string]int) []Alternative {
	var alts []Alternative
	for _, h := range active {
		hk := keyOf(h.w)
		if hk.ASN != k.ASN || hk.Province != k.Province || hk == k || h.bad || h.throttled {
			continue
		}
		ibKey := fmt.Sprintf("%s|%d", h.w.NodeID, h.w.InboundID)
		if !direct[ibKey] {
			continue
		}
		ps := probeScores[ibKey]
		alts = append(alts, Alternative{
			NodeID: h.w.NodeID, InboundID: h.w.InboundID,
			Protocol: h.protocol, Transport: h.transport, Security: h.security,
			Score:       QualityScore(h.success, h.early, h.retrans, h.throttle, h.w.P50, h.w.P95, ps),
			Success:     h.success,
			P50:         h.w.P50,
			EarlyDrop:   h.early,
			RetransPct:  h.retrans,
			ThrottlePct: h.throttle,
			GoodputKBps: h.w.GoodputKBps,
		})
	}
	sort.Slice(alts, func(i, j int) bool { return alts[i].Score > alts[j].Score })
	if len(alts) > 3 {
		alts = alts[:3]
	}
	return alts
}

// routeEval is one evaluated route window.
type routeEval struct {
	w         storage.RouteWindow
	success   float64
	early     float64
	retrans   float64
	throttle  float64
	bad       bool
	throttled bool
	isp       string
	province  string
	protocol  string
	transport string
	security  string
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
				Score:     QualityScore(e.success, e.early, e.retrans, e.throttle, e.w.P50, e.w.P95, ps),
				Success:   e.success,
				P50:       e.w.P50,
				EarlyDrop: e.early,
				UpdatedAt: now, ExpiresAt: now.Add(a.cfg.RankingTTL),
			})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Score > out[j].Score })
	return out
}
