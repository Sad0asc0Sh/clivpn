// Package analyzer implements the time-aware baseline & anomaly engine:
// 2-consecutive-window confirmation, mass-outage vs tunnel vs per-route vs
// download/upload DPI-throttling classification, and live ISP Direct-quality rankings (6h TTL).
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
	KindRouteDisrupted  = "ROUTE_DISRUPTED"
	KindDPIThrottling   = "DPI_THROTTLING"
	KindUploadThrottled = "UPLOAD_THROTTLED"
	KindNetworkOutage   = "NETWORK_OUTAGE"
	KindTunnelDown      = "TUNNEL_LINK_DOWN"
	KindRecovered       = "RECOVERED"
	KindProbingWarning  = "PROBING_WARNING"
)

// NeutralUnknownRTTPenalty prevents unmeasured RTT (0ms) from receiving a fake
// 99.9/100 speed bonus; equivalent to a neutral 100ms RTT baseline.
const NeutralUnknownRTTPenalty = 8.0

// StatusLevel represents the route health classification independent of probing.
type StatusLevel uint8

const (
	StatusExcellent StatusLevel = iota
	StatusThrottled
	StatusUploadThrottled
	StatusDisrupted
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
	MinDataPkts    int           // min data packets for retransmission trigger (default 20)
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
	NodeID        string  `json:"node_id"`
	InboundID     int     `json:"inbound_id"`
	Protocol      string  `json:"protocol,omitempty"`
	Transport     string  `json:"transport,omitempty"`
	Security      string  `json:"security,omitempty"`
	Score         float64 `json:"score"`
	Success       float64 `json:"success_rate"`
	P50           float64 `json:"p50_rtt"`
	EarlyDrop     float64 `json:"early_drop_rate"`
	RetransPct    float64 `json:"retrans_pct,omitempty"`
	ThrottlePct   float64 `json:"throttle_pct,omitempty"`
	GoodputKBps   float64 `json:"goodput_kbps,omitempty"`
	UpRetransPct  float64 `json:"up_retrans_pct,omitempty"`
	UpThrottlePct float64 `json:"up_throttle_pct,omitempty"`
	UpGoodputKBps float64 `json:"up_goodput_kbps,omitempty"`
}

// Alert is one engine decision (persisted to alerts_log, sent via notify).
type Alert struct {
	Time          time.Time
	Kind          string
	NodeID        string
	InboundID     int
	Protocol      string
	Transport     string
	Security      string
	ASN           uint
	Province      string
	ISP           string
	Success       float64
	P50           float64
	P95           float64
	EarlyDrop     float64
	RetransPct    float64
	ThrottlePct   float64
	GoodputKBps   float64
	UpRetransPct  float64
	UpThrottlePct float64
	UpGoodputKBps float64
	Nodes         int // NETWORK_OUTAGE: number of affected distinct nodes
	Alternatives  []Alternative
}

type routeState struct {
	badStreak         int
	throttleStreak    int
	upThrottleStreak  int
	goodStreak        int
	alerted           bool
	throttleAlerted   bool
	upThrottleAlerted bool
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

// QualityInput holds the symmetric download + upload telemetry metrics used to
// score and classify a Direct route.
type QualityInput struct {
	SuccessPct    float64
	EarlyDropPct  float64
	RetransPct    float64
	UpRetransPct  float64
	ThrottlePct   float64
	UpThrottlePct float64
	P50RTT        float64
	P95RTT        float64
	ProbeScore    int
	Attempts      int
	DataPkts      int
	UpDataPkts    int
}

// RetransDiagnosis provides sample-aware contextual explanation for observed
// TCP retransmission levels so low-sample noise or local capture duplication
// is never presented blindly as ISP throttling.
type RetransDiagnosis struct {
	RetransPct       float64 `json:"retrans_pct"`
	SampleAdequacy   string  `json:"sample_adequacy"`
	Reliable         bool    `json:"reliable"`
	LikelyVirtualDup bool    `json:"likely_virtual_dup"`
	Summary          string  `json:"summary"`
	Detail           string  `json:"detail"`
}

// HealthScore computes the bidirectional network health score in [0, 100]
// without the probing penalty, so healthy probed routes are never mislabeled
// as throttled.
func HealthScore(in QualityInput) float64 {
	s := in.SuccessPct
	s -= 2.5 * in.RetransPct
	s -= 3.0 * in.UpRetransPct
	s -= 1.2 * in.ThrottlePct
	s -= 1.5 * in.UpThrottlePct
	s -= 2.0 * in.EarlyDropPct
	if in.P50RTT > 0 {
		s -= 0.08 * in.P50RTT
		if jitter := in.P95RTT - in.P50RTT; jitter > 0 {
			s -= 0.05 * jitter
		}
	} else {
		s -= NeutralUnknownRTTPenalty
	}
	if s < 0 {
		return 0
	}
	if s > 100 {
		return 100
	}
	return s
}

// ScoreRoute computes the v1.3.0 bidirectional anti-DPI Direct quality score in
// [0, 100], weighting both Download and Upload integrity plus probing penalty.
func ScoreRoute(in QualityInput) float64 {
	s := HealthScore(in)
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

// ClassifyRoute determines the route's traffic-light status independently from
// probing risk so a healthy route with high probe_score keeps StatusExcellent
// alongside a separate probed indicator. When packet/attempt counts are provided,
// tiny samples are guarded against premature throttling/disruption verdicts.
func ClassifyRoute(in QualityInput) (level StatusLevel, probed bool) {
	probed = in.ProbeScore >= 40
	attemptsAdequate := in.Attempts == 0 || in.Attempts >= 5
	downPktsAdequate := in.DataPkts == 0 || in.DataPkts >= 20
	upPktsAdequate := in.UpDataPkts == 0 || in.UpDataPkts >= 20

	effective := in
	if !downPktsAdequate {
		effective.RetransPct = 0
	}
	if !upPktsAdequate {
		effective.UpRetransPct = 0
	}

	hs := HealthScore(effective)
	if attemptsAdequate && (in.SuccessPct < 60 || in.EarlyDropPct >= 25) {
		return StatusDisrupted, probed
	}
	if effective.RetransPct < 2 && effective.UpRetransPct < 2 && in.ThrottlePct == 0 && in.UpThrottlePct == 0 && (!attemptsAdequate || in.SuccessPct >= 95) {
		return StatusExcellent, probed
	}
	upThrottled := (upPktsAdequate && effective.UpRetransPct >= 8) || in.UpThrottlePct >= 30
	downThrottled := (downPktsAdequate && effective.RetransPct >= 8) || in.ThrottlePct >= 30
	if upThrottled && !downThrottled {
		return StatusUploadThrottled, probed
	}
	if attemptsAdequate && hs < 50 {
		return StatusDisrupted, probed
	}
	if downThrottled || upThrottled || (attemptsAdequate && hs < 75) {
		return StatusThrottled, probed
	}
	return StatusExcellent, probed
}

// DiagnoseRetransmission explains observed retransmissions in context of sample
// size, active goodput, virtual-interface duplication, and network congestion.
func DiagnoseRetransmission(dataPkts, retransPkts, activeFlows int, goodputKBps float64, direction, lang string) RetransDiagnosis {
	pct := rate(retransPkts, dataPkts)
	fa := strings.EqualFold(strings.TrimSpace(lang), "fa")
	dirLabel := "download"
	if strings.EqualFold(strings.TrimSpace(direction), "upload") || strings.EqualFold(strings.TrimSpace(direction), "up") {
		dirLabel = "upload"
	}
	dirFA := "دانلود"
	if dirLabel == "upload" {
		dirFA = "آپلود"
	}

	adequacy := "adequate"
	reliable := true
	switch {
	case dataPkts < 20:
		adequacy = "insufficient"
		reliable = false
	case dataPkts < 50:
		adequacy = "low"
		reliable = false
	case dataPkts < 200:
		adequacy = "moderate"
	}

	d := RetransDiagnosis{
		RetransPct:     pct,
		SampleAdequacy: adequacy,
		Reliable:       reliable,
	}

	if dataPkts < 20 {
		if fa {
			d.Summary = fmt.Sprintf("نمونه ناکافی برای قضاوت (%d بسته %s)", dataPkts, dirFA)
			d.Detail = fmt.Sprintf("نرخ ظاهری ارسال مجدد %.1f%% فقط از %d بسته (%d جریان) به دست آمده و برای تایید محدودسازی یا اختلال کافی نیست.", pct, dataPkts, activeFlows)
		} else {
			d.Summary = fmt.Sprintf("Insufficient sample (%d %s packets)", dataPkts, dirLabel)
			d.Detail = fmt.Sprintf("Apparent %.1f%% retransmission is based on only %d packets (%d active flows) and cannot confirm throttling.", pct, dataPkts, activeFlows)
		}
		return d
	}

	if pct >= 25.0 {
		d.LikelyVirtualDup = true
		if fa {
			if goodputKBps >= 500 {
				d.Summary = fmt.Sprintf("هشدار نرخ غیرعادی %.1f%% هم‌زمان با سرعت سالم (احتمال تکرار کپچر/NAT)", pct)
				d.Detail = fmt.Sprintf("در حالی که توان عبوری %s %.0f KB/s ثبت شده، نرخ %.1f%% روی %d بسته اغلب ناشی از کپچر هم‌زمان روی اینترفیس مجازی (docker/veth/bridge) یا بازاستفاده پورت CGNAT است؛ پیش از تغییر تنظیمات، وضعیت واقعی را با تست فعال یا اینترفیس مشخص بررسی کنید.", dirFA, goodputKBps, pct, dataPkts)
			} else {
				d.Summary = fmt.Sprintf("ارسال مجدد بسیار بالا %.1f%% (%d بسته %s) — نیاز به بررسی زمینه", pct, dataPkts, dirFA)
				d.Detail = fmt.Sprintf("نرخ %.1f%% روی %d بسته (%d جریان) می‌تواند نشانه تکرار کپچر در پل‌های شبکه لینوکس (docker/veth/br)، عدم تطابق MTU/MSS یا از دست رفتن شدید بسته باشد؛ تنظیم اینترفیس شنود یا بنچمارک فعال توصیه می‌شود.", pct, dataPkts, activeFlows)
			}
		} else {
			if goodputKBps >= 500 {
				d.Summary = fmt.Sprintf("Anomalous %.1f%% retransmission with healthy goodput (likely capture/NAT artifact)", pct)
				d.Detail = fmt.Sprintf("Observed %.1f%% over %d %s packets while sustaining %.0f KB/s points toward virtual bridge packet duplication (docker/veth/br), CGNAT port reuse, or packet reordering rather than severe throttling.", pct, dataPkts, dirLabel, goodputKBps)
			} else {
				d.Summary = fmt.Sprintf("Extreme %.1f%% %s retransmission over %d packets", pct, dirLabel, dataPkts)
				d.Detail = fmt.Sprintf("Observed %.1f%% across %d packets (%d flows) suggests virtual bridge duplication (docker/veth/br), MTU/MSS mismatch, or severe packet loss; verify collector interface binding or run an active benchmark.", pct, dataPkts, activeFlows)
			}
		}
		return d
	}

	if goodputKBps >= 500 && pct >= 5.0 {
		if fa {
			d.Summary = fmt.Sprintf("نوسان ترتیب بسته یا بازآرایی %.1f%% در %s بدون افت محسوس سرعت", pct, dirFA)
			d.Detail = fmt.Sprintf("سرعت %s در سطح %.0f KB/s پایدار است (%d بسته، %d جریان)؛ این مقدار معمولا ناشی از تغییر ترتیب بسته‌ها (reordering) یا فشار بافر در مسیر است تا مسدودسازی شدید.", dirFA, goodputKBps, dataPkts, activeFlows)
		} else {
			d.Summary = fmt.Sprintf("Elevated %.1f%% %s retransmissions alongside healthy %.0f KB/s goodput", pct, dirLabel, goodputKBps)
			d.Detail = fmt.Sprintf("Traffic sustains %.0f KB/s across %d packets (%d flows), indicating path reordering or bufferbloat rather than hard throttling.", goodputKBps, dataPkts, activeFlows)
		}
		return d
	}

	if !reliable && pct >= 5.0 {
		if fa {
			d.Summary = fmt.Sprintf("نرخ اولیه %.1f%% در %s با حجم نمونه کم (%d بسته)", pct, dirFA, dataPkts)
			d.Detail = fmt.Sprintf("به دلیل حجم پایین نمونه (%d بسته و %d جریان) هنوز قطعی نیست؛ پس از ترافیک بیشتر یا تست فعال قابل استناد است.", dataPkts, activeFlows)
		} else {
			d.Summary = fmt.Sprintf("Tentative %.1f%% %s retransmission (low sample: %d packets)", pct, dirLabel, dataPkts)
			d.Detail = fmt.Sprintf("Sample size (%d packets, %d flows) is modest; wait for additional traffic or run an active test before treating this as confirmed degradation.", dataPkts, activeFlows)
		}
		return d
	}

	if pct >= 8.0 {
		if fa {
			d.Summary = fmt.Sprintf("ارسال مجدد قابل توجه %.1f%% در مسیر %s (%d بسته، %d جریان)", pct, dirFA, dataPkts, activeFlows)
			d.Detail = fmt.Sprintf("شواهد کافی وجود دارد که مسیر %s با ازدحام، تلفات بسته یا محدودسازی صف مواجه است و بر پایداری جریان اثر می‌گذارد.", dirFA)
		} else {
			d.Summary = fmt.Sprintf("Elevated %s retransmission %.1f%% (%d packets, %d flows)", dirLabel, pct, dataPkts, activeFlows)
			d.Detail = fmt.Sprintf("Adequate %s sample indicates real path congestion, packet loss, or traffic shaping affecting flow stability.", dirLabel)
		}
		return d
	}

	if fa {
		d.Summary = fmt.Sprintf("وضعیت بسته‌های %s در محدوده عادی (%.1f%%)", dirFA, pct)
		d.Detail = fmt.Sprintf("نرخ ارسال مجدد %s روی %d بسته (%d جریان) نرمال است.", dirFA, dataPkts, activeFlows)
	} else {
		d.Summary = fmt.Sprintf("Normal %s packet integrity (%.1f%% retrans)", dirLabel, pct)
		d.Detail = fmt.Sprintf("%s retransmission rate across %d packets (%d flows) is within healthy range.", dirLabel, dataPkts, activeFlows)
	}
	return d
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
	newlyUpThrottled := map[RouteKey]bool{}
	var alerts []Alert

	for _, w := range windows {
		hasAttempts := w.Attempts >= a.cfg.MinSamples
		hasDownThrottleSample := (w.DataPkts >= a.cfg.MinDataPkts && (hasAttempts || w.ActiveFlows >= a.cfg.MinActiveFlows || w.DataPkts >= 50)) ||
			w.ActiveFlows >= a.cfg.MinActiveFlows
		hasUpThrottleSample := (w.UpDataPkts >= a.cfg.MinDataPkts && (hasAttempts || w.ActiveFlows >= a.cfg.MinActiveFlows || w.UpDataPkts >= 50)) ||
			(w.ActiveFlows >= a.cfg.MinActiveFlows && w.UpThrottledFlows > 0)
		if !hasAttempts && !hasDownThrottleSample && !hasUpThrottleSample {
			continue
		}
		k := keyOf(w)
		base := a.baseline(k, ws)
		success := rate(w.OK, w.Attempts)
		early := rate(w.EarlyDrops, w.Attempts)
		retrans := rate(w.RetransPkts, w.DataPkts)
		throttle := rate(w.ThrottledFlows, w.ActiveFlows)
		upRetrans := rate(w.UpRetransPkts, w.UpDataPkts)
		upThrottle := rate(w.UpThrottledFlows, w.ActiveFlows)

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

		upRetransBad := w.UpDataPkts >= a.cfg.MinDataPkts && upRetrans >= a.cfg.RetransCeil
		upThrottleBad := w.ActiveFlows >= a.cfg.MinActiveFlows && upThrottle >= a.cfg.ThrottleCeil
		upThrottled := upRetransBad || upThrottleBad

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
			st.upThrottleStreak = 0
			st.goodStreak = 0
			if st.badStreak >= 2 && !st.alerted {
				st.alerted = true
				newlyBad[k] = true
			}
		case throttled || upThrottled:
			st.badStreak = 0
			st.goodStreak = 0
			if throttled {
				st.throttleStreak++
				if st.throttleStreak >= 2 && !st.throttleAlerted && !st.alerted {
					st.throttleAlerted = true
					newlyThrottled[k] = true
				}
			} else {
				st.throttleStreak = 0
			}
			if upThrottled {
				st.upThrottleStreak++
				if st.upThrottleStreak >= 2 && !st.upThrottleAlerted && !st.alerted {
					st.upThrottleAlerted = true
					newlyUpThrottled[k] = true
				}
			} else {
				st.upThrottleStreak = 0
			}
		default:
			st.goodStreak++
			st.badStreak = 0
			st.throttleStreak = 0
			st.upThrottleStreak = 0
			if (st.alerted || st.throttleAlerted || st.upThrottleAlerted) && st.goodStreak >= 2 {
				st.alerted = false
				st.throttleAlerted = false
				st.upThrottleAlerted = false
				alerts = append(alerts, Alert{
					Time: now, Kind: KindRecovered, NodeID: k.NodeID, InboundID: k.InboundID,
					Protocol: ibMeta.Protocol, Transport: ibMeta.Transport, Security: sec,
					ASN: k.ASN, Province: prov, ISP: isp,
					Success: success, P50: w.P50, P95: w.P95, EarlyDrop: early,
					RetransPct: retrans, ThrottlePct: throttle, GoodputKBps: w.GoodputKBps,
					UpRetransPct: upRetrans, UpThrottlePct: upThrottle, UpGoodputKBps: w.UpGoodputKBps,
				})
			}
		}
		active = append(active, eval{
			w: w, success: success, early: early, retrans: retrans, throttle: throttle,
			upRetrans: upRetrans, upThrottle: upThrottle,
			bad: bad, throttled: throttled, upThrottled: upThrottled,
			isp: isp, province: prov,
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
			UpRetransPct: e.upRetrans, UpThrottlePct: e.upThrottle, UpGoodputKBps: e.w.UpGoodputKBps,
			Alternatives: alts,
		})
	}
	// 4) DPI_THROTTLING: downstream retransmit loss or burst-then-throttle even when handshake is 100%.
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
			UpRetransPct: e.upRetrans, UpThrottlePct: e.upThrottle, UpGoodputKBps: e.w.UpGoodputKBps,
			Alternatives: alts,
		})
	}
	// 4b) UPLOAD_THROTTLED: asymmetric client->server upload retransmits or burst-then-throttle.
	for _, e := range active {
		k := keyOf(e.w)
		if !newlyUpThrottled[k] || handled[k] {
			continue
		}
		alts := healthyAlternatives(active, k, direct, probeScores)
		alerts = append(alerts, Alert{
			Time: now, Kind: KindUploadThrottled, NodeID: k.NodeID, InboundID: k.InboundID,
			Protocol: e.protocol, Transport: e.transport, Security: e.security,
			ASN: k.ASN, Province: e.province, ISP: e.isp,
			Success: e.success, P50: e.w.P50, P95: e.w.P95, EarlyDrop: e.early,
			RetransPct: e.retrans, ThrottlePct: e.throttle, GoodputKBps: e.w.GoodputKBps,
			UpRetransPct: e.upRetrans, UpThrottlePct: e.upThrottle, UpGoodputKBps: e.w.UpGoodputKBps,
			Alternatives: alts,
		})
	}

	// 5) Probing warnings (4h cooldown/dedup handled by notify).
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
		if hk.ASN != k.ASN || hk.Province != k.Province || hk == k || h.bad || h.throttled || h.upThrottled {
			continue
		}
		ibKey := fmt.Sprintf("%s|%d", h.w.NodeID, h.w.InboundID)
		if !direct[ibKey] {
			continue
		}
		ps := probeScores[ibKey]
		score := ScoreRoute(QualityInput{
			SuccessPct: h.success, EarlyDropPct: h.early,
			RetransPct: h.retrans, UpRetransPct: h.upRetrans,
			ThrottlePct: h.throttle, UpThrottlePct: h.upThrottle,
			P50RTT: h.w.P50, P95RTT: h.w.P95, ProbeScore: ps,
		})
		alts = append(alts, Alternative{
			NodeID: h.w.NodeID, InboundID: h.w.InboundID,
			Protocol: h.protocol, Transport: h.transport, Security: h.security,
			Score:         score,
			Success:       h.success,
			P50:           h.w.P50,
			EarlyDrop:     h.early,
			RetransPct:    h.retrans,
			ThrottlePct:   h.throttle,
			GoodputKBps:   h.w.GoodputKBps,
			UpRetransPct:  h.upRetrans,
			UpThrottlePct: h.upThrottle,
			UpGoodputKBps: h.w.UpGoodputKBps,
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
	w           storage.RouteWindow
	success     float64
	early       float64
	retrans     float64
	throttle    float64
	upRetrans   float64
	upThrottle  float64
	bad         bool
	throttled   bool
	upThrottled bool
	isp         string
	province    string
	protocol    string
	transport   string
	security    string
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
			score := ScoreRoute(QualityInput{
				SuccessPct: e.success, EarlyDropPct: e.early,
				RetransPct: e.retrans, UpRetransPct: e.upRetrans,
				ThrottlePct: e.throttle, UpThrottlePct: e.upThrottle,
				P50RTT: e.w.P50, P95RTT: e.w.P95, ProbeScore: ps,
			})
			out = append(out, storage.Ranking{
				ASN: k.asn, Province: k.province, NodeID: e.w.NodeID, InboundID: e.w.InboundID,
				Score:     score,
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
