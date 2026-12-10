package learning

import (
	"fmt"
	"math"
	"sort"
	"strings"
	"time"
)

// Trend directions. A direction is an observed pattern, not a root cause.
const (
	DirectionImproving    = "improving"
	DirectionDeclining    = "declining"
	DirectionStable       = "stable"
	DirectionInconclusive = "inconclusive"
)

// Capacity forecast verdicts.
const (
	ForecastStable       = "stable"
	ForecastGrowing      = "growing"
	ForecastSaturated    = "saturated"
	ForecastInconclusive = "inconclusive"
)

// TrendOptions bounds long-term trend detection.
type TrendOptions struct {
	MinWindows       int
	MinChangePct     float64
	MinMonotonicity  float64
	MaxGap           time.Duration
	MaxDispersionPct float64
	Now              time.Time
}

func (o TrendOptions) normalized() TrendOptions {
	if o.MinWindows <= 0 {
		o.MinWindows = 4
	}
	if o.MinChangePct <= 0 {
		o.MinChangePct = 15
	}
	if o.MinMonotonicity <= 0 {
		o.MinMonotonicity = 0.7
	}
	if o.MaxDispersionPct <= 0 {
		o.MaxDispersionPct = 35
	}
	if o.Now.IsZero() {
		o.Now = time.Now().UTC()
	}
	return o
}

// MetricTrend is one deterministic metric trend with explicit uncertainty.
type MetricTrend struct {
	Metric     string  `json:"metric"`
	Windows    int     `json:"windows"`
	FirstValue float64 `json:"first_value"`
	LastValue  float64 `json:"last_value"`
	// ChangePct is only meaningful when ChangePctDefined is true. A zero baseline
	// yields an undefined relative change and a reported absolute change instead.
	ChangePct        float64 `json:"change_pct"`
	ChangePctDefined bool    `json:"change_pct_defined"`
	AbsoluteChange   float64 `json:"absolute_change"`
	// AbsoluteThreshold is the metric-specific significance floor used when a relative
	// change is undefined (zero baseline).
	AbsoluteThreshold float64 `json:"absolute_significance_threshold,omitempty"`
	SlopePerDay       float64 `json:"slope_per_day"`
	Monotonicity      float64 `json:"monotonicity"`
	DispersionPct     float64 `json:"dispersion_pct"`
	Direction         string  `json:"direction"`
	Uncertainty       string  `json:"uncertainty"`
	Causality         string  `json:"causality"`
}

// InfrastructureShift records an observed step change between adjacent windows.
type InfrastructureShift struct {
	ResourceKey string    `json:"resource_key,omitempty"`
	Kind        string    `json:"kind"`
	Before      string    `json:"before,omitempty"`
	After       string    `json:"after,omitempty"`
	At          time.Time `json:"at,omitempty"`
	Description string    `json:"description"`
}

// TrendReport is the full long-term analysis for one resource series.
type TrendReport struct {
	ResourceKey     string                `json:"resource_key,omitempty"`
	Segments        int                   `json:"segments"`
	Metrics         []MetricTrend         `json:"metrics,omitempty"`
	Shifts          []InfrastructureShift `json:"shifts,omitempty"`
	MissingEvidence []string              `json:"missing_evidence,omitempty"`
	Uncertainty     []string              `json:"uncertainty,omitempty"`
	Causality       string                `json:"causality"`
}

// theilSenSlope returns the median pairwise slope (robust against peaks and outliers).
func theilSenSlope(points []CapacityPoint) float64 {
	var slopes []float64
	for i := 0; i < len(points); i++ {
		for j := i + 1; j < len(points); j++ {
			dt := points[j].At.Sub(points[i].At).Hours() / 24
			if dt <= 0 {
				continue
			}
			slopes = append(slopes, (points[j].Observed-points[i].Observed)/dt)
		}
	}
	if len(slopes) == 0 {
		return 0
	}
	sort.Float64s(slopes)
	return median(slopes)
}

func joinNote(existing, note string) string {
	if existing == "" {
		return note
	}
	return existing + "; " + note
}

func median(sorted []float64) float64 {
	if len(sorted) == 0 {
		return 0
	}
	if len(sorted)%2 == 1 {
		return sorted[len(sorted)/2]
	}
	return (sorted[len(sorted)/2-1] + sorted[len(sorted)/2]) / 2
}

func quantile(sorted []float64, q float64) float64 {
	if len(sorted) == 0 {
		return 0
	}
	if q <= 0 {
		return sorted[0]
	}
	if q >= 1 {
		return sorted[len(sorted)-1]
	}
	idx := q * float64(len(sorted)-1)
	lo := int(math.Floor(idx))
	hi := int(math.Ceil(idx))
	if lo == hi {
		return sorted[lo]
	}
	frac := idx - float64(lo)
	return sorted[lo]*(1-frac) + sorted[hi]*frac
}

// monotonicity is the share of pairs that move in the dominant direction.
func monotonicity(values []float64) float64 {
	pos, neg := 0, 0
	for i := 0; i < len(values); i++ {
		for j := i + 1; j < len(values); j++ {
			switch {
			case values[j] > values[i]:
				pos++
			case values[j] < values[i]:
				neg++
			}
		}
	}
	total := pos + neg
	if total == 0 {
		return 0
	}
	return float64(maxInt(pos, neg)) / float64(total)
}

func dispersionPct(values []float64) float64 {
	if len(values) < 2 {
		return 0
	}
	var sum float64
	for _, v := range values {
		sum += v
	}
	mean := sum / float64(len(values))
	if mean == 0 {
		return 0
	}
	var sq float64
	for _, v := range values {
		sq += (v - mean) * (v - mean)
	}
	return math.Sqrt(sq/float64(len(values))) / math.Abs(mean) * 100
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}

// AnalyzeWindowSeries detects long-term deterioration and capacity trends within the
// latest configuration-revision segment. Older segments are never compared across a
// revision change; they are reported as observed shifts instead.
func AnalyzeWindowSeries(windows []Window, opts TrendOptions) TrendReport {
	opts = opts.normalized()
	rep := TrendReport{Segments: 1, Causality: CausalityNotEstablished}
	if len(windows) == 0 {
		rep.MissingEvidence = append(rep.MissingEvidence, "no_measurement_windows")
		return rep
	}
	SortWindows(windows)

	// Split only on changes that are comparable-breaking and evidenced. A change in the
	// set of contributing inbounds is a composition change, not configuration drift, and a
	// mixed/unknown revision is never reported as a confirmed revision change.
	start := 0
	for i := 1; i < len(windows); i++ {
		prev, cur := windows[i-1], windows[i]
		switch {
		case prev.ISPFamily != cur.ISPFamily || prev.Objective != cur.Objective || prev.WorkloadID != cur.WorkloadID:
			rep.Shifts = append(rep.Shifts, InfrastructureShift{
				Kind:        "measurement_scope_changed",
				Before:      prev.ISPFamily + "/" + prev.Objective + "/" + prev.WorkloadID,
				After:       cur.ISPFamily + "/" + cur.Objective + "/" + cur.WorkloadID,
				At:          cur.Start,
				Description: "measurement context changed; windows are not comparable",
			})
			start = i
			rep.Segments++
		case prev.InboundCount != cur.InboundCount:
			rep.Shifts = append(rep.Shifts, InfrastructureShift{
				Kind:        "sample_composition_changed",
				Before:      fmt.Sprintf("%d_inbounds", prev.InboundCount),
				After:       fmt.Sprintf("%d_inbounds", cur.InboundCount),
				At:          cur.Start,
				Description: "participating inbound composition changed; this is not a configuration revision change",
			})
			start = i
			rep.Segments++
		case prev.RevisionSource == RevisionSourceMixedComposition || cur.RevisionSource == RevisionSourceMixedComposition:
			rep.Uncertainty = append(rep.Uncertainty, "mixed configuration revision present; not interpreted as confirmed drift")
		case prev.RevisionSource == RevisionSourceHistory && cur.RevisionSource == RevisionSourceHistory &&
			prev.ConfigRevision != "" && cur.ConfigRevision != "" && prev.ConfigRevision != cur.ConfigRevision:
			rep.Shifts = append(rep.Shifts, InfrastructureShift{
				Kind:        "config_revision_changed",
				Before:      prev.ConfigRevision,
				After:       cur.ConfigRevision,
				At:          cur.Start,
				Description: "configuration revision changed; windows before and after are not comparable",
			})
			start = i
			rep.Segments++
		case prev.ConfigRevision != cur.ConfigRevision:
			rep.Uncertainty = append(rep.Uncertainty, "configuration revision unresolved for part of the series; not interpreted as drift")
		}
	}
	segment := windows[start:]
	var sawRevisionHistory, sawUnresolvedAttribution bool
	for _, w := range segment {
		if w.RevisionSource == RevisionSourceHistory {
			sawRevisionHistory = true
		}
		if w.Attribution == "unresolved_attribution" || w.Attribution == "mixed" {
			sawUnresolvedAttribution = true
		}
	}
	if sawRevisionHistory {
		rep.Uncertainty = append(rep.Uncertainty,
			"configuration revisions are bound from observations at or before each window; they are not proof of the live configuration at measurement time")
	}
	if sawUnresolvedAttribution {
		rep.Uncertainty = append(rep.Uncertainty,
			"route attribution is unresolved for part of the series; node identity is a local observation, not verified resource ownership")
	}
	if len(segment) < opts.MinWindows {
		rep.MissingEvidence = append(rep.MissingEvidence, fmt.Sprintf("insufficient_windows:%d<%d", len(segment), opts.MinWindows))
		rep.Uncertainty = append(rep.Uncertainty, "trend declared inconclusive rather than extrapolated from too few windows")
		return rep
	}

	type metricSpec struct {
		name         string
		get          func(Window) (float64, bool)
		inverse      bool // higher is worse
		absThreshold float64
	}
	specs := []metricSpec{
		{"success_rate", func(w Window) (float64, bool) { return w.SuccessRate(), w.Attempts > 0 }, false, 0.05},
		{"early_disconnect_rate", func(w Window) (float64, bool) { return w.EarlyDisconnectRate, w.Attempts > 0 }, true, 0.10},
		{"download_mbps", func(w Window) (float64, bool) { return w.DownloadMbps, w.DownloadMbps > 0 }, false, 5},
		{"upload_mbps", func(w Window) (float64, bool) { return w.UploadMbps, w.UploadMbps > 0 }, false, 5},
		{"p95_rtt_ms", func(w Window) (float64, bool) { return w.P95RTTMs, w.P95RTTMs > 0 }, true, 50},
		{"retransmission_rate", func(w Window) (float64, bool) {
			return w.RetransmissionRate, w.RetransmissionMeasured || w.TCPDataPkts > 0 || w.RetransmissionRate > 0
		}, true, 0.02},
	}
	for _, spec := range specs {
		var pts []CapacityPoint
		for _, w := range segment {
			if v, ok := spec.get(w); ok && !math.IsNaN(v) && !math.IsInf(v, 0) {
				pts = append(pts, CapacityPoint{At: w.End, Observed: v})
			}
		}
		if len(pts) < opts.MinWindows {
			rep.MissingEvidence = append(rep.MissingEvidence, spec.name+"_windows_missing")
			continue
		}
		values := make([]float64, len(pts))
		for i, p := range pts {
			values[i] = p.Observed
		}
		mt := MetricTrend{
			Metric:        spec.name,
			Windows:       len(pts),
			FirstValue:    values[0],
			LastValue:     values[len(values)-1],
			SlopePerDay:   theilSenSlope(pts),
			Monotonicity:  monotonicity(values),
			DispersionPct: dispersionPct(values),
			Causality:     CausalityNotEstablished,
		}
		mt.AbsoluteChange = mt.LastValue - mt.FirstValue
		mt.AbsoluteThreshold = spec.absThreshold
		if mt.FirstValue != 0 {
			mt.ChangePct = (mt.LastValue/mt.FirstValue - 1) * 100
			mt.ChangePctDefined = true
		} else {
			mt.Uncertainty = "relative change is undefined for a zero baseline; absolute change is reported"
		}
		// Significance is metric-specific. A zero baseline never turns an arbitrary
		// absolute movement into a synthetic 100% relative signal.
		significant := false
		direction := ""
		switch {
		case mt.ChangePctDefined:
			significant = math.Abs(mt.ChangePct) >= opts.MinChangePct
			switch {
			case mt.ChangePct < 0:
				direction = DirectionDeclining
			case mt.ChangePct > 0:
				direction = DirectionImproving
			}
		case mt.AbsoluteChange != 0:
			significant = math.Abs(mt.AbsoluteChange) >= spec.absThreshold
			if mt.AbsoluteChange < 0 {
				direction = DirectionDeclining
			} else {
				direction = DirectionImproving
			}
			if !significant {
				mt.Uncertainty = joinNote(mt.Uncertainty,
					fmt.Sprintf("absolute change %.4f is below the %s significance threshold %.4f", mt.AbsoluteChange, spec.name, spec.absThreshold))
			}
		}
		if spec.inverse && direction != "" {
			if direction == DirectionImproving {
				direction = DirectionDeclining
			} else {
				direction = DirectionImproving
			}
		}
		switch {
		case direction == "" || !significant || mt.Monotonicity < opts.MinMonotonicity:
			mt.Direction = DirectionInconclusive
			mt.Uncertainty = joinNote(mt.Uncertainty,
				fmt.Sprintf("monotonicity %.2f or signal significance does not clear the evidence gate", mt.Monotonicity))
		case direction == DirectionDeclining:
			mt.Direction = DirectionDeclining
			mt.Uncertainty = joinNote(mt.Uncertainty, "decline observed across windows; cause not established")
		default:
			mt.Direction = DirectionImproving
			mt.Uncertainty = joinNote(mt.Uncertainty, "improvement observed across windows; cause not established")
		}
		// Perfect monotonicity is strong evidence even when the levels span a wide
		// range (for example a success-rate ramp from zero).
		if mt.DispersionPct > opts.MaxDispersionPct && mt.Direction != DirectionInconclusive && mt.Monotonicity < 0.9 {
			mt.Direction = DirectionInconclusive
			mt.Uncertainty = joinNote(mt.Uncertainty,
				fmt.Sprintf("dispersion %.1f%% exceeds the %.1f%% stability limit", mt.DispersionPct, opts.MaxDispersionPct))
		}
		rep.Metrics = append(rep.Metrics, mt)
	}
	rep.Shifts = append(rep.Shifts, DetectInfrastructureShift(segment)...)
	if len(rep.Shifts) > 12 {
		rep.Shifts = rep.Shifts[:12]
	}
	return rep
}

// CapacityPoint is one observed load value at a time, optionally with a known capacity.
type CapacityPoint struct {
	At       time.Time `json:"at"`
	Observed float64   `json:"observed"`
	Capacity float64   `json:"capacity,omitempty"`
}

// CapacityOptions bounds capacity forecasting.
type CapacityOptions struct {
	Metric         string
	ThresholdPct   float64
	AbsoluteLimit  float64
	MinPoints      int
	MaxHorizonDays float64
	Now            time.Time
}

// CapacityForecast is a documented, uncertainty-bounded capacity projection.
type CapacityForecast struct {
	// ResourceID identifies the node whose history was analyzed. It is never shared
	// across nodes.
	ResourceID      string     `json:"resource_id,omitempty"`
	Metric          string     `json:"metric"`
	Verdict         string     `json:"verdict"`
	Points          int        `json:"points"`
	Current         float64    `json:"current"`
	Threshold       float64    `json:"threshold"`
	SlopePerDay     float64    `json:"slope_per_day"`
	DaysToThreshold float64    `json:"days_to_threshold"`
	RangeDays       [2]float64 `json:"range_days"`
	Assumptions     []string   `json:"assumptions"`
	Uncertainty     []string   `json:"uncertainty,omitempty"`
	MissingEvidence []string   `json:"missing_evidence,omitempty"`
	Causality       string     `json:"causality"`
}

// ForecastCapacity projects when observed load may reach a threshold using a robust
// linear local trend. It documents every assumption and treats too little history as
// inconclusive instead of extrapolating.
func ForecastCapacity(points []CapacityPoint, opts CapacityOptions) CapacityForecast {
	metric := opts.Metric
	if metric == "" {
		metric = "observed_load"
	}
	f := CapacityForecast{
		Metric:    metric,
		Causality: CausalityNotEstablished,
		Assumptions: []string{
			"local trend is approximately linear over the forecast horizon",
			"capacity and workload mix stay constant",
			"observations are comparable and drawn from independent windows",
			"a projection is not a causal prediction",
		},
	}
	minPoints := opts.MinPoints
	if minPoints <= 0 {
		minPoints = 3
	}
	valid := make([]CapacityPoint, 0, len(points))
	for _, p := range points {
		if p.At.IsZero() || math.IsNaN(p.Observed) || math.IsInf(p.Observed, 0) {
			continue
		}
		valid = append(valid, p)
	}
	sort.SliceStable(valid, func(i, j int) bool { return valid[i].At.Before(valid[j].At) })
	f.Points = len(valid)
	if len(valid) < minPoints {
		f.Verdict = ForecastInconclusive
		f.MissingEvidence = append(f.MissingEvidence, fmt.Sprintf("insufficient_history:%d<%d", len(valid), minPoints))
		return f
	}
	f.Current = valid[len(valid)-1].Observed
	threshold := opts.AbsoluteLimit
	if threshold <= 0 {
		cap := valid[len(valid)-1].Capacity
		if cap <= 0 {
			f.Verdict = ForecastInconclusive
			f.MissingEvidence = append(f.MissingEvidence, "capacity_limit_unknown")
			return f
		}
		pct := opts.ThresholdPct
		if pct <= 0 {
			pct = 80
		}
		threshold = cap * pct / 100
	}
	f.Threshold = threshold
	f.SlopePerDay = theilSenSlope(valid)

	var slopes []float64
	for i := 0; i < len(valid); i++ {
		for j := i + 1; j < len(valid); j++ {
			dt := valid[j].At.Sub(valid[i].At).Hours() / 24
			if dt > 0 {
				slopes = append(slopes, (valid[j].Observed-valid[i].Observed)/dt)
			}
		}
	}
	sort.Float64s(slopes)
	if f.Current >= threshold {
		f.Verdict = ForecastSaturated
		f.DaysToThreshold = 0
		return f
	}
	if f.SlopePerDay <= 0 {
		f.Verdict = ForecastStable
		f.Uncertainty = append(f.Uncertainty, "no positive growth observed; a decreasing trend is not evidence that capacity is sufficient")
		return f
	}
	f.Verdict = ForecastGrowing
	f.DaysToThreshold = (threshold - f.Current) / f.SlopePerDay
	// Steeper positive slopes reach the limit sooner (pessimistic); flatter slopes later.
	var positive []float64
	for _, s := range slopes {
		if s > 0 {
			positive = append(positive, s)
		}
	}
	hasRange := false
	if len(positive) >= 2 {
		slow := quantile(positive, 0.25)
		fast := quantile(positive, 0.75)
		lo := (threshold - f.Current) / fast
		hi := (threshold - f.Current) / slow
		if lo > hi {
			lo, hi = hi, lo
		}
		// The interval must always contain the central estimate it qualifies.
		if lo > f.DaysToThreshold {
			lo = f.DaysToThreshold
		}
		if hi < f.DaysToThreshold {
			hi = f.DaysToThreshold
		}
		f.RangeDays = [2]float64{lo, hi}
		hasRange = true
		f.Uncertainty = append(f.Uncertainty, fmt.Sprintf("projection range [%.1f, %.1f] days depends on slope dispersion", lo, hi))
	} else {
		f.Uncertainty = append(f.Uncertainty, "projection range unavailable: too few positive slopes")
	}

	// A forecast may not extrapolate far beyond the history it was fitted on.
	spanDays := 0.0
	if len(valid) > 1 {
		spanDays = valid[len(valid)-1].At.Sub(valid[0].At).Hours() / 24
	}
	if spanDays < 0.25 { // less than six hours
		f.Verdict = ForecastInconclusive
		f.DaysToThreshold = 0
		if hasRange {
			f.RangeDays = [2]float64{}
		}
		f.Uncertainty = append(f.Uncertainty,
			fmt.Sprintf("insufficient time coverage for a forecast (observed span %.2f days, need at least 0.25)", spanDays))
		return f
	}
	if f.DaysToThreshold > 3*spanDays {
		f.Verdict = ForecastInconclusive
		f.Uncertainty = append(f.Uncertainty,
			fmt.Sprintf("projected horizon %.1f days exceeds 3x the observed span %.1f days", f.DaysToThreshold, spanDays))
		f.DaysToThreshold = 0
		if hasRange {
			f.RangeDays = [2]float64{}
		}
		return f
	}
	if opts.MaxHorizonDays > 0 && f.DaysToThreshold > opts.MaxHorizonDays {
		f.Verdict = ForecastInconclusive
		f.Uncertainty = append(f.Uncertainty, fmt.Sprintf("projected horizon %.1f days exceeds the %.1f day confidence limit", f.DaysToThreshold, opts.MaxHorizonDays))
	}
	return f
}

// DetectInfrastructureShift reports observed step changes between adjacent windows.
// It describes what changed, never why.
func DetectInfrastructureShift(windows []Window) []InfrastructureShift {
	if len(windows) < 2 {
		return nil
	}
	SortWindows(windows)
	var shifts []InfrastructureShift
	add := func(s InfrastructureShift) {
		if len(shifts) < 12 {
			shifts = append(shifts, s)
		}
	}
	for i := 1; i < len(windows); i++ {
		prev, cur := windows[i-1], windows[i]
		if prev.ISPFamily != cur.ISPFamily || prev.Objective != cur.Objective || prev.WorkloadID != cur.WorkloadID {
			add(InfrastructureShift{Kind: "measurement_scope_changed", Before: prev.ISPFamily + "/" + prev.Objective + "/" + prev.WorkloadID, After: cur.ISPFamily + "/" + cur.Objective + "/" + cur.WorkloadID, At: cur.Start, Description: "measurement context changed; windows are not comparable"})
			continue
		}
		if prev.InboundCount != cur.InboundCount {
			add(InfrastructureShift{Kind: "sample_composition_changed", Before: fmt.Sprintf("%d_inbounds", prev.InboundCount), After: fmt.Sprintf("%d_inbounds", cur.InboundCount), At: cur.Start, Description: "participating inbound composition changed; not configuration drift"})
			continue
		}
		if prev.RevisionSource == RevisionSourceHistory && cur.RevisionSource == RevisionSourceHistory &&
			prev.ConfigRevision != "" && cur.ConfigRevision != "" && prev.ConfigRevision != cur.ConfigRevision {
			add(InfrastructureShift{Kind: "config_revision_changed", Before: prev.ConfigRevision, After: cur.ConfigRevision, At: cur.Start, Description: "configuration revision changed; cause unknown"})
		}
		ps, cs := prev.SuccessRate(), cur.SuccessRate()
		if ps >= 0 && cs >= 0 && math.Abs(cs-ps) >= 0.10 {
			add(InfrastructureShift{Kind: "success_rate_step", Before: fmt.Sprintf("%.3f", ps), After: fmt.Sprintf("%.3f", cs), At: cur.Start, Description: "success rate moved by at least 10 points; cause unknown"})
		}
		if prev.RetransmissionRate > 0 && math.Abs(cur.RetransmissionRate-prev.RetransmissionRate) >= 0.10 {
			add(InfrastructureShift{Kind: "retransmission_step", Before: fmt.Sprintf("%.3f", prev.RetransmissionRate), After: fmt.Sprintf("%.3f", cur.RetransmissionRate), At: cur.Start, Description: "retransmission rate moved by at least 10 points; cause unknown"})
		}
		if prev.DownloadMbps > 0 && math.Abs(relativePct(prev.DownloadMbps, cur.DownloadMbps)) >= 50 {
			pct, _, abs := relativeChange(prev.DownloadMbps, cur.DownloadMbps)
			add(InfrastructureShift{
				Kind:        "download_step",
				Before:      fmt.Sprintf("%.1f", prev.DownloadMbps),
				After:       fmt.Sprintf("%.1f", cur.DownloadMbps),
				At:          cur.Start,
				Description: fmt.Sprintf("download throughput stepped %.1f%% (%+.2f Mbps from %.2f to %.2f Mbps); cause unknown", pct, abs, prev.DownloadMbps, cur.DownloadMbps),
			})
		}
	}
	return shifts
}

// FaultEvent is one classified fault occurrence used for recurrence analysis.
type FaultEvent struct {
	Category    string    `json:"category"`
	ResourceKey string    `json:"resource_key,omitempty"`
	At          time.Time `json:"at"`
}

// RecurrenceOptions bounds recurrence classification.
type RecurrenceOptions struct {
	MinOccurrences     int
	MinDistinctDays    int
	MinDistinctWindows int
	WindowDuration     time.Duration
}

// RecurringIssue separates a recurring problem from clustered temporary noise.
type RecurringIssue struct {
	Category        string    `json:"category"`
	ResourceKey     string    `json:"resource_key,omitempty"`
	Occurrences     int       `json:"occurrences"`
	DistinctDays    int       `json:"distinct_days"`
	DistinctWindows int       `json:"distinct_windows"`
	Recurring       bool      `json:"recurring"`
	LatestAt        time.Time `json:"latest_at,omitempty"`
}

// DetectRecurringIssues groups fault events and requires occurrences spread across
// distinct days or windows before calling an issue recurring. A burst inside one window
// stays classified as temporary noise.
func DetectRecurringIssues(events []FaultEvent, opts RecurrenceOptions) []RecurringIssue {
	if opts.MinOccurrences <= 0 {
		opts.MinOccurrences = 3
	}
	if opts.MinDistinctDays <= 0 {
		opts.MinDistinctDays = 2
	}
	if opts.MinDistinctWindows <= 0 {
		opts.MinDistinctWindows = 3
	}
	if opts.WindowDuration <= 0 {
		opts.WindowDuration = time.Hour
	}
	type acc struct {
		count   int
		days    map[string]bool
		windows map[int64]bool
		latest  time.Time
	}
	groups := map[string]*acc{}
	for _, ev := range events {
		cat := ev.Category
		if cat == "" {
			cat = "unknown"
		}
		k := cat + "|" + ev.ResourceKey
		a := groups[k]
		if a == nil {
			a = &acc{days: map[string]bool{}, windows: map[int64]bool{}}
			groups[k] = a
		}
		a.count++
		if !ev.At.IsZero() {
			a.days[ev.At.UTC().Format("2006-01-02")] = true
			a.windows[ev.At.UTC().Truncate(opts.WindowDuration).Unix()] = true
			if ev.At.After(a.latest) {
				a.latest = ev.At
			}
		}
	}
	out := make([]RecurringIssue, 0, len(groups))
	for k, a := range groups {
		parts := strings.SplitN(k, "|", 2)
		resource := ""
		if len(parts) > 1 {
			resource = parts[1]
		}
		ri := RecurringIssue{
			Category:        parts[0],
			ResourceKey:     resource,
			Occurrences:     a.count,
			DistinctDays:    len(a.days),
			DistinctWindows: len(a.windows),
			LatestAt:        a.latest,
		}
		ri.Recurring = a.count >= opts.MinOccurrences && (len(a.days) >= opts.MinDistinctDays || len(a.windows) >= opts.MinDistinctWindows)
		out = append(out, ri)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Occurrences != out[j].Occurrences {
			return out[i].Occurrences > out[j].Occurrences
		}
		if out[i].Category != out[j].Category {
			return out[i].Category < out[j].Category
		}
		return out[i].ResourceKey < out[j].ResourceKey
	})
	return out
}
