package learning

import (
	"sort"
	"time"

	"clivpn/internal/storage"
)

// Capacity evidence states distinguish "no limit configured", "no history",
// "read failed", and "available".
const (
	CapacityAvailable      = "available"
	CapacityLimitUnknown   = "limit_unknown"
	CapacityHistoryMissing = "history_missing"
	CapacityUnreadable     = "unreadable"
)

// SummaryOptions supplies the non-persisted series used to enrich decision memory.
type SummaryOptions struct {
	// Windows are resource-level observations (one inbound identity per window).
	Windows []Window
	// AggregateWindows are explicitly aggregated per ISP; composition changes are
	// reported separately from configuration revisions.
	AggregateWindows []Window
	Faults           []FaultEvent
	Capacity         []CapacityPoint
	CapacityMetric   string
	CapacityLimit    float64
	CapacityState    string
	Now              time.Time
}

// Summary is the complete deterministic learning view: decision effectiveness,
// performance trends, recurring problems, capacity forecasts, observed infrastructure
// shifts, and explicit uncertainty/missing evidence.
type Summary struct {
	GeneratedAt       time.Time             `json:"generated_at"`
	Stats             DecisionStats         `json:"stats"`
	Trends            []TrendReport         `json:"trends,omitempty"`
	Recurring         []RecurringIssue      `json:"recurring_issues,omitempty"`
	Forecasts         []CapacityForecast    `json:"capacity_forecasts,omitempty"`
	Shifts            []InfrastructureShift `json:"infrastructure_shifts,omitempty"`
	Uncertainty       []string              `json:"uncertainty,omitempty"`
	MissingEvidence   []string              `json:"missing_evidence,omitempty"`
	EvidenceFreshness string                `json:"evidence_freshness"`
}

// BuildSummary evaluates decision memory and optional measurement series. Every result is
// deterministic for the same inputs; no result claims causation.
func BuildSummary(records []storage.DecisionMemoryRecord, opts SummaryOptions) Summary {
	now := opts.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}
	sum := Summary{
		GeneratedAt: now,
		Stats:       AnalyzeDecisionMemory(records),
	}
	if len(records) == 0 {
		sum.MissingEvidence = append(sum.MissingEvidence, "decision_memory_empty")
		sum.Uncertainty = append(sum.Uncertainty, "no previous decisions are remembered yet")
	}
	qualities := map[string]int{}
	for _, r := range records {
		qualities[r.EvidenceQuality]++
	}
	switch {
	case len(records) == 0:
		sum.EvidenceFreshness = storage.DecisionEvidenceMissing
	case qualities[storage.DecisionEvidenceStale] > 0:
		sum.EvidenceFreshness = storage.DecisionEvidenceStale
	case qualities[storage.DecisionEvidenceMissing] > 0 || qualities[storage.DecisionEvidenceUnverified] > 0:
		sum.EvidenceFreshness = storage.DecisionEvidenceUnverified
	default:
		sum.EvidenceFreshness = storage.DecisionEvidenceVerified
	}

	// Trends per ISP/objective cohort. Mixed cohorts are never merged into one series.
	groups := map[string][]Window{}
	for _, w := range opts.Windows {
		k := w.ResourceKey
		if k == "" {
			k = w.ISPFamily + "|" + w.Objective
		}
		groups[k] = append(groups[k], w)
	}
	keys := make([]string, 0, len(groups))
	for k := range groups {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	seenShift := map[string]bool{}
	for _, k := range keys {
		if len(sum.Trends) >= 8 {
			break
		}
		rep := AnalyzeWindowSeries(groups[k], TrendOptions{Now: now})
		rep.ResourceKey = k
		sum.Trends = append(sum.Trends, rep)
		for _, sh := range rep.Shifts {
			key := sh.Kind + "|" + sh.Before + "|" + sh.After + "|" + sh.At.String()
			if seenShift[key] || len(sum.Shifts) >= 12 {
				continue
			}
			seenShift[key] = true
			sum.Shifts = append(sum.Shifts, sh)
		}
	}
	if len(opts.AggregateWindows) > 0 {
		rep := AnalyzeWindowSeries(opts.AggregateWindows, TrendOptions{Now: now})
		rep.ResourceKey = "aggregate"
		sum.Trends = append(sum.Trends, rep)
		for _, sh := range rep.Shifts {
			key := sh.Kind + "|" + sh.Before + "|" + sh.After + "|" + sh.At.String()
			if seenShift[key] || len(sum.Shifts) >= 12 {
				continue
			}
			seenShift[key] = true
			sum.Shifts = append(sum.Shifts, sh)
		}
	}
	if len(opts.Windows) == 0 && len(opts.AggregateWindows) == 0 {
		sum.MissingEvidence = append(sum.MissingEvidence, "measurement_windows_empty")
	}

	sum.Recurring = DetectRecurringIssues(opts.Faults, RecurrenceOptions{})
	if len(sum.Recurring) > 12 {
		sum.Recurring = sum.Recurring[:12]
	}

	switch opts.CapacityState {
	case CapacityUnreadable:
		sum.MissingEvidence = append(sum.MissingEvidence, "capacity_history_unreadable")
	case CapacityLimitUnknown:
		sum.MissingEvidence = append(sum.MissingEvidence, "capacity_limit_unknown")
	case CapacityHistoryMissing:
		sum.MissingEvidence = append(sum.MissingEvidence, "capacity_history_empty")
	default:
		if len(opts.Capacity) > 0 {
			f := ForecastCapacity(opts.Capacity, CapacityOptions{
				Metric:        opts.CapacityMetric,
				AbsoluteLimit: opts.CapacityLimit,
			})
			sum.Forecasts = append(sum.Forecasts, f)
		} else {
			sum.MissingEvidence = append(sum.MissingEvidence, "capacity_history_empty")
		}
	}

	if sum.Stats.Pending > 0 {
		sum.Uncertainty = append(sum.Uncertainty, "pending decisions are not counted as improvements")
	}
	if sum.Stats.ImprovedUnverified > 0 {
		sum.Uncertainty = append(sum.Uncertainty, "improvements without independent post-change verification remain unverified")
	}
	if sum.Stats.RepeatedlyRejected > 0 {
		sum.Uncertainty = append(sum.Uncertainty, "repeatedly rejected recommendations should not be re-proposed without new evidence")
	}
	if len(sum.Forecasts) > 0 && sum.Forecasts[0].Verdict == ForecastInconclusive {
		sum.Uncertainty = append(sum.Uncertainty, "capacity projection is inconclusive and must not be used as a provisioning trigger")
	}
	sum.MissingEvidence = dedupe(sum.MissingEvidence)
	return sum
}

func dedupe(xs []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, x := range xs {
		if x == "" || seen[x] {
			continue
		}
		seen[x] = true
		out = append(out, x)
	}
	return out
}
