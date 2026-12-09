package learning

import (
	"fmt"
	"sort"
	"strings"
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

// CohortCoverage accounts for bounded cohort analysis. Omitted cohorts were not
// analyzed on this page; they are never reported as missing measurements.
type CohortCoverage struct {
	Total     int    `json:"total"`
	Included  int    `json:"included"`
	Omitted   int    `json:"omitted"`
	Page      int    `json:"page"`
	PageSize  int    `json:"page_size"`
	Selection string `json:"selection"`
	// Aggregate series are bounded separately from cohort pagination.
	AggregateTotal    int `json:"aggregate_total"`
	AggregateIncluded int `json:"aggregate_included"`
	AggregateOmitted  int `json:"aggregate_omitted"`
}

// SummaryOptions supplies the non-persisted series used to enrich decision memory.
type SummaryOptions struct {
	// CohortPage and CohortPageSize select a deterministic page of resource series.
	// The default page size keeps AI payloads bounded.
	CohortPage     int
	CohortPageSize int
	// Windows are resource-level observations (one inbound identity per window).
	Windows []Window
	// AggregateWindows are explicitly aggregated per ISP; composition changes are
	// reported separately from configuration revisions.
	AggregateWindows []Window
	// WindowCoverage accounts for windows omitted by the global sampling cap.
	WindowCoverage WindowSamplingCoverage
	Faults         []FaultEvent
	Capacity       []CapacityPoint
	// CapacitySeries are per-node, per-metric histories. When present they replace the
	// legacy single Capacity slice so unrelated nodes are never one time series.
	CapacitySeries []CapacitySeries
	CapacityMetric string
	CapacityLimit  float64
	CapacityState  string
	Now            time.Time
}

// Summary is the complete deterministic learning view: decision effectiveness,
// performance trends, recurring problems, capacity forecasts, observed infrastructure
// shifts, and explicit uncertainty/missing evidence.
type Summary struct {
	GeneratedAt       time.Time              `json:"generated_at"`
	Stats             DecisionStats          `json:"stats"`
	CohortCoverage    CohortCoverage         `json:"cohort_coverage"`
	WindowCoverage    WindowSamplingCoverage `json:"window_coverage"`
	Trends            []TrendReport          `json:"trends,omitempty"`
	Recurring         []RecurringIssue       `json:"recurring_issues,omitempty"`
	Forecasts         []CapacityForecast     `json:"capacity_forecasts,omitempty"`
	Shifts            []InfrastructureShift  `json:"infrastructure_shifts,omitempty"`
	Uncertainty       []string               `json:"uncertainty,omitempty"`
	MissingEvidence   []string               `json:"missing_evidence,omitempty"`
	EvidenceFreshness string                 `json:"evidence_freshness"`
}

// BuildSummary evaluates decision memory and optional measurement series. Every result is
// deterministic for the same inputs; no result claims causation.
func BuildSummary(records []storage.DecisionMemoryRecord, opts SummaryOptions) Summary {
	now := opts.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}
	sum := Summary{
		GeneratedAt:    now,
		Stats:          AnalyzeDecisionMemory(records),
		WindowCoverage: opts.WindowCoverage,
	}
	if opts.WindowCoverage.OmittedBySampleLimit > 0 {
		sum.Uncertainty = append(sum.Uncertainty,
			fmt.Sprintf("%d measurement window(s) omitted by the global sampling limit; this is not missing evidence",
				opts.WindowCoverage.OmittedBySampleLimit))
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
		// One analytical series per full cohort: the same inbound seen through
		// different ISPs, objectives, or workloads must never be compared together.
		k := strings.Join([]string{
			strings.TrimSpace(w.ResourceKey),
			strings.ToUpper(strings.TrimSpace(w.ISPFamily)),
			strings.TrimSpace(w.Objective),
			strings.TrimSpace(w.WorkloadID),
		}, "|")
		groups[k] = append(groups[k], w)
	}
	keys := make([]string, 0, len(groups))
	for k := range groups {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	pageSize := opts.CohortPageSize
	if pageSize <= 0 {
		pageSize = 8
	}
	if pageSize > 32 {
		pageSize = 32
	}
	page := opts.CohortPage
	if page < 0 {
		page = 0
	}
	startIdx := page * pageSize
	if startIdx > len(keys) {
		startIdx = len(keys)
	}
	endIdx := startIdx + pageSize
	if endIdx > len(keys) {
		endIdx = len(keys)
	}
	included := keys[startIdx:endIdx]
	sum.CohortCoverage = CohortCoverage{
		Total: len(keys), Included: len(included), Omitted: len(keys) - len(included),
		Page: page, PageSize: pageSize,
		Selection: "resource series sorted ascending by resource|ISP|objective|workload; page = index * page_size",
	}
	seenShift := map[string]bool{}
	for _, k := range included {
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
		aggGroups := map[string][]Window{}
		for _, w := range opts.AggregateWindows {
			k := strings.ToUpper(strings.TrimSpace(w.ISPFamily)) + "|" + strings.TrimSpace(w.WorkloadID)
			aggGroups[k] = append(aggGroups[k], w)
		}
		aggKeys := make([]string, 0, len(aggGroups))
		for k := range aggGroups {
			aggKeys = append(aggKeys, k)
		}
		sort.Strings(aggKeys)
		const maxAggregateSeries = 4
		sum.CohortCoverage.AggregateTotal = len(aggKeys)
		for _, k := range aggKeys {
			if sum.CohortCoverage.AggregateIncluded >= maxAggregateSeries {
				break
			}
			sum.CohortCoverage.AggregateIncluded++
			rep := AnalyzeWindowSeries(aggGroups[k], TrendOptions{Now: now})
			rep.ResourceKey = "aggregate|" + k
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
	}
	if len(opts.Windows) == 0 && len(opts.AggregateWindows) == 0 {
		sum.MissingEvidence = append(sum.MissingEvidence, "measurement_windows_empty")
	}

	sum.Recurring = DetectRecurringIssues(opts.Faults, RecurrenceOptions{})
	if len(sum.Recurring) > 12 {
		sum.Recurring = sum.Recurring[:12]
	}

	switch {
	case len(opts.CapacitySeries) > 0:
		for _, cs := range opts.CapacitySeries {
			// Never generate a forecast from fewer than three comparable points.
			if len(cs.Points) < 3 {
				continue
			}
			if len(sum.Forecasts) >= 8 {
				break
			}
			f := ForecastCapacity(cs.Points, CapacityOptions{
				Metric:        cs.Metric,
				AbsoluteLimit: opts.CapacityLimit,
			})
			f.ResourceID = cs.NodeID
			sum.Forecasts = append(sum.Forecasts, f)
		}
		if len(sum.Forecasts) == 0 {
			sum.MissingEvidence = append(sum.MissingEvidence, "capacity_series_insufficient")
		}
	case opts.CapacityState == CapacityUnreadable:
		sum.MissingEvidence = append(sum.MissingEvidence, "capacity_history_unreadable")
	case opts.CapacityState == CapacityLimitUnknown:
		sum.MissingEvidence = append(sum.MissingEvidence, "capacity_limit_unknown")
	case opts.CapacityState == CapacityHistoryMissing:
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
	if len(sum.Forecasts) > 0 {
		sum.Uncertainty = append(sum.Uncertainty,
			"host capacity is management-plane resource pressure, not a user's maximum connection speed")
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
	sum.CohortCoverage.AggregateOmitted = sum.CohortCoverage.AggregateTotal - sum.CohortCoverage.AggregateIncluded
	if sum.CohortCoverage.AggregateOmitted > 0 {
		sum.Uncertainty = append(sum.Uncertainty,
			fmt.Sprintf("%d aggregate series omitted by the bounded analysis limit; this is not missing evidence",
				sum.CohortCoverage.AggregateOmitted))
	}
	sum.MissingEvidence = dedupe(sum.MissingEvidence)
	sum.Uncertainty = dedupe(sum.Uncertainty)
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
