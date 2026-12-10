package main

import (
	"flag"
	"fmt"
	"io"
	"strings"
	"time"

	"clivpn/internal/learning"
	"clivpn/internal/storage"
)

func runLearningCLI(out io.Writer, args []string) error {
	const usage = "usage: clivpn learning <summary|decisions|trends|forecast|sync> [--json] [--limit N] [--since-hours H] [--isp FAMILY] [--resource KEY] [--capacity MBPS] [--cohort-page N] [--cohort-page-size N]\n"
	if len(args) == 0 {
		args = []string{"summary"}
	}
	sub := args[0]
	if isHelpArg(sub) {
		_, _ = io.WriteString(out, usage)
		return nil
	}
	fs := flag.NewFlagSet("learning "+sub, flag.ContinueOnError)
	fs.SetOutput(out)
	cfgFlag := fs.String("config", "", "config path")
	jsonOut := fs.Bool("json", false, "output JSON")
	limit := fs.Int("limit", 25, "max decision rows")
	sinceHours := fs.Int("since-hours", 24, "lookback window in hours for measurement trends")
	isp := fs.String("isp", "", "ISP cohort filter")
	resource := fs.String("resource", "", "resource key filter")
	capacity := fs.Float64("capacity", 0, "capacity limit in Mbps for forecasting (0 = unknown)")
	cohortPage := fs.Int("cohort-page", 0, "0-based cohort page index")
	cohortPageSize := fs.Int("cohort-page-size", 8, "cohorts per page (1..32)")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	if *cohortPage < 0 {
		return fmt.Errorf("--cohort-page must be >= 0")
	}
	if *cohortPageSize < 1 || *cohortPageSize > 32 {
		return fmt.Errorf("--cohort-page-size must be between 1 and 32")
	}

	cfg, st, err := loadAIOConfigAndStore(*cfgFlag)
	if err != nil {
		return err
	}
	defer st.Close()
	now := time.Now().UTC()
	syncRes, syncErr := learning.SyncDecisionMemory(st, cfg.Objective(), now)
	if syncErr != nil {
		return syncErr
	}
	_ = st.PruneDecisionMemory(5000)

	switch sub {
	case "sync":
		if *jsonOut {
			return writeJSONOut(out, syncRes)
		}
		fmt.Fprintf(out, "decision memory sync: scanned=%d upserted=%d skipped=%d errors=%s\n",
			syncRes.Scanned, syncRes.Upserted, syncRes.Skipped, strings.Join(syncRes.Errors, ","))
		return nil

	case "decisions":
		recs, err := st.ListDecisionMemory(storage.DecisionMemoryFilter{
			ResourceKey: *resource, ISPFamily: *isp, Limit: *limit,
		})
		if err != nil {
			return err
		}
		if *jsonOut {
			return writeJSONOut(out, recs)
		}
		if len(recs) == 0 {
			_, _ = io.WriteString(out, "no remembered decisions\n")
			return nil
		}
		for _, r := range recs {
			fmt.Fprintf(out, "%s | %-19s | isp=%-8s obj=%-5s | %-20s | outcome=%-18s | rollback=%-18s | evidence=%-10s | operator=%-8s | %s\n",
				r.DecisionID, r.Source, r.ISPFamily, r.Objective, r.ProposedChange,
				r.ExecutionOutcome, r.RollbackOutcome, r.EvidenceQuality, r.OperatorDecision,
				r.DecidedAt.Format(time.RFC3339))
		}
		return nil
	}

	records, err := st.ListDecisionMemory(storage.DecisionMemoryFilter{Limit: 400})
	if err != nil {
		return err
	}
	since := now.Add(-time.Duration(*sinceHours) * time.Hour)
	resourceWindows, aggregateWindows, windowCov, err := learningWindows(st, since, now)
	if err != nil {
		return err
	}
	capacityState := learning.CapacityLimitUnknown
	var capacityPoints []learning.CapacityPoint
	capacityMetric := "aggregate_throughput_mbps"
	var capacitySeries []learning.CapacitySeries
	if samples, serr := st.ListNodeCapacitySamples(since, "", 2000); serr != nil {
		capacityState = learning.CapacityUnreadable
	} else {
		capacitySeries = learning.CapacitySeriesFromSamples(samples)
		switch {
		case len(capacitySeries) > 0:
			capacityState = learning.CapacityAvailable
		case *capacity > 0:
			capacityState = learning.CapacityAvailable
			for _, w := range aggregateWindows {
				capacityPoints = append(capacityPoints, learning.CapacityPoint{
					At: w.End, Observed: w.DownloadMbps + w.UploadMbps, Capacity: *capacity,
				})
			}
		case len(samples) > 0:
			capacityState = learning.CapacityHistoryMissing
		}
	}
	summary := learning.BuildSummary(records, learning.SummaryOptions{
		Windows:          resourceWindows,
		AggregateWindows: aggregateWindows,
		WindowCoverage:   windowCov,
		Faults:           learningFaults(st),
		Capacity:         capacityPoints,
		CapacitySeries:   capacitySeries,
		CapacityMetric:   capacityMetric,
		CapacityLimit:    *capacity,
		CapacityState:    capacityState,
		CohortPage:       *cohortPage,
		CohortPageSize:   *cohortPageSize,
		Now:              now,
	})
	if *jsonOut {
		return writeJSONOut(out, map[string]any{"sync": syncRes, "summary": summary})
	}
	printLearningSummary(out, summary)
	return nil
}

func learningWindows(st *storage.Store, since, until time.Time) ([]learning.Window, []learning.Window, learning.WindowSamplingCoverage, error) {
	rows, err := st.ListPassiveRouteWindows(since, until, "", 0)
	if err != nil {
		return nil, nil, learning.WindowSamplingCoverage{}, err
	}
	twins, err := st.ListInboundDigitalTwins(storage.InboundTwinFilter{IncludeStale: true})
	if err != nil {
		return nil, nil, learning.WindowSamplingCoverage{}, err
	}
	resolver := learning.NewRevisionResolver(st, twins, 200)
	resourceWindows, coverage := learning.WindowsFromPassiveWithTwins(rows, twins, resolver)
	return resourceWindows, learning.AggregateWindows(resourceWindows), coverage, nil
}

func learningFaults(st *storage.Store) []learning.FaultEvent {
	incs, err := st.ListServiceIncidents("", 200)
	if err != nil {
		return nil
	}
	var out []learning.FaultEvent
	for _, inc := range incs {
		cat := strings.TrimSpace(inc.Category)
		if cat == "" {
			cat = "unknown_root_cause"
		}
		out = append(out, learning.FaultEvent{Category: cat, ResourceKey: inc.ServiceID, At: inc.LastObservedAt})
	}
	return out
}

func printLearningSummary(out io.Writer, s learning.Summary) {
	st := s.Stats
	fmt.Fprintf(out, "Decision memory: total=%d decided=%d pending=%d\n", st.Total, st.Decided, st.Pending)
	fmt.Fprintf(out, "Cohort coverage: total=%d included=%d omitted=%d page=%d size=%d\n",
		s.CohortCoverage.Total, s.CohortCoverage.Included, s.CohortCoverage.Omitted,
		s.CohortCoverage.Page, s.CohortCoverage.PageSize)
	fmt.Fprintf(out, "Window coverage: total=%d kept=%d omitted_by_sample_limit=%d\n",
		s.WindowCoverage.Total, s.WindowCoverage.Kept, s.WindowCoverage.OmittedBySampleLimit)
	fmt.Fprintf(out, "Effectiveness: improved_verified=%d improved_unverified=%d regressed=%d ineffective=%d rolled_back=%d rejected=%d unverified=%d\n",
		st.ImprovedVerified, st.ImprovedUnverified, st.Regressed, st.Ineffective, st.RolledBack, st.Rejected, st.Unverified)
	fmt.Fprintf(out, "Rollback frequency: %.1f%% (verified rollbacks=%d)\n", st.RollbackFrequencyPct, st.VerifiedRollbacks)
	fmt.Fprintf(out, "Repeatedly rejected recommendations: %d\n", st.RepeatedlyRejected)
	for _, c := range st.Cohorts {
		fmt.Fprintf(out, "  Cohort %s/%s: total=%d improved=%d regressed=%d rolled_back=%d rejected=%d ineffective=%d\n",
			c.ISPFamily, c.Objective, c.Total, c.Improved, c.Regressed, c.RolledBack, c.Rejected, c.Ineffective)
	}
	for _, a := range st.Actions {
		fmt.Fprintf(out, "  Action %s: attempted=%d improved=%d regressed=%d ineffective=%d rejected=%d rolled_back=%d\n",
			a.Action, a.Attempted, a.Improved, a.Regressed, a.Ineffective, a.Rejected, a.RolledBack)
	}
	for _, p := range st.RepeatedRejections {
		fmt.Fprintf(out, "  Repeated rejection: resource=%s action=%s count=%d\n", p.ResourceKey, p.Action, p.Count)
	}
	for _, tr := range s.Trends {
		for _, m := range tr.Metrics {
			change := fmt.Sprintf("%.1f%%", m.ChangePct)
			if !m.ChangePctDefined {
				change = fmt.Sprintf("undefined (absolute %+.4f, significance threshold %.4f)", m.AbsoluteChange, m.AbsoluteThreshold)
			}
			fmt.Fprintf(out, "Trend [%s] %s: direction=%s change=%s windows=%d monotonicity=%.2f dispersion=%.1f%% uncertainty=%s\n",
				tr.ResourceKey, m.Metric, m.Direction, change, m.Windows, m.Monotonicity, m.DispersionPct, m.Uncertainty)
		}
	}
	for _, ri := range s.Recurring {
		fmt.Fprintf(out, "Recurring [%v] %s resource=%s occurrences=%d days=%d windows=%d\n",
			ri.Recurring, ri.Category, ri.ResourceKey, ri.Occurrences, ri.DistinctDays, ri.DistinctWindows)
	}
	for _, f := range s.Forecasts {
		fmt.Fprintf(out, "Capacity forecast [node=%s metric=%s]: verdict=%s current=%.2f threshold=%.2f slope/day=%.3f days=%.1f range=[%.1f,%.1f]\n",
			f.ResourceID, f.Metric, f.Verdict, f.Current, f.Threshold, f.SlopePerDay, f.DaysToThreshold, f.RangeDays[0], f.RangeDays[1])
		for _, a := range f.Assumptions {
			fmt.Fprintf(out, "  assumption: %s\n", a)
		}
	}
	for _, sh := range s.Shifts {
		fmt.Fprintf(out, "Observed shift [%s]: %s -> %s at %s (%s)\n", sh.Kind, sh.Before, sh.After, sh.At.Format(time.RFC3339), sh.Description)
	}
	for _, u := range s.Uncertainty {
		fmt.Fprintf(out, "Uncertainty: %s\n", u)
	}
	for _, m := range s.MissingEvidence {
		fmt.Fprintf(out, "Missing evidence: %s\n", m)
	}
	fmt.Fprintf(out, "Evidence freshness: %s\n", s.EvidenceFreshness)
}
