package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"clivpn/internal/benchmark"
	"clivpn/internal/benchmark/agent"
	"clivpn/internal/benchmark/aggregate"
	"clivpn/internal/benchmark/endpoint"
	"clivpn/internal/benchmark/evidence"
	"clivpn/internal/benchmark/scheduler"
	"clivpn/internal/config"
	"clivpn/internal/optimizer"
	"clivpn/internal/storage"
)

func dispatchAIOCommand(out io.Writer, sub string, args []string) error {
	switch sub {
	case "status":
		return runAIOStatus(out, args)
	case "evidence":
		return runAIOEvidence(out, args)
	case "coverage":
		return runAIOCoverage(out, args)
	case "purpose-preview":
		return runAIOPurposePreview(out, args)
	case "benchmark":
		return runAIOBenchmark(out, args)
	case "agent":
		return runAIOAgent(out, args)
	case "endpoint":
		return runAIOEndpoint(out, args)
	case "experiment":
		return runAIOExperiment(out, args)
	case "capability":
		return runAIOCapability(out, args)
	case "profile":
		return runAIOProfile(out, args)
	case "lab":
		return runAIOLab(out, args)
	default:
		return fmt.Errorf("unknown aio subcommand %q", sub)
	}
}

func loadAIOConfigAndStore(cfgPath string) (*config.Config, *storage.Store, error) {
	resolved := config.Path(cfgPath)
	cfg, err := config.Load(resolved)
	if err != nil {
		return nil, nil, fmt.Errorf("load config %s: %w", resolved, err)
	}
	st, err := storage.Open(cfg.Storage.DBPath)
	if err != nil {
		return nil, nil, fmt.Errorf("open db %s: %w", cfg.Storage.DBPath, err)
	}
	return cfg, st, nil
}

func writeJSONOut(out io.Writer, v any) error {
	enc := json.NewEncoder(out)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

// reorderFlagsFirst allows users to supply flags either before or after
// positional arguments cleanly with Go's standard flag.FlagSet.
func reorderFlagsAndPositional(args []string, valueFlags map[string]bool) []string {
	var fl, pos []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if strings.HasPrefix(a, "-") {
			fl = append(fl, a)
			name := strings.TrimLeft(a, "-")
			if eq := strings.IndexByte(name, '='); eq >= 0 {
				continue
			}
			if valueFlags[name] && i+1 < len(args) {
				i++
				fl = append(fl, args[i])
			}
			continue
		}
		pos = append(pos, a)
	}
	return append(fl, pos...)
}

func runAIOStatus(out io.Writer, args []string) error {
	fs := flag.NewFlagSet("aio status", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	cfgFlag := fs.String("config", "", "config path")
	asJSON := fs.Bool("json", false, "json output")
	if shown, err := parseFlagsOrHelp(fs, reorderFlagsAndPositional(args, map[string]bool{"config": true}), out, "usage: clivpn aio status [--config PATH] [--json]\n"); err != nil || shown {
		return err
	}
	cfg, st, err := loadAIOConfigAndStore(*cfgFlag)
	if err != nil {
		return err
	}
	defer st.Close()

	now := time.Now().UTC()
	agents, _ := st.ListBenchmarkAgents()
	endpoints, _ := st.ListBenchmarkEndpoints()
	aggs, _ := evidence.LoadAggregates(st, storage.BenchmarkAggregateFilter{IncludeExpired: true}, now)
	activeJobs, _ := st.ActiveBenchmarkJobs()
	pausedVal, _ := st.Setting("benchmark_paused")
	used24h, _ := st.BenchmarkBytesUsedSince("", "", now.Add(-24*time.Hour))
	invs, _ := st.ListCoreInventory()
	labProfs, _ := st.ListLabProfiles()
	labRuns, _ := st.ListLabRuns("", 50)

	payload := struct {
		ReadOnly                 bool   `json:"read_only"`
		AutoApply                bool   `json:"auto_apply"`
		DeploymentAuthorized     bool   `json:"deployment_authorized"`
		BenchmarkEnabled         bool   `json:"benchmark_enabled"`
		SchedulerEnabled         bool   `json:"scheduler_enabled"`
		SchedulerPaused          bool   `json:"scheduler_paused"`
		RegisteredAgents         int    `json:"registered_agents"`
		Endpoints                int    `json:"endpoints"`
		ActiveJobs               int    `json:"active_jobs"`
		Aggregates               int    `json:"aggregates"`
		BytesUsed24h             int64  `json:"bytes_used_24h"`
		CapabilityEnabled        bool   `json:"capability_enabled"`
		CapabilityDiscoveryMode  string `json:"capability_discovery_mode"`
		LabEnabled               bool   `json:"lab_enabled"`
		LabMode                  string `json:"lab_mode"`
		LabAllowProductionAccess bool   `json:"lab_allow_production_access"`
		CoreInventories          int    `json:"core_inventories"`
		LabProfiles              int    `json:"lab_profiles"`
		LabRuns                  int    `json:"lab_runs"`
	}{
		ReadOnly:                 true,
		AutoApply:                cfg.Optimizer.AutoApply,
		DeploymentAuthorized:     false,
		BenchmarkEnabled:         cfg.Benchmark.Enabled,
		SchedulerEnabled:         cfg.Benchmark.Scheduler.Enabled,
		SchedulerPaused:          strings.TrimSpace(pausedVal) == "1",
		RegisteredAgents:         len(agents),
		Endpoints:                len(endpoints),
		ActiveJobs:               len(activeJobs),
		Aggregates:               len(aggs),
		BytesUsed24h:             used24h,
		CapabilityEnabled:        cfg.Capability.Enabled,
		CapabilityDiscoveryMode:  cfg.Capability.DiscoveryMode,
		LabEnabled:               cfg.Lab.Enabled,
		LabMode:                  cfg.Lab.Mode,
		LabAllowProductionAccess: false,
		CoreInventories:          len(invs),
		LabProfiles:              len(labProfs),
		LabRuns:                  len(labRuns),
	}
	if *asJSON {
		return writeJSONOut(out, payload)
	}
	fmt.Fprintf(out, "CLIVPN AIO Status (shadow read-only)\n")
	fmt.Fprintf(out, "auto_apply=%v deployment_authorized=%v\n", payload.AutoApply, payload.DeploymentAuthorized)
	fmt.Fprintf(out, "benchmark_enabled=%v scheduler_enabled=%v paused=%v\n",
		payload.BenchmarkEnabled, payload.SchedulerEnabled, payload.SchedulerPaused)
	fmt.Fprintf(out, "agents=%d endpoints=%d active_jobs=%d aggregates=%d bytes_24h=%d\n",
		payload.RegisteredAgents, payload.Endpoints, payload.ActiveJobs, payload.Aggregates, payload.BytesUsed24h)
	return nil
}

func runAIOEvidence(out io.Writer, args []string) error {
	fs := flag.NewFlagSet("aio evidence", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	cfgFlag := fs.String("config", "", "config path")
	ispFilter := fs.String("isp", "", "filter by ISP code or name")
	srcFilter := fs.String("source", "", "filter by evidence source")
	refresh := fs.Bool("refresh", true, "recompute aggregates from results")
	asJSON := fs.Bool("json", false, "json output")
	if shown, err := parseFlagsOrHelp(fs, reorderFlagsAndPositional(args, map[string]bool{"config": true, "isp": true, "source": true}), out, "usage: clivpn aio evidence [--isp CODE] [--source SRC] [--refresh] [--json]\n"); err != nil || shown {
		return err
	}
	_, st, err := loadAIOConfigAndStore(*cfgFlag)
	if err != nil {
		return err
	}
	defer st.Close()

	now := time.Now().UTC()
	var aggs []aggregate.Aggregate
	if *refresh {
		aggs, err = evidence.RefreshAggregates(st, aggregate.DefaultOptions(), now)
	} else {
		aggs, err = evidence.LoadAggregates(st, storage.BenchmarkAggregateFilter{IncludeExpired: true}, now)
	}
	if err != nil {
		return err
	}
	canonISP := ""
	if *ispFilter != "" {
		canonISP = benchmark.FamilyForISPCode(*ispFilter)
		if canonISP == "" {
			canonISP = *ispFilter
		}
	}
	filtered := []aggregate.Aggregate{}
	for _, a := range aggs {
		if canonISP != "" && !strings.EqualFold(a.Key.ISPFamily, canonISP) {
			continue
		}
		if *srcFilter != "" && string(a.Key.EvidenceSource) != *srcFilter {
			continue
		}
		filtered = append(filtered, a)
	}
	if *asJSON {
		return writeJSONOut(out, map[string]any{
			"deployment_authorized": false,
			"aggregates":            filtered,
		})
	}
	if len(filtered) == 0 {
		fmt.Fprintln(out, "No benchmark aggregates recorded (INSUFFICIENT_EVIDENCE). deployment_authorization=false")
		return nil
	}
	for _, a := range filtered {
		fmt.Fprintf(out, "ISP=%s ASN=%d Source=%s Node=%s#%d Rev=%s Ep=%s Quality=%s Coverage=%s Eligible=%v\n",
			a.Key.ISPFamily, a.Key.ASN, a.Key.EvidenceSource, a.Key.NodeID, a.Key.InboundID, a.Key.ConfigRevision,
			a.Key.EndpointID, a.EvidenceQuality, a.CoverageStatus, a.OperationalEligible)
		fmt.Fprintf(out, "  Attempts=%d Agents=%d Windows=%d DL=%.2f Mbps UL=%.2f Mbps P95=%.1f ms Jitter=%s (%v)\n",
			a.TotalAttempts, a.IndependentAgents, a.IndependentWindows, a.DownloadMbps.Median, a.UploadMbps.Median,
			a.RTTP95Ms.Median, fmt.Sprintf("%.2f ms", a.JitterMs.Median), a.JitterMs.State)
	}
	return nil
}

func runAIOCoverage(out io.Writer, args []string) error {
	fs := flag.NewFlagSet("aio coverage", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	cfgFlag := fs.String("config", "", "config path")
	refresh := fs.Bool("refresh", true, "recompute aggregates from results")
	readiness := fs.Bool("readiness", false, "include lab vs live Iranian ISP field readiness summary")
	asJSON := fs.Bool("json", false, "json output")
	if shown, err := parseFlagsOrHelp(fs, reorderFlagsAndPositional(args, map[string]bool{"config": true}), out, "usage: clivpn aio coverage [--refresh] [--readiness] [--json]\n"); err != nil || shown {
		return err
	}
	_, st, err := loadAIOConfigAndStore(*cfgFlag)
	if err != nil {
		return err
	}
	defer st.Close()

	now := time.Now().UTC()
	var aggs []aggregate.Aggregate
	if *refresh {
		aggs, err = evidence.RefreshAggregates(st, aggregate.DefaultOptions(), now)
	} else {
		aggs, err = evidence.LoadAggregates(st, storage.BenchmarkAggregateFilter{IncludeExpired: true}, now)
	}
	if err != nil {
		return err
	}
	covs := aggregate.BuildISPCoverage(aggs, now)
	if *readiness {
		runs, _ := st.ListLabRuns("", 50)
		var labSum benchmark.LabRuntimeEvidenceSummary
		labSum.LabRunCount = len(runs)
		labSum.MaxLabEvidenceAge = benchmark.DefaultMaxLabEvidenceAge
		seenProf := map[string]bool{}
		for _, r := range runs {
			runTS := r.CompletedAt
			if runTS.IsZero() {
				runTS = r.StartedAt
			}
			fresh := !runTS.IsZero() && !now.Before(runTS) && now.Sub(runTS) <= benchmark.DefaultMaxLabEvidenceAge
			if r.RealRuntimeValidated {
				if fresh {
					labSum.RealRuntimePassCount++
					if labSum.LatestLabRunAt.IsZero() || runTS.After(labSum.LatestLabRunAt) {
						labSum.LatestLabRunAt = runTS
					}
					pKey := fmt.Sprintf("%s@r%d", r.ProfileID, r.ProfileRevision)
					if !seenProf[pKey] {
						seenProf[pKey] = true
						labSum.VerifiedProfiles = append(labSum.VerifiedProfiles, pKey)
					}
				} else {
					labSum.StaleLabRunCount++
				}
			} else if r.SyntheticFixturePassed {
				labSum.SyntheticOnlyCount++
			} else if r.Status == "FAILED" {
				labSum.FailedCount++
			}
		}
		snaps := make([]benchmark.ISPFieldSnapshot, 0, len(covs))
		for _, c := range covs {
			snaps = append(snaps, benchmark.ISPFieldSnapshot{
				ISPFamily:          c.ISPFamily,
				DisplayCode:        c.DisplayCode,
				CoverageStatus:     c.CoverageStatus,
				EvidenceQuality:    c.EvidenceQuality,
				VerifiedAgents:     c.VerifiedAgents,
				IndependentWindows: c.IndependentWindows,
				ObservedASNs:       c.ObservedASNs,
				Caveats:            c.Caveats,
			})
		}
		rep := benchmark.BuildFieldReadinessReport(labSum, snaps, now)
		if *asJSON {
			return writeJSONOut(out, rep)
		}
		fmt.Fprintf(out, "Field Readiness Report (auto_apply=%v real_lab_passes=%d any_isp_field_verified=%v)\n",
			rep.ProductionAutoApply, rep.LabSummary.RealRuntimePassCount, rep.AnyISPFieldVerified)
		fmt.Fprintf(out, "Note: %s\n", rep.SummaryNote)
		for _, isp := range rep.ISPs {
			fmt.Fprintf(out, "  %s (%s): readiness=%s coverage=%s lab_validated=%v live_field=%v deployable=%v\n",
				isp.ISPFamily, isp.DisplayCode, isp.ReadinessStatus, isp.CoverageStatus, isp.LabRuntimeValidated, isp.LiveFieldVerified, isp.DeploymentAuthorized)
		}
		return nil
	}
	if *asJSON {
		return writeJSONOut(out, map[string]any{
			"deployment_authorized": false,
			"isp_coverage":          covs,
		})
	}
	for i, c := range covs {
		if i > 0 {
			fmt.Fprintln(out, "---")
		}
		fmt.Fprintln(out, evidence.FormatISPReport(c))
	}
	return nil
}

func runAIOPurposePreview(out io.Writer, args []string) error {
	fs := flag.NewFlagSet("aio purpose-preview", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	cfgFlag := fs.String("config", "", "config path")
	ispCode := fs.String("isp", "IR", "operator code: IR|MO|MCL|SH")
	endpointID := fs.String("endpoint", "", "comparable gaming target endpoint ID")
	asJSON := fs.Bool("json", false, "json output")
	if shown, err := parseFlagsOrHelp(fs, reorderFlagsAndPositional(args, map[string]bool{"config": true, "isp": true, "endpoint": true}), out, "usage: clivpn aio purpose-preview [--isp IR|MO|MCL|SH] [--endpoint ID] [--json]\n"); err != nil || shown {
		return err
	}
	_, st, err := loadAIOConfigAndStore(*cfgFlag)
	if err != nil {
		return err
	}
	defer st.Close()

	now := time.Now().UTC()
	aggs, err := evidence.RefreshAggregates(st, aggregate.DefaultOptions(), now)
	if err != nil {
		return err
	}
	inbs, _ := st.Inbounds()
	items := evidence.BuildPurposeEvidence(aggs, inbs, now)
	pol := optimizer.DefaultPurposeEvidencePolicy()
	pol.TargetEndpointID = *endpointID
	groups := optimizer.PreviewPurposeEvidence(strings.ToUpper(*ispCode), items, pol)
	if *asJSON {
		return writeJSONOut(out, map[string]any{
			"isp_code":              strings.ToUpper(*ispCode),
			"read_only":             true,
			"deployment_authorized": false,
			"groups":                groups,
		})
	}
	fmt.Fprintf(out, "Offline Purpose Preview (%s) — live subscriptions untouched\n", strings.ToUpper(*ispCode))
	fmt.Fprintf(out, "Speed candidates (%d):\n", len(groups.Speed))
	for _, s := range groups.Speed {
		fmt.Fprintf(out, "  - %s eligible=%v reason=%s score=%.3f\n", s.DisplayTitle, s.Eligible, s.Reason, s.Score)
	}
	fmt.Fprintf(out, "Gaming candidates (%d):\n", len(groups.Gaming))
	for _, g := range groups.Gaming {
		fmt.Fprintf(out, "  - %s eligible=%v reason=%s score=%.3f\n", g.DisplayTitle, g.Eligible, g.Reason, g.Score)
	}
	return nil
}

func runAIOBenchmark(out io.Writer, args []string) error {
	const benchUsage = "usage: clivpn benchmark <history|inspect|run|pause|resume|stop-active|agent|endpoint> [flags]\n"
	if len(args) == 0 {
		_, _ = io.WriteString(out, benchUsage)
		return fmt.Errorf("usage: aio benchmark <history|inspect|run|pause|resume|stop-active|agent|endpoint>")
	}
	sub := args[0]
	if isHelpArg(sub) {
		_, _ = io.WriteString(out, benchUsage)
		return nil
	}
	rest := args[1:]
	switch sub {
	case "agent":
		return runAIOAgent(out, rest)
	case "endpoint":
		return runAIOEndpoint(out, rest)
	case "history":
		fs := flag.NewFlagSet("aio benchmark history", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		cfgFlag := fs.String("config", "", "config path")
		limit := fs.Int("limit", 25, "max jobs")
		asJSON := fs.Bool("json", false, "json")
		if shown, err := parseFlagsOrHelp(fs, reorderFlagsAndPositional(rest, map[string]bool{"config": true, "limit": true}), out, "usage: clivpn benchmark history [--limit N] [--json]\n"); err != nil || shown {
			return err
		}
		_, st, err := loadAIOConfigAndStore(*cfgFlag)
		if err != nil {
			return err
		}
		defer st.Close()
		jobs, err := st.ListBenchmarkJobs(*limit)
		if err != nil {
			return err
		}
		if jobs == nil {
			jobs = []storage.BenchmarkJob{}
		}
		if *asJSON {
			return writeJSONOut(out, jobs)
		}
		if len(jobs) == 0 {
			_, _ = io.WriteString(out, formatEmptyListMessage("Benchmark jobs", "use 'clivpn benchmark run' after enrolling agents and endpoints"))
			return nil
		}
		for _, j := range jobs {
			fmt.Fprintf(out, "%s\tstate=%s\tkind=%s\tagent=%s\tep=%s\tbytes=%d/%d\n",
				j.JobID, j.State, j.JobKind, j.AgentID, j.EndpointID, j.BytesUsed, j.ByteBudget)
		}
		return nil

	case "inspect":
		fs := flag.NewFlagSet("aio benchmark inspect", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		cfgFlag := fs.String("config", "", "config path")
		asJSON := fs.Bool("json", false, "json")
		if shown, err := parseFlagsOrHelp(fs, reorderFlagsAndPositional(rest, map[string]bool{"config": true}), out, "usage: clivpn benchmark inspect <job-id> [--json]\n"); err != nil || shown {
			return err
		}
		if fs.NArg() < 1 {
			return fmt.Errorf("usage: aio benchmark inspect <job-id>")
		}
		jobID := fs.Arg(0)
		_, st, err := loadAIOConfigAndStore(*cfgFlag)
		if err != nil {
			return err
		}
		defer st.Close()
		job, err := st.BenchmarkJobByID(jobID)
		if err != nil {
			return err
		}
		results, _ := st.QueryBenchmarkResults(storage.BenchmarkResultFilter{IncludeInvalidated: true, Limit: 200})
		var jobResults []storage.BenchmarkResultRecord
		for _, r := range results {
			if r.JobID == jobID {
				jobResults = append(jobResults, r)
			}
		}
		atts, _ := st.BenchmarkAttemptsByJob(jobID)
		if *asJSON {
			return writeJSONOut(out, map[string]any{
				"job":      job,
				"results":  jobResults,
				"attempts": atts,
			})
		}
		fmt.Fprintf(out, "Job %s state=%s kind=%s agent=%s endpoint=%s budget=%d used=%d\n",
			job.JobID, job.State, job.JobKind, job.AgentID, job.EndpointID, job.ByteBudget, job.BytesUsed)
		fmt.Fprintf(out, "Results=%d AttemptRecords=%d\n", len(jobResults), len(atts))
		return nil

	case "run":
		fs := flag.NewFlagSet("aio benchmark run", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		cfgFlag := fs.String("config", "", "config path")
		agentID := fs.String("agent", "", "agent ID")
		endpointID := fs.String("endpoint", "", "endpoint ID")
		kind := fs.String("kind", string(benchmark.JobCombinedSpeed), "download|upload|rtt|combined_speed|gaming_quality")
		dlMB := fs.Int64("download-mb", 4, "download size in MiB")
		ulMB := fs.Int64("upload-mb", 2, "upload size in MiB")
		probes := fs.Int("probes", 15, "RTT probe count")
		nodeID := fs.String("node-id", "", "node ID metadata")
		inboundID := fs.Int("inbound-id", 0, "inbound ID metadata")
		rev := fs.String("config-rev", "", "config revision tag")
		wlID := fs.String("workload-id", "wl-manual-v1", "workload ID")
		expID := fs.String("experiment-id", "", "optional experiment ID")
		expArm := fs.String("experiment-arm", "", "optional experiment arm")
		pairID := fs.String("pair-id", "", "optional pair ID")
		asJSON := fs.Bool("json", false, "json")
		if shown, err := parseFlagsOrHelp(fs, reorderFlagsAndPositional(rest, map[string]bool{
			"config": true, "agent": true, "endpoint": true, "kind": true,
			"download-mb": true, "upload-mb": true, "probes": true,
			"node-id": true, "inbound-id": true, "config-rev": true,
			"workload-id": true, "experiment-id": true, "experiment-arm": true, "pair-id": true,
		}), out, "usage: clivpn benchmark run --agent ID --endpoint ID [--kind K] [--json]\n"); err != nil || shown {
			return err
		}
		if *agentID == "" || *endpointID == "" {
			return fmt.Errorf("--agent and --endpoint are required")
		}
		cfg, st, err := loadAIOConfigAndStore(*cfgFlag)
		if err != nil {
			return err
		}
		defer st.Close()
		if !cfg.Benchmark.Enabled {
			return fmt.Errorf("benchmark subsystem is disabled in config (benchmark.enabled: false)")
		}
		sched := scheduler.New(st, cfg.Benchmark.Scheduler, time.Now)
		if !sched.Enabled() {
			return fmt.Errorf("benchmark scheduler is disabled in config (benchmark.scheduler.enabled: false)")
		}
		params := benchmark.JobParams{
			DownloadBytes:    *dlMB << 20,
			UploadBytes:      *ulMB << 20,
			ProbeCount:       *probes,
			Parallelism:      1,
			WarmupMs:         250,
			MeasureLoadedRTT: *kind == string(benchmark.JobCombinedSpeed),
			TimeoutMs:        int64(cfg.Benchmark.Scheduler.JobTimeoutSeconds) * 1000,
		}
		budget := params.DownloadBytes + params.UploadBytes + (256 << 10)
		pJSON, _ := json.Marshal(params)
		job, err := sched.Enqueue(context.Background(), storage.BenchmarkJob{
			AgentID:         *agentID,
			EndpointID:      *endpointID,
			NodeID:          *nodeID,
			InboundID:       *inboundID,
			ConfigRevision:  *rev,
			JobKind:         *kind,
			WorkloadID:      *wlID,
			WorkloadVersion: benchmark.DefaultWorkloadVersion,
			ParamsJSON:      string(pJSON),
			ExperimentID:    *expID,
			ExperimentArm:   *expArm,
			PairID:          *pairID,
			ByteBudget:      budget,
			CreatedBy:       "cli-manual",
		})
		if err != nil {
			return err
		}
		if *asJSON {
			return writeJSONOut(out, job)
		}
		fmt.Fprintf(out, "Enqueued bounded benchmark job %s (agent=%s endpoint=%s budget=%d bytes)\n",
			job.JobID, job.AgentID, job.EndpointID, job.ByteBudget)
		return nil

	case "pause":
		fs := flag.NewFlagSet("aio benchmark pause", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		cfgFlag := fs.String("config", "", "config path")
		reason := fs.String("reason", "cli manual pause", "pause reason")
		if shown, err := parseFlagsOrHelp(fs, reorderFlagsAndPositional(rest, map[string]bool{"config": true, "reason": true}), out, "usage: clivpn benchmark pause [--reason TEXT]\n"); err != nil || shown {
			return err
		}
		cfg, st, err := loadAIOConfigAndStore(*cfgFlag)
		if err != nil {
			return err
		}
		defer st.Close()
		sched := scheduler.New(st, cfg.Benchmark.Scheduler, time.Now)
		if err := sched.Pause("cli", *reason); err != nil {
			return err
		}
		fmt.Fprintln(out, "Benchmark scheduler paused persistently.")
		return nil

	case "resume":
		fs := flag.NewFlagSet("aio benchmark resume", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		cfgFlag := fs.String("config", "", "config path")
		if shown, err := parseFlagsOrHelp(fs, reorderFlagsAndPositional(rest, map[string]bool{"config": true}), out, "usage: clivpn benchmark resume\n"); err != nil || shown {
			return err
		}
		cfg, st, err := loadAIOConfigAndStore(*cfgFlag)
		if err != nil {
			return err
		}
		defer st.Close()
		sched := scheduler.New(st, cfg.Benchmark.Scheduler, time.Now)
		if err := sched.Resume("cli"); err != nil {
			return err
		}
		fmt.Fprintln(out, "Benchmark scheduler resumed.")
		return nil

	case "stop-active":
		fs := flag.NewFlagSet("aio benchmark stop-active", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		cfgFlag := fs.String("config", "", "config path")
		reason := fs.String("reason", "cli stop-active", "stop reason")
		if shown, err := parseFlagsOrHelp(fs, reorderFlagsAndPositional(rest, map[string]bool{"config": true, "reason": true}), out, "usage: clivpn benchmark stop-active [--reason TEXT]\n"); err != nil || shown {
			return err
		}
		cfg, st, err := loadAIOConfigAndStore(*cfgFlag)
		if err != nil {
			return err
		}
		defer st.Close()
		sched := scheduler.New(st, cfg.Benchmark.Scheduler, time.Now)
		n, err := sched.StopActiveJobs("cli", *reason)
		if err != nil {
			return err
		}
		fmt.Fprintf(out, "Benchmark paused and %d active job(s) cancelled. Production config untouched.\n", n)
		return nil

	default:
		return fmt.Errorf("unknown benchmark subcommand %q", sub)
	}
}

func runAIOAgent(out io.Writer, args []string) error {
	const agentUsage = "usage: clivpn agent <register|list|rotate|revoke> [flags]\n"
	if len(args) == 0 {
		_, _ = io.WriteString(out, agentUsage)
		return fmt.Errorf("usage: aio agent <register|list|rotate|revoke>")
	}
	sub := args[0]
	if isHelpArg(sub) {
		_, _ = io.WriteString(out, agentUsage)
		return nil
	}
	rest := args[1:]
	switch sub {
	case "register":
		fs := flag.NewFlagSet("aio agent register", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		cfgFlag := fs.String("config", "", "config path")
		name := fs.String("name", "", "agent label")
		expISP := fs.String("expected-isp", "", "expected ISP (MO|IR|MCL|SH or canonical)")
		expASN := fs.Uint("expected-asn", 0, "expected ASN")
		region := fs.String("region", "", "coarse region/province")
		accessType := fs.String("access-type", "unknown", "unknown|mobile|fixed_broadband|fiber|dsl|datacenter_vps")
		asJSON := fs.Bool("json", false, "json")
		if shown, err := parseFlagsOrHelp(fs, reorderFlagsAndPositional(rest, map[string]bool{
			"config": true, "name": true, "expected-isp": true, "expected-asn": true, "region": true, "access-type": true,
		}), out, "usage: clivpn agent register --name LABEL --expected-isp IR|MO|MCL|SH [--json]\n"); err != nil || shown {
			return err
		}
		if *name == "" || *expISP == "" {
			return fmt.Errorf("--name and --expected-isp are required")
		}
		_, st, err := loadAIOConfigAndStore(*cfgFlag)
		if err != nil {
			return err
		}
		defer st.Close()
		agID, err := agent.GenerateAgentID()
		if err != nil {
			return err
		}
		rawTok, tokHash, kid, err := agent.GenerateToken()
		if err != nil {
			return err
		}
		canonISP := benchmark.ResolveISPFamily(*expASN, *expISP, "IR")
		acc, _ := benchmark.ParseAccessType(*accessType, false)
		now := time.Now().UTC()
		rec := storage.BenchmarkAgent{
			AgentID:          agID,
			Name:             *name,
			TokenHash:        tokHash,
			TokenKeyID:       kid,
			EnrollmentStatus: "enrolled",
			ExpectedISP:      canonISP,
			ExpectedASN:      *expASN,
			Region:           *region,
			AccessType:       string(acc),
			CreatedAt:        now,
			UpdatedAt:        now,
		}
		if err := st.UpsertBenchmarkAgent(rec); err != nil {
			return err
		}
		if *asJSON {
			return writeJSONOut(out, map[string]any{
				"agent":     rec,
				"token":     rawTok,
				"note":      "store token securely now; only sha256 token_hash is stored in SQLite",
				"key_id":    kid,
				"isp_scope": canonISP,
			})
		}
		fmt.Fprintf(out, "Registered benchmark agent: %s (%s)\n", rec.AgentID, rec.Name)
		fmt.Fprintf(out, "Expected ISP: %s (ASN %d) | Key ID: %s\n", canonISP, rec.ExpectedASN, kid)
		fmt.Fprintf(out, "Scoped Token (shown ONCE, stored as SHA-256 hash only): %s\n", rawTok)
		return nil

	case "list":
		fs := flag.NewFlagSet("aio agent list", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		cfgFlag := fs.String("config", "", "config path")
		asJSON := fs.Bool("json", false, "json")
		if shown, err := parseFlagsOrHelp(fs, reorderFlagsAndPositional(rest, map[string]bool{"config": true}), out, "usage: clivpn agent list [--json]\n"); err != nil || shown {
			return err
		}
		_, st, err := loadAIOConfigAndStore(*cfgFlag)
		if err != nil {
			return err
		}
		defer st.Close()
		list, err := st.ListBenchmarkAgents()
		if err != nil {
			return err
		}
		if list == nil {
			list = []storage.BenchmarkAgent{}
		}
		if *asJSON {
			return writeJSONOut(out, list)
		}
		if len(list) == 0 {
			_, _ = io.WriteString(out, formatEmptyListMessage("Benchmark agents", "use 'clivpn agent register' to enroll field agents"))
			return nil
		}
		for _, a := range list {
			fmt.Fprintf(out, "%s\t%s\tstatus=%s\texpected=%s\tobserved=%s(AS%d)\taccess=%s\n",
				a.AgentID, a.Name, a.EnrollmentStatus, a.ExpectedISP, a.ObservedISP, a.ObservedASN, a.AccessType)
		}
		return nil

	case "rotate":
		fs := flag.NewFlagSet("aio agent rotate", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		cfgFlag := fs.String("config", "", "config path")
		asJSON := fs.Bool("json", false, "json")
		if shown, err := parseFlagsOrHelp(fs, reorderFlagsAndPositional(rest, map[string]bool{"config": true}), out, "usage: clivpn agent rotate <agent-id> [--json]\n"); err != nil || shown {
			return err
		}
		if fs.NArg() < 1 {
			return fmt.Errorf("usage: aio agent rotate <agent-id>")
		}
		agID := fs.Arg(0)
		_, st, err := loadAIOConfigAndStore(*cfgFlag)
		if err != nil {
			return err
		}
		defer st.Close()
		rawTok, tokHash, kid, err := agent.GenerateToken()
		if err != nil {
			return err
		}
		if err := st.RotateBenchmarkAgentToken(agID, tokHash, kid, time.Now().UTC()); err != nil {
			return err
		}
		if *asJSON {
			return writeJSONOut(out, map[string]any{"agent_id": agID, "key_id": kid, "token": rawTok})
		}
		fmt.Fprintf(out, "Rotated credential for %s (new key_id=%s)\nNew Token (shown ONCE): %s\n", agID, kid, rawTok)
		return nil

	case "revoke":
		fs := flag.NewFlagSet("aio agent revoke", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		cfgFlag := fs.String("config", "", "config path")
		reason := fs.String("reason", "revoked by operator", "revocation reason")
		if shown, err := parseFlagsOrHelp(fs, reorderFlagsAndPositional(rest, map[string]bool{"config": true, "reason": true}), out, "usage: clivpn agent revoke <agent-id> [--reason TEXT]\n"); err != nil || shown {
			return err
		}
		if fs.NArg() < 1 {
			return fmt.Errorf("usage: aio agent revoke <agent-id> [--reason R]")
		}
		agID := fs.Arg(0)
		_, st, err := loadAIOConfigAndStore(*cfgFlag)
		if err != nil {
			return err
		}
		defer st.Close()
		if err := st.RevokeBenchmarkAgent(agID, *reason, time.Now().UTC()); err != nil {
			return err
		}
		fmt.Fprintf(out, "Revoked benchmark agent %s (%s)\n", agID, *reason)
		return nil

	default:
		return fmt.Errorf("unknown agent subcommand %q", sub)
	}
}

func runAIOEndpoint(out io.Writer, args []string) error {
	const epUsage = "usage: clivpn endpoint <add|list|serve> [flags]\n"
	if len(args) == 0 {
		_, _ = io.WriteString(out, epUsage)
		return fmt.Errorf("usage: aio endpoint <add|list|serve>")
	}
	sub := args[0]
	if isHelpArg(sub) {
		_, _ = io.WriteString(out, epUsage)
		return nil
	}
	rest := args[1:]
	switch sub {
	case "add":
		fs := flag.NewFlagSet("aio endpoint add", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		cfgFlag := fs.String("config", "", "config path")
		id := fs.String("id", "", "endpoint ID")
		rawURL := fs.String("url", "", "https://host:port base URL")
		purpose := fs.String("purpose", "both", "speed|gaming|both")
		region := fs.String("region", "", "region label")
		nodeID := fs.String("node-id", "", "associated node ID")
		maxConc := fs.Int("max-concurrency", 4, "max concurrent transfers")
		maxDL := fs.Int("max-dl-mb", 64, "max download MiB")
		maxUL := fs.Int("max-ul-mb", 64, "max upload MiB")
		budget := fs.Int("daily-budget-mb", 2048, "daily budget MiB")
		allowLoopback := fs.Bool("allow-loopback-http", false, "allow http:// only on loopback")
		if shown, err := parseFlagsOrHelp(fs, reorderFlagsAndPositional(rest, map[string]bool{
			"config": true, "id": true, "url": true, "purpose": true, "region": true, "node-id": true,
			"max-concurrency": true, "max-dl-mb": true, "max-ul-mb": true, "daily-budget-mb": true,
		}), out, "usage: clivpn endpoint add --id ID --url https://host:port [--purpose both|speed|gaming]\n"); err != nil || shown {
			return err
		}
		if _, err := endpoint.NewAllowlist([]endpoint.AllowlistEntry{{EndpointID: *id, BaseURL: *rawURL}}, *allowLoopback); err != nil {
			return err
		}
		_, st, err := loadAIOConfigAndStore(*cfgFlag)
		if err != nil {
			return err
		}
		defer st.Close()
		now := time.Now().UTC()
		ep := storage.BenchmarkEndpoint{
			EndpointID:     *id,
			BaseURL:        strings.TrimRight(*rawURL, "/"),
			Purpose:        *purpose,
			Region:         *region,
			NodeID:         *nodeID,
			Enabled:        true,
			MaxConcurrency: *maxConc,
			MaxDownloadMB:  *maxDL,
			MaxUploadMB:    *maxUL,
			DailyBudgetMB:  *budget,
			CreatedAt:      now,
			UpdatedAt:      now,
		}
		if err := st.UpsertBenchmarkEndpoint(ep); err != nil {
			return err
		}
		fmt.Fprintf(out, "Added allowlisted benchmark endpoint %s -> %s\n", ep.EndpointID, ep.BaseURL)
		return nil

	case "list":
		fs := flag.NewFlagSet("aio endpoint list", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		cfgFlag := fs.String("config", "", "config path")
		asJSON := fs.Bool("json", false, "json")
		if shown, err := parseFlagsOrHelp(fs, reorderFlagsAndPositional(rest, map[string]bool{"config": true}), out, "usage: clivpn endpoint list [--json]\n"); err != nil || shown {
			return err
		}
		_, st, err := loadAIOConfigAndStore(*cfgFlag)
		if err != nil {
			return err
		}
		defer st.Close()
		list, err := st.ListBenchmarkEndpoints()
		if err != nil {
			return err
		}
		if list == nil {
			list = []storage.BenchmarkEndpoint{}
		}
		if *asJSON {
			return writeJSONOut(out, list)
		}
		if len(list) == 0 {
			_, _ = io.WriteString(out, formatEmptyListMessage("Benchmark endpoints", "use 'clivpn endpoint add' to register an operator-owned endpoint"))
			return nil
		}
		for _, e := range list {
			fmt.Fprintf(out, "%s\t%s\tpurpose=%s\tenabled=%v\tconc=%d\tdaily=%dMB\n",
				e.EndpointID, e.BaseURL, e.Purpose, e.Enabled, e.MaxConcurrency, e.DailyBudgetMB)
		}
		return nil

	case "serve":
		fs := flag.NewFlagSet("aio endpoint serve", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		listen := fs.String("listen", "127.0.0.1:9443", "listen host:port")
		id := fs.String("id", "bench-ep-1", "endpoint ID")
		tokenHash := fs.String("token-hash", "", "SHA-256 hex token hash")
		certFile := fs.String("tls-cert", "", "TLS cert path")
		keyFile := fs.String("tls-key", "", "TLS key path")
		maxConc := fs.Int("max-concurrency", 4, "max concurrent transfers")
		maxDL := fs.Int64("max-dl-mb", 64, "max download MiB")
		maxUL := fs.Int64("max-ul-mb", 64, "max upload MiB")
		budget := fs.Int64("daily-budget-mb", 2048, "daily budget MiB")
		rateLim := fs.Int("rate-limit", 120, "max requests per minute per token")
		allowLoopbackHTTP := fs.Bool("allow-loopback-http", false, "allow plain HTTP strictly on loopback")
		if shown, err := parseFlagsOrHelp(fs, reorderFlagsAndPositional(rest, map[string]bool{
			"listen": true, "id": true, "token-hash": true, "tls-cert": true, "tls-key": true,
			"max-concurrency": true, "max-dl-mb": true, "max-ul-mb": true, "daily-budget-mb": true, "rate-limit": true,
		}), out, "usage: clivpn endpoint serve --listen HOST:PORT --token-hash HEX [--tls-cert CERT --tls-key KEY]\n"); err != nil || shown {
			return err
		}
		srv, err := endpoint.NewServer(endpoint.Config{
			EndpointID:       *id,
			Listen:           *listen,
			TokenHashes:      []string{*tokenHash},
			MaxConcurrency:   *maxConc,
			MaxDownloadBytes: *maxDL << 20,
			MaxUploadBytes:   *maxUL << 20,
			DailyBudgetBytes: *budget << 20,
			RateLimitPerMin:  *rateLim,
		})
		if err != nil {
			return err
		}
		useTLS := *certFile != "" && *keyFile != ""
		if !useTLS {
			host, _, _ := net.SplitHostPort(*listen)
			ip := net.ParseIP(host)
			if !*allowLoopbackHTTP || (host != "localhost" && (ip == nil || !ip.IsLoopback())) {
				return fmt.Errorf("--tls-cert and --tls-key are required unless --allow-loopback-http is used on loopback")
			}
		}
		httpSrv := &http.Server{
			Addr:              *listen,
			Handler:           srv.Handler(),
			ReadHeaderTimeout: 10 * time.Second,
		}
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		errCh := make(chan error, 1)
		go func() {
			if useTLS {
				errCh <- httpSrv.ListenAndServeTLS(*certFile, *keyFile)
			} else {
				errCh <- httpSrv.ListenAndServe()
			}
		}()
		fmt.Fprintf(out, "Controlled benchmark endpoint %s listening on %s (tls=%v)\n", *id, *listen, useTLS)
		select {
		case <-ctx.Done():
			_ = httpSrv.Shutdown(context.Background())
			return nil
		case err := <-errCh:
			if err == http.ErrServerClosed {
				return nil
			}
			return err
		}

	default:
		return fmt.Errorf("unknown endpoint subcommand %q", sub)
	}
}

func runAIOExperiment(out io.Writer, args []string) error {
	const expUsage = "usage: clivpn experiment <create|evaluate|list> [flags]\n"
	if len(args) == 0 {
		_, _ = io.WriteString(out, expUsage)
		return fmt.Errorf("usage: aio experiment <create|evaluate|list>")
	}
	sub := args[0]
	if isHelpArg(sub) {
		_, _ = io.WriteString(out, expUsage)
		return nil
	}
	rest := args[1:]
	switch sub {
	case "create":
		fs := flag.NewFlagSet("aio experiment create", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		cfgFlag := fs.String("config", "", "config path")
		id := fs.String("id", "", "experiment ID")
		name := fs.String("name", "", "experiment name")
		baseRev := fs.String("baseline-rev", "", "baseline config revision")
		candRev := fs.String("candidate-rev", "", "candidate config revision")
		wlID := fs.String("workload", "wl-speed", "workload ID")
		wlVer := fs.String("workload-version", benchmark.DefaultWorkloadVersion, "workload version")
		epID := fs.String("endpoint", "", "target endpoint ID")
		allowProto := fs.Bool("allow-protocol-diff", false, "explicitly permit protocol/transport/security difference")
		if shown, err := parseFlagsOrHelp(fs, reorderFlagsAndPositional(rest, map[string]bool{
			"config": true, "id": true, "name": true, "baseline-rev": true,
			"candidate-rev": true, "workload": true, "workload-version": true, "endpoint": true,
		}), out, "usage: clivpn experiment create --id ID --baseline-rev A --candidate-rev B --endpoint EP\n"); err != nil || shown {
			return err
		}
		if *id == "" || *baseRev == "" || *candRev == "" || *epID == "" {
			return fmt.Errorf("--id, --baseline-rev, --candidate-rev, and --endpoint are required")
		}
		_, st, err := loadAIOConfigAndStore(*cfgFlag)
		if err != nil {
			return err
		}
		defer st.Close()
		rec := storage.ExperimentDefinitionRecord{
			ExperimentID:      *id,
			Name:              *name,
			BaselineArm:       "arm_a",
			CandidateArm:      "arm_b",
			BaselineRevision:  *baseRev,
			CandidateRevision: *candRev,
			WorkloadID:        *wlID,
			WorkloadVersion:   *wlVer,
			EndpointID:        *epID,
			ContextJSON:       "{}",
			PolicyVersion:     optimizer.PolicyVersion,
			AllowProtocolDiff: *allowProto,
			Status:            "active",
			CreatedBy:         "cli",
			CreatedAt:         time.Now().UTC(),
		}
		if err := st.InsertExperimentDefinition(rec); err != nil {
			return err
		}
		fmt.Fprintf(out, "Created controlled experiment %s (%s vs %s)\n", rec.ExperimentID, rec.BaselineRevision, rec.CandidateRevision)
		return nil

	case "evaluate":
		fs := flag.NewFlagSet("aio experiment evaluate", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		cfgFlag := fs.String("config", "", "config path")
		asJSON := fs.Bool("json", false, "json")
		if shown, err := parseFlagsOrHelp(fs, reorderFlagsAndPositional(rest, map[string]bool{"config": true}), out, "usage: clivpn experiment evaluate <experiment-id> [--json]\n"); err != nil || shown {
			return err
		}
		if fs.NArg() < 1 {
			return fmt.Errorf("usage: aio experiment evaluate <experiment-id>")
		}
		expID := fs.Arg(0)
		_, st, err := loadAIOConfigAndStore(*cfgFlag)
		if err != nil {
			return err
		}
		defer st.Close()
		sum, err := evidence.EvaluateExperiment(st, expID, optimizer.DefaultPolicy(), time.Now().UTC())
		if err != nil {
			return err
		}
		if *asJSON {
			return writeJSONOut(out, sum)
		}
		fmt.Fprintf(out, "Experiment %s comparable=%v review_eligible=%v deployment_approved=%v pairs=%d\n",
			sum.ExperimentID, sum.Comparable, sum.OptimizerResult.ReviewEligible, sum.DeploymentApproved, sum.PairCount)
		return nil

	case "list":
		fs := flag.NewFlagSet("aio experiment list", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		cfgFlag := fs.String("config", "", "config path")
		asJSON := fs.Bool("json", false, "json")
		if shown, err := parseFlagsOrHelp(fs, reorderFlagsAndPositional(rest, map[string]bool{"config": true}), out, "usage: clivpn experiment list [--json]\n"); err != nil || shown {
			return err
		}
		_, st, err := loadAIOConfigAndStore(*cfgFlag)
		if err != nil {
			return err
		}
		defer st.Close()
		list, err := st.ListExperimentDefinitions()
		if err != nil {
			return err
		}
		if list == nil {
			list = []storage.ExperimentDefinitionRecord{}
		}
		if *asJSON {
			return writeJSONOut(out, list)
		}
		if len(list) == 0 {
			_, _ = io.WriteString(out, formatEmptyListMessage("Controlled experiments", "use 'clivpn experiment create' to define an experiment"))
			return nil
		}
		for _, d := range list {
			fmt.Fprintf(out, "%s\t%s\t%s vs %s\twl=%s\tep=%s\tstatus=%s\n",
				d.ExperimentID, d.Name, d.BaselineRevision, d.CandidateRevision, d.WorkloadID, d.EndpointID, d.Status)
		}
		return nil

	default:
		return fmt.Errorf("unknown experiment subcommand %q", sub)
	}
}
