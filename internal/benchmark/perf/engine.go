package perf

import (
	"fmt"
	"math"
	"sort"
	"strings"
	"time"

	"clivpn/internal/benchmark"
	"clivpn/internal/benchmark/aggregate"
	"clivpn/internal/geoip"
	"clivpn/internal/optimizer"
	"clivpn/internal/stats"
	"clivpn/internal/storage"
)

// Options bounds lookback and freshness windows for unified performance correlation.
type Options struct {
	PassiveWindow      time.Duration
	PassiveFreshAge    time.Duration
	ActiveMaxAge       time.Duration
	ProbeMaxAge        time.Duration
	HostMaxAge         time.Duration
	AgentStaleAge      time.Duration
	PressureThresholds benchmark.ResourcePressureThresholds
}

// DefaultOptions returns conservative Phase 4 observation and freshness limits.
func DefaultOptions() Options {
	return Options{
		PassiveWindow:      1 * time.Hour,
		PassiveFreshAge:    15 * time.Minute,
		ActiveMaxAge:       24 * time.Hour,
		ProbeMaxAge:        10 * time.Minute,
		HostMaxAge:         5 * time.Minute,
		AgentStaleAge:      10 * time.Minute,
		PressureThresholds: benchmark.DefaultResourcePressureThresholds(),
	}
}

func floatPtr(v float64) *float64 {
	x := v
	return &x
}

func freshnessLabel(fresh bool, ts time.Time) string {
	if ts.IsZero() {
		return "unknown"
	}
	if fresh {
		return "fresh"
	}
	return "stale"
}

func makeMissing(name, source, unit, scope, reason string, ts time.Time) MetricEnvelope {
	st := StateMissing
	fr := "unknown"
	if !ts.IsZero() {
		st = StateStale
		fr = "stale"
	}
	return MetricEnvelope{
		Name:            name,
		Source:          source,
		Unit:            unit,
		SampleCount:     0,
		Scope:           scope,
		Timestamp:       ts,
		Fresh:           false,
		Freshness:       fr,
		EvidenceQuality: strings.ToUpper(string(st)),
		State:           st,
		Reason:          reason,
	}
}

func makeUnsupported(name, source, unit, scope, reason string, ts time.Time) MetricEnvelope {
	return MetricEnvelope{
		Name:            name,
		Source:          source,
		Unit:            unit,
		SampleCount:     0,
		Scope:           scope,
		Timestamp:       ts,
		Fresh:           false,
		Freshness:       freshnessLabel(false, ts),
		EvidenceQuality: "UNSUPPORTED",
		State:           StateUnsupported,
		Reason:          reason,
	}
}

func makeInvalid(name, source, unit, scope, reason string, samples int, ts time.Time) MetricEnvelope {
	return MetricEnvelope{
		Name:            name,
		Source:          source,
		Unit:            unit,
		SampleCount:     samples,
		Scope:           scope,
		Timestamp:       ts,
		Fresh:           false,
		Freshness:       freshnessLabel(false, ts),
		EvidenceQuality: "INVALID",
		State:           StateInvalid,
		Reason:          reason,
	}
}

func makeMeasuredScalar(name, source, unit, scope string, val float64, samples int, ts time.Time, fresh bool, quality, def string) MetricEnvelope {
	if math.IsNaN(val) || math.IsInf(val, 0) {
		return makeInvalid(name, source, unit, scope, "non_finite_value", samples, ts)
	}
	st := StateMeasured
	if !fresh {
		return MetricEnvelope{
			Name:            name,
			Source:          source,
			Unit:            unit,
			SampleCount:     samples,
			Scope:           scope,
			Timestamp:       ts,
			Fresh:           false,
			Freshness:       freshnessLabel(false, ts),
			EvidenceQuality: "STALE",
			State:           StateStale,
			Reason:          "measurement_exceeded_freshness_window",
			Definition:      def,
		}
	}
	return MetricEnvelope{
		Name:            name,
		Source:          source,
		Unit:            unit,
		SampleCount:     samples,
		Scope:           scope,
		Timestamp:       ts,
		Fresh:           true,
		Freshness:       "fresh",
		EvidenceQuality: quality,
		State:           st,
		Value:           floatPtr(val),
		Definition:      def,
	}
}

func summarizeDistribution(vals []float64, name, source, unit, scope string, ts time.Time, fresh bool, quality, def, missingReason string, allowZero bool) MetricEnvelope {
	if len(vals) == 0 {
		// Absence of a metric inside fresh telemetry is MISSING, never STALE and never zero.
		// STALE is reserved for telemetry that exists but exceeded its freshness window.
		if fresh || ts.IsZero() {
			return makeMissing(name, source, unit, scope, missingReason, time.Time{})
		}
		return makeMissing(name, source, unit, scope, missingReason, ts)
	}
	clean := make([]float64, 0, len(vals))
	for _, v := range vals {
		if math.IsNaN(v) || math.IsInf(v, 0) || v < 0 || (!allowZero && v == 0) {
			return makeInvalid(name, source, unit, scope, "malformed_negative_zero_or_non_finite", len(vals), ts)
		}
		clean = append(clean, v)
	}
	sorted := append([]float64(nil), clean...)
	sort.Float64s(sorted)
	n := len(sorted)
	med := stats.Percentile(sorted, 50)
	p95 := stats.Percentile(sorted, 95)
	q1 := stats.Percentile(sorted, 25)
	q3 := stats.Percentile(sorted, 75)
	iqr := q3 - q1

	var sum float64
	absDevs := make([]float64, n)
	for i, v := range sorted {
		sum += v
		absDevs[i] = math.Abs(v - med)
	}
	mean := sum / float64(n)
	mad := stats.Percentile(absDevs, 50)

	outliers := 0
	if n >= 4 {
		lo := q1 - 1.5*iqr
		hi := q3 + 1.5*iqr
		sMAD := 1.4826 * mad
		for _, v := range sorted {
			zeroDispersionSpike := iqr == 0 && sMAD == 0 && ((med > 0 && (v > 2.0*med || v < 0.5*med)) || (med == 0 && v > 0))
			if (iqr > 0 && (v < lo || v > hi)) || (sMAD > 0 && math.Abs(v-med) > 3.5*sMAD) || zeroDispersionSpike {
				outliers++
			}
		}
	}

	misleading := false
	if n >= 3 && med > 0 {
		relDiff := math.Abs(mean-med) / med
		if relDiff >= 0.25 || p95 >= 3.0*med {
			misleading = true
		}
	} else if n >= 3 && med == 0 && mean > 0 {
		misleading = true
	}

	if !fresh {
		return MetricEnvelope{
			Name:            name,
			Source:          source,
			Unit:            unit,
			SampleCount:     n,
			Scope:           scope,
			Timestamp:       ts,
			Fresh:           false,
			Freshness:       freshnessLabel(false, ts),
			EvidenceQuality: "STALE",
			State:           StateStale,
			Reason:          "measurement_exceeded_freshness_window",
			Definition:      def,
		}
	}

	env := MetricEnvelope{
		Name:              name,
		Source:            source,
		Unit:              unit,
		SampleCount:       n,
		Scope:             scope,
		Timestamp:         ts,
		Fresh:             true,
		Freshness:         "fresh",
		EvidenceQuality:   quality,
		State:             StateMeasured,
		Value:             floatPtr(med),
		P50:               floatPtr(med),
		P95:               floatPtr(p95),
		Mean:              floatPtr(mean),
		IQR:               floatPtr(iqr),
		MAD:               floatPtr(mad),
		OutlierCount:      outliers,
		MisleadingAverage: misleading,
		Definition:        def,
	}
	if n >= 20 {
		env.P99 = floatPtr(stats.Percentile(sorted, 99))
	}
	return env
}

func envFromAggregateSummary(s aggregate.MetricSummary, name, scope string, ts time.Time, fresh bool, quality string) MetricEnvelope {
	switch s.State {
	case optimizer.MetricUnsupported:
		return makeUnsupported(name, string(benchmark.SourceActiveBenchmark), s.Unit, scope, s.Reason, ts)
	case optimizer.MetricInvalid:
		return makeInvalid(name, string(benchmark.SourceActiveBenchmark), s.Unit, scope, s.Reason, s.Count, ts)
	case optimizer.MetricMissing:
		return makeMissing(name, string(benchmark.SourceActiveBenchmark), s.Unit, scope, s.Reason, ts)
	case optimizer.MetricMeasured:
		if !fresh {
			return makeMissing(name, string(benchmark.SourceActiveBenchmark), s.Unit, scope, "stale_aggregate", ts)
		}
		misleading := false
		if s.Count >= 3 && s.Median > 0 {
			if math.Abs(s.Mean-s.Median)/s.Median >= 0.25 || s.P95 >= 3.0*s.Median {
				misleading = true
			}
		} else if s.Count >= 3 && s.Median == 0 && s.Mean > 0 {
			misleading = true
		}
		env := MetricEnvelope{
			Name:              name,
			Source:            string(benchmark.SourceActiveBenchmark),
			Unit:              s.Unit,
			SampleCount:       s.Count,
			Scope:             scope,
			Timestamp:         ts,
			Fresh:             true,
			Freshness:         "fresh",
			EvidenceQuality:   quality,
			State:             StateMeasured,
			Value:             floatPtr(s.Median),
			P50:               floatPtr(s.P50),
			P95:               floatPtr(s.P95),
			Mean:              floatPtr(s.Mean),
			IQR:               floatPtr(s.IQR),
			MAD:               floatPtr(s.MAD),
			OutlierCount:      s.OutlierCount,
			MisleadingAverage: misleading,
			Definition:        s.Definition,
		}
		if s.P99Available {
			env.P99 = floatPtr(s.P99)
		}
		return env
	default:
		return makeMissing(name, string(benchmark.SourceActiveBenchmark), s.Unit, scope, "not_measured", ts)
	}
}

func normalizeOpts(o Options) Options {
	def := DefaultOptions()
	if o.PassiveWindow <= 0 {
		o.PassiveWindow = def.PassiveWindow
	}
	if o.PassiveFreshAge <= 0 {
		o.PassiveFreshAge = def.PassiveFreshAge
	}
	if o.ActiveMaxAge <= 0 {
		o.ActiveMaxAge = def.ActiveMaxAge
	}
	if o.ProbeMaxAge <= 0 {
		o.ProbeMaxAge = def.ProbeMaxAge
	}
	if o.HostMaxAge <= 0 {
		o.HostMaxAge = def.HostMaxAge
	}
	if o.AgentStaleAge <= 0 {
		o.AgentStaleAge = def.AgentStaleAge
	}
	o.PressureThresholds.MaxHeartbeatAge = o.HostMaxAge
	return o
}

// BuildClusterPerformanceReport computes correlated node capacity, per-inbound quality reports,
// active ISP coverage, and benchmark agent health from storage without mutating any state.
func BuildClusterPerformanceReport(store *storage.Store, opts Options, now time.Time) (ClusterPerformanceReport, error) {
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}
	opts = normalizeOpts(opts)
	rep := ClusterPerformanceReport{GeneratedAt: now}
	if store == nil {
		rep.Caveats = []string{"storage_unavailable"}
		return rep, fmt.Errorf("storage is unavailable")
	}

	nodes, _ := store.Nodes()
	nodeByID := make(map[string]storage.Node, len(nodes))
	capByNode := make(map[string]NodeCapacityView, len(nodes))
	for _, n := range nodes {
		nodeByID[n.ID] = n
		capView := buildNodeCapacityView(n, opts, now)
		capByNode[n.ID] = capView
		rep.NodeCapacities = append(rep.NodeCapacities, capView)
	}
	sort.Slice(rep.NodeCapacities, func(i, j int) bool { return rep.NodeCapacities[i].NodeID < rep.NodeCapacities[j].NodeID })

	// Benchmark agent health + failure tracking.
	agents, _ := store.ListBenchmarkAgents()
	jobs, _ := store.ListBenchmarkJobs(200)
	rep.AgentHealth = summarizeAgentHealth(agents, jobs, opts.AgentStaleAge, now)

	// Load raw benchmark results & compute cohort aggregates + audit exclusions cleanly.
	rawResults, _ := store.QueryBenchmarkResults(storage.BenchmarkResultFilter{IncludeInvalidated: true, Limit: 10000})
	aggOpts := aggregate.DefaultOptions()
	aggOpts.MaxAge = opts.ActiveMaxAge
	aggOpts.RegisteredAgentCount = len(agents)
	aggReport := aggregate.ComputeDetailed(rawResults, aggOpts, now)
	rep.TargetISPCoverage = aggregate.BuildISPCoverage(aggReport.Aggregates, now)

	// Index individual active results by aggregate key for session duration & P99 lookup.
	resultsByKey := indexResultsForAggregates(rawResults, aggOpts, now)

	// Load passive windows over [now - PassiveWindow, now].
	passiveSince := now.Add(-opts.PassiveWindow)
	passiveRows, _ := store.ListPassiveRouteWindows(passiveSince, time.Time{}, "", 0)

	// Load probe samples + service endpoints + dependency edges for DNS/TLS correlation.
	probes, _ := store.ListServiceProbeSamples(now.Add(-24*time.Hour), "", 1000)
	eps, _ := store.ListServiceEndpoints()
	edges, _ := store.ListInfraDependencyEdges(storage.InfraEdgeFilter{})
	twins, _ := store.ListInboundDigitalTwins(storage.InboundTwinFilter{})
	legacyInbounds, _ := store.Inbounds()

	// Build unified list of inbound twins (with fallback to legacy inbounds if twin sync hasn't populated yet).
	if len(twins) == 0 && len(legacyInbounds) > 0 {
		for _, ib := range legacyInbounds {
			obj := string(optimizer.ClassifyPurpose(ib.Tag, nil).Purpose)
			twins = append(twins, storage.InboundDigitalTwinRecord{
				TwinKey:         fmt.Sprintf("legacy:%s:%d", ib.NodeID, ib.ID),
				NodeID:          ib.NodeID,
				InboundID:       ib.ID,
				OriginalRemark:  ib.Tag,
				DisplayName:     firstNonEmpty(ib.Tag, fmt.Sprintf("%s#%d", ib.NodeID, ib.ID)),
				Enable:          true,
				PresentUpstream: true,
				ListenerPort:    ib.Port,
				Protocol:        ib.Protocol,
				Transport:       ib.Transport,
				Security:        ib.Security,
				ObjectiveClass:  obj,
			})
		}
	}

	sort.Slice(twins, func(i, j int) bool {
		if twins[i].NodeID != twins[j].NodeID {
			return twins[i].NodeID < twins[j].NodeID
		}
		return twins[i].InboundID < twins[j].InboundID
	})

	for _, tw := range twins {
		nc, hasNode := capByNode[tw.NodeID]
		if !hasNode {
			nc = buildNodeCapacityView(storage.Node{ID: tw.NodeID}, opts, now)
		}
		probeView := correlateServiceProbe(tw, eps, edges, probes, opts, now)
		inbRep := buildInboundQualityReport(tw, nc, capByNode, probeView, aggReport.Aggregates, resultsByKey, rawResults, passiveRows, opts, now)
		rep.InboundReports = append(rep.InboundReports, inbRep)
	}

	return rep, nil
}

func buildNodeCapacityView(n storage.Node, opts Options, now time.Time) NodeCapacityView {
	scope := "node=" + n.ID
	pr := benchmark.AssessNodeResourcePressure(n, now, opts.PressureThresholds)
	view := NodeCapacityView{
		NodeID:             n.ID,
		Online:             n.Online,
		Overloaded:         pr.Overloaded,
		Severity:           pr.Severity,
		OverloadReasons:    append([]string(nil), pr.Reasons...),
		ObservedDemandNote: "observed_passive_traffic_is_user_demand_never_maximum_capacity",
	}

	src := pr.Source
	if src == "" {
		src = "node_heartbeat"
	}
	ts := pr.ObservedAt

	if !pr.HostMetricsPresent || pr.Host == nil {
		reason := firstNonEmpty(pr.HeadroomReason, "host_metrics_not_reported")
		view.CPUUtilization = makeMissing("cpu_utilization", src, "%", scope, reason, ts)
		view.CPUSteal = makeMissing("cpu_steal", src, "%", scope, reason, ts)
		view.MemoryPressure = makeMissing("memory_pressure", src, "%", scope, reason, ts)
		view.NetworkThroughputMbps = makeMissing("network_throughput", src, "Mbps", scope, reason, ts)
		view.NetworkUtilization = makeMissing("network_utilization", src, "%", scope, reason, ts)
		view.SocketFDPressure = makeMissing("socket_fd_pressure", src, "ratio", scope, reason, ts)
		view.SocketsInUse = makeMissing("sockets_in_use", src, "count", scope, reason, ts)
		view.ConcurrentFlows = makeMissing("concurrent_flows", src, "count", scope, reason, ts)
		view.AvailableCapacity = makeMissing("available_capacity", src, "fraction", scope, reason, ts)
		view.MetricFreshness = capacityMetricFreshnessMap(view)
		return view
	}

	if pr.HeadroomState == "unsupported" {
		reason := pr.HeadroomReason
		view.CPUUtilization = makeUnsupported("cpu_utilization", src, "%", scope, reason, ts)
		view.CPUSteal = makeUnsupported("cpu_steal", src, "%", scope, reason, ts)
		view.MemoryPressure = makeUnsupported("memory_pressure", src, "%", scope, reason, ts)
		view.NetworkThroughputMbps = makeUnsupported("network_throughput", src, "Mbps", scope, reason, ts)
		view.NetworkUtilization = makeUnsupported("network_utilization", src, "%", scope, reason, ts)
		view.SocketFDPressure = makeUnsupported("socket_fd_pressure", src, "ratio", scope, reason, ts)
		view.SocketsInUse = makeUnsupported("sockets_in_use", src, "count", scope, reason, ts)
		view.ConcurrentFlows = makeUnsupported("concurrent_flows", src, "count", scope, reason, ts)
		view.AvailableCapacity = makeUnsupported("available_capacity", src, "fraction", scope, reason, ts)
		view.MetricFreshness = capacityMetricFreshnessMap(view)
		return view
	}

	hm := pr.Host
	fresh := pr.Fresh
	qual := "MEASURED_HOST"

	if hm.CPUPercent != nil {
		view.CPUUtilization = makeMeasuredScalar("cpu_utilization", src, "%", scope, *hm.CPUPercent, 1, ts, fresh, qual, "proc_stat_active_jiffies_pct")
		if *hm.CPUPercent < 0 || *hm.CPUPercent > 100 {
			view.CPUUtilization = makeInvalid("cpu_utilization", src, "%", scope, "cpu_pct_out_of_range", 1, ts)
		}
	} else {
		view.CPUUtilization = makeMissing("cpu_utilization", src, "%", scope, "cpu_delta_not_measured_yet", ts)
	}

	if hm.CPUStealPercent != nil {
		view.CPUSteal = makeMeasuredScalar("cpu_steal", src, "%", scope, *hm.CPUStealPercent, 1, ts, fresh, qual, "proc_stat_steal_jiffies_pct")
		if *hm.CPUStealPercent < 0 || *hm.CPUStealPercent > 100 {
			view.CPUSteal = makeInvalid("cpu_steal", src, "%", scope, "cpu_steal_out_of_range", 1, ts)
		}
	} else {
		view.CPUSteal = makeMissing("cpu_steal", src, "%", scope, "cpu_steal_delta_not_measured_yet", ts)
	}

	if hm.MemoryPercent != nil {
		view.MemoryPressure = makeMeasuredScalar("memory_pressure", src, "%", scope, *hm.MemoryPercent, 1, ts, fresh, qual, "proc_meminfo_used_pct")
		if *hm.MemoryPercent < 0 || *hm.MemoryPercent > 100 {
			view.MemoryPressure = makeInvalid("memory_pressure", src, "%", scope, "memory_pct_out_of_range", 1, ts)
		}
	} else {
		view.MemoryPressure = makeMissing("memory_pressure", src, "%", scope, "meminfo_missing", ts)
	}

	if hm.NetTotalMbps != nil {
		view.NetworkThroughputMbps = makeMeasuredScalar("network_throughput", src, "Mbps", scope, *hm.NetTotalMbps, 1, ts, fresh, qual, "proc_net_dev_rx_tx_mbps")
	} else {
		view.NetworkThroughputMbps = makeMissing("network_throughput", src, "Mbps", scope, "net_rate_delta_not_measured_yet", ts)
	}

	if hm.NetUtilPercent != nil {
		view.NetworkUtilization = makeMeasuredScalar("network_utilization", src, "%", scope, *hm.NetUtilPercent, 1, ts, fresh, qual, "nic_throughput_over_link_speed_pct")
	} else if hm.NetTotalMbps != nil && hm.NetLinkSpeedMbps == nil {
		view.NetworkUtilization = makeUnsupported("network_utilization", src, "%", scope, "nic_link_speed_unknown", ts)
	} else {
		view.NetworkUtilization = makeMissing("network_utilization", src, "%", scope, "net_utilization_not_measured", ts)
	}

	if hm.FDUsageRatio != nil {
		view.SocketFDPressure = makeMeasuredScalar("socket_fd_pressure", src, "ratio", scope, *hm.FDUsageRatio, 1, ts, fresh, qual, "sys_fs_file_nr_allocated_over_max")
		if *hm.FDUsageRatio < 0 || *hm.FDUsageRatio > 1 {
			view.SocketFDPressure = makeInvalid("socket_fd_pressure", src, "ratio", scope, "fd_ratio_out_of_range", 1, ts)
		}
	} else {
		view.SocketFDPressure = makeMissing("socket_fd_pressure", src, "ratio", scope, "file_nr_missing", ts)
	}

	if hm.SocketsInUse != nil {
		view.SocketsInUse = makeMeasuredScalar("sockets_in_use", src, "count", scope, float64(*hm.SocketsInUse), 1, ts, fresh, qual, "proc_net_sockstat_used")
	} else {
		view.SocketsInUse = makeMissing("sockets_in_use", src, "count", scope, "sockstat_missing", ts)
	}

	if hm.ConcurrentKnown {
		view.ConcurrentFlows = makeMeasuredScalar("concurrent_flows", "passive_af_packet", "count", scope, float64(hm.ConcurrentFlows), 1, ts, fresh, "PASSIVE_OBSERVED", "active_established_inbound_flows")
	} else {
		view.ConcurrentFlows = makeMissing("concurrent_flows", "passive_af_packet", "count", scope, "collector_concurrency_not_reported", ts)
	}

	if pr.AvailableHeadroom != nil && pr.HeadroomState == "measured" {
		view.AvailableCapacity = makeMeasuredScalar("available_capacity", src, "fraction", scope, *pr.AvailableHeadroom, 1, ts, fresh, qual, "min_host_headroom_cpu_mem_fd_steal_net")
	} else if pr.HeadroomState == "invalid" {
		view.AvailableCapacity = makeInvalid("available_capacity", src, "fraction", scope, pr.HeadroomReason, 1, ts)
	} else {
		view.AvailableCapacity = makeMissing("available_capacity", src, "fraction", scope, firstNonEmpty(pr.HeadroomReason, "host_headroom_unavailable"), ts)
	}
	view.MetricFreshness = capacityMetricFreshnessMap(view)
	return view
}

func metricEnvelopeFreshnessLabel(e MetricEnvelope) string {
	switch e.State {
	case StateMeasured:
		if e.Fresh {
			return "fresh"
		}
		return "stale"
	case StateStale:
		return "stale"
	case StateUnsupported:
		return "unsupported"
	case StateInvalid:
		return "invalid"
	default:
		if !e.Timestamp.IsZero() && !e.Fresh {
			return "stale"
		}
		return "missing"
	}
}

func capacityMetricFreshnessMap(v NodeCapacityView) map[string]string {
	return map[string]string{
		"cpu_utilization":    metricEnvelopeFreshnessLabel(v.CPUUtilization),
		"cpu_steal":          metricEnvelopeFreshnessLabel(v.CPUSteal),
		"memory_pressure":    metricEnvelopeFreshnessLabel(v.MemoryPressure),
		"network_util":       metricEnvelopeFreshnessLabel(v.NetworkUtilization),
		"network_throughput": metricEnvelopeFreshnessLabel(v.NetworkThroughputMbps),
		"fd_pressure":        metricEnvelopeFreshnessLabel(v.SocketFDPressure),
		"sockets_in_use":     metricEnvelopeFreshnessLabel(v.SocketsInUse),
		"concurrent_flows":   metricEnvelopeFreshnessLabel(v.ConcurrentFlows),
		"available_capacity": metricEnvelopeFreshnessLabel(v.AvailableCapacity),
	}
}

func correlateServiceProbe(tw storage.InboundDigitalTwinRecord, eps []storage.ServiceEndpointRecord, edges []storage.InfraDependencyEdgeRecord, probes []storage.ServiceProbeSample, opts Options, now time.Time) ServiceProbeSummaryView {
	scope := fmt.Sprintf("inbound=%s#%d", tw.NodeID, tw.InboundID)
	view := ServiceProbeSummaryView{
		DNSResolutionMs: makeMissing("dns_resolution_latency", "panel_service_probe", "ms", scope, "no_linked_service_probe", time.Time{}),
		TLSHealth:       makeMissing("tls_health", "panel_service_probe", "ratio", scope, "no_linked_service_probe", time.Time{}),
	}

	// Collect candidate hostnames & service IDs mapped to this inbound.
	hostSet := map[string]bool{}
	for _, h := range tw.PublicHostnames {
		if n := strings.ToLower(strings.TrimSpace(h)); n != "" {
			hostSet[n] = true
		}
	}
	for _, e := range edges {
		if e.NodeID == tw.NodeID && e.InboundID == tw.InboundID && strings.TrimSpace(e.FQDN) != "" {
			hostSet[strings.ToLower(strings.TrimSpace(e.FQDN))] = true
		}
	}

	epByID := map[string]storage.ServiceEndpointRecord{}
	for _, ep := range eps {
		epByID[ep.ServiceID] = ep
	}

	var matchedProbes []storage.ServiceProbeSample
	for _, p := range probes {
		if p.NodeID == tw.NodeID && p.InboundID == tw.InboundID {
			matchedProbes = append(matchedProbes, p)
			continue
		}
		if rn := strings.ToLower(strings.TrimSpace(p.RecordName)); rn != "" && hostSet[rn] {
			matchedProbes = append(matchedProbes, p)
			continue
		}
	}
	if len(matchedProbes) == 0 {
		// Fall back to endpoint cert metadata if endpoint maps to inbound even before first probe sample.
		for _, ep := range eps {
			if (ep.NodeID == tw.NodeID && ep.InboundID == tw.InboundID) || hostSet[strings.ToLower(strings.TrimSpace(ep.RecordName))] {
				view.ServiceID = ep.ServiceID
				view.RecordName = ep.RecordName
				view.DNSZone = ep.DNSZone
				view.TLSCertExpiresAt = ep.CertValidUntil
				if !ep.LastVerifiedAt.IsZero() {
					fresh := now.Sub(ep.LastVerifiedAt) <= opts.ProbeMaxAge && !ep.LastVerifiedAt.After(now.Add(time.Minute))
					certOK := ep.CertValidUntil.IsZero() || ep.CertValidUntil.After(now)
					v := 0.0
					if certOK && strings.EqualFold(ep.HealthStatus, "healthy") {
						v = 1.0
					}
					view.TLSCertValid = certOK
					view.ObservedAt = ep.LastVerifiedAt
					view.TLSHealth = makeMeasuredScalar("tls_health", "service_endpoint_registry", "ratio", scope, v, 1, ep.LastVerifiedAt, fresh, "ENDPOINT_HEALTH", "cert_valid_and_service_healthy")
					if !ep.CertValidUntil.IsZero() {
						days := ep.CertValidUntil.Sub(now).Hours() / 24.0
						view.TLSDaysRemaining = &days
					}
				}
				break
			}
		}
		return view
	}

	latest := matchedProbes[0]
	view.ServiceID = latest.ServiceID
	view.RecordName = latest.RecordName
	view.DNSZone = latest.DNSZone
	view.ObservedAt = latest.ObservedAt
	view.TLSHandshakeOK = latest.TLSHandshakeOK
	view.TLSCertValid = latest.TLSCertValid
	view.TLSCertExpiresAt = latest.TLSCertExpiresAt
	view.TLSError = latest.TLSError
	view.HTTPHealthOK = latest.HTTPHealthOK
	if !latest.TLSCertExpiresAt.IsZero() {
		days := latest.TLSCertExpiresAt.Sub(now).Hours() / 24.0
		view.TLSDaysRemaining = &days
	}

	fresh := !latest.ObservedAt.IsZero() && now.Sub(latest.ObservedAt) <= opts.ProbeMaxAge && !latest.ObservedAt.After(now.Add(time.Minute))
	var dnsLatVals []float64
	tlsOKCnt := 0
	probeCount := 0
	for _, p := range matchedProbes {
		if fresh && now.Sub(p.ObservedAt) > opts.ProbeMaxAge {
			continue
		}
		probeCount++
		if p.DNSLatencyMeasured {
			dnsLatVals = append(dnsLatVals, p.DNSLatencyMs)
		}
		if p.TLSHandshakeOK && p.TLSCertValid {
			tlsOKCnt++
		}
	}
	if probeCount == 0 {
		probeCount = len(matchedProbes)
	}
	if len(dnsLatVals) > 0 {
		view.DNSResolutionMs = summarizeDistribution(dnsLatVals, "dns_resolution_latency", "panel_service_probe", "ms", scope, latest.ObservedAt, fresh, "MEASURED_PROBE", "resolver_lookup_duration_ms", "dns_latency_not_measured", true)
	} else {
		view.DNSResolutionMs = makeMissing("dns_resolution_latency", "panel_service_probe", "ms", scope, "dns_lookup_failed_or_unmeasured", latest.ObservedAt)
	}
	tlsScore := float64(tlsOKCnt) / float64(probeCount)
	view.TLSHealth = makeMeasuredScalar("tls_health", "panel_service_probe", "ratio", scope, tlsScore, probeCount, latest.ObservedAt, fresh, "MEASURED_PROBE", "tls_handshake_and_cert_validity_rate")
	_ = epByID
	return view
}

func indexResultsForAggregates(rows []storage.BenchmarkResultRecord, opts aggregate.Options, now time.Time) map[string][]storage.BenchmarkResultRecord {
	byKey := map[string][]storage.BenchmarkResultRecord{}
	for _, r := range rows {
		if r.Invalidated || r.ValidationStatus == benchmark.ValidationRejected ||
			r.ValidationStatus == benchmark.ValidationFlagged || len(r.ValidationFlags) > 0 ||
			r.MeasuredAt.IsZero() || r.MeasuredAt.After(now.Add(opts.MaxFutureSkew)) || now.Sub(r.MeasuredAt) > opts.MaxAge {
			continue
		}
		isp := r.ISPFamily
		if strings.TrimSpace(isp) == "" {
			isp = "unknown"
		}
		pathClass := benchmark.PathClassification(strings.TrimSpace(r.PathClassification))
		if pathClass == "" {
			pathClass = benchmark.PathUnverified
		}
		acc := strings.TrimSpace(r.AccessType)
		if acc == "" {
			acc = string(benchmark.AccessUnknown)
		}
		src := benchmark.EvidenceSource(r.EvidenceSource)
		pk := aggregate.PartitionKey{
			EvidenceSource:     src,
			PathClassification: pathClass,
			TrustLevel:         benchmark.DeriveTrustLevel(src, pathClass),
			ISPFamily:          isp,
			ASN:                r.ASN,
			Region:             geoip.CleanProvince(r.Region),
			AccessType:         acc,
			NodeID:             r.NodeID,
			InboundID:          r.InboundID,
			ConfigRevision:     r.ConfigRevision,
			Protocol:           r.Protocol,
			Transport:          r.Transport,
			Security:           r.Security,
			CoreVersion:        r.CoreVersion,
			ClientVersion:      r.ClientVersion,
			WorkloadID:         r.WorkloadID,
			WorkloadVersion:    r.WorkloadVersion,
			EndpointID:         r.EndpointID,
			ExperimentID:       r.ExperimentID,
			ExperimentArm:      r.ExperimentArm,
		}
		byKey[pk.Key()] = append(byKey[pk.Key()], r)
	}
	return byKey
}

func summarizeAgentHealth(agents []storage.BenchmarkAgent, jobs []storage.BenchmarkJob, staleAge time.Duration, now time.Time) AgentHealthSummary {
	h := AgentHealthSummary{TotalAgents: len(agents)}
	for _, a := range agents {
		if !a.RevokedAt.IsZero() || a.EnrollmentStatus == "revoked" {
			h.RevokedAgents++
			h.Alerts = append(h.Alerts, fmt.Sprintf("agent %s revoked (%s)", a.AgentID, a.RevokedReason))
			continue
		}
		if a.EnrollmentStatus == "enrolled" {
			h.EnrolledAgents++
			if !a.LastHeartbeat.IsZero() && now.Sub(a.LastHeartbeat) <= staleAge {
				h.OnlineAgents++
			} else {
				h.StaleAgents++
				h.Alerts = append(h.Alerts, fmt.Sprintf("agent %s heartbeat stale/missing", a.AgentID))
			}
		}
	}
	for _, j := range jobs {
		if j.State == "failed" || j.State == "expired" {
			h.RecentFailedJobs++
		}
	}
	if h.TotalAgents == 0 {
		h.Alerts = append(h.Alerts, "no_enrolled_benchmark_agents")
	}
	return h
}

func buildInboundQualityReport(
	tw storage.InboundDigitalTwinRecord,
	nc NodeCapacityView,
	capByNode map[string]NodeCapacityView,
	probe ServiceProbeSummaryView,
	aggs []aggregate.Aggregate,
	resultsByKey map[string][]storage.BenchmarkResultRecord,
	allResults []storage.BenchmarkResultRecord,
	passiveRows []storage.PassiveRouteWindow,
	opts Options,
	now time.Time,
) InboundQualityReport {
	obj := strings.ToLower(strings.TrimSpace(tw.ObjectiveClass))
	switch obj {
	case string(optimizer.Speed), string(optimizer.Gaming), "balanced":
	default:
		obj = "unknown"
	}
	nodeAttr := strings.TrimSpace(tw.NodeAttribution)
	if nodeAttr == "" {
		if storage.IsUnresolvedTwin(tw) {
			nodeAttr = storage.NodeAttributionUnresolved
		} else {
			nodeAttr = storage.NodeAttributionResolved
		}
	}
	rep := InboundQualityReport{
		TwinKey:                tw.TwinKey,
		NodeID:                 tw.NodeID,
		NodeAttribution:        nodeAttr,
		NodeAttributionSource:  strings.TrimSpace(tw.NodeAttributionSource),
		OwnershipVerified:      storage.CanMutateAttribution(tw),
		InboundID:              tw.InboundID,
		DisplayName:            firstNonEmpty(tw.DisplayName, fmt.Sprintf("%s#%d", tw.NodeID, tw.InboundID)),
		OriginalRemark:         tw.OriginalRemark,
		Protocol:               tw.Protocol,
		Transport:              tw.Transport,
		Security:               tw.Security,
		ListenerPort:           int(tw.ListenerPort),
		AdvertisedPort:         int(tw.AdvertisedPort),
		ConfigRevision:         tw.ConfigRevision,
		RevisionNumber:         int64(tw.RevisionNumber),
		ObjectiveClass:         obj,
		Enable:                 tw.Enable,
		PresentUpstream:        tw.PresentUpstream,
		Stale:                  tw.Stale,
		Protected:              tw.Protected,
		Frozen:                 tw.Frozen,
		PublicHostnames:        append([]string(nil), tw.PublicHostnames...),
		CertSNI:                tw.CertSNI,
		ServerOverloadDetected: nc.Overloaded,
		OverloadReasons:        append([]string(nil), nc.OverloadReasons...),
		NodeCapacity:           nc,
		ServiceProbe:           probe,
		DeploymentAuthorized:   false,
	}

	// 1. Collect matching active operational aggregates for (NodeID, InboundID).
	for _, a := range aggs {
		if a.Key.NodeID != tw.NodeID || a.Key.InboundID != tw.InboundID {
			continue
		}
		if a.Key.EvidenceSource != benchmark.SourceActiveBenchmark {
			continue
		}
		av := buildActiveISPView(tw, a, resultsByKey[a.AggregateKey], opts, now)
		rep.ActiveISPs = append(rep.ActiveISPs, av)
	}
	sort.Slice(rep.ActiveISPs, func(i, j int) bool {
		if rep.ActiveISPs[i].OperationalEligible != rep.ActiveISPs[j].OperationalEligible {
			return rep.ActiveISPs[i].OperationalEligible
		}
		if rep.ActiveISPs[i].ISPFamily != rep.ActiveISPs[j].ISPFamily {
			return rep.ActiveISPs[i].ISPFamily < rep.ActiveISPs[j].ISPFamily
		}
		return rep.ActiveISPs[i].LastMeasuredAt.After(rep.ActiveISPs[j].LastMeasuredAt)
	})
	if len(rep.ActiveISPs) > 0 {
		best := rep.ActiveISPs[0]
		rep.ActiveOverall = &best
	}

	// Also detect if there were malformed/flagged active submissions for this inbound that got excluded!
	excludedInvalid := 0
	for _, r := range allResults {
		if r.NodeID == tw.NodeID && r.InboundID == tw.InboundID &&
			(r.ValidationStatus == benchmark.ValidationRejected || r.ValidationStatus == benchmark.ValidationFlagged || r.Invalidated) {
			excludedInvalid++
		}
	}
	if excludedInvalid > 0 {
		rep.Caveats = append(rep.Caveats, fmt.Sprintf("%d invalid/flagged/invalidated benchmark submission(s) isolated prior to aggregation", excludedInvalid))
	}

	// 2. Collect strictly passive collector windows preserving unresolved twin observations
	// without inventing remote node ownership.
	passiveByISPMap := map[string][]storage.PassiveRouteWindow{}
	var allInboundPassive []storage.PassiveRouteWindow
	collectorNodeSet := map[string]bool{}
	hasUnattributed := false
	for _, w := range passiveRows {
		matched, prov := storage.MatchTwinToPassiveWindow(tw, w)
		if !matched {
			continue
		}
		if prov == storage.ObsProvenanceObservedLocalUnattributed {
			hasUnattributed = true
		}
		if nid := strings.TrimSpace(w.NodeID); nid != "" {
			collectorNodeSet[nid] = true
		}
		allInboundPassive = append(allInboundPassive, w)
		ispFam := benchmark.ResolveISPFamily(w.ASN, w.ISP, w.ISP)
		if strings.TrimSpace(ispFam) == "" {
			ispFam = "unknown"
		}
		passiveByISPMap[ispFam] = append(passiveByISPMap[ispFam], w)
	}
	collectorNodes := make([]string, 0, len(collectorNodeSet))
	for nid := range collectorNodeSet {
		collectorNodes = append(collectorNodes, nid)
	}
	sort.Strings(collectorNodes)
	if len(allInboundPassive) > 0 {
		if hasUnattributed || storage.IsUnresolvedTwin(tw) {
			rep.ObservationProvenance = storage.ObsProvenanceObservedLocalUnattributed
			if len(collectorNodes) > 0 {
				rep.ObservedCollectorNodeID = strings.Join(collectorNodes, ",")
				if obsCap, ok := capByNode[collectorNodes[0]]; ok && len(collectorNodes) == 1 {
					obsCopy := obsCap
					rep.ObservedCollectorCapacity = &obsCopy
					if obsCap.Overloaded && !rep.ServerOverloadDetected {
						rep.ServerOverloadDetected = true
						rep.OverloadReasons = append(rep.OverloadReasons, obsCap.OverloadReasons...)
					}
				}
			}
			rep.Caveats = append(rep.Caveats, "observed_on_local_collector_ownership_unresolved")
		} else {
			rep.ObservationProvenance = storage.ObsProvenanceMeasuredAttributed
		}
	} else {
		rep.ObservationProvenance = storage.ObsProvenanceUnmatched
	}

	for ispFam, rows := range passiveByISPMap {
		pv := buildPassiveISPView(tw, ispFam, rows, opts, now)
		rep.PassiveISPs = append(rep.PassiveISPs, pv)
	}
	sort.Slice(rep.PassiveISPs, func(i, j int) bool { return rep.PassiveISPs[i].ISPFamily < rep.PassiveISPs[j].ISPFamily })
	if len(allInboundPassive) > 0 {
		ov := buildPassiveISPView(tw, "all_observed_isps", allInboundPassive, opts, now)
		rep.PassiveOverall = &ov
	}

	// 3. Evaluate Speed vs Gaming objective without manufacturing fake numbers or geographic RTT bias.
	effCap := nc
	if rep.ObservedCollectorCapacity != nil && rep.ObservedCollectorCapacity.Overloaded {
		effCap = *rep.ObservedCollectorCapacity
	}
	rep.Objective = evaluateInboundObjective(tw, rep.ActiveISPs, rep.PassiveOverall, effCap, opts)

	if rep.ServerOverloadDetected {
		rep.Caveats = append(rep.Caveats, "simultaneous server resource pressure detected ("+strings.Join(rep.OverloadReasons, "; ")+"); do not misattribute host overload to ISP throttling")
	}
	if rep.PassiveOverall != nil && rep.PassiveOverall.EarlyDropRate.State == StateMeasured &&
		rep.PassiveOverall.EarlyDropRate.Value != nil && *rep.PassiveOverall.EarlyDropRate.Value >= 0.15 {
		rep.Caveats = append(rep.Caveats, fmt.Sprintf("elevated_early_disconnects (%.1f%%)", *rep.PassiveOverall.EarlyDropRate.Value*100))
	}
	if probe.TLSHealth.State == StateMeasured && probe.TLSHealth.Value != nil && *probe.TLSHealth.Value < 1.0 {
		rep.Caveats = append(rep.Caveats, "tls_health_degraded")
	}
	return rep
}

func buildActiveISPView(tw storage.InboundDigitalTwinRecord, a aggregate.Aggregate, rows []storage.BenchmarkResultRecord, opts Options, now time.Time) ActiveISPBenchmarkView {
	scope := fmt.Sprintf("active_benchmark|ISP=%s|inbound=%s#%d|rev=%s", a.Key.ISPFamily, tw.NodeID, tw.InboundID, a.Key.ConfigRevision)
	ts := a.LastMeasuredAt
	fresh := a.Fresh && !ts.IsZero() && now.Sub(ts) <= opts.ActiveMaxAge && !ts.After(now.Add(5*time.Minute))
	qual := a.EvidenceQuality

	view := ActiveISPBenchmarkView{
		ISPFamily:           a.Key.ISPFamily,
		ISPCode:             benchmark.ISPCodeForFamily(a.Key.ISPFamily),
		AggregateKey:        a.AggregateKey,
		CoverageStatus:      a.CoverageStatus,
		EvidenceQuality:     qual,
		OperationalEligible: a.OperationalEligible,
		ConfigRevision:      a.Key.ConfigRevision,
		EndpointID:          a.Key.EndpointID,
		WorkloadID:          a.Key.WorkloadID,
		Fresh:               fresh,
		VerifiedAgents:      a.IndependentAgents,
		IndependentWindows:  a.IndependentWindows,
		CompletedWorkloads:  a.CompletedWorkloads,
		FailedWorkloads:     a.FailedWorkloads,
		Attempts:            a.TotalAttempts,
		DLGoodput:           envFromAggregateSummary(a.DownloadMbps, "dl_goodput", scope, ts, fresh, qual),
		ULGoodput:           envFromAggregateSummary(a.UploadMbps, "ul_goodput", scope, ts, fresh, qual),
		HandshakeLatency:    envFromAggregateSummary(a.ConnectMs, "handshake_latency", scope, ts, fresh, qual),
		RTTP50:              envFromAggregateSummary(a.RTTP50Ms, "rtt_p50", scope, ts, fresh, qual),
		RTTP95:              envFromAggregateSummary(a.RTTP95Ms, "rtt_p95", scope, ts, fresh, qual),
		LoadedLatency:       envFromAggregateSummary(a.LoadedRTTMs, "loaded_latency", scope, ts, fresh, qual),
		JitterIPDV:          envFromAggregateSummary(a.JitterMs, "jitter_ipdv", scope, ts, fresh, qual),
		PacketLossRate:      envFromAggregateSummary(a.PacketLossRate, "packet_loss_rate", scope, ts, fresh, qual),
		RetransmissionRate:  envFromAggregateSummary(a.RetransmissionRate, "retransmission_rate", scope, ts, fresh, qual),
		EarlyDropRate:       makeUnsupported("early_drop_rate", string(benchmark.SourceActiveBenchmark), "fraction", scope, "active_benchmark_reports_interrupted_disconnect_rate", ts),
		LastMeasuredAt:      ts,
		Caveats:             append([]string(nil), a.Caveats...),
	}

	if a.AuthoritativeSuccessRate.Usable() && a.TotalAttempts > 0 {
		view.SuccessRate = makeMeasuredScalar("success_rate", string(benchmark.SourceActiveBenchmark), "fraction", scope, a.AuthoritativeSuccessRate.Value, a.TotalAttempts, ts, fresh, qual, "successes/attempts")
		discRate := float64(a.TotalFailures+a.TotalInterrupted+a.TotalTimeouts) / float64(a.TotalAttempts)
		if discRate > 1 {
			discRate = 1
		}
		view.DisconnectRate = makeMeasuredScalar("disconnect_rate", string(benchmark.SourceActiveBenchmark), "fraction", scope, discRate, a.TotalAttempts, ts, fresh, qual, "(failures+interrupted+timeouts)/attempts")
	} else {
		view.SuccessRate = makeMissing("success_rate", string(benchmark.SourceActiveBenchmark), "fraction", scope, "no_attempts", ts)
		view.DisconnectRate = makeMissing("disconnect_rate", string(benchmark.SourceActiveBenchmark), "fraction", scope, "no_attempts", ts)
	}

	// Derive P99 RTT & session duration distributions from underlying validated result rows for this cohort.
	var p99Vals, durSecVals []float64
	for _, r := range rows {
		if r.RTTP99State == string(optimizer.MetricMeasured) && r.RTTP99Ms > 0 {
			p99Vals = append(p99Vals, r.RTTP99Ms)
		}
		if r.DurationMs > 0 {
			durSecVals = append(durSecVals, float64(r.DurationMs)/1000.0)
		}
	}
	if len(p99Vals) > 0 {
		view.RTTP99 = summarizeDistribution(p99Vals, "rtt_p99", string(benchmark.SourceActiveBenchmark), "ms", scope, ts, fresh, qual, "application_rtt_p99", "p99_not_measured", false)
		// Preserve single-cohort P99 if already measured in an individual 20+ attempt workload!
		if view.RTTP99.P99 == nil && view.RTTP99.P50 != nil {
			view.RTTP99.P99 = view.RTTP99.Value
		}
	} else {
		view.RTTP99 = makeMissing("rtt_p99", string(benchmark.SourceActiveBenchmark), "ms", scope, "insufficient_samples_for_p99", ts)
	}
	if len(durSecVals) > 0 {
		view.SessionDuration = summarizeDistribution(durSecVals, "session_duration", string(benchmark.SourceActiveBenchmark), "s", scope, ts, fresh, qual, "benchmark_workload_duration_s", "duration_not_measured", false)
	} else {
		view.SessionDuration = makeMissing("session_duration", string(benchmark.SourceActiveBenchmark), "s", scope, "duration_not_recorded", ts)
	}

	// Asymmetric DL/UL detection.
	if view.DLGoodput.State == StateMeasured && view.ULGoodput.State == StateMeasured &&
		view.DLGoodput.Value != nil && view.ULGoodput.Value != nil && *view.ULGoodput.Value > 0 && *view.DLGoodput.Value > 0 {
		ratio := *view.DLGoodput.Value / *view.ULGoodput.Value
		view.AsymmetryRatio = floatPtr(ratio)
		if ratio >= 3.0 || ratio <= (1.0/3.0) {
			view.AsymmetricDLUL = true
			view.Caveats = append(view.Caveats, fmt.Sprintf("asymmetric_dl_ul_goodput (DL/UL=%.2fx)", ratio))
		}
	}
	if view.DLGoodput.MisleadingAverage || view.ULGoodput.MisleadingAverage || view.RTTP95.MisleadingAverage {
		view.MisleadingAverage = true
		view.Caveats = append(view.Caveats, "mean_diverges_from_median_or_heavy_tail_outliers_present")
	}
	if strings.TrimSpace(tw.ConfigRevision) != "" && strings.TrimSpace(a.Key.ConfigRevision) != "" && tw.ConfigRevision != a.Key.ConfigRevision {
		view.Caveats = append(view.Caveats, fmt.Sprintf("benchmark_revision_%s_differs_from_live_twin_revision_%s", a.Key.ConfigRevision, tw.ConfigRevision))
	}
	return view
}

func buildPassiveISPView(tw storage.InboundDigitalTwinRecord, ispFam string, rows []storage.PassiveRouteWindow, opts Options, now time.Time) PassiveISPTelemetryView {
	scope := fmt.Sprintf("passive_telemetry|ISP=%s|inbound=%s#%d", ispFam, tw.NodeID, tw.InboundID)
	view := PassiveISPTelemetryView{
		ISPFamily:          ispFam,
		ISPCode:            benchmark.ISPCodeForFamily(ispFam),
		WindowCount:        len(rows),
		ThroughputKind:     "observed_passive_demand",
		MaxSpeedClaimed:    false,
		TCPScopeOnly:       true,
		ObservedDemandNote: "passive_goodput_reflects_user_demand_and_path_conditions_not_max_server_capacity",
	}

	var latest time.Time
	asnSet := map[uint]bool{}
	collectorNodeSet := map[string]bool{}
	hasUnattributed := false
	var (
		totAtt, totOK, totFail, totEarly int
		totUDPAtt, totUDPOK, totUDPEarly int
		totQUICInitial                   int
		downPkts, downRetrans            int
		upPkts, upRetrans                int
		activeFlows                      int
		rttSamples, hsSamples, durVals   []float64
		dlMbpsVals, ulMbpsVals           []float64
		peakConns                        = -1
		invalidCounts                    bool
		dlInvalid, ulInvalid             bool
	)

	for _, w := range rows {
		if w.WindowStart.After(now.Add(2 * time.Minute)) {
			invalidCounts = true
			continue
		}
		if w.WindowStart.After(latest) {
			latest = w.WindowStart
		}
		if nid := strings.TrimSpace(w.NodeID); nid != "" {
			collectorNodeSet[nid] = true
		}
		if w.Attribution == "unresolved_attribution" || w.Attribution == "mixed" || storage.IsUnresolvedTwin(tw) {
			hasUnattributed = true
		}
		if w.ASN != 0 {
			asnSet[w.ASN] = true
		}
		if w.GoodputKBps < 0 || math.IsNaN(w.GoodputKBps) || math.IsInf(w.GoodputKBps, 0) {
			invalidCounts = true
			dlInvalid = true
		}
		if w.UpGoodputKBps < 0 || math.IsNaN(w.UpGoodputKBps) || math.IsInf(w.UpGoodputKBps, 0) {
			invalidCounts = true
			ulInvalid = true
		}
		rttSamples = append(rttSamples, w.RTTSamples...)
		hsSamples = append(hsSamples, w.HandshakeSamples...)
		durVals = append(durVals, w.SessionDurations...)
		if w.Attempts < 0 || w.OK < 0 || w.HandshakeFail < 0 || w.EarlyDrops < 0 ||
			w.OK > w.Attempts || w.EarlyDrops > w.Attempts ||
			w.RetransPkts > w.DataPkts || w.UpRetransPkts > w.UpDataPkts {
			invalidCounts = true
			continue
		}
		totAtt += w.Attempts
		totOK += w.OK
		totFail += w.HandshakeFail
		totEarly += w.EarlyDrops
		totUDPAtt += w.UDPAttempts
		totUDPOK += w.UDPOK
		totUDPEarly += w.UDPEarlyDrops
		totQUICInitial += w.QUICInitialPkts
		downPkts += w.DataPkts
		downRetrans += w.RetransPkts
		upPkts += w.UpDataPkts
		upRetrans += w.UpRetransPkts
		activeFlows += w.ActiveFlows

		if w.GoodputKBps > 0 && (w.GoodputSamples > 0 || w.ActiveFlows > 0 || w.GoodputSamples == 0) {
			// collector GoodputKBps = KiB/s -> Mbit/s
			dlMbpsVals = append(dlMbpsVals, w.GoodputKBps*1024.0*8.0/1e6)
		}
		if w.UpGoodputKBps > 0 && (w.UpGoodputSamples > 0 || w.ActiveFlows > 0 || w.UpGoodputSamples == 0) {
			ulMbpsVals = append(ulMbpsVals, w.UpGoodputKBps*1024.0*8.0/1e6)
		}
		if w.PeakConcurrentConns >= 0 {
			if peakConns < 0 || w.PeakConcurrentConns > peakConns {
				peakConns = w.PeakConcurrentConns
			}
		}
	}

	for a := range asnSet {
		view.ASNs = append(view.ASNs, a)
	}
	sort.Slice(view.ASNs, func(i, j int) bool { return view.ASNs[i] < view.ASNs[j] })
	for nid := range collectorNodeSet {
		view.ObservedCollectorNodes = append(view.ObservedCollectorNodes, nid)
	}
	sort.Strings(view.ObservedCollectorNodes)
	if len(rows) > 0 {
		if hasUnattributed {
			view.ObservationProvenance = storage.ObsProvenanceObservedLocalUnattributed
		} else {
			view.ObservationProvenance = storage.ObsProvenanceMeasuredAttributed
		}
	} else {
		view.ObservationProvenance = storage.ObsProvenanceUnmatched
	}

	view.LastWindowAt = latest
	view.Attempts = totAtt
	view.ActiveFlows = activeFlows
	fresh := !latest.IsZero() && now.Sub(latest) <= opts.PassiveFreshAge && !latest.After(now.Add(2*time.Minute))
	view.Fresh = fresh
	src := "passive_af_packet"
	qual := "PASSIVE_OBSERVED"

	if invalidCounts {
		view.Caveats = append(view.Caveats, "corrupted_or_out_of_bounds_passive_window_detected")
	}

	if dlInvalid && len(dlMbpsVals) == 0 {
		view.DLGoodput = makeInvalid("passive_dl_goodput", src, "Mbps", scope, "malformed_negative_or_non_finite_goodput", len(rows), latest)
	} else {
		view.DLGoodput = summarizeDistribution(dlMbpsVals, "passive_dl_goodput", src, "Mbps", scope, latest, fresh, qual, "passive_sustained_dl_goodput_mbps", "no_qualifying_downlink_flows", false)
	}
	if ulInvalid && len(ulMbpsVals) == 0 {
		view.ULGoodput = makeInvalid("passive_ul_goodput", src, "Mbps", scope, "malformed_negative_or_non_finite_goodput", len(rows), latest)
	} else {
		view.ULGoodput = summarizeDistribution(ulMbpsVals, "passive_ul_goodput", src, "Mbps", scope, latest, fresh, qual, "passive_sustained_ul_goodput_mbps", "no_qualifying_uplink_flows", false)
	}

	if totAtt > 0 {
		sr := float64(totOK) / float64(totAtt)
		ed := float64(totEarly) / float64(totAtt)
		dr := float64(totFail+totEarly) / float64(totAtt)
		if dr > 1 {
			dr = 1
		}
		view.SuccessRate = makeMeasuredScalar("passive_success_rate", src, "fraction", scope, sr, totAtt, latest, fresh, qual, "handshake_ok/attempts")
		view.EarlyDropRate = makeMeasuredScalar("passive_early_drop_rate", src, "fraction", scope, ed, totAtt, latest, fresh, qual, "early_drops/attempts")
		view.DisconnectRate = makeMeasuredScalar("passive_disconnect_rate", src, "fraction", scope, dr, totAtt, latest, fresh, qual, "(handshake_fail+early_drops)/attempts")
	} else if invalidCounts {
		view.SuccessRate = makeInvalid("passive_success_rate", src, "fraction", scope, "malformed_attempt_counts", 0, latest)
		view.EarlyDropRate = makeInvalid("passive_early_drop_rate", src, "fraction", scope, "malformed_attempt_counts", 0, latest)
		view.DisconnectRate = makeInvalid("passive_disconnect_rate", src, "fraction", scope, "malformed_attempt_counts", 0, latest)
	} else {
		view.SuccessRate = makeMissing("passive_success_rate", src, "fraction", scope, "no_passive_attempts", latest)
		view.EarlyDropRate = makeMissing("passive_early_drop_rate", src, "fraction", scope, "no_passive_attempts", latest)
		view.DisconnectRate = makeMissing("passive_disconnect_rate", src, "fraction", scope, "no_passive_attempts", latest)
	}

	view.HandshakeLatency = summarizeDistribution(hsSamples, "passive_handshake_latency", src, "ms", scope, latest, fresh, qual, "tcp_tls_or_udp_handshake_ms", "handshake_latency_not_recorded", true)
	view.SessionDuration = summarizeDistribution(durVals, "passive_session_duration", src, "s", scope, latest, fresh, qual, "established_flow_duration_s", "session_duration_not_recorded", true)
	view.RTTP50 = summarizeDistribution(rttSamples, "passive_rtt_p50", src, "ms", scope, latest, fresh, qual, "passive_network_rtt_p50", "no_passive_rtt_samples", true)
	view.RTTP95 = view.RTTP50
	if view.RTTP95.State == StateMeasured && view.RTTP95.P95 != nil {
		view.RTTP95.Name = "passive_rtt_p95"
		view.RTTP95.Value = view.RTTP95.P95
	}
	if len(rttSamples) >= 20 && view.RTTP95.P99 != nil {
		view.RTTP99 = view.RTTP95
		view.RTTP99.Name = "passive_rtt_p99"
		view.RTTP99.Value = view.RTTP99.P99
	} else {
		view.RTTP99 = makeMissing("passive_rtt_p99", src, "ms", scope, "insufficient_samples_for_p99_min_20", latest)
	}

	view.LoadedLatency = makeUnsupported("loaded_latency", src, "ms", scope, "passive_collector_does_not_inject_synthetic_load", latest)
	view.JitterIPDV = makeUnsupported("jitter_ipdv", src, "ms", scope, "passive_bucket_aggregates_heterogeneous_flows_p95_minus_p50_disallowed", latest)
	view.PacketLossRate = makeUnsupported("packet_loss_rate", src, "fraction", scope, "passive_collector_tracks_tcp_retransmissions_not_l3_packet_loss", latest)

	udpOnly := isUDPOnlyPassiveCohort(tw, rows, totUDPAtt, totQUICInitial, downPkts, upPkts)
	if downPkts > 0 {
		view.DLRetransmissionRate = makeMeasuredScalar("passive_dl_retransmission_rate", src, "fraction", scope, float64(downRetrans)/float64(downPkts), downPkts, latest, fresh, qual, "tcp_downlink_retrans_pkts/data_pkts")
	} else if udpOnly {
		view.DLRetransmissionRate = makeUnsupported("passive_dl_retransmission_rate", src, "fraction", scope, "tcp_retransmission_not_applicable_to_udp_flows", latest)
	} else {
		view.DLRetransmissionRate = makeMissing("passive_dl_retransmission_rate", src, "fraction", scope, "no_downlink_data_packets", latest)
	}
	if upPkts > 0 {
		view.ULRetransmissionRate = makeMeasuredScalar("passive_ul_retransmission_rate", src, "fraction", scope, float64(upRetrans)/float64(upPkts), upPkts, latest, fresh, qual, "tcp_uplink_retrans_pkts/data_pkts")
	} else if udpOnly {
		view.ULRetransmissionRate = makeUnsupported("passive_ul_retransmission_rate", src, "fraction", scope, "tcp_retransmission_not_applicable_to_udp_flows", latest)
	} else {
		view.ULRetransmissionRate = makeMissing("passive_ul_retransmission_rate", src, "fraction", scope, "no_uplink_data_packets", latest)
	}

	if totUDPAtt > 0 || totQUICInitial > 0 || udpOnly {
		uq := &UDPQualityView{
			Attempts:           totUDPAtt,
			OK:                 totUDPOK,
			EarlyDrops:         totUDPEarly,
			QUICInitialPkts:    totQUICInitial,
			LossAndJitterState: StateUnsupported,
			Reason:             "passive_udp_tracks_handshake_and_early_drops_not_l3_loss_or_jitter",
		}
		if totUDPAtt > 0 {
			uq.HandshakeSuccessRate = makeMeasuredScalar("udp_handshake_success_rate", src, "fraction", scope, float64(totUDPOK)/float64(totUDPAtt), totUDPAtt, latest, fresh, qual, "udp_ok/udp_attempts")
			uq.EarlyDisconnectRate = makeMeasuredScalar("udp_early_disconnect_rate", src, "fraction", scope, float64(totUDPEarly)/float64(totUDPAtt), totUDPAtt, latest, fresh, qual, "udp_early_drops/udp_attempts")
		} else {
			uq.HandshakeSuccessRate = makeMissing("udp_handshake_success_rate", src, "fraction", scope, "no_udp_attempts", latest)
			uq.EarlyDisconnectRate = makeMissing("udp_early_disconnect_rate", src, "fraction", scope, "no_udp_attempts", latest)
		}
		view.UDPQuality = uq
	}

	if peakConns >= 0 {
		view.ConcurrentConnections = makeMeasuredScalar("concurrent_connections", src, "count", scope, float64(peakConns), len(rows), latest, fresh, qual, "peak_concurrent_established_flows")
	} else {
		view.ConcurrentConnections = makeMissing("concurrent_connections", src, "count", scope, "peak_concurrent_conns_not_reported", latest)
	}

	if view.DLGoodput.State == StateMeasured && view.ULGoodput.State == StateMeasured &&
		view.DLGoodput.Value != nil && view.ULGoodput.Value != nil && *view.ULGoodput.Value > 0 && *view.DLGoodput.Value > 0 {
		ratio := *view.DLGoodput.Value / *view.ULGoodput.Value
		view.AsymmetryRatio = floatPtr(ratio)
		if ratio >= 3.0 || ratio <= (1.0/3.0) {
			view.AsymmetricDLUL = true
			view.Caveats = append(view.Caveats, fmt.Sprintf("asymmetric_dl_ul_demand (DL/UL=%.2fx)", ratio))
		}
	}
	if view.DLGoodput.MisleadingAverage || view.ULGoodput.MisleadingAverage || view.RTTP50.MisleadingAverage {
		view.MisleadingAverageDetected = true
		view.Caveats = append(view.Caveats, "passive_mean_diverges_from_median_use_percentiles")
	}
	return view
}

func evaluateInboundObjective(
	tw storage.InboundDigitalTwinRecord,
	activeISPs []ActiveISPBenchmarkView,
	passiveOverall *PassiveISPTelemetryView,
	nc NodeCapacityView,
	opts Options,
) ObjectiveAssessment {
	obj := string(optimizer.ClassifyPurpose(firstNonEmpty(tw.OriginalRemark, tw.DisplayName), nil).Purpose)
	if strings.EqualFold(tw.ObjectiveClass, string(optimizer.Gaming)) {
		obj = string(optimizer.Gaming)
	} else if strings.EqualFold(tw.ObjectiveClass, string(optimizer.Speed)) {
		obj = string(optimizer.Speed)
	}
	out := ObjectiveAssessment{
		Objective:              obj,
		PrimarySource:          "insufficient_evidence",
		Confidence:             "missing",
		NoGeographicRTTPenalty: obj == string(optimizer.Speed),
	}
	if nc.Overloaded {
		out.Reasons = append(out.Reasons, "production_node_overloaded")
	}

	// Filter to eligible active evidence for primary scoring.
	var usable []ActiveISPBenchmarkView
	for i := range activeISPs {
		a := &activeISPs[i]
		if !a.OperationalEligible || !a.Fresh || a.Attempts < 30 {
			continue
		}
		if obj == string(optimizer.Speed) {
			if a.SuccessRate.State != StateMeasured || a.SuccessRate.Value == nil || *a.SuccessRate.Value < 0.98 {
				a.ObjectiveReason = "reliability_below_0.98"
				continue
			}
			if a.DLGoodput.State == StateMeasured && a.ULGoodput.State == StateMeasured &&
				a.DLGoodput.Value != nil && a.ULGoodput.Value != nil && *a.DLGoodput.Value > 0 && *a.ULGoodput.Value > 0 {
				// Log geometric mean prioritizes sustained bidirectional goodput with ZERO geographic RTT penalty.
				sc := math.Log(*a.DLGoodput.Value)/2.0 + math.Log(*a.ULGoodput.Value)/2.0
				a.ScoreValueSet(&sc, true, "measured_goodput_no_geo_rtt_penalty")
				usable = append(usable, *a)
			} else {
				a.ObjectiveReason = "missing_bidirectional_goodput"
			}
		} else if obj == string(optimizer.Gaming) {
			if a.SuccessRate.State != StateMeasured || a.SuccessRate.Value == nil || *a.SuccessRate.Value < 0.98 {
				a.ObjectiveReason = "reliability_below_0.98"
				continue
			}
			if a.PacketLossRate.State == StateInvalid || (a.PacketLossRate.State == StateMeasured && a.PacketLossRate.Value != nil && *a.PacketLossRate.Value > 0.01) {
				a.ObjectiveReason = "packet_loss_exceeds_floor_or_invalid"
				continue
			}
			if a.RTTP95.State == StateMeasured && a.RTTP95.Value != nil && *a.RTTP95.Value > 0 &&
				a.JitterIPDV.State == StateMeasured && a.JitterIPDV.Value != nil && *a.JitterIPDV.Value >= 0 {
				// Lower P95 + P99 tail + IPDV jitter yields higher gaming quality score.
				sc := -(*a.RTTP95.Value + 0.5*(*a.JitterIPDV.Value))
				if a.RTTP99.State == StateMeasured && a.RTTP99.Value != nil && *a.RTTP99.Value > 0 {
					sc -= 0.25 * (*a.RTTP99.Value - *a.RTTP95.Value)
				}
				a.ScoreValueSet(&sc, true, "measured_gaming_latency_and_jitter")
				usable = append(usable, *a)
			} else {
				a.ObjectiveReason = "missing_latency_or_ipdv_jitter"
			}
		} else {
			// An unclassified objective is not silently treated as Speed or Gaming.
			a.ObjectiveReason = "objective_unclassified"
		}
	}

	if passiveOverall != nil && passiveOverall.EarlyDropRate.State == StateMeasured &&
		passiveOverall.EarlyDropRate.Value != nil && *passiveOverall.EarlyDropRate.Value >= 0.15 {
		out.Reasons = append(out.Reasons, fmt.Sprintf("elevated_early_disconnect_rate:%.1f%%", *passiveOverall.EarlyDropRate.Value*100))
	}

	if len(usable) > 0 {
		best := usable[0]
		for _, u := range usable[1:] {
			if u.ObjectiveScore != nil && best.ObjectiveScore != nil && *u.ObjectiveScore > *best.ObjectiveScore {
				best = u
			}
		}
		out.PrimarySource = string(benchmark.SourceActiveBenchmark)
		out.Eligible = !nc.Overloaded
		out.Score = best.ObjectiveScore
		out.ComparableEndpointID = best.EndpointID
		out.Confidence = "operational_verified"
		if !out.Eligible {
			out.Reasons = append(out.Reasons, "suppressed_by_node_overload")
		} else {
			out.Reasons = append(out.Reasons, best.ObjectiveReason)
		}
		return out
	}

	if passiveOverall != nil && passiveOverall.Fresh && passiveOverall.Attempts > 0 {
		out.PrimarySource = "passive_af_packet_non_operational"
		out.Confidence = "passive_only"
		if passiveOverall.EarlyDropRate.State == StateMeasured && passiveOverall.EarlyDropRate.Value != nil && *passiveOverall.EarlyDropRate.Value >= 0.15 {
			out.Confidence = "passive_degraded_early_disconnects"
		}
		out.Reasons = append(out.Reasons, "passive_telemetry_only_no_operational_active_benchmark")
		return out
	}

	out.Reasons = append(out.Reasons, "insufficient_active_and_fresh_passive_evidence")
	_ = opts
	return out
}

func (a *ActiveISPBenchmarkView) ScoreValueSet(sc *float64, eligible bool, reason string) {
	a.ObjectiveScore = sc
	a.ObjectiveEligible = eligible
	a.ObjectiveReason = reason
}

func firstNonEmpty(a, b string) string {
	if strings.TrimSpace(a) != "" {
		return a
	}
	return b
}

func isUDPOnlyPassiveCohort(tw storage.InboundDigitalTwinRecord, rows []storage.PassiveRouteWindow, udpAttempts, quicInit, tcpDownPkts, tcpUpPkts int) bool {
	if tcpDownPkts > 0 || tcpUpPkts > 0 {
		return false
	}
	if udpAttempts > 0 || quicInit > 0 {
		return true
	}
	proto := strings.ToLower(strings.TrimSpace(tw.Protocol))
	tr := strings.ToLower(strings.TrimSpace(tw.Transport))
	if proto == "wireguard" || proto == "hysteria" || proto == "hysteria2" || proto == "tuic" ||
		tr == "quic" || tr == "kcp" || tr == "mkcp" || tr == "udp" {
		return true
	}
	for _, r := range rows {
		rt := strings.ToLower(strings.TrimSpace(r.Transport))
		rp := strings.ToLower(strings.TrimSpace(r.Protocol))
		if rp == "wireguard" || rp == "hysteria" || rp == "hysteria2" || rp == "tuic" || rt == "quic" || rt == "udp" {
			return true
		}
	}
	return false
}

// CompareInboundsForObjective ranks inbounds matching objective ("speed" or "gaming")
// and ispFamily without penalizing healthy distant Speed nodes for RTT or mixing
// incomparable Gaming endpoints.
func CompareInboundsForObjective(reports []InboundQualityReport, objective, ispFamily, targetEndpointID string) []InboundQualityReport {
	return CompareInboundsForObjectiveWithVerdict(reports, objective, ispFamily, targetEndpointID).Ranked
}

// CompareInboundsForObjectiveWithVerdict evaluates ranked inbound candidates and refuses
// to emit a verified_best verdict when measurements are incomplete, stale, overloaded,
// unresolved in attribution, or unclassified in objective.
func CompareInboundsForObjectiveWithVerdict(reports []InboundQualityReport, objective, ispFamily, targetEndpointID string) RouteComparisonVerdict {
	obj := strings.ToLower(strings.TrimSpace(objective))
	res := RouteComparisonVerdict{
		Objective:        obj,
		ISPFamily:        strings.TrimSpace(ispFamily),
		TargetEndpointID: strings.TrimSpace(targetEndpointID),
		Verdict:          "inconclusive",
	}
	if obj != string(optimizer.Gaming) && obj != string(optimizer.Speed) {
		res.Reason = "unknown_objective_cannot_produce_best_route_verdict"
		res.IncompleteReasons = append(res.IncompleteReasons, "unknown_objective")
		return res
	}
	targetEP := res.TargetEndpointID
	ispFam := res.ISPFamily

	type scored struct {
		rep             InboundQualityReport
		eligible        bool
		score           float64
		p50RTT          float64
		jitter          float64
		incompleteNotes []string
	}
	var items []scored
	var incompletePool []string
	for _, r := range reports {
		if r.ObjectiveClass != obj {
			continue
		}
		var bestView *ActiveISPBenchmarkView
		for i := range r.ActiveISPs {
			av := &r.ActiveISPs[i]
			if ispFam != "" && av.ISPFamily != ispFam {
				continue
			}
			if !av.OperationalEligible || !av.Fresh || av.Attempts < 30 {
				if av.ISPFamily == ispFam || ispFam == "" {
					if !av.Fresh {
						incompletePool = append(incompletePool, r.DisplayName+":stale_active_evidence")
					} else if !av.OperationalEligible {
						incompletePool = append(incompletePool, r.DisplayName+":not_operational_eligible")
					} else if av.Attempts < 30 {
						incompletePool = append(incompletePool, r.DisplayName+":insufficient_attempts")
					}
				}
				continue
			}
			if obj == string(optimizer.Gaming) && targetEP != "" && av.EndpointID != targetEP {
				continue
			}
			if bestView == nil || av.LastMeasuredAt.After(bestView.LastMeasuredAt) {
				bestView = av
			}
		}
		scItem := scored{rep: r}
		if r.NodeAttribution == storage.NodeAttributionUnresolved || storage.IsUnresolvedTwin(storage.InboundDigitalTwinRecord{NodeID: r.NodeID, NodeAttribution: r.NodeAttribution}) {
			scItem.incompleteNotes = append(scItem.incompleteNotes, r.DisplayName+":unresolved_ownership")
		}
		if r.ServerOverloadDetected {
			scItem.incompleteNotes = append(scItem.incompleteNotes, r.DisplayName+":server_overloaded")
		}
		if bestView == nil {
			scItem.incompleteNotes = append(scItem.incompleteNotes, r.DisplayName+":missing_operational_active_benchmark")
		} else if !r.ServerOverloadDetected &&
			bestView.SuccessRate.State == StateMeasured && bestView.SuccessRate.Value != nil && *bestView.SuccessRate.Value >= 0.98 {
			if obj == string(optimizer.Speed) {
				if bestView.DLGoodput.State == StateMeasured && bestView.ULGoodput.State == StateMeasured &&
					bestView.DLGoodput.Value != nil && bestView.ULGoodput.Value != nil && *bestView.DLGoodput.Value > 0 && *bestView.ULGoodput.Value > 0 {
					scItem.eligible = true
					scItem.score = math.Log(*bestView.DLGoodput.Value)/2.0 + math.Log(*bestView.ULGoodput.Value)/2.0
				} else {
					scItem.incompleteNotes = append(scItem.incompleteNotes, r.DisplayName+":missing_dl_or_ul_goodput")
				}
			} else {
				lossOK := bestView.PacketLossRate.State != StateInvalid &&
					(bestView.PacketLossRate.State != StateMeasured || (bestView.PacketLossRate.Value != nil && *bestView.PacketLossRate.Value <= 0.01))
				if bestView.PacketLossRate.State == StateUnsupported || bestView.PacketLossRate.State == StateMissing {
					scItem.incompleteNotes = append(scItem.incompleteNotes, r.DisplayName+":udp_or_l3_packet_loss_not_measured")
				}
				if lossOK && bestView.EndpointID != "" &&
					bestView.RTTP95.State == StateMeasured && bestView.RTTP95.Value != nil && *bestView.RTTP95.Value > 0 &&
					bestView.JitterIPDV.State == StateMeasured && bestView.JitterIPDV.Value != nil {
					sc := -(*bestView.RTTP95.Value + 0.5*(*bestView.JitterIPDV.Value))
					if bestView.RTTP99.State == StateMeasured && bestView.RTTP99.Value != nil && *bestView.RTTP99.Value > 0 {
						sc -= 0.25 * (*bestView.RTTP99.Value - *bestView.RTTP95.Value)
					}
					scItem.eligible = true
					scItem.score = sc
					if bestView.RTTP50.State == StateMeasured && bestView.RTTP50.Value != nil {
						scItem.p50RTT = *bestView.RTTP50.Value
					}
					scItem.jitter = *bestView.JitterIPDV.Value
				} else {
					scItem.incompleteNotes = append(scItem.incompleteNotes, r.DisplayName+":missing_gaming_latency_or_jitter")
				}
			}
		}
		incompletePool = append(incompletePool, scItem.incompleteNotes...)
		items = append(items, scItem)
	}

	sort.SliceStable(items, func(i, j int) bool {
		if items[i].eligible != items[j].eligible {
			return items[i].eligible
		}
		if !items[i].eligible {
			return items[i].rep.TwinKey < items[j].rep.TwinKey
		}
		if items[i].score != items[j].score {
			return items[i].score > items[j].score
		}
		if obj == string(optimizer.Gaming) {
			if items[i].p50RTT != items[j].p50RTT {
				return items[i].p50RTT < items[j].p50RTT
			}
			return items[i].jitter < items[j].jitter
		}
		return false
	})

	out := make([]InboundQualityReport, len(items))
	eligibleCount := 0
	for i := range items {
		out[i] = items[i].rep
		if items[i].eligible {
			eligibleCount++
		}
	}
	res.Ranked = out
	res.IncompleteReasons = dedupePerfStrings(incompletePool)
	if eligibleCount == 0 {
		res.Verdict = "inconclusive"
		res.Reason = "no_eligible_inbound_with_complete_fresh_active_evidence"
		return res
	}
	best := items[0]
	res.BestTwinKey = best.rep.TwinKey
	res.BestDisplayName = best.rep.DisplayName
	if !best.rep.OwnershipVerified || len(res.IncompleteReasons) > 0 || eligibleCount < len(items) {
		res.Verdict = "provisional_incomplete"
		res.Reason = "partial_or_unattributed_measurements_prevent_unconditional_best_route_verdict"
		return res
	}
	res.Verdict = "verified_best"
	res.Reason = "all_candidates_measured_with_fresh_operational_active_evidence_and_verified_ownership"
	return res
}

func dedupePerfStrings(in []string) []string {
	if len(in) <= 1 {
		return in
	}
	seen := make(map[string]bool, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	return out
}
