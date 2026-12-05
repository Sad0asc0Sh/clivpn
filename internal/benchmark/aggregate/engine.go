// Package aggregate implements deterministic statistical aggregation and
// ISP coverage reporting over validated benchmark results, separating independent
// evidence from repeated bursts, preserving failed/slow runs, flagging outliers
// cleanly without silent dropping, filtering stale/flagged/future rows prior
// to cohort statistics, and isolating non-operational and lab sources.
package aggregate

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"math"
	"sort"
	"strings"
	"time"

	"clivpn/internal/benchmark"
	"clivpn/internal/geoip"
	"clivpn/internal/optimizer"
	"clivpn/internal/stats"
	"clivpn/internal/storage"
)

// Operational quality classification labels.
const (
	QualityVerifiedOperational      = "VERIFIED_OPERATIONAL"
	QualityLimitedSingleAgent       = "LIMITED_SINGLE_AGENT"
	QualityStale                    = "STALE"
	QualityInsufficientEvidence     = "INSUFFICIENT_EVIDENCE"
	QualityNonOperationalSource     = "NON_OPERATIONAL_SOURCE"
	QualityForeignOrDatacenterOnly  = "FOREIGN_OR_DATACENTER_ONLY"
	QualityUnverifiedPath           = "UNVERIFIED_PATH"
	QualityEndpointAuthOnly         = "ENDPOINT_AUTH_ONLY"
	QualityDirectMeasurementOnly    = "DIRECT_MEASUREMENT_ONLY"
	QualityCorrelatedNonIndependent = "CORRELATED_NON_INDEPENDENT"
)

// ExcludedSample records an observation filtered before statistical aggregation
// so stale, flagged, rejected, invalidated, or future-dated records remain auditable.
type ExcludedSample struct {
	ResultID   string    `json:"result_id"`
	JobID      string    `json:"job_id"`
	AgentID    string    `json:"agent_id"`
	ISPFamily  string    `json:"isp_family"`
	MeasuredAt time.Time `json:"measured_at,omitempty"`
	ReasonCode string    `json:"reason_code"`
	Detail     string    `json:"detail,omitempty"`
}

// ComputeReport bundles eligible cohort aggregates alongside an exclusion audit
// trail for samples filtered prior to statistics calculation.
type ComputeReport struct {
	Aggregates       []Aggregate      `json:"aggregates"`
	ExcludedSamples  []ExcludedSample `json:"excluded_samples,omitempty"`
	ExcludedByReason map[string]int   `json:"excluded_by_reason,omitempty"`
}

// PartitionKey defines the strict cohort boundaries across which benchmark
// observations must NEVER be silently mixed.
type PartitionKey struct {
	EvidenceSource     benchmark.EvidenceSource        `json:"evidence_source"`
	PathClassification benchmark.PathClassification    `json:"path_classification"`
	TrustLevel         benchmark.MeasurementTrustLevel `json:"trust_level,omitempty"`
	ISPFamily          string                          `json:"isp_family"`
	ASN                uint                            `json:"asn"`
	Region             string                          `json:"region"`
	AccessType         string                          `json:"access_type"`
	NodeID             string                          `json:"node_id"`
	InboundID          int                             `json:"inbound_id"`
	ConfigRevision     string                          `json:"config_revision"`
	Protocol           string                          `json:"protocol"`
	Transport          string                          `json:"transport"`
	Security           string                          `json:"security"`
	CoreVersion        string                          `json:"core_version"`
	ClientVersion      string                          `json:"client_version"`
	WorkloadID         string                          `json:"workload_id"`
	WorkloadVersion    string                          `json:"workload_version"`
	EndpointID         string                          `json:"endpoint_id"`
	ExperimentID       string                          `json:"experiment_id,omitempty"`
	ExperimentArm      string                          `json:"experiment_arm,omitempty"`
}

// Key returns a deterministic collision-free identifier for the partition.
func (k PartitionKey) Key() string {
	tl := k.TrustLevel
	if tl == "" {
		tl = benchmark.DeriveTrustLevel(k.EvidenceSource, k.PathClassification)
	}
	raw := fmt.Sprintf("%s|%s|%s|%s|%d|%s|%s|%s|%d|%s|%s|%s|%s|%s|%s|%s|%s|%s|%s|%s",
		k.EvidenceSource, k.PathClassification, tl, k.ISPFamily, k.ASN, k.Region, k.AccessType,
		k.NodeID, k.InboundID, k.ConfigRevision, k.Protocol, k.Transport, k.Security,
		k.CoreVersion, k.ClientVersion, k.WorkloadID, k.WorkloadVersion,
		k.EndpointID, k.ExperimentID, k.ExperimentArm)
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:16])
}

// MetricSummary captures distribution percentiles of per-job summaries,
// dispersion, Student-t confidence intervals (only when n >= 5 AND independence
// holds), and explicit outlier counts without discarding slow/bad observations.
type MetricSummary struct {
	State             optimizer.MetricState `json:"state"`
	DistributionScope string                `json:"distribution_scope,omitempty"`
	Count             int                   `json:"count"`
	Median            float64               `json:"median,omitempty"`
	P50               float64               `json:"p50,omitempty"`
	P95               float64               `json:"p95,omitempty"`
	P99               float64               `json:"p99,omitempty"`
	P99Available      bool                  `json:"p99_available,omitempty"`
	IQR               float64               `json:"iqr,omitempty"`
	MAD               float64               `json:"mad,omitempty"`
	Mean              float64               `json:"mean,omitempty"`
	CI95Low           float64               `json:"ci95_low,omitempty"`
	CI95High          float64               `json:"ci95_high,omitempty"`
	CIAvailable       bool                  `json:"ci_available,omitempty"`
	IndependenceMet   bool                  `json:"independence_met,omitempty"`
	UncertaintyNote   string                `json:"uncertainty_note,omitempty"`
	OutlierCount      int                   `json:"outlier_count,omitempty"`
	Unit              string                `json:"unit,omitempty"`
	Definition        string                `json:"definition,omitempty"`
	Reason            string                `json:"reason,omitempty"`
}

// Aggregate summarizes one strictly partitioned cohort of validated benchmark results.
type Aggregate struct {
	Key                      PartitionKey             `json:"key"`
	AggregateKey             string                   `json:"aggregate_key"`
	OperationalEligible      bool                     `json:"operational_eligible"`
	EvidenceQuality          string                   `json:"evidence_quality"`
	CoverageStatus           benchmark.CoverageStatus `json:"coverage_status"`
	PathTrustAssumption      string                   `json:"path_trust_assumption,omitempty"`
	RegisteredAgents         int                      `json:"registered_agents,omitempty"`
	DistinctObservedAgents   int                      `json:"distinct_observed_agents"`
	IndependentAgents        int                      `json:"independent_agents"`
	IndependentWindows       int                      `json:"independent_windows"`
	CompletedWorkloads       int                      `json:"completed_workloads"`
	FailedWorkloads          int                      `json:"failed_workloads"`
	TotalAttempts            int                      `json:"total_attempts"`
	TotalSuccesses           int                      `json:"total_successes"`
	TotalFailures            int                      `json:"total_failures"`
	TotalTimeouts            int                      `json:"total_timeouts"`
	TotalConnectFailures     int                      `json:"total_connect_failures"`
	TotalInterrupted         int                      `json:"total_interrupted"`
	AuthoritativeSuccessRate optimizer.Metric         `json:"authoritative_success_rate"`
	ExcludedStaleCount       int                      `json:"excluded_stale_count,omitempty"`
	DistinctRegions          []string                 `json:"distinct_regions,omitempty"`
	AccessTypes              []string                 `json:"access_types,omitempty"`
	ForeignOrVPSCount        int                      `json:"foreign_or_vps_count,omitempty"`
	DownloadMbps             MetricSummary            `json:"download_mbps"`
	UploadMbps               MetricSummary            `json:"upload_mbps"`
	ConnectMs                MetricSummary            `json:"connect_ms"`
	RTTP50Ms                 MetricSummary            `json:"rtt_p50_ms"`
	RTTP95Ms                 MetricSummary            `json:"rtt_p95_ms"`
	LoadedRTTMs              MetricSummary            `json:"loaded_rtt_ms"`
	JitterMs                 MetricSummary            `json:"jitter_ms"`
	PacketLossRate           MetricSummary            `json:"packet_loss_rate"`
	RetransmissionRate       MetricSummary            `json:"retransmission_rate"`
	FirstMeasuredAt          time.Time                `json:"first_measured_at"`
	LastMeasuredAt           time.Time                `json:"last_measured_at"`
	ComputedAt               time.Time                `json:"computed_at"`
	ExpiresAt                time.Time                `json:"expires_at"`
	Fresh                    bool                     `json:"fresh"`
	Independence             IndependenceAssessment   `json:"independence"`
	Caveats                  []string                 `json:"caveats,omitempty"`
}

// IndependenceAssessment captures statistical independence diagnostics for a
// cohort aggregate so correlated bursts, single-operator dominance, shared
// NAT/host environments, or strongly autocorrelated runs cannot impersonate IID
// statistical confidence.
type IndependenceAssessment struct {
	Independent               bool     `json:"independent"`
	DistinctAgents            int      `json:"distinct_agents"`
	DistinctWindows           int      `json:"distinct_windows"`
	DistinctNetworkIdentities int      `json:"distinct_network_identities"`
	DominantAgentShare        float64  `json:"dominant_agent_share"`
	MaxBurstWindowShare       float64  `json:"max_burst_window_share"`
	Lag1Autocorrelation       float64  `json:"lag1_autocorrelation"`
	EffectiveSampleSize       int      `json:"effective_sample_size"`
	SharedEnvironmentDetected bool     `json:"shared_environment_detected"`
	Reasons                   []string `json:"reasons,omitempty"`
}

// Options configures cohort aggregation, window bucketing, freshness, and
// independence thresholds.
type Options struct {
	MaxAge                time.Duration
	MaxFutureSkew         time.Duration
	WindowBucket          time.Duration
	MinCompletedWorkloads int
	MinAttempts           int
	MinIndependentAgents  int
	MinIndependentWindows int
	MaxDominantAgentShare float64
	MaxBurstWindowShare   float64
	MaxAbsAutocorrelation float64
	RegisteredAgentCount  int
}

// DefaultOptions returns conservative evidence acceptance thresholds.
func DefaultOptions() Options {
	return Options{
		MaxAge:                24 * time.Hour,
		MaxFutureSkew:         5 * time.Minute,
		WindowBucket:          15 * time.Minute,
		MinCompletedWorkloads: 3,
		MinAttempts:           30,
		MinIndependentAgents:  2,
		MinIndependentWindows: 3,
		MaxDominantAgentShare: 0.75,
		MaxBurstWindowShare:   0.75,
		MaxAbsAutocorrelation: 0.50,
	}
}

var tCrit95 = [...]float64{
	0: 0, 1: 12.7062, 2: 4.3027, 3: 3.1824, 4: 2.7764, 5: 2.5706,
	6: 2.4469, 7: 2.3646, 8: 2.3060, 9: 2.2622, 10: 2.2281,
	11: 2.2010, 12: 2.1788, 13: 2.1604, 14: 2.1448, 15: 2.1314,
	16: 2.1199, 17: 2.1098, 18: 2.1009, 19: 2.0930, 20: 2.0860,
	21: 2.0796, 22: 2.0739, 23: 2.0687, 24: 2.0639, 25: 2.0595,
	26: 2.0555, 27: 2.0518, 28: 2.0484, 29: 2.0452, 30: 2.0423,
}

func tCritical95(df int) float64 {
	if df <= 0 {
		return 0
	}
	if df < len(tCrit95) {
		return tCrit95[df]
	}
	return 1.95996
}

// summarizeMetric preserves all usable per-job summary samples, explicitly
// labels distribution scope, flags Tukey/MAD outliers without discarding slow
// or bad observations, and computes Student-t 95% CI (>=5 AND independence).
func summarizeMetric(vals []float64, independenceMet bool, sawUnsupported, sawMissing bool, unit, def, reason string) MetricSummary {
	if len(vals) == 0 {
		st := optimizer.MetricMissing
		r := reason
		if sawUnsupported {
			st = optimizer.MetricUnsupported
			if r == "" {
				r = "unsupported_by_measurement_method"
			}
		} else if !sawMissing && r == "" {
			r = "not_measured"
		}
		return MetricSummary{
			State:             st,
			DistributionScope: "per_job_summary_distribution",
			Unit:              unit,
			Definition:        def,
			Reason:            r,
		}
	}

	sorted := append([]float64(nil), vals...)
	sort.Float64s(sorted)
	n := len(sorted)

	med := stats.Percentile(sorted, 50)
	p95 := stats.Percentile(sorted, 95)
	q1 := stats.Percentile(sorted, 25)
	q3 := stats.Percentile(sorted, 75)
	iqr := q3 - q1

	absDevs := make([]float64, n)
	var sum float64
	for i, v := range sorted {
		sum += v
		absDevs[i] = math.Abs(v - med)
	}
	mean := sum / float64(n)
	mad := stats.Percentile(absDevs, 50)

	// Flag outliers transparently without discarding any slow or tail samples.
	outliers := 0
	if n >= 4 {
		loFence := q1 - 1.5*iqr
		hiFence := q3 + 1.5*iqr
		scaleMAD := 1.4826 * mad
		for _, v := range sorted {
			tukeyOut := iqr > 0 && (v < loFence || v > hiFence)
			madOut := scaleMAD > 0 && math.Abs(v-med) > 3.5*scaleMAD
			if tukeyOut || madOut {
				outliers++
			}
		}
	}

	out := MetricSummary{
		State:             optimizer.MetricMeasured,
		DistributionScope: "per_job_summary_distribution",
		Count:             n,
		Median:            med,
		P50:               med,
		P95:               p95,
		IQR:               iqr,
		MAD:               mad,
		Mean:              mean,
		IndependenceMet:   independenceMet,
		OutlierCount:      outliers,
		Unit:              unit,
		Definition:        def,
	}
	if n >= 20 {
		out.P99 = stats.Percentile(sorted, 99)
		out.P99Available = true
	}
	if n >= 5 && independenceMet {
		var sq float64
		for _, v := range sorted {
			d := v - mean
			sq += d * d
		}
		sd := math.Sqrt(sq / float64(n-1))
		margin := tCritical95(n-1) * (sd / math.Sqrt(float64(n)))
		out.CI95Low = mean - margin
		out.CI95High = mean + margin
		out.CIAvailable = true
	} else if n >= 5 && !independenceMet {
		out.UncertaintyNote = "confidence_interval_omitted_insufficient_sample_independence"
		out.Reason = "insufficient_sample_independence"
	} else {
		out.UncertaintyNote = "confidence_interval_requires_at_least_5_independent_observations"
		out.Reason = "insufficient_samples_for_ci_min_5"
	}
	return out
}

func isForeignOrVPS(rec storage.BenchmarkResultRecord) bool {
	if strings.EqualFold(strings.TrimSpace(rec.AccessType), string(benchmark.AccessDatacenterVPS)) {
		return true
	}
	for _, fl := range rec.ValidationFlags {
		if strings.HasPrefix(fl, "foreign_vps_not_last_mile") || strings.HasPrefix(fl, "isp_identity_mismatch") {
			return true
		}
	}
	return false
}

func isCompletedWorkload(r storage.BenchmarkResultRecord) bool {
	return r.Successes > 0 && strings.TrimSpace(r.CancelReason) == ""
}

// Compute filters ineligible rows and returns strictly partitioned cohort aggregates.
func Compute(results []storage.BenchmarkResultRecord, opts Options, now time.Time) []Aggregate {
	return ComputeDetailed(results, opts, now).Aggregates
}

// ComputeDetailed filters invalidated, rejected, flagged, future-dated, and stale
// rows BEFORE cohort aggregation, returning both cohort aggregates and an audit
// report of excluded observations with explicit reason codes.
func ComputeDetailed(results []storage.BenchmarkResultRecord, opts Options, now time.Time) ComputeReport {
	opts = normalizeOptions(opts)
	rep := computeDetailedInner(results, opts, now)
	attachIndependence(rep.Aggregates, results, opts, now)
	return rep
}

func normalizeOptions(opts Options) Options {
	def := DefaultOptions()
	if opts.MaxAge <= 0 {
		opts.MaxAge = def.MaxAge
	}
	if opts.MaxFutureSkew <= 0 {
		opts.MaxFutureSkew = def.MaxFutureSkew
	}
	if opts.WindowBucket <= 0 {
		opts.WindowBucket = def.WindowBucket
	}
	if opts.MinCompletedWorkloads <= 0 {
		opts.MinCompletedWorkloads = def.MinCompletedWorkloads
	}
	if opts.MinAttempts <= 0 {
		opts.MinAttempts = def.MinAttempts
	}
	if opts.MinIndependentAgents <= 0 {
		opts.MinIndependentAgents = def.MinIndependentAgents
	}
	if opts.MinIndependentWindows <= 0 {
		opts.MinIndependentWindows = def.MinIndependentWindows
	}
	if opts.MaxDominantAgentShare <= 0 || opts.MaxDominantAgentShare > 1 {
		opts.MaxDominantAgentShare = def.MaxDominantAgentShare
	}
	if opts.MaxBurstWindowShare <= 0 || opts.MaxBurstWindowShare > 1 {
		opts.MaxBurstWindowShare = def.MaxBurstWindowShare
	}
	if opts.MaxAbsAutocorrelation <= 0 || opts.MaxAbsAutocorrelation > 1 {
		opts.MaxAbsAutocorrelation = def.MaxAbsAutocorrelation
	}
	return opts
}

func computeDetailedInner(results []storage.BenchmarkResultRecord, opts Options, now time.Time) ComputeReport {
	opts = normalizeOptions(opts)

	report := ComputeReport{
		ExcludedByReason: make(map[string]int),
	}
	exclude := func(r storage.BenchmarkResultRecord, reason, detail string) {
		report.ExcludedSamples = append(report.ExcludedSamples, ExcludedSample{
			ResultID:   r.ResultID,
			JobID:      r.JobID,
			AgentID:    r.AgentID,
			ISPFamily:  r.ISPFamily,
			MeasuredAt: r.MeasuredAt,
			ReasonCode: reason,
			Detail:     detail,
		})
		report.ExcludedByReason[reason]++
	}

	type bucket struct {
		key           PartitionKey
		rows          []storage.BenchmarkResultRecord
		staleOnlyRows []storage.BenchmarkResultRecord
		excludedStale int
	}
	buckets := map[string]*bucket{}
	getBucket := func(pk PartitionKey) *bucket {
		k := pk.Key()
		b, ok := buckets[k]
		if !ok {
			b = &bucket{key: pk}
			buckets[k] = b
		}
		return b
	}

	for _, r := range results {
		isp := r.ISPFamily
		if strings.TrimSpace(isp) == "" {
			isp = "unknown"
		}
		if r.Invalidated {
			exclude(r, "invalidated", r.InvalidatedReason)
			continue
		}
		if r.ValidationStatus == benchmark.ValidationRejected {
			exclude(r, "validation_rejected", "")
			continue
		}
		if r.ValidationStatus == benchmark.ValidationFlagged || len(r.ValidationFlags) > 0 {
			exclude(r, "validation_flagged", strings.Join(r.ValidationFlags, ","))
			continue
		}
		if r.MeasuredAt.IsZero() {
			exclude(r, "missing_measured_at", "")
			continue
		}
		if r.MeasuredAt.After(now.Add(opts.MaxFutureSkew)) {
			exclude(r, "future_dated", r.MeasuredAt.UTC().Format(time.RFC3339))
			continue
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
		tl := benchmark.DeriveTrustLevel(src, pathClass)
		pk := PartitionKey{
			EvidenceSource:     src,
			PathClassification: pathClass,
			TrustLevel:         tl,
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
		b := getBucket(pk)
		if now.Sub(r.MeasuredAt) > opts.MaxAge {
			exclude(r, "stale_observation", r.MeasuredAt.UTC().Format(time.RFC3339))
			b.staleOnlyRows = append(b.staleOnlyRows, r)
			b.excludedStale++
			continue
		}
		b.rows = append(b.rows, r)
	}

	out := make([]Aggregate, 0, len(buckets))
	for ak, b := range buckets {
		rows := b.rows
		if len(rows) == 0 {
			var latestStale time.Time
			for _, sr := range b.staleOnlyRows {
				if latestStale.IsZero() || sr.MeasuredAt.After(latestStale) {
					latestStale = sr.MeasuredAt
				}
			}
			quality := QualityStale
			if !b.key.EvidenceSource.IsOperationalEligible() {
				quality = QualityNonOperationalSource
			}
			emptyMsg := "all_observations_stale_excluded"
			out = append(out, Aggregate{
				Key:                 b.key,
				AggregateKey:        ak,
				OperationalEligible: false,
				EvidenceQuality:     quality,
				CoverageStatus:      benchmark.CoverageInsufficient,
				PathTrustAssumption: b.key.PathClassification.TrustAssumption(),
				RegisteredAgents:    opts.RegisteredAgentCount,
				ExcludedStaleCount:  b.excludedStale,
				DownloadMbps:        summarizeMetric(nil, false, false, true, "Mbps", "useful_application_bytes/elapsed", emptyMsg),
				UploadMbps:          summarizeMetric(nil, false, false, true, "Mbps", "useful_application_bytes/elapsed", emptyMsg),
				ConnectMs:           summarizeMetric(nil, false, false, true, "ms", "tcp_handshake_ms", emptyMsg),
				RTTP50Ms:            summarizeMetric(nil, false, false, true, "ms", "application_rtt_p50", emptyMsg),
				RTTP95Ms:            summarizeMetric(nil, false, false, true, "ms", "application_rtt_p95", emptyMsg),
				LoadedRTTMs:         summarizeMetric(nil, false, false, true, "ms", "loaded_application_rtt_p95", emptyMsg),
				JitterMs:            summarizeMetric(nil, false, false, true, "ms", benchmark.JitterDefIPDV, emptyMsg),
				PacketLossRate:      summarizeMetric(nil, false, true, true, "fraction", "measured_packet_loss", "unsupported_in_userspace_http"),
				RetransmissionRate:  summarizeMetric(nil, false, true, true, "fraction", "measured_tcp_retransmission", "unsupported_in_userspace_http"),
				FirstMeasuredAt:     latestStale,
				LastMeasuredAt:      latestStale,
				ComputedAt:          now,
				ExpiresAt:           latestStale.Add(opts.MaxAge),
				Fresh:               false,
				Caveats:             []string{fmt.Sprintf("all %d observation(s) exceeded max_age %s and were excluded prior to statistics", len(b.staleOnlyRows), opts.MaxAge)},
			})
			continue
		}

		agents := map[string]bool{}
		windows := map[int64]bool{}
		regions := map[string]bool{}
		accessTypes := map[string]bool{}

		var (
			firstAt, lastAt time.Time
			completedWL     int
			failedWL        int
			totAtt          int
			totSucc         int
			totFail         int
			totTO           int
			totConnFail     int
			totInt          int
			foreignVPS      int

			dlVals, ulVals, connVals, p50Vals, p95Vals, loadedVals, jitterVals []float64
			lossVals, retransVals                                              []float64
			lossUnsupported, retransUnsupported                                bool
		)

		for _, r := range rows {
			if r.AgentID != "" {
				agents[r.AgentID] = true
			}
			winTS := r.WindowStart
			if winTS.IsZero() {
				winTS = r.MeasuredAt
			}
			if !winTS.IsZero() {
				windows[winTS.Unix()/int64(opts.WindowBucket.Seconds())] = true
			}
			if reg := geoip.CleanProvince(r.Region); reg != "" {
				regions[reg] = true
			}
			if at := strings.TrimSpace(r.AccessType); at != "" {
				accessTypes[at] = true
			}
			if !r.MeasuredAt.IsZero() {
				if firstAt.IsZero() || r.MeasuredAt.Before(firstAt) {
					firstAt = r.MeasuredAt
				}
				if lastAt.IsZero() || r.MeasuredAt.After(lastAt) {
					lastAt = r.MeasuredAt
				}
			}

			if isCompletedWorkload(r) {
				completedWL++
			} else {
				failedWL++
			}

			totAtt += r.Attempts
			totSucc += r.Successes
			totFail += r.Failures
			totTO += r.Timeouts
			totConnFail += r.ConnectFailures
			totInt += r.Interrupted
			if isForeignOrVPS(r) {
				foreignVPS++
			}

			if r.DLGoodputState == string(optimizer.MetricMeasured) {
				dlVals = append(dlVals, r.DLGoodputMbps)
			}
			if r.ULGoodputState == string(optimizer.MetricMeasured) {
				ulVals = append(ulVals, r.ULGoodputMbps)
			}
			if r.ConnectState == string(optimizer.MetricMeasured) {
				connVals = append(connVals, r.ConnectMs)
			}
			if r.RTTP50State == string(optimizer.MetricMeasured) {
				p50Vals = append(p50Vals, r.RTTP50Ms)
			}
			if r.RTTP95State == string(optimizer.MetricMeasured) {
				p95Vals = append(p95Vals, r.RTTP95Ms)
			}
			if r.LoadedRTTState == string(optimizer.MetricMeasured) {
				loadedVals = append(loadedVals, r.LoadedRTTMs)
			}
			if r.JitterState == string(optimizer.MetricMeasured) {
				jitterVals = append(jitterVals, r.JitterMs)
			}
			if r.PacketLossState == string(optimizer.MetricMeasured) {
				lossVals = append(lossVals, r.PacketLossRate)
			} else if r.PacketLossState == string(optimizer.MetricUnsupported) {
				lossUnsupported = true
			}
			if r.RetransState == string(optimizer.MetricMeasured) {
				retransVals = append(retransVals, r.RetransRate)
			} else if r.RetransState == string(optimizer.MetricUnsupported) {
				retransUnsupported = true
			}
		}

		// Authoritative success rate computed from pooled attempt counts (failures preserved!).
		authSR, _ := benchmark.ComputeReliability(totAtt, totSucc, totFail, totTO, totConnFail, totInt, totSucc)

		regList := mapKeysSorted(regions)
		accList := mapKeysSorted(accessTypes)

		fresh := !lastAt.IsZero() && now.Sub(lastAt) <= opts.MaxAge && !now.Before(lastAt.Add(-opts.MaxFutureSkew))
		expiresAt := lastAt.Add(opts.MaxAge)

		var (
			quality  string
			coverage benchmark.CoverageStatus
			eligible bool
			caveats  []string
		)

		switch {
		case !b.key.EvidenceSource.IsOperationalEligible():
			quality = QualityNonOperationalSource
			coverage = benchmark.CoverageInsufficient
			caveats = append(caveats, fmt.Sprintf("source %q is non-operational and cannot enter production ISP evidence", b.key.EvidenceSource))
		case b.key.PathClassification == benchmark.PathControlledLab || !b.key.PathClassification.Valid():
			quality = QualityNonOperationalSource
			coverage = benchmark.CoverageInsufficient
			caveats = append(caveats, fmt.Sprintf("path classification %q is not operational ISP field evidence", b.key.PathClassification))
		case b.key.PathClassification == benchmark.PathEndpointAuthenticated:
			quality = QualityEndpointAuthOnly
			coverage = benchmark.CoverageInsufficient
			caveats = append(caveats, "endpoint HMAC authentication verified destination only without proof of VPN inbound traversal")
		case b.key.PathClassification == benchmark.PathDirect:
			quality = QualityDirectMeasurementOnly
			coverage = benchmark.CoverageInsufficient
			caveats = append(caveats, "direct measurement without VPN inbound traversal; isolated from inbound operational rankings")
		case b.key.PathClassification == benchmark.PathUnverified || (b.key.InboundID > 0 && !b.key.PathClassification.EligibleForInboundOperational()):
			quality = QualityUnverifiedPath
			coverage = benchmark.CoverageInsufficient
			caveats = append(caveats, fmt.Sprintf("path classification %q is unverified for inbound #%d evaluation", b.key.PathClassification, b.key.InboundID))
		case foreignVPS > 0 && foreignVPS == len(rows):
			quality = QualityForeignOrDatacenterOnly
			coverage = benchmark.CoverageInsufficient
			caveats = append(caveats, "measurements came solely from foreign or datacenter VPS vantage points, not Iranian last-mile ISPs")
		case !fresh:
			quality = QualityStale
			coverage = benchmark.CoverageInsufficient
			caveats = append(caveats, fmt.Sprintf("latest measurement at %s exceeded max_age %s", lastAt.UTC().Format(time.RFC3339), opts.MaxAge))
		case completedWL < opts.MinCompletedWorkloads || totAtt < opts.MinAttempts:
			quality = QualityInsufficientEvidence
			if len(agents) == 1 {
				coverage = benchmark.CoverageSingleAgentLimited
			} else {
				coverage = benchmark.CoverageInsufficient
			}
			caveats = append(caveats, fmt.Sprintf("below screening minimum (%d/%d completed workloads, %d/%d attempts; failed_workloads=%d)", completedWL, opts.MinCompletedWorkloads, totAtt, opts.MinAttempts, failedWL))
		case len(agents) < opts.MinIndependentAgents || len(windows) < opts.MinIndependentWindows || !assessIndependence(rows, opts).Independent:
			indCheck := assessIndependence(rows, opts)
			eligible = false
			if len(agents) < opts.MinIndependentAgents || len(windows) < opts.MinIndependentWindows {
				quality = QualityLimitedSingleAgent
				coverage = benchmark.CoverageSingleAgentLimited
				caveats = append(caveats, fmt.Sprintf("limited independence: %d agent(s) across %d observation window(s); min 30 attempts alone is not nationwide proof", len(agents), len(windows)))
			} else {
				quality = QualityCorrelatedNonIndependent
				coverage = benchmark.CoverageInsufficient
				for _, reason := range indCheck.Reasons {
					caveats = append(caveats, "independence guard: "+reason)
				}
			}
		default:
			quality = QualityVerifiedOperational
			coverage = benchmark.CoverageVerified
			eligible = true
		}

		if len(regList) <= 1 {
			caveats = append(caveats, "single or unspecified region only; does not represent nationwide operator performance")
		}
		if foreignVPS > 0 && foreignVPS < len(rows) {
			caveats = append(caveats, fmt.Sprintf("%d/%d sample(s) flagged as foreign/VPS or ISP-mismatched", foreignVPS, len(rows)))
		}
		if b.excludedStale > 0 {
			caveats = append(caveats, fmt.Sprintf("%d stale sample(s) excluded prior to cohort statistics", b.excludedStale))
		}
		if ta := b.key.PathClassification.TrustAssumption(); ta != "" {
			caveats = append(caveats, ta)
		}

		ciIndependent := assessIndependence(rows, opts).Independent
		agg := Aggregate{
			Key:                      b.key,
			AggregateKey:             ak,
			OperationalEligible:      eligible,
			EvidenceQuality:          quality,
			CoverageStatus:           coverage,
			PathTrustAssumption:      b.key.PathClassification.TrustAssumption(),
			RegisteredAgents:         opts.RegisteredAgentCount,
			DistinctObservedAgents:   len(agents),
			IndependentAgents:        len(agents),
			IndependentWindows:       len(windows),
			CompletedWorkloads:       completedWL,
			FailedWorkloads:          failedWL,
			TotalAttempts:            totAtt,
			TotalSuccesses:           totSucc,
			TotalFailures:            totFail,
			TotalTimeouts:            totTO,
			TotalConnectFailures:     totConnFail,
			TotalInterrupted:         totInt,
			AuthoritativeSuccessRate: authSR,
			ExcludedStaleCount:       b.excludedStale,
			DistinctRegions:          regList,
			AccessTypes:              accList,
			ForeignOrVPSCount:        foreignVPS,
			DownloadMbps:             summarizeMetric(dlVals, ciIndependent, false, true, "Mbps", "useful_application_bytes/elapsed", "download_not_measured"),
			UploadMbps:               summarizeMetric(ulVals, ciIndependent, false, true, "Mbps", "useful_application_bytes/elapsed", "upload_not_measured"),
			ConnectMs:                summarizeMetric(connVals, ciIndependent, false, true, "ms", "tcp_handshake_ms", "connect_not_measured"),
			RTTP50Ms:                 summarizeMetric(p50Vals, ciIndependent, false, true, "ms", "application_rtt_p50", "rtt_not_measured"),
			RTTP95Ms:                 summarizeMetric(p95Vals, ciIndependent, false, true, "ms", "application_rtt_p95", "rtt_not_measured"),
			LoadedRTTMs:              summarizeMetric(loadedVals, ciIndependent, false, true, "ms", "loaded_application_rtt_p95", "loaded_rtt_not_measured"),
			JitterMs:                 summarizeMetric(jitterVals, ciIndependent, false, true, "ms", benchmark.JitterDefIPDV, "jitter_not_measured"),
			PacketLossRate:           summarizeMetric(lossVals, ciIndependent, lossUnsupported, true, "fraction", "measured_packet_loss", "unsupported_in_userspace_http"),
			RetransmissionRate:       summarizeMetric(retransVals, ciIndependent, retransUnsupported, true, "fraction", "measured_tcp_retransmission", "unsupported_in_userspace_http"),
			FirstMeasuredAt:          firstAt,
			LastMeasuredAt:           lastAt,
			ComputedAt:               now,
			ExpiresAt:                expiresAt,
			Fresh:                    fresh,
			Caveats:                  caveats,
		}
		out = append(out, agg)
	}

	sort.Slice(out, func(i, j int) bool {
		if out[i].Key.ISPFamily != out[j].Key.ISPFamily {
			return out[i].Key.ISPFamily < out[j].Key.ISPFamily
		}
		return out[i].AggregateKey < out[j].AggregateKey
	})
	report.Aggregates = out
	return report
}

// ISPCoverageReport describes verified active evidence coverage for one target
// Iranian ISP family without ever inventing missing data.
type ISPCoverageReport struct {
	ISPFamily            string                          `json:"isp_family"`
	DisplayCode          string                          `json:"display_code"`
	CoverageStatus       benchmark.CoverageStatus        `json:"coverage_status"`
	EvidenceSource       benchmark.EvidenceSource        `json:"evidence_source"`
	PathClassification   benchmark.PathClassification    `json:"path_classification,omitempty"`
	TrustLevel           benchmark.MeasurementTrustLevel `json:"trust_level,omitempty"`
	EvidenceQuality      string                          `json:"evidence_quality"`
	VerifiedAgents       int                             `json:"verified_agents"`
	IndependentWindows   int                             `json:"independent_windows"`
	CompletedWorkloads   int                             `json:"completed_workloads"`
	TotalAttempts        int                             `json:"total_attempts"`
	ObservedASNs         []uint                          `json:"observed_asns,omitempty"`
	Regions              []string                        `json:"regions,omitempty"`
	LatestAggregate      *Aggregate                      `json:"latest_aggregate,omitempty"`
	LastMeasuredAt       time.Time                       `json:"last_measured_at,omitempty"`
	DeploymentAuthorized bool                            `json:"deployment_authorized"`
	Caveats              []string                        `json:"caveats,omitempty"`
}

// BuildISPCoverage always produces explicit reports for all four Iranian target
// ISPs (TCI, Irancell, MCI, Shatel), reporting INSUFFICIENT_EVIDENCE whenever
// operational active evidence is missing.
func BuildISPCoverage(aggs []Aggregate, now time.Time) []ISPCoverageReport {
	reports := make([]ISPCoverageReport, 0, 4)
	for _, fam := range benchmark.TargetISPFamilies() {
		rep := ISPCoverageReport{
			ISPFamily:            fam,
			DisplayCode:          benchmark.ISPCodeForFamily(fam),
			CoverageStatus:       benchmark.CoverageInsufficient,
			EvidenceSource:       benchmark.SourceActiveBenchmark,
			TrustLevel:           benchmark.TrustLevelUnverified,
			EvidenceQuality:      QualityInsufficientEvidence,
			DeploymentAuthorized: false,
		}
		var matching []Aggregate
		for _, a := range aggs {
			if a.Key.ISPFamily == fam && a.Key.EvidenceSource == benchmark.SourceActiveBenchmark {
				matching = append(matching, a)
			}
		}
		if len(matching) == 0 {
			rep.Caveats = []string{"no active benchmark measurements collected for this ISP yet"}
			reports = append(reports, rep)
			continue
		}

		// Pick highest-trust, highest-quality fresh active aggregate as primary headline
		// without elevating direct/endpoint-only/single-agent/foreign evidence.
		sort.Slice(matching, func(i, j int) bool {
			if matching[i].OperationalEligible != matching[j].OperationalEligible {
				return matching[i].OperationalEligible
			}
			ri := benchmark.TrustLevelRank(benchmark.DeriveTrustLevel(matching[i].Key.EvidenceSource, matching[i].Key.PathClassification))
			rj := benchmark.TrustLevelRank(benchmark.DeriveTrustLevel(matching[j].Key.EvidenceSource, matching[j].Key.PathClassification))
			if ri != rj {
				return ri > rj
			}
			if matching[i].Fresh != matching[j].Fresh {
				return matching[i].Fresh
			}
			return matching[i].LastMeasuredAt.After(matching[j].LastMeasuredAt)
		})
		best := matching[0]
		asns := map[uint]bool{}
		regs := map[string]bool{}
		maxAgents := 0
		maxWin := 0
		sumWorkloads := 0
		sumAttempts := 0
		for _, a := range matching {
			if a.Key.ASN != 0 {
				asns[a.Key.ASN] = true
			}
			for _, r := range a.DistinctRegions {
				regs[r] = true
			}
			if a.IndependentAgents > maxAgents {
				maxAgents = a.IndependentAgents
			}
			if a.IndependentWindows > maxWin {
				maxWin = a.IndependentWindows
			}
			sumWorkloads += a.CompletedWorkloads
			sumAttempts += a.TotalAttempts
			if rep.LastMeasuredAt.IsZero() || a.LastMeasuredAt.After(rep.LastMeasuredAt) {
				rep.LastMeasuredAt = a.LastMeasuredAt
			}
		}
		for asn := range asns {
			rep.ObservedASNs = append(rep.ObservedASNs, asn)
		}
		sort.Slice(rep.ObservedASNs, func(i, j int) bool { return rep.ObservedASNs[i] < rep.ObservedASNs[j] })
		rep.Regions = mapKeysSorted(regs)
		rep.PathClassification = best.Key.PathClassification
		rep.TrustLevel = benchmark.DeriveTrustLevel(best.Key.EvidenceSource, best.Key.PathClassification)
		if best.OperationalEligible || (best.Fresh && best.Key.EvidenceSource.IsOperationalEligible() && best.Key.PathClassification.EligibleForInboundOperational()) {
			rep.VerifiedAgents = best.IndependentAgents
		}
		rep.IndependentWindows = best.IndependentWindows
		rep.CompletedWorkloads = sumWorkloads
		rep.TotalAttempts = sumAttempts
		rep.CoverageStatus = best.CoverageStatus
		rep.EvidenceQuality = best.EvidenceQuality
		bestCopy := best
		rep.LatestAggregate = &bestCopy
		rep.Caveats = append([]string(nil), best.Caveats...)
		if len(rep.ObservedASNs) <= 1 {
			rep.Caveats = append(rep.Caveats, "single ASN only; cannot assume uniform behavior across all operator ASNs")
		}
		_ = maxAgents
		_ = maxWin
		_ = now
		reports = append(reports, rep)
	}
	return reports
}

func mapKeysSorted(m map[string]bool) []string {
	if len(m) == 0 {
		return nil
	}
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func attachIndependence(aggs []Aggregate, results []storage.BenchmarkResultRecord, opts Options, now time.Time) {
	if len(aggs) == 0 {
		return
	}
	byKey := map[string][]storage.BenchmarkResultRecord{}
	for _, r := range results {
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
		tl := benchmark.DeriveTrustLevel(src, pathClass)
		pk := PartitionKey{
			EvidenceSource:     src,
			PathClassification: pathClass,
			TrustLevel:         tl,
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
	for i := range aggs {
		rows := byKey[aggs[i].AggregateKey]
		aggs[i].Independence = assessIndependence(rows, opts)
	}
}

func assessIndependence(rows []storage.BenchmarkResultRecord, opts Options) IndependenceAssessment {
	opts = normalizeOptions(opts)
	out := IndependenceAssessment{}
	if len(rows) == 0 {
		out.Reasons = []string{"no_observations"}
		return out
	}
	sortedRows := append([]storage.BenchmarkResultRecord(nil), rows...)
	sort.Slice(sortedRows, func(i, j int) bool {
		ti := sortedRows[i].WindowStart
		if ti.IsZero() {
			ti = sortedRows[i].MeasuredAt
		}
		tj := sortedRows[j].WindowStart
		if tj.IsZero() {
			tj = sortedRows[j].MeasuredAt
		}
		if !ti.Equal(tj) {
			return ti.Before(tj)
		}
		return sortedRows[i].ResultID < sortedRows[j].ResultID
	})

	agentCounts := map[string]int{}
	winCounts := map[int64]int{}
	netIDs := map[string]bool{}
	nonEmptyNetCount := 0
	var dlSeries, ulSeries, rttSeries []float64

	for _, r := range sortedRows {
		if strings.TrimSpace(r.AgentID) != "" {
			agentCounts[r.AgentID]++
		}
		winTS := r.WindowStart
		if winTS.IsZero() {
			winTS = r.MeasuredAt
		}
		if !winTS.IsZero() {
			winCounts[winTS.Unix()/int64(opts.WindowBucket.Seconds())]++
		}
		if nid := strings.TrimSpace(r.AgentNetworkIdentity); nid != "" {
			netIDs[nid] = true
			nonEmptyNetCount++
		}
		if r.DLGoodputState == string(optimizer.MetricMeasured) {
			dlSeries = append(dlSeries, r.DLGoodputMbps)
		}
		if r.ULGoodputState == string(optimizer.MetricMeasured) {
			ulSeries = append(ulSeries, r.ULGoodputMbps)
		}
		if r.RTTP95State == string(optimizer.MetricMeasured) {
			rttSeries = append(rttSeries, r.RTTP95Ms)
		}
	}

	out.DistinctAgents = len(agentCounts)
	out.DistinctWindows = len(winCounts)
	out.DistinctNetworkIdentities = len(netIDs)

	maxAgent := 0
	for _, c := range agentCounts {
		if c > maxAgent {
			maxAgent = c
		}
	}
	out.DominantAgentShare = float64(maxAgent) / float64(len(sortedRows))

	maxWin := 0
	for _, c := range winCounts {
		if c > maxWin {
			maxWin = c
		}
	}
	out.MaxBurstWindowShare = float64(maxWin) / float64(len(sortedRows))

	maxAbsR1 := 0.0
	signedR1 := 0.0
	for _, s := range [][]float64{dlSeries, ulSeries, rttSeries} {
		if len(s) < 4 {
			continue
		}
		r := lag1Autocorrelation(s)
		if math.Abs(r) > maxAbsR1 {
			maxAbsR1 = math.Abs(r)
			signedR1 = r
		}
	}
	out.Lag1Autocorrelation = math.Round(signedR1*1000) / 1000
	if signedR1 > 0 {
		out.EffectiveSampleSize = effectiveSampleSize(len(sortedRows), signedR1)
	} else {
		out.EffectiveSampleSize = len(sortedRows)
	}

	if out.DistinctAgents < opts.MinIndependentAgents {
		out.Reasons = append(out.Reasons, fmt.Sprintf("distinct_agents_%d_below_%d", out.DistinctAgents, opts.MinIndependentAgents))
	}
	if out.DistinctWindows < opts.MinIndependentWindows {
		out.Reasons = append(out.Reasons, fmt.Sprintf("distinct_windows_%d_below_%d", out.DistinctWindows, opts.MinIndependentWindows))
	}
	if out.DominantAgentShare > opts.MaxDominantAgentShare {
		out.Reasons = append(out.Reasons, fmt.Sprintf("dominant_agent_share_%.2f_exceeds_%.2f", out.DominantAgentShare, opts.MaxDominantAgentShare))
	}
	if nonEmptyNetCount > 0 && out.DistinctNetworkIdentities < 2 && out.DistinctAgents >= 2 {
		out.SharedEnvironmentDetected = true
		out.Reasons = append(out.Reasons, "shared_network_environment_detected")
	}
	if out.DistinctWindows >= 2 && out.MaxBurstWindowShare > opts.MaxBurstWindowShare {
		out.Reasons = append(out.Reasons, fmt.Sprintf("burst_window_share_%.2f_exceeds_%.2f", out.MaxBurstWindowShare, opts.MaxBurstWindowShare))
	}
	if maxAbsR1 > opts.MaxAbsAutocorrelation {
		out.Reasons = append(out.Reasons, fmt.Sprintf("lag1_autocorrelation_%.2f_exceeds_%.2f", maxAbsR1, opts.MaxAbsAutocorrelation))
	}
	if len(sortedRows) >= 5 && out.EffectiveSampleSize < 5 {
		out.Reasons = append(out.Reasons, fmt.Sprintf("effective_sample_size_%d_below_5", out.EffectiveSampleSize))
	}
	out.Independent = len(out.Reasons) == 0
	return out
}

func lag1Autocorrelation(vals []float64) float64 {
	n := len(vals)
	if n < 4 {
		return 0
	}
	var sum float64
	for _, v := range vals {
		sum += v
	}
	mean := sum / float64(n)
	var num, den float64
	for i := 0; i < n; i++ {
		d := vals[i] - mean
		den += d * d
		if i > 0 {
			num += d * (vals[i-1] - mean)
		}
	}
	if den <= 1e-12 {
		return 0
	}
	r := num / den
	if r > 1 {
		return 1
	}
	if r < -1 {
		return -1
	}
	return r
}

func effectiveSampleSize(n int, positiveCorr float64) int {
	if n <= 0 {
		return 0
	}
	if positiveCorr <= 0 {
		return n
	}
	if positiveCorr >= 0.99 {
		return 1
	}
	eff := int(math.Round(float64(n) * (1.0 - positiveCorr) / (1.0 + positiveCorr)))
	if eff < 1 {
		return 1
	}
	if eff > n {
		return n
	}
	return eff
}
