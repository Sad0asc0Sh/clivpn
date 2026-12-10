// Package learning is CLIVPN's deterministic operational learning engine.
//
// It is read-only with respect to infrastructure: it compares already-collected
// observations, evaluates past decisions, detects trends and shifts, and produces
// bounded summaries and forecasts. It never mutates configuration, never talks to a
// panel or DNS provider, and never promotes a production setting. Correlation is
// reported as correlation only; no output claims causation.
package learning

import (
	"fmt"
	"math"
	"sort"
	"strings"
	"time"

	"clivpn/internal/optimizer"
)

// Comparison verdicts. A verdict is an evidence statement, never an authorization.
const (
	VerdictImproved     = "improved"
	VerdictRegressed    = "regressed"
	VerdictInconclusive = "inconclusive"
	VerdictNoisy        = "noisy"
	VerdictInvalid      = "invalid"
)

// CausalityNotEstablished is attached to every trend, forecast, and comparison.
const CausalityNotEstablished = "not_established: correlation only, no causal inference"

// Scope identifies one comparable measurement context.
type Scope struct {
	ResourceKey    string `json:"resource_key,omitempty"`
	NodeID         string `json:"node_id,omitempty"`
	InboundID      int    `json:"inbound_id,omitempty"`
	ASN            uint   `json:"asn,omitempty"`
	ISPFamily      string `json:"isp_family,omitempty"`
	Objective      string `json:"objective,omitempty"`
	WorkloadID     string `json:"workload_id,omitempty"`
	Protocol       string `json:"protocol,omitempty"`
	Transport      string `json:"transport,omitempty"`
	Security       string `json:"security,omitempty"`
	ConfigRevision string `json:"config_revision,omitempty"`
}

func (s Scope) key() string {
	return strings.Join([]string{s.ResourceKey, s.NodeID, fmt.Sprint(s.InboundID), fmt.Sprint(s.ASN), strings.ToUpper(strings.TrimSpace(s.ISPFamily)),
		strings.TrimSpace(s.Objective), s.WorkloadID, s.Protocol, s.Transport, s.Security, s.ConfigRevision}, "|")
}

// Window is one aggregate observation window. It carries counters, not samples, so it
// can be derived from passive telemetry or benchmark aggregates without storing user data.
type Window struct {
	Start     time.Time `json:"start"`
	End       time.Time `json:"end"`
	ASN       uint      `json:"asn,omitempty"`
	ISPFamily string    `json:"isp_family,omitempty"`
	// ResourceKey identifies one inbound/listener (node|inbound) for resource-level
	// windows, or "aggregate|<ISP>" for explicitly aggregated observations.
	ResourceKey string `json:"resource_key,omitempty"`
	NodeID      string `json:"node_id,omitempty"`
	InboundID   int    `json:"inbound_id,omitempty"`
	// InboundCount is how many inbound identities contributed to this window. A change
	// in composition is not a configuration revision change.
	InboundCount int `json:"inbound_count,omitempty"`
	// Objective is empty when the measured-time objective is unknown. It is never
	// defaulted to speed.
	Objective string `json:"objective,omitempty"`
	// ObjectiveSource records where the objective came from: history is trustworthy;
	// unknown means no measurement-time evidence exists.
	ObjectiveSource string `json:"objective_source,omitempty"`
	WorkloadID      string `json:"workload_id,omitempty"`
	ConfigRevision  string `json:"config_revision,omitempty"`
	// RevisionSource is "history" only when the revision was resolved from evidence
	// valid at measurement time; otherwise "unknown" or "mixed_composition".
	RevisionSource string `json:"revision_source,omitempty"`
	// Attribution is the inbound-attribution evidence state (measured_local,
	// unresolved_attribution, mixed, ...), never a verified ownership claim.
	Attribution            string  `json:"attribution,omitempty"`
	OwnershipVerified      bool    `json:"ownership_verified,omitempty"`
	Attempts               int     `json:"attempts"`
	Successes              int     `json:"successes"`
	EarlyDrops             int     `json:"early_drops,omitempty"`
	EarlyDisconnectRate    float64 `json:"early_disconnect_rate,omitempty"`
	DownloadMbps           float64 `json:"download_mbps"`
	UploadMbps             float64 `json:"upload_mbps"`
	P95RTTMs               float64 `json:"p95_rtt_ms"`
	TCPDataPkts            int     `json:"tcp_data_pkts,omitempty"`
	RetransmissionRate     float64 `json:"retransmission_rate"`
	RetransmissionMeasured bool    `json:"retransmission_measured,omitempty"`
	UDPAttempts            int     `json:"udp_attempts,omitempty"`
	UDPOK                  int     `json:"udp_ok,omitempty"`
	UDPEarlyDrops          int     `json:"udp_early_drops,omitempty"`
	Sources                int     `json:"sources"`
	IndependentWindows     int     `json:"independent_windows"`
}

// Measurement-time revision source values.
const (
	RevisionSourceHistory          = "history"
	RevisionSourceUnknown          = "unknown"
	RevisionSourceMixedComposition = "mixed_composition"
)

// SuccessRate returns successes/attempts, or -1 when no attempts were observed.
func (w Window) SuccessRate() float64 {
	if w.Attempts <= 0 {
		return -1
	}
	return float64(w.Successes) / float64(w.Attempts)
}

// CompareOptions configures one window comparison.
type CompareOptions struct {
	BaselineScope         Scope
	CandidateScope        Scope
	Policy                optimizer.Policy
	Now                   time.Time
	MaxAge                time.Duration
	MinIndependentSources int
	MinIndependentWindows int
	// SubWindows are optional repeated observations used to estimate noise. When their
	// coefficient of variation exceeds NoiseBandPct the verdict is "noisy".
	SubWindows   []Window
	NoiseBandPct float64
}

// Comparison is the deterministic result of comparing two measurement windows.
type Comparison struct {
	Verdict                string           `json:"verdict"`
	Optimizer              optimizer.Result `json:"optimizer"`
	DownloadChangePct      float64          `json:"download_change_pct"`
	DownloadChangeDefined  bool             `json:"download_change_defined"`
	DownloadAbsoluteChange float64          `json:"download_absolute_change_mbps"`
	UploadChangePct        float64          `json:"upload_change_pct"`
	UploadChangeDefined    bool             `json:"upload_change_defined"`
	UploadAbsoluteChange   float64          `json:"upload_absolute_change_mbps"`
	SuccessRateDelta       float64          `json:"success_rate_delta"`
	ReliabilityRegression  bool             `json:"reliability_regression"`
	NoiseCoV               float64          `json:"noise_coefficient_of_variation"`
	Reasons                []string         `json:"reasons,omitempty"`
	Uncertainty            []string         `json:"uncertainty,omitempty"`
	MissingEvidence        []string         `json:"missing_evidence,omitempty"`
	Causality              string           `json:"causality"`
}

func measurementFromWindow(w Window, sc Scope) optimizer.Measurement {
	m := optimizer.Measurement{
		NodeID:         sc.NodeID,
		InboundID:      sc.InboundID,
		ConfigRevision: sc.ConfigRevision,
		Protocol:       sc.Protocol,
		Transport:      sc.Transport,
		Security:       sc.Security,
		WorkloadID:     sc.WorkloadID,
		ASN:            sc.ASN,
		Source:         "clivpn-learning",
		MeasuredAt:     w.End,
		Attempts:       w.Attempts,
	}
	if w.Attempts > 0 {
		m.Successes = optimizer.Measured(float64(w.Successes))
		m.Failures = optimizer.Measured(float64(w.Attempts - w.Successes))
		m.SuccessRate = optimizer.Measured(float64(w.Successes) / float64(w.Attempts))
	}
	if w.DownloadMbps > 0 {
		m.DownloadMbps = optimizer.Measured(w.DownloadMbps)
	} else {
		m.DownloadMbps = optimizer.Missing("no_download_observation")
	}
	if w.UploadMbps > 0 {
		m.UploadMbps = optimizer.Measured(w.UploadMbps)
	} else {
		m.UploadMbps = optimizer.Missing("no_upload_observation")
	}
	if w.P95RTTMs > 0 {
		m.P95Millis = optimizer.Measured(w.P95RTTMs)
	} else {
		m.P95Millis = optimizer.Missing("no_p95_observation")
	}
	if w.RetransmissionMeasured || w.TCPDataPkts > 0 || w.RetransmissionRate > 0 {
		m.RetransmissionRate = optimizer.Measured(w.RetransmissionRate)
	} else {
		m.RetransmissionRate = optimizer.Missing("no_tcp_data_packets")
	}
	return m
}

// CompareWindows reuses the optimizer's hard gates for comparable workloads, matching
// configuration revisions, freshness, sample coverage, separate download/upload
// evaluation, reliability checks, and regression detection. It adds a deterministic
// noise assessment and always reports explicit uncertainty.
func CompareWindows(baseline, candidate Window, opts CompareOptions) Comparison {
	out := Comparison{Causality: CausalityNotEstablished}
	out.DownloadChangePct, out.DownloadChangeDefined, out.DownloadAbsoluteChange = relativeChange(baseline.DownloadMbps, candidate.DownloadMbps)
	out.UploadChangePct, out.UploadChangeDefined, out.UploadAbsoluteChange = relativeChange(baseline.UploadMbps, candidate.UploadMbps)
	now := opts.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}
	policy := opts.Policy
	if policy.MinSamples == 0 {
		policy = optimizer.DefaultPolicy()
	}
	if pErr := policy.Valid(); pErr != nil {
		out.Verdict = VerdictInvalid
		out.Reasons = append(out.Reasons, "invalid_policy:"+pErr.Error())
		out.Optimizer = optimizer.Evaluate(measurementFromWindow(baseline, opts.BaselineScope), measurementFromWindow(candidate, opts.CandidateScope), policy, now)
		return out
	}

	if opts.BaselineScope.key() != opts.CandidateScope.key() {
		out.Verdict = VerdictInvalid
		out.Reasons = append(out.Reasons, "measurement_scopes_are_not_comparable")
	}
	if baseline.End.IsZero() || candidate.End.IsZero() || !candidate.End.After(baseline.End) {
		out.Verdict = VerdictInvalid
		out.Reasons = append(out.Reasons, "windows_are_not_ordered")
	}
	if baseline.Attempts <= 0 || candidate.Attempts <= 0 {
		out.Verdict = VerdictInvalid
		out.Reasons = append(out.Reasons, "empty_measurement_window")
	}
	if opts.MaxAge > 0 {
		if !candidate.End.IsZero() && now.Sub(candidate.End) > opts.MaxAge {
			out.Verdict = VerdictInvalid
			out.Reasons = append(out.Reasons, "candidate_evidence_is_stale")
		}
		if !baseline.End.IsZero() && now.Sub(baseline.End) > opts.MaxAge {
			out.Verdict = VerdictInvalid
			out.Reasons = append(out.Reasons, "baseline_evidence_is_stale")
		}
	}
	if opts.MinIndependentSources > 0 && (candidate.Sources < opts.MinIndependentSources || baseline.Sources < opts.MinIndependentSources) {
		out.Verdict = VerdictInvalid
		out.Reasons = append(out.Reasons, "insufficient_independent_sources")
	}
	if opts.MinIndependentWindows > 0 && (candidate.IndependentWindows < opts.MinIndependentWindows || baseline.IndependentWindows < opts.MinIndependentWindows) {
		out.Verdict = VerdictInvalid
		out.Reasons = append(out.Reasons, "insufficient_independent_windows")
	}

	baseSR, candSR := baseline.SuccessRate(), candidate.SuccessRate()
	if baseSR >= 0 && candSR >= 0 {
		out.SuccessRateDelta = candSR - baseSR
	}
	out.ReliabilityRegression = out.SuccessRateDelta < -policy.MaxSuccessRegression ||
		candidate.RetransmissionRate > baseline.RetransmissionRate+0.05 ||
		(candidate.P95RTTMs > 0 && baseline.P95RTTMs > 0 && candidate.P95RTTMs > baseline.P95RTTMs*(1+policy.MaxP95RTTRegression))

	out.NoiseCoV = windowNoiseCoV(opts.SubWindows)
	noiseBand := opts.NoiseBandPct
	if noiseBand <= 0 {
		noiseBand = 25
	}

	if out.Verdict == VerdictInvalid {
		out.Uncertainty = append(out.Uncertainty, "the windows cannot be compared under the current evidence contract")
		return out
	}

	out.Optimizer = optimizer.Evaluate(measurementFromWindow(baseline, opts.BaselineScope), measurementFromWindow(candidate, opts.CandidateScope), policy, now)
	if !out.Optimizer.Comparability.Comparable {
		out.Verdict = VerdictInvalid
		out.Reasons = append(out.Reasons, out.Optimizer.Comparability.Reasons...)
		return out
	}
	if out.NoiseCoV*100 > noiseBand {
		out.Verdict = VerdictNoisy
		out.Reasons = append(out.Reasons, fmt.Sprintf("coefficient_of_variation %.1f%% exceeds the %.1f%% noise band", out.NoiseCoV*100, noiseBand))
		out.Uncertainty = append(out.Uncertainty, "repeated sub-windows disagree; do not treat the difference as signal")
		return out
	}
	for _, gate := range out.Optimizer.FailedGates {
		switch gate {
		case optimizer.ReasonSuccessRegress, optimizer.ReasonSuccessFloor, optimizer.ReasonDirectionRegress, optimizer.ReasonLatencyRegress, optimizer.ReasonInvalidEvidence:
			out.Verdict = VerdictRegressed
			out.Reasons = append(out.Reasons, gate)
		}
	}
	if out.ReliabilityRegression && out.Verdict != VerdictRegressed {
		out.Verdict = VerdictRegressed
		out.Reasons = append(out.Reasons, "reliability_regression_detected")
	}
	if out.Verdict == VerdictRegressed {
		out.Uncertainty = append(out.Uncertainty, "a speed gain never overrides a reliability or latency regression")
		return out
	}
	if out.Optimizer.ReviewEligible {
		out.Verdict = VerdictImproved
		out.Reasons = append(out.Reasons, optimizer.ReasonReviewCandidate)
		out.Uncertainty = append(out.Uncertainty, out.Optimizer.Caveats...)
		return out
	}
	out.Verdict = VerdictInconclusive
	out.Reasons = append(out.Reasons, out.Optimizer.ReasonCodes...)
	out.MissingEvidence = append(out.MissingEvidence, out.Optimizer.MissingEvidence...)
	out.Uncertainty = append(out.Uncertainty, "no gate-confirmed improvement or regression; more independent windows are required")
	return out
}

func relativePct(baseline, candidate float64) float64 {
	pct, defined, _ := relativeChange(baseline, candidate)
	if !defined {
		return 0
	}
	return pct
}

// relativeChange reports the relative change only when the baseline is a usable
// positive value, plus the absolute change that remains meaningful at a zero baseline.
func relativeChange(baseline, candidate float64) (pct float64, defined bool, absolute float64) {
	if math.IsNaN(baseline) || math.IsNaN(candidate) || math.IsInf(baseline, 0) || math.IsInf(candidate, 0) {
		return 0, false, 0
	}
	absolute = candidate - baseline
	if baseline <= 0 {
		return 0, false, absolute
	}
	return (candidate/baseline - 1) * 100, true, absolute
}

// windowNoiseCoV is the mean coefficient of variation of download/upload across
// repeated sub-windows. Zero when fewer than two sub-windows are supplied.
func windowNoiseCoV(windows []Window) float64 {
	if len(windows) < 2 {
		return 0
	}
	cv := func(values []float64) float64 {
		var sum float64
		n := 0
		for _, v := range values {
			if v > 0 {
				sum += v
				n++
			}
		}
		if n < 2 {
			return 0
		}
		mean := sum / float64(n)
		var sq float64
		for _, v := range values {
			if v > 0 {
				sq += (v - mean) * (v - mean)
			}
		}
		return math.Sqrt(sq/float64(n)) / mean
	}
	var dl, ul []float64
	for _, w := range windows {
		dl = append(dl, w.DownloadMbps)
		ul = append(ul, w.UploadMbps)
	}
	return math.Max(cv(dl), cv(ul))
}

// SortWindows orders windows deterministically by end time.
func SortWindows(windows []Window) {
	sort.SliceStable(windows, func(i, j int) bool { return windows[i].End.Before(windows[j].End) })
}
