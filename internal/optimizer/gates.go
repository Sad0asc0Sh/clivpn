package optimizer

import (
	"fmt"
	"time"
)

// Machine-readable reason codes. These strings are part of the evaluation
// contract and must stay stable for stored decisions and operator reports.
const (
	ReasonReviewCandidate     = "review_candidate"
	ReasonPolicyInvalid       = "policy_invalid"
	ReasonInvalidEvidence     = "invalid_evidence"
	ReasonMissingEvidence     = "missing_evidence"
	ReasonStaleEvidence       = "stale_evidence"
	ReasonIncompatible        = "benchmark_incompatible"
	ReasonInsufficient        = "insufficient_samples"
	ReasonZeroDenominator     = "zero_baseline_goodput"
	ReasonSuccessFloor        = "success_rate_below_minimum"
	ReasonSuccessRegress      = "success_rate_regression"
	ReasonDirectionRegress    = "direction_regression"
	ReasonLatencyRegress      = "latency_regression"
	ReasonInsufficientGain    = "insufficient_mean_gain"
	ReasonInsufficientRanking = "insufficient_ranking_evidence"
)

// gateTolerance absorbs binary floating-point representation error so exact
// threshold boundaries are evaluated deterministically.
const gateTolerance = 1e-12

// Comparability reports whether two measurements may be compared at all.
type Comparability struct {
	Comparable bool     `json:"comparable"`
	Reasons    []string `json:"reasons,omitempty"`
}

// compareContexts verifies that baseline and candidate describe the same
// benchmark context and were observed close enough together to be paired.
func compareContexts(baseline, candidate Measurement, p Policy) Comparability {
	var reasons []string
	b, c := baseline.context(), candidate.context()

	if b.WorkloadID == "" || c.WorkloadID == "" {
		reasons = append(reasons, "workload_id_absent")
	} else if b.WorkloadID != c.WorkloadID {
		reasons = append(reasons, fmt.Sprintf("workload_id_mismatch:%s!=%s", b.WorkloadID, c.WorkloadID))
	}
	if b.Source == "" || c.Source == "" {
		reasons = append(reasons, "source_absent")
	} else if b.Source != c.Source {
		reasons = append(reasons, fmt.Sprintf("source_mismatch:%s!=%s", b.Source, c.Source))
	}
	if b.ASN == 0 || c.ASN == 0 {
		reasons = append(reasons, "asn_absent")
	} else if b.ASN != c.ASN {
		reasons = append(reasons, fmt.Sprintf("asn_mismatch:%d!=%d", b.ASN, c.ASN))
	}
	if b.NodeID != c.NodeID || b.InboundID != c.InboundID {
		reasons = append(reasons, fmt.Sprintf("target_mismatch:%s/%d!=%s/%d", b.NodeID, b.InboundID, c.NodeID, c.InboundID))
	}
	if b.Protocol != c.Protocol || b.Transport != c.Transport || b.Security != c.Security {
		reasons = append(reasons, fmt.Sprintf("protocol_mismatch:%s/%s/%s!=%s/%s/%s",
			b.Protocol, b.Transport, b.Security, c.Protocol, c.Transport, c.Security))
	}

	// A configuration revision change between the two observations means the
	// pair does not describe a single controlled comparison.
	if b.ConfigRevision != c.ConfigRevision {
		reasons = append(reasons, fmt.Sprintf("config_revision_mismatch:%s!=%s", b.ConfigRevision, c.ConfigRevision))
	}

	if baseline.MeasuredAt.IsZero() || candidate.MeasuredAt.IsZero() {
		reasons = append(reasons, "measured_at_absent")
	} else {
		skew := candidate.MeasuredAt.Sub(baseline.MeasuredAt)
		if skew < 0 {
			skew = -skew
		}
		if skew > p.MaxPairingSkew {
			reasons = append(reasons, fmt.Sprintf("pairing_skew_exceeded:%s>%s", skew, p.MaxPairingSkew))
		}
	}
	return Comparability{Comparable: len(reasons) == 0, Reasons: reasons}
}

// staleness reports whether an observation is older than the policy allows.
func staleness(m Measurement, p Policy, now time.Time) (bool, string) {
	if m.MeasuredAt.IsZero() {
		return true, "measured_at_absent"
	}
	if now.Before(m.MeasuredAt) {
		return true, "measured_in_future"
	}
	if age := now.Sub(m.MeasuredAt); age > p.MaxMeasurementAge {
		return true, fmt.Sprintf("age_exceeded:%s>%s", age, p.MaxMeasurementAge)
	}
	return false, ""
}

// gains holds the relative improvements derived from a paired comparison.
type gains struct {
	download float64
	upload   float64
	mean     float64
	p95      float64
	// valid is false when a baseline denominator was zero or unusable.
	valid bool
}

// relativeGain computes candidate/baseline-1 without dividing by zero.
func relativeGain(baseline, candidate float64) (float64, bool) {
	if !positiveFinite(baseline) || !finite(candidate) {
		return 0, false
	}
	g := candidate/baseline - 1
	if !finite(g) {
		return 0, false
	}
	return g, true
}

// computeGains derives download, upload, mean goodput and P95 latency change.
func computeGains(baseline, candidate Measurement) gains {
	var out gains
	if !baseline.DownloadMbps.Usable() || !candidate.DownloadMbps.Usable() ||
		!baseline.UploadMbps.Usable() || !candidate.UploadMbps.Usable() {
		return out
	}
	dl, okDL := relativeGain(baseline.DownloadMbps.Value, candidate.DownloadMbps.Value)
	ul, okUL := relativeGain(baseline.UploadMbps.Value, candidate.UploadMbps.Value)
	if !okDL || !okUL {
		return out
	}
	out.download = dl
	out.upload = ul
	out.mean = (dl + ul) / 2
	if baseline.P95Millis.Usable() && candidate.P95Millis.Usable() {
		if g, ok := relativeGain(baseline.P95Millis.Value, candidate.P95Millis.Value); ok {
			out.p95 = g
		} else {
			// A zero or unusable P95 baseline cannot support the latency gate.
			return gains{}
		}
	}
	out.valid = true
	return out
}

// gateOutcome is the aggregate result of the hard eligibility gates.
type gateOutcome struct {
	failedGates     []string
	missing         []string
	invalid         []string
	reason          string
	gains           gains
	comparability   Comparability
	baselineSample  int
	candidateSample int
}

// gateRequiredFields are the observations a hard gate decision cannot be made
// without. Absence of any other metric (for example jitter, retransmission
// rate, P50 or the optional success/failure counts) is reported as missing
// evidence but never fails a hard gate; it only makes the weighted ranking
// unavailable.
var gateRequiredFields = map[string]bool{
	"attempts":      true,
	"success_rate":  true,
	"download_mbps": true,
	"upload_mbps":   true,
	"p95_millis":    true,
}

// evaluateGates applies every hard eligibility gate. Gates never consult the
// ranking model, and no gate outcome can authorize production deployment.
func evaluateGates(baseline, candidate Measurement, p Policy, now time.Time) gateOutcome {
	return evaluateGatesWithComparability(baseline, candidate, p, now, compareContexts(baseline, candidate, p))
}

func evaluateGatesWithComparability(baseline, candidate Measurement, p Policy, now time.Time, comp Comparability) gateOutcome {
	out := gateOutcome{
		baselineSample:  baseline.Attempts,
		candidateSample: candidate.Attempts,
		comparability:   comp,
	}

	if err := p.Valid(); err != nil {
		out.failedGates = append(out.failedGates, ReasonPolicyInvalid)
		out.invalid = append(out.invalid, "policy:"+err.Error())
		out.reason = ReasonPolicyInvalid
		return out
	}

	// Structural validity of both observations. Any invalid value anywhere is
	// treated as corrupt evidence and fails closed. A missing or unsupported
	// value fails a gate only when a gate requires it.
	requiredMissing := false
	for _, label := range []struct {
		name   string
		issues []metricIssue
	}{{"baseline", baseline.validate()}, {"candidate", candidate.validate()}} {
		for _, issue := range label.issues {
			entry := label.name + "." + describe([]metricIssue{issue})[0]
			switch issue.state {
			case MetricInvalid:
				out.invalid = append(out.invalid, entry)
			default:
				out.missing = append(out.missing, entry)
				if gateRequiredFields[issue.field] {
					requiredMissing = true
				}
			}
		}
	}
	if len(out.invalid) > 0 {
		out.failedGates = append(out.failedGates, ReasonInvalidEvidence)
	}
	if requiredMissing {
		out.failedGates = append(out.failedGates, ReasonMissingEvidence)
	}

	// Freshness.
	for _, label := range []struct {
		name string
		m    Measurement
	}{{"baseline", baseline}, {"candidate", candidate}} {
		if stale, why := staleness(label.m, p, now); stale {
			out.failedGates = append(out.failedGates, ReasonStaleEvidence)
			out.invalid = append(out.invalid, fmt.Sprintf("%s.measured_at:stale:%s", label.name, why))
		}
	}

	// Benchmark comparability.
	if !out.comparability.Comparable {
		out.failedGates = append(out.failedGates, ReasonIncompatible)
	}

	// Minimum sample requirement, applied to both observations.
	if baseline.Attempts < p.MinSamples || candidate.Attempts < p.MinSamples {
		out.failedGates = append(out.failedGates, ReasonInsufficient)
	}

	// Relative improvements. Without usable positive baselines the gain gates
	// cannot be evaluated at all; that is itself a rejection, not a pass.
	out.gains = computeGains(baseline, candidate)
	if !out.gains.valid {
		out.failedGates = append(out.failedGates, ReasonZeroDenominator)
	}

	// Absolute candidate reliability floor.
	if candidate.SuccessRate.Usable() && fraction(candidate.SuccessRate.Value) &&
		candidate.SuccessRate.Value+gateTolerance < p.MinSuccessRate {
		out.failedGates = append(out.failedGates, ReasonSuccessFloor)
	}

	// Reliability regression relative to baseline.
	if baseline.SuccessRate.Usable() && candidate.SuccessRate.Usable() &&
		fraction(baseline.SuccessRate.Value) && fraction(candidate.SuccessRate.Value) {
		regression := baseline.SuccessRate.Value - candidate.SuccessRate.Value
		if regression > p.MaxSuccessRegression+gateTolerance {
			out.failedGates = append(out.failedGates, ReasonSuccessRegress)
		}
	}

	if out.gains.valid {
		if out.gains.download < -p.MaxDirectionRegression-gateTolerance ||
			out.gains.upload < -p.MaxDirectionRegression-gateTolerance {
			out.failedGates = append(out.failedGates, ReasonDirectionRegress)
		}
		if out.gains.p95 > p.MaxP95RTTRegression+gateTolerance {
			out.failedGates = append(out.failedGates, ReasonLatencyRegress)
		}
		if out.gains.mean+gateTolerance < p.MinMeanGoodputGain {
			out.failedGates = append(out.failedGates, ReasonInsufficientGain)
		}
	}

	if len(out.failedGates) == 0 {
		out.reason = ReasonReviewCandidate
		return out
	}
	// Precedence: report the most fundamental failure first so a single
	// reason code always identifies the earliest blocking condition.
	out.reason = out.failedGates[0]
	return out
}
