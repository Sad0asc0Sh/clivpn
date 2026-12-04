// Package optimizer contains offline quality evaluation primitives.
// It cannot modify inbounds, DNS, the kernel, or subscriptions.
package optimizer

import "math"

// Measurement is a summary of a controlled benchmark. Rates are fractions
// (0..1), throughput is measured application goodput in Mbit/s.
// Both measurements must come from comparable test windows and workloads.
type Measurement struct {
	Attempts int
	SuccessRate float64
	DownloadMbps float64
	UploadMbps float64
	P95RTTMillis float64
}

// Policy is deliberately conservative and must be calibrated with real data.
// Evaluate returns review eligibility only; it is not deployment authorization.
type Policy struct {
	MinAttempts int
	MinSuccessRate float64
	MaxSuccessRegression float64
	MaxDirectionRegression float64
	MaxRTTRegression float64
	MinGoodputGain float64
}

func DefaultPolicy() Policy {
	return Policy{30, .98, .01, .05, .15, .10}
}

type Decision struct {
	ReviewEligible bool
	Reason string
	DownloadGain float64
	UploadGain float64
}

func finite(v float64) bool { return !math.IsNaN(v) && !math.IsInf(v, 0) }

func fraction(v float64) bool { return finite(v) && v >= 0 && v <= 1 }

func (p Policy) valid() bool {
	return p.MinAttempts > 0 && fraction(p.MinSuccessRate) &&
		fraction(p.MaxSuccessRegression) && fraction(p.MaxDirectionRegression) &&
		fraction(p.MaxRTTRegression) && finite(p.MinGoodputGain) && p.MinGoodputGain > 0
}

func (m Measurement) valid() bool {
	return m.Attempts > 0 && fraction(m.SuccessRate) &&
		finite(m.DownloadMbps) && m.DownloadMbps > 0 &&
		finite(m.UploadMbps) && m.UploadMbps > 0 &&
		finite(m.P95RTTMillis) && m.P95RTTMillis > 0
}

// Evaluate compares two matched benchmark summaries. The caller must prove
// sample provenance, independence, freshness, version and ISP equivalence.
// Missing evidence is a rejection. No production side effects are possible.
func Evaluate(baseline, candidate Measurement, p Policy) Decision {
	if !p.valid() { return Decision{Reason:"invalid_policy"} }
	if !baseline.valid() || !candidate.valid() { return Decision{Reason:"invalid_measurement"} }
	if baseline.Attempts < p.MinAttempts || candidate.Attempts < p.MinAttempts {
		return Decision{Reason:"insufficient_samples"}
	}
	d := Decision{
		DownloadGain: candidate.DownloadMbps / baseline.DownloadMbps - 1,
		UploadGain: candidate.UploadMbps / baseline.UploadMbps - 1,
	}
	rttGain := candidate.P95RTTMillis / baseline.P95RTTMillis - 1
	if !finite(d.DownloadGain) || !finite(d.UploadGain) || !finite(rttGain) {
		return Decision{Reason:"invalid_ratio"}
	}
	switch {
	case candidate.SuccessRate < p.MinSuccessRate ||
		baseline.SuccessRate-candidate.SuccessRate > p.MaxSuccessRegression+1e-12:
		d.Reason = "reliability_regression"
	case d.DownloadGain < -p.MaxDirectionRegression-1e-12 ||
		d.UploadGain < -p.MaxDirectionRegression-1e-12:
		d.Reason = "direction_regression"
	case rttGain > p.MaxRTTRegression+1e-12:
		d.Reason = "latency_regression"
	case d.DownloadGain/2+d.UploadGain/2 < p.MinGoodputGain-1e-12:
		d.Reason = "insufficient_gain"
	default:
		d.Reason = "review_candidate"
		d.ReviewEligible = true
	}
	return d
}
