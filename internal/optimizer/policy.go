package optimizer

import (
	"fmt"
	"math"
	"time"
)

// PolicyVersion identifies the evaluation contract implemented here. It is
// recorded in every Result so a stored decision can be traced to the exact
// gate and ranking semantics that produced it.
const PolicyVersion = "aio-eval/v1"

// Weights is the separately configurable ranking model. Weights must be
// non-negative and must sum to one; the evaluation engine refuses to score
// with an inconsistent weight set rather than silently renormalizing.
type Weights struct {
	Download       float64 `json:"download"`
	Upload         float64 `json:"upload"`
	Stability      float64 `json:"stability"`
	Latency        float64 `json:"latency"`
	Retransmission float64 `json:"retransmission"`
	Jitter         float64 `json:"jitter"`
}

// DefaultWeights implements the Milestone 1 ranking model.
func DefaultWeights() Weights {
	return Weights{
		Download:       0.35,
		Upload:         0.35,
		Stability:      0.15,
		Latency:        0.05,
		Retransmission: 0.05,
		Jitter:         0.05,
	}
}

// weightSumTolerance absorbs binary floating-point representation error.
const weightSumTolerance = 1e-9

// Sum returns the total configured weight.
func (w Weights) Sum() float64 {
	return w.Download + w.Upload + w.Stability + w.Latency + w.Retransmission + w.Jitter
}

// validate rejects negative weights and any set that does not sum to one.
func (w Weights) validate() error {
	fields := []struct {
		name  string
		value float64
	}{
		{"download", w.Download},
		{"upload", w.Upload},
		{"stability", w.Stability},
		{"latency", w.Latency},
		{"retransmission", w.Retransmission},
		{"jitter", w.Jitter},
	}
	for _, f := range fields {
		if !finite(f.value) {
			return fmt.Errorf("weight %s is not finite", f.name)
		}
		if f.value < 0 {
			return fmt.Errorf("weight %s is negative", f.name)
		}
	}
	if math.Abs(w.Sum()-1) > weightSumTolerance {
		return fmt.Errorf("weights sum to %g, want 1", w.Sum())
	}
	return nil
}

// Policy is the conservative, configurable evaluation contract. Every field is
// a review threshold only: no policy value can authorize production deployment.
type Policy struct {
	// MinSamples is the minimum attempt count required for BOTH measurements.
	MinSamples int `json:"min_samples"`
	// MinSuccessRate is the absolute candidate connection success floor.
	MinSuccessRate float64 `json:"min_success_rate"`
	// MaxSuccessRegression is the tolerated drop from baseline success rate,
	// expressed as a fraction (0.01 == one percentage point).
	MaxSuccessRegression float64 `json:"max_success_regression"`
	// MinMeanGoodputGain is the required mean relative goodput improvement.
	MinMeanGoodputGain float64 `json:"min_mean_goodput_gain"`
	// MaxDirectionRegression is the tolerated relative regression in either
	// download or upload considered separately.
	MaxDirectionRegression float64 `json:"max_direction_regression"`
	// MaxP95RTTRegression is the tolerated relative increase in P95 latency.
	MaxP95RTTRegression float64 `json:"max_p95_rtt_regression"`
	// MaxMeasurementAge rejects observations older than this at evaluation time.
	MaxMeasurementAge time.Duration `json:"max_measurement_age"`
	// MaxPairingSkew rejects baseline/candidate pairs whose observation
	// timestamps are further apart than this.
	MaxPairingSkew time.Duration `json:"max_pairing_skew"`
	// RankingScale maps a relative metric change onto the [0,1] component scale.
	// A change of +RankingScale (or -RankingScale for lower-is-better metrics)
	// saturates the component at 1 (or 0); no change scores exactly 0.5.
	RankingScale float64 `json:"ranking_scale"`
	// RateRankingScale is the equivalent scale for bounded rate metrics
	// (success rate, retransmission rate) which are compared by difference.
	RateRankingScale float64 `json:"rate_ranking_scale"`
	// Weights is the ranking model. It never overrides the hard gates.
	Weights Weights `json:"weights"`
}

// DefaultPolicy is the Milestone 1 conservative default.
func DefaultPolicy() Policy {
	return Policy{
		MinSamples:             30,
		MinSuccessRate:         0.98,
		MaxSuccessRegression:   0.01,
		MinMeanGoodputGain:     0.10,
		MaxDirectionRegression: 0.05,
		MaxP95RTTRegression:    0.15,
		MaxMeasurementAge:      24 * time.Hour,
		MaxPairingSkew:         6 * time.Hour,
		RankingScale:           0.50,
		RateRankingScale:       0.10,
		Weights:                DefaultWeights(),
	}
}

// Valid reports whether the policy is internally consistent.
func (p Policy) Valid() error {
	if p.MinSamples <= 0 {
		return fmt.Errorf("min_samples must be positive")
	}
	if !fraction(p.MinSuccessRate) {
		return fmt.Errorf("min_success_rate must be a fraction in [0,1]")
	}
	if !fraction(p.MaxSuccessRegression) {
		return fmt.Errorf("max_success_regression must be a fraction in [0,1]")
	}
	if !fraction(p.MaxDirectionRegression) {
		return fmt.Errorf("max_direction_regression must be a fraction in [0,1]")
	}
	if !fraction(p.MaxP95RTTRegression) {
		return fmt.Errorf("max_p95_rtt_regression must be a fraction in [0,1]")
	}
	if !finite(p.MinMeanGoodputGain) || p.MinMeanGoodputGain <= 0 {
		return fmt.Errorf("min_mean_goodput_gain must be finite and positive")
	}
	if p.MaxMeasurementAge <= 0 {
		return fmt.Errorf("max_measurement_age must be positive")
	}
	if p.MaxPairingSkew <= 0 {
		return fmt.Errorf("max_pairing_skew must be positive")
	}
	if !positiveFinite(p.RankingScale) {
		return fmt.Errorf("ranking_scale must be finite and positive")
	}
	if !positiveFinite(p.RateRankingScale) {
		return fmt.Errorf("rate_ranking_scale must be finite and positive")
	}
	return p.Weights.validate()
}
