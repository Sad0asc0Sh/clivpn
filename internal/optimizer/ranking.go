package optimizer

import (
	"fmt"
	"sort"
)

// Component names of the ranking model. Each component is normalized to the
// bounded interval [0,1] where 1 is always the best achievable direction for
// that metric, so weighted components are directly comparable.
const (
	ComponentDownload       = "download"
	ComponentUpload         = "upload"
	ComponentStability      = "stability"
	ComponentLatency        = "latency"
	ComponentRetransmission = "retransmission"
	ComponentJitter         = "jitter"
)

// Ranking is the weighted score of a paired comparison.
//
// Normalization is deterministic and bounded:
//
//	ratio metrics (download, upload, latency, jitter):
//	  higher-is-better: n = clamp(0.5 + 0.5*(candidate/baseline - 1)/scale, 0, 1)
//	  lower-is-better:  n = clamp(0.5 + 0.5*(1 - candidate/baseline)/scale, 0, 1)
//	rate metrics (success rate, retransmission rate):
//	  higher-is-better: n = clamp(0.5 + 0.5*(candidate - baseline)/rate_scale, 0, 1)
//	  lower-is-better:  n = clamp(0.5 + 0.5*(baseline - candidate)/rate_scale, 0, 1)
//
// A ratio metric with a non-positive baseline has no defined normalization and
// is reported as unavailable instead of being replaced by an invented value.
// Weights are never redistributed across available components.
type Ranking struct {
	// Available is false when any required ranking metric is unusable.
	Available bool `json:"available"`
	// Score is the weighted sum in [0,1]. It is meaningful only when Available.
	Score float64 `json:"score"`
	// Components holds the normalized per-metric values in [0,1].
	Components map[string]float64 `json:"components,omitempty"`
	// MissingComponents lists ranking metrics that could not be normalized.
	MissingComponents []string `json:"missing_components,omitempty"`
	// Reason is a machine-readable explanation when Available is false.
	Reason string `json:"reason,omitempty"`
}

func clamp01(v float64) float64 {
	if !finite(v) {
		return 0
	}
	if v < 0 {
		return 0
	}
	if v > 1 {
		return 1
	}
	return v
}

// normalizeRatio normalizes a ratio metric with the documented bounded mapping.
func normalizeRatio(baseline, candidate, scale float64, higherIsBetter bool) (float64, bool) {
	g, ok := relativeGain(baseline, candidate)
	if !ok {
		return 0, false
	}
	if !higherIsBetter {
		g = -g
	}
	return clamp01(0.5 + 0.5*g/scale), true
}

// normalizeRate normalizes a bounded rate metric by absolute difference.
func normalizeRate(baseline, candidate, scale float64, higherIsBetter bool) (float64, bool) {
	if !finite(baseline) || !finite(candidate) {
		return 0, false
	}
	diff := candidate - baseline
	if !higherIsBetter {
		diff = -diff
	}
	return clamp01(0.5 + 0.5*diff/scale), true
}

type rankComponent struct {
	name   string
	weight float64
	value  float64
	ok     bool
}

// Rank computes the weighted ranking of a paired comparison.
//
// Rank never consults the hard gates and can never make an ineligible candidate
// eligible: callers must apply gate outcomes independently.
func Rank(baseline, candidate Measurement, p Policy) Ranking {
	if err := p.Weights.validate(); err != nil {
		return Ranking{Reason: ReasonPolicyInvalid, MissingComponents: []string{err.Error()}}
	}

	components := []rankComponent{
		{name: ComponentDownload, weight: p.Weights.Download},
		{name: ComponentUpload, weight: p.Weights.Upload},
		{name: ComponentStability, weight: p.Weights.Stability},
		{name: ComponentLatency, weight: p.Weights.Latency},
		{name: ComponentRetransmission, weight: p.Weights.Retransmission},
		{name: ComponentJitter, weight: p.Weights.Jitter},
	}

	values := map[string]float64{}
	var missing []string
	note := func(name string, ok bool, v float64) {
		if !ok {
			missing = append(missing, name)
			return
		}
		values[name] = v
	}

	// Higher is better.
	if v, ok := normalizeRatio(baseline.DownloadMbps.Value, candidate.DownloadMbps.Value, p.RankingScale, true); ok &&
		baseline.DownloadMbps.Usable() && candidate.DownloadMbps.Usable() {
		note(ComponentDownload, true, v)
	} else {
		note(ComponentDownload, false, 0)
	}
	if v, ok := normalizeRatio(baseline.UploadMbps.Value, candidate.UploadMbps.Value, p.RankingScale, true); ok &&
		baseline.UploadMbps.Usable() && candidate.UploadMbps.Usable() {
		note(ComponentUpload, true, v)
	} else {
		note(ComponentUpload, false, 0)
	}
	// Bounded rate, higher is better.
	if v, ok := normalizeRate(baseline.SuccessRate.Value, candidate.SuccessRate.Value, p.RateRankingScale, true); ok &&
		baseline.SuccessRate.Usable() && candidate.SuccessRate.Usable() {
		note(ComponentStability, true, v)
	} else {
		note(ComponentStability, false, 0)
	}
	// Lower is better.
	if v, ok := normalizeRatio(baseline.P95Millis.Value, candidate.P95Millis.Value, p.RankingScale, false); ok &&
		baseline.P95Millis.Usable() && candidate.P95Millis.Usable() {
		note(ComponentLatency, true, v)
	} else {
		note(ComponentLatency, false, 0)
	}
	if v, ok := normalizeRate(baseline.RetransmissionRate.Value, candidate.RetransmissionRate.Value, p.RateRankingScale, false); ok &&
		baseline.RetransmissionRate.Usable() && candidate.RetransmissionRate.Usable() {
		note(ComponentRetransmission, true, v)
	} else {
		note(ComponentRetransmission, false, 0)
	}
	if v, ok := normalizeRatio(baseline.JitterMillis.Value, candidate.JitterMillis.Value, p.RankingScale, false); ok &&
		baseline.JitterMillis.Usable() && candidate.JitterMillis.Usable() {
		note(ComponentJitter, true, v)
	} else {
		note(ComponentJitter, false, 0)
	}

	if len(missing) > 0 {
		sort.Strings(missing)
		return Ranking{
			Reason:            ReasonInsufficientRanking,
			MissingComponents: missing,
		}
	}

	score := 0.0
	for _, c := range components {
		score += c.weight * values[c.name]
	}
	if !finite(score) {
		return Ranking{Reason: ReasonInsufficientRanking, MissingComponents: []string{"non_finite_score"}}
	}
	return Ranking{
		Available:  true,
		Score:      clamp01(score),
		Components: values,
	}
}

// Explain renders a deterministic, human-readable ranking breakdown.
func (r Ranking) Explain() string {
	if !r.Available {
		return fmt.Sprintf("ranking unavailable (%s): missing %v", r.Reason, r.MissingComponents)
	}
	names := make([]string, 0, len(r.Components))
	for name := range r.Components {
		names = append(names, name)
	}
	sort.Strings(names)
	out := fmt.Sprintf("weighted score %.4f", r.Score)
	for _, name := range names {
		out += fmt.Sprintf("\n  %-15s %.4f", name, r.Components[name])
	}
	return out
}
