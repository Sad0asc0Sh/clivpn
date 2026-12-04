package optimizer

import (
	"sort"
	"strings"
	"time"
)

// LatencyRoute identifies one measurement path. Country is intentionally not
// a scoring input: measured RTT is authoritative, not geographic estimates.
// Revision must change if endpoint, core, or configuration identity changes.
type LatencyRoute struct {
	NodeID, Province, AccessType, Protocol, Transport, Revision string
	InboundID                                                   int
	ASN                                                         uint
}

func (r LatencyRoute) valid() bool {
	return strings.TrimSpace(r.NodeID) != "" && r.InboundID > 0 &&
		r.ASN != 0 && strings.TrimSpace(r.Protocol) != "" &&
		strings.TrimSpace(r.Transport) != "" && strings.TrimSpace(r.Revision) != ""
}

// LatencyWindow is an authenticated, completed five-minute observation.
// KnownHealthy must be established independently, not from RTT alone.
type LatencyWindow struct {
	Route        LatencyRoute
	Start        time.Time
	Attempts     int
	P95Millis    float64
	KnownHealthy bool
}

type LatencyBaseline struct {
	Route     LatencyRoute
	P95Millis float64
	Windows   int
	AsOf      time.Time
}

const latencyWindow = 5 * time.Minute
const latencyHistory = 14 * 24 * time.Hour
const latencyFreshness = 24 * time.Hour
const minLatencyWindows = 6
const minLatencyAttempts = 10

// LearnLatency computes the median P95 of distinct, previously certified
// healthy windows for exactly one route and revision. It rejects ambiguous
// duplicate windows and does not admit current or future observations.
// The caller must establish observation provenance and independent health.
func LearnLatency(route LatencyRoute, now time.Time, history []LatencyWindow) (LatencyBaseline, bool) {
	if !route.valid() || now.IsZero() {
		return LatencyBaseline{}, false
	}
	values := map[int64]float64{}
	seen := map[int64]bool{}
	conflict := map[int64]bool{}
	var latest time.Time
	for _, w := range history {
		if w.Route != route || w.Start.IsZero() || !w.Start.Equal(w.Start.Truncate(latencyWindow)) ||
			w.Start.Before(now.Add(-latencyHistory)) || w.Start.Add(latencyWindow).After(now) {
			continue
		}
		key := w.Start.Unix()
		if seen[key] {
			conflict[key] = true
			continue
		}
		seen[key] = true
		if !w.KnownHealthy || w.Attempts < minLatencyAttempts ||
			!finite(w.P95Millis) || w.P95Millis <= 0 {
			continue
		}
		values[key] = w.P95Millis
	}
	samples := make([]float64, 0, len(values))
	for key, value := range values {
		if conflict[key] {
			continue
		}
		samples = append(samples, value)
		end := time.Unix(key, 0).Add(latencyWindow)
		if end.After(latest) {
			latest = end
		}
	}
	if len(samples) < minLatencyWindows || now.Sub(latest) > latencyFreshness {
		return LatencyBaseline{}, false
	}
	sort.Float64s(samples)
	mid := len(samples) / 2
	median := samples[mid]
	if len(samples)%2 == 0 {
		median = samples[mid-1]/2 + samples[mid]/2
	}
	return LatencyBaseline{route, median, len(samples), now}, true
}

// LatencyDeviation returns relative change from the route's learned baseline.
// Unknown or mismatched evidence is not treated as either healthy or degraded.
func LatencyDeviation(b LatencyBaseline, route LatencyRoute, currentP95 float64, now time.Time) (float64, bool) {
	if !route.valid() || b.Route != route || b.Windows < minLatencyWindows ||
		b.AsOf.IsZero() || now.Before(b.AsOf) || now.Sub(b.AsOf) > latencyFreshness ||
		!finite(b.P95Millis) || b.P95Millis <= 0 || !finite(currentP95) || currentP95 <= 0 {
		return 0, false
	}
	deviation := currentP95/b.P95Millis - 1
	return deviation, finite(deviation)
}
