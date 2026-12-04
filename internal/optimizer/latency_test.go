package optimizer

import (
	"math"
	"testing"
	"time"
)

func TestLearnLatencySeparatesRoutes(t *testing.T) {
	now := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	us := LatencyRoute{NodeID: "us", InboundID: 1, ASN: 44244, Protocol: "vless", Transport: "tcp", Revision: "r1"}
	de := us
	de.NodeID = "de"
	var history []LatencyWindow
	for i := 1; i <= 7; i++ {
		start := now.Add(-time.Duration(i) * latencyWindow)
		history = append(history, LatencyWindow{us, start, 30, 190, true}, LatencyWindow{de, start, 30, 100, true})
	}
	history = append(history, LatencyWindow{us, now.Add(-8 * latencyWindow), 30, 900, false})
	history = append(history, LatencyWindow{us, now, 30, 900, true})
	for _, tc := range []struct {
		route LatencyRoute
		want  float64
	}{{us, 190}, {de, 100}} {
		b, ok := LearnLatency(tc.route, now, history)
		if !ok || b.P95Millis != tc.want || b.Windows != 7 {
			t.Fatalf("baseline: %+v, %v", b, ok)
		}
		d, ok := LatencyDeviation(b, tc.route, tc.want*1.10, now)
		if !ok || math.Abs(d-.1) > 1e-9 {
			t.Fatalf("deviation: %v %v", d, ok)
		}
	}
	b, _ := LearnLatency(us, now, history)
	if _, ok := LatencyDeviation(b, de, 100, now); ok {
		t.Fatal("cross-node baseline accepted")
	}
	changed := us
	changed.Revision = "r2"
	if _, ok := LearnLatency(changed, now, history); ok {
		t.Fatal("old revision accepted")
	}
	changed = us
	changed.ASN = 197207
	if _, ok := LearnLatency(changed, now, history); ok {
		t.Fatal("different ISP accepted")
	}
	if _, ok := LearnLatency(us, now.Add(48*time.Hour), history); ok {
		t.Fatal("stale history accepted")
	}
	if _, ok := LatencyDeviation(b, us, 190, now.Add(48*time.Hour)); ok {
		t.Fatal("stale baseline accepted")
	}
}

func TestLearnLatencyRejectsInsufficientOrDuplicateEvidence(t *testing.T) {
	now := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	r := LatencyRoute{NodeID: "new", InboundID: 1, ASN: 31549, Protocol: "vless", Transport: "tcp", Revision: "r1"}
	w := LatencyWindow{r, now.Add(-latencyWindow), 30, 200, true}
	var history []LatencyWindow
	for i := 0; i < 20; i++ {
		history = append(history, w)
	}
	if _, ok := LearnLatency(r, now, history); ok {
		t.Fatal("duplicate samples accepted")
	}
	history = nil
	for i := 1; i <= 6; i++ {
		history = append(history, LatencyWindow{r, now.Add(-time.Duration(i) * latencyWindow), 30, 200, true})
	}
	history[0].P95Millis = math.NaN()
	if _, ok := LearnLatency(r, now, history); ok {
		t.Fatal("invalid sample accepted")
	}
}
