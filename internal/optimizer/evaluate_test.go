package optimizer

import (
	"math"
	"testing"
)

func TestEvaluate(t *testing.T) {
	baseline := Measurement{100, .99, 40, 20, 100}
	tests := []struct {
		name string
		candidate Measurement
		reason string
		eligible bool
	}{
		{"balanced improvement", Measurement{100,.99,48,24,100},"review_candidate",true},
		{"no improvement",baseline,"insufficient_gain",false},
		{"download hides upload regression",Measurement{100,.99,80,12,100},"direction_regression",false},
		{"too few attempts",Measurement{10,.99,48,24,100},"insufficient_samples",false},
		{"unreliable",Measurement{100,.90,48,24,100},"reliability_regression",false},
		{"excessive latency",Measurement{100,.99,48,24,150},"latency_regression",false},
		{"missing upload",Measurement{100,.99,48,0,100},"invalid_measurement",false},
		{"NaN",Measurement{100,.99,math.NaN(),24,100},"invalid_measurement",false},
		{"Inf",Measurement{100,.99,48,math.Inf(1),100},"invalid_measurement",false},
		{"gain boundary",Measurement{100,.99,44,22,115},"review_candidate",true},
	}
	for _, tc := range tests {
		t.Run(tc.name,func(t *testing.T){
			got := Evaluate(baseline,tc.candidate,DefaultPolicy())
			if got.Reason != tc.reason || got.ReviewEligible != tc.eligible {
				t.Fatalf("got %+v, want %s eligible=%v",got,tc.reason,tc.eligible)
			}
		})
	}
}

func TestEvaluateRejectsInvalidPolicyAndBaseline(t *testing.T) {
	b := Measurement{100,.99,40,20,100}
	p := DefaultPolicy()
	p.MinAttempts = 0
	if got := Evaluate(b,b,p); got.Reason != "invalid_policy" || got.ReviewEligible {
		t.Fatal(got)
	}
	b.DownloadMbps = 0
	if got := Evaluate(b,b,DefaultPolicy()); got.Reason != "invalid_measurement" || got.ReviewEligible {
		t.Fatal(got)
	}
}
