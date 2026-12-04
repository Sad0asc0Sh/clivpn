package benchmark

import (
	"math"
	"testing"
	"time"

	"clivpn/internal/optimizer"
)

func TestComputeGoodputMbpsAndMetric(t *testing.T) {
	// 12,500,000 bytes in 2s = 50 Mbps.
	mbps, err := ComputeGoodputMbps(12_500_000, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if math.Abs(mbps-50.0) > 1e-9 {
		t.Fatalf("goodput = %v Mbps, want 50", mbps)
	}
	if _, err := ComputeGoodputMbps(-1, time.Second); err == nil {
		t.Fatal("negative bytes must fail")
	}
	if _, err := ComputeGoodputMbps(1000, 0); err == nil {
		t.Fatal("zero duration must fail")
	}

	if m := ComputeGoodputMetric(0, 0, 0, "not_run"); m.State != optimizer.MetricMissing {
		t.Fatalf("unmeasured state = %q, want missing", m.State)
	}
	if m := ComputeGoodputMetric(1000, 0, time.Second, "not_run"); !m.Usable() || m.Value != 0 {
		t.Fatalf("zero bytes over positive duration should be measured 0, got %+v", m)
	}
	if m := ComputeGoodputMetric(1000, 500, 0, "bad"); m.State != optimizer.MetricInvalid {
		t.Fatalf("bytes with zero duration = %+v, want invalid", m)
	}
}

func TestComputeReliabilityValidation(t *testing.T) {
	m, err := ComputeReliability(40, 39, 1, 1, 0, 0, 39)
	if err != nil || !m.Usable() || math.Abs(m.Value-0.975) > 1e-9 {
		t.Fatalf("ComputeReliability = %+v err=%v", m, err)
	}
	if m, err := ComputeReliability(0, 0, 0, 0, 0, 0, 0); err != nil || m.State != optimizer.MetricMissing {
		t.Fatalf("zero attempts = %+v err=%v", m, err)
	}
	for _, tc := range []struct {
		name                             string
		att, suc, fail, to, cf, intp, cp int
	}{
		{"sum_mismatch", 10, 8, 1, 0, 0, 0, 8},
		{"negative", -1, 0, 0, 0, 0, 0, 0},
		{"timeouts_exceed_failures", 10, 9, 1, 2, 0, 0, 9},
		{"completed_exceed_successes", 10, 8, 2, 0, 0, 0, 9},
	} {
		if _, err := ComputeReliability(tc.att, tc.suc, tc.fail, tc.to, tc.cf, tc.intp, tc.cp); err == nil {
			t.Fatalf("%s must fail", tc.name)
		}
	}
}

func TestComputeLatencyStatsAndIPDVJitter(t *testing.T) {
	// Alternating 40, 60, 40, 60 -> consecutive diffs are all 20ms (IPDV=20ms),
	// whereas P95-P50 is ~10ms. Must never substitute P95-P50.
	rtts := []float64{40, 60, 40, 60, 40, 60, 40, 60, 40, 60}
	st := ComputeLatencyStats([]float64{12, 14}, rtts, []float64{55, 70, 80})

	if !st.ConnectMs.Usable() || st.ConnectMs.Value != 13 {
		t.Fatalf("connect_ms = %+v", st.ConnectMs)
	}
	if !st.P50Ms.Usable() || st.P50Ms.Value != 50 {
		t.Fatalf("p50 = %+v, want 50", st.P50Ms)
	}
	if !st.P95Ms.Usable() || st.P95Ms.Value != 60 {
		t.Fatalf("p95 = %+v, want 60", st.P95Ms)
	}
	if st.P99Ms.State != optimizer.MetricMissing {
		t.Fatalf("p99 with 10 samples must be missing, got %+v", st.P99Ms)
	}
	if !st.JitterMs.Usable() || math.Abs(st.JitterMs.Value-20.0) > 1e-9 {
		t.Fatalf("IPDV jitter = %+v, want 20", st.JitterMs)
	}
	if st.JitterDefinition != JitterDefIPDV {
		t.Fatalf("jitter def = %q", st.JitterDefinition)
	}
	if st.PacketLossRate.State != optimizer.MetricUnsupported {
		t.Fatalf("packet loss must be unsupported, got %+v", st.PacketLossRate)
	}
	if st.RetransmissionRate.State != optimizer.MetricUnsupported {
		t.Fatalf("retransmission must be unsupported, got %+v", st.RetransmissionRate)
	}

	// With >= 20 samples, P99 becomes measured.
	twenty := append(append([]float64(nil), rtts...), rtts...)
	st20 := ComputeLatencyStats(nil, twenty, nil)
	if !st20.P99Ms.Usable() {
		t.Fatalf("p99 with 20 samples must be measured, got %+v", st20.P99Ms)
	}
}
