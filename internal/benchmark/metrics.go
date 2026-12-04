package benchmark

import (
	"fmt"
	"math"
	"time"

	"clivpn/internal/optimizer"
	"clivpn/internal/stats"
)

// ComputeGoodputMbps calculates application goodput in megabits per second
// (1 Mbps = 1,000,000 bits/sec) as useful application bytes divided by elapsed
// transfer duration. It never coerces zero duration to zero Mbps.
func ComputeGoodputMbps(measuredBytes int64, duration time.Duration) (float64, error) {
	if measuredBytes < 0 {
		return 0, fmt.Errorf("measured bytes %d cannot be negative", measuredBytes)
	}
	if duration <= 0 {
		return 0, fmt.Errorf("transfer duration %s must be positive", duration)
	}
	bits := float64(measuredBytes) * 8.0
	mbps := bits / (duration.Seconds() * 1e6)
	if math.IsNaN(mbps) || math.IsInf(mbps, 0) {
		return 0, fmt.Errorf("non-finite goodput computed")
	}
	return mbps, nil
}

// ComputeGoodputMetric returns a Metric wrapping ComputeGoodputMbps, returning
// Missing when no transfer was attempted or Invalid when inconsistent.
func ComputeGoodputMetric(attemptedBytes, measuredBytes int64, duration time.Duration, detail string) optimizer.Metric {
	if attemptedBytes == 0 && measuredBytes == 0 && duration == 0 {
		return optimizer.Missing(detail)
	}
	if attemptedBytes < 0 || measuredBytes < 0 {
		return optimizer.Invalid("negative_bytes")
	}
	if measuredBytes > 0 && duration <= 0 {
		return optimizer.Invalid("non_positive_transfer_duration")
	}
	if duration <= 0 {
		return optimizer.Missing(detail)
	}
	mbps, err := ComputeGoodputMbps(measuredBytes, duration)
	if err != nil {
		return optimizer.Invalid(err.Error())
	}
	return optimizer.Measured(mbps)
}

// ComputeReliability derives connection/transfer success rate strictly from
// authoritative sample counts rather than client-claimed percentages.
func ComputeReliability(attempts, successes, failures, timeouts, connectFailures, interrupted, completed int) (optimizer.Metric, error) {
	if attempts < 0 || successes < 0 || failures < 0 || timeouts < 0 || connectFailures < 0 || interrupted < 0 || completed < 0 {
		return optimizer.Invalid("negative_sample_count"), fmt.Errorf("negative sample count")
	}
	if attempts == 0 {
		if successes != 0 || failures != 0 || timeouts != 0 || connectFailures != 0 || interrupted != 0 || completed != 0 {
			return optimizer.Invalid("nonzero_outcome_with_zero_attempts"), fmt.Errorf("non-zero counts with zero attempts")
		}
		return optimizer.Missing("zero_attempts"), nil
	}
	if successes+failures != attempts {
		return optimizer.Invalid("successes_plus_failures_mismatch"), fmt.Errorf("successes (%d) + failures (%d) != attempts (%d)", successes, failures, attempts)
	}
	if timeouts > failures || connectFailures > failures || interrupted > failures {
		return optimizer.Invalid("failure_subcount_exceeds_failures"), fmt.Errorf("failure breakdown exceeds total failures")
	}
	if completed > successes {
		return optimizer.Invalid("completed_exceeds_successes"), fmt.Errorf("completed (%d) exceeds successes (%d)", completed, successes)
	}
	rate := float64(successes) / float64(attempts)
	return optimizer.Measured(rate), nil
}

// LatencyStats summarizes measured timing and explicitly unsupported transport
// loss/retransmission metrics.
type LatencyStats struct {
	ConnectMs          optimizer.Metric
	P50Ms              optimizer.Metric
	P95Ms              optimizer.Metric
	P99Ms              optimizer.Metric
	LoadedRTTMs        optimizer.Metric
	JitterMs           optimizer.Metric
	JitterDefinition   string
	PacketLossRate     optimizer.Metric
	RetransmissionRate optimizer.Metric
}

// ComputeJitterIPDV computes jitter in milliseconds as the mean absolute
// difference between consecutive RTT observations:
//
//	jitter = (1/(N-1)) * sum_{i=1..N-1} |RTT_i - RTT_{i-1}|
//
// P95 minus P50 is explicitly never substituted for measured jitter.
func ComputeJitterIPDV(rttSamplesMs []float64) optimizer.Metric {
	if len(rttSamplesMs) < 2 {
		return optimizer.Missing("insufficient_samples_for_jitter")
	}
	var sum float64
	for i, v := range rttSamplesMs {
		if math.IsNaN(v) || math.IsInf(v, 0) || v < 0 {
			return optimizer.Invalid("invalid_rtt_sample")
		}
		if i > 0 {
			sum += math.Abs(v - rttSamplesMs[i-1])
		}
	}
	j := sum / float64(len(rttSamplesMs)-1)
	if math.IsNaN(j) || math.IsInf(j, 0) {
		return optimizer.Invalid("non_finite_jitter")
	}
	return optimizer.Measured(j)
}

// ComputeJitterRFC3550 computes smoothed RFC 3550 interarrival jitter over
// ordered RTT samples.
func ComputeJitterRFC3550(rttSamplesMs []float64) optimizer.Metric {
	if len(rttSamplesMs) < 2 {
		return optimizer.Missing("insufficient_samples_for_jitter")
	}
	var j float64
	for i, v := range rttSamplesMs {
		if math.IsNaN(v) || math.IsInf(v, 0) || v < 0 {
			return optimizer.Invalid("invalid_rtt_sample")
		}
		if i > 0 {
			d := math.Abs(v - rttSamplesMs[i-1])
			j += (d - j) / 16.0
		}
	}
	return optimizer.Measured(j)
}

func validateSamples(samples []float64) bool {
	for _, s := range samples {
		if math.IsNaN(s) || math.IsInf(s, 0) || s < 0 {
			return false
		}
	}
	return true
}

// ComputeLatencyStats computes latency percentiles, connect time, loaded RTT,
// and IPDV jitter from raw measured millisecond samples.
func ComputeLatencyStats(connectSamplesMs, rttSamplesMs, loadedRTTSamplesMs []float64) LatencyStats {
	out := LatencyStats{
		JitterDefinition:   JitterDefIPDV,
		PacketLossRate:     optimizer.Unsupported("application_http_probe_cannot_measure_packet_loss"),
		RetransmissionRate: optimizer.Unsupported("tcp_retransmission_unavailable_from_userspace_http"),
	}

	if len(connectSamplesMs) == 0 {
		out.ConnectMs = optimizer.Missing("connect_time_not_measured")
	} else if !validateSamples(connectSamplesMs) {
		out.ConnectMs = optimizer.Invalid("invalid_connect_sample")
	} else {
		out.ConnectMs = optimizer.Measured(stats.Percentile(connectSamplesMs, 50))
	}

	if len(rttSamplesMs) == 0 {
		out.P50Ms = optimizer.Missing("no_rtt_samples")
		out.P95Ms = optimizer.Missing("no_rtt_samples")
		out.P99Ms = optimizer.Missing("no_rtt_samples")
		out.JitterMs = optimizer.Missing("insufficient_samples_for_jitter")
	} else if !validateSamples(rttSamplesMs) {
		out.P50Ms = optimizer.Invalid("invalid_rtt_sample")
		out.P95Ms = optimizer.Invalid("invalid_rtt_sample")
		out.P99Ms = optimizer.Invalid("invalid_rtt_sample")
		out.JitterMs = optimizer.Invalid("invalid_rtt_sample")
	} else {
		out.P50Ms = optimizer.Measured(stats.Percentile(rttSamplesMs, 50))
		out.P95Ms = optimizer.Measured(stats.Percentile(rttSamplesMs, 95))
		if len(rttSamplesMs) >= 20 {
			out.P99Ms = optimizer.Measured(stats.Percentile(rttSamplesMs, 99))
		} else {
			out.P99Ms = optimizer.Missing("insufficient_samples_for_p99")
		}
		out.JitterMs = ComputeJitterIPDV(rttSamplesMs)
	}

	if len(loadedRTTSamplesMs) == 0 {
		out.LoadedRTTMs = optimizer.Missing("loaded_rtt_not_measured")
	} else if !validateSamples(loadedRTTSamplesMs) {
		out.LoadedRTTMs = optimizer.Invalid("invalid_loaded_rtt_sample")
	} else {
		out.LoadedRTTMs = optimizer.Measured(stats.Percentile(loadedRTTSamplesMs, 95))
	}
	return out
}
