package benchmark

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"fmt"
	"math"
	"strings"
	"time"

	"clivpn/internal/optimizer"
	"clivpn/internal/stats"
)

// ApproxProbeBytesPerRTT estimates minimum request+response application/framing
// footprint for each lightweight RTT probe when accounting total traffic budgets.
const ApproxProbeBytesPerRTT int64 = 512

// SafeAddInt64 adds two non-negative int64 values and returns (sum, false) on
// overflow or negative input.
func SafeAddInt64(a, b int64) (int64, bool) {
	if a < 0 || b < 0 {
		return 0, false
	}
	if a > math.MaxInt64-b {
		return math.MaxInt64, false
	}
	return a + b, true
}

// SafeMulInt64 multiplies two non-negative int64 values safely, returning false
// on negative inputs or int64 overflow.
func SafeMulInt64(a, b int64) (int64, bool) {
	if a < 0 || b < 0 {
		return 0, false
	}
	if a == 0 || b == 0 {
		return 0, true
	}
	if a > math.MaxInt64/b {
		return math.MaxInt64, false
	}
	return a * b, true
}

// SafeMBToBytes converts MiB to bytes without int64 overflow.
func SafeMBToBytes(mb int) (int64, bool) {
	if mb < 0 {
		return 0, false
	}
	return SafeMulInt64(int64(mb), 1<<20)
}

// SafeDurationMs converts positive milliseconds to time.Duration clamped safely
// so large inputs cannot wrap int64 negative.
func SafeDurationMs(ms int64, maxCap time.Duration) time.Duration {
	if ms <= 0 {
		return 0
	}
	maxMs := int64(math.MaxInt64 / int64(time.Millisecond))
	if maxCap > 0 {
		capMs := int64(maxCap / time.Millisecond)
		if capMs < maxMs {
			maxMs = capMs
		}
	}
	if ms >= maxMs {
		if maxCap > 0 {
			return maxCap
		}
		return time.Duration(maxMs) * time.Millisecond
	}
	return time.Duration(ms) * time.Millisecond
}

// EstimateWireBytes derives a conservative wire-byte estimate from application
// bytes (~6% TLS/HTTP/TCP header overhead plus ~64 bytes framing per attempt)
// strictly distinguishing wire estimates from application goodput bytes.
func EstimateWireBytes(appBytes int64, attempts int) (int64, bool) {
	if appBytes < 0 || attempts < 0 {
		return 0, false
	}
	overheadPct := (appBytes / 100) * 6
	if appBytes%100 > 0 && appBytes > 0 {
		overheadPct++
	}
	perAttempt, ok := SafeMulInt64(int64(attempts), 64)
	if !ok {
		return math.MaxInt64, false
	}
	sum1, ok := SafeAddInt64(appBytes, overheadPct)
	if !ok {
		return math.MaxInt64, false
	}
	return SafeAddInt64(sum1, perAttempt)
}

// TotalAccountedAppBytes sums DL, UL, warm-up, probe, and interrupted bytes
// using overflow-safe int64 arithmetic.
func TotalAccountedAppBytes(sub ResultSubmission) (int64, bool) {
	parts := []int64{
		sub.DLTransferredBytes,
		sub.ULTransferredBytes,
		sub.WarmupBytes,
		sub.ProbeBytes,
		sub.InterruptedBytes,
	}
	var total int64
	for _, p := range parts {
		if p < 0 {
			return 0, false
		}
		var ok bool
		total, ok = SafeAddInt64(total, p)
		if !ok {
			return math.MaxInt64, false
		}
	}
	return total, true
}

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

// ComputeCorroborationProof produces an HMAC-SHA256 hex token binding a
// server-issued job lease and controlled endpoint instance identity.
func ComputeCorroborationProof(jobID, leaseToken, instanceID, secret string) string {
	jobID = strings.TrimSpace(jobID)
	leaseToken = strings.TrimSpace(leaseToken)
	instanceID = strings.TrimSpace(instanceID)
	secret = strings.TrimSpace(secret)
	if jobID == "" || leaseToken == "" || instanceID == "" || secret == "" {
		return ""
	}
	mac := hmac.New(sha256.New, []byte(secret))
	_, _ = mac.Write([]byte(jobID + "\n" + leaseToken + "\n" + instanceID))
	return hex.EncodeToString(mac.Sum(nil))
}

// VerifyCorroborationProof validates an endpoint-issued corroboration token
// in constant time against server-held secret, job lease, and instance ID.
func VerifyCorroborationProof(jobID, leaseToken, instanceID, secret, proof string) bool {
	expected := ComputeCorroborationProof(jobID, leaseToken, instanceID, secret)
	if expected == "" {
		return false
	}
	presented := strings.TrimSpace(proof)
	return subtle.ConstantTimeCompare([]byte(expected), []byte(presented)) == 1
}

// ComputeInboundTraversalProof produces an HMAC-SHA256 hex token binding a
// benchmark job, inbound target, endpoint instance, and observed node egress
// identity so endpoint Bearer authentication cannot masquerade as inbound traversal.
func ComputeInboundTraversalProof(jobID, leaseToken, nodeID string, inboundID int, instanceID, egressHash, secret string) string {
	jobID = strings.TrimSpace(jobID)
	leaseToken = strings.TrimSpace(leaseToken)
	nodeID = strings.TrimSpace(nodeID)
	instanceID = strings.TrimSpace(instanceID)
	egressHash = strings.TrimSpace(egressHash)
	secret = strings.TrimSpace(secret)
	if jobID == "" || leaseToken == "" || nodeID == "" || inboundID <= 0 || instanceID == "" || secret == "" {
		return ""
	}
	mac := hmac.New(sha256.New, []byte(secret))
	_, _ = mac.Write([]byte(fmt.Sprintf("traversal|%s|%s|%s|%d|%s|%s",
		jobID, leaseToken, nodeID, inboundID, instanceID, egressHash)))
	return hex.EncodeToString(mac.Sum(nil))
}

// VerifyInboundTraversalProof validates an inbound traversal proof token in constant time.
func VerifyInboundTraversalProof(jobID, leaseToken, nodeID string, inboundID int, instanceID, egressHash, secret, proof string) bool {
	expected := ComputeInboundTraversalProof(jobID, leaseToken, nodeID, inboundID, instanceID, egressHash, secret)
	if expected == "" {
		return false
	}
	presented := strings.TrimSpace(proof)
	return subtle.ConstantTimeCompare([]byte(expected), []byte(presented)) == 1
}
