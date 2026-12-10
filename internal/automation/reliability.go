package automation

import (
	"fmt"
	"math"
	"sort"
	"strings"
	"time"

	"clivpn/internal/storage"
)

// Continuous reliability signal kinds. Each kind is one independently
// measurable symptom, never a root cause.
const (
	RelKindLatencyRegression  = "latency_regression"
	RelKindJitter             = "jitter"
	RelKindPacketLoss         = "packet_loss"
	RelKindSuccessDecline     = "connection_success_decline"
	RelKindEarlyDisconnect    = "early_disconnects"
	RelKindResourceSaturation = "resource_saturation"
	RelKindAvailability       = "service_availability"
	RelKindDNSFailure         = "dns_failure"
	RelKindTLSFailure         = "tls_failure"
	RelKindTelemetryMissing   = "telemetry_missing"
	RelKindTelemetryStale     = "telemetry_stale"
)

// Fault domains separate what the evidence can actually distinguish. Passive
// correlation alone never produces a definitive external cause.
const (
	RelDomainNetworkPath       = "network_path"
	RelDomainLocalHost         = "local_host_pressure"
	RelDomainSoftware          = "software_failure"
	RelDomainMeasurement       = "measurement_artifact"
	RelDomainUnknown           = "unknown"
	RelCausalityNotEstablished = "not_established: correlation only, no causal inference"
)

// Reliability signal states. "unknown" is a first-class state: absent
// telemetry never advances either a failure or a recovery streak.
const (
	RelSignalOK      = "ok"
	RelSignalAnomaly = "anomaly"
	RelSignalUnknown = "unknown"
)

const (
	reliabilityPersistenceThreshold = 2 // consecutive anomalous evaluations to fire
	reliabilityHealthyThreshold     = 3 // consecutive healthy evaluations to clear
	reliabilityBaselineMinSamples   = 3
)

// ReliabilitySignal is one bounded symptom measurement with its comparable
// historical baseline and explicit freshness.
type ReliabilitySignal struct {
	Key             string    `json:"key"`
	Kind            string    `json:"kind"`
	Domain          string    `json:"domain"`
	State           string    `json:"state"`
	Value           float64   `json:"value"`
	Baseline        float64   `json:"baseline"`
	BaselineSamples int       `json:"baseline_samples"`
	Threshold       float64   `json:"threshold"`
	Unit            string    `json:"unit,omitempty"`
	Fresh           bool      `json:"fresh"`
	Reason          string    `json:"reason,omitempty"`
	EvidenceRefs    []string  `json:"evidence_refs,omitempty"`
	ObservedAt      time.Time `json:"observed_at,omitempty"`
}

// ReliabilityIncidentCandidate is a persistent, deduplicated symptom cluster.
// It carries a domain hypothesis and never a claimed external root cause.
type ReliabilityIncidentCandidate struct {
	Category     string   `json:"category"`
	Domain       string   `json:"domain"`
	Severity     string   `json:"severity"`
	SignalKeys   []string `json:"signal_keys"`
	Summary      string   `json:"summary"`
	EvidenceRefs []string `json:"evidence_refs,omitempty"`
	DedupKey     string   `json:"dedup_key"`
	Persistent   bool     `json:"persistent"`
	IncidentID   string   `json:"incident_id,omitempty"`
}

// ReliabilityAssessment is the bounded output of one continuous evaluation.
type ReliabilityAssessment struct {
	ServiceID       string                         `json:"service_id"`
	GeneratedAt     time.Time                      `json:"generated_at"`
	Signals         []ReliabilitySignal            `json:"signals,omitempty"`
	Candidates      []ReliabilityIncidentCandidate `json:"candidates,omitempty"`
	Domains         map[string][]string            `json:"domains,omitempty"`
	MissingEvidence []string                       `json:"missing_evidence,omitempty"`
	Blockers        []string                       `json:"blockers,omitempty"`
	Causality       string                         `json:"causality"`
}

// ReliabilityInput is everything one evaluation may use. All fields are
// evidence; none of them authorize a mutation.
type ReliabilityInput struct {
	ServiceID    string
	NodeID       string
	InboundID    int
	Now          time.Time
	Observations []Observation
	ProbeSamples []storage.ServiceProbeSample
	Windows      []storage.PassiveRouteWindow
	Host         HostPressureEvidence
	Prior        map[string]storage.ReliabilityDetectorState
}

// HostPressureEvidence carries measured host capacity. Measured=false means
// the values are absent, not zero.
type HostPressureEvidence struct {
	Measured      bool
	CPUPercent    float64
	MemoryPercent float64
	FDUsageRatio  float64
	Overloaded    bool
	Reasons       []string
}

func (in ReliabilityInput) scope() string {
	if in.InboundID > 0 {
		return fmt.Sprintf("%s#%d", firstNonEmpty(in.NodeID, "unknown"), in.InboundID)
	}
	return firstNonEmpty(in.NodeID, in.ServiceID, "unknown")
}

func signalKey(kind, scope string) string {
	return kind + "|" + scope
}

// EvaluateReliability computes signals, advances persisted hysteresis residues,
// and emits deduplicated incident candidates only for persistent findings.
func EvaluateReliability(in ReliabilityInput) (ReliabilityAssessment, []storage.ReliabilityDetectorState) {
	now := in.Now.UTC()
	if now.IsZero() {
		now = time.Now().UTC()
	}
	if in.Prior == nil {
		in.Prior = map[string]storage.ReliabilityDetectorState{}
	}
	ass := ReliabilityAssessment{
		ServiceID:   in.ServiceID,
		GeneratedAt: now,
		Domains:     map[string][]string{},
		Causality:   RelCausalityNotEstablished,
	}
	signals := collectReliabilitySignals(in)

	var states []storage.ReliabilityDetectorState
	firingByCategory := map[string][]ReliabilitySignal{}
	for _, sig := range signals {
		prior := in.Prior[sig.Key]
		next := advanceReliabilityDetector(prior, sig, now)
		states = append(states, next)
		ass.Signals = append(ass.Signals, sig)
		if next.State == storage.ReliabilityStateFiring {
			cat := reliabilityCategoryFor(sig.Kind)
			firingByCategory[cat] = append(firingByCategory[cat], sig)
			if sig.Domain != "" {
				ass.Domains[sig.Domain] = append(ass.Domains[sig.Domain], sig.Key)
			}
		}
	}

	seenMissing := map[string]bool{}
	for _, sig := range signals {
		if sig.State == RelSignalUnknown && !seenMissing[sig.Kind] {
			seenMissing[sig.Kind] = true
			ass.MissingEvidence = append(ass.MissingEvidence, sig.Kind+": "+firstNonEmpty(sig.Reason, "no fresh comparable evidence"))
		}
	}
	sort.Strings(ass.MissingEvidence)

	cats := make([]string, 0, len(firingByCategory))
	for cat := range firingByCategory {
		cats = append(cats, cat)
	}
	sort.Strings(cats)
	for _, cat := range cats {
		group := firingByCategory[cat]
		cand := ReliabilityIncidentCandidate{
			Category:   cat,
			Domain:     classifyFaultDomain(group, in.Host),
			Severity:   reliabilitySeverityFor(cat),
			DedupKey:   in.ServiceID + "|" + cat + "|" + in.scope(),
			Persistent: true,
		}
		var parts []string
		for _, sig := range group {
			cand.SignalKeys = append(cand.SignalKeys, sig.Key)
			cand.EvidenceRefs = append(cand.EvidenceRefs, sig.EvidenceRefs...)
			parts = append(parts, fmt.Sprintf("%s=%s (baseline %.3f, %d windows)", sig.Kind, sig.State, sig.Baseline, sig.BaselineSamples))
		}
		sort.Strings(cand.SignalKeys)
		cand.Summary = strings.Join(parts, "; ")
		ass.Candidates = append(ass.Candidates, cand)
	}
	if !in.Host.Measured {
		ass.Blockers = append(ass.Blockers, "host_capacity_telemetry_missing: local host pressure cannot be ruled out or confirmed")
	}
	return ass, states
}

func advanceReliabilityDetector(prior storage.ReliabilityDetectorState, sig ReliabilitySignal, now time.Time) storage.ReliabilityDetectorState {
	d := prior
	d.SignalKey = sig.Key
	d.Kind = sig.Kind
	d.Domain = sig.Domain
	d.LastValue = sig.Value
	if !sig.ObservedAt.IsZero() {
		d.LastObservedAt = sig.ObservedAt
	}
	d.Baseline = sig.Baseline
	d.BaselineSamples = sig.BaselineSamples
	d.UpdatedAt = now
	if d.State == "" {
		d.State = storage.ReliabilityStateHealthy
	}
	switch sig.State {
	case RelSignalAnomaly:
		d.ConsecutiveBad++
		d.ConsecutiveGood = 0
		if d.FirstBadAt.IsZero() {
			d.FirstBadAt = firstNonZeroTime(sig.ObservedAt, now)
		}
		d.LastBadAt = firstNonZeroTime(sig.ObservedAt, now)
		if d.ConsecutiveBad >= reliabilityPersistenceThreshold {
			d.State = storage.ReliabilityStateFiring
		} else if d.State == storage.ReliabilityStateHealthy {
			d.State = storage.ReliabilityStatePending
		}
	case RelSignalOK:
		d.ConsecutiveGood++
		d.ConsecutiveBad = 0
		switch d.State {
		case storage.ReliabilityStateFiring:
			d.State = storage.ReliabilityStateRecovering
		case storage.ReliabilityStateRecovering, storage.ReliabilityStatePending:
			if d.ConsecutiveGood >= reliabilityHealthyThreshold {
				d.State = storage.ReliabilityStateHealthy
				d.FirstBadAt = time.Time{}
				d.LastBadAt = time.Time{}
				d.IncidentID = ""
			}
		}
	case RelSignalUnknown:
		// Neither failure nor recovery is inferred from absent evidence.
	}
	return d
}

func firstNonZeroTime(vals ...time.Time) time.Time {
	for _, v := range vals {
		if !v.IsZero() {
			return v
		}
	}
	return time.Time{}
}

func collectReliabilitySignals(in ReliabilityInput) []ReliabilitySignal {
	scope := in.scope()
	var out []ReliabilitySignal
	add := func(kind, domain, state string, value, baseline float64, baselineSamples int, threshold float64, unit, reason string, observedAt time.Time) {
		out = append(out, ReliabilitySignal{
			Key: signalKey(kind, scope), Kind: kind, Domain: domain, State: state,
			Value: value, Baseline: baseline, BaselineSamples: baselineSamples,
			Threshold: threshold, Unit: unit, Fresh: state != RelSignalUnknown,
			Reason: reason, ObservedAt: observedAt,
			EvidenceRefs: []string{fmt.Sprintf("reliability://%s/%s", scope, kind)},
		})
	}

	samples := append([]storage.ServiceProbeSample(nil), in.ProbeSamples...)
	sort.SliceStable(samples, func(i, j int) bool { return samples[i].ObservedAt.Before(samples[j].ObservedAt) })
	now := in.Now.UTC()
	if now.IsZero() {
		now = time.Now().UTC()
	}
	if len(samples) == 0 {
		add(RelKindTelemetryMissing, RelDomainMeasurement, RelSignalUnknown, 0, 0, 0, 0, "", "no persisted service probe samples for this endpoint", time.Time{})
	} else {
		latest := samples[len(samples)-1]
		age := now.Sub(latest.ObservedAt)
		if age > 15*time.Minute {
			add(RelKindTelemetryStale, RelDomainMeasurement, RelSignalAnomaly, age.Minutes(), 15, 1, 15, "minutes", "latest probe sample is older than 15 minutes", latest.ObservedAt)
		} else {
			add(RelKindTelemetryStale, RelDomainMeasurement, RelSignalOK, age.Minutes(), 15, 1, 15, "minutes", "", latest.ObservedAt)
		}
		var latencies []float64
		for _, s := range samples {
			if s.TCPConnectOK && s.TCPConnectMeasured && s.TCPConnectMs > 0 {
				latencies = append(latencies, s.TCPConnectMs)
			}
		}
		if len(latencies) >= reliabilityBaselineMinSamples+1 {
			cur := latencies[len(latencies)-1]
			base := medianFloat(latencies[:len(latencies)-1])
			thr := math.Max(base*1.5, base+100)
			state, reason := RelSignalOK, ""
			if cur > thr {
				state, reason = RelSignalAnomaly, fmt.Sprintf("TCP connect %.0fms exceeds %.0fms (baseline %.0fms, %d samples)", cur, thr, base, len(latencies)-1)
			}
			add(RelKindLatencyRegression, RelDomainNetworkPath, state, cur, base, len(latencies)-1, thr, "ms", reason, latest.ObservedAt)
		} else {
			add(RelKindLatencyRegression, RelDomainNetworkPath, RelSignalUnknown, 0, 0, len(latencies), 0, "ms", "insufficient measured TCP connect latency samples", latest.ObservedAt)
		}
		// Availability and protocol-specific failures use the latest sample only:
		// an old failure is not current evidence.
		switch {
		case !latest.ProbeInfraHealthy:
			add(RelKindAvailability, RelDomainMeasurement, RelSignalUnknown, 0, 0, 0, 0, "", "probe infrastructure unhealthy; failure cannot be attributed to the service", latest.ObservedAt)
		case !latest.TCPConnectOK:
			add(RelKindAvailability, RelDomainNetworkPath, RelSignalAnomaly, 0, 0, 1, 1, "", "TCP connect failed in latest probe", latest.ObservedAt)
		default:
			add(RelKindAvailability, RelDomainNetworkPath, RelSignalOK, 0, 0, 1, 1, "", "", latest.ObservedAt)
		}
		if latest.ProbeInfraHealthy {
			if !latest.DNSResolvedOK || !latest.DNSConsistent {
				add(RelKindDNSFailure, RelDomainNetworkPath, RelSignalAnomaly, 0, 0, 1, 1, "", "DNS resolution or record consistency failed", latest.ObservedAt)
			} else {
				add(RelKindDNSFailure, RelDomainNetworkPath, RelSignalOK, 0, 0, 1, 1, "", "", latest.ObservedAt)
			}
			if !latest.TLSHandshakeOK || !latest.TLSCertValid {
				dom := RelDomainSoftware
				if !latest.TCPConnectOK {
					dom = RelDomainNetworkPath
				}
				add(RelKindTLSFailure, dom, RelSignalAnomaly, 0, 0, 1, 1, "", "TLS handshake or certificate validation failed", latest.ObservedAt)
			} else {
				add(RelKindTLSFailure, RelDomainSoftware, RelSignalOK, 0, 0, 1, 1, "", "", latest.ObservedAt)
			}
		}
	}

	// Passive collector windows: TCP success/early/retransmission are distinct
	// from UDP handshake/early numbers and never merged into one loss figure.
	windows := append([]storage.PassiveRouteWindow(nil), in.Windows...)
	sort.SliceStable(windows, func(i, j int) bool { return windows[i].WindowStart.Before(windows[j].WindowStart) })
	if len(windows) == 0 {
		add(RelKindSuccessDecline, RelDomainNetworkPath, RelSignalUnknown, 0, 0, 0, 0.15, "fraction", "no passive route windows for this inbound", time.Time{})
	} else {
		latest := windows[len(windows)-1]
		var baseSuccess []float64
		for _, w := range windows[:len(windows)-1] {
			if w.Attempts > 0 {
				baseSuccess = append(baseSuccess, float64(w.OK)/float64(w.Attempts))
			}
		}
		if latest.Attempts >= 10 {
			cur := float64(latest.OK) / float64(latest.Attempts)
			if len(baseSuccess) >= reliabilityBaselineMinSamples {
				base := medianFloat(baseSuccess)
				state, reason := RelSignalOK, ""
				if cur < base-0.15 || (base >= 0.95 && cur < 0.80) {
					state, reason = RelSignalAnomaly, fmt.Sprintf("success %.2f vs baseline %.2f", cur, base)
				}
				add(RelKindSuccessDecline, RelDomainNetworkPath, state, cur, base, len(baseSuccess), 0.15, "fraction", reason, latest.WindowStart.Add(5*time.Minute))
			} else {
				add(RelKindSuccessDecline, RelDomainNetworkPath, RelSignalUnknown, cur, 0, len(baseSuccess), 0.15, "fraction", "insufficient comparable baseline windows", latest.WindowStart.Add(5*time.Minute))
			}
			early := float64(latest.EarlyDrops) / float64(latest.Attempts)
			state, reason := RelSignalOK, ""
			if early >= 0.15 {
				state, reason = RelSignalAnomaly, fmt.Sprintf("early disconnect rate %.1f%%", early*100)
			}
			add(RelKindEarlyDisconnect, RelDomainNetworkPath, state, early, 0, 1, 0.15, "fraction", reason, latest.WindowStart.Add(5*time.Minute))
		} else {
			add(RelKindEarlyDisconnect, RelDomainNetworkPath, RelSignalUnknown, 0, 0, 0, 0.15, "fraction", "fewer than 10 attempts in latest window", latest.WindowStart.Add(5*time.Minute))
		}
		if latest.DataPkts >= 100 {
			cur := float64(latest.RetransPkts) / float64(latest.DataPkts)
			state, reason := RelSignalOK, ""
			if cur >= 0.05 {
				state, reason = RelSignalAnomaly, fmt.Sprintf("TCP retransmission %.2f%% over %d downlink data packets", cur*100, latest.DataPkts)
			}
			add(RelKindPacketLoss, RelDomainNetworkPath, state, cur, 0, 1, 0.05, "fraction", reason, latest.WindowStart.Add(5*time.Minute))
		} else if latest.UDPAttempts > 0 || latest.QUICInitialPkts > 0 {
			add(RelKindPacketLoss, RelDomainNetworkPath, RelSignalUnknown, 0, 0, 0, 0.05, "fraction", "UDP-only cohort: TCP retransmission is not applicable; L3 loss is not measured passively", latest.WindowStart.Add(5*time.Minute))
		}
		if len(latest.RTTSamples) >= 10 {
			sorted := append([]float64(nil), latest.RTTSamples...)
			sort.Float64s(sorted)
			jitter := percentileFloat(sorted, 95) - percentileFloat(sorted, 50)
			state, reason := RelSignalOK, ""
			if jitter >= 50 {
				state, reason = RelSignalAnomaly, fmt.Sprintf("RTT p95-p50 %.0fms", jitter)
			}
			add(RelKindJitter, RelDomainNetworkPath, state, jitter, 0, len(sorted), 50, "ms", reason, latest.WindowStart.Add(5*time.Minute))
		}
	}

	// Host pressure is measured, never assumed: no telemetry means unknown.
	if in.Host.Measured {
		worst, kind := 0.0, ""
		if in.Host.CPUPercent > worst {
			worst, kind = in.Host.CPUPercent, "cpu"
		}
		if in.Host.MemoryPercent > worst {
			worst, kind = in.Host.MemoryPercent, "memory"
		}
		if in.Host.FDUsageRatio*100 > worst {
			worst, kind = in.Host.FDUsageRatio*100, "fd"
		}
		state, reason := RelSignalOK, ""
		if in.Host.Overloaded || worst >= 90 {
			state, reason = RelSignalAnomaly, fmt.Sprintf("%s pressure %.1f%% (%s)", kind, worst, strings.Join(in.Host.Reasons, "; "))
		}
		add(RelKindResourceSaturation, RelDomainLocalHost, state, worst, 0, 1, 90, "percent", reason, now)
	}

	return out
}

func reliabilityCategoryFor(kind string) string {
	switch kind {
	case RelKindLatencyRegression, RelKindJitter, RelKindPacketLoss, RelKindSuccessDecline, RelKindEarlyDisconnect:
		return CatPerformanceDegradation
	case RelKindResourceSaturation:
		return CatResourceExhaustion
	case RelKindAvailability:
		return CatEndpointUnavailable
	case RelKindDNSFailure:
		return CatDNSResolutionFailure
	case RelKindTLSFailure:
		return CatTLSCertFailure
	case RelKindTelemetryMissing, RelKindTelemetryStale:
		return CatInsufficientEvidence
	default:
		return CatUnknownRootCause
	}
}

func reliabilitySeverityFor(cat string) string {
	switch cat {
	case CatEndpointUnavailable, CatDNSResolutionFailure, CatTLSCertFailure:
		return "critical"
	default:
		return "warning"
	}
}

// classifyFaultDomain combines independent signals. Measurement artifacts and
// host pressure dominate because they invalidate path attribution; anything
// else stays an hypothesis, never a confirmed external cause.
func classifyFaultDomain(signals []ReliabilitySignal, host HostPressureEvidence) string {
	has := func(kind string) bool {
		for _, s := range signals {
			if s.Kind == kind && s.State == RelSignalAnomaly {
				return true
			}
		}
		return false
	}
	switch {
	case has(RelKindTelemetryMissing) || has(RelKindTelemetryStale):
		return RelDomainMeasurement
	case has(RelKindResourceSaturation) || host.Overloaded:
		return RelDomainLocalHost
	case has(RelKindTLSFailure):
		return RelDomainSoftware
	case has(RelKindLatencyRegression), has(RelKindJitter), has(RelKindPacketLoss),
		has(RelKindSuccessDecline), has(RelKindEarlyDisconnect), has(RelKindAvailability), has(RelKindDNSFailure):
		return RelDomainNetworkPath
	default:
		return RelDomainUnknown
	}
}

func medianFloat(vals []float64) float64 {
	if len(vals) == 0 {
		return 0
	}
	cp := append([]float64(nil), vals...)
	sort.Float64s(cp)
	n := len(cp)
	if n%2 == 1 {
		return cp[n/2]
	}
	return (cp[n/2-1] + cp[n/2]) / 2
}

func percentileFloat(sorted []float64, q float64) float64 {
	if len(sorted) == 0 {
		return 0
	}
	if q <= 0 {
		return sorted[0]
	}
	if q >= 100 {
		return sorted[len(sorted)-1]
	}
	idx := q / 100 * float64(len(sorted)-1)
	lo := int(math.Floor(idx))
	hi := int(math.Ceil(idx))
	if lo == hi {
		return sorted[lo]
	}
	frac := idx - float64(lo)
	return sorted[lo]*(1-frac) + sorted[hi]*frac
}
