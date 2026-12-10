package automation

import (
	"path/filepath"
	"testing"
	"time"

	"clivpn/internal/storage"
)

func relNow() time.Time { return time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC) }

func relProbeSample(at time.Time, tcpOK bool, ms float64) storage.ServiceProbeSample {
	return storage.ServiceProbeSample{
		ID: at.Unix(), ServiceID: "svc-1", SourceID: "panel-prober", ObservedAt: at,
		ProbeInfraHealthy: true, DNSResolvedOK: true, DNSConsistent: true,
		TLSHandshakeOK: true, TLSCertValid: true, TCPConnectOK: tcpOK, TCPConnectMeasured: true,
		TCPConnectMs: ms, HTTPHealthOK: tcpOK,
	}
}

func relPassive(at time.Time, attempts, ok, early, dataPkts, retrans int) storage.PassiveRouteWindow {
	return storage.PassiveRouteWindow{
		WindowStart: at, NodeID: "master", InboundID: 10, ISP: "MCI", Attempts: attempts, OK: ok,
		EarlyDrops: early, DataPkts: dataPkts, RetransPkts: retrans,
	}
}

func findSignal(t *testing.T, ass ReliabilityAssessment, kind string) ReliabilitySignal {
	t.Helper()
	for _, s := range ass.Signals {
		if s.Kind == kind {
			return s
		}
	}
	t.Fatalf("signal %s not found in %+v", kind, ass.Signals)
	return ReliabilitySignal{}
}

func TestPhase11_2_HysteresisPersistsAcrossRestarts(t *testing.T) {
	now := relNow()
	in := ReliabilityInput{
		ServiceID: "svc-1", NodeID: "master", InboundID: 10, Now: now,
		ProbeSamples: []storage.ServiceProbeSample{
			relProbeSample(now.Add(-3*time.Minute), true, 40),
			relProbeSample(now.Add(-2*time.Minute), true, 42),
			relProbeSample(now.Add(-time.Minute), true, 41),
			relProbeSample(now, false, 0), // availability failure
		},
	}
	ass1, states1 := EvaluateReliability(in)
	if len(ass1.Candidates) != 0 {
		t.Fatalf("a single anomalous evaluation must not open an incident: %+v", ass1.Candidates)
	}
	var avail storage.ReliabilityDetectorState
	for _, s := range states1 {
		if s.Kind == RelKindAvailability {
			avail = s
		}
	}
	if avail.State != storage.ReliabilityStatePending {
		t.Fatalf("first anomaly must be pending, got %+v", avail)
	}
	// Simulate daemon restart: only persisted state survives.
	in.Prior = map[string]storage.ReliabilityDetectorState{avail.SignalKey: avail}
	ass2, states2 := EvaluateReliability(in)
	if len(ass2.Candidates) != 1 || ass2.Candidates[0].Category != CatEndpointUnavailable {
		t.Fatalf("second consecutive anomaly after restart must fire: %+v", ass2.Candidates)
	}
	for _, s := range states2 {
		if s.Kind == RelKindAvailability {
			avail = s
		}
	}
	if avail.State != storage.ReliabilityStateFiring {
		t.Fatalf("expected firing, got %+v", avail)
	}
	// One healthy evaluation must not clear an incident.
	in.Prior = map[string]storage.ReliabilityDetectorState{avail.SignalKey: avail}
	in.ProbeSamples = append(in.ProbeSamples[:3], relProbeSample(now, true, 40))
	ass3, states3 := EvaluateReliability(in)
	for _, s := range states3 {
		if s.Kind == RelKindAvailability {
			avail = s
		}
	}
	if len(ass3.Candidates) != 0 || avail.State != storage.ReliabilityStateRecovering {
		t.Fatalf("one healthy sample must only start recovery: %+v candidates=%+v", avail, ass3.Candidates)
	}
	// Third consecutive healthy evaluation clears.
	for i := 0; i < 2; i++ {
		in.Prior = map[string]storage.ReliabilityDetectorState{avail.SignalKey: avail}
		_, next := EvaluateReliability(in)
		for _, s := range next {
			if s.Kind == RelKindAvailability {
				avail = s
			}
		}
	}
	if avail.State != storage.ReliabilityStateHealthy {
		t.Fatalf("expected healthy after recovery confirmation, got %+v", avail)
	}
}

func TestPhase11_2_MissingEvidenceNeverCountsAsRecovery(t *testing.T) {
	now := relNow()
	prior := storage.ReliabilityDetectorState{
		SignalKey: signalKey(RelKindAvailability, "master#10"), Kind: RelKindAvailability,
		State: storage.ReliabilityStateFiring, ConsecutiveBad: 4,
	}
	in := ReliabilityInput{
		ServiceID: "svc-1", NodeID: "master", InboundID: 10, Now: now,
		Prior: map[string]storage.ReliabilityDetectorState{prior.SignalKey: prior},
		// No probe samples at all: absence of evidence.
	}
	ass, states := EvaluateReliability(in)
	for _, s := range states {
		if s.Kind == RelKindAvailability {
			if s.State != storage.ReliabilityStateFiring || s.ConsecutiveGood != 0 {
				t.Fatalf("absent telemetry must not advance recovery: %+v", s)
			}
		}
	}
	found := false
	for _, m := range ass.MissingEvidence {
		if len(m) > 0 {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected missing evidence to be reported explicitly: %+v", ass)
	}
}

func TestPhase11_2_UDPOnlyNeverProducesTCPLossSignal(t *testing.T) {
	now := relNow()
	var windows []storage.PassiveRouteWindow
	for i := 4; i >= 1; i-- {
		w := relPassive(now.Add(-time.Duration(i)*5*time.Minute), 12, 11, 1, 0, 0)
		w.Protocol, w.Transport = "hysteria2", "quic"
		w.UDPAttempts, w.UDPOK, w.UDPEarlyDrops, w.QUICInitialPkts = 12, 11, 1, 12
		windows = append(windows, w)
	}
	ass, _ := EvaluateReliability(ReliabilityInput{
		ServiceID: "svc-1", NodeID: "master", InboundID: 10, Now: now,
		ProbeSamples: []storage.ServiceProbeSample{relProbeSample(now, true, 40)},
		Windows:      windows,
	})
	loss := findSignal(t, ass, RelKindPacketLoss)
	if loss.State != RelSignalUnknown {
		t.Fatalf("UDP-only cohort must not report TCP retransmission loss: %+v", loss)
	}
}

func TestPhase11_2_DomainSeparationAndNoCausalClaim(t *testing.T) {
	now := relNow()
	// Local host saturation alongside path symptoms must be attributed to the host,
	// never to the ISP. The detector has already persisted one bad evaluation.
	satKey := signalKey(RelKindResourceSaturation, "master#10")
	ass, _ := EvaluateReliability(ReliabilityInput{
		ServiceID: "svc-1", NodeID: "master", InboundID: 10, Now: now,
		ProbeSamples: []storage.ServiceProbeSample{relProbeSample(now, true, 40)},
		Host:         HostPressureEvidence{Measured: true, CPUPercent: 96, Overloaded: true, Reasons: []string{"cpu"}},
		Prior: map[string]storage.ReliabilityDetectorState{
			satKey: {SignalKey: satKey, Kind: RelKindResourceSaturation, State: storage.ReliabilityStatePending, ConsecutiveBad: 1},
		},
	})
	if len(ass.Candidates) != 1 || ass.Candidates[0].Category != CatResourceExhaustion || ass.Candidates[0].Domain != RelDomainLocalHost {
		t.Fatalf("expected local host pressure incident, got %+v", ass.Candidates)
	}
	if ass.Causality != RelCausalityNotEstablished {
		t.Fatalf("passive correlation must never claim causality: %q", ass.Causality)
	}

	// Measurement infrastructure failure dominates path attribution.
	bad := relProbeSample(now, false, 0)
	bad.ProbeInfraHealthy = false
	ass2, _ := EvaluateReliability(ReliabilityInput{
		ServiceID: "svc-1", NodeID: "master", InboundID: 10, Now: now,
		ProbeSamples: []storage.ServiceProbeSample{bad, bad, bad},
	})
	if len(ass2.Candidates) != 0 {
		t.Fatalf("unhealthy probe infrastructure must not open a service incident: %+v", ass2.Candidates)
	}
	for _, s := range ass2.Signals {
		if s.Kind == RelKindAvailability && s.Domain != RelDomainMeasurement {
			t.Fatalf("unhealthy probe infrastructure must be a measurement artifact: %+v", s)
		}
	}
}

func TestPhase11_2_DetectorStatePersistsInStore(t *testing.T) {
	st, err := storage.Open(filepath.Join(t.TempDir(), "rel.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	now := relNow()
	rec := storage.ReliabilityDetectorState{
		SignalKey: "latency_regression|master#10", Kind: RelKindLatencyRegression,
		Domain: RelDomainNetworkPath, State: storage.ReliabilityStateFiring,
		ConsecutiveBad: 3, Baseline: 40, BaselineSamples: 5, LastValue: 300,
		LastObservedAt: now, FirstBadAt: now.Add(-10 * time.Minute), LastBadAt: now, UpdatedAt: now,
	}
	if err := st.UpsertReliabilityDetectorState(rec); err != nil {
		t.Fatal(err)
	}
	got, ok, err := st.GetReliabilityDetectorState(rec.SignalKey)
	if err != nil || !ok {
		t.Fatalf("expected persisted state, ok=%v err=%v", ok, err)
	}
	if got.State != storage.ReliabilityStateFiring || got.ConsecutiveBad != 3 || !got.LastBadAt.Equal(now) {
		t.Fatalf("persisted state mismatch: %+v", got)
	}
	list, err := st.ListReliabilityDetectorStates(RelKindLatencyRegression, 10)
	if err != nil || len(list) != 1 {
		t.Fatalf("expected one listed state, got %+v err=%v", list, err)
	}
}
