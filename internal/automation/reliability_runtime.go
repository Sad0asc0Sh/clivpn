package automation

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	"clivpn/internal/benchmark"
	"clivpn/internal/storage"
)

// SettingReliabilitySnapshot is the bounded, sanitized projection of the latest
// continuous reliability assessment, shared with Telegram and CLI views.
const SettingReliabilitySnapshot = "reliability_snapshot"

const (
	reliabilityProbeHistory   = 2 * time.Hour
	reliabilityPassiveHistory = 2 * time.Hour
	reliabilitySnapshotCap    = 24
)

// collectReliabilityEvidence gathers independent, persisted evidence for one
// endpoint, evaluates the continuous detector, persists hysteresis residues, and
// returns extra observations for the deterministic incident classifier.
//
// It never mutates infrastructure and never invents ownership: local collector
// rows with unresolved attribution are used only as local observations.
func (o *Orchestrator) collectReliabilityEvidence(ep storage.ServiceEndpointRecord, now time.Time, nodesByID map[string]storage.Node, localNodeID string, probeSamples []storage.ServiceProbeSample) ([]Observation, ReliabilityAssessment) {
	if o.store == nil {
		return nil, ReliabilityAssessment{ServiceID: ep.ServiceID, GeneratedAt: now, Causality: RelCausalityNotEstablished}
	}
	allWindows, _ := o.store.ListPassiveRouteWindows(now.Add(-reliabilityPassiveHistory), now.Add(2*time.Minute), "", 0)
	var windows []storage.PassiveRouteWindow
	for _, w := range allWindows {
		if ep.InboundID > 0 && w.InboundID != ep.InboundID {
			continue
		}
		nodeMatch := strings.TrimSpace(w.NodeID) == strings.TrimSpace(ep.NodeID)
		unresolved := w.Attribution == "unresolved_attribution" || w.Attribution == "mixed"
		if !nodeMatch && !unresolved {
			continue
		}
		windows = append(windows, w)
	}

	host := HostPressureEvidence{}
	hostNodeID := strings.TrimSpace(ep.NodeID)
	if hostNodeID == "" || hostNodeID == storage.NodeUnresolved {
		// An unresolved twin does not own a host identity; local capacity is
		// attached as the local collector's observation, never as remote ownership.
		hostNodeID = strings.TrimSpace(localNodeID)
	}
	if n, ok := nodesByID[hostNodeID]; ok {
		pr := benchmark.AssessNodeResourcePressure(n, now, benchmark.DefaultResourcePressureThresholds())
		if pr.Fresh && pr.Host != nil {
			host.Measured = true
			if pr.Host.CPUPercent != nil {
				host.CPUPercent = *pr.Host.CPUPercent
			}
			if pr.Host.MemoryPercent != nil {
				host.MemoryPercent = *pr.Host.MemoryPercent
			}
			if pr.Host.FDUsageRatio != nil {
				host.FDUsageRatio = *pr.Host.FDUsageRatio
			}
			host.Overloaded = pr.Overloaded
			host.Reasons = append([]string(nil), pr.Reasons...)
		}
	}

	priors := map[string]storage.ReliabilityDetectorState{}
	if states, err := o.store.ListReliabilityDetectorStates("", 500); err == nil {
		for _, s := range states {
			priors[s.SignalKey] = s
		}
	}
	ass, states := EvaluateReliability(ReliabilityInput{
		ServiceID:    ep.ServiceID,
		NodeID:       ep.NodeID,
		InboundID:    ep.InboundID,
		Now:          now,
		ProbeSamples: probeSamples,
		Windows:      windows,
		Host:         host,
		Prior:        priors,
	})
	for _, next := range states {
		prev, ok := priors[next.SignalKey]
		if ok && prev.State == next.State && prev.ConsecutiveBad == next.ConsecutiveBad &&
			prev.ConsecutiveGood == next.ConsecutiveGood && prev.LastObservedAt.Equal(next.LastObservedAt) {
			continue
		}
		if err := o.store.UpsertReliabilityDetectorState(next); err != nil {
			ass.Blockers = append(ass.Blockers, "reliability_state_persist_failed: "+err.Error())
			break
		}
	}
	_ = persistReliabilitySnapshot(o.store, ass)

	// Convert persistent candidates into evidence-bearing observations so the
	// existing deterministic classifier remains the only incident creator.
	var extra []Observation
	for _, cand := range ass.Candidates {
		if obs, ok := reliabilityCandidateObservation(cand, ass.Signals, now); ok {
			extra = append(extra, obs)
		}
	}
	return extra, ass
}

// probeSampleObservation converts one persisted probe sample into an
// independent observation from a different source and time.
func probeSampleObservation(s storage.ServiceProbeSample) Observation {
	return Observation{
		SourceID:             "service-probe-history:" + firstNonEmpty(strings.TrimSpace(s.SourceID), "unknown"),
		ISP:                  s.ISP,
		ObservedAt:           s.ObservedAt,
		ProbeInfraHealthy:    s.ProbeInfraHealthy,
		DNSResolvedOK:        s.DNSResolvedOK,
		DNSConsistent:        s.DNSConsistent,
		DNSLatencyMs:         s.DNSLatencyMs,
		DNSLatencyMeasured:   s.DNSLatencyMeasured,
		TLSHandshakeOK:       s.TLSHandshakeOK,
		TLSCertValid:         s.TLSCertValid,
		TLSCertExpiresAt:     s.TLSCertExpiresAt,
		TLSHandshakeMs:       s.TLSHandshakeMs,
		TLSHandshakeMeasured: s.TLSHandshakeMeasured,
		TLSError:             s.TLSError,
		TCPConnectOK:         s.TCPConnectOK,
		HTTPHealthOK:         s.HTTPHealthOK,
		HTTPStatus:           s.HTTPStatus,
		NodeOnline:           true,
		RTTP50Ms:             s.TCPConnectMs,
		EvidenceRef:          fmt.Sprintf("probe-sample://%s/%d", s.ServiceID, s.ID),
	}
}

// latestProbeSampleObservation returns the newest persisted sample as an
// observation when it is still within the evidence window.
func latestProbeSampleObservation(samples []storage.ServiceProbeSample, now time.Time) (Observation, bool) {
	if len(samples) == 0 {
		return Observation{}, false
	}
	sorted := append([]storage.ServiceProbeSample(nil), samples...)
	sort.SliceStable(sorted, func(i, j int) bool { return sorted[i].ObservedAt.Before(sorted[j].ObservedAt) })
	s := sorted[len(sorted)-1]
	if s.ObservedAt.IsZero() || now.Sub(s.ObservedAt) > 10*time.Minute || s.ObservedAt.After(now.Add(time.Minute)) {
		return Observation{}, false
	}
	return probeSampleObservation(s), true
}

// reliabilityCandidateObservation encodes a persistent symptom cluster as the
// concrete fields the classifier already understands. It never fabricates a
// measurement the detector did not observe.
func reliabilityCandidateObservation(cand ReliabilityIncidentCandidate, signals []ReliabilitySignal, now time.Time) (Observation, bool) {
	if cand.Category == CatInsufficientEvidence {
		// Missing/stale telemetry is a blocker, not a service fault: it must never
		// create a recovery episode.
		return Observation{}, false
	}
	obs := Observation{
		SourceID:          "reliability-engine",
		ObservedAt:        now,
		ProbeInfraHealthy: cand.Domain != RelDomainMeasurement,
		NodeOnline:        true,
		DNSResolvedOK:     true,
		DNSConsistent:     true,
		TLSHandshakeOK:    true,
		TLSCertValid:      true,
		TCPConnectOK:      true,
		HTTPHealthOK:      true,
		EvidenceRef:       "reliability://" + cand.DedupKey,
	}
	if cand.Domain == RelDomainMeasurement {
		obs.DNSNote = "measurement artifact suspected; attribution withheld"
	}
	for _, key := range cand.SignalKeys {
		for _, sig := range signals {
			if sig.Key != key {
				continue
			}
			switch sig.Kind {
			case RelKindResourceSaturation:
				if sig.Value > obs.CPUPercent {
					obs.CPUPercent = sig.Value
				}
			case RelKindDNSFailure:
				obs.DNSResolvedOK = false
			case RelKindTLSFailure:
				obs.TLSHandshakeOK = false
				obs.TLSError = "reliability detector: " + sig.Reason
			case RelKindAvailability:
				obs.TCPConnectOK = false
			case RelKindLatencyRegression:
				if sig.Value > obs.RTTP50Ms {
					obs.RTTP50Ms = sig.Value
				}
				if obs.RTTP50Ms < 600 {
					obs.RTTP50Ms = 600 // threshold reached by the persisted detector, not a new claim
				}
			case RelKindPacketLoss:
				obs.PacketLossPct = 15
			case RelKindSuccessDecline:
				obs.SuccessMeasured = true
				obs.SuccessRate = sig.Value
			case RelKindEarlyDisconnect:
				obs.EarlyDropMeasured = true
				obs.EarlyDropRate = sig.Value
			}
		}
	}
	return obs, true
}

// boundedReliabilitySnapshot keeps the shared JSON projection small and free of
// unbounded evidence lists.
func boundedReliabilitySnapshot(ass ReliabilityAssessment) ReliabilityAssessment {
	out := ass
	out.Signals = nil
	signals := append([]ReliabilitySignal(nil), ass.Signals...)
	if len(signals) > reliabilitySnapshotCap {
		signals = signals[:reliabilitySnapshotCap]
	}
	for _, s := range signals {
		s.EvidenceRefs = nil
		out.Signals = append(out.Signals, s)
	}
	if len(out.MissingEvidence) > 8 {
		out.MissingEvidence = out.MissingEvidence[:8]
	}
	if len(out.Blockers) > 8 {
		out.Blockers = out.Blockers[:8]
	}
	return out
}

// LoadReliabilitySnapshot reads the latest persisted assessment for UI views.
func LoadReliabilitySnapshot(store *storage.Store) (ReliabilityAssessment, bool) {
	all, _ := LoadReliabilitySnapshots(store)
	var latest ReliabilityAssessment
	for _, a := range all {
		if latest.ServiceID == "" || a.GeneratedAt.After(latest.GeneratedAt) {
			latest = a
		}
	}
	return latest, latest.ServiceID != ""
}

// LoadReliabilitySnapshots reads every persisted per-service assessment.
func LoadReliabilitySnapshots(store *storage.Store) (map[string]ReliabilityAssessment, time.Time) {
	if store == nil {
		return nil, time.Time{}
	}
	raw, err := store.Setting(SettingReliabilitySnapshot)
	if err != nil || strings.TrimSpace(raw) == "" {
		return nil, time.Time{}
	}
	var file reliabilitySnapshotFile
	if err := json.Unmarshal([]byte(raw), &file); err != nil {
		return nil, time.Time{}
	}
	return file.Services, file.UpdatedAt
}

type reliabilitySnapshotFile struct {
	UpdatedAt time.Time                        `json:"updated_at"`
	Services  map[string]ReliabilityAssessment `json:"services"`
}

const reliabilitySnapshotMaxServices = 12

// persistReliabilitySnapshot keeps one bounded assessment per service instead
// of letting the last endpoint overwrite everyone else's status.
func persistReliabilitySnapshot(store *storage.Store, ass ReliabilityAssessment) error {
	if store == nil || strings.TrimSpace(ass.ServiceID) == "" {
		return nil
	}
	file := reliabilitySnapshotFile{Services: map[string]ReliabilityAssessment{}}
	if raw, err := store.Setting(SettingReliabilitySnapshot); err == nil && strings.TrimSpace(raw) != "" {
		_ = json.Unmarshal([]byte(raw), &file)
	}
	if file.Services == nil {
		file.Services = map[string]ReliabilityAssessment{}
	}
	file.Services[ass.ServiceID] = boundedReliabilitySnapshot(ass)
	file.UpdatedAt = ass.GeneratedAt
	if len(file.Services) > reliabilitySnapshotMaxServices {
		type entry struct {
			id string
			at time.Time
		}
		entries := make([]entry, 0, len(file.Services))
		for id, a := range file.Services {
			entries = append(entries, entry{id: id, at: a.GeneratedAt})
		}
		sort.Slice(entries, func(i, j int) bool { return entries[i].at.Before(entries[j].at) })
		for len(entries) > reliabilitySnapshotMaxServices {
			delete(file.Services, entries[0].id)
			entries = entries[1:]
		}
	}
	raw, err := json.Marshal(file)
	if err != nil {
		return err
	}
	return store.SetSetting(SettingReliabilitySnapshot, string(raw))
}
