package automation

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"clivpn/internal/benchmark"
	"clivpn/internal/config"
	"clivpn/internal/storage"
)

// All 12 canonical incident categories required by Section 5.
const (
	CatDNSResolutionFailure      = "dns_resolution_failure"
	CatDNSRecordInconsistency    = "dns_record_inconsistency"
	CatTLSCertFailure            = "tls_certificate_failure"
	CatEndpointUnavailable       = "endpoint_unavailable"
	CatAppHealthFailure          = "application_health_failure"
	CatNodeOffline               = "node_offline"
	CatResourceExhaustion        = "resource_exhaustion"
	CatPerformanceDegradation    = "performance_degradation"
	CatMeasurementInfraFailure   = "measurement_infrastructure_failure"
	CatWidespreadNetworkIncident = "widespread_network_incident"
	CatInsufficientEvidence      = "insufficient_evidence"
	CatUnknownRootCause          = "unknown_root_cause"
)

type IncidentInput struct {
	Endpoint         storage.ServiceEndpointRecord
	Observations     []Observation
	GlobalNodeHealth []NodeStatusSnapshot
	FieldReadiness   *benchmark.FieldReadinessReport
	Now              time.Time
}

type DetectionResult struct {
	Detected           bool
	Incident           storage.ServiceIncidentRecord
	LatestObservedAt   time.Time
	IndependentSources int
	ObservationsCount  int
	AffectedISPs       []string
}

// ClassifyIncident evaluates multi-source telemetry against confirmation windows, evidence
// freshness, and strict ICMP-vs-app separation, defaulting unknown/ambiguous signals to
// diagnostic reporting rather than speculative mutation.
func ClassifyIncident(cfg config.AutomationConfig, in IncidentInput) DetectionResult {
	now := in.Now.UTC()
	if now.IsZero() {
		now = time.Now().UTC()
	}
	maxAge := time.Duration(cfg.MaxEvidenceAgeSeconds) * time.Second
	if maxAge <= 0 {
		maxAge = 5 * time.Minute
	}
	minWindows := cfg.ConfirmWindows
	if minWindows <= 0 {
		minWindows = 2
	}
	minSources := cfg.MinIndependentObservations
	if minSources <= 0 {
		minSources = 2
	}

	var fresh []Observation
	var staleAnomalies int
	for _, o := range in.Observations {
		if o.ObservedAt.IsZero() || now.Sub(o.ObservedAt) > maxAge || o.ObservedAt.After(now.Add(1*time.Minute)) {
			if observationHasAnomaly(o) {
				staleAnomalies++
			}
			continue
		}
		fresh = append(fresh, o)
	}

	if len(fresh) == 0 {
		if staleAnomalies > 0 {
			inc := buildIncidentRecord(in.Endpoint, CatInsufficientEvidence, "warning",
				fmt.Sprintf("%d anomalous observations expired past max_evidence_age (%s); diagnostic only", staleAnomalies, maxAge),
				in.Observations, now, maxAge, "", false, false)
			return DetectionResult{Detected: true, Incident: inc}
		}
		return DetectionResult{Detected: false}
	}

	sources := map[string]bool{}
	ispMap := map[string]bool{}
	var latest time.Time
	var (
		infraFailCount    int
		icmpOnlyCount     int
		tlsFailCount      int
		dnsResolveFail    int
		dnsMismatch       int
		endpointDown      int
		appFail           int
		nodeOff           int
		resourceExhausted int
		perfDegraded      int
		healthyCount      int
		anomalyCount      int
		refs              []string
	)

	for _, o := range fresh {
		if o.SourceID != "" {
			sources[o.SourceID] = true
		}
		if o.ISP != "" {
			ispMap[o.ISP] = true
		}
		if o.ObservedAt.After(latest) {
			latest = o.ObservedAt
		}
		if o.EvidenceRef != "" {
			refs = append(refs, o.EvidenceRef)
		}
		if !o.ProbeInfraHealthy {
			infraFailCount++
			anomalyCount++
			continue
		}
		if observationIsHealthy(o) {
			healthyCount++
			if o.ICMPReachable != nil && !*o.ICMPReachable {
				icmpOnlyCount++
			}
			continue
		}
		anomalyCount++
		switch {
		case o.ICMPReachable != nil && !*o.ICMPReachable && o.DNSResolvedOK && o.DNSConsistent && o.TLSHandshakeOK && o.TLSCertValid && o.HTTPHealthOK:
			icmpOnlyCount++
		case !o.NodeOnline:
			nodeOff++
		case !o.DNSResolvedOK:
			dnsResolveFail++
		case !o.DNSConsistent:
			dnsMismatch++
		case o.CPUPercent >= 95 || o.MemoryPercent >= 95 || o.DiskPercent >= 95 || o.FDUsageRatio >= 0.90:
			resourceExhausted++
		case !o.TCPConnectOK:
			endpointDown++
		case o.TLSError != "" || !o.TLSHandshakeOK || !o.TLSCertValid:
			tlsFailCount++
		case !o.HTTPHealthOK:
			appFail++
		case isPerfDegraded(o):
			perfDegraded++
		}
	}

	affectedISPs := mapKeys(ispMap)

	// No anomalies observed at all — unless ICMP echo dropped while all app checks are healthy.
	if anomalyCount == 0 && icmpOnlyCount == 0 {
		return DetectionResult{Detected: false, LatestObservedAt: latest, IndependentSources: len(sources), ObservationsCount: len(fresh), AffectedISPs: affectedISPs}
	}

	// Rule 1: Missing ping while app/TLS/DNS are healthy NEVER authorizes DNS mutation.
	if anomalyCount == 0 && icmpOnlyCount > 0 {
		inc := buildIncidentRecord(in.Endpoint, CatUnknownRootCause, "info",
			fmt.Sprintf("ICMP unreachable in %d probe(s) while DNS/TLS/application health verified OK; ping loss alone never triggers DNS failover", icmpOnlyCount),
			fresh, now, maxAge, strings.Join(affectedISPs, ","), false, true)
		inc.DiagnosticReport = "ICMP echo blocked or dropped while TLS/HTTP application traffic succeeds. Diagnostic record only."
		return DetectionResult{Detected: true, Incident: inc, LatestObservedAt: latest, IndependentSources: len(sources), ObservationsCount: len(fresh), AffectedISPs: affectedISPs}
	}

	// Rule 2: Measurement infrastructure failing -> abort automation, classify measurement_infrastructure_failure.
	if infraFailCount > 0 && infraFailCount*2 >= len(fresh) {
		inc := buildIncidentRecord(in.Endpoint, CatMeasurementInfraFailure, "warning",
			fmt.Sprintf("%d/%d recent observations report local probe/measurement infrastructure error", infraFailCount, len(fresh)),
			fresh, now, maxAge, strings.Join(affectedISPs, ","), false, false)
		return DetectionResult{Detected: true, Incident: inc, LatestObservedAt: latest, IndependentSources: len(sources), ObservationsCount: len(fresh), AffectedISPs: affectedISPs}
	}

	// Rule 3: Correlate widespread network outage across >= 2 unrelated nodes OR >= 2 ISPs failing together.
	degradedNodes := 0
	degradedISPs := map[string]bool{}
	for _, n := range in.GlobalNodeHealth {
		if !n.Online || n.Degraded || n.PacketLossPct >= 50 {
			degradedNodes++
			if n.ISP != "" {
				degradedISPs[n.ISP] = true
			}
		}
	}
	if degradedNodes >= 2 || len(degradedISPs) >= 2 {
		inc := buildIncidentRecord(in.Endpoint, CatWidespreadNetworkIncident, "critical",
			fmt.Sprintf("widespread network disturbance across %d degraded nodes (%d ISPs); single-service DNS mutation suppressed", degradedNodes, len(degradedISPs)),
			fresh, now, maxAge, strings.Join(mapKeys(degradedISPs), ","), false, false)
		inc.DiagnosticReport = appendISPReadinessContext("Multi-node/multi-ISP degradation detected.", in.FieldReadiness)
		return DetectionResult{Detected: true, Incident: inc, LatestObservedAt: latest, IndependentSources: len(sources), ObservationsCount: len(fresh), AffectedISPs: affectedISPs}
	}

	// Rule 4: Confirmation windows & independent observations required before attributing actionable failure.
	if anomalyCount < minWindows || len(sources) < minSources {
		inc := buildIncidentRecord(in.Endpoint, CatInsufficientEvidence, "info",
			fmt.Sprintf("anomalies=%d/%d confirm windows across %d/%d independent sources; awaiting corroboration",
				anomalyCount, minWindows, len(sources), minSources),
			fresh, now, maxAge, strings.Join(affectedISPs, ","), false, false)
		inc.DiagnosticReport = appendISPReadinessContext("Confirmation window or independent source threshold not met.", in.FieldReadiness)
		return DetectionResult{Detected: true, Incident: inc, LatestObservedAt: latest, IndependentSources: len(sources), ObservationsCount: len(fresh), AffectedISPs: affectedISPs}
	}

	// If healthy and anomalous observations split almost evenly with no dominant failure class -> unknown/ambiguous.
	if healthyCount >= anomalyCount {
		inc := buildIncidentRecord(in.Endpoint, CatUnknownRootCause, "warning",
			fmt.Sprintf("conflicting observations (%d healthy vs %d anomalous); refusing speculative DNS change", healthyCount, anomalyCount),
			fresh, now, maxAge, strings.Join(affectedISPs, ","), false, false)
		return DetectionResult{Detected: true, Incident: inc, LatestObservedAt: latest, IndependentSources: len(sources), ObservationsCount: len(fresh), AffectedISPs: affectedISPs}
	}

	ispLocal := len(ispMap) == 1 && len(in.GlobalNodeHealth) > 0

	cat, sev, summary := pickDominantCategory(
		tlsFailCount, dnsMismatch, dnsResolveFail, nodeOff, resourceExhausted, endpointDown, appFail, perfDegraded, anomalyCount, len(sources),
	)
	inc := buildIncidentRecord(in.Endpoint, cat, sev, summary, fresh, now, maxAge, strings.Join(affectedISPs, ","), ispLocal, false)
	inc.DiagnosticReport = appendISPReadinessContext(summary, in.FieldReadiness)
	return DetectionResult{
		Detected:           true,
		Incident:           inc,
		LatestObservedAt:   latest,
		IndependentSources: len(sources),
		ObservationsCount:  len(fresh),
		AffectedISPs:       affectedISPs,
	}
}

func pickDominantCategory(tlsF, dnsMis, dnsRes, nodeOff, resEx, epDown, appF, perf, totalAnom, sources int) (string, string, string) {
	switch {
	case tlsF > 0 && tlsF >= maxInt(dnsRes, dnsMis, epDown, appF):
		return CatTLSCertFailure, "critical", fmt.Sprintf("TLS handshake or certificate validation failed in %d/%d observations across %d sources", tlsF, totalAnom, sources)
	case dnsMis > 0 && dnsMis >= dnsRes:
		return CatDNSRecordInconsistency, "critical", fmt.Sprintf("DNS record inconsistency observed in %d/%d observations across %d sources", dnsMis, totalAnom, sources)
	case dnsRes > 0:
		return CatDNSResolutionFailure, "critical", fmt.Sprintf("DNS resolution failure observed in %d/%d observations across %d sources", dnsRes, totalAnom, sources)
	case nodeOff > 0 && nodeOff >= epDown:
		return CatNodeOffline, "critical", fmt.Sprintf("hosting node reported offline across %d observations (%d sources)", nodeOff, sources)
	case resEx > 0 && resEx >= epDown:
		return CatResourceExhaustion, "warning", fmt.Sprintf("node CPU/memory/disk/FD exhaustion observed across %d observations", resEx)
	case epDown > 0:
		return CatEndpointUnavailable, "critical", fmt.Sprintf("endpoint TCP/application unavailable across %d observations (%d independent sources)", epDown, sources)
	case appF > 0:
		return CatAppHealthFailure, "critical", fmt.Sprintf("application/proxy health probe failed (TCP reachable) across %d observations (%d sources)", appF, sources)
	case perf > 0:
		return CatPerformanceDegradation, "warning", fmt.Sprintf("sustained performance degradation observed across %d observations (%d sources)", perf, sources)
	default:
		return CatUnknownRootCause, "warning", fmt.Sprintf("anomalous service behavior (%d observations, %d sources) without clear single root cause", totalAnom, sources)
	}
}

func observationHasAnomaly(o Observation) bool {
	if !o.ProbeInfraHealthy {
		return true
	}
	return !observationIsHealthy(o) || (o.ICMPReachable != nil && !*o.ICMPReachable)
}

func observationIsHealthy(o Observation) bool {
	if !o.ProbeInfraHealthy || !o.NodeOnline {
		return false
	}
	if !o.DNSResolvedOK || !o.DNSConsistent {
		return false
	}
	if !o.TLSHandshakeOK || !o.TLSCertValid {
		return false
	}
	if !o.TCPConnectOK || !o.HTTPHealthOK {
		return false
	}
	if o.CPUPercent >= 95 || o.MemoryPercent >= 95 || o.DiskPercent >= 95 || o.FDUsageRatio >= 0.90 {
		return false
	}
	if isPerfDegraded(o) {
		return false
	}
	return true
}

func isPerfDegraded(o Observation) bool {
	if o.BaselineGoodputMbps > 0 && o.GoodputMbps > 0 && o.GoodputMbps < 0.40*o.BaselineGoodputMbps {
		return true
	}
	if o.SuccessMeasured && o.SuccessRate < 0.80 {
		return true
	}
	if o.EarlyDropMeasured && o.EarlyDropRate >= 0.15 {
		return true
	}
	return o.PacketLossPct >= 15 || o.RTTP50Ms >= 600
}

func buildIncidentRecord(
	ep storage.ServiceEndpointRecord,
	cat, sev, summary string,
	obs []Observation,
	now time.Time,
	maxAge time.Duration,
	ispScope string,
	ispLocal, icmpOnly bool,
) storage.ServiceIncidentRecord {
	var refs []string
	var first, last time.Time
	for _, o := range obs {
		if o.EvidenceRef != "" {
			refs = append(refs, o.EvidenceRef)
		}
		if !o.ObservedAt.IsZero() {
			if first.IsZero() || o.ObservedAt.Before(first) {
				first = o.ObservedAt
			}
			if last.IsZero() || o.ObservedAt.After(last) {
				last = o.ObservedAt
			}
		}
	}
	if first.IsZero() {
		first = now
	}
	if last.IsZero() {
		last = now
	}
	return storage.ServiceIncidentRecord{
		IncidentID:        fmt.Sprintf("inc-%s-%s-%s", ep.ServiceID, cat, newID("x")[2:]),
		ServiceID:         ep.ServiceID,
		Category:          cat,
		Severity:          sev,
		Status:            "open",
		Summary:           summary,
		EvidenceRefs:      refs,
		ISPScope:          ispScope,
		ISPLocalOnly:      ispLocal,
		ICMPOnly:          icmpOnly,
		ConfirmationCount: len(obs),
		FirstDetectedAt:   first,
		LastObservedAt:    last,
		EvidenceExpiresAt: last.Add(maxAge),
	}
}

func appendISPReadinessContext(base string, fr *benchmark.FieldReadinessReport) string {
	if fr == nil {
		return base
	}
	var parts []string
	for _, isp := range fr.ISPs {
		parts = append(parts, fmt.Sprintf("%s=%s", isp.ISPFamily, isp.ReadinessStatus))
	}
	if len(parts) == 0 {
		return base
	}
	return base + " | FieldReadiness: " + strings.Join(parts, ", ")
}

func mapKeys(m map[string]bool) []string {
	if len(m) == 0 {
		return nil
	}
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func maxInt(vals ...int) int {
	m := 0
	for _, v := range vals {
		if v > m {
			m = v
		}
	}
	return m
}
