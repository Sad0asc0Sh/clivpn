package storage

import "strings"

// Observation provenance states preserve local Collector measurements without
// fabricating remote node ownership when Digital Twin attribution is unresolved.
const (
	ObsProvenanceMeasuredAttributed        = "measured_attributed"
	ObsProvenanceObservedLocalUnattributed = "observed_local_unattributed"
	ObsProvenanceUnmatched                 = "unmatched"
)

// IsUnresolvedTwin reports whether a Digital Twin lacks confirmed node ownership.
func IsUnresolvedTwin(tw InboundDigitalTwinRecord) bool {
	nodeID := strings.TrimSpace(tw.NodeID)
	return nodeID == "" || nodeID == NodeUnresolved || strings.EqualFold(strings.TrimSpace(tw.NodeAttribution), NodeAttributionUnresolved)
}

// CanMutateAttribution reports whether a twin has verified, non-ambiguous node ownership
// required before autonomous or operator-approved mutations may target it.
func CanMutateAttribution(tw InboundDigitalTwinRecord) bool {
	return !IsUnresolvedTwin(tw)
}

// MatchTwinToPassiveWindow correlates one Digital Twin with one persisted passive window.
// When the twin's node attribution is unresolved, local collector rows carrying
// "unresolved_attribution" or "mixed" are matched for visibility with provenance
// ObsProvenanceObservedLocalUnattributed without mutating tw.NodeID or inventing ownership.
func MatchTwinToPassiveWindow(tw InboundDigitalTwinRecord, w PassiveRouteWindow) (bool, string) {
	if tw.InboundID <= 0 || w.InboundID != tw.InboundID {
		return false, ObsProvenanceUnmatched
	}
	attr := strings.TrimSpace(w.Attribution)
	if !IsUnresolvedTwin(tw) && strings.TrimSpace(w.NodeID) == strings.TrimSpace(tw.NodeID) {
		if attr == "unresolved_attribution" || attr == "mixed" {
			return true, ObsProvenanceObservedLocalUnattributed
		}
		return true, ObsProvenanceMeasuredAttributed
	}
	if IsUnresolvedTwin(tw) && (attr == "unresolved_attribution" || attr == "mixed") {
		return true, ObsProvenanceObservedLocalUnattributed
	}
	return false, ObsProvenanceUnmatched
}

// MatchTwinToCell correlates one Digital Twin with one aggregated Cell using the same
// ownership-preserving rules as MatchTwinToPassiveWindow.
func MatchTwinToCell(tw InboundDigitalTwinRecord, c Cell) (bool, string) {
	if tw.InboundID <= 0 || c.InboundID != tw.InboundID {
		return false, ObsProvenanceUnmatched
	}
	attr := strings.TrimSpace(c.Attribution)
	if !IsUnresolvedTwin(tw) && strings.TrimSpace(c.NodeID) == strings.TrimSpace(tw.NodeID) {
		if attr == "unresolved_attribution" || attr == "mixed" {
			return true, ObsProvenanceObservedLocalUnattributed
		}
		return true, ObsProvenanceMeasuredAttributed
	}
	if IsUnresolvedTwin(tw) && (attr == "unresolved_attribution" || attr == "mixed") {
		return true, ObsProvenanceObservedLocalUnattributed
	}
	return false, ObsProvenanceUnmatched
}
