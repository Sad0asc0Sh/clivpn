package storage

import (
	"strings"
	"time"
)

// Node roles are derived from trusted configuration and enrollment evidence, never from
// a hardcoded node ID.
const (
	NodeRoleLocalPanel  = "local_panel"
	NodeRoleRemoteAgent = "remote_agent"
	NodeRoleUnknown     = "unknown"
	NodeRoleConflict    = "conflict"
)

// Heartbeat sources describe which observation is authoritative for a node's lifecycle.
const (
	HeartbeatSourceLocalCollector     = "local_collector"
	HeartbeatSourceAuthenticatedAgent = "authenticated_agent"
	HeartbeatSourceNone               = "none"
	HeartbeatSourceUnknown            = "unknown"
)

// NodeHeartbeat is the single authoritative heartbeat/role view shared by lifecycle
// evaluation, CLI status, Telegram, doctor, and dashboards.
type NodeHeartbeat struct {
	NodeID           string    `json:"node_id"`
	Role             string    `json:"role"`
	HeartbeatSource  string    `json:"heartbeat_source"`
	EffectiveAt      time.Time `json:"effective_heartbeat_at,omitempty"`
	AgeSeconds       int64     `json:"heartbeat_age_seconds"` // -1 when no heartbeat
	Stale            bool      `json:"stale"`
	LocalCollectorAt time.Time `json:"local_collector_heartbeat,omitempty"`
	AgentHeartbeatAt time.Time `json:"authenticated_agent_heartbeat,omitempty"`
	PanelSeenAt      time.Time `json:"panel_seen_at,omitempty"`
	CollectorStatus  string    `json:"collector_status,omitempty"`
	CollectorHealthy bool      `json:"collector_healthy"`
	AgentVersion     string    `json:"agent_version,omitempty"`
	VersionState     string    `json:"version_state"` // known | unknown
	Status           string    `json:"status"`
	StatusReason     string    `json:"status_reason,omitempty"`
	Reason           string    `json:"reason,omitempty"`
}

// ResolveNodeHeartbeat selects the heartbeat source appropriate to a node's role.
//
//   - The configured local panel host uses its local Collector heartbeat.
//   - A node with authenticated agent evidence uses its Agent heartbeat.
//   - Conflicting or unknown roles are explicit and are never resolved by picking the
//     newest timestamp across unrelated sources.
//   - Panel discovery freshness is reported but is never proof of Collector/Agent health.
func ResolveNodeHeartbeat(n Node, localNodeID string, now time.Time, staleAfter time.Duration) NodeHeartbeat {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	if staleAfter <= 0 {
		staleAfter = NodeStaleThreshold
	}
	localID := strings.TrimSpace(localNodeID)
	isConfiguredLocal := localID != "" && strings.TrimSpace(n.ID) == localID
	authenticatedAgent := !n.EnrolledAt.IsZero() || strings.TrimSpace(n.AgentVersion) != ""

	hb := NodeHeartbeat{
		NodeID:           n.ID,
		LocalCollectorAt: n.LastHeartbeat,
		AgentHeartbeatAt: n.LastAgentHeartbeat,
		PanelSeenAt:      n.PanelSeenAt,
		CollectorStatus:  n.CollectorStatus,
		AgentVersion:     strings.TrimSpace(n.AgentVersion),
		Status:           n.Status,
		StatusReason:     n.StatusReason,
		AgeSeconds:       -1,
	}
	if hb.AgentVersion == "" {
		hb.VersionState = "unknown"
	} else {
		hb.VersionState = "known"
	}

	switch {
	case isConfiguredLocal && authenticatedAgent:
		hb.Role = NodeRoleConflict
		hb.Reason = "node is configured as the local panel host but carries authenticated agent evidence"
	case isConfiguredLocal:
		hb.Role = NodeRoleLocalPanel
	case authenticatedAgent:
		hb.Role = NodeRoleRemoteAgent
	case localID == "" && n.LastAgentHeartbeat.IsZero():
		// Backward-compatible default for callers without configuration: a node with no
		// agent evidence is treated as a local collector.
		hb.Role = NodeRoleLocalPanel
	default:
		hb.Role = NodeRoleUnknown
		hb.Reason = "role unknown: no authenticated agent evidence and not the configured local node"
		if !n.LastAgentHeartbeat.IsZero() {
			hb.Reason = "legacy agent timestamp without authenticated agent evidence; not trusted for lifecycle"
		}
	}

	switch hb.Role {
	case NodeRoleLocalPanel:
		hb.HeartbeatSource = HeartbeatSourceLocalCollector
		hb.EffectiveAt = n.LastHeartbeat
	case NodeRoleRemoteAgent:
		hb.HeartbeatSource = HeartbeatSourceAuthenticatedAgent
		hb.EffectiveAt = n.LastAgentHeartbeat
	default:
		hb.HeartbeatSource = HeartbeatSourceUnknown
	}
	if !hb.EffectiveAt.IsZero() {
		hb.AgeSeconds = int64(now.Sub(hb.EffectiveAt).Seconds())
		if hb.AgeSeconds < 0 {
			hb.AgeSeconds = 0
		}
	}

	switch hb.Role {
	case NodeRoleLocalPanel, NodeRoleRemoteAgent:
		hb.Stale = hb.EffectiveAt.IsZero() || hb.AgeSeconds > int64(staleAfter.Seconds())
	case NodeRoleConflict:
		hb.Stale = false
	default:
		hb.Stale = false
	}

	hb.CollectorHealthy = strings.EqualFold(strings.TrimSpace(n.CollectorStatus), "running") && !hb.Stale

	// A fresh local observation corrects a stale reason left by a legacy agent timestamp
	// without erasing genuine terminal states.
	terminal := n.Status == NodeStatusActionRequired || n.Status == NodeStatusRollback || n.Status == NodeStatusUpgrading
	if hb.Role == NodeRoleLocalPanel && !hb.Stale && !terminal && n.Status == NodeStatusStale &&
		strings.HasPrefix(strings.TrimSpace(n.StatusReason), "agent heartbeat stale") {
		hb.Status = NodeStatusOnline
		hb.StatusReason = "obsolete agent heartbeat ignored; local collector heartbeat is fresh"
	}
	return hb
}

// HeartbeatSummary is the compact human/JSON view of a resolved node.
type HeartbeatSummary struct {
	NodeID           string    `json:"node_id"`
	Role             string    `json:"role"`
	HeartbeatSource  string    `json:"heartbeat_source"`
	EffectiveAt      time.Time `json:"effective_heartbeat_at,omitempty"`
	AgeSeconds       int64     `json:"heartbeat_age_seconds"`
	Stale            bool      `json:"stale"`
	LocalCollectorAt time.Time `json:"local_collector_heartbeat,omitempty"`
	AgentHeartbeatAt time.Time `json:"authenticated_agent_heartbeat,omitempty"`
	PanelSeenAt      time.Time `json:"panel_seen_at,omitempty"`
	CollectorStatus  string    `json:"collector_status,omitempty"`
	CollectorHealthy bool      `json:"collector_healthy"`
	AgentVersion     string    `json:"agent_version,omitempty"`
	VersionState     string    `json:"version_state"`
	Status           string    `json:"status"`
	StatusReason     string    `json:"status_reason,omitempty"`
	Reason           string    `json:"reason,omitempty"`
}

// Summary projects the resolved heartbeat for CLI/Telegram/JSON rendering.
func (h NodeHeartbeat) Summary() HeartbeatSummary {
	return HeartbeatSummary{
		NodeID: h.NodeID, Role: h.Role, HeartbeatSource: h.HeartbeatSource, EffectiveAt: h.EffectiveAt,
		AgeSeconds: h.AgeSeconds, Stale: h.Stale, LocalCollectorAt: h.LocalCollectorAt,
		AgentHeartbeatAt: h.AgentHeartbeatAt, PanelSeenAt: h.PanelSeenAt, CollectorStatus: h.CollectorStatus,
		CollectorHealthy: h.CollectorHealthy, AgentVersion: h.AgentVersion, VersionState: h.VersionState,
		Status: h.Status, StatusReason: h.StatusReason, Reason: h.Reason,
	}
}
