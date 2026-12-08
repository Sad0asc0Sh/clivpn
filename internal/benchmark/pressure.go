package benchmark

import (
	"encoding/json"
	"fmt"
	"math"
	"strings"
	"time"

	"clivpn/internal/storage"
)

// ResourcePressureThresholds defines production node safety bounds above which
// synthetic active benchmark tests must be stopped or deferred so user traffic
// is never impacted.
type ResourcePressureThresholds struct {
	MaxCPUPercent      float64
	MaxCPUStealPercent float64
	MaxMemoryPercent   float64
	MaxFDUsageRatio    float64
	MaxNetUtilPercent  float64
	MaxHeartbeatAge    time.Duration
}

// DefaultResourcePressureThresholds returns conservative production safety bounds.
func DefaultResourcePressureThresholds() ResourcePressureThresholds {
	return ResourcePressureThresholds{
		MaxCPUPercent:      85.0,
		MaxCPUStealPercent: 15.0,
		MaxMemoryPercent:   90.0,
		MaxFDUsageRatio:    0.85,
		MaxNetUtilPercent:  85.0,
		MaxHeartbeatAge:    5 * time.Minute,
	}
}

// NodeHostMetrics mirrors non-secret OS resource metrics persisted inside storage.Node.HealthJSON.
type NodeHostMetrics struct {
	CollectedAt      time.Time `json:"collected_at"`
	Source           string    `json:"source"`
	OS               string    `json:"os"`
	CPUPercent       *float64  `json:"cpu_percent,omitempty"`
	CPUStealPercent  *float64  `json:"cpu_steal_percent,omitempty"`
	CPUCores         int       `json:"cpu_cores,omitempty"`
	LoadAvg1m        *float64  `json:"load_avg_1m,omitempty"`
	MemoryPercent    *float64  `json:"memory_percent,omitempty"`
	SwapPercent      *float64  `json:"swap_percent,omitempty"`
	SystemFDUsed     *int64    `json:"system_fd_used,omitempty"`
	SystemFDMax      *int64    `json:"system_fd_max,omitempty"`
	FDUsageRatio     *float64  `json:"fd_usage_ratio,omitempty"`
	ProcessFDCount   *int      `json:"process_fd_count,omitempty"`
	ProcessFDLimit   *int64    `json:"process_fd_limit,omitempty"`
	SocketsInUse     *int      `json:"sockets_in_use,omitempty"`
	TCPAlloc         *int      `json:"tcp_alloc,omitempty"`
	TCPTimeWait      *int      `json:"tcp_time_wait,omitempty"`
	UDPInUse         *int      `json:"udp_in_use,omitempty"`
	NetRxMbps        *float64  `json:"net_rx_mbps,omitempty"`
	NetTxMbps        *float64  `json:"net_tx_mbps,omitempty"`
	NetTotalMbps     *float64  `json:"net_total_mbps,omitempty"`
	NetLinkSpeedMbps *float64  `json:"net_link_speed_mbps,omitempty"`
	NetUtilPercent   *float64  `json:"net_util_percent,omitempty"`
	ConcurrentFlows  int       `json:"concurrent_flows,omitempty"`
	ConcurrentKnown  bool      `json:"concurrent_known,omitempty"`
}

// NodePressureStatus summarizes host resource pressure and derived available capacity headroom.
type NodePressureStatus struct {
	NodeID             string           `json:"node_id"`
	Online             bool             `json:"online"`
	Fresh              bool             `json:"fresh"`
	ObservedAt         time.Time        `json:"observed_at,omitempty"`
	HostMetricsPresent bool             `json:"host_metrics_present"`
	Source             string           `json:"source,omitempty"`
	OS                 string           `json:"os,omitempty"`
	Host               *NodeHostMetrics `json:"host,omitempty"`
	Overloaded         bool             `json:"overloaded"`
	Severity           string           `json:"severity"` // normal | elevated | overloaded | stale | unknown | unsupported
	Reasons            []string         `json:"reasons,omitempty"`
	AvailableHeadroom  *float64         `json:"available_headroom,omitempty"` // 0..1 fraction derived strictly from resource limits
	HeadroomState      string           `json:"headroom_state"`               // measured | stale | missing | unsupported | invalid
	HeadroomReason     string           `json:"headroom_reason,omitempty"`
}

// ParseNodeHostMetrics extracts embedded host_metrics from storage.Node.HealthJSON.
func ParseNodeHostMetrics(n storage.Node) (*NodeHostMetrics, bool) {
	raw := strings.TrimSpace(n.HealthJSON)
	if raw == "" {
		return nil, false
	}
	var env struct {
		HostMetrics *NodeHostMetrics `json:"host_metrics"`
	}
	if err := json.Unmarshal([]byte(raw), &env); err == nil && env.HostMetrics != nil {
		return env.HostMetrics, true
	}
	var direct NodeHostMetrics
	if err := json.Unmarshal([]byte(raw), &direct); err == nil && (direct.Source != "" || direct.CPUPercent != nil || direct.MemoryPercent != nil || direct.FDUsageRatio != nil) {
		return &direct, true
	}
	return nil, false
}

func isValidPctPtr(p *float64) bool {
	if p == nil {
		return true
	}
	return !math.IsNaN(*p) && !math.IsInf(*p, 0) && *p >= 0 && *p <= 100
}

func isValidRatioPtr(p *float64) bool {
	if p == nil {
		return true
	}
	return !math.IsNaN(*p) && !math.IsInf(*p, 0) && *p >= 0 && *p <= 1
}

// AssessNodeResourcePressure evaluates production node resource saturation and headroom.
// Missing, stale, or unsupported host metrics never manufacture a fake zero load or 100% capacity.
func AssessNodeResourcePressure(n storage.Node, now time.Time, th ResourcePressureThresholds) NodePressureStatus {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	def := DefaultResourcePressureThresholds()
	if th.MaxCPUPercent <= 0 {
		th.MaxCPUPercent = def.MaxCPUPercent
	}
	if th.MaxCPUStealPercent <= 0 {
		th.MaxCPUStealPercent = def.MaxCPUStealPercent
	}
	if th.MaxMemoryPercent <= 0 {
		th.MaxMemoryPercent = def.MaxMemoryPercent
	}
	if th.MaxFDUsageRatio <= 0 {
		th.MaxFDUsageRatio = def.MaxFDUsageRatio
	}
	if th.MaxNetUtilPercent <= 0 {
		th.MaxNetUtilPercent = def.MaxNetUtilPercent
	}
	if th.MaxHeartbeatAge <= 0 {
		th.MaxHeartbeatAge = def.MaxHeartbeatAge
	}

	out := NodePressureStatus{
		NodeID:        n.ID,
		Online:        n.Online,
		Severity:      "unknown",
		HeadroomState: "missing",
	}

	obsAt := n.LastAgentHeartbeat
	if obsAt.IsZero() {
		obsAt = n.LastHeartbeat
	}
	hm, ok := ParseNodeHostMetrics(n)
	if !ok || hm == nil {
		out.ObservedAt = obsAt
		if !obsAt.IsZero() && now.Sub(obsAt) > th.MaxHeartbeatAge {
			out.Severity = "stale"
			out.HeadroomState = "stale"
			out.HeadroomReason = "node_heartbeat_stale"
		} else {
			out.HeadroomReason = "host_metrics_not_reported"
		}
		return out
	}

	if !hm.CollectedAt.IsZero() {
		obsAt = hm.CollectedAt
	}
	out.ObservedAt = obsAt
	out.HostMetricsPresent = true
	out.Source = hm.Source
	out.OS = hm.OS
	out.Host = hm

	if hm.Source == "unsupported_os" {
		out.Severity = "unsupported"
		out.HeadroomState = "unsupported"
		out.HeadroomReason = "host_procfs_unsupported_on_os"
		return out
	}

	if obsAt.IsZero() || now.After(obsAt.Add(th.MaxHeartbeatAge)) || obsAt.After(now.Add(2*time.Minute)) {
		out.Fresh = false
		out.Severity = "stale"
		out.HeadroomState = "stale"
		out.HeadroomReason = "host_metrics_stale_or_future"
		return out
	}
	out.Fresh = true

	if !isValidPctPtr(hm.CPUPercent) || !isValidPctPtr(hm.CPUStealPercent) || !isValidPctPtr(hm.MemoryPercent) || !isValidRatioPtr(hm.FDUsageRatio) || !isValidPctPtr(hm.NetUtilPercent) {
		out.Severity = "invalid"
		out.HeadroomState = "invalid"
		out.HeadroomReason = "malformed_host_resource_metric"
		out.Overloaded = true
		out.Reasons = append(out.Reasons, "malformed_host_resource_metric")
		return out
	}

	if hm.CPUPercent != nil && *hm.CPUPercent >= th.MaxCPUPercent {
		out.Overloaded = true
		out.Reasons = append(out.Reasons, fmt.Sprintf("cpu_utilization_high:%.1f%%>=%.0f%%", *hm.CPUPercent, th.MaxCPUPercent))
	}
	if hm.CPUStealPercent != nil && *hm.CPUStealPercent >= th.MaxCPUStealPercent {
		out.Overloaded = true
		out.Reasons = append(out.Reasons, fmt.Sprintf("cpu_steal_high:%.1f%%>=%.0f%%", *hm.CPUStealPercent, th.MaxCPUStealPercent))
	}
	if hm.MemoryPercent != nil && *hm.MemoryPercent >= th.MaxMemoryPercent {
		out.Overloaded = true
		out.Reasons = append(out.Reasons, fmt.Sprintf("memory_pressure_high:%.1f%%>=%.0f%%", *hm.MemoryPercent, th.MaxMemoryPercent))
	}
	if hm.FDUsageRatio != nil && *hm.FDUsageRatio >= th.MaxFDUsageRatio {
		out.Overloaded = true
		out.Reasons = append(out.Reasons, fmt.Sprintf("fd_pressure_high:%.2f>=%.2f", *hm.FDUsageRatio, th.MaxFDUsageRatio))
	}
	if hm.NetUtilPercent != nil && *hm.NetUtilPercent >= th.MaxNetUtilPercent {
		out.Overloaded = true
		out.Reasons = append(out.Reasons, fmt.Sprintf("network_utilization_high:%.1f%%>=%.0f%%", *hm.NetUtilPercent, th.MaxNetUtilPercent))
	}

	if !out.Overloaded {
		if (hm.CPUPercent != nil && *hm.CPUPercent >= th.MaxCPUPercent*0.85) ||
			(hm.MemoryPercent != nil && *hm.MemoryPercent >= th.MaxMemoryPercent*0.90) ||
			(hm.FDUsageRatio != nil && *hm.FDUsageRatio >= th.MaxFDUsageRatio*0.85) ||
			(hm.CPUStealPercent != nil && *hm.CPUStealPercent >= th.MaxCPUStealPercent*0.75) {
			out.Severity = "elevated"
		} else {
			out.Severity = "normal"
		}
	} else {
		out.Severity = "overloaded"
	}

	// Derive available server capacity headroom strictly from measured resource limits,
	// NEVER from passive user traffic volume. Require CPU + Memory (minimum resource dimensions).
	if hm.CPUPercent != nil && hm.MemoryPercent != nil {
		minHeadroom := 1.0 - (*hm.CPUPercent / 100.0)
		memHead := 1.0 - (*hm.MemoryPercent / 100.0)
		if memHead < minHeadroom {
			minHeadroom = memHead
		}
		if hm.FDUsageRatio != nil {
			fdHead := 1.0 - *hm.FDUsageRatio
			if fdHead < minHeadroom {
				minHeadroom = fdHead
			}
		}
		if hm.CPUStealPercent != nil {
			// Hypervisor steal rapidly compresses usable capacity above 20% steal.
			stealHead := 1.0 - math.Min(1.0, *hm.CPUStealPercent/25.0)
			if stealHead < minHeadroom {
				minHeadroom = stealHead
			}
		}
		if hm.NetUtilPercent != nil {
			netHead := 1.0 - (*hm.NetUtilPercent / 100.0)
			if netHead < minHeadroom {
				minHeadroom = netHead
			}
		}
		if minHeadroom < 0 {
			minHeadroom = 0
		}
		if minHeadroom > 1 {
			minHeadroom = 1
		}
		out.AvailableHeadroom = &minHeadroom
		out.HeadroomState = "measured"
	} else {
		out.HeadroomState = "missing"
		out.HeadroomReason = "cpu_or_memory_delta_not_yet_measured"
	}
	return out
}

// AssessClusterPressure evaluates all stored nodes and reports whether a specific target node
// (or any active node when targetNodeID=="") is under production resource pressure.
func AssessClusterPressure(nodes []storage.Node, targetNodeID string, now time.Time, th ResourcePressureThresholds) ([]NodePressureStatus, bool, []string) {
	statuses := make([]NodePressureStatus, 0, len(nodes))
	targetOverloaded := false
	var reasons []string
	targetNodeID = strings.TrimSpace(targetNodeID)
	for _, n := range nodes {
		st := AssessNodeResourcePressure(n, now, th)
		statuses = append(statuses, st)
		if !st.Overloaded {
			continue
		}
		if targetNodeID == "" || n.ID == targetNodeID {
			targetOverloaded = true
			for _, r := range st.Reasons {
				reasons = append(reasons, fmt.Sprintf("%s:%s", n.ID, r))
			}
		}
	}
	return statuses, targetOverloaded, reasons
}
