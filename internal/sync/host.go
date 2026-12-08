package sync

import (
	"runtime"
	gosync "sync"
	"time"
)

// HostMetricsSnapshot captures genuine OS/host resource and network telemetry.
// Nil pointer fields represent unmeasured/missing or unsupported metrics rather than zeros.
type HostMetricsSnapshot struct {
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

// HostSampler samples host CPU, steal, memory, FD/socket, and network rates across calls.
type HostSampler struct {
	mu      gosync.Mutex
	iface   string
	hasPrev bool
	prevAt  time.Time
	prevCPU procCPUJiffies
	prevNet procNetCounters
}

type procCPUJiffies struct {
	user, nice, system, idle, iowait, irq, softirq, steal uint64
}

func (c procCPUJiffies) total() uint64 {
	return c.user + c.nice + c.system + c.idle + c.iowait + c.irq + c.softirq + c.steal
}

func (c procCPUJiffies) active() uint64 {
	return c.user + c.nice + c.system + c.irq + c.softirq + c.steal
}

type procNetCounters struct {
	rxBytes uint64
	txBytes uint64
	ifaces  []string
}

// NewHostSampler constructs a stateful host telemetry sampler optionally pinned to iface.
func NewHostSampler(iface string) *HostSampler {
	return &HostSampler{iface: iface}
}

// Sample reads current OS resource telemetry. Instant rate/utilization fields remain nil
// until two delta samples are available (or if the host OS does not expose procfs metrics).
func (s *HostSampler) Sample(now time.Time) HostMetricsSnapshot {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	return s.sampleOS(now.UTC())
}

func unsupportedSnapshot(now time.Time) HostMetricsSnapshot {
	return HostMetricsSnapshot{
		CollectedAt: now,
		Source:      "unsupported_os",
		OS:          runtime.GOOS + "/" + runtime.GOARCH,
		CPUCores:    runtime.NumCPU(),
	}
}
