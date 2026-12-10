// Package perf builds unified, evidence-based performance intelligence and
// per-inbound quality reports connecting active benchmarks, passive collector
// telemetry, DNS/TLS service probes, host resource headroom, and digital twins.
//
// Passive telemetry is strictly isolated from active benchmark evidence, and
// observed user traffic demand is never treated as maximum server capacity.
package perf

import (
	"time"

	"clivpn/internal/benchmark"
	"clivpn/internal/benchmark/aggregate"
)

// AvailabilityState explicitly distinguishes real measured values (including measured 0)
// from missing, stale, invalid, or unsupported measurements.
type AvailabilityState string

const (
	StateMeasured    AvailabilityState = "measured"
	StateMissing     AvailabilityState = "missing"
	StateStale       AvailabilityState = "stale"
	StateInvalid     AvailabilityState = "invalid"
	StateUnsupported AvailabilityState = "unsupported"
)

// MetricEnvelope satisfies the Phase 4 metric contract: every metric includes
// source, unit, sample count, scope, timestamp, freshness, evidence quality,
// and explicit availability state without ever coercing absent data to zero.
type MetricEnvelope struct {
	Name              string            `json:"name"`
	Source            string            `json:"source"`
	Unit              string            `json:"unit"`
	SampleCount       int               `json:"sample_count"`
	Scope             string            `json:"scope"`
	Timestamp         time.Time         `json:"timestamp,omitempty"`
	Fresh             bool              `json:"fresh"`
	Freshness         string            `json:"freshness"` // fresh | stale | unknown
	EvidenceQuality   string            `json:"evidence_quality"`
	State             AvailabilityState `json:"state"`
	Reason            string            `json:"reason,omitempty"`
	Value             *float64          `json:"value,omitempty"`
	P50               *float64          `json:"p50,omitempty"`
	P95               *float64          `json:"p95,omitempty"`
	P99               *float64          `json:"p99,omitempty"`
	Mean              *float64          `json:"mean,omitempty"`
	IQR               *float64          `json:"iqr,omitempty"`
	MAD               *float64          `json:"mad,omitempty"`
	OutlierCount      int               `json:"outlier_count,omitempty"`
	MisleadingAverage bool              `json:"misleading_average,omitempty"`
	Definition        string            `json:"definition,omitempty"`
}

// ActiveISPBenchmarkView captures strictly active_benchmark evidence for one
// (NodeID, InboundID, ConfigRevision, ISP) cohort.
type ActiveISPBenchmarkView struct {
	ISPFamily           string                   `json:"isp_family"`
	ISPCode             string                   `json:"isp_code"`
	AggregateKey        string                   `json:"aggregate_key"`
	CoverageStatus      benchmark.CoverageStatus `json:"coverage_status"`
	EvidenceQuality     string                   `json:"evidence_quality"`
	OperationalEligible bool                     `json:"operational_eligible"`
	ConfigRevision      string                   `json:"config_revision"`
	EndpointID          string                   `json:"endpoint_id"`
	WorkloadID          string                   `json:"workload_id"`
	Fresh               bool                     `json:"fresh"`
	VerifiedAgents      int                      `json:"verified_agents"`
	IndependentWindows  int                      `json:"independent_windows"`
	CompletedWorkloads  int                      `json:"completed_workloads"`
	FailedWorkloads     int                      `json:"failed_workloads"`
	Attempts            int                      `json:"attempts"`

	DLGoodput          MetricEnvelope `json:"dl_goodput"`
	ULGoodput          MetricEnvelope `json:"ul_goodput"`
	SuccessRate        MetricEnvelope `json:"success_rate"`
	HandshakeLatency   MetricEnvelope `json:"handshake_latency"`
	DisconnectRate     MetricEnvelope `json:"disconnect_rate"`
	EarlyDropRate      MetricEnvelope `json:"early_drop_rate"`
	SessionDuration    MetricEnvelope `json:"session_duration"`
	RTTP50             MetricEnvelope `json:"rtt_p50"`
	RTTP95             MetricEnvelope `json:"rtt_p95"`
	RTTP99             MetricEnvelope `json:"rtt_p99"`
	LoadedLatency      MetricEnvelope `json:"loaded_latency"`
	JitterIPDV         MetricEnvelope `json:"jitter_ipdv"`
	PacketLossRate     MetricEnvelope `json:"packet_loss_rate"`
	RetransmissionRate MetricEnvelope `json:"retransmission_rate"`

	AsymmetryRatio    *float64  `json:"asymmetry_ratio,omitempty"`
	AsymmetricDLUL    bool      `json:"asymmetric_dl_ul,omitempty"`
	MisleadingAverage bool      `json:"misleading_average,omitempty"`
	ObjectiveScore    *float64  `json:"objective_score,omitempty"`
	ObjectiveEligible bool      `json:"objective_eligible"`
	ObjectiveReason   string    `json:"objective_reason,omitempty"`
	LastMeasuredAt    time.Time `json:"last_measured_at,omitempty"`
	Caveats           []string  `json:"caveats,omitempty"`
}

// UDPQualityView separates passive UDP/QUIC/WireGuard quality metrics from TCP
// retransmission telemetry while keeping unsupported UDP loss/jitter explicit.
type UDPQualityView struct {
	Attempts             int               `json:"attempts"`
	OK                   int               `json:"ok"`
	EarlyDrops           int               `json:"early_drops"`
	QUICInitialPkts      int               `json:"quic_initial_pkts"`
	HandshakeSuccessRate MetricEnvelope    `json:"handshake_success_rate"`
	EarlyDisconnectRate  MetricEnvelope    `json:"early_disconnect_rate"`
	LossAndJitterState   AvailabilityState `json:"loss_and_jitter_state"`
	Reason               string            `json:"reason,omitempty"`
}

// PassiveISPTelemetryView captures strictly passive collector observations for one
// (NodeID, InboundID, ISP) over a bounded window, never merged with active benchmarks.
type PassiveISPTelemetryView struct {
	ISPFamily                 string          `json:"isp_family"`
	ISPCode                   string          `json:"isp_code"`
	ASNs                      []uint          `json:"asns,omitempty"`
	WindowCount               int             `json:"window_count"`
	Attempts                  int             `json:"attempts"`
	ActiveFlows               int             `json:"active_flows"`
	Fresh                     bool            `json:"fresh"`
	LastWindowAt              time.Time       `json:"last_window_at,omitempty"`
	ThroughputKind            string          `json:"throughput_kind"` // always observed_passive_demand
	MaxSpeedClaimed           bool            `json:"max_speed_claimed"`
	TCPScopeOnly              bool            `json:"tcp_scope_only"`
	ObservationProvenance     string          `json:"observation_provenance,omitempty"`
	ObservedCollectorNodes    []string        `json:"observed_collector_nodes,omitempty"`
	DLGoodput                 MetricEnvelope  `json:"dl_goodput"`
	ULGoodput                 MetricEnvelope  `json:"ul_goodput"`
	SuccessRate               MetricEnvelope  `json:"success_rate"`
	HandshakeLatency          MetricEnvelope  `json:"handshake_latency"`
	DisconnectRate            MetricEnvelope  `json:"disconnect_rate"`
	EarlyDropRate             MetricEnvelope  `json:"early_drop_rate"`
	SessionDuration           MetricEnvelope  `json:"session_duration"`
	RTTP50                    MetricEnvelope  `json:"rtt_p50"`
	RTTP95                    MetricEnvelope  `json:"rtt_p95"`
	RTTP99                    MetricEnvelope  `json:"rtt_p99"`
	LoadedLatency             MetricEnvelope  `json:"loaded_latency"`
	JitterIPDV                MetricEnvelope  `json:"jitter_ipdv"`
	PacketLossRate            MetricEnvelope  `json:"packet_loss_rate"`
	DLRetransmissionRate      MetricEnvelope  `json:"dl_retransmission_rate"`
	ULRetransmissionRate      MetricEnvelope  `json:"ul_retransmission_rate"`
	UDPQuality                *UDPQualityView `json:"udp_quality,omitempty"`
	ConcurrentConnections     MetricEnvelope  `json:"concurrent_connections"`
	AsymmetryRatio            *float64        `json:"asymmetry_ratio,omitempty"`
	AsymmetricDLUL            bool            `json:"asymmetric_dl_ul,omitempty"`
	MisleadingAverageDetected bool            `json:"misleading_average_detected,omitempty"`
	ObservedDemandNote        string          `json:"observed_demand_note"`
	Caveats                   []string        `json:"caveats,omitempty"`
}

// ServiceProbeSummaryView captures DNS resolution latency and TLS health correlated to an inbound/service.
type ServiceProbeSummaryView struct {
	ServiceID        string         `json:"service_id,omitempty"`
	RecordName       string         `json:"record_name,omitempty"`
	DNSZone          string         `json:"dns_zone,omitempty"`
	DNSResolutionMs  MetricEnvelope `json:"dns_resolution_ms"`
	TLSHealth        MetricEnvelope `json:"tls_health"`
	TLSHandshakeOK   bool           `json:"tls_handshake_ok"`
	TLSCertValid     bool           `json:"tls_cert_valid"`
	TLSCertExpiresAt time.Time      `json:"tls_cert_expires_at,omitempty"`
	TLSDaysRemaining *float64       `json:"tls_days_remaining,omitempty"`
	TLSError         string         `json:"tls_error,omitempty"`
	HTTPHealthOK     bool           `json:"http_health_ok"`
	ObservedAt       time.Time      `json:"observed_at,omitempty"`
}

// NodeCapacityView summarizes Linux procfs host resource pressure and derived available capacity.
type NodeCapacityView struct {
	NodeID                string            `json:"node_id"`
	Online                bool              `json:"online"`
	Overloaded            bool              `json:"overloaded"`
	Severity              string            `json:"severity"`
	OverloadReasons       []string          `json:"overload_reasons,omitempty"`
	MetricFreshness       map[string]string `json:"metric_freshness,omitempty"`
	CPUUtilization        MetricEnvelope    `json:"cpu_utilization"`
	CPUSteal              MetricEnvelope    `json:"cpu_steal"`
	MemoryPressure        MetricEnvelope    `json:"memory_pressure"`
	NetworkUtilization    MetricEnvelope    `json:"network_utilization"`
	NetworkThroughputMbps MetricEnvelope    `json:"network_throughput_mbps"`
	SocketFDPressure      MetricEnvelope    `json:"socket_fd_pressure"`
	SocketsInUse          MetricEnvelope    `json:"sockets_in_use"`
	ConcurrentFlows       MetricEnvelope    `json:"concurrent_flows"`
	AvailableCapacity     MetricEnvelope    `json:"available_capacity"`
	ObservedDemandNote    string            `json:"observed_demand_note"`
}

// ObjectiveAssessment captures Speed vs Gaming evaluation without geographic RTT distortion.
type ObjectiveAssessment struct {
	Objective              string   `json:"objective"` // speed | gaming
	PrimarySource          string   `json:"primary_source"`
	Eligible               bool     `json:"eligible"`
	Score                  *float64 `json:"score,omitempty"`
	Confidence             string   `json:"confidence"`
	NoGeographicRTTPenalty bool     `json:"no_geographic_rtt_penalty"`
	ComparableEndpointID   string   `json:"comparable_endpoint_id,omitempty"`
	Reasons                []string `json:"reasons,omitempty"`
}

// InboundQualityReport is the unified per-inbound performance report exposed to
// Telegram, AI supervision, and diagnostic views.
type InboundQualityReport struct {
	TwinKey                   string                    `json:"twin_key"`
	NodeID                    string                    `json:"node_id"`
	NodeAttribution           string                    `json:"node_attribution,omitempty"`
	NodeAttributionSource     string                    `json:"node_attribution_source,omitempty"`
	ObservedCollectorNodeID   string                    `json:"observed_collector_node_id,omitempty"`
	ObservationProvenance     string                    `json:"observation_provenance,omitempty"`
	OwnershipVerified         bool                      `json:"ownership_verified"`
	InboundID                 int                       `json:"inbound_id"`
	DisplayName               string                    `json:"display_name"`
	OriginalRemark            string                    `json:"original_remark,omitempty"`
	Protocol                  string                    `json:"protocol"`
	Transport                 string                    `json:"transport"`
	Security                  string                    `json:"security"`
	ListenerPort              int                       `json:"listener_port"`
	AdvertisedPort            int                       `json:"advertised_port,omitempty"`
	ConfigRevision            string                    `json:"config_revision"`
	RevisionNumber            int64                     `json:"revision_number,omitempty"`
	ObjectiveClass            string                    `json:"objective_class"` // speed | gaming | unknown
	Enable                    bool                      `json:"enable"`
	PresentUpstream           bool                      `json:"present_upstream"`
	Stale                     bool                      `json:"stale"`
	Protected                 bool                      `json:"protected"`
	Frozen                    bool                      `json:"frozen"`
	PublicHostnames           []string                  `json:"public_hostnames,omitempty"`
	CertSNI                   string                    `json:"cert_sni,omitempty"`
	ServerOverloadDetected    bool                      `json:"server_overload_detected"`
	OverloadReasons           []string                  `json:"overload_reasons,omitempty"`
	NodeCapacity              NodeCapacityView          `json:"node_capacity"`
	ObservedCollectorCapacity *NodeCapacityView         `json:"observed_collector_capacity,omitempty"`
	ServiceProbe              ServiceProbeSummaryView   `json:"service_probe"`
	ActiveOverall             *ActiveISPBenchmarkView   `json:"active_overall,omitempty"`
	ActiveISPs                []ActiveISPBenchmarkView  `json:"active_isps,omitempty"`
	PassiveOverall            *PassiveISPTelemetryView  `json:"passive_overall,omitempty"`
	PassiveISPs               []PassiveISPTelemetryView `json:"passive_isps,omitempty"`
	Objective                 ObjectiveAssessment       `json:"objective"`
	Caveats                   []string                  `json:"caveats,omitempty"`
	DeploymentAuthorized      bool                      `json:"deployment_authorized"` // always false
}

// RouteComparisonVerdict prevents incomplete, stale, overloaded, or unresolved
// measurements from producing an unconditional best-route verdict.
type RouteComparisonVerdict struct {
	Objective         string                 `json:"objective"`
	ISPFamily         string                 `json:"isp_family,omitempty"`
	TargetEndpointID  string                 `json:"target_endpoint_id,omitempty"`
	Verdict           string                 `json:"verdict"` // verified_best | provisional_incomplete | inconclusive
	Reason            string                 `json:"reason,omitempty"`
	IncompleteReasons []string               `json:"incomplete_reasons,omitempty"`
	BestTwinKey       string                 `json:"best_twin_key,omitempty"`
	BestDisplayName   string                 `json:"best_display_name,omitempty"`
	Ranked            []InboundQualityReport `json:"ranked,omitempty"`
}

// AgentHealthSummary summarizes field benchmark agent readiness and failures.
type AgentHealthSummary struct {
	TotalAgents      int      `json:"total_agents"`
	EnrolledAgents   int      `json:"enrolled_agents"`
	OnlineAgents     int      `json:"online_agents"`
	RevokedAgents    int      `json:"revoked_agents"`
	StaleAgents      int      `json:"stale_agents"`
	RecentFailedJobs int      `json:"recent_failed_jobs"`
	Alerts           []string `json:"alerts,omitempty"`
}

// ClusterPerformanceReport bundles per-node resource headroom, per-inbound quality reports,
// and target ISP operational coverage for truthful operators and AI visibility.
type ClusterPerformanceReport struct {
	GeneratedAt       time.Time                     `json:"generated_at"`
	NodeCapacities    []NodeCapacityView            `json:"node_capacities,omitempty"`
	InboundReports    []InboundQualityReport        `json:"inbound_reports,omitempty"`
	TargetISPCoverage []aggregate.ISPCoverageReport `json:"target_isp_coverage,omitempty"`
	AgentHealth       AgentHealthSummary            `json:"agent_health"`
	Caveats           []string                      `json:"caveats,omitempty"`
}
