// Package benchmark provides the Milestone 2 read-only, evidence-driven
// measurement domain: typed workloads, trustworthy metrics, ISP coverage using
// internal/geoip, and strict server-side provenance validation.
//
// Nothing in this package or its subpackages imports internal/remediate,
// internal/mcp, internal/xui, internal/subproxy, or internal/tuner. Benchmark
// code cannot modify production inbounds, credentials, DNS, kernel parameters,
// or subscriptions.
package benchmark

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
	"time"

	"clivpn/internal/optimizer"
)

const (
	// ResultSchemaVersion is the explicit wire and storage schema version for
	// benchmark result submissions.
	ResultSchemaVersion = 1

	// DefaultWorkloadVersion identifies the deterministic Milestone 2 workload
	// protocol.
	DefaultWorkloadVersion = "bench-workload/v1"

	// JitterDefIPDV documents the mean consecutive absolute delay difference
	// jitter metric (RFC 3393 IPDV style). P95 - P50 is never reported as jitter.
	JitterDefIPDV = "ipdv_mean_abs_delta_ms"
)

// EvidenceSource identifies the provenance class of a measurement.
type EvidenceSource string

const (
	SourceActiveBenchmark  EvidenceSource = "active_benchmark"
	SourcePassiveTelemetry EvidenceSource = "passive_telemetry"
	SourceSyntheticDemo    EvidenceSource = "synthetic_demo"
	SourceImportedFixture  EvidenceSource = "imported_test_fixture"
	SourceLabValidation    EvidenceSource = "lab_validation"
)

// Valid reports whether s is a recognized evidence source.
func (s EvidenceSource) Valid() bool {
	switch s {
	case SourceActiveBenchmark, SourcePassiveTelemetry, SourceSyntheticDemo, SourceImportedFixture, SourceLabValidation:
		return true
	default:
		return false
	}
}

// IsOperationalEligible reports whether this evidence source may enter
// operational ISP performance aggregates. Synthetic demos, imported fixtures,
// passive telemetry, and laboratory validations must never be promoted into verified
// operational Iranian ISP evidence.
func (s EvidenceSource) IsOperationalEligible() bool {
	return s == SourceActiveBenchmark
}

// IsLab reports whether this evidence source represents an isolated laboratory
// validation run rather than live operational field traffic.
func (s EvidenceSource) IsLab() bool {
	return s == SourceLabValidation
}

// PathClassification distinguishes how measurement traffic was routed and what
// trust assumptions apply to attribution. Signed job metadata or operator labels
// are NOT cryptographic proof of network traversal.
type PathClassification string

const (
	PathDirect                    PathClassification = "direct_measurement"
	PathUnverified                PathClassification = "path_unverified"
	PathControlledLab             PathClassification = "controlled_lab_path"
	PathOperatorAttested          PathClassification = "operator_attested_path"
	PathEndpointAuthenticated     PathClassification = "endpoint_authenticated_only"
	PathIndependentlyCorroborated PathClassification = "independently_corroborated_path"
)

// Valid reports whether p is a recognized measurement path classification.
func (p PathClassification) Valid() bool {
	switch p {
	case PathDirect, PathUnverified, PathControlledLab, PathOperatorAttested, PathEndpointAuthenticated, PathIndependentlyCorroborated:
		return true
	default:
		return false
	}
}

// TrustAssumption returns an explicit non-overstated statement describing what
// a path classification guarantees and what it does NOT prove.
func (p PathClassification) TrustAssumption() string {
	switch p {
	case PathDirect:
		return "direct measurement from agent without VPN inbound traversal; not attributed to any VPN inbound"
	case PathControlledLab:
		return "isolated local laboratory test path against controlled lab fixture; never operational ISP field evidence"
	case PathOperatorAttested:
		return "operator-attested routing configuration over TLS endpoint; NOT cryptographic proof of intermediate hops"
	case PathEndpointAuthenticated:
		return "endpoint HMAC proof verified destination Bearer authentication only; NOT proof of VPN inbound traversal"
	case PathIndependentlyCorroborated:
		return "operator-attested path corroborated by independent endpoint identity AND inbound traversal proof; NOT full cryptographic hop proof"
	default:
		return "path traversal unverified; legacy or unattributed measurement cannot enter verified inbound evaluation"
	}
}

// MeasurementTrustLevel cleanly separates direct, laboratory, declared,
// endpoint-authenticated-only, independently verified, and unverified evidence.
type MeasurementTrustLevel string

const (
	TrustLevelDirect                MeasurementTrustLevel = "direct"
	TrustLevelLaboratory            MeasurementTrustLevel = "laboratory"
	TrustLevelDeclared              MeasurementTrustLevel = "declared"
	TrustLevelEndpointAuthenticated MeasurementTrustLevel = "endpoint_authenticated_only"
	TrustLevelIndependentlyVerified MeasurementTrustLevel = "independently_verified"
	TrustLevelUnverified            MeasurementTrustLevel = "unverified"
)

// Valid reports whether t is a known trust level.
func (t MeasurementTrustLevel) Valid() bool {
	switch t {
	case TrustLevelDirect, TrustLevelLaboratory, TrustLevelDeclared, TrustLevelEndpointAuthenticated, TrustLevelIndependentlyVerified, TrustLevelUnverified:
		return true
	default:
		return false
	}
}

// DeriveTrustLevel maps evidence source and path classification to an explicit trust tier.
func DeriveTrustLevel(source EvidenceSource, path PathClassification) MeasurementTrustLevel {
	if source == SourceLabValidation || path == PathControlledLab {
		return TrustLevelLaboratory
	}
	if !source.IsOperationalEligible() {
		return TrustLevelUnverified
	}
	switch path {
	case PathIndependentlyCorroborated:
		return TrustLevelIndependentlyVerified
	case PathOperatorAttested:
		return TrustLevelDeclared
	case PathEndpointAuthenticated:
		return TrustLevelEndpointAuthenticated
	case PathDirect:
		return TrustLevelDirect
	default:
		return TrustLevelUnverified
	}
}

// TrustLevelRank returns a deterministic comparison order from least trusted (0)
// to highest independent operational verification (5).
func TrustLevelRank(t MeasurementTrustLevel) int {
	switch t {
	case TrustLevelIndependentlyVerified:
		return 5
	case TrustLevelDeclared:
		return 4
	case TrustLevelEndpointAuthenticated:
		return 3
	case TrustLevelLaboratory:
		return 2
	case TrustLevelDirect:
		return 1
	default:
		return 0
	}
}

// MeasurementClass distinguishes short functional smoke tests from sustained
// steady-state performance benchmarks and pure latency probes.
type MeasurementClass string

const (
	ClassFunctionalSmoke    MeasurementClass = "functional_smoke"
	ClassSustainedBenchmark MeasurementClass = "sustained_benchmark"
	ClassLatencyProbe       MeasurementClass = "latency_probe"
)

// Valid reports whether c is a recognized measurement class.
func (c MeasurementClass) Valid() bool {
	switch c {
	case ClassFunctionalSmoke, ClassSustainedBenchmark, ClassLatencyProbe:
		return true
	default:
		return false
	}
}

const (
	MinSustainedWarmupMs   int64 = 500
	MinSustainedDurationMs int64 = 3000
	MinSustainedBytes      int64 = 1 << 20
)

// ClassifyMeasurement classifies a submission as latency_probe,
// sustained_benchmark, or functional_smoke based on actual warmup, duration, and bytes.
func ClassifyMeasurement(sub ResultSubmission) MeasurementClass {
	if sub.DLTransferredBytes == 0 && sub.ULTransferredBytes == 0 && sub.DLAttemptedBytes == 0 && sub.ULAttemptedBytes == 0 && sub.Attempts > 0 {
		return ClassLatencyProbe
	}
	hasWarmup := sub.WarmupMs >= MinSustainedWarmupMs
	hasDuration := sub.DLDurationMs >= MinSustainedDurationMs || sub.ULDurationMs >= MinSustainedDurationMs
	hasBytes := sub.DLTransferredBytes >= MinSustainedBytes || sub.ULTransferredBytes >= MinSustainedBytes
	if hasWarmup && hasDuration && hasBytes {
		return ClassSustainedBenchmark
	}
	return ClassFunctionalSmoke
}

// EligibleForInboundOperational reports whether this path classification can be
// used for inbound-specific operational ISP evaluation.
func (p PathClassification) EligibleForInboundOperational() bool {
	return p == PathOperatorAttested || p == PathIndependentlyCorroborated
}

// JobKind is the closed set of permitted benchmark job types. Agents never
// accept arbitrary commands from the panel.
type JobKind string

const (
	JobDownload      JobKind = "download"
	JobUpload        JobKind = "upload"
	JobRTT           JobKind = "rtt"
	JobCombinedSpeed JobKind = "combined_speed"
	JobGamingQuality JobKind = "gaming_quality"
)

// Valid reports whether k is one of the predefined benchmark job kinds.
func (k JobKind) Valid() bool {
	switch k {
	case JobDownload, JobUpload, JobRTT, JobCombinedSpeed, JobGamingQuality:
		return true
	default:
		return false
	}
}

// AccessType describes the agent's network access medium when explicitly
// verified. AccessType is never guessed from ISP name alone.
type AccessType string

const (
	AccessUnknown        AccessType = "unknown"
	AccessMobile         AccessType = "mobile"
	AccessFixedBroadband AccessType = "fixed_broadband"
	AccessFiber          AccessType = "fiber"
	AccessDSL            AccessType = "dsl"
	AccessDatacenterVPS  AccessType = "datacenter_vps"
)

// GoodputKind explicitly distinguishes measurement layer semantics.
type GoodputKind string

const (
	GoodputApplication     GoodputKind = "application_goodput"
	GoodputTCPEstimate     GoodputKind = "tcp_throughput_estimate"
	GoodputWireTraffic     GoodputKind = "wire_traffic"
	GoodputPassiveObserved GoodputKind = "passive_observed_rate"
)

// CoverageStatus describes ISP-level evidence completeness.
type CoverageStatus string

const (
	CoverageInsufficient       CoverageStatus = "INSUFFICIENT_EVIDENCE"
	CoverageSingleAgentLimited CoverageStatus = "LIMITED_SINGLE_AGENT"
	CoverageMultiAgentPartial  CoverageStatus = "PARTIAL_COVERAGE"
	CoverageVerified           CoverageStatus = "VERIFIED_COVERAGE"
)

// JobParams defines bounded resource parameters for a predefined benchmark job.
type JobParams struct {
	DownloadBytes     int64 `json:"download_bytes,omitempty"`
	UploadBytes       int64 `json:"upload_bytes,omitempty"`
	WarmupMs          int64 `json:"warmup_ms,omitempty"`
	MeasureDurationMs int64 `json:"measure_duration_ms,omitempty"`
	ProbeCount        int   `json:"probe_count,omitempty"`
	Parallelism       int   `json:"parallelism,omitempty"`
	MeasureLoadedRTT  bool  `json:"measure_loaded_rtt,omitempty"`
	TimeoutMs         int64 `json:"timeout_ms,omitempty"`
}

// AttemptRecord captures one individual probe or transfer attempt inside a job.
type AttemptRecord struct {
	AttemptID        string    `json:"attempt_id"`
	Seq              int       `json:"seq"`
	Direction        string    `json:"direction"` // download | upload | rtt
	AttemptedBytes   int64     `json:"attempted_bytes,omitempty"`
	TransferredBytes int64     `json:"transferred_bytes,omitempty"`
	WarmupMs         int64     `json:"warmup_ms,omitempty"`
	DurationMs       int64     `json:"duration_ms,omitempty"`
	ConnectMs        float64   `json:"connect_ms,omitempty"`
	RTTMs            float64   `json:"rtt_ms,omitempty"`
	GoodputMbps      float64   `json:"goodput_mbps,omitempty"`
	Succeeded        bool      `json:"succeeded"`
	TimedOut         bool      `json:"timed_out,omitempty"`
	ConnectFailed    bool      `json:"connect_failed,omitempty"`
	Interrupted      bool      `json:"interrupted,omitempty"`
	ErrorCode        string    `json:"error_code,omitempty"`
	RecordedAt       time.Time `json:"recorded_at"`
}

// ResultSubmission is the versioned measurement submission sent by an agent.
// Server-side validation treats client values as untrusted claims to be verified.
type ResultSubmission struct {
	SchemaVersion   int            `json:"schema_version"`
	ResultID        string         `json:"result_id"`
	JobID           string         `json:"job_id"`
	LeaseToken      string         `json:"lease_token,omitempty"`
	AgentID         string         `json:"agent_id"`
	EndpointID      string         `json:"endpoint_id"`
	EvidenceSource  EvidenceSource `json:"evidence_source"`
	GoodputKind     GoodputKind    `json:"goodput_kind"`
	NodeID          string         `json:"node_id,omitempty"`
	InboundID       int            `json:"inbound_id,omitempty"`
	ConfigRevision  string         `json:"config_revision,omitempty"`
	Protocol        string         `json:"protocol,omitempty"`
	Transport       string         `json:"transport,omitempty"`
	Security        string         `json:"security,omitempty"`
	CoreVersion     string         `json:"core_version,omitempty"`
	ClientVersion   string         `json:"client_version,omitempty"`
	WorkloadID      string         `json:"workload_id"`
	WorkloadVersion string         `json:"workload_version"`
	Region          string         `json:"region,omitempty"`
	AccessType      AccessType     `json:"access_type,omitempty"`
	ExperimentID    string         `json:"experiment_id,omitempty"`
	ExperimentArm   string         `json:"experiment_arm,omitempty"`
	PairID          string         `json:"pair_id,omitempty"`

	PathClassification   PathClassification    `json:"path_classification,omitempty"`
	TrustLevel           MeasurementTrustLevel `json:"trust_level,omitempty"`
	MeasurementClass     MeasurementClass      `json:"measurement_class,omitempty"`
	AgentNetworkIdentity string                `json:"agent_network_identity,omitempty"`
	DestinationIdentity  string                `json:"destination_identity,omitempty"`
	EndpointInstanceID   string                `json:"endpoint_instance_id,omitempty"`
	ConnectionContext    string                `json:"connection_context,omitempty"`
	CorroborationToken   string                `json:"corroboration_token,omitempty"`
	TraversalProofToken  string                `json:"traversal_proof_token,omitempty"`
	ObservedEgressHash   string                `json:"observed_egress_hash,omitempty"`

	LabRunID         string   `json:"lab_run_id,omitempty"`
	ProfileID        string   `json:"profile_id,omitempty"`
	ProfileRevision  int      `json:"profile_revision,omitempty"`
	CoreBinarySHA256 string   `json:"core_binary_sha256,omitempty"`
	RegistryRevision string   `json:"registry_revision,omitempty"`
	ValidationStages []string `json:"validation_stages,omitempty"`

	MeasuredAt   time.Time `json:"measured_at"`
	WindowStart  time.Time `json:"window_start"`
	WindowEnd    time.Time `json:"window_end"`
	WarmupMs     int64     `json:"warmup_ms"`
	DurationMs   int64     `json:"duration_ms"`
	Parallelism  int       `json:"parallelism"`
	CancelReason string    `json:"cancel_reason,omitempty"`

	Attempts        int              `json:"attempts"`
	Successes       int              `json:"successes"`
	Failures        int              `json:"failures"`
	Timeouts        int              `json:"timeouts"`
	ConnectFailures int              `json:"connect_failures"`
	Interrupted     int              `json:"interrupted"`
	Completed       int              `json:"completed"`
	SuccessRate     optimizer.Metric `json:"success_rate"`

	DLAttemptedBytes   int64            `json:"dl_attempted_bytes"`
	DLTransferredBytes int64            `json:"dl_transferred_bytes"`
	DLDurationMs       int64            `json:"dl_duration_ms"`
	DLGoodputMbps      optimizer.Metric `json:"dl_goodput_mbps"`

	ULAttemptedBytes   int64            `json:"ul_attempted_bytes"`
	ULTransferredBytes int64            `json:"ul_transferred_bytes"`
	ULDurationMs       int64            `json:"ul_duration_ms"`
	ULGoodputMbps      optimizer.Metric `json:"ul_goodput_mbps"`

	WarmupBytes        int64 `json:"warmup_bytes,omitempty"`
	ProbeBytes         int64 `json:"probe_bytes,omitempty"`
	InterruptedBytes   int64 `json:"interrupted_bytes,omitempty"`
	EstimatedWireBytes int64 `json:"estimated_wire_bytes,omitempty"`

	ConnectMs          optimizer.Metric `json:"connect_ms"`
	RTTP50Ms           optimizer.Metric `json:"rtt_p50_ms"`
	RTTP95Ms           optimizer.Metric `json:"rtt_p95_ms"`
	RTTP99Ms           optimizer.Metric `json:"rtt_p99_ms"`
	LoadedRTTMs        optimizer.Metric `json:"loaded_rtt_ms"`
	JitterMs           optimizer.Metric `json:"jitter_ms"`
	JitterDefinition   string           `json:"jitter_definition,omitempty"`
	PacketLossRate     optimizer.Metric `json:"packet_loss_rate"`
	RetransmissionRate optimizer.Metric `json:"retransmission_rate"`

	AttemptRecords []AttemptRecord `json:"attempt_records,omitempty"`
	PayloadSHA256  string          `json:"payload_sha256,omitempty"`
}

// CanonicalPayloadHash computes a deterministic SHA-256 hex digest over the
// submission contents (excluding PayloadSHA256 itself) for idempotency checks.
func (s ResultSubmission) CanonicalPayloadHash() string {
	clone := s
	clone.PayloadSHA256 = ""
	raw, err := json.Marshal(clone)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

// CleanText trims whitespace from label fields.
func CleanText(s string) string {
	return strings.TrimSpace(s)
}
