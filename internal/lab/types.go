// Package lab implements Milestone 3's disabled-by-default, isolated
// laboratory validation foundation.
//
// Nothing in this package may import internal/remediate, internal/mcp,
// internal/xui, internal/subproxy, or internal/tuner. Laboratory runs can never
// access production databases, credentials, inbounds, domains, DNS, or host
// network settings, and lab evidence never receives OperationalEligible=true or
// DeploymentApproved=true.
package lab

import (
	"time"

	"clivpn/internal/benchmark"
	"clivpn/internal/capability"
	"clivpn/internal/profile"
)

// StageName enumerates explicit validation stages across M3 and M4 laboratory runs.
type StageName string

const (
	// Legacy M3 stage names kept for compatibility.
	StageSchemaValidation         StageName = "schema_validation"
	StageBinaryIdentityValidation StageName = "binary_identity_validation"
	StageCoreConfigValidation     StageName = "core_config_validation"
	StageIsolatedStartup          StageName = "isolated_startup"
	StageLocalRuntimeHealth       StageName = "local_runtime_health"
	StageControlledTestFixture    StageName = "controlled_test_fixture"
	StageCleanupVerification      StageName = "cleanup_verification"

	// Milestone 4 12-stage laboratory validation pipeline stages.
	StageArtifactTrust     StageName = "artifact_trust"
	StageIsolationCheck    StageName = "isolation_check"
	StageProfileSchema     StageName = "profile_schema"
	StageConfigRender      StageName = "config_render"
	StageCoreSyntaxCheck   StageName = "core_syntax_check"
	StageProcessStartup    StageName = "process_startup"
	StageListenerReadiness StageName = "listener_readiness"
	StageFunctionalTunnel  StageName = "functional_tunnel"
	StageDownloadGoodput   StageName = "download_goodput"
	StageUploadGoodput     StageName = "upload_goodput"
	StageLatencyJitter     StageName = "latency_jitter"
	StageCleanupAccounting StageName = "cleanup_accounting"
)

// PipelineStageOrder returns the deterministic 12 stages of the Milestone 4 lab pipeline.
func PipelineStageOrder() []StageName {
	return []StageName{
		StageArtifactTrust,
		StageIsolationCheck,
		StageProfileSchema,
		StageConfigRender,
		StageCoreSyntaxCheck,
		StageProcessStartup,
		StageListenerReadiness,
		StageFunctionalTunnel,
		StageDownloadGoodput,
		StageUploadGoodput,
		StageLatencyJitter,
		StageCleanupAccounting,
	}
}

// StageOutcome classifies the exact result of an individual lab stage without
// blurring missing binaries, blocked downstream stages, or synthetic loopback fixtures with real core runtime.
type StageOutcome string

const (
	OutcomePassed                 StageOutcome = "passed"
	OutcomeFailed                 StageOutcome = "failed"
	OutcomeBlocked                StageOutcome = "blocked"
	OutcomeUnavailable            StageOutcome = "unavailable"
	OutcomeNotTested              StageOutcome = "not_tested"
	OutcomeSkipped                StageOutcome = "skipped"
	OutcomeSyntheticFixturePassed StageOutcome = "synthetic_fixture_passed"
)

// ExecutionKind states honestly whether real core execution, synthetic local
// fixture testing, or unavailable runtime occurred.
type ExecutionKind string

const (
	ExecutionRealCoreRuntime       ExecutionKind = "real_core_runtime"
	ExecutionSyntheticLocalFixture ExecutionKind = "synthetic_local_fixture"
	ExecutionRuntimeUnavailable    ExecutionKind = "runtime_unavailable"
)

// RunStatus summarizes the terminal status of a laboratory run.
type RunStatus string

const (
	RunPassed               RunStatus = "PASSED"
	RunSyntheticPassed      RunStatus = "SYNTHETIC_FIXTURE_PASSED"
	RunFailed               RunStatus = "FAILED"
	RunUnavailable          RunStatus = "UNAVAILABLE"
	RunIsolationUnavailable RunStatus = "ISOLATION_UNAVAILABLE"
	RunCanceled             RunStatus = "CANCELED"
)

// Limits imposes hard CPU, time, concurrency, disk/log, and byte bounds on
// every laboratory validation run.
type Limits struct {
	Timeout           time.Duration `json:"timeout"`
	MaxConcurrentRuns int           `json:"max_concurrent_runs"`
	MaxArtifactBytes  int64         `json:"max_artifact_bytes"`
	MaxDownloadBytes  int64         `json:"max_download_bytes"`
	MaxUploadBytes    int64         `json:"max_upload_bytes"`
	MaxLogLines       int           `json:"max_log_lines"`
}

// DefaultLimits returns conservative bounded resource limits for local lab runs.
func DefaultLimits() Limits {
	return Limits{
		Timeout:           15 * time.Second,
		MaxConcurrentRuns: 2,
		MaxArtifactBytes:  4 << 20, // 4 MiB
		MaxDownloadBytes:  1 << 20, // 1 MiB
		MaxUploadBytes:    1 << 20, // 1 MiB
		MaxLogLines:       500,
	}
}

// StageResult records timing, execution semantics, and outcome for one stage.
type StageResult struct {
	Stage         StageName     `json:"stage"`
	Outcome       StageOutcome  `json:"outcome"`
	ExecutionKind ExecutionKind `json:"execution_kind"`
	Details       string        `json:"details,omitempty"`
	Error         string        `json:"error,omitempty"`
	DurationMs    int64         `json:"duration_ms"`
	StartedAt     time.Time     `json:"started_at"`
	CompletedAt   time.Time     `json:"completed_at"`
}

// RunRequest specifies an isolated laboratory validation run against an
// immutable profile revision.
type RunRequest struct {
	LabRunID                 string                      `json:"lab_run_id"`
	ProfileRevision          profile.ProfileRevision     `json:"profile_revision"`
	CoreBinary               capability.BinarySpec       `json:"core_binary"`
	RuntimeArtifact          *capability.RuntimeArtifact `json:"runtime_artifact,omitempty"`
	RequireRealBinary        bool                        `json:"require_real_binary,omitempty"`
	RequireRealRuntime       bool                        `json:"require_real_runtime,omitempty"`
	RunCoreStartCheck        bool                        `json:"run_core_start_check,omitempty"`
	RunFixtureTest           bool                        `json:"run_fixture_test,omitempty"`
	TargetURL                string                      `json:"target_url,omitempty"`
	EndpointID               string                      `json:"endpoint_id,omitempty"`
	ExpectedEndpointInstance string                      `json:"expected_endpoint_instance,omitempty"`
	FixtureToken             string                      `json:"fixture_token,omitempty"`
	FixtureDownloadBytes     int64                       `json:"fixture_download_bytes,omitempty"`
	FixtureUploadBytes       int64                       `json:"fixture_upload_bytes,omitempty"`
	FixtureProbeCount        int                         `json:"fixture_probe_count,omitempty"`
	ArtifactBaseDir          string                      `json:"artifact_base_dir,omitempty"`
	ProductionRoots          []string                    `json:"production_roots,omitempty"`
	WorkloadID               string                      `json:"workload_id,omitempty"`
	WorkloadVersion          string                      `json:"workload_version,omitempty"`
	ExperimentID             string                      `json:"experiment_id,omitempty"`
	ExperimentArm            string                      `json:"experiment_arm,omitempty"`
	PairID                   string                      `json:"pair_id,omitempty"`
	RequestedBy              string                      `json:"requested_by,omitempty"`
	Limits                   Limits                      `json:"limits,omitempty"`
	Now                      time.Time                   `json:"now,omitempty"`
}

// RunResult is the complete auditable outcome of a laboratory validation run.
// OperationalEligible and DeploymentApproved are structurally pinned to false.
type RunResult struct {
	LabRunID               string                      `json:"lab_run_id"`
	ProfileID              string                      `json:"profile_id"`
	ProfileRevision        int                         `json:"profile_revision"`
	ConfigDigest           string                      `json:"config_digest"`
	Status                 RunStatus                   `json:"status"`
	ExecutionKind          ExecutionKind               `json:"execution_kind"`
	IsolationBackend       string                      `json:"isolation_backend,omitempty"`
	RendererVersion        string                      `json:"renderer_version,omitempty"`
	ServerConfigSHA256     string                      `json:"server_config_sha256,omitempty"`
	ClientConfigSHA256     string                      `json:"client_config_sha256,omitempty"`
	MappedFields           []string                    `json:"mapped_fields,omitempty"`
	CoreFamily             capability.CoreFamily       `json:"core_family"`
	CoreVersion            string                      `json:"core_version,omitempty"`
	CoreBinarySHA256       string                      `json:"core_binary_sha256,omitempty"`
	RegistryRevision       string                      `json:"registry_revision,omitempty"`
	RealRuntimeValidated   bool                        `json:"real_runtime_validated"`
	SyntheticFixturePassed bool                        `json:"synthetic_fixture_passed"`
	MeasurementClass       benchmark.MeasurementClass  `json:"measurement_class,omitempty"`
	OperationalEligible    bool                        `json:"operational_eligible"`
	DeploymentApproved     bool                        `json:"deployment_approved"`
	ValidationStages       []StageResult               `json:"validation_stages"`
	ProbeMetrics           *ProbeResult                `json:"probe_metrics,omitempty"`
	ResourceSnapshot       *ResourceSnapshot           `json:"resource_snapshot,omitempty"`
	MTUAssessment          *capability.MTUAssessment   `json:"mtu_assessment,omitempty"`
	Submission             *benchmark.ResultSubmission `json:"submission,omitempty"`
	FailureCategory        string                      `json:"failure_category,omitempty"`
	FailureReason          string                      `json:"failure_reason,omitempty"`
	Details                string                      `json:"details,omitempty"`
	ArtifactDir            string                      `json:"artifact_dir,omitempty"`
	CleanupVerified        bool                        `json:"cleanup_verified"`
	StartedAt              time.Time                   `json:"started_at"`
	CompletedAt            time.Time                   `json:"completed_at"`
}
