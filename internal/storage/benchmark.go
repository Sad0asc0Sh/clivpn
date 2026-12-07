package storage

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strings"
	"time"
)

// ErrConflict indicates a duplicate/conflicting record (e.g. different payload
// submitted for an existing result_id, or duplicate active job dedupe key).
var ErrConflict = errors.New("storage conflict")

// BenchmarkAgent represents an authorized measurement agent registered with the
// panel. Credentials are stored strictly as SHA-256 hashes (TokenHash).
type BenchmarkAgent struct {
	AgentID            string    `json:"agent_id"`
	Name               string    `json:"name"`
	TokenHash          string    `json:"-"`
	TokenKeyID         string    `json:"token_key_id"`
	EnrollmentStatus   string    `json:"enrollment_status"` // enrolled | pending | revoked
	ExpectedISP        string    `json:"expected_isp"`
	ExpectedASN        uint      `json:"expected_asn"`
	ObservedISP        string    `json:"observed_isp"`
	ObservedASN        uint      `json:"observed_asn"`
	ObservedCountry    string    `json:"observed_country"`
	ObservedRegion     string    `json:"observed_region"`
	Region             string    `json:"region"`
	AccessType         string    `json:"access_type"`
	AccessTypeVerified bool      `json:"access_type_verified"`
	AgentVersion       string    `json:"agent_version"`
	Capabilities       []string  `json:"capabilities"`
	LastHeartbeat      time.Time `json:"last_heartbeat"`
	RevokedAt          time.Time `json:"revoked_at,omitempty"`
	RevokedReason      string    `json:"revoked_reason,omitempty"`
	CreatedAt          time.Time `json:"created_at"`
	UpdatedAt          time.Time `json:"updated_at"`
}

// BenchmarkEndpoint is one allowlisted operator-controlled benchmark target.
type BenchmarkEndpoint struct {
	EndpointID              string    `json:"endpoint_id"`
	BaseURL                 string    `json:"base_url"`
	Purpose                 string    `json:"purpose"` // speed | gaming | both
	Region                  string    `json:"region"`
	NodeID                  string    `json:"node_id"`
	AuthoritativeInstanceID string    `json:"authoritative_instance_id,omitempty"`
	Enabled                 bool      `json:"enabled"`
	MaxConcurrency          int       `json:"max_concurrency"`
	MaxDownloadMB           int       `json:"max_download_mb"`
	MaxUploadMB             int       `json:"max_upload_mb"`
	DailyBudgetMB           int       `json:"daily_budget_mb"`
	CreatedAt               time.Time `json:"created_at"`
	UpdatedAt               time.Time `json:"updated_at"`
}

// BenchmarkJob is one durable scheduled or manual benchmark job.
type BenchmarkJob struct {
	JobID             string    `json:"job_id"`
	DedupeKey         string    `json:"dedupe_key,omitempty"`
	AgentID           string    `json:"agent_id"`
	EndpointID        string    `json:"endpoint_id"`
	NodeID            string    `json:"node_id"`
	InboundID         int       `json:"inbound_id"`
	ConfigRevision    string    `json:"config_revision"`
	Protocol          string    `json:"protocol"`
	Transport         string    `json:"transport"`
	Security          string    `json:"security"`
	JobKind           string    `json:"job_kind"`
	WorkloadID        string    `json:"workload_id"`
	WorkloadVersion   string    `json:"workload_version"`
	CoreVersion       string    `json:"core_version,omitempty"`
	ClientVersion     string    `json:"client_version,omitempty"`
	ExpectedPathClass string    `json:"expected_path_class,omitempty"`
	AllowMultiResult  bool      `json:"allow_multi_result,omitempty"`
	ParamsJSON        string    `json:"params_json"`
	ExperimentID      string    `json:"experiment_id,omitempty"`
	ExperimentArm     string    `json:"experiment_arm,omitempty"`
	PairID            string    `json:"pair_id,omitempty"`
	State             string    `json:"state"` // pending | leased | running | completed | failed | cancelled | expired
	ByteBudget        int64     `json:"byte_budget"`
	BytesUsed         int64     `json:"bytes_used"`
	RetryCount        int       `json:"retry_count"`
	MaxRetries        int       `json:"max_retries"`
	LeaseToken        string    `json:"lease_token,omitempty"`
	CreatedAt         time.Time `json:"created_at"`
	ScheduledAt       time.Time `json:"scheduled_at,omitempty"`
	StartedAt         time.Time `json:"started_at,omitempty"`
	FinishedAt        time.Time `json:"finished_at,omitempty"`
	ExpiresAt         time.Time `json:"expires_at,omitempty"`
	ErrorDetail       string    `json:"error_detail,omitempty"`
	CreatedBy         string    `json:"created_by,omitempty"`
}

// BenchmarkAttemptRecord is one individual probe or transfer attempt inside a result.
type BenchmarkAttemptRecord struct {
	AttemptID        string    `json:"attempt_id"`
	ResultID         string    `json:"result_id"`
	JobID            string    `json:"job_id"`
	Seq              int       `json:"seq"`
	Direction        string    `json:"direction"`
	AttemptedBytes   int64     `json:"attempted_bytes"`
	TransferredBytes int64     `json:"transferred_bytes"`
	WarmupMs         int64     `json:"warmup_ms"`
	DurationMs       int64     `json:"duration_ms"`
	ConnectMs        float64   `json:"connect_ms"`
	RTTMs            float64   `json:"rtt_ms"`
	GoodputMbps      float64   `json:"goodput_mbps"`
	Succeeded        bool      `json:"succeeded"`
	TimedOut         bool      `json:"timed_out"`
	ConnectFailed    bool      `json:"connect_failed"`
	Interrupted      bool      `json:"interrupted"`
	ErrorCode        string    `json:"error_code,omitempty"`
	RecordedAt       time.Time `json:"recorded_at"`
}

// BenchmarkResultRecord stores one server-validated benchmark result with
// explicit metric states and provenance. It never holds inbound snapshots.
type BenchmarkResultRecord struct {
	ResultID             string    `json:"result_id"`
	JobID                string    `json:"job_id"`
	LeaseToken           string    `json:"lease_token,omitempty"`
	AgentID              string    `json:"agent_id"`
	EndpointID           string    `json:"endpoint_id"`
	SchemaVersion        int       `json:"schema_version"`
	PayloadSHA256        string    `json:"payload_sha256"`
	EvidenceSource       string    `json:"evidence_source"`
	PathClassification   string    `json:"path_classification"`
	AgentNetworkIdentity string    `json:"agent_network_identity,omitempty"`
	DestinationIdentity  string    `json:"destination_identity,omitempty"`
	EndpointInstanceID   string    `json:"endpoint_instance_id,omitempty"`
	ConnectionContext    string    `json:"connection_context,omitempty"`
	CorroborationToken   string    `json:"corroboration_token,omitempty"`
	LabRunID             string    `json:"lab_run_id,omitempty"`
	ProfileID            string    `json:"profile_id,omitempty"`
	ProfileRevision      int       `json:"profile_revision,omitempty"`
	CoreBinarySHA256     string    `json:"core_binary_sha256,omitempty"`
	RegistryRevision     string    `json:"registry_revision,omitempty"`
	ValidationStages     []string  `json:"validation_stages,omitempty"`
	NodeID               string    `json:"node_id"`
	InboundID            int       `json:"inbound_id"`
	ConfigRevision       string    `json:"config_revision"`
	Protocol             string    `json:"protocol"`
	Transport            string    `json:"transport"`
	Security             string    `json:"security"`
	CoreVersion          string    `json:"core_version"`
	ClientVersion        string    `json:"client_version"`
	WorkloadID           string    `json:"workload_id"`
	WorkloadVersion      string    `json:"workload_version"`
	ISPFamily            string    `json:"isp_family"`
	ASN                  uint      `json:"asn"`
	Region               string    `json:"region"`
	AccessType           string    `json:"access_type"`
	AccessTypeVerified   bool      `json:"access_type_verified"`
	ExperimentID         string    `json:"experiment_id,omitempty"`
	ExperimentArm        string    `json:"experiment_arm,omitempty"`
	PairID               string    `json:"pair_id,omitempty"`
	MeasuredAt           time.Time `json:"measured_at"`
	ReceivedAt           time.Time `json:"received_at"`
	WindowStart          time.Time `json:"window_start"`
	WindowEnd            time.Time `json:"window_end"`
	WarmupMs             int64     `json:"warmup_ms"`
	DurationMs           int64     `json:"duration_ms"`
	Parallelism          int       `json:"parallelism"`
	Attempts             int       `json:"attempts"`
	Successes            int       `json:"successes"`
	Failures             int       `json:"failures"`
	Timeouts             int       `json:"timeouts"`
	ConnectFailures      int       `json:"connect_failures"`
	Interrupted          int       `json:"interrupted"`
	Completed            int       `json:"completed"`
	DLAttemptedBytes     int64     `json:"dl_attempted_bytes"`
	DLTransferredBytes   int64     `json:"dl_transferred_bytes"`
	DLDurationMs         int64     `json:"dl_duration_ms"`
	DLGoodputMbps        float64   `json:"dl_goodput_mbps"`
	DLGoodputState       string    `json:"dl_goodput_state"`
	ULAttemptedBytes     int64     `json:"ul_attempted_bytes"`
	ULTransferredBytes   int64     `json:"ul_transferred_bytes"`
	ULDurationMs         int64     `json:"ul_duration_ms"`
	ULGoodputMbps        float64   `json:"ul_goodput_mbps"`
	ULGoodputState       string    `json:"ul_goodput_state"`
	WarmupBytes          int64     `json:"warmup_bytes,omitempty"`
	ProbeBytes           int64     `json:"probe_bytes,omitempty"`
	InterruptedBytes     int64     `json:"interrupted_bytes,omitempty"`
	EstimatedWireBytes   int64     `json:"estimated_wire_bytes,omitempty"`
	ConnectMs            float64   `json:"connect_ms"`
	ConnectState         string    `json:"connect_state"`
	RTTP50Ms             float64   `json:"rtt_p50_ms"`
	RTTP50State          string    `json:"rtt_p50_state"`
	RTTP95Ms             float64   `json:"rtt_p95_ms"`
	RTTP95State          string    `json:"rtt_p95_state"`
	RTTP99Ms             float64   `json:"rtt_p99_ms"`
	RTTP99State          string    `json:"rtt_p99_state"`
	LoadedRTTMs          float64   `json:"loaded_rtt_ms"`
	LoadedRTTState       string    `json:"loaded_rtt_state"`
	JitterMs             float64   `json:"jitter_ms"`
	JitterState          string    `json:"jitter_state"`
	PacketLossRate       float64   `json:"packet_loss_rate"`
	PacketLossState      string    `json:"packet_loss_state"`
	RetransRate          float64   `json:"retrans_rate"`
	RetransState         string    `json:"retrans_state"`
	CancelReason         string    `json:"cancel_reason,omitempty"`
	ValidationStatus     string    `json:"validation_status"`
	ValidationFlags      []string  `json:"validation_flags,omitempty"`
	Invalidated          bool      `json:"invalidated"`
	InvalidatedReason    string    `json:"invalidated_reason,omitempty"`
	InvalidatedBy        string    `json:"invalidated_by,omitempty"`
	InvalidatedAt        time.Time `json:"invalidated_at,omitempty"`
}

// BenchmarkResultFilter bounds historical queries over benchmark_results.
type BenchmarkResultFilter struct {
	From               time.Time
	To                 time.Time
	ISPFamily          string
	ASN                uint
	AgentID            string
	NodeID             string
	InboundID          int
	ConfigRevision     string
	EvidenceSource     string
	ExperimentID       string
	IncludeInvalidated bool
	Limit              int
}

// BenchmarkAggregateRecord persists one computed statistical aggregate.
type BenchmarkAggregateRecord struct {
	AggregateKey       string    `json:"aggregate_key"`
	EvidenceSource     string    `json:"evidence_source"`
	ISPFamily          string    `json:"isp_family"`
	ASN                uint      `json:"asn"`
	NodeID             string    `json:"node_id"`
	InboundID          int       `json:"inbound_id"`
	ConfigRevision     string    `json:"config_revision"`
	Protocol           string    `json:"protocol"`
	Transport          string    `json:"transport"`
	Security           string    `json:"security"`
	WorkloadID         string    `json:"workload_id"`
	WorkloadVersion    string    `json:"workload_version"`
	EndpointID         string    `json:"endpoint_id"`
	ExperimentID       string    `json:"experiment_id,omitempty"`
	CoverageStatus     string    `json:"coverage_status"`
	EvidenceQuality    string    `json:"evidence_quality"`
	OperationalElig    bool      `json:"operational_eligible"`
	SampleCount        int       `json:"sample_count"`
	IndependentAgents  int       `json:"independent_agents"`
	IndependentWindows int       `json:"independent_windows"`
	PayloadJSON        string    `json:"payload_json"`
	LastMeasuredAt     time.Time `json:"last_measured_at"`
	ComputedAt         time.Time `json:"computed_at"`
	ExpiresAt          time.Time `json:"expires_at"`
}

// BenchmarkAggregateFilter filters persisted aggregate queries.
type BenchmarkAggregateFilter struct {
	ISPFamily      string
	EvidenceSource string
	NodeID         string
	InboundID      int
	ExperimentID   string
	IncludeExpired bool
}

// ExperimentDefinitionRecord persists an explicit A/B experiment definition.
type ExperimentDefinitionRecord struct {
	ExperimentID      string    `json:"experiment_id"`
	Name              string    `json:"name"`
	BaselineArm       string    `json:"baseline_arm"`
	CandidateArm      string    `json:"candidate_arm"`
	BaselineRevision  string    `json:"baseline_revision"`
	CandidateRevision string    `json:"candidate_revision"`
	WorkloadID        string    `json:"workload_id"`
	WorkloadVersion   string    `json:"workload_version"`
	EndpointID        string    `json:"endpoint_id"`
	ContextJSON       string    `json:"context_json"`
	PolicyVersion     string    `json:"policy_version"`
	AllowProtocolDiff bool      `json:"allow_protocol_diff"`
	AllowLabEvidence  bool      `json:"allow_lab_evidence,omitempty"`
	Status            string    `json:"status"`
	CreatedBy         string    `json:"created_by"`
	CreatedAt         time.Time `json:"created_at"`
}

// ExperimentEvaluationRecord persists an advisory experiment evaluation.
type ExperimentEvaluationRecord struct {
	EvaluationID       string    `json:"evaluation_id"`
	ExperimentID       string    `json:"experiment_id"`
	PairID             string    `json:"pair_id"`
	PolicyVersion      string    `json:"policy_version"`
	DecisionID         string    `json:"decision_id"`
	ReviewEligible     bool      `json:"review_eligible"`
	DeploymentApproved bool      `json:"deployment_approved"` // always false
	Comparable         bool      `json:"comparable"`
	SummaryJSON        string    `json:"summary_json"`
	EvaluatedAt        time.Time `json:"evaluated_at"`
}

func migrateBenchmark(db *sql.DB) error {
	stmts := []string{
		`CREATE TABLE IF NOT EXISTS benchmark_agents (
			agent_id TEXT PRIMARY KEY,
			name TEXT NOT NULL DEFAULT '',
			token_hash TEXT NOT NULL,
			token_key_id TEXT NOT NULL DEFAULT '',
			enrollment_status TEXT NOT NULL,
			expected_isp TEXT NOT NULL DEFAULT '',
			expected_asn INTEGER NOT NULL DEFAULT 0,
			observed_isp TEXT NOT NULL DEFAULT '',
			observed_asn INTEGER NOT NULL DEFAULT 0,
			observed_country TEXT NOT NULL DEFAULT '',
			observed_region TEXT NOT NULL DEFAULT '',
			region TEXT NOT NULL DEFAULT '',
			access_type TEXT NOT NULL DEFAULT 'unknown',
			access_type_verified INTEGER NOT NULL DEFAULT 0,
			agent_version TEXT NOT NULL DEFAULT '',
			capabilities_json TEXT NOT NULL DEFAULT '[]',
			last_heartbeat INTEGER NOT NULL DEFAULT 0,
			revoked_at INTEGER NOT NULL DEFAULT 0,
			revoked_reason TEXT NOT NULL DEFAULT '',
			created_at INTEGER NOT NULL,
			updated_at INTEGER NOT NULL
		)`,
		`CREATE UNIQUE INDEX IF NOT EXISTS idx_bench_agents_token_hash ON benchmark_agents (token_hash)`,
		`CREATE INDEX IF NOT EXISTS idx_bench_agents_status ON benchmark_agents (enrollment_status)`,
		`CREATE INDEX IF NOT EXISTS idx_bench_agents_isp ON benchmark_agents (expected_isp, observed_isp)`,

		`CREATE TABLE IF NOT EXISTS benchmark_endpoints (
			endpoint_id TEXT PRIMARY KEY,
			base_url TEXT NOT NULL,
			purpose TEXT NOT NULL DEFAULT 'speed',
			region TEXT NOT NULL DEFAULT '',
			node_id TEXT NOT NULL DEFAULT '',
			enabled INTEGER NOT NULL DEFAULT 1,
			max_concurrency INTEGER NOT NULL DEFAULT 4,
			max_download_mb INTEGER NOT NULL DEFAULT 64,
			max_upload_mb INTEGER NOT NULL DEFAULT 64,
			daily_budget_mb INTEGER NOT NULL DEFAULT 2048,
			created_at INTEGER NOT NULL,
			updated_at INTEGER NOT NULL
		)`,
		`CREATE INDEX IF NOT EXISTS idx_bench_endpoints_enabled ON benchmark_endpoints (enabled)`,

		`CREATE TABLE IF NOT EXISTS benchmark_jobs (
			job_id TEXT PRIMARY KEY,
			dedupe_key TEXT,
			agent_id TEXT NOT NULL REFERENCES benchmark_agents(agent_id),
			endpoint_id TEXT NOT NULL REFERENCES benchmark_endpoints(endpoint_id),
			node_id TEXT NOT NULL DEFAULT '',
			inbound_id INTEGER NOT NULL DEFAULT 0,
			config_revision TEXT NOT NULL DEFAULT '',
			protocol TEXT NOT NULL DEFAULT '',
			transport TEXT NOT NULL DEFAULT '',
			security TEXT NOT NULL DEFAULT '',
			job_kind TEXT NOT NULL,
			workload_id TEXT NOT NULL,
			workload_version TEXT NOT NULL DEFAULT '',
			params_json TEXT NOT NULL DEFAULT '{}',
			experiment_id TEXT NOT NULL DEFAULT '',
			experiment_arm TEXT NOT NULL DEFAULT '',
			pair_id TEXT NOT NULL DEFAULT '',
			state TEXT NOT NULL,
			byte_budget INTEGER NOT NULL DEFAULT 0,
			bytes_used INTEGER NOT NULL DEFAULT 0,
			retry_count INTEGER NOT NULL DEFAULT 0,
			max_retries INTEGER NOT NULL DEFAULT 0,
			lease_token TEXT NOT NULL DEFAULT '',
			created_at INTEGER NOT NULL,
			scheduled_at INTEGER NOT NULL DEFAULT 0,
			started_at INTEGER NOT NULL DEFAULT 0,
			finished_at INTEGER NOT NULL DEFAULT 0,
			expires_at INTEGER NOT NULL DEFAULT 0,
			error_detail TEXT NOT NULL DEFAULT '',
			created_by TEXT NOT NULL DEFAULT ''
		)`,
		`CREATE INDEX IF NOT EXISTS idx_bench_jobs_agent_state ON benchmark_jobs (agent_id, state, created_at)`,
		`CREATE INDEX IF NOT EXISTS idx_bench_jobs_created ON benchmark_jobs (created_at)`,
		`CREATE UNIQUE INDEX IF NOT EXISTS idx_bench_jobs_dedupe ON benchmark_jobs (dedupe_key) WHERE dedupe_key IS NOT NULL AND state IN ('pending','leased','running')`,

		`CREATE TABLE IF NOT EXISTS benchmark_results (
			result_id TEXT PRIMARY KEY,
			job_id TEXT NOT NULL REFERENCES benchmark_jobs(job_id),
			agent_id TEXT NOT NULL REFERENCES benchmark_agents(agent_id),
			endpoint_id TEXT NOT NULL REFERENCES benchmark_endpoints(endpoint_id),
			schema_version INTEGER NOT NULL,
			payload_sha256 TEXT NOT NULL,
			evidence_source TEXT NOT NULL,
			node_id TEXT NOT NULL DEFAULT '',
			inbound_id INTEGER NOT NULL DEFAULT 0,
			config_revision TEXT NOT NULL DEFAULT '',
			protocol TEXT NOT NULL DEFAULT '',
			transport TEXT NOT NULL DEFAULT '',
			security TEXT NOT NULL DEFAULT '',
			core_version TEXT NOT NULL DEFAULT '',
			client_version TEXT NOT NULL DEFAULT '',
			workload_id TEXT NOT NULL,
			workload_version TEXT NOT NULL DEFAULT '',
			isp_family TEXT NOT NULL DEFAULT '',
			asn INTEGER NOT NULL DEFAULT 0,
			region TEXT NOT NULL DEFAULT '',
			access_type TEXT NOT NULL DEFAULT 'unknown',
			access_type_verified INTEGER NOT NULL DEFAULT 0,
			experiment_id TEXT NOT NULL DEFAULT '',
			experiment_arm TEXT NOT NULL DEFAULT '',
			pair_id TEXT NOT NULL DEFAULT '',
			measured_at INTEGER NOT NULL,
			received_at INTEGER NOT NULL,
			window_start INTEGER NOT NULL,
			window_end INTEGER NOT NULL,
			warmup_ms INTEGER NOT NULL DEFAULT 0,
			duration_ms INTEGER NOT NULL DEFAULT 0,
			parallelism INTEGER NOT NULL DEFAULT 1,
			attempts INTEGER NOT NULL,
			successes INTEGER NOT NULL,
			failures INTEGER NOT NULL,
			timeouts INTEGER NOT NULL DEFAULT 0,
			connect_failures INTEGER NOT NULL DEFAULT 0,
			interrupted INTEGER NOT NULL DEFAULT 0,
			completed INTEGER NOT NULL DEFAULT 0,
			dl_attempted_bytes INTEGER NOT NULL DEFAULT 0,
			dl_transferred_bytes INTEGER NOT NULL DEFAULT 0,
			dl_duration_ms INTEGER NOT NULL DEFAULT 0,
			dl_goodput_mbps REAL NOT NULL DEFAULT 0,
			dl_goodput_state TEXT NOT NULL DEFAULT 'missing',
			ul_attempted_bytes INTEGER NOT NULL DEFAULT 0,
			ul_transferred_bytes INTEGER NOT NULL DEFAULT 0,
			ul_duration_ms INTEGER NOT NULL DEFAULT 0,
			ul_goodput_mbps REAL NOT NULL DEFAULT 0,
			ul_goodput_state TEXT NOT NULL DEFAULT 'missing',
			connect_ms REAL NOT NULL DEFAULT 0,
			connect_state TEXT NOT NULL DEFAULT 'missing',
			rtt_p50_ms REAL NOT NULL DEFAULT 0,
			rtt_p50_state TEXT NOT NULL DEFAULT 'missing',
			rtt_p95_ms REAL NOT NULL DEFAULT 0,
			rtt_p95_state TEXT NOT NULL DEFAULT 'missing',
			rtt_p99_ms REAL NOT NULL DEFAULT 0,
			rtt_p99_state TEXT NOT NULL DEFAULT 'missing',
			loaded_rtt_ms REAL NOT NULL DEFAULT 0,
			loaded_rtt_state TEXT NOT NULL DEFAULT 'missing',
			jitter_ms REAL NOT NULL DEFAULT 0,
			jitter_state TEXT NOT NULL DEFAULT 'missing',
			packet_loss_rate REAL NOT NULL DEFAULT 0,
			packet_loss_state TEXT NOT NULL DEFAULT 'unsupported',
			retrans_rate REAL NOT NULL DEFAULT 0,
			retrans_state TEXT NOT NULL DEFAULT 'unsupported',
			cancel_reason TEXT NOT NULL DEFAULT '',
			validation_status TEXT NOT NULL,
			validation_flags_json TEXT NOT NULL DEFAULT '[]',
			invalidated INTEGER NOT NULL DEFAULT 0,
			invalidated_reason TEXT NOT NULL DEFAULT '',
			invalidated_by TEXT NOT NULL DEFAULT '',
			invalidated_at INTEGER NOT NULL DEFAULT 0
		)`,
		`CREATE INDEX IF NOT EXISTS idx_bench_results_isp_time ON benchmark_results (isp_family, measured_at)`,
		`CREATE INDEX IF NOT EXISTS idx_bench_results_agent_time ON benchmark_results (agent_id, measured_at)`,
		`CREATE INDEX IF NOT EXISTS idx_bench_results_target ON benchmark_results (node_id, inbound_id, config_revision)`,
		`CREATE INDEX IF NOT EXISTS idx_bench_results_exp ON benchmark_results (experiment_id, experiment_arm, pair_id)`,
		`CREATE INDEX IF NOT EXISTS idx_bench_results_job ON benchmark_results (job_id)`,

		`CREATE TABLE IF NOT EXISTS benchmark_attempts (
			attempt_id TEXT PRIMARY KEY,
			result_id TEXT NOT NULL REFERENCES benchmark_results(result_id),
			job_id TEXT NOT NULL REFERENCES benchmark_jobs(job_id),
			seq INTEGER NOT NULL,
			direction TEXT NOT NULL,
			attempted_bytes INTEGER NOT NULL DEFAULT 0,
			transferred_bytes INTEGER NOT NULL DEFAULT 0,
			warmup_ms INTEGER NOT NULL DEFAULT 0,
			duration_ms INTEGER NOT NULL DEFAULT 0,
			connect_ms REAL NOT NULL DEFAULT 0,
			rtt_ms REAL NOT NULL DEFAULT 0,
			goodput_mbps REAL NOT NULL DEFAULT 0,
			succeeded INTEGER NOT NULL,
			timed_out INTEGER NOT NULL DEFAULT 0,
			connect_failed INTEGER NOT NULL DEFAULT 0,
			interrupted INTEGER NOT NULL DEFAULT 0,
			error_code TEXT NOT NULL DEFAULT '',
			recorded_at INTEGER NOT NULL
		)`,
		`CREATE INDEX IF NOT EXISTS idx_bench_attempts_job ON benchmark_attempts (job_id, seq)`,
		`CREATE INDEX IF NOT EXISTS idx_bench_attempts_result ON benchmark_attempts (result_id)`,

		`CREATE TABLE IF NOT EXISTS benchmark_aggregates (
			aggregate_key TEXT PRIMARY KEY,
			evidence_source TEXT NOT NULL,
			isp_family TEXT NOT NULL,
			asn INTEGER NOT NULL DEFAULT 0,
			node_id TEXT NOT NULL DEFAULT '',
			inbound_id INTEGER NOT NULL DEFAULT 0,
			config_revision TEXT NOT NULL DEFAULT '',
			protocol TEXT NOT NULL DEFAULT '',
			transport TEXT NOT NULL DEFAULT '',
			security TEXT NOT NULL DEFAULT '',
			workload_id TEXT NOT NULL,
			workload_version TEXT NOT NULL DEFAULT '',
			endpoint_id TEXT NOT NULL DEFAULT '',
			experiment_id TEXT NOT NULL DEFAULT '',
			coverage_status TEXT NOT NULL,
			evidence_quality TEXT NOT NULL,
			operational_eligible INTEGER NOT NULL DEFAULT 0,
			sample_count INTEGER NOT NULL,
			independent_agents INTEGER NOT NULL,
			independent_windows INTEGER NOT NULL,
			payload_json TEXT NOT NULL,
			last_measured_at INTEGER NOT NULL,
			computed_at INTEGER NOT NULL,
			expires_at INTEGER NOT NULL
		)`,
		`CREATE INDEX IF NOT EXISTS idx_bench_agg_isp_exp ON benchmark_aggregates (isp_family, expires_at)`,
		`CREATE INDEX IF NOT EXISTS idx_bench_agg_target ON benchmark_aggregates (node_id, inbound_id, config_revision)`,

		`CREATE TABLE IF NOT EXISTS experiment_definitions (
			experiment_id TEXT PRIMARY KEY,
			name TEXT NOT NULL,
			baseline_arm TEXT NOT NULL,
			candidate_arm TEXT NOT NULL,
			baseline_revision TEXT NOT NULL,
			candidate_revision TEXT NOT NULL,
			workload_id TEXT NOT NULL,
			workload_version TEXT NOT NULL DEFAULT '',
			endpoint_id TEXT NOT NULL DEFAULT '',
			context_json TEXT NOT NULL DEFAULT '{}',
			policy_version TEXT NOT NULL,
			allow_protocol_diff INTEGER NOT NULL DEFAULT 0,
			status TEXT NOT NULL,
			created_by TEXT NOT NULL DEFAULT '',
			created_at INTEGER NOT NULL
		)`,
		`CREATE INDEX IF NOT EXISTS idx_exp_defs_status ON experiment_definitions (status, created_at)`,

		`CREATE TABLE IF NOT EXISTS experiment_evaluations (
			evaluation_id TEXT PRIMARY KEY,
			experiment_id TEXT NOT NULL REFERENCES experiment_definitions(experiment_id),
			pair_id TEXT NOT NULL DEFAULT '',
			policy_version TEXT NOT NULL,
			decision_id TEXT NOT NULL,
			review_eligible INTEGER NOT NULL DEFAULT 0,
			deployment_approved INTEGER NOT NULL DEFAULT 0,
			comparable INTEGER NOT NULL DEFAULT 0,
			summary_json TEXT NOT NULL,
			evaluated_at INTEGER NOT NULL
		)`,
		`CREATE INDEX IF NOT EXISTS idx_exp_eval_exp_time ON experiment_evaluations (experiment_id, evaluated_at)`,

		`CREATE TABLE IF NOT EXISTS benchmark_seen_nonces (
			agent_id TEXT NOT NULL,
			nonce TEXT NOT NULL,
			seen_at INTEGER NOT NULL,
			expires_at INTEGER NOT NULL,
			PRIMARY KEY (agent_id, nonce)
		)`,
		`CREATE INDEX IF NOT EXISTS idx_bench_nonces_exp ON benchmark_seen_nonces (expires_at)`,
	}

	for _, stmt := range stmts {
		if _, err := db.Exec(stmt); err != nil {
			return fmt.Errorf("benchmark schema: %w", err)
		}
	}

	// Milestone 3 idempotent upgrades on Milestone 2 benchmark/experiment tables.
	if err := ensureColumns(db, "benchmark_jobs", []colDef{
		{name: "core_version", ddl: "TEXT NOT NULL DEFAULT ''"},
		{name: "client_version", ddl: "TEXT NOT NULL DEFAULT ''"},
		{name: "expected_path_class", ddl: "TEXT NOT NULL DEFAULT ''"},
		{name: "allow_multi_result", ddl: "INTEGER NOT NULL DEFAULT 0"},
	}); err != nil {
		return err
	}
	if err := ensureColumns(db, "benchmark_results", []colDef{
		{name: "lease_token", ddl: "TEXT NOT NULL DEFAULT ''"},
		{name: "path_classification", ddl: "TEXT NOT NULL DEFAULT 'path_unverified'"},
		{name: "agent_network_identity", ddl: "TEXT NOT NULL DEFAULT ''"},
		{name: "destination_identity", ddl: "TEXT NOT NULL DEFAULT ''"},
		{name: "endpoint_instance_id", ddl: "TEXT NOT NULL DEFAULT ''"},
		{name: "connection_context", ddl: "TEXT NOT NULL DEFAULT ''"},
		{name: "corroboration_token", ddl: "TEXT NOT NULL DEFAULT ''"},
		{name: "lab_run_id", ddl: "TEXT NOT NULL DEFAULT ''"},
		{name: "profile_id", ddl: "TEXT NOT NULL DEFAULT ''"},
		{name: "profile_revision", ddl: "INTEGER NOT NULL DEFAULT 0"},
		{name: "core_binary_sha256", ddl: "TEXT NOT NULL DEFAULT ''"},
		{name: "registry_revision", ddl: "TEXT NOT NULL DEFAULT ''"},
		{name: "validation_stages_json", ddl: "TEXT NOT NULL DEFAULT '[]'"},
		{name: "warmup_bytes", ddl: "INTEGER NOT NULL DEFAULT 0"},
		{name: "probe_bytes", ddl: "INTEGER NOT NULL DEFAULT 0"},
		{name: "interrupted_bytes", ddl: "INTEGER NOT NULL DEFAULT 0"},
		{name: "estimated_wire_bytes", ddl: "INTEGER NOT NULL DEFAULT 0"},
	}); err != nil {
		return err
	}
	if _, err := db.Exec(`CREATE INDEX IF NOT EXISTS idx_bench_results_path ON benchmark_results (path_classification, evidence_source)`); err != nil {
		return err
	}
	if err := ensureColumns(db, "benchmark_endpoints", []colDef{
		{name: "authoritative_instance_id", ddl: "TEXT NOT NULL DEFAULT ''"},
	}); err != nil {
		return err
	}
	return nil
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

func timeFromUnix(sec int64) time.Time {
	if sec <= 0 {
		return time.Time{}
	}
	return time.Unix(sec, 0).UTC()
}

func nullableText(s string) sql.NullString {
	if strings.TrimSpace(s) == "" {
		return sql.NullString{}
	}
	return sql.NullString{String: s, Valid: true}
}

// --- Agents ---

const agentColumns = `agent_id,name,token_hash,token_key_id,enrollment_status,expected_isp,expected_asn,
	observed_isp,observed_asn,observed_country,observed_region,region,access_type,access_type_verified,
	agent_version,capabilities_json,last_heartbeat,revoked_at,revoked_reason,created_at,updated_at`

func scanBenchmarkAgent(scan func(dest ...any) error) (BenchmarkAgent, error) {
	var a BenchmarkAgent
	var accVer int
	var capsJSON string
	var hb, revAt, created, updated int64
	if err := scan(&a.AgentID, &a.Name, &a.TokenHash, &a.TokenKeyID, &a.EnrollmentStatus,
		&a.ExpectedISP, &a.ExpectedASN, &a.ObservedISP, &a.ObservedASN, &a.ObservedCountry,
		&a.ObservedRegion, &a.Region, &a.AccessType, &accVer, &a.AgentVersion, &capsJSON,
		&hb, &revAt, &a.RevokedReason, &created, &updated); err != nil {
		return BenchmarkAgent{}, err
	}
	a.AccessTypeVerified = accVer == 1
	_ = json.Unmarshal([]byte(capsJSON), &a.Capabilities)
	a.LastHeartbeat = timeFromUnix(hb)
	a.RevokedAt = timeFromUnix(revAt)
	a.CreatedAt = timeFromUnix(created)
	a.UpdatedAt = timeFromUnix(updated)
	return a, nil
}

// UpsertBenchmarkAgent creates or updates an agent registration.
func (s *Store) UpsertBenchmarkAgent(a BenchmarkAgent) error {
	if strings.TrimSpace(a.AgentID) == "" || strings.TrimSpace(a.TokenHash) == "" {
		return fmt.Errorf("agent_id and token_hash are required")
	}
	if a.Capabilities == nil {
		a.Capabilities = []string{}
	}
	caps, _ := json.Marshal(a.Capabilities)
	_, err := s.db.Exec(`INSERT INTO benchmark_agents (`+agentColumns+`)
		VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(agent_id) DO UPDATE SET
			name=excluded.name, token_hash=excluded.token_hash, token_key_id=excluded.token_key_id,
			enrollment_status=excluded.enrollment_status, expected_isp=excluded.expected_isp,
			expected_asn=excluded.expected_asn, observed_isp=excluded.observed_isp,
			observed_asn=excluded.observed_asn, observed_country=excluded.observed_country,
			observed_region=excluded.observed_region, region=excluded.region,
			access_type=excluded.access_type, access_type_verified=excluded.access_type_verified,
			agent_version=excluded.agent_version, capabilities_json=excluded.capabilities_json,
			last_heartbeat=excluded.last_heartbeat, revoked_at=excluded.revoked_at,
			revoked_reason=excluded.revoked_reason, updated_at=excluded.updated_at`,
		a.AgentID, a.Name, a.TokenHash, a.TokenKeyID, a.EnrollmentStatus,
		a.ExpectedISP, a.ExpectedASN, a.ObservedISP, a.ObservedASN, a.ObservedCountry,
		a.ObservedRegion, a.Region, a.AccessType, boolInt(a.AccessTypeVerified),
		a.AgentVersion, string(caps), unixOrZero(a.LastHeartbeat), unixOrZero(a.RevokedAt),
		a.RevokedReason, unixOrZero(a.CreatedAt), unixOrZero(a.UpdatedAt))
	return err
}

func (s *Store) BenchmarkAgentByID(agentID string) (BenchmarkAgent, error) {
	row := s.db.QueryRow(`SELECT `+agentColumns+` FROM benchmark_agents WHERE agent_id=?`, agentID)
	return scanBenchmarkAgent(row.Scan)
}

func (s *Store) BenchmarkAgentByTokenHash(tokenHash string) (BenchmarkAgent, error) {
	row := s.db.QueryRow(`SELECT `+agentColumns+` FROM benchmark_agents WHERE token_hash=?`, tokenHash)
	return scanBenchmarkAgent(row.Scan)
}

func (s *Store) ListBenchmarkAgents() ([]BenchmarkAgent, error) {
	rows, err := s.db.Query(`SELECT ` + agentColumns + ` FROM benchmark_agents ORDER BY created_at DESC, agent_id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []BenchmarkAgent{}
	for rows.Next() {
		a, err := scanBenchmarkAgent(rows.Scan)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

func (s *Store) UpdateBenchmarkAgentHeartbeat(agentID, version string, caps []string, obsISP string, obsASN uint, obsCountry, obsRegion string, at time.Time) error {
	if caps == nil {
		caps = []string{}
	}
	capsRaw, _ := json.Marshal(caps)
	res, err := s.db.Exec(`UPDATE benchmark_agents SET
		agent_version=?, capabilities_json=?, observed_isp=?, observed_asn=?, observed_country=?, observed_region=?,
		last_heartbeat=?, updated_at=?
		WHERE agent_id=? AND revoked_at=0`,
		version, string(capsRaw), obsISP, obsASN, obsCountry, obsRegion, unixOrZero(at), unixOrZero(at), agentID)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err == nil && n == 0 {
		return sql.ErrNoRows
	}
	return nil
}

func (s *Store) RotateBenchmarkAgentToken(agentID, newTokenHash, newKeyID string, at time.Time) error {
	res, err := s.db.Exec(`UPDATE benchmark_agents SET token_hash=?, token_key_id=?, updated_at=?
		WHERE agent_id=? AND revoked_at=0`, newTokenHash, newKeyID, unixOrZero(at), agentID)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err == nil && n == 0 {
		return sql.ErrNoRows
	}
	return nil
}

func (s *Store) RevokeBenchmarkAgent(agentID, reason string, at time.Time) error {
	res, err := s.db.Exec(`UPDATE benchmark_agents SET enrollment_status='revoked', revoked_at=?, revoked_reason=?, updated_at=?
		WHERE agent_id=?`, unixOrZero(at), reason, unixOrZero(at), agentID)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err == nil && n == 0 {
		return sql.ErrNoRows
	}
	return nil
}

// --- Endpoints ---

func (s *Store) UpsertBenchmarkEndpoint(e BenchmarkEndpoint) error {
	if strings.TrimSpace(e.EndpointID) == "" || strings.TrimSpace(e.BaseURL) == "" {
		return fmt.Errorf("endpoint_id and base_url are required")
	}
	_, err := s.db.Exec(`INSERT INTO benchmark_endpoints
		(endpoint_id,base_url,purpose,region,node_id,authoritative_instance_id,enabled,max_concurrency,max_download_mb,max_upload_mb,daily_budget_mb,created_at,updated_at)
		VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(endpoint_id) DO UPDATE SET
			base_url=excluded.base_url, purpose=excluded.purpose, region=excluded.region, node_id=excluded.node_id,
			authoritative_instance_id=excluded.authoritative_instance_id,
			enabled=excluded.enabled, max_concurrency=excluded.max_concurrency, max_download_mb=excluded.max_download_mb,
			max_upload_mb=excluded.max_upload_mb, daily_budget_mb=excluded.daily_budget_mb, updated_at=excluded.updated_at`,
		e.EndpointID, e.BaseURL, e.Purpose, e.Region, e.NodeID, e.AuthoritativeInstanceID, boolInt(e.Enabled),
		e.MaxConcurrency, e.MaxDownloadMB, e.MaxUploadMB, e.DailyBudgetMB, unixOrZero(e.CreatedAt), unixOrZero(e.UpdatedAt))
	return err
}

func scanBenchmarkEndpoint(scan func(dest ...any) error) (BenchmarkEndpoint, error) {
	var e BenchmarkEndpoint
	var enabled int
	var created, updated int64
	if err := scan(&e.EndpointID, &e.BaseURL, &e.Purpose, &e.Region, &e.NodeID, &e.AuthoritativeInstanceID, &enabled,
		&e.MaxConcurrency, &e.MaxDownloadMB, &e.MaxUploadMB, &e.DailyBudgetMB, &created, &updated); err != nil {
		return BenchmarkEndpoint{}, err
	}
	e.Enabled = enabled == 1
	e.CreatedAt = timeFromUnix(created)
	e.UpdatedAt = timeFromUnix(updated)
	return e, nil
}

func (s *Store) BenchmarkEndpointByID(endpointID string) (BenchmarkEndpoint, error) {
	row := s.db.QueryRow(`SELECT endpoint_id,base_url,purpose,region,node_id,authoritative_instance_id,enabled,max_concurrency,max_download_mb,max_upload_mb,daily_budget_mb,created_at,updated_at
		FROM benchmark_endpoints WHERE endpoint_id=?`, endpointID)
	return scanBenchmarkEndpoint(row.Scan)
}

func (s *Store) ListBenchmarkEndpoints() ([]BenchmarkEndpoint, error) {
	rows, err := s.db.Query(`SELECT endpoint_id,base_url,purpose,region,node_id,authoritative_instance_id,enabled,max_concurrency,max_download_mb,max_upload_mb,daily_budget_mb,created_at,updated_at
		FROM benchmark_endpoints ORDER BY endpoint_id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []BenchmarkEndpoint{}
	for rows.Next() {
		e, err := scanBenchmarkEndpoint(rows.Scan)
		if err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// --- Jobs ---

const jobColumns = `job_id,dedupe_key,agent_id,endpoint_id,node_id,inbound_id,config_revision,
	protocol,transport,security,job_kind,workload_id,workload_version,core_version,client_version,
	expected_path_class,allow_multi_result,params_json,
	experiment_id,experiment_arm,pair_id,state,byte_budget,bytes_used,retry_count,max_retries,
	lease_token,created_at,scheduled_at,started_at,finished_at,expires_at,error_detail,created_by`

func scanBenchmarkJob(scan func(dest ...any) error) (BenchmarkJob, error) {
	var j BenchmarkJob
	var dedupe sql.NullString
	var allowMulti int
	var created, scheduled, started, finished, expires int64
	if err := scan(&j.JobID, &dedupe, &j.AgentID, &j.EndpointID, &j.NodeID, &j.InboundID, &j.ConfigRevision,
		&j.Protocol, &j.Transport, &j.Security, &j.JobKind, &j.WorkloadID, &j.WorkloadVersion,
		&j.CoreVersion, &j.ClientVersion, &j.ExpectedPathClass, &allowMulti, &j.ParamsJSON,
		&j.ExperimentID, &j.ExperimentArm, &j.PairID, &j.State, &j.ByteBudget, &j.BytesUsed, &j.RetryCount, &j.MaxRetries,
		&j.LeaseToken, &created, &scheduled, &started, &finished, &expires, &j.ErrorDetail, &j.CreatedBy); err != nil {
		return BenchmarkJob{}, err
	}
	j.AllowMultiResult = allowMulti == 1
	j.DedupeKey = dedupe.String
	j.CreatedAt = timeFromUnix(created)
	j.ScheduledAt = timeFromUnix(scheduled)
	j.StartedAt = timeFromUnix(started)
	j.FinishedAt = timeFromUnix(finished)
	j.ExpiresAt = timeFromUnix(expires)
	return j, nil
}

func (s *Store) CreateBenchmarkJob(j BenchmarkJob) error {
	if strings.TrimSpace(j.JobID) == "" {
		return fmt.Errorf("job_id is required")
	}
	_, err := s.db.Exec(`INSERT INTO benchmark_jobs (`+jobColumns+`)
		VALUES (`+strings.TrimSuffix(strings.Repeat("?,", 34), ",")+`)`,
		j.JobID, nullableText(j.DedupeKey), j.AgentID, j.EndpointID, j.NodeID, j.InboundID, j.ConfigRevision,
		j.Protocol, j.Transport, j.Security, j.JobKind, j.WorkloadID, j.WorkloadVersion,
		j.CoreVersion, j.ClientVersion, j.ExpectedPathClass, boolInt(j.AllowMultiResult), j.ParamsJSON,
		j.ExperimentID, j.ExperimentArm, j.PairID, j.State, j.ByteBudget, j.BytesUsed, j.RetryCount, j.MaxRetries,
		j.LeaseToken, unixOrZero(j.CreatedAt), unixOrZero(j.ScheduledAt), unixOrZero(j.StartedAt),
		unixOrZero(j.FinishedAt), unixOrZero(j.ExpiresAt), j.ErrorDetail, j.CreatedBy)
	if err != nil && strings.Contains(strings.ToLower(err.Error()), "unique") {
		return fmt.Errorf("%w: %v", ErrConflict, err)
	}
	return err
}

func (s *Store) BenchmarkJobByID(jobID string) (BenchmarkJob, error) {
	row := s.db.QueryRow(`SELECT `+jobColumns+` FROM benchmark_jobs WHERE job_id=?`, jobID)
	return scanBenchmarkJob(row.Scan)
}

func (s *Store) ListBenchmarkJobs(limit int) ([]BenchmarkJob, error) {
	if limit <= 0 {
		limit = 50
	}
	rows, err := s.db.Query(`SELECT `+jobColumns+` FROM benchmark_jobs ORDER BY created_at DESC, job_id DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []BenchmarkJob{}
	for rows.Next() {
		j, err := scanBenchmarkJob(rows.Scan)
		if err != nil {
			return nil, err
		}
		out = append(out, j)
	}
	return out, rows.Err()
}

func (s *Store) ActiveBenchmarkJobs() ([]BenchmarkJob, error) {
	rows, err := s.db.Query(`SELECT ` + jobColumns + ` FROM benchmark_jobs
		WHERE state IN ('pending','leased','running') ORDER BY created_at, job_id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []BenchmarkJob{}
	for rows.Next() {
		j, err := scanBenchmarkJob(rows.Scan)
		if err != nil {
			return nil, err
		}
		out = append(out, j)
	}
	return out, rows.Err()
}

// ClaimNextBenchmarkJob atomically leases the oldest pending job for agentID.
func (s *Store) ClaimNextBenchmarkJob(agentID, leaseToken string, now, expiresAt time.Time) (BenchmarkJob, bool, error) {
	tx, err := s.db.Begin()
	if err != nil {
		return BenchmarkJob{}, false, err
	}
	defer tx.Rollback()

	row := tx.QueryRow(`SELECT `+jobColumns+` FROM benchmark_jobs
		WHERE agent_id=? AND state='pending' AND (scheduled_at=0 OR scheduled_at<=?)
		ORDER BY created_at, job_id LIMIT 1`, agentID, unixOrZero(now))
	j, err := scanBenchmarkJob(row.Scan)
	if err == sql.ErrNoRows {
		return BenchmarkJob{}, false, nil
	}
	if err != nil {
		return BenchmarkJob{}, false, err
	}

	res, err := tx.Exec(`UPDATE benchmark_jobs SET state='leased', lease_token=?, started_at=?, expires_at=?
		WHERE job_id=? AND state='pending'`, leaseToken, unixOrZero(now), unixOrZero(expiresAt), j.JobID)
	if err != nil {
		return BenchmarkJob{}, false, err
	}
	n, _ := res.RowsAffected()
	if n != 1 {
		return BenchmarkJob{}, false, nil
	}
	if err := tx.Commit(); err != nil {
		return BenchmarkJob{}, false, err
	}
	j.State = "leased"
	j.LeaseToken = leaseToken
	j.StartedAt = now.UTC()
	j.ExpiresAt = expiresAt.UTC()
	return j, true, nil
}

func (s *Store) UpdateBenchmarkJobState(jobID, fromState, toState string, bytesUsed int64, retryCount int, finishedAt time.Time, errDetail string) error {
	var res sql.Result
	var err error
	if fromState != "" {
		res, err = s.db.Exec(`UPDATE benchmark_jobs SET state=?, bytes_used=?, retry_count=?, finished_at=?, error_detail=?
			WHERE job_id=? AND state=?`,
			toState, bytesUsed, retryCount, unixOrZero(finishedAt), errDetail, jobID, fromState)
	} else {
		res, err = s.db.Exec(`UPDATE benchmark_jobs SET state=?, bytes_used=?, retry_count=?, finished_at=?, error_detail=?
			WHERE job_id=?`,
			toState, bytesUsed, retryCount, unixOrZero(finishedAt), errDetail, jobID)
	}
	if err != nil {
		return err
	}
	if n, rerr := res.RowsAffected(); rerr == nil && n == 0 {
		return ErrStateConflict
	}
	return nil
}

// CancelActiveBenchmarkJobs marks all pending/leased/running jobs as cancelled.
func (s *Store) CancelActiveBenchmarkJobs(reason string, at time.Time) (int64, error) {
	res, err := s.db.Exec(`UPDATE benchmark_jobs SET state='cancelled', finished_at=?, error_detail=?
		WHERE state IN ('pending','leased','running')`, unixOrZero(at), reason)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

func safeAddStorageInt64(a, b int64) (int64, bool) {
	if a < 0 {
		a = 0
	}
	if b < 0 {
		b = 0
	}
	if a > math.MaxInt64-b {
		return math.MaxInt64, false
	}
	return a + b, true
}

// BenchmarkBudgetBreakdown separates measured application bytes, warm-up/probe
// overhead, interrupted/failed jobs, active/pending reservations, and wire estimates.
type BenchmarkBudgetBreakdown struct {
	ResultAppPayloadBytes int64 `json:"result_app_payload_bytes"`
	ResultOverheadBytes   int64 `json:"result_overhead_bytes"`
	EstimatedWireBytes    int64 `json:"estimated_wire_bytes"`
	ReservedActiveBytes   int64 `json:"reserved_active_bytes"`
	FailedTerminalBytes   int64 `json:"failed_terminal_bytes"`
	TotalAccountedBytes   int64 `json:"total_accounted_bytes"`
	Overflowed            bool  `json:"overflowed,omitempty"`
}

// BenchmarkBudgetBreakdownSince returns detailed overflow-safe byte accounting
// across benchmark results, active/pending reservations, and terminal failed jobs.
func (s *Store) BenchmarkBudgetBreakdownSince(agentID, nodeID string, since time.Time) (BenchmarkBudgetBreakdown, error) {
	var b BenchmarkBudgetBreakdown
	addSafe := func(dst *int64, v int64) {
		sum, ok := safeAddStorageInt64(*dst, v)
		*dst = sum
		if !ok {
			b.Overflowed = true
		}
	}

	rq := `SELECT dl_transferred_bytes, ul_transferred_bytes, warmup_bytes, probe_bytes, interrupted_bytes, estimated_wire_bytes
		FROM benchmark_results WHERE received_at>=?`
	rargs := []any{unixOrZero(since)}
	if agentID != "" {
		rq += ` AND agent_id=?`
		rargs = append(rargs, agentID)
	}
	if nodeID != "" {
		rq += ` AND node_id=?`
		rargs = append(rargs, nodeID)
	}
	rows, err := s.db.Query(rq, rargs...)
	if err != nil {
		return b, err
	}
	defer rows.Close()
	for rows.Next() {
		var dl, ul, wu, pr, intr, wire int64
		if err := rows.Scan(&dl, &ul, &wu, &pr, &intr, &wire); err != nil {
			return b, err
		}
		addSafe(&b.ResultAppPayloadBytes, dl)
		addSafe(&b.ResultAppPayloadBytes, ul)
		addSafe(&b.ResultOverheadBytes, wu)
		addSafe(&b.ResultOverheadBytes, pr)
		addSafe(&b.ResultOverheadBytes, intr)
		if wire <= 0 {
			wire = dl + ul + wu + pr + intr
		}
		addSafe(&b.EstimatedWireBytes, wire)
	}
	if err := rows.Err(); err != nil {
		return b, err
	}

	// Count reserved budgets on all non-terminal jobs (pending/leased/running) plus
	// consumed bytes from retries/terminated jobs that do not have a result row.
	jq := `SELECT state, byte_budget, bytes_used FROM benchmark_jobs
		WHERE created_at>=? AND NOT EXISTS (SELECT 1 FROM benchmark_results br WHERE br.job_id=benchmark_jobs.job_id)`
	jargs := []any{unixOrZero(since)}
	if agentID != "" {
		jq += ` AND agent_id=?`
		jargs = append(jargs, agentID)
	}
	if nodeID != "" {
		jq += ` AND node_id=?`
		jargs = append(jargs, nodeID)
	}
	jrows, err := s.db.Query(jq, jargs...)
	if err != nil {
		return b, err
	}
	defer jrows.Close()
	for jrows.Next() {
		var st string
		var budget, used int64
		if err := jrows.Scan(&st, &budget, &used); err != nil {
			return b, err
		}
		switch st {
		case "pending", "leased", "running":
			addSafe(&b.ReservedActiveBytes, budget)
			if used > 0 {
				addSafe(&b.FailedTerminalBytes, used)
			}
		case "failed", "expired", "cancelled":
			addSafe(&b.FailedTerminalBytes, used)
		}
	}
	if err := jrows.Err(); err != nil {
		return b, err
	}

	b.TotalAccountedBytes = b.ResultAppPayloadBytes
	addSafe(&b.TotalAccountedBytes, b.ResultOverheadBytes)
	addSafe(&b.TotalAccountedBytes, b.ReservedActiveBytes)
	addSafe(&b.TotalAccountedBytes, b.FailedTerminalBytes)
	return b, nil
}

// BenchmarkBytesUsedSince returns total bytes accounted by jobs/results since cutoff
// for an agent, node, or globally (when filter keys are empty).
func (s *Store) BenchmarkBytesUsedSince(agentID, nodeID string, since time.Time) (int64, error) {
	bd, err := s.BenchmarkBudgetBreakdownSince(agentID, nodeID, since)
	if err != nil {
		return 0, err
	}
	return bd.TotalAccountedBytes, nil
}

// --- Replay Nonces ---

// RecordBenchmarkNonce records a nonce if unseen, returning true for fresh nonces
// and false if the nonce was already seen (replay).
func (s *Store) RecordBenchmarkNonce(agentID, nonce string, seenAt, expiresAt time.Time) (bool, error) {
	res, err := s.db.Exec(`INSERT OR IGNORE INTO benchmark_seen_nonces (agent_id, nonce, seen_at, expires_at)
		VALUES (?,?,?,?)`, agentID, nonce, unixOrZero(seenAt), unixOrZero(expiresAt))
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	return n == 1, nil
}

// --- Results & Attempts ---

const resultColumns = `result_id,job_id,lease_token,agent_id,endpoint_id,schema_version,payload_sha256,
	evidence_source,path_classification,agent_network_identity,destination_identity,endpoint_instance_id,connection_context,corroboration_token,
	lab_run_id,profile_id,profile_revision,core_binary_sha256,registry_revision,validation_stages_json,
	node_id,inbound_id,config_revision,protocol,transport,security,core_version,client_version,
	workload_id,workload_version,isp_family,asn,region,access_type,access_type_verified,
	experiment_id,experiment_arm,pair_id,measured_at,received_at,window_start,window_end,
	warmup_ms,duration_ms,parallelism,attempts,successes,failures,timeouts,connect_failures,interrupted,completed,
	dl_attempted_bytes,dl_transferred_bytes,dl_duration_ms,dl_goodput_mbps,dl_goodput_state,
	ul_attempted_bytes,ul_transferred_bytes,ul_duration_ms,ul_goodput_mbps,ul_goodput_state,
	warmup_bytes,probe_bytes,interrupted_bytes,estimated_wire_bytes,
	connect_ms,connect_state,rtt_p50_ms,rtt_p50_state,rtt_p95_ms,rtt_p95_state,rtt_p99_ms,rtt_p99_state,
	loaded_rtt_ms,loaded_rtt_state,jitter_ms,jitter_state,packet_loss_rate,packet_loss_state,
	retrans_rate,retrans_state,cancel_reason,validation_status,validation_flags_json,
	invalidated,invalidated_reason,invalidated_by,invalidated_at`

func scanBenchmarkResult(scan func(dest ...any) error) (BenchmarkResultRecord, error) {
	var r BenchmarkResultRecord
	var accVer, inv int
	var measured, received, wStart, wEnd, invAt int64
	var flagsJSON, stagesJSON string
	if err := scan(&r.ResultID, &r.JobID, &r.LeaseToken, &r.AgentID, &r.EndpointID, &r.SchemaVersion, &r.PayloadSHA256,
		&r.EvidenceSource, &r.PathClassification, &r.AgentNetworkIdentity, &r.DestinationIdentity, &r.EndpointInstanceID, &r.ConnectionContext, &r.CorroborationToken,
		&r.LabRunID, &r.ProfileID, &r.ProfileRevision, &r.CoreBinarySHA256, &r.RegistryRevision, &stagesJSON,
		&r.NodeID, &r.InboundID, &r.ConfigRevision, &r.Protocol, &r.Transport, &r.Security, &r.CoreVersion, &r.ClientVersion,
		&r.WorkloadID, &r.WorkloadVersion, &r.ISPFamily, &r.ASN, &r.Region, &r.AccessType, &accVer,
		&r.ExperimentID, &r.ExperimentArm, &r.PairID, &measured, &received, &wStart, &wEnd,
		&r.WarmupMs, &r.DurationMs, &r.Parallelism, &r.Attempts, &r.Successes, &r.Failures, &r.Timeouts, &r.ConnectFailures, &r.Interrupted, &r.Completed,
		&r.DLAttemptedBytes, &r.DLTransferredBytes, &r.DLDurationMs, &r.DLGoodputMbps, &r.DLGoodputState,
		&r.ULAttemptedBytes, &r.ULTransferredBytes, &r.ULDurationMs, &r.ULGoodputMbps, &r.ULGoodputState,
		&r.WarmupBytes, &r.ProbeBytes, &r.InterruptedBytes, &r.EstimatedWireBytes,
		&r.ConnectMs, &r.ConnectState, &r.RTTP50Ms, &r.RTTP50State, &r.RTTP95Ms, &r.RTTP95State, &r.RTTP99Ms, &r.RTTP99State,
		&r.LoadedRTTMs, &r.LoadedRTTState, &r.JitterMs, &r.JitterState, &r.PacketLossRate, &r.PacketLossState,
		&r.RetransRate, &r.RetransState, &r.CancelReason, &r.ValidationStatus, &flagsJSON,
		&inv, &r.InvalidatedReason, &r.InvalidatedBy, &invAt); err != nil {
		return BenchmarkResultRecord{}, err
	}
	if strings.TrimSpace(r.PathClassification) == "" {
		r.PathClassification = "path_unverified"
	}
	r.AccessTypeVerified = accVer == 1
	r.Invalidated = inv == 1
	_ = json.Unmarshal([]byte(flagsJSON), &r.ValidationFlags)
	_ = json.Unmarshal([]byte(stagesJSON), &r.ValidationStages)
	r.MeasuredAt = timeFromUnix(measured)
	r.ReceivedAt = timeFromUnix(received)
	r.WindowStart = timeFromUnix(wStart)
	r.WindowEnd = timeFromUnix(wEnd)
	r.InvalidatedAt = timeFromUnix(invAt)
	return r, nil
}

// CheckBenchmarkResultIdempotency checks if resultID already exists for agentID/jobID.
// Returns (true, false, nil) if exact duplicate; (false, true, ErrConflict) on mismatch;
// (false, false, nil) if unseen.
func (s *Store) CheckBenchmarkResultIdempotency(resultID, jobID, agentID, payloadSHA256 string) (replayed bool, conflict bool, err error) {
	var existJob, existAgent, existSHA string
	err = s.db.QueryRow(`SELECT job_id, agent_id, payload_sha256 FROM benchmark_results WHERE result_id=?`, resultID).
		Scan(&existJob, &existAgent, &existSHA)
	if err == sql.ErrNoRows {
		return false, false, nil
	}
	if err != nil {
		return false, false, err
	}
	if existJob != jobID || existAgent != agentID || existSHA != payloadSHA256 {
		return false, true, fmt.Errorf("%w: result_id %s already exists with differing payload or job", ErrConflict, resultID)
	}
	return true, false, nil
}

func insertBenchmarkResultTx(tx *sql.Tx, r BenchmarkResultRecord, attempts []BenchmarkAttemptRecord) error {
	if r.ValidationFlags == nil {
		r.ValidationFlags = []string{}
	}
	if r.ValidationStages == nil {
		r.ValidationStages = []string{}
	}
	if strings.TrimSpace(r.PathClassification) == "" {
		r.PathClassification = "path_unverified"
	}
	flagsRaw, _ := json.Marshal(r.ValidationFlags)
	stagesRaw, _ := json.Marshal(r.ValidationStages)
	if _, err := tx.Exec(`INSERT INTO benchmark_results (`+resultColumns+`)
		VALUES (`+strings.TrimSuffix(strings.Repeat("?,", 89), ",")+`)`,
		r.ResultID, r.JobID, r.LeaseToken, r.AgentID, r.EndpointID, r.SchemaVersion, r.PayloadSHA256,
		r.EvidenceSource, r.PathClassification, r.AgentNetworkIdentity, r.DestinationIdentity, r.EndpointInstanceID, r.ConnectionContext, r.CorroborationToken,
		r.LabRunID, r.ProfileID, r.ProfileRevision, r.CoreBinarySHA256, r.RegistryRevision, string(stagesRaw),
		r.NodeID, r.InboundID, r.ConfigRevision, r.Protocol, r.Transport, r.Security, r.CoreVersion, r.ClientVersion,
		r.WorkloadID, r.WorkloadVersion, r.ISPFamily, r.ASN, r.Region, r.AccessType, boolInt(r.AccessTypeVerified),
		r.ExperimentID, r.ExperimentArm, r.PairID, unixOrZero(r.MeasuredAt), unixOrZero(r.ReceivedAt),
		unixOrZero(r.WindowStart), unixOrZero(r.WindowEnd),
		r.WarmupMs, r.DurationMs, r.Parallelism, r.Attempts, r.Successes, r.Failures, r.Timeouts, r.ConnectFailures, r.Interrupted, r.Completed,
		r.DLAttemptedBytes, r.DLTransferredBytes, r.DLDurationMs, r.DLGoodputMbps, r.DLGoodputState,
		r.ULAttemptedBytes, r.ULTransferredBytes, r.ULDurationMs, r.ULGoodputMbps, r.ULGoodputState,
		r.WarmupBytes, r.ProbeBytes, r.InterruptedBytes, r.EstimatedWireBytes,
		r.ConnectMs, r.ConnectState, r.RTTP50Ms, r.RTTP50State, r.RTTP95Ms, r.RTTP95State, r.RTTP99Ms, r.RTTP99State,
		r.LoadedRTTMs, r.LoadedRTTState, r.JitterMs, r.JitterState, r.PacketLossRate, r.PacketLossState,
		r.RetransRate, r.RetransState, r.CancelReason, r.ValidationStatus, string(flagsRaw),
		boolInt(r.Invalidated), r.InvalidatedReason, r.InvalidatedBy, unixOrZero(r.InvalidatedAt)); err != nil {
		return err
	}
	for _, a := range attempts {
		if _, err := tx.Exec(`INSERT INTO benchmark_attempts
			(attempt_id,result_id,job_id,seq,direction,attempted_bytes,transferred_bytes,warmup_ms,duration_ms,
			 connect_ms,rtt_ms,goodput_mbps,succeeded,timed_out,connect_failed,interrupted,error_code,recorded_at)
			VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
			a.AttemptID, r.ResultID, r.JobID, a.Seq, a.Direction, a.AttemptedBytes, a.TransferredBytes,
			a.WarmupMs, a.DurationMs, a.ConnectMs, a.RTTMs, a.GoodputMbps, boolInt(a.Succeeded),
			boolInt(a.TimedOut), boolInt(a.ConnectFailed), boolInt(a.Interrupted), a.ErrorCode, unixOrZero(a.RecordedAt)); err != nil {
			return err
		}
	}
	return nil
}

// CompleteBenchmarkJobWithResult atomically enforces idempotency, job state,
// lease token matching, and single-execution result uniqueness before storing
// the result and closing the job in one SQLite transaction.
func (s *Store) CompleteBenchmarkJobWithResult(
	r BenchmarkResultRecord,
	attempts []BenchmarkAttemptRecord,
	expectedLeaseToken string,
	allowMultiResult bool,
	toState string,
	bytesUsed int64,
	finishedAt time.Time,
	errDetail string,
) (replayed bool, conflict bool, stateConflict bool, err error) {
	if strings.TrimSpace(r.ResultID) == "" || strings.TrimSpace(r.JobID) == "" {
		return false, false, false, fmt.Errorf("result_id and job_id are required")
	}
	tx, err := s.db.Begin()
	if err != nil {
		return false, false, false, err
	}
	defer tx.Rollback()

	var existJob, existAgent, existSHA string
	err = tx.QueryRow(`SELECT job_id, agent_id, payload_sha256 FROM benchmark_results WHERE result_id=?`, r.ResultID).
		Scan(&existJob, &existAgent, &existSHA)
	if err == nil {
		if existJob == r.JobID && existAgent == r.AgentID && existSHA == r.PayloadSHA256 {
			return true, false, false, nil
		}
		return false, true, false, fmt.Errorf("%w: result_id %s already exists with differing payload", ErrConflict, r.ResultID)
	}
	if err != sql.ErrNoRows {
		return false, false, false, err
	}

	var curState, curLease string
	var jobAllowMulti int
	var prevBytesUsed int64
	if err := tx.QueryRow(`SELECT state, lease_token, allow_multi_result, bytes_used FROM benchmark_jobs WHERE job_id=?`, r.JobID).
		Scan(&curState, &curLease, &jobAllowMulti, &prevBytesUsed); err != nil {
		return false, false, false, err
	}
	if curState != "leased" && curState != "running" {
		return false, false, true, fmt.Errorf("%w: job %s is in state %q, expected leased or running", ErrStateConflict, r.JobID, curState)
	}
	if expectedLeaseToken != "" && curLease != expectedLeaseToken {
		return false, false, true, fmt.Errorf("%w: job %s lease token mismatch", ErrStateConflict, r.JobID)
	}
	if !allowMultiResult && jobAllowMulti == 0 {
		var cnt int
		if err := tx.QueryRow(`SELECT COUNT(*) FROM benchmark_results WHERE job_id=?`, r.JobID).Scan(&cnt); err != nil {
			return false, false, false, err
		}
		if cnt > 0 {
			return false, true, false, fmt.Errorf("%w: job %s already has a recorded execution result", ErrConflict, r.JobID)
		}
	}

	if err := insertBenchmarkResultTx(tx, r, attempts); err != nil {
		return false, false, false, err
	}
	totBytes, _ := safeAddStorageInt64(prevBytesUsed, bytesUsed)
	res, err := tx.Exec(`UPDATE benchmark_jobs SET state=?, bytes_used=?, finished_at=?, error_detail=?
		WHERE job_id=? AND state=?`,
		toState, totBytes, unixOrZero(finishedAt), errDetail, r.JobID, curState)
	if err != nil {
		return false, false, false, err
	}
	if n, rerr := res.RowsAffected(); rerr == nil && n != 1 {
		return false, false, true, ErrStateConflict
	}
	if err := tx.Commit(); err != nil {
		return false, false, false, err
	}
	return false, false, false, nil
}

// InsertBenchmarkResult inserts a validated benchmark result and its attempt
// rows atomically. It provides idempotency by result_id:
//   - identical payload_sha256 -> replayed=true, conflict=false, err=nil
//   - differing payload_sha256 -> replayed=false, conflict=true, err=ErrConflict
func (s *Store) InsertBenchmarkResult(r BenchmarkResultRecord, attempts []BenchmarkAttemptRecord) (replayed bool, conflict bool, err error) {
	if strings.TrimSpace(r.ResultID) == "" || strings.TrimSpace(r.JobID) == "" {
		return false, false, fmt.Errorf("result_id and job_id are required")
	}
	tx, err := s.db.Begin()
	if err != nil {
		return false, false, err
	}
	defer tx.Rollback()

	var existingSHA string
	err = tx.QueryRow(`SELECT payload_sha256 FROM benchmark_results WHERE result_id=?`, r.ResultID).Scan(&existingSHA)
	if err == nil {
		if existingSHA == r.PayloadSHA256 {
			return true, false, nil
		}
		return false, true, fmt.Errorf("%w: result_id %s already exists with different payload", ErrConflict, r.ResultID)
	}
	if err != sql.ErrNoRows {
		return false, false, err
	}

	if err := insertBenchmarkResultTx(tx, r, attempts); err != nil {
		return false, false, err
	}
	if err := tx.Commit(); err != nil {
		return false, false, err
	}
	return false, false, nil
}

func (s *Store) BenchmarkResultByID(resultID string) (BenchmarkResultRecord, error) {
	row := s.db.QueryRow(`SELECT `+resultColumns+` FROM benchmark_results WHERE result_id=?`, resultID)
	return scanBenchmarkResult(row.Scan)
}

func (s *Store) QueryBenchmarkResults(f BenchmarkResultFilter) ([]BenchmarkResultRecord, error) {
	var where []string
	var args []any
	if !f.From.IsZero() {
		where = append(where, "measured_at>=?")
		args = append(args, unixOrZero(f.From))
	}
	if !f.To.IsZero() {
		where = append(where, "measured_at<=?")
		args = append(args, unixOrZero(f.To))
	}
	if f.ISPFamily != "" {
		where = append(where, "isp_family=?")
		args = append(args, f.ISPFamily)
	}
	if f.ASN != 0 {
		where = append(where, "asn=?")
		args = append(args, f.ASN)
	}
	if f.AgentID != "" {
		where = append(where, "agent_id=?")
		args = append(args, f.AgentID)
	}
	if f.NodeID != "" {
		where = append(where, "node_id=?")
		args = append(args, f.NodeID)
	}
	if f.InboundID != 0 {
		where = append(where, "inbound_id=?")
		args = append(args, f.InboundID)
	}
	if f.ConfigRevision != "" {
		where = append(where, "config_revision=?")
		args = append(args, f.ConfigRevision)
	}
	if f.EvidenceSource != "" {
		where = append(where, "evidence_source=?")
		args = append(args, f.EvidenceSource)
	}
	if f.ExperimentID != "" {
		where = append(where, "experiment_id=?")
		args = append(args, f.ExperimentID)
	}
	if !f.IncludeInvalidated {
		where = append(where, "invalidated=0")
	}

	q := `SELECT ` + resultColumns + ` FROM benchmark_results`
	if len(where) > 0 {
		q += " WHERE " + strings.Join(where, " AND ")
	}
	q += " ORDER BY measured_at DESC, result_id DESC"
	if f.Limit > 0 {
		q += fmt.Sprintf(" LIMIT %d", f.Limit)
	}
	rows, err := s.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []BenchmarkResultRecord
	for rows.Next() {
		r, err := scanBenchmarkResult(rows.Scan)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *Store) BenchmarkAttemptsByJob(jobID string) ([]BenchmarkAttemptRecord, error) {
	rows, err := s.db.Query(`SELECT attempt_id,result_id,job_id,seq,direction,attempted_bytes,transferred_bytes,
		warmup_ms,duration_ms,connect_ms,rtt_ms,goodput_mbps,succeeded,timed_out,connect_failed,interrupted,error_code,recorded_at
		FROM benchmark_attempts WHERE job_id=? ORDER BY seq`, jobID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []BenchmarkAttemptRecord
	for rows.Next() {
		var a BenchmarkAttemptRecord
		var succ, to, cf, intr int
		var rec int64
		if err := rows.Scan(&a.AttemptID, &a.ResultID, &a.JobID, &a.Seq, &a.Direction, &a.AttemptedBytes,
			&a.TransferredBytes, &a.WarmupMs, &a.DurationMs, &a.ConnectMs, &a.RTTMs, &a.GoodputMbps,
			&succ, &to, &cf, &intr, &a.ErrorCode, &rec); err != nil {
			return nil, err
		}
		a.Succeeded = succ == 1
		a.TimedOut = to == 1
		a.ConnectFailed = cf == 1
		a.Interrupted = intr == 1
		a.RecordedAt = timeFromUnix(rec)
		out = append(out, a)
	}
	return out, rows.Err()
}

// InvalidateBenchmarkResult performs an auditable soft-invalidation of a result
// record without deleting historical evidence.
func (s *Store) InvalidateBenchmarkResult(resultID, actor, reason string, at time.Time) error {
	res, err := s.db.Exec(`UPDATE benchmark_results SET invalidated=1, invalidated_reason=?, invalidated_by=?, invalidated_at=?
		WHERE result_id=?`, reason, actor, unixOrZero(at), resultID)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err == nil && n == 0 {
		return sql.ErrNoRows
	}
	return nil
}

// --- Aggregates ---

func (s *Store) UpsertBenchmarkAggregate(a BenchmarkAggregateRecord) error {
	_, err := s.db.Exec(`INSERT INTO benchmark_aggregates
		(aggregate_key,evidence_source,isp_family,asn,node_id,inbound_id,config_revision,
		 protocol,transport,security,workload_id,workload_version,endpoint_id,experiment_id,
		 coverage_status,evidence_quality,operational_eligible,sample_count,independent_agents,
		 independent_windows,payload_json,last_measured_at,computed_at,expires_at)
		VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(aggregate_key) DO UPDATE SET
			coverage_status=excluded.coverage_status, evidence_quality=excluded.evidence_quality,
			operational_eligible=excluded.operational_eligible, sample_count=excluded.sample_count,
			independent_agents=excluded.independent_agents, independent_windows=excluded.independent_windows,
			payload_json=excluded.payload_json, last_measured_at=excluded.last_measured_at,
			computed_at=excluded.computed_at, expires_at=excluded.expires_at`,
		a.AggregateKey, a.EvidenceSource, a.ISPFamily, a.ASN, a.NodeID, a.InboundID, a.ConfigRevision,
		a.Protocol, a.Transport, a.Security, a.WorkloadID, a.WorkloadVersion, a.EndpointID, a.ExperimentID,
		a.CoverageStatus, a.EvidenceQuality, boolInt(a.OperationalElig), a.SampleCount, a.IndependentAgents,
		a.IndependentWindows, a.PayloadJSON, unixOrZero(a.LastMeasuredAt), unixOrZero(a.ComputedAt), unixOrZero(a.ExpiresAt))
	return err
}

func (s *Store) QueryBenchmarkAggregates(f BenchmarkAggregateFilter, now time.Time) ([]BenchmarkAggregateRecord, error) {
	var where []string
	var args []any
	if f.ISPFamily != "" {
		where = append(where, "isp_family=?")
		args = append(args, f.ISPFamily)
	}
	if f.EvidenceSource != "" {
		where = append(where, "evidence_source=?")
		args = append(args, f.EvidenceSource)
	}
	if f.NodeID != "" {
		where = append(where, "node_id=?")
		args = append(args, f.NodeID)
	}
	if f.InboundID != 0 {
		where = append(where, "inbound_id=?")
		args = append(args, f.InboundID)
	}
	if f.ExperimentID != "" {
		where = append(where, "experiment_id=?")
		args = append(args, f.ExperimentID)
	}
	if !f.IncludeExpired {
		where = append(where, "expires_at>?")
		args = append(args, unixOrZero(now))
	}
	q := `SELECT aggregate_key,evidence_source,isp_family,asn,node_id,inbound_id,config_revision,
		protocol,transport,security,workload_id,workload_version,endpoint_id,experiment_id,
		coverage_status,evidence_quality,operational_eligible,sample_count,independent_agents,
		independent_windows,payload_json,last_measured_at,computed_at,expires_at
		FROM benchmark_aggregates`
	if len(where) > 0 {
		q += " WHERE " + strings.Join(where, " AND ")
	}
	q += " ORDER BY last_measured_at DESC, aggregate_key"
	rows, err := s.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []BenchmarkAggregateRecord
	for rows.Next() {
		var a BenchmarkAggregateRecord
		var elig int
		var lastMeas, comp, exp int64
		if err := rows.Scan(&a.AggregateKey, &a.EvidenceSource, &a.ISPFamily, &a.ASN, &a.NodeID, &a.InboundID,
			&a.ConfigRevision, &a.Protocol, &a.Transport, &a.Security, &a.WorkloadID, &a.WorkloadVersion,
			&a.EndpointID, &a.ExperimentID, &a.CoverageStatus, &a.EvidenceQuality, &elig, &a.SampleCount,
			&a.IndependentAgents, &a.IndependentWindows, &a.PayloadJSON, &lastMeas, &comp, &exp); err != nil {
			return nil, err
		}
		a.OperationalElig = elig == 1
		a.LastMeasuredAt = timeFromUnix(lastMeas)
		a.ComputedAt = timeFromUnix(comp)
		a.ExpiresAt = timeFromUnix(exp)
		out = append(out, a)
	}
	return out, rows.Err()
}

// --- Experiments ---

func (s *Store) InsertExperimentDefinition(d ExperimentDefinitionRecord) error {
	_, err := s.db.Exec(`INSERT INTO experiment_definitions
		(experiment_id,name,baseline_arm,candidate_arm,baseline_revision,candidate_revision,
		 workload_id,workload_version,endpoint_id,context_json,policy_version,allow_protocol_diff,allow_lab_evidence,status,created_by,created_at)
		VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		d.ExperimentID, d.Name, d.BaselineArm, d.CandidateArm, d.BaselineRevision, d.CandidateRevision,
		d.WorkloadID, d.WorkloadVersion, d.EndpointID, d.ContextJSON, d.PolicyVersion, boolInt(d.AllowProtocolDiff),
		boolInt(d.AllowLabEvidence), d.Status, d.CreatedBy, unixOrZero(d.CreatedAt))
	return err
}

func scanExperimentDef(scan func(dest ...any) error) (ExperimentDefinitionRecord, error) {
	var d ExperimentDefinitionRecord
	var allow, allowLab int
	var created int64
	if err := scan(&d.ExperimentID, &d.Name, &d.BaselineArm, &d.CandidateArm, &d.BaselineRevision,
		&d.CandidateRevision, &d.WorkloadID, &d.WorkloadVersion, &d.EndpointID, &d.ContextJSON,
		&d.PolicyVersion, &allow, &allowLab, &d.Status, &d.CreatedBy, &created); err != nil {
		return ExperimentDefinitionRecord{}, err
	}
	d.AllowProtocolDiff = allow == 1
	d.AllowLabEvidence = allowLab == 1
	d.CreatedAt = timeFromUnix(created)
	return d, nil
}

func (s *Store) ExperimentDefinitionByID(experimentID string) (ExperimentDefinitionRecord, error) {
	row := s.db.QueryRow(`SELECT experiment_id,name,baseline_arm,candidate_arm,baseline_revision,candidate_revision,
		workload_id,workload_version,endpoint_id,context_json,policy_version,allow_protocol_diff,allow_lab_evidence,status,created_by,created_at
		FROM experiment_definitions WHERE experiment_id=?`, experimentID)
	return scanExperimentDef(row.Scan)
}

func (s *Store) ListExperimentDefinitions() ([]ExperimentDefinitionRecord, error) {
	rows, err := s.db.Query(`SELECT experiment_id,name,baseline_arm,candidate_arm,baseline_revision,candidate_revision,
		workload_id,workload_version,endpoint_id,context_json,policy_version,allow_protocol_diff,allow_lab_evidence,status,created_by,created_at
		FROM experiment_definitions ORDER BY created_at DESC, experiment_id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []ExperimentDefinitionRecord{}
	for rows.Next() {
		d, err := scanExperimentDef(rows.Scan)
		if err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

func (s *Store) UpdateExperimentStatus(experimentID, status string) error {
	res, err := s.db.Exec(`UPDATE experiment_definitions SET status=? WHERE experiment_id=?`, status, experimentID)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err == nil && n == 0 {
		return sql.ErrNoRows
	}
	return nil
}

func (s *Store) InsertExperimentEvaluation(e ExperimentEvaluationRecord) error {
	// Deployment approval is always false at storage boundary too.
	_, err := s.db.Exec(`INSERT INTO experiment_evaluations
		(evaluation_id,experiment_id,pair_id,policy_version,decision_id,review_eligible,deployment_approved,comparable,summary_json,evaluated_at)
		VALUES (?,?,?,?,?,?,0,?,?,?)`,
		e.EvaluationID, e.ExperimentID, e.PairID, e.PolicyVersion, e.DecisionID,
		boolInt(e.ReviewEligible), boolInt(e.Comparable), e.SummaryJSON, unixOrZero(e.EvaluatedAt))
	return err
}

func (s *Store) ListExperimentEvaluations(experimentID string, limit int) ([]ExperimentEvaluationRecord, error) {
	if limit <= 0 {
		limit = 20
	}
	q := `SELECT evaluation_id,experiment_id,pair_id,policy_version,decision_id,review_eligible,deployment_approved,comparable,summary_json,evaluated_at
		FROM experiment_evaluations`
	var args []any
	if experimentID != "" {
		q += ` WHERE experiment_id=?`
		args = append(args, experimentID)
	}
	q += ` ORDER BY evaluated_at DESC, evaluation_id DESC LIMIT ?`
	args = append(args, limit)
	rows, err := s.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ExperimentEvaluationRecord
	for rows.Next() {
		var e ExperimentEvaluationRecord
		var rev, dep, comp int
		var evalAt int64
		if err := rows.Scan(&e.EvaluationID, &e.ExperimentID, &e.PairID, &e.PolicyVersion, &e.DecisionID,
			&rev, &dep, &comp, &e.SummaryJSON, &evalAt); err != nil {
			return nil, err
		}
		e.ReviewEligible = rev == 1
		e.DeploymentApproved = dep == 1
		e.Comparable = comp == 1
		e.EvaluatedAt = timeFromUnix(evalAt)
		out = append(out, e)
	}
	return out, rows.Err()
}

// --- Retention ---

// PruneBenchmark bounds storage growth by removing expired nonces, expired
// aggregates, and terminal benchmark records older than retentionDays.
// Foreign-key children (attempts, results) are deleted before parent jobs.
func (s *Store) PruneBenchmark(retentionDays int, now time.Time) error {
	if retentionDays <= 0 {
		retentionDays = 30
	}
	cutoff := now.AddDate(0, 0, -retentionDays).Unix()
	nowUnix := now.Unix()

	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()

	if _, err := tx.Exec(`DELETE FROM benchmark_seen_nonces WHERE expires_at<?`, nowUnix); err != nil {
		return err
	}
	if _, err := tx.Exec(`DELETE FROM benchmark_aggregates WHERE expires_at<?`, nowUnix); err != nil {
		return err
	}
	if _, err := tx.Exec(`DELETE FROM benchmark_attempts WHERE result_id IN (
		SELECT result_id FROM benchmark_results WHERE received_at<?
	)`, cutoff); err != nil {
		return err
	}
	if _, err := tx.Exec(`DELETE FROM benchmark_results WHERE received_at<?`, cutoff); err != nil {
		return err
	}
	if _, err := tx.Exec(`DELETE FROM benchmark_jobs WHERE state IN ('completed','failed','cancelled','expired')
		AND created_at<? AND job_id NOT IN (SELECT DISTINCT job_id FROM benchmark_results)`, cutoff); err != nil {
		return err
	}
	return tx.Commit()
}
