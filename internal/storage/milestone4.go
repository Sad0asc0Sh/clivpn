package storage

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

// LabRuntimeArtifactRecord persists a verified or tracked laboratory core binary
// along with ELF/SHA-256 verification and revocation audit metadata.
type LabRuntimeArtifactRecord struct {
	ArtifactID     string    `json:"artifact_id"`
	CoreFamily     string    `json:"core_family"`
	Version        string    `json:"version"`
	Platform       string    `json:"platform"`
	Arch           string    `json:"arch"`
	ELFMachine     string    `json:"elf_machine,omitempty"`
	SourceType     string    `json:"source_type"`
	SourceURL      string    `json:"source_url,omitempty"`
	ReleaseTag     string    `json:"release_tag,omitempty"`
	BinaryPath     string    `json:"binary_path"`
	PinnedPath     string    `json:"pinned_path,omitempty"`
	SHA256         string    `json:"sha256"`
	ExpectedSHA256 string    `json:"expected_sha256"`
	FileSizeBytes  int64     `json:"file_size_bytes"`
	Verified       bool      `json:"verified"`
	Revoked        bool      `json:"revoked"`
	RevokedReason  string    `json:"revoked_reason,omitempty"`
	RevokedAt      time.Time `json:"revoked_at,omitempty"`
	VerifiedAt     time.Time `json:"verified_at"`
	ExpiresAt      time.Time `json:"expires_at,omitempty"`
	VerifiedBy     string    `json:"verified_by,omitempty"`
	Notes          string    `json:"notes,omitempty"`
}

// LabResearchJobRecord persists one bounded, recoverable laboratory research job.
type LabResearchJobRecord struct {
	JobID           string    `json:"job_id"`
	DedupeKey       string    `json:"dedupe_key,omitempty"`
	ProfileID       string    `json:"profile_id"`
	ProfileRevision int       `json:"profile_revision"`
	CoreFamily      string    `json:"core_family"`
	ArtifactID      string    `json:"artifact_id,omitempty"`
	ArtifactSHA256  string    `json:"artifact_sha256,omitempty"`
	Status          string    `json:"status"`
	EvidenceSource  string    `json:"evidence_source"`
	EstimatedBytes  int64     `json:"estimated_bytes"`
	ActualBytes     int64     `json:"actual_bytes"`
	LabRunID        string    `json:"lab_run_id,omitempty"`
	ErrorDetail     string    `json:"error_detail,omitempty"`
	RequestedBy     string    `json:"requested_by,omitempty"`
	CreatedAt       time.Time `json:"created_at"`
	StartedAt       time.Time `json:"started_at,omitempty"`
	UpdatedAt       time.Time `json:"updated_at"`
	CompletedAt     time.Time `json:"completed_at,omitempty"`
}

// LabStageResultRecord persists one ordered 12-stage laboratory pipeline result.
type LabStageResultRecord struct {
	ID            int64     `json:"id,omitempty"`
	LabRunID      string    `json:"lab_run_id"`
	StageOrder    int       `json:"stage_order"`
	Stage         string    `json:"stage"`
	Outcome       string    `json:"outcome"`
	ExecutionKind string    `json:"execution_kind"`
	Details       string    `json:"details,omitempty"`
	Error         string    `json:"error,omitempty"`
	DurationMs    int64     `json:"duration_ms"`
	StartedAt     time.Time `json:"started_at"`
	CompletedAt   time.Time `json:"completed_at"`
}

// LabProbeMetricsRecord persists measured application goodput/RTT/jitter inside a lab container.
type LabProbeMetricsRecord struct {
	LabRunID           string    `json:"lab_run_id"`
	EvidenceSource     string    `json:"evidence_source"`
	Ready              bool      `json:"ready"`
	ClientReady        bool      `json:"client_ready"`
	TunnelVerified     bool      `json:"tunnel_verified"`
	EndpointInstanceID string    `json:"endpoint_instance_id,omitempty"`
	ServerDialMs       float64   `json:"server_dial_ms"`
	DLAttemptedBytes   int64     `json:"dl_attempted_bytes"`
	DLTransferredBytes int64     `json:"dl_transferred_bytes"`
	DLDurationMs       int64     `json:"dl_duration_ms"`
	DLGoodputMbps      float64   `json:"dl_goodput_mbps"`
	ULAttemptedBytes   int64     `json:"ul_attempted_bytes"`
	ULTransferredBytes int64     `json:"ul_transferred_bytes"`
	ULDurationMs       int64     `json:"ul_duration_ms"`
	ULGoodputMbps      float64   `json:"ul_goodput_mbps"`
	ConnectMs          float64   `json:"connect_ms"`
	RTTP50Ms           float64   `json:"rtt_p50_ms"`
	RTTP95Ms           float64   `json:"rtt_p95_ms"`
	RTTP99Ms           float64   `json:"rtt_p99_ms"`
	LoadedRTTMs        float64   `json:"loaded_rtt_ms"`
	JitterMs           float64   `json:"jitter_ms"`
	Attempts           int       `json:"attempts"`
	Successes          int       `json:"successes"`
	Failures           int       `json:"failures"`
	RecordedAt         time.Time `json:"recorded_at"`
	PayloadJSON        string    `json:"payload_json,omitempty"`
}

// LabKnowledgeRecord persists non-production laboratory research findings strictly
// marked production_approved=0 and evidence_source='lab_validation'.
type LabKnowledgeRecord struct {
	KnowledgeID          string    `json:"knowledge_id"`
	LabRunID             string    `json:"lab_run_id"`
	ProfileID            string    `json:"profile_id"`
	ProfileRevision      int       `json:"profile_revision"`
	CoreFamily           string    `json:"core_family"`
	CoreVersion          string    `json:"core_version,omitempty"`
	CoreBinarySHA256     string    `json:"core_binary_sha256,omitempty"`
	ConfigSHA256         string    `json:"config_sha256,omitempty"`
	IsolationBackend     string    `json:"isolation_backend"`
	RealRuntimeValidated bool      `json:"real_runtime_validated"`
	ProductionApproved   bool      `json:"production_approved"` // enforced 0 in DB
	EvidenceSource       string    `json:"evidence_source"`     // enforced 'lab_validation' in DB
	Verdict              string    `json:"verdict"`
	MTUVerdict           string    `json:"mtu_verdict,omitempty"`
	DLGoodputMbps        float64   `json:"dl_goodput_mbps"`
	ULGoodputMbps        float64   `json:"ul_goodput_mbps"`
	RTTP50Ms             float64   `json:"rtt_p50_ms"`
	RTTP95Ms             float64   `json:"rtt_p95_ms"`
	JitterMs             float64   `json:"jitter_ms"`
	FailureCategory      string    `json:"failure_category,omitempty"`
	FailureReason        string    `json:"failure_reason,omitempty"`
	PayloadJSON          string    `json:"payload_json,omitempty"`
	ObservedAt           time.Time `json:"observed_at"`
}

// LabMTUAssessmentRecord persists laboratory/schema MTU compatibility verdicts.
type LabMTUAssessmentRecord struct {
	AssessmentID              string    `json:"assessment_id"`
	LabRunID                  string    `json:"lab_run_id,omitempty"`
	CoreFamily                string    `json:"core_family"`
	Protocol                  string    `json:"protocol"`
	Transport                 string    `json:"transport"`
	ConfiguredMTU             int       `json:"configured_mtu,omitempty"`
	RecommendedCeiling        int       `json:"recommended_ceiling"`
	Verdict                   string    `json:"verdict"`
	ProbeVerified             bool      `json:"probe_verified"`
	ProductionMutationAllowed bool      `json:"production_mutation_allowed"` // enforced 0 in DB
	PayloadJSON               string    `json:"payload_json,omitempty"`
	AssessedAt                time.Time `json:"assessed_at"`
}

// LabResourceUsageRecord persists bounded CPU/memory/PID container snapshots.
type LabResourceUsageRecord struct {
	UsageID     string    `json:"usage_id"`
	LabRunID    string    `json:"lab_run_id"`
	Backend     string    `json:"backend"`
	ContainerID string    `json:"container_id,omitempty"`
	CPUPercent  string    `json:"cpu_percent,omitempty"`
	MemoryUsage string    `json:"memory_usage,omitempty"`
	PIDsCurrent int       `json:"pids_current"`
	NetworkMode string    `json:"network_mode,omitempty"`
	CapturedAt  time.Time `json:"captured_at"`
	PayloadJSON string    `json:"payload_json,omitempty"`
}

func migrateMilestone4(db *sql.DB) error {
	if err := ensureColumns(db, "laboratory_runs", []colDef{
		{name: "isolation_backend", ddl: "TEXT NOT NULL DEFAULT ''"},
		{name: "renderer_version", ddl: "TEXT NOT NULL DEFAULT ''"},
		{name: "server_config_sha256", ddl: "TEXT NOT NULL DEFAULT ''"},
		{name: "client_config_sha256", ddl: "TEXT NOT NULL DEFAULT ''"},
		{name: "failure_category", ddl: "TEXT NOT NULL DEFAULT ''"},
		{name: "probe_json", ddl: "TEXT NOT NULL DEFAULT '{}'"},
	}); err != nil {
		return err
	}

	stmts := []string{
		`CREATE TABLE IF NOT EXISTS lab_runtime_artifacts (
			artifact_id TEXT PRIMARY KEY,
			core_family TEXT NOT NULL,
			version TEXT NOT NULL,
			platform TEXT NOT NULL,
			arch TEXT NOT NULL,
			elf_machine TEXT NOT NULL DEFAULT '',
			source_type TEXT NOT NULL CHECK(source_type IN ('approved_upstream','operator_pinned','unverified_local')),
			source_url TEXT NOT NULL DEFAULT '',
			release_tag TEXT NOT NULL DEFAULT '',
			binary_path TEXT NOT NULL DEFAULT '',
			pinned_path TEXT NOT NULL DEFAULT '',
			sha256 TEXT NOT NULL,
			expected_sha256 TEXT NOT NULL DEFAULT '',
			file_size_bytes INTEGER NOT NULL DEFAULT 0,
			verified INTEGER NOT NULL DEFAULT 0,
			revoked INTEGER NOT NULL DEFAULT 0,
			revoked_reason TEXT NOT NULL DEFAULT '',
			revoked_at INTEGER NOT NULL DEFAULT 0,
			verified_at INTEGER NOT NULL,
			expires_at INTEGER NOT NULL DEFAULT 0,
			verified_by TEXT NOT NULL DEFAULT '',
			notes TEXT NOT NULL DEFAULT ''
		)`,
		`CREATE INDEX IF NOT EXISTS idx_lab_art_core_ver ON lab_runtime_artifacts (core_family, version, revoked)`,

		`CREATE TABLE IF NOT EXISTS lab_research_jobs (
			job_id TEXT PRIMARY KEY,
			dedupe_key TEXT NOT NULL DEFAULT '',
			profile_id TEXT NOT NULL,
			profile_revision INTEGER NOT NULL,
			core_family TEXT NOT NULL,
			artifact_id TEXT NOT NULL DEFAULT '',
			artifact_sha256 TEXT NOT NULL DEFAULT '',
			status TEXT NOT NULL CHECK(status IN ('queued','running','completed','failed','blocked','paused','interrupted','canceled')),
			evidence_source TEXT NOT NULL DEFAULT 'lab_validation' CHECK(evidence_source='lab_validation'),
			estimated_bytes INTEGER NOT NULL DEFAULT 0,
			actual_bytes INTEGER NOT NULL DEFAULT 0,
			lab_run_id TEXT NOT NULL DEFAULT '',
			error_detail TEXT NOT NULL DEFAULT '',
			requested_by TEXT NOT NULL DEFAULT '',
			created_at INTEGER NOT NULL,
			started_at INTEGER NOT NULL DEFAULT 0,
			updated_at INTEGER NOT NULL,
			completed_at INTEGER NOT NULL DEFAULT 0
		)`,
		`CREATE UNIQUE INDEX IF NOT EXISTS idx_lab_rjobs_dedupe ON lab_research_jobs (dedupe_key) WHERE dedupe_key != ''`,
		`CREATE INDEX IF NOT EXISTS idx_lab_rjobs_status_time ON lab_research_jobs (status, created_at)`,

		`CREATE TABLE IF NOT EXISTS lab_stage_results (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			lab_run_id TEXT NOT NULL,
			stage_order INTEGER NOT NULL DEFAULT 0,
			stage TEXT NOT NULL,
			outcome TEXT NOT NULL CHECK(outcome IN ('passed','failed','blocked','unavailable','not_tested','skipped','synthetic_fixture_passed')),
			execution_kind TEXT NOT NULL,
			details TEXT NOT NULL DEFAULT '',
			error TEXT NOT NULL DEFAULT '',
			duration_ms INTEGER NOT NULL DEFAULT 0,
			started_at INTEGER NOT NULL,
			completed_at INTEGER NOT NULL
		)`,
		`CREATE INDEX IF NOT EXISTS idx_lab_stages_run_ord ON lab_stage_results (lab_run_id, stage_order, id)`,

		`CREATE TABLE IF NOT EXISTS lab_probe_metrics (
			lab_run_id TEXT PRIMARY KEY,
			evidence_source TEXT NOT NULL DEFAULT 'lab_validation' CHECK(evidence_source='lab_validation'),
			ready INTEGER NOT NULL DEFAULT 0,
			client_ready INTEGER NOT NULL DEFAULT 0,
			tunnel_verified INTEGER NOT NULL DEFAULT 0,
			endpoint_instance_id TEXT NOT NULL DEFAULT '',
			server_dial_ms REAL NOT NULL DEFAULT 0,
			dl_attempted_bytes INTEGER NOT NULL DEFAULT 0,
			dl_transferred_bytes INTEGER NOT NULL DEFAULT 0,
			dl_duration_ms INTEGER NOT NULL DEFAULT 0,
			dl_goodput_mbps REAL NOT NULL DEFAULT 0,
			ul_attempted_bytes INTEGER NOT NULL DEFAULT 0,
			ul_transferred_bytes INTEGER NOT NULL DEFAULT 0,
			ul_duration_ms INTEGER NOT NULL DEFAULT 0,
			ul_goodput_mbps REAL NOT NULL DEFAULT 0,
			connect_ms REAL NOT NULL DEFAULT 0,
			rtt_p50_ms REAL NOT NULL DEFAULT 0,
			rtt_p95_ms REAL NOT NULL DEFAULT 0,
			rtt_p99_ms REAL NOT NULL DEFAULT 0,
			loaded_rtt_ms REAL NOT NULL DEFAULT 0,
			jitter_ms REAL NOT NULL DEFAULT 0,
			attempts INTEGER NOT NULL DEFAULT 0,
			successes INTEGER NOT NULL DEFAULT 0,
			failures INTEGER NOT NULL DEFAULT 0,
			recorded_at INTEGER NOT NULL,
			payload_json TEXT NOT NULL DEFAULT '{}'
		)`,

		`CREATE TABLE IF NOT EXISTS lab_knowledge_records (
			knowledge_id TEXT PRIMARY KEY,
			lab_run_id TEXT NOT NULL,
			profile_id TEXT NOT NULL,
			profile_revision INTEGER NOT NULL,
			core_family TEXT NOT NULL,
			core_version TEXT NOT NULL DEFAULT '',
			core_binary_sha256 TEXT NOT NULL DEFAULT '',
			config_sha256 TEXT NOT NULL DEFAULT '',
			isolation_backend TEXT NOT NULL,
			real_runtime_validated INTEGER NOT NULL DEFAULT 0,
			production_approved INTEGER NOT NULL DEFAULT 0 CHECK(production_approved=0),
			evidence_source TEXT NOT NULL DEFAULT 'lab_validation' CHECK(evidence_source='lab_validation'),
			verdict TEXT NOT NULL,
			mtu_verdict TEXT NOT NULL DEFAULT '',
			dl_goodput_mbps REAL NOT NULL DEFAULT 0,
			ul_goodput_mbps REAL NOT NULL DEFAULT 0,
			rtt_p50_ms REAL NOT NULL DEFAULT 0,
			rtt_p95_ms REAL NOT NULL DEFAULT 0,
			jitter_ms REAL NOT NULL DEFAULT 0,
			failure_category TEXT NOT NULL DEFAULT '',
			failure_reason TEXT NOT NULL DEFAULT '',
			payload_json TEXT NOT NULL DEFAULT '{}',
			observed_at INTEGER NOT NULL
		)`,
		`CREATE INDEX IF NOT EXISTS idx_lab_knowledge_prof ON lab_knowledge_records (profile_id, profile_revision, observed_at)`,

		`CREATE TABLE IF NOT EXISTS lab_mtu_assessments (
			assessment_id TEXT PRIMARY KEY,
			lab_run_id TEXT NOT NULL DEFAULT '',
			core_family TEXT NOT NULL,
			protocol TEXT NOT NULL,
			transport TEXT NOT NULL,
			configured_mtu INTEGER NOT NULL DEFAULT 0,
			recommended_ceiling INTEGER NOT NULL DEFAULT 0,
			verdict TEXT NOT NULL CHECK(verdict IN ('MTU_COMPATIBLE','MTU_WARNING','MTU_INCOMPATIBLE','MTU_UNKNOWN')),
			probe_verified INTEGER NOT NULL DEFAULT 0,
			production_mutation_allowed INTEGER NOT NULL DEFAULT 0 CHECK(production_mutation_allowed=0),
			payload_json TEXT NOT NULL DEFAULT '{}',
			assessed_at INTEGER NOT NULL
		)`,
		`CREATE INDEX IF NOT EXISTS idx_lab_mtu_proto ON lab_mtu_assessments (core_family, protocol, transport, assessed_at)`,

		`CREATE TABLE IF NOT EXISTS lab_resource_usage (
			usage_id TEXT PRIMARY KEY,
			lab_run_id TEXT NOT NULL,
			backend TEXT NOT NULL,
			container_id TEXT NOT NULL DEFAULT '',
			cpu_percent TEXT NOT NULL DEFAULT '',
			memory_usage TEXT NOT NULL DEFAULT '',
			pids_current INTEGER NOT NULL DEFAULT 0,
			network_mode TEXT NOT NULL DEFAULT '',
			captured_at INTEGER NOT NULL,
			payload_json TEXT NOT NULL DEFAULT '{}'
		)`,
		`CREATE INDEX IF NOT EXISTS idx_lab_res_run ON lab_resource_usage (lab_run_id, captured_at)`,
	}

	for _, stmt := range stmts {
		if _, err := db.Exec(stmt); err != nil {
			return fmt.Errorf("milestone4 schema: %w", err)
		}
	}
	if err := ensureColumns(db, "lab_runtime_artifacts", []colDef{
		{name: "expires_at", ddl: "INTEGER NOT NULL DEFAULT 0"},
	}); err != nil {
		return err
	}
	return nil
}

// --- Runtime Artifacts ---

func (s *Store) UpsertLabRuntimeArtifact(a LabRuntimeArtifactRecord) error {
	if strings.TrimSpace(a.ArtifactID) == "" || strings.TrimSpace(a.SHA256) == "" {
		return errors.New("artifact_id and sha256 are required")
	}
	_, err := s.db.Exec(`INSERT INTO lab_runtime_artifacts
		(artifact_id,core_family,version,platform,arch,elf_machine,source_type,source_url,release_tag,
		 binary_path,pinned_path,sha256,expected_sha256,file_size_bytes,verified,revoked,revoked_reason,revoked_at,
		 verified_at,expires_at,verified_by,notes)
		VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(artifact_id) DO UPDATE SET
			pinned_path=excluded.pinned_path, verified=excluded.verified,
			revoked=excluded.revoked, revoked_reason=excluded.revoked_reason, revoked_at=excluded.revoked_at,
			verified_at=excluded.verified_at, expires_at=excluded.expires_at, verified_by=excluded.verified_by, notes=excluded.notes`,
		a.ArtifactID, a.CoreFamily, a.Version, a.Platform, a.Arch, a.ELFMachine, a.SourceType,
		a.SourceURL, a.ReleaseTag, a.BinaryPath, a.PinnedPath, a.SHA256, a.ExpectedSHA256,
		a.FileSizeBytes, boolInt(a.Verified), boolInt(a.Revoked), a.RevokedReason, unixOrZero(a.RevokedAt),
		unixOrZero(a.VerifiedAt), unixOrZero(a.ExpiresAt), a.VerifiedBy, a.Notes)
	return err
}

func (s *Store) ListLabRuntimeArtifacts(includeRevoked bool) ([]LabRuntimeArtifactRecord, error) {
	q := `SELECT artifact_id,core_family,version,platform,arch,elf_machine,source_type,source_url,release_tag,
		binary_path,pinned_path,sha256,expected_sha256,file_size_bytes,verified,revoked,revoked_reason,revoked_at,
		verified_at,expires_at,verified_by,notes FROM lab_runtime_artifacts`
	if !includeRevoked {
		q += ` WHERE revoked=0`
	}
	q += ` ORDER BY verified_at DESC, core_family, version, artifact_id`
	rows, err := s.db.Query(q)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []LabRuntimeArtifactRecord
	for rows.Next() {
		var a LabRuntimeArtifactRecord
		var ver, rev int
		var revAt, verAt, expAt int64
		if err := rows.Scan(&a.ArtifactID, &a.CoreFamily, &a.Version, &a.Platform, &a.Arch, &a.ELFMachine,
			&a.SourceType, &a.SourceURL, &a.ReleaseTag, &a.BinaryPath, &a.PinnedPath, &a.SHA256,
			&a.ExpectedSHA256, &a.FileSizeBytes, &ver, &rev, &a.RevokedReason, &revAt, &verAt, &expAt, &a.VerifiedBy, &a.Notes); err != nil {
			return nil, err
		}
		a.Verified = ver == 1
		a.Revoked = rev == 1
		a.RevokedAt = timeFromUnix(revAt)
		a.VerifiedAt = timeFromUnix(verAt)
		a.ExpiresAt = timeFromUnix(expAt)
		out = append(out, a)
	}
	return out, rows.Err()
}

func (s *Store) RevokeLabRuntimeArtifact(artifactID, reason string, at time.Time) (int64, error) {
	res, err := s.db.Exec(`UPDATE lab_runtime_artifacts SET revoked=1, revoked_reason=?, revoked_at=? WHERE artifact_id=?`,
		reason, unixOrZero(at), artifactID)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// --- Research Jobs (Idempotent & Crash Recoverable) ---

func (s *Store) EnqueueLabResearchJobIdempotent(j LabResearchJobRecord) (rec LabResearchJobRecord, deduplicated bool, err error) {
	if strings.TrimSpace(j.JobID) == "" || strings.TrimSpace(j.ProfileID) == "" {
		return LabResearchJobRecord{}, false, errors.New("job_id and profile_id are required")
	}
	if dk := strings.TrimSpace(j.DedupeKey); dk != "" {
		existing, gerr := s.labResearchJobByDedupeKey(dk)
		if gerr == nil {
			return existing, true, nil
		}
		if !errors.Is(gerr, sql.ErrNoRows) {
			return LabResearchJobRecord{}, false, gerr
		}
	}
	if strings.TrimSpace(j.Status) == "" {
		j.Status = "queued"
	}
	_, err = s.db.Exec(`INSERT INTO lab_research_jobs
		(job_id,dedupe_key,profile_id,profile_revision,core_family,artifact_id,artifact_sha256,
		 status,evidence_source,estimated_bytes,actual_bytes,lab_run_id,error_detail,requested_by,
		 created_at,started_at,updated_at,completed_at)
		VALUES (?,?,?,?,?,?,?,?,'lab_validation',?,?,?,?,?,?,?,?,?)`,
		j.JobID, j.DedupeKey, j.ProfileID, j.ProfileRevision, j.CoreFamily, j.ArtifactID, j.ArtifactSHA256,
		j.Status, j.EstimatedBytes, j.ActualBytes, j.LabRunID, j.ErrorDetail, j.RequestedBy,
		unixOrZero(j.CreatedAt), unixOrZero(j.StartedAt), unixOrZero(j.UpdatedAt), unixOrZero(j.CompletedAt))
	if err != nil {
		return LabResearchJobRecord{}, false, err
	}
	j.EvidenceSource = "lab_validation"
	return j, false, nil
}

func scanLabResearchJob(scan func(dest ...any) error) (LabResearchJobRecord, error) {
	var j LabResearchJobRecord
	var cr, st, up, cp int64
	if err := scan(&j.JobID, &j.DedupeKey, &j.ProfileID, &j.ProfileRevision, &j.CoreFamily,
		&j.ArtifactID, &j.ArtifactSHA256, &j.Status, &j.EvidenceSource, &j.EstimatedBytes, &j.ActualBytes,
		&j.LabRunID, &j.ErrorDetail, &j.RequestedBy, &cr, &st, &up, &cp); err != nil {
		return LabResearchJobRecord{}, err
	}
	j.CreatedAt = timeFromUnix(cr)
	j.StartedAt = timeFromUnix(st)
	j.UpdatedAt = timeFromUnix(up)
	j.CompletedAt = timeFromUnix(cp)
	return j, nil
}

func (s *Store) labResearchJobByDedupeKey(dk string) (LabResearchJobRecord, error) {
	row := s.db.QueryRow(`SELECT job_id,dedupe_key,profile_id,profile_revision,core_family,
		artifact_id,artifact_sha256,status,evidence_source,estimated_bytes,actual_bytes,
		lab_run_id,error_detail,requested_by,created_at,started_at,updated_at,completed_at
		FROM lab_research_jobs WHERE dedupe_key=? LIMIT 1`, dk)
	return scanLabResearchJob(row.Scan)
}

func (s *Store) UpdateLabResearchJobStatus(jobID, status, labRunID, errDetail string, actualBytes int64, at time.Time) error {
	compAt := int64(0)
	if status == "completed" || status == "failed" || status == "blocked" || status == "canceled" {
		compAt = unixOrZero(at)
	}
	res, err := s.db.Exec(`UPDATE lab_research_jobs
		SET status=?, lab_run_id=CASE WHEN ?!='' THEN ? ELSE lab_run_id END,
		    error_detail=?, actual_bytes=?, updated_at=?,
		    completed_at=CASE WHEN ?>0 THEN ? ELSE completed_at END
		WHERE job_id=?`,
		status, labRunID, labRunID, errDetail, actualBytes, unixOrZero(at), compAt, compAt, jobID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return sql.ErrNoRows
	}
	return nil
}

func (s *Store) ListLabResearchJobs(status string, limit int) ([]LabResearchJobRecord, error) {
	if limit <= 0 {
		limit = 30
	}
	q := `SELECT job_id,dedupe_key,profile_id,profile_revision,core_family,
		artifact_id,artifact_sha256,status,evidence_source,estimated_bytes,actual_bytes,
		lab_run_id,error_detail,requested_by,created_at,started_at,updated_at,completed_at
		FROM lab_research_jobs`
	var args []any
	if strings.TrimSpace(status) != "" {
		q += ` WHERE status=?`
		args = append(args, strings.TrimSpace(status))
	}
	q += ` ORDER BY created_at DESC, job_id DESC LIMIT ?`
	args = append(args, limit)
	rows, err := s.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []LabResearchJobRecord
	for rows.Next() {
		j, err := scanLabResearchJob(rows.Scan)
		if err != nil {
			return nil, err
		}
		out = append(out, j)
	}
	return out, rows.Err()
}

// RecoverInterruptedLabJobs marks orphaned `running` research jobs cleanly as
// `interrupted` at startup so crashes never leave stuck active leases.
func (s *Store) RecoverInterruptedLabJobs(now time.Time) (int64, error) {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	res, err := s.db.Exec(`UPDATE lab_research_jobs
		SET status='interrupted', error_detail='interrupted_by_restart', updated_at=?
		WHERE status='running'`, unixOrZero(now))
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// --- Stage Results, Probe Metrics, Knowledge, MTU & Resource Usage ---

func (s *Store) SaveLabStages12(labRunID string, stages []LabStageResultRecord) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`DELETE FROM lab_stage_results WHERE lab_run_id=?`, labRunID); err != nil {
		return err
	}
	for i, st := range stages {
		ord := st.StageOrder
		if ord <= 0 {
			ord = i + 1
		}
		if _, err := tx.Exec(`INSERT INTO lab_stage_results
			(lab_run_id,stage_order,stage,outcome,execution_kind,details,error,duration_ms,started_at,completed_at)
			VALUES (?,?,?,?,?,?,?,?,?,?)`,
			labRunID, ord, st.Stage, st.Outcome, st.ExecutionKind, st.Details, st.Error, st.DurationMs,
			unixOrZero(st.StartedAt), unixOrZero(st.CompletedAt)); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (s *Store) SaveLabProbeMetrics(m LabProbeMetricsRecord) error {
	payload := strings.TrimSpace(m.PayloadJSON)
	if payload == "" {
		raw, _ := json.Marshal(m)
		payload = string(raw)
	}
	_, err := s.db.Exec(`INSERT INTO lab_probe_metrics
		(lab_run_id,evidence_source,ready,client_ready,tunnel_verified,endpoint_instance_id,server_dial_ms,
		 dl_attempted_bytes,dl_transferred_bytes,dl_duration_ms,dl_goodput_mbps,
		 ul_attempted_bytes,ul_transferred_bytes,ul_duration_ms,ul_goodput_mbps,
		 connect_ms,rtt_p50_ms,rtt_p95_ms,rtt_p99_ms,loaded_rtt_ms,jitter_ms,
		 attempts,successes,failures,recorded_at,payload_json)
		VALUES (?,'lab_validation',?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(lab_run_id) DO UPDATE SET
			ready=excluded.ready, client_ready=excluded.client_ready, tunnel_verified=excluded.tunnel_verified,
			dl_goodput_mbps=excluded.dl_goodput_mbps, ul_goodput_mbps=excluded.ul_goodput_mbps,
			rtt_p50_ms=excluded.rtt_p50_ms, rtt_p95_ms=excluded.rtt_p95_ms, jitter_ms=excluded.jitter_ms,
			recorded_at=excluded.recorded_at, payload_json=excluded.payload_json`,
		m.LabRunID, boolInt(m.Ready), boolInt(m.ClientReady), boolInt(m.TunnelVerified),
		m.EndpointInstanceID, m.ServerDialMs,
		m.DLAttemptedBytes, m.DLTransferredBytes, m.DLDurationMs, m.DLGoodputMbps,
		m.ULAttemptedBytes, m.ULTransferredBytes, m.ULDurationMs, m.ULGoodputMbps,
		m.ConnectMs, m.RTTP50Ms, m.RTTP95Ms, m.RTTP99Ms, m.LoadedRTTMs, m.JitterMs,
		m.Attempts, m.Successes, m.Failures, unixOrZero(m.RecordedAt), payload)
	return err
}

func (s *Store) GetLabProbeMetrics(labRunID string) (LabProbeMetricsRecord, error) {
	var m LabProbeMetricsRecord
	var ready, cready, tun int
	var recAt int64
	err := s.db.QueryRow(`SELECT lab_run_id,evidence_source,ready,client_ready,tunnel_verified,endpoint_instance_id,server_dial_ms,
		dl_attempted_bytes,dl_transferred_bytes,dl_duration_ms,dl_goodput_mbps,
		ul_attempted_bytes,ul_transferred_bytes,ul_duration_ms,ul_goodput_mbps,
		connect_ms,rtt_p50_ms,rtt_p95_ms,rtt_p99_ms,loaded_rtt_ms,jitter_ms,
		attempts,successes,failures,recorded_at,payload_json
		FROM lab_probe_metrics WHERE lab_run_id=?`, labRunID).
		Scan(&m.LabRunID, &m.EvidenceSource, &ready, &cready, &tun, &m.EndpointInstanceID, &m.ServerDialMs,
			&m.DLAttemptedBytes, &m.DLTransferredBytes, &m.DLDurationMs, &m.DLGoodputMbps,
			&m.ULAttemptedBytes, &m.ULTransferredBytes, &m.ULDurationMs, &m.ULGoodputMbps,
			&m.ConnectMs, &m.RTTP50Ms, &m.RTTP95Ms, &m.RTTP99Ms, &m.LoadedRTTMs, &m.JitterMs,
			&m.Attempts, &m.Successes, &m.Failures, &recAt, &m.PayloadJSON)
	if err != nil {
		return LabProbeMetricsRecord{}, err
	}
	m.Ready = ready == 1
	m.ClientReady = cready == 1
	m.TunnelVerified = tun == 1
	m.RecordedAt = timeFromUnix(recAt)
	return m, nil
}

func (s *Store) SaveLabKnowledge(k LabKnowledgeRecord) error {
	payload := strings.TrimSpace(k.PayloadJSON)
	if payload == "" {
		raw, _ := json.Marshal(k)
		payload = string(raw)
	}
	_, err := s.db.Exec(`INSERT INTO lab_knowledge_records
		(knowledge_id,lab_run_id,profile_id,profile_revision,core_family,core_version,core_binary_sha256,
		 config_sha256,isolation_backend,real_runtime_validated,production_approved,evidence_source,
		 verdict,mtu_verdict,dl_goodput_mbps,ul_goodput_mbps,rtt_p50_ms,rtt_p95_ms,jitter_ms,
		 failure_category,failure_reason,payload_json,observed_at)
		VALUES (?,?,?,?,?,?,?,?,?,?,0,'lab_validation',?,?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(knowledge_id) DO UPDATE SET
			real_runtime_validated=excluded.real_runtime_validated, verdict=excluded.verdict,
			mtu_verdict=excluded.mtu_verdict, dl_goodput_mbps=excluded.dl_goodput_mbps,
			ul_goodput_mbps=excluded.ul_goodput_mbps, rtt_p50_ms=excluded.rtt_p50_ms,
			rtt_p95_ms=excluded.rtt_p95_ms, jitter_ms=excluded.jitter_ms,
			payload_json=excluded.payload_json, observed_at=excluded.observed_at`,
		k.KnowledgeID, k.LabRunID, k.ProfileID, k.ProfileRevision, k.CoreFamily, k.CoreVersion,
		k.CoreBinarySHA256, k.ConfigSHA256, k.IsolationBackend, boolInt(k.RealRuntimeValidated),
		k.Verdict, k.MTUVerdict, k.DLGoodputMbps, k.ULGoodputMbps, k.RTTP50Ms, k.RTTP95Ms, k.JitterMs,
		k.FailureCategory, k.FailureReason, payload, unixOrZero(k.ObservedAt))
	return err
}

func (s *Store) ListLabKnowledge(profileID string, realOnly bool, limit int) ([]LabKnowledgeRecord, error) {
	if limit <= 0 {
		limit = 30
	}
	q := `SELECT knowledge_id,lab_run_id,profile_id,profile_revision,core_family,core_version,core_binary_sha256,
		config_sha256,isolation_backend,real_runtime_validated,production_approved,evidence_source,
		verdict,mtu_verdict,dl_goodput_mbps,ul_goodput_mbps,rtt_p50_ms,rtt_p95_ms,jitter_ms,
		failure_category,failure_reason,payload_json,observed_at FROM lab_knowledge_records`
	var clauses []string
	var args []any
	if strings.TrimSpace(profileID) != "" {
		clauses = append(clauses, "profile_id=?")
		args = append(args, strings.TrimSpace(profileID))
	}
	if realOnly {
		clauses = append(clauses, "real_runtime_validated=1")
	}
	if len(clauses) > 0 {
		q += " WHERE " + strings.Join(clauses, " AND ")
	}
	q += " ORDER BY observed_at DESC, knowledge_id DESC LIMIT ?"
	args = append(args, limit)
	rows, err := s.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []LabKnowledgeRecord
	for rows.Next() {
		var k LabKnowledgeRecord
		var rv, pa int
		var obsAt int64
		if err := rows.Scan(&k.KnowledgeID, &k.LabRunID, &k.ProfileID, &k.ProfileRevision, &k.CoreFamily,
			&k.CoreVersion, &k.CoreBinarySHA256, &k.ConfigSHA256, &k.IsolationBackend, &rv, &pa, &k.EvidenceSource,
			&k.Verdict, &k.MTUVerdict, &k.DLGoodputMbps, &k.ULGoodputMbps, &k.RTTP50Ms, &k.RTTP95Ms, &k.JitterMs,
			&k.FailureCategory, &k.FailureReason, &k.PayloadJSON, &obsAt); err != nil {
			return nil, err
		}
		k.RealRuntimeValidated = rv == 1
		k.ProductionApproved = pa == 1
		k.ObservedAt = timeFromUnix(obsAt)
		out = append(out, k)
	}
	return out, rows.Err()
}

func (s *Store) SaveLabMTUAssessment(a LabMTUAssessmentRecord) error {
	payload := strings.TrimSpace(a.PayloadJSON)
	if payload == "" {
		payload = "{}"
	}
	_, err := s.db.Exec(`INSERT INTO lab_mtu_assessments
		(assessment_id,lab_run_id,core_family,protocol,transport,configured_mtu,recommended_ceiling,
		 verdict,probe_verified,production_mutation_allowed,payload_json,assessed_at)
		VALUES (?,?,?,?,?,?,?,?,?,0,?,?)
		ON CONFLICT(assessment_id) DO UPDATE SET
			verdict=excluded.verdict, probe_verified=excluded.probe_verified,
			payload_json=excluded.payload_json, assessed_at=excluded.assessed_at`,
		a.AssessmentID, a.LabRunID, a.CoreFamily, a.Protocol, a.Transport, a.ConfiguredMTU,
		a.RecommendedCeiling, a.Verdict, boolInt(a.ProbeVerified), payload, unixOrZero(a.AssessedAt))
	return err
}

func (s *Store) ListLabMTUAssessments(limit int) ([]LabMTUAssessmentRecord, error) {
	if limit <= 0 {
		limit = 20
	}
	rows, err := s.db.Query(`SELECT assessment_id,lab_run_id,core_family,protocol,transport,configured_mtu,
		recommended_ceiling,verdict,probe_verified,production_mutation_allowed,payload_json,assessed_at
		FROM lab_mtu_assessments ORDER BY assessed_at DESC, assessment_id DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []LabMTUAssessmentRecord
	for rows.Next() {
		var a LabMTUAssessmentRecord
		var pv, pm int
		var at int64
		if err := rows.Scan(&a.AssessmentID, &a.LabRunID, &a.CoreFamily, &a.Protocol, &a.Transport,
			&a.ConfiguredMTU, &a.RecommendedCeiling, &a.Verdict, &pv, &pm, &a.PayloadJSON, &at); err != nil {
			return nil, err
		}
		a.ProbeVerified = pv == 1
		a.ProductionMutationAllowed = pm == 1
		a.AssessedAt = timeFromUnix(at)
		out = append(out, a)
	}
	return out, rows.Err()
}

func (s *Store) SaveLabResourceUsage(u LabResourceUsageRecord) error {
	payload := strings.TrimSpace(u.PayloadJSON)
	if payload == "" {
		payload = "{}"
	}
	_, err := s.db.Exec(`INSERT INTO lab_resource_usage
		(usage_id,lab_run_id,backend,container_id,cpu_percent,memory_usage,pids_current,network_mode,captured_at,payload_json)
		VALUES (?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(usage_id) DO NOTHING`,
		u.UsageID, u.LabRunID, u.Backend, u.ContainerID, u.CPUPercent, u.MemoryUsage, u.PIDsCurrent,
		u.NetworkMode, unixOrZero(u.CapturedAt), payload)
	return err
}

func (s *Store) ListLabResourceUsage(labRunID string) ([]LabResourceUsageRecord, error) {
	rows, err := s.db.Query(`SELECT usage_id,lab_run_id,backend,container_id,cpu_percent,memory_usage,
		pids_current,network_mode,captured_at,payload_json FROM lab_resource_usage
		WHERE lab_run_id=? ORDER BY captured_at DESC`, labRunID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []LabResourceUsageRecord
	for rows.Next() {
		var u LabResourceUsageRecord
		var at int64
		if err := rows.Scan(&u.UsageID, &u.LabRunID, &u.Backend, &u.ContainerID, &u.CPUPercent,
			&u.MemoryUsage, &u.PIDsCurrent, &u.NetworkMode, &at, &u.PayloadJSON); err != nil {
			return nil, err
		}
		u.CapturedAt = timeFromUnix(at)
		out = append(out, u)
	}
	return out, rows.Err()
}

// PruneMilestone4 expires ephemeral research telemetry/stages beyond retentionDays
// while preserving verified immutable artifacts, profile revisions, and knowledge ledger.
func (s *Store) PruneMilestone4(retentionDays int, now time.Time) error {
	if retentionDays <= 0 {
		retentionDays = 14
	}
	cutoff := now.AddDate(0, 0, -retentionDays).Unix()
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()

	for _, q := range []string{
		`DELETE FROM lab_stage_results WHERE completed_at>0 AND completed_at<?`,
		`DELETE FROM lab_probe_metrics WHERE recorded_at>0 AND recorded_at<?`,
		`DELETE FROM lab_resource_usage WHERE captured_at>0 AND captured_at<?`,
		`DELETE FROM lab_research_jobs WHERE completed_at>0 AND completed_at<? AND status IN ('completed','failed','canceled')`,
	} {
		if _, err := tx.Exec(q, cutoff); err != nil {
			return err
		}
	}
	return tx.Commit()
}
