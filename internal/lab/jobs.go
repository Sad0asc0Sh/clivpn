package lab

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"clivpn/internal/capability"
	"clivpn/internal/profile"
)

// ResearchJobStatus identifies the lifecycle of a bounded lab research job.
type ResearchJobStatus string

const (
	JobQueued      ResearchJobStatus = "queued"
	JobRunning     ResearchJobStatus = "running"
	JobCompleted   ResearchJobStatus = "completed"
	JobFailed      ResearchJobStatus = "failed"
	JobBlocked     ResearchJobStatus = "blocked"
	JobPaused      ResearchJobStatus = "paused"
	JobInterrupted ResearchJobStatus = "interrupted"
	JobCanceled    ResearchJobStatus = "canceled"
)

// ResearchQueueConfig enforces strict queue size, concurrency, and daily budget bounds.
type ResearchQueueConfig struct {
	MaxQueuedJobs    int
	DailyBudgetBytes int64
}

// DefaultResearchQueueConfig returns conservative lab research resource caps.
func DefaultResearchQueueConfig() ResearchQueueConfig {
	return ResearchQueueConfig{
		MaxQueuedJobs:    32,
		DailyBudgetBytes: 512 << 20, // 512 MiB
	}
}

// ResearchJobSpec describes one immutable profile validation/benchmark job.
type ResearchJobSpec struct {
	JobID              string
	ProfileRevision    profile.ProfileRevision
	CoreBinary         capability.BinarySpec
	RuntimeArtifact    *capability.RuntimeArtifact
	RequireRealRuntime bool
	RunCoreStartCheck  bool
	DownloadBytes      int64
	UploadBytes        int64
	ProbeCount         int
	RequestedBy        string
	CreatedAt          time.Time
}

// ResearchJobRecord tracks state transitions, budget accounting, and result metrics.
type ResearchJobRecord struct {
	JobID           string                `json:"job_id"`
	ProfileID       string                `json:"profile_id"`
	ProfileRevision int                   `json:"profile_revision"`
	CoreFamily      capability.CoreFamily `json:"core_family"`
	ArtifactSHA256  string                `json:"artifact_sha256,omitempty"`
	Status          ResearchJobStatus     `json:"status"`
	EstimatedBytes  int64                 `json:"estimated_bytes"`
	ActualBytes     int64                 `json:"actual_bytes"`
	ErrorDetail     string                `json:"error_detail,omitempty"`
	Result          *RunResult            `json:"result,omitempty"`
	Knowledge       *KnowledgeEntry       `json:"knowledge,omitempty"`
	CreatedAt       time.Time             `json:"created_at"`
	StartedAt       time.Time             `json:"started_at,omitempty"`
	UpdatedAt       time.Time             `json:"updated_at"`
	CompletedAt     time.Time             `json:"completed_at,omitempty"`
}

// ResearchQueueStatus exposes read-only operational visibility of the lab queue.
type ResearchQueueStatus struct {
	Paused           bool   `json:"paused"`
	PauseReason      string `json:"pause_reason,omitempty"`
	QueuedCount      int    `json:"queued_count"`
	RunningCount     int    `json:"running_count"`
	CompletedCount   int    `json:"completed_count"`
	FailedCount      int    `json:"failed_count"`
	InterruptedCount int    `json:"interrupted_count"`
	MaxQueuedJobs    int    `json:"max_queued_jobs"`
	BudgetDay        string `json:"budget_day"`
	DailyBytesUsed   int64  `json:"daily_bytes_used"`
	DailyBudgetBytes int64  `json:"daily_budget_bytes"`
}

// JobManager manages bounded, pauseable, recoverable isolated lab research jobs.
type JobManager struct {
	mu          sync.Mutex
	cfg         ResearchQueueConfig
	paused      bool
	pauseReason string
	budgetDay   string
	bytesUsed   int64
	specs       map[string]ResearchJobSpec
	jobs        map[string]ResearchJobRecord
	order       []string
}

// NewJobManager initializes a bounded research job manager.
func NewJobManager(cfg ResearchQueueConfig) *JobManager {
	def := DefaultResearchQueueConfig()
	if cfg.MaxQueuedJobs <= 0 {
		cfg.MaxQueuedJobs = def.MaxQueuedJobs
	}
	if cfg.DailyBudgetBytes <= 0 {
		cfg.DailyBudgetBytes = def.DailyBudgetBytes
	}
	return &JobManager{
		cfg:   cfg,
		specs: make(map[string]ResearchJobSpec),
		jobs:  make(map[string]ResearchJobRecord),
	}
}

func (m *JobManager) rollBudgetDay(now time.Time) {
	day := now.UTC().Format("2006-01-02")
	if m.budgetDay != day {
		m.budgetDay = day
		m.bytesUsed = 0
	}
}

// Pause halts dispatching new queued jobs cleanly without disturbing already stopped containers.
func (m *JobManager) Pause(reason string, now time.Time) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.paused = true
	m.pauseReason = strings.TrimSpace(reason)
	if m.pauseReason == "" {
		m.pauseReason = "paused_by_operator"
	}
	for id, j := range m.jobs {
		if j.Status == JobQueued {
			j.Status = JobPaused
			j.UpdatedAt = now.UTC()
			m.jobs[id] = j
		}
	}
}

// Resume re-enables dispatch and re-queues paused jobs.
func (m *JobManager) Resume(now time.Time) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.paused = false
	m.pauseReason = ""
	for id, j := range m.jobs {
		if j.Status == JobPaused {
			j.Status = JobQueued
			j.UpdatedAt = now.UTC()
			m.jobs[id] = j
		}
	}
}

// RecoverInterrupted marks stale in-flight running jobs as interrupted cleanly on startup.
func (m *JobManager) RecoverInterrupted(now time.Time) int {
	m.mu.Lock()
	defer m.mu.Unlock()
	recovered := 0
	for id, j := range m.jobs {
		if j.Status == JobRunning {
			j.Status = JobInterrupted
			j.ErrorDetail = "interrupted across daemon/process restart before completion"
			j.UpdatedAt = now.UTC()
			m.jobs[id] = j
			recovered++
		}
	}
	return recovered
}

// Enqueue admits a bounded research job iff queue capacity and daily budget allow.
func (m *JobManager) Enqueue(spec ResearchJobSpec, now time.Time) (ResearchJobRecord, error) {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	if strings.TrimSpace(spec.JobID) == "" {
		return ResearchJobRecord{}, errors.New("research job_id is required")
	}
	if spec.DownloadBytes < 0 || spec.UploadBytes < 0 {
		return ResearchJobRecord{}, errors.New("negative research transfer bytes invalid")
	}
	dl := spec.DownloadBytes
	if dl == 0 {
		dl = 64 << 10
	}
	ul := spec.UploadBytes
	if ul == 0 {
		ul = 32 << 10
	}
	estBytes := dl + ul

	m.mu.Lock()
	defer m.mu.Unlock()
	m.rollBudgetDay(now)
	if existing, ok := m.jobs[spec.JobID]; ok {
		return existing, nil
	}
	queuedActive := 0
	pendingReservedBytes := int64(0)
	for _, j := range m.jobs {
		if j.Status == JobQueued || j.Status == JobRunning || j.Status == JobPaused {
			queuedActive++
			pendingReservedBytes += j.EstimatedBytes
		}
	}
	if queuedActive >= m.cfg.MaxQueuedJobs {
		return ResearchJobRecord{}, fmt.Errorf("%w: research queue full (%d/%d)", ErrResourceExhausted, queuedActive, m.cfg.MaxQueuedJobs)
	}
	if m.bytesUsed+pendingReservedBytes+estBytes > m.cfg.DailyBudgetBytes {
		return ResearchJobRecord{}, fmt.Errorf("%w: daily lab research byte budget exhausted (%d+%d+%d > %d)",
			ErrResourceExhausted, m.bytesUsed, pendingReservedBytes, estBytes, m.cfg.DailyBudgetBytes)
	}

	artSHA := spec.CoreBinary.ExpectedSHA256
	if spec.RuntimeArtifact != nil && spec.RuntimeArtifact.SHA256 != "" {
		artSHA = spec.RuntimeArtifact.SHA256
	}
	st := JobQueued
	if m.paused {
		st = JobPaused
	}
	rec := ResearchJobRecord{
		JobID:           spec.JobID,
		ProfileID:       spec.ProfileRevision.ProfileID,
		ProfileRevision: spec.ProfileRevision.Revision,
		CoreFamily:      capability.NormalizeCore(string(spec.ProfileRevision.CoreFamily)),
		ArtifactSHA256:  artSHA,
		Status:          st,
		EstimatedBytes:  estBytes,
		CreatedAt:       now.UTC(),
		UpdatedAt:       now.UTC(),
	}
	spec.DownloadBytes = dl
	spec.UploadBytes = ul
	m.specs[spec.JobID] = spec
	m.jobs[spec.JobID] = rec
	m.order = append(m.order, spec.JobID)
	return rec, nil
}

// RunNext dispatches the oldest queued job against runner unless paused or empty.
func (m *JobManager) RunNext(ctx context.Context, runner *Runner, workRoot string, now time.Time) (ResearchJobRecord, bool, error) {
	if runner == nil {
		return ResearchJobRecord{}, false, errors.New("nil lab runner")
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}

	m.mu.Lock()
	if m.paused {
		m.mu.Unlock()
		return ResearchJobRecord{}, false, nil
	}
	var targetID string
	for _, id := range m.order {
		if m.jobs[id].Status == JobQueued {
			targetID = id
			break
		}
	}
	if targetID == "" {
		m.mu.Unlock()
		return ResearchJobRecord{}, false, nil
	}
	spec := m.specs[targetID]
	rec := m.jobs[targetID]
	rec.Status = JobRunning
	rec.StartedAt = now.UTC()
	rec.UpdatedAt = now.UTC()
	m.jobs[targetID] = rec
	m.mu.Unlock()

	runRes, runErr := runner.Run(ctx, RunRequest{
		LabRunID:             "rjob-" + spec.JobID,
		ProfileRevision:      spec.ProfileRevision,
		CoreBinary:           spec.CoreBinary,
		RuntimeArtifact:      spec.RuntimeArtifact,
		RequireRealBinary:    spec.RequireRealRuntime,
		RequireRealRuntime:   spec.RequireRealRuntime,
		RunCoreStartCheck:    spec.RunCoreStartCheck,
		FixtureDownloadBytes: spec.DownloadBytes,
		FixtureUploadBytes:   spec.UploadBytes,
		FixtureProbeCount:    spec.ProbeCount,
		ArtifactBaseDir:      workRoot,
		RequestedBy:          spec.RequestedBy,
		Now:                  now,
	})
	doneAt := time.Now().UTC()
	kn := ProjectKnowledge(runRes, doneAt)

	m.mu.Lock()
	defer m.mu.Unlock()
	m.rollBudgetDay(doneAt)

	var actual int64
	if runRes.ProbeMetrics != nil {
		actual = runRes.ProbeMetrics.DownloadTransferredBytes + runRes.ProbeMetrics.UploadTransferredBytes
	}
	if actual <= 0 && runRes.Status == RunPassed {
		actual = rec.EstimatedBytes
	}
	m.bytesUsed += actual

	rec = m.jobs[targetID]
	rec.ActualBytes = actual
	resCopy := runRes
	knCopy := kn
	rec.Result = &resCopy
	rec.Knowledge = &knCopy
	rec.CompletedAt = doneAt
	rec.UpdatedAt = doneAt

	switch {
	case runErr == nil && (runRes.Status == RunPassed || runRes.Status == RunSyntheticPassed):
		rec.Status = JobCompleted
	case runRes.Status == RunCanceled:
		rec.Status = JobCanceled
		rec.ErrorDetail = runRes.FailureReason
	case runRes.Status == RunIsolationUnavailable || runRes.Status == RunUnavailable:
		rec.Status = JobBlocked
		rec.ErrorDetail = runRes.FailureReason
	default:
		rec.Status = JobFailed
		if runErr != nil {
			rec.ErrorDetail = runErr.Error()
		} else {
			rec.ErrorDetail = runRes.FailureReason
		}
	}
	m.jobs[targetID] = rec
	return rec, true, runErr
}

// Status returns read-only queue & budget accounting counters.
func (m *JobManager) Status(now time.Time) ResearchQueueStatus {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.rollBudgetDay(now)
	st := ResearchQueueStatus{
		Paused:           m.paused,
		PauseReason:      m.pauseReason,
		MaxQueuedJobs:    m.cfg.MaxQueuedJobs,
		BudgetDay:        m.budgetDay,
		DailyBytesUsed:   m.bytesUsed,
		DailyBudgetBytes: m.cfg.DailyBudgetBytes,
	}
	for _, j := range m.jobs {
		switch j.Status {
		case JobQueued:
			st.QueuedCount++
		case JobRunning:
			st.RunningCount++
		case JobCompleted:
			st.CompletedCount++
		case JobFailed:
			st.FailedCount++
		case JobInterrupted:
			st.InterruptedCount++
		}
	}
	return st
}
