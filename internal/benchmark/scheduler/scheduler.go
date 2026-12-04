// Package scheduler implements a bounded, disabled-by-default benchmark job
// scheduler with per-agent/per-endpoint/global concurrency caps, rolling daily
// byte budgets, duplicate prevention, restart recovery, overload backpressure,
// persistent manual pause, active-job cancellation, and self-overhead tracking.
//
// It holds no credentials for 3x-ui or MCP and cannot mutate production config.
package scheduler

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"clivpn/internal/benchmark"
	"clivpn/internal/config"
	"clivpn/internal/storage"
)

const pauseSettingKey = "benchmark_paused"

var (
	ErrSchedulerDisabled = errors.New("benchmark scheduler is disabled")
	ErrSchedulerPaused   = errors.New("benchmark scheduler is paused")
	ErrBudgetExhausted   = errors.New("benchmark traffic budget exhausted")
	ErrConcurrencyLimit  = errors.New("benchmark concurrency limit reached")
	ErrEndpointBackoff   = errors.New("benchmark endpoint in overload backpressure cooldown")
)

// OverheadMetrics tracks self-resource and rejection telemetry of the scheduler.
type OverheadMetrics struct {
	JobsEnqueued            int64     `json:"jobs_enqueued"`
	JobsDispatched          int64     `json:"jobs_dispatched"`
	JobsCompleted           int64     `json:"jobs_completed"`
	JobsFailed              int64     `json:"jobs_failed"`
	JobsCancelled           int64     `json:"jobs_cancelled"`
	JobsExpired             int64     `json:"jobs_expired"`
	JobsRetried             int64     `json:"jobs_retried"`
	JobsRejectedBudget      int64     `json:"jobs_rejected_budget"`
	JobsRejectedConcurrency int64     `json:"jobs_rejected_concurrency"`
	JobsRejectedPaused      int64     `json:"jobs_rejected_paused"`
	JobsRejectedDedupe      int64     `json:"jobs_rejected_dedupe"`
	TotalBytesAccounted     int64     `json:"total_bytes_accounted"`
	RecoverRuns             int64     `json:"recover_runs"`
	RecoverExpiredCount     int64     `json:"recover_expired_count"`
	LastRecoverAt           time.Time `json:"last_recover_at,omitempty"`
	AvgDispatchLatencyMs    float64   `json:"avg_dispatch_latency_ms"`
}

type endpointBackoff struct {
	failures int
	until    time.Time
}

// Scheduler orchestrates bounded benchmark job enqueue, lease dispatch,
// recovery, pause/stop controls, and budget protection.
type Scheduler struct {
	store *storage.Store
	cfg   config.BenchmarkSchedulerConfig
	nowFn func() time.Time

	mu              sync.Mutex
	epBackoff       map[string]endpointBackoff
	metrics         OverheadMetrics
	dispatchLatSum  float64
	dispatchLatCnt  int64
	runningCancelFn context.CancelFunc
	runningDone     chan struct{}
}

// New creates a Scheduler enforcing conservative bounds even on partial configs.
func New(store *storage.Store, cfg config.BenchmarkSchedulerConfig, now func() time.Time) *Scheduler {
	if cfg.MaxConcurrentPerAgent <= 0 {
		cfg.MaxConcurrentPerAgent = 1
	}
	if cfg.MaxConcurrentPerEndpoint <= 0 {
		cfg.MaxConcurrentPerEndpoint = 2
	}
	if cfg.MaxConcurrentGlobal <= 0 {
		cfg.MaxConcurrentGlobal = 4
	}
	if cfg.PerAgentDailyMB <= 0 {
		cfg.PerAgentDailyMB = 512
	}
	if cfg.PerNodeDailyMB <= 0 {
		cfg.PerNodeDailyMB = 1024
	}
	if cfg.GlobalDailyMB <= 0 {
		cfg.GlobalDailyMB = 2048
	}
	if cfg.JobTimeoutSeconds <= 0 {
		cfg.JobTimeoutSeconds = 90
	}
	if cfg.MaxRetries < 0 {
		cfg.MaxRetries = 0
	}
	if now == nil {
		now = time.Now
	}
	return &Scheduler{
		store:     store,
		cfg:       cfg,
		nowFn:     now,
		epBackoff: make(map[string]endpointBackoff),
	}
}

// Enabled reports whether scheduler dispatch is enabled by config.
func (s *Scheduler) Enabled() bool { return s.cfg.Enabled }

// Config returns the effective bounded scheduler configuration.
func (s *Scheduler) Config() config.BenchmarkSchedulerConfig { return s.cfg }

// IsPaused reads persistent manual pause state from SQLite settings.
func (s *Scheduler) IsPaused() (bool, error) {
	v, err := s.store.Setting(pauseSettingKey)
	if err != nil {
		return false, err
	}
	return strings.TrimSpace(v) == "1", nil
}

// Pause persists manual benchmark measurement pause in SQLite.
func (s *Scheduler) Pause(operator, reason string) error {
	if err := s.store.SetSetting(pauseSettingKey, "1"); err != nil {
		return err
	}
	meta := fmt.Sprintf("paused_by=%s at=%s reason=%s", strings.TrimSpace(operator), s.nowFn().UTC().Format(time.RFC3339), strings.TrimSpace(reason))
	return s.store.SetSetting("benchmark_pause_meta", meta)
}

// Resume lifts the persistent manual benchmark pause.
func (s *Scheduler) Resume(operator string) error {
	if err := s.store.SetSetting(pauseSettingKey, "0"); err != nil {
		return err
	}
	meta := fmt.Sprintf("resumed_by=%s at=%s", strings.TrimSpace(operator), s.nowFn().UTC().Format(time.RFC3339))
	return s.store.SetSetting("benchmark_pause_meta", meta)
}

// StopActiveJobs pauses scheduling AND cancels every pending/leased/running job.
func (s *Scheduler) StopActiveJobs(operator, reason string) (int, error) {
	if err := s.Pause(operator, reason); err != nil {
		return 0, err
	}
	why := fmt.Sprintf("stopped by %s: %s", strings.TrimSpace(operator), strings.TrimSpace(reason))
	n, err := s.store.CancelActiveBenchmarkJobs(why, s.nowFn().UTC())
	if err != nil {
		return 0, err
	}
	s.mu.Lock()
	s.metrics.JobsCancelled += n
	s.mu.Unlock()
	return int(n), nil
}

// RecordEndpointOverload backs off an endpoint after repeated errors/503s.
func (s *Scheduler) RecordEndpointOverload(endpointID string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.epBackoff[endpointID]
	st.failures++
	backoff := 30 * time.Second
	if st.failures >= 3 {
		backoff = 2 * time.Minute
	}
	st.until = s.nowFn().UTC().Add(backoff)
	s.epBackoff[endpointID] = st
}

// RecordEndpointSuccess clears overload backoff for endpointID.
func (s *Scheduler) RecordEndpointSuccess(endpointID string) {
	s.mu.Lock()
	delete(s.epBackoff, endpointID)
	s.mu.Unlock()
}

func (s *Scheduler) isEndpointBackedOff(endpointID string, now time.Time) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	st, ok := s.epBackoff[endpointID]
	if !ok {
		return false
	}
	if now.After(st.until) {
		delete(s.epBackoff, endpointID)
		return false
	}
	return true
}

func (s *Scheduler) checkBudgets(agentID, nodeID string, addBytes int64, now time.Time) error {
	since := now.UTC().Add(-24 * time.Hour)

	active, err := s.store.ActiveBenchmarkJobs()
	if err != nil {
		return err
	}
	var pendAgent, pendNode, pendGlobal int64
	for _, j := range active {
		if j.State != "pending" {
			continue
		}
		pendGlobal += j.ByteBudget
		if agentID != "" && j.AgentID == agentID {
			pendAgent += j.ByteBudget
		}
		if nodeID != "" && j.NodeID == nodeID {
			pendNode += j.ByteBudget
		}
	}

	globalCap := int64(s.cfg.GlobalDailyMB) << 20
	usedGlobal, err := s.store.BenchmarkBytesUsedSince("", "", since)
	if err != nil {
		return err
	}
	if usedGlobal+pendGlobal+addBytes > globalCap {
		return fmt.Errorf("%w: global daily budget %d bytes would be exceeded (used=%d pending=%d add=%d)",
			ErrBudgetExhausted, globalCap, usedGlobal, pendGlobal, addBytes)
	}

	if agentID != "" {
		agentCap := int64(s.cfg.PerAgentDailyMB) << 20
		usedAgent, err := s.store.BenchmarkBytesUsedSince(agentID, "", since)
		if err != nil {
			return err
		}
		if usedAgent+pendAgent+addBytes > agentCap {
			return fmt.Errorf("%w: agent %s daily budget %d bytes would be exceeded",
				ErrBudgetExhausted, agentID, agentCap)
		}
	}

	if nodeID != "" {
		nodeCap := int64(s.cfg.PerNodeDailyMB) << 20
		usedNode, err := s.store.BenchmarkBytesUsedSince("", nodeID, since)
		if err != nil {
			return err
		}
		if usedNode+pendNode+addBytes > nodeCap {
			return fmt.Errorf("%w: node %s daily budget %d bytes would be exceeded",
				ErrBudgetExhausted, nodeID, nodeCap)
		}
	}
	return nil
}

// Enqueue validates config, pause state, agent/endpoint eligibility, job kind,
// byte budgets, and duplicate-job dedupe keys before persisting a pending job.
func (s *Scheduler) Enqueue(ctx context.Context, job storage.BenchmarkJob) (*storage.BenchmarkJob, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if !s.cfg.Enabled {
		return nil, ErrSchedulerDisabled
	}
	paused, err := s.IsPaused()
	if err != nil {
		return nil, err
	}
	if paused {
		s.incRejected(&s.metrics.JobsRejectedPaused)
		return nil, ErrSchedulerPaused
	}
	if !benchmark.JobKind(job.JobKind).Valid() {
		return nil, fmt.Errorf("invalid job_kind %q", job.JobKind)
	}
	if strings.TrimSpace(job.WorkloadID) == "" {
		return nil, fmt.Errorf("workload_id is required")
	}
	if job.ByteBudget <= 0 {
		return nil, fmt.Errorf("positive byte_budget is required")
	}

	ag, err := s.store.BenchmarkAgentByID(job.AgentID)
	if err != nil {
		return nil, fmt.Errorf("agent %q lookup: %w", job.AgentID, err)
	}
	if ag.EnrollmentStatus != "enrolled" || !ag.RevokedAt.IsZero() {
		return nil, fmt.Errorf("agent %q is not enrolled or is revoked", job.AgentID)
	}
	ep, err := s.store.BenchmarkEndpointByID(job.EndpointID)
	if err != nil {
		return nil, fmt.Errorf("endpoint %q lookup: %w", job.EndpointID, err)
	}
	if !ep.Enabled {
		return nil, fmt.Errorf("endpoint %q is disabled", job.EndpointID)
	}

	now := s.nowFn().UTC()
	if err := s.checkBudgets(job.AgentID, job.NodeID, job.ByteBudget, now); err != nil {
		s.incRejected(&s.metrics.JobsRejectedBudget)
		return nil, err
	}

	if strings.TrimSpace(job.JobID) == "" {
		id, err := randomHexID("job")
		if err != nil {
			return nil, err
		}
		job.JobID = id
	}
	if strings.TrimSpace(job.WorkloadVersion) == "" {
		job.WorkloadVersion = benchmark.DefaultWorkloadVersion
	}
	if strings.TrimSpace(job.ParamsJSON) == "" {
		job.ParamsJSON = "{}"
	}
	job.State = "pending"
	if job.MaxRetries <= 0 || job.MaxRetries > s.cfg.MaxRetries {
		job.MaxRetries = s.cfg.MaxRetries
	}
	if job.CreatedAt.IsZero() {
		job.CreatedAt = now
	}
	if err := s.store.CreateBenchmarkJob(job); err != nil {
		if errors.Is(err, storage.ErrConflict) {
			s.incRejected(&s.metrics.JobsRejectedDedupe)
		}
		return nil, err
	}

	s.mu.Lock()
	s.metrics.JobsEnqueued++
	s.mu.Unlock()
	return &job, nil
}

// DispatchNext enforces pause, scheduler enablement, agent status, concurrency
// caps, endpoint overload backoff, and rolling daily byte budgets before
// atomically leasing the next pending job for agentID.
func (s *Scheduler) DispatchNext(ctx context.Context, agentID string) (*storage.BenchmarkJob, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if !s.cfg.Enabled {
		return nil, ErrSchedulerDisabled
	}
	paused, err := s.IsPaused()
	if err != nil {
		return nil, err
	}
	if paused {
		s.incRejected(&s.metrics.JobsRejectedPaused)
		return nil, nil
	}

	ag, err := s.store.BenchmarkAgentByID(agentID)
	if err != nil || ag.EnrollmentStatus != "enrolled" || !ag.RevokedAt.IsZero() {
		return nil, fmt.Errorf("agent %q not authorized for dispatch", agentID)
	}

	start := s.nowFn()
	now := start.UTC()

	// Expire timed-out active leases first so stuck jobs do not starve capacity.
	_, _ = s.Recover(ctx)

	active, err := s.store.ActiveBenchmarkJobs()
	if err != nil {
		return nil, err
	}
	var runningGlobal, runningAgent int
	runningPerEndpoint := map[string]int{}
	var oldestPending *storage.BenchmarkJob
	for i := range active {
		j := active[i]
		if j.State == "leased" || j.State == "running" {
			runningGlobal++
			if j.AgentID == agentID {
				runningAgent++
			}
			runningPerEndpoint[j.EndpointID]++
		} else if j.State == "pending" && j.AgentID == agentID {
			if (j.ScheduledAt.IsZero() || !j.ScheduledAt.After(now)) && oldestPending == nil {
				jc := j
				oldestPending = &jc
			}
		}
	}
	if oldestPending == nil {
		return nil, nil
	}
	if runningGlobal >= s.cfg.MaxConcurrentGlobal || runningAgent >= s.cfg.MaxConcurrentPerAgent ||
		runningPerEndpoint[oldestPending.EndpointID] >= s.cfg.MaxConcurrentPerEndpoint {
		s.incRejected(&s.metrics.JobsRejectedConcurrency)
		return nil, nil
	}
	if s.isEndpointBackedOff(oldestPending.EndpointID, now) {
		return nil, ErrEndpointBackoff
	}

	// Re-check daily byte budget excluding pending queue sum (check against running + used).
	since := now.Add(-24 * time.Hour)
	usedGlobal, err := s.store.BenchmarkBytesUsedSince("", "", since)
	if err != nil {
		return nil, err
	}
	if usedGlobal+oldestPending.ByteBudget > (int64(s.cfg.GlobalDailyMB) << 20) {
		s.incRejected(&s.metrics.JobsRejectedBudget)
		return nil, nil
	}
	usedAgent, err := s.store.BenchmarkBytesUsedSince(agentID, "", since)
	if err != nil {
		return nil, err
	}
	if usedAgent+oldestPending.ByteBudget > (int64(s.cfg.PerAgentDailyMB) << 20) {
		s.incRejected(&s.metrics.JobsRejectedBudget)
		return nil, nil
	}
	if oldestPending.NodeID != "" {
		usedNode, err := s.store.BenchmarkBytesUsedSince("", oldestPending.NodeID, since)
		if err != nil {
			return nil, err
		}
		if usedNode+oldestPending.ByteBudget > (int64(s.cfg.PerNodeDailyMB) << 20) {
			s.incRejected(&s.metrics.JobsRejectedBudget)
			return nil, nil
		}
	}

	leaseTok, err := randomHexID("lease")
	if err != nil {
		return nil, err
	}
	expiresAt := now.Add(time.Duration(s.cfg.JobTimeoutSeconds) * time.Second)
	leased, ok, err := s.store.ClaimNextBenchmarkJob(agentID, leaseTok, now, expiresAt)
	if err != nil || !ok {
		return nil, err
	}

	elapsedMs := float64(s.nowFn().Sub(start).Microseconds()) / 1000.0
	s.mu.Lock()
	s.metrics.JobsDispatched++
	s.dispatchLatSum += elapsedMs
	s.dispatchLatCnt++
	s.metrics.AvgDispatchLatencyMs = s.dispatchLatSum / float64(s.dispatchLatCnt)
	s.mu.Unlock()
	return &leased, nil
}

// MarkCompleted transitions a leased/running job to completed and records bytes used.
func (s *Scheduler) MarkCompleted(jobID string, bytesUsed int64) error {
	job, err := s.store.BenchmarkJobByID(jobID)
	if err != nil {
		return err
	}
	now := s.nowFn().UTC()
	if err := s.store.UpdateBenchmarkJobState(jobID, job.State, "completed", bytesUsed, job.RetryCount, now, ""); err != nil {
		return err
	}
	s.RecordEndpointSuccess(job.EndpointID)
	s.mu.Lock()
	s.metrics.JobsCompleted++
	s.metrics.TotalBytesAccounted += bytesUsed
	s.mu.Unlock()
	return nil
}

// MarkFailed re-queues a job up to MaxRetries or marks it failed permanently.
func (s *Scheduler) MarkFailed(jobID string, bytesUsed int64, errDetail string, overload bool) error {
	job, err := s.store.BenchmarkJobByID(jobID)
	if err != nil {
		return err
	}
	if overload {
		s.RecordEndpointOverload(job.EndpointID)
	}
	now := s.nowFn().UTC()
	maxRet := s.cfg.MaxRetries
	if job.MaxRetries < maxRet {
		maxRet = job.MaxRetries
	}
	nextState := "failed"
	nextRetry := job.RetryCount
	var finished time.Time = now
	if job.RetryCount < maxRet {
		nextState = "pending"
		nextRetry++
		finished = time.Time{}
	}
	if err := s.store.UpdateBenchmarkJobState(jobID, job.State, nextState, bytesUsed, nextRetry, finished, errDetail); err != nil {
		return err
	}
	s.mu.Lock()
	if nextState == "pending" {
		s.metrics.JobsRetried++
	} else {
		s.metrics.JobsFailed++
	}
	s.metrics.TotalBytesAccounted += bytesUsed
	s.mu.Unlock()
	return nil
}

// Recover reconciles expired leased/running jobs after a timeout or panel restart,
// re-queueing within retry bounds or transitioning permanently to expired.
func (s *Scheduler) Recover(ctx context.Context) (int, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	active, err := s.store.ActiveBenchmarkJobs()
	if err != nil {
		return 0, err
	}
	now := s.nowFn().UTC()
	expiredCount := 0
	for _, j := range active {
		if j.State != "leased" && j.State != "running" {
			continue
		}
		if j.ExpiresAt.IsZero() || j.ExpiresAt.After(now) {
			continue
		}
		maxRet := s.cfg.MaxRetries
		if j.MaxRetries < maxRet {
			maxRet = j.MaxRetries
		}
		if j.RetryCount < maxRet {
			if err := s.store.UpdateBenchmarkJobState(j.JobID, j.State, "pending", j.BytesUsed, j.RetryCount+1, time.Time{}, "lease_expired_requeued"); err == nil {
				s.mu.Lock()
				s.metrics.JobsRetried++
				s.mu.Unlock()
				expiredCount++
			}
		} else {
			if err := s.store.UpdateBenchmarkJobState(j.JobID, j.State, "expired", j.BytesUsed, j.RetryCount, now, "lease_expired_max_retries"); err == nil {
				s.mu.Lock()
				s.metrics.JobsExpired++
				s.mu.Unlock()
				expiredCount++
			}
		}
	}
	s.mu.Lock()
	s.metrics.RecoverRuns++
	s.metrics.RecoverExpiredCount += int64(expiredCount)
	s.metrics.LastRecoverAt = now
	s.mu.Unlock()
	return expiredCount, nil
}

// Run executes periodic lease recovery and shuts down cleanly when ctx ends.
// When cfg.Enabled is false, Run immediately returns nil without scheduling.
func (s *Scheduler) Run(ctx context.Context) error {
	if !s.cfg.Enabled {
		return nil
	}
	runCtx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	s.mu.Lock()
	s.runningCancelFn = cancel
	s.runningDone = done
	s.mu.Unlock()
	defer func() {
		cancel()
		close(done)
	}()

	_, _ = s.Recover(runCtx)
	tick := time.NewTicker(30 * time.Second)
	defer tick.Stop()
	for {
		select {
		case <-runCtx.Done():
			return nil
		case <-tick.C:
			_, _ = s.Recover(runCtx)
		}
	}
}

// Shutdown cancels the running loop if active and waits for clean exit.
func (s *Scheduler) Shutdown() {
	s.mu.Lock()
	cancel := s.runningCancelFn
	done := s.runningDone
	s.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	if done != nil {
		<-done
	}
}

// Metrics returns a thread-safe snapshot of scheduler self-overhead counters.
func (s *Scheduler) Metrics() OverheadMetrics {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.metrics
}

func (s *Scheduler) incRejected(field *int64) {
	s.mu.Lock()
	*field++
	s.mu.Unlock()
}

func randomHexID(prefix string) (string, error) {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return prefix + "_" + hex.EncodeToString(b[:]), nil
}
