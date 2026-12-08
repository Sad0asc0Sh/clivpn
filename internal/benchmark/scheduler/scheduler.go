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
	"clivpn/internal/storage"
)

const pauseSettingKey = "benchmark_paused"

var (
	ErrSchedulerDisabled = errors.New("benchmark scheduler is disabled")
	ErrSchedulerPaused   = errors.New("benchmark scheduler is paused")
	ErrBudgetExhausted   = errors.New("benchmark traffic budget exhausted")
	ErrConcurrencyLimit  = errors.New("benchmark concurrency limit reached")
	ErrEndpointBackoff   = errors.New("benchmark endpoint in overload backpressure cooldown")
	ErrResourcePressure  = errors.New("production node under resource pressure")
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
	JobsRejectedPressure    int64     `json:"jobs_rejected_resource_pressure"`
	JobsStoppedPressure     int64     `json:"jobs_stopped_resource_pressure"`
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
	store      *storage.Store
	cfg        benchmark.SchedulerConfig
	pressureTh benchmark.ResourcePressureThresholds
	nowFn      func() time.Time

	mu              sync.Mutex
	epBackoff       map[string]endpointBackoff
	metrics         OverheadMetrics
	dispatchLatSum  float64
	dispatchLatCnt  int64
	runningCancelFn context.CancelFunc
	runningDone     chan struct{}
}

// New creates a Scheduler enforcing conservative bounds even on partial configs.
func New(store *storage.Store, cfg benchmark.SchedulerConfig, now func() time.Time) *Scheduler {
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
		store:      store,
		cfg:        cfg,
		pressureTh: benchmark.DefaultResourcePressureThresholds(),
		nowFn:      now,
		epBackoff:  make(map[string]endpointBackoff),
	}
}

// SetPressureThresholds customizes node resource pressure safety bounds.
func (s *Scheduler) SetPressureThresholds(th benchmark.ResourcePressureThresholds) {
	s.mu.Lock()
	s.pressureTh = th
	s.mu.Unlock()
}

// Enabled reports whether scheduler dispatch is enabled by config.
func (s *Scheduler) Enabled() bool { return s.cfg.Enabled }

// Config returns the effective bounded scheduler configuration.
func (s *Scheduler) Config() benchmark.SchedulerConfig { return s.cfg }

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

// RecordJobOutcome updates scheduler metrics after an atomic storage-level job completion.
func (s *Scheduler) RecordJobOutcome(endpointID string, failed bool, bytesUsed int64) {
	s.mu.Lock()
	if !failed {
		delete(s.epBackoff, endpointID)
		s.metrics.JobsCompleted++
	} else {
		s.metrics.JobsFailed++
	}
	s.metrics.TotalBytesAccounted, _ = benchmark.SafeAddInt64(s.metrics.TotalBytesAccounted, bytesUsed)
	s.mu.Unlock()
}

func (s *Scheduler) checkBudgets(agentID, nodeID string, addBytes int64, now time.Time) error {
	since := now.UTC().Add(-24 * time.Hour)

	globalCap, okGlobal := benchmark.SafeMBToBytes(s.cfg.GlobalDailyMB)
	usedGlobal, err := s.store.BenchmarkBytesUsedSince("", "", since)
	if err != nil {
		return err
	}
	totGlobal, okSum := benchmark.SafeAddInt64(usedGlobal, addBytes)
	if !okSum || (okGlobal && totGlobal > globalCap) {
		return fmt.Errorf("%w: global daily budget %d bytes would be exceeded (used=%d add=%d)",
			ErrBudgetExhausted, globalCap, usedGlobal, addBytes)
	}

	if agentID != "" {
		agentCap, okAgent := benchmark.SafeMBToBytes(s.cfg.PerAgentDailyMB)
		usedAgent, err := s.store.BenchmarkBytesUsedSince(agentID, "", since)
		if err != nil {
			return err
		}
		totAgent, okASum := benchmark.SafeAddInt64(usedAgent, addBytes)
		if !okASum || (okAgent && totAgent > agentCap) {
			return fmt.Errorf("%w: agent %s daily budget %d bytes would be exceeded (used=%d add=%d)",
				ErrBudgetExhausted, agentID, agentCap, usedAgent, addBytes)
		}
	}

	if nodeID != "" {
		nodeCap, okNode := benchmark.SafeMBToBytes(s.cfg.PerNodeDailyMB)
		usedNode, err := s.store.BenchmarkBytesUsedSince("", nodeID, since)
		if err != nil {
			return err
		}
		totNode, okNSum := benchmark.SafeAddInt64(usedNode, addBytes)
		if !okNSum || (okNode && totNode > nodeCap) {
			return fmt.Errorf("%w: node %s daily budget %d bytes would be exceeded (used=%d add=%d)",
				ErrBudgetExhausted, nodeID, nodeCap, usedNode, addBytes)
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

	s.mu.Lock()
	defer s.mu.Unlock()

	paused, err := s.IsPaused()
	if err != nil {
		return nil, err
	}
	if paused {
		s.metrics.JobsRejectedPaused++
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
	if overloaded, reasons, err := s.checkNodePressureLocked(job.NodeID, now); err == nil && overloaded {
		s.metrics.JobsRejectedPressure++
		return nil, fmt.Errorf("%w: %s", ErrResourcePressure, strings.Join(reasons, "; "))
	}
	if err := s.checkBudgets(job.AgentID, job.NodeID, job.ByteBudget, now); err != nil {
		s.metrics.JobsRejectedBudget++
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
			s.metrics.JobsRejectedDedupe++
		}
		return nil, err
	}

	s.metrics.JobsEnqueued++
	return &job, nil
}

// DispatchNext enforces pause, scheduler enablement, agent status, concurrency
// caps, endpoint overload backoff, and rolling daily byte budgets atomically under
// the scheduler lock before leasing the next pending job for agentID.
func (s *Scheduler) DispatchNext(ctx context.Context, agentID string) (*storage.BenchmarkJob, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if !s.cfg.Enabled {
		return nil, ErrSchedulerDisabled
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	paused, err := s.IsPaused()
	if err != nil {
		return nil, err
	}
	if paused {
		s.metrics.JobsRejectedPaused++
		return nil, nil
	}

	ag, err := s.store.BenchmarkAgentByID(agentID)
	if err != nil || ag.EnrollmentStatus != "enrolled" || !ag.RevokedAt.IsZero() {
		return nil, fmt.Errorf("agent %q not authorized for dispatch", agentID)
	}

	start := s.nowFn()
	now := start.UTC()

	// Expire timed-out active leases first under lock so concurrent dispatch
	// decisions observe consistent slot and byte accounting.
	_, _ = s.recoverLocked(ctx, now)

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
		s.metrics.JobsRejectedConcurrency++
		return nil, nil
	}
	if st, ok := s.epBackoff[oldestPending.EndpointID]; ok {
		if now.After(st.until) {
			delete(s.epBackoff, oldestPending.EndpointID)
		} else {
			return nil, ErrEndpointBackoff
		}
	}

	if overloaded, reasons, err := s.checkNodePressureLocked(oldestPending.NodeID, now); err == nil && overloaded {
		_, _, _ = s.suspendOverloadedLocked(ctx, now)
		s.metrics.JobsRejectedPressure++
		return nil, fmt.Errorf("%w: %s", ErrResourcePressure, strings.Join(reasons, "; "))
	}

	// Verify daily byte budgets safely. BenchmarkBytesUsedSince already includes
	// oldestPending.ByteBudget via reserved pending jobs, so compare directly
	// against cap to avoid double-counting while still rejecting budget overruns.
	since := now.Add(-24 * time.Hour)
	if globalCap, okCap := benchmark.SafeMBToBytes(s.cfg.GlobalDailyMB); okCap {
		usedGlobal, err := s.store.BenchmarkBytesUsedSince("", "", since)
		if err != nil {
			return nil, err
		}
		if usedGlobal > globalCap {
			s.metrics.JobsRejectedBudget++
			return nil, nil
		}
	}
	if agentCap, okCap := benchmark.SafeMBToBytes(s.cfg.PerAgentDailyMB); okCap {
		usedAgent, err := s.store.BenchmarkBytesUsedSince(agentID, "", since)
		if err != nil {
			return nil, err
		}
		if usedAgent > agentCap {
			s.metrics.JobsRejectedBudget++
			return nil, nil
		}
	}
	if oldestPending.NodeID != "" {
		if nodeCap, okCap := benchmark.SafeMBToBytes(s.cfg.PerNodeDailyMB); okCap {
			usedNode, err := s.store.BenchmarkBytesUsedSince("", oldestPending.NodeID, since)
			if err != nil {
				return nil, err
			}
			if usedNode > nodeCap {
				s.metrics.JobsRejectedBudget++
				return nil, nil
			}
		}
	}

	leaseTok, err := randomHexID("lease")
	if err != nil {
		return nil, err
	}
	expiresAt := now.Add(benchmark.SafeDurationMs(int64(s.cfg.JobTimeoutSeconds)*1000, 24*time.Hour))
	leased, ok, err := s.store.ClaimNextBenchmarkJob(agentID, leaseTok, now, expiresAt)
	if err != nil || !ok {
		return nil, err
	}

	elapsedMs := float64(s.nowFn().Sub(start).Microseconds()) / 1000.0
	s.metrics.JobsDispatched++
	s.dispatchLatSum += elapsedMs
	s.dispatchLatCnt++
	s.metrics.AvgDispatchLatencyMs = s.dispatchLatSum / float64(s.dispatchLatCnt)
	return &leased, nil
}

// MarkCompleted transitions a leased/running job to completed and records bytes used.
func (s *Scheduler) MarkCompleted(jobID string, bytesUsed int64) error {
	job, err := s.store.BenchmarkJobByID(jobID)
	if err != nil {
		return err
	}
	now := s.nowFn().UTC()
	totBytes, _ := benchmark.SafeAddInt64(job.BytesUsed, bytesUsed)
	if err := s.store.UpdateBenchmarkJobState(jobID, job.State, "completed", totBytes, job.RetryCount, now, ""); err != nil {
		return err
	}
	s.RecordEndpointSuccess(job.EndpointID)
	s.mu.Lock()
	s.metrics.JobsCompleted++
	s.metrics.TotalBytesAccounted, _ = benchmark.SafeAddInt64(s.metrics.TotalBytesAccounted, bytesUsed)
	s.mu.Unlock()
	return nil
}

// MarkFailed re-queues a job up to MaxRetries or marks it failed permanently,
// preserving cumulative bytes consumed across attempts.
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
	totBytes, _ := benchmark.SafeAddInt64(job.BytesUsed, bytesUsed)
	if err := s.store.UpdateBenchmarkJobState(jobID, job.State, nextState, totBytes, nextRetry, finished, errDetail); err != nil {
		return err
	}
	s.mu.Lock()
	if nextState == "pending" {
		s.metrics.JobsRetried++
	} else {
		s.metrics.JobsFailed++
	}
	s.metrics.TotalBytesAccounted, _ = benchmark.SafeAddInt64(s.metrics.TotalBytesAccounted, bytesUsed)
	s.mu.Unlock()
	return nil
}

func (s *Scheduler) recoverLocked(ctx context.Context, now time.Time) (int, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	active, err := s.store.ActiveBenchmarkJobs()
	if err != nil {
		return 0, err
	}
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
				s.metrics.JobsRetried++
				expiredCount++
			}
		} else {
			charged := j.BytesUsed
			if charged == 0 && j.ByteBudget > 0 {
				charged = j.ByteBudget
			}
			if err := s.store.UpdateBenchmarkJobState(j.JobID, j.State, "expired", charged, j.RetryCount, now, "lease_expired_max_retries"); err == nil {
				s.metrics.JobsExpired++
				expiredCount++
			}
		}
	}
	s.metrics.RecoverRuns++
	s.metrics.RecoverExpiredCount += int64(expiredCount)
	s.metrics.LastRecoverAt = now
	_, _, _ = s.suspendOverloadedLocked(ctx, now)
	return expiredCount, nil
}

func (s *Scheduler) checkNodePressureLocked(nodeID string, now time.Time) (bool, []string, error) {
	nodes, err := s.store.Nodes()
	if err != nil {
		return false, nil, err
	}
	if len(nodes) == 0 {
		return false, nil, nil
	}
	_, overloaded, reasons := benchmark.AssessClusterPressure(nodes, nodeID, now, s.pressureTh)
	return overloaded, reasons, nil
}

func (s *Scheduler) suspendOverloadedLocked(ctx context.Context, now time.Time) (int, []string, error) {
	if err := ctx.Err(); err != nil {
		return 0, nil, err
	}
	nodes, err := s.store.Nodes()
	if err != nil || len(nodes) == 0 {
		return 0, nil, err
	}
	statuses, anyOverloaded, allReasons := benchmark.AssessClusterPressure(nodes, "", now, s.pressureTh)
	if !anyOverloaded {
		return 0, nil, nil
	}
	overloadedByID := map[string][]string{}
	for _, st := range statuses {
		if st.Overloaded {
			overloadedByID[st.NodeID] = st.Reasons
		}
	}
	active, err := s.store.ActiveBenchmarkJobs()
	if err != nil {
		return 0, allReasons, err
	}
	stopped := 0
	for _, j := range active {
		reasons, hit := overloadedByID[j.NodeID]
		if !hit && j.NodeID == "" {
			reasons = allReasons
			hit = true
		}
		if !hit {
			continue
		}
		msg := "auto_stopped_production_resource_pressure:" + strings.Join(reasons, ",")
		if len(msg) > 240 {
			msg = msg[:240]
		}
		if err := s.store.UpdateBenchmarkJobState(j.JobID, j.State, "cancelled", j.BytesUsed, j.RetryCount, now, msg); err == nil {
			stopped++
			s.metrics.JobsStoppedPressure++
			s.metrics.JobsCancelled++
		}
	}
	if stopped > 0 {
		_ = s.store.RecordMaintenanceEvent(storage.MaintenanceEventRecord{
			Timestamp: now,
			Kind:      "benchmark_pressure_stop",
			Target:    "benchmark_scheduler",
			Status:    "stopped",
			Summary:   fmt.Sprintf("suspended %d active synthetic benchmark job(s) due to production resource pressure", stopped),
			Detail:    strings.Join(allReasons, "; "),
		})
	}
	return stopped, allReasons, nil
}

// SuspendOverloadedJobs inspects node host pressure and immediately cancels active
// or queued synthetic benchmark jobs targeting overloaded production servers.
func (s *Scheduler) SuspendOverloadedJobs(ctx context.Context) (int, []string, error) {
	if err := ctx.Err(); err != nil {
		return 0, nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.suspendOverloadedLocked(ctx, s.nowFn().UTC())
}

// Recover reconciles expired leased/running jobs after a timeout or panel restart,
// re-queueing within retry bounds or transitioning permanently to expired while
// charging conservative budget consumption when no result was reported.
func (s *Scheduler) Recover(ctx context.Context) (int, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.recoverLocked(ctx, s.nowFn().UTC())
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

func randomHexID(prefix string) (string, error) {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return prefix + "_" + hex.EncodeToString(b[:]), nil
}
