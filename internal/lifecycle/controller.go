package lifecycle

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"clivpn/internal/ai"
	"clivpn/internal/orchestration"
	"clivpn/internal/storage"
)

const (
	StageOK               = "ok"
	StageWarn             = "warn"
	StageFail             = "fail"
	StageSkipped          = "skipped"
	StageSkippedConverged = "skipped_converged"
)

// StageOutcome is the result returned by one lifecycle stage execution.
type StageOutcome struct {
	Status        string `json:"status"`      // ok | warn | fail | skipped | skipped_converged
	TruthState    string `json:"truth_state"` // configured | enabled | reachable | operational | degraded | insufficient_evidence | ready | disabled | failed
	Detail        string `json:"detail"`
	MissingPrereq string `json:"missing_prereq,omitempty"`
	Err           error  `json:"-"`
}

// StageSpec defines one bounded, idempotent, retryable setup lifecycle stage.
type StageSpec struct {
	Index          int
	ID             string
	Title          string
	Required       bool
	Timeout        time.Duration
	Retries        int
	CheckConverged func(ctx context.Context) (bool, string)
	Run            func(ctx context.Context, emit func(msg string)) StageOutcome
}

// StageResult is the persisted and human/JSON-reported outcome for one stage.
type StageResult struct {
	Stage         int    `json:"stage"`
	ID            string `json:"id"`
	Title         string `json:"title"`
	Required      bool   `json:"required"`
	Status        string `json:"status"`
	TruthState    string `json:"truth_state"`
	Attempts      int    `json:"attempts"`
	DurationMS    int64  `json:"duration_ms"`
	Detail        string `json:"detail"`
	MissingPrereq string `json:"missing_prereq,omitempty"`
}

// ControllerOptions configures a unified lifecycle controller run.
type ControllerOptions struct {
	RunID      string
	Mode       string
	Version    string
	ConfigPath string
	Force      bool
	JSON       bool
	Detection  DetectionReport
	Store      *storage.Store
	Out        io.Writer
	Actor      string
}

// RunResult is the complete outcome produced by Controller.Run.
type RunResult struct {
	RunID         string          `json:"run_id"`
	Mode          string          `json:"mode"`
	Version       string          `json:"version"`
	OverallState  string          `json:"overall_state"` // ready | degraded | failed
	OK            bool            `json:"ok"`
	Ready         bool            `json:"ready"`
	Detection     DetectionReport `json:"detection"`
	Stages        []StageResult   `json:"stages"`
	Prerequisites []string        `json:"prerequisites_remaining"`
	StartedAt     time.Time       `json:"started_at"`
	CompletedAt   *time.Time      `json:"completed_at,omitempty"`
}

func redactDetail(s string) string {
	return ai.Redact(orchestration.RedactString(strings.TrimSpace(s)))
}

// Controller executes ordered setup/repair stages with bounded timeouts,
// idempotent convergence skipping, persistent SQLite checkpoints, live progress,
// and strict secret redaction.
type Controller struct{}

// Run executes stages under a SQLite coordination lease (when Store is non-nil).
func (Controller) Run(ctx context.Context, opts ControllerOptions, stages []StageSpec) (RunResult, error) {
	now := time.Now().UTC()
	if strings.TrimSpace(opts.RunID) == "" {
		opts.RunID = fmt.Sprintf("setup-%d", now.UnixNano())
	}
	if opts.Out == nil {
		opts.Out = io.Discard
	}
	if strings.TrimSpace(opts.Actor) == "" {
		opts.Actor = "clivpn-setup"
	}

	if opts.Store != nil {
		host, _ := os.Hostname()
		holder := fmt.Sprintf("%s:%s:%d", opts.Actor, host, os.Getpid())
		acquired, existingHolder, lerr := opts.Store.AcquireCoordinationLease(storage.CoordinationLease{
			Name:        "lifecycle:setup",
			Holder:      holder,
			AcquiredAt:  now,
			HeartbeatAt: now,
			ExpiresAt:   now.Add(15 * time.Minute),
		}, now)
		if lerr != nil {
			return RunResult{}, fmt.Errorf("acquire setup lease: %w", lerr)
		}
		if !acquired {
			return RunResult{}, fmt.Errorf("another setup controller run is currently active (holder=%s)", existingHolder)
		}
		defer func() { _ = opts.Store.ReleaseCoordinationLease("lifecycle:setup", holder) }()
	}

	res := RunResult{
		RunID:         opts.RunID,
		Mode:          opts.Mode,
		Version:       opts.Version,
		OverallState:  StateReady,
		OK:            true,
		Detection:     opts.Detection,
		Stages:        []StageResult{},
		Prerequisites: []string{},
		StartedAt:     now,
	}
	prereqSeen := map[string]bool{}
	addPrereq := func(msg string) {
		msg = redactDetail(msg)
		if msg == "" || prereqSeen[msg] {
			return
		}
		prereqSeen[msg] = true
		res.Prerequisites = append(res.Prerequisites, msg)
	}
	emitLine := func(stageID, msg string) {
		if !opts.JSON {
			fmt.Fprintf(opts.Out, "  [%s] %s\n", stageID, redactDetail(msg))
		}
	}

	detRaw, _ := json.Marshal(opts.Detection)
	saveCheckpoint := func(state string, completed bool) {
		if opts.Store == nil {
			return
		}
		stagesRaw, _ := json.Marshal(res.Stages)
		prereqsRaw, _ := json.Marshal(res.Prerequisites)
		rec := storage.SetupRunRecord{
			RunID:         opts.RunID,
			Mode:          opts.Mode,
			State:         state,
			Version:       opts.Version,
			DetectionJSON: string(detRaw),
			StagesJSON:    string(stagesRaw),
			PrereqsJSON:   string(prereqsRaw),
			StartedAt:     res.StartedAt,
			UpdatedAt:     time.Now().UTC(),
		}
		if completed {
			rec.CompletedAt = rec.UpdatedAt
		}
		_ = opts.Store.UpsertSetupRun(rec)

		// Mirror checkpoint into legacy init_last_state setting for backwards compat.
		var doneIDs []string
		lastID := ""
		for _, stg := range res.Stages {
			if stg.Status != StageFail {
				doneIDs = append(doneIDs, stg.ID)
			}
			lastID = stg.ID
		}
		cp := map[string]any{
			"version":         opts.Version,
			"config_path":     opts.ConfigPath,
			"completed_steps": doneIDs,
			"last_step":       lastID,
			"completed":       completed && res.OK,
			"updated_at":      time.Now().UTC().Format(time.RFC3339),
		}
		if rawCP, merr := json.Marshal(cp); merr == nil {
			_ = opts.Store.SetSetting("init_last_state", string(rawCP))
		}
	}

	saveCheckpoint("running", false)

	totalStages := len(stages)
	requiredFailed := false
	hasWarnOrDegraded := false

	for idx, spec := range stages {
		stageNum := spec.Index
		if stageNum <= 0 {
			stageNum = idx + 1
		}
		timeout := spec.Timeout
		if timeout <= 0 {
			timeout = 30 * time.Second
		}
		maxAttempts := spec.Retries + 1
		if maxAttempts < 1 {
			maxAttempts = 1
		}

		start := time.Now()
		var sr StageResult
		sr.Stage = stageNum
		sr.ID = spec.ID
		sr.Title = spec.Title
		sr.Required = spec.Required

		converged := false
		if !opts.Force && spec.CheckConverged != nil {
			cctx, cancel := context.WithTimeout(ctx, timeout)
			ok, detail := spec.CheckConverged(cctx)
			cancel()
			if ok {
				converged = true
				sr.Status = StageSkippedConverged
				sr.TruthState = StateOperational
				sr.Attempts = 0
				sr.Detail = redactDetail(detail)
			}
		}

		if !converged {
			var lastOutcome StageOutcome
			for attempt := 1; attempt <= maxAttempts; attempt++ {
				if ctx.Err() != nil {
					lastOutcome = StageOutcome{Status: StageFail, TruthState: StateFailed, Detail: ctx.Err().Error(), Err: ctx.Err()}
					break
				}
				sctx, cancel := context.WithTimeout(ctx, timeout)
				out := spec.Run(sctx, func(m string) { emitLine(spec.ID, m) })
				cancel()
				sr.Attempts = attempt
				lastOutcome = out
				if out.Err == nil && out.Status != StageFail {
					break
				}
				if attempt < maxAttempts {
					emitLine(spec.ID, fmt.Sprintf("attempt %d/%d failed (%s); retrying...", attempt, maxAttempts, out.Detail))
				}
			}
			sr.Status = lastOutcome.Status
			if sr.Status == "" {
				sr.Status = StageOK
			}
			sr.TruthState = lastOutcome.TruthState
			if sr.TruthState == "" {
				switch sr.Status {
				case StageOK, StageSkippedConverged:
					sr.TruthState = StateOperational
				case StageWarn:
					sr.TruthState = StateDegraded
				case StageSkipped:
					sr.TruthState = StateDisabled
				case StageFail:
					sr.TruthState = StateFailed
				}
			}
			sr.Detail = redactDetail(lastOutcome.Detail)
			sr.MissingPrereq = redactDetail(lastOutcome.MissingPrereq)
			if sr.MissingPrereq != "" {
				addPrereq(sr.MissingPrereq)
			}
		}

		sr.DurationMS = time.Since(start).Milliseconds()
		res.Stages = append(res.Stages, sr)

		if !opts.JSON {
			fmt.Fprintf(opts.Out, "[%2d/%2d] [%-17s] %s (%s) — %s\n",
				stageNum, totalStages, strings.ToUpper(sr.Status), sr.Title, sr.TruthState, sr.Detail)
		}

		if sr.Status == StageFail && spec.Required {
			requiredFailed = true
		} else if sr.Status == StageWarn || sr.Status == StageFail || sr.TruthState == StateDegraded || sr.TruthState == StateInsufficientEvidence {
			hasWarnOrDegraded = true
		}
		saveCheckpoint("running", false)
	}

	if requiredFailed {
		res.OK = false
		res.Ready = false
		res.OverallState = StateFailed
		saveCheckpoint(StateFailed, false)
		if opts.Store != nil {
			_ = opts.Store.RecordMaintenanceEvent(storage.MaintenanceEventRecord{
				Timestamp: time.Now().UTC(),
				Kind:      "setup",
				Target:    opts.Mode,
				Status:    "failed",
				Summary:   "unified setup failed on required stage(s)",
			})
		}
		return res, fmt.Errorf("required setup stage failed (see stage results for details)")
	}

	if hasWarnOrDegraded || len(res.Prerequisites) > 0 {
		res.OverallState = StateDegraded
		res.Ready = false
	} else {
		res.OverallState = StateReady
		res.Ready = true
	}
	res.OK = true
	doneAt := time.Now().UTC()
	res.CompletedAt = &doneAt
	saveCheckpoint(res.OverallState, true)
	if opts.Store != nil {
		if opts.Version != "" {
			_ = opts.Store.SetSetting("installed_version", opts.Version)
		}
		_ = opts.Store.RecordMaintenanceEvent(storage.MaintenanceEventRecord{
			Timestamp: doneAt,
			Kind:      "setup",
			Target:    opts.Mode,
			Status:    res.OverallState,
			Summary:   fmt.Sprintf("unified setup completed (%s, version=%s)", res.OverallState, opts.Version),
		})
	}
	return res, nil
}
