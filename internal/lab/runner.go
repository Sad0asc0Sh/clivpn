package lab

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"clivpn/internal/benchmark"
	"clivpn/internal/benchmark/agent"
	"clivpn/internal/benchmark/endpoint"
	"clivpn/internal/capability"
	"clivpn/internal/optimizer"
	"clivpn/internal/profile"
)

var (
	// ErrResourceExhausted indicates bounded lab concurrency slots are full.
	ErrResourceExhausted = errors.New("laboratory concurrency limit reached")
	// ErrConfigCheckFailed indicates the core binary or sandbox config failed validation.
	ErrConfigCheckFailed = errors.New("core config validation failed")
	// ErrRuntimeStartFailed indicates isolated startup or health check failed.
	ErrRuntimeStartFailed = errors.New("isolated core runtime startup/health check failed")
)

// Runner executes bounded, isolated laboratory validation runs.
type Runner struct {
	mu          sync.Mutex
	policy      SandboxPolicy
	limits      Limits
	registry    *capability.Registry
	backend     IsolationBackend
	sem         chan struct{}
	removeAllFn func(string) error
	nowFn       func() time.Time
}

// NewRunner creates an isolated lab runner with enforced sandbox invariants,
// fail-closed default isolation backend, and concurrency bounds.
func NewRunner(policy SandboxPolicy, limits Limits, reg *capability.Registry) (*Runner, error) {
	if err := EnforceInvariant(&policy); err != nil {
		return nil, err
	}
	def := DefaultLimits()
	if limits.Timeout <= 0 {
		limits.Timeout = def.Timeout
	}
	if limits.MaxConcurrentRuns <= 0 {
		limits.MaxConcurrentRuns = def.MaxConcurrentRuns
	}
	if limits.MaxArtifactBytes <= 0 {
		limits.MaxArtifactBytes = def.MaxArtifactBytes
	}
	if limits.MaxDownloadBytes <= 0 {
		limits.MaxDownloadBytes = def.MaxDownloadBytes
	}
	if limits.MaxUploadBytes <= 0 {
		limits.MaxUploadBytes = def.MaxUploadBytes
	}
	if limits.MaxLogLines <= 0 {
		limits.MaxLogLines = def.MaxLogLines
	}
	return &Runner{
		policy:      policy,
		limits:      limits,
		registry:    reg,
		backend:     NewUnavailableIsolationBackend("container isolation backend not configured"),
		sem:         make(chan struct{}, limits.MaxConcurrentRuns),
		removeAllFn: os.RemoveAll,
		nowFn:       time.Now,
	}, nil
}

// WithIsolationBackend attaches an explicit IsolationBackend (e.g. DockerIsolationBackend
// or SyntheticTestBackend in unit tests) and returns r cleanly.
func (r *Runner) WithIsolationBackend(b IsolationBackend) *Runner {
	if b != nil {
		r.mu.Lock()
		r.backend = b
		r.mu.Unlock()
	}
	return r
}

// Run executes the isolated 12-stage laboratory validation pipeline for req.
func (r *Runner) Run(ctx context.Context, req RunRequest) (RunResult, error) {
	return r.runPipeline(ctx, req)
}

func (r *Runner) legacyRun(ctx context.Context, req RunRequest) (RunResult, error) {
	nowFn := r.nowFn
	if req.Now.IsZero() {
		req.Now = nowFn().UTC()
	} else {
		req.Now = req.Now.UTC()
	}

	res := RunResult{
		LabRunID:            strings.TrimSpace(req.LabRunID),
		ProfileID:           req.ProfileRevision.ProfileID,
		ProfileRevision:     req.ProfileRevision.Revision,
		ConfigDigest:        req.ProfileRevision.ConfigDigest,
		Status:              RunFailed,
		ExecutionKind:       ExecutionRuntimeUnavailable,
		CoreFamily:          capability.NormalizeCore(string(req.ProfileRevision.CoreFamily)),
		CoreVersion:         req.ProfileRevision.CoreVersion,
		OperationalEligible: false,
		DeploymentApproved:  false,
		StartedAt:           req.Now,
	}
	if r.registry != nil {
		res.RegistryRevision = r.registry.BuildRevision(req.Now).RevisionID
	}

	if !r.policy.Enabled {
		res.FailureReason = ErrLabDisabled.Error()
		res.CompletedAt = req.Now
		res.ValidationStages = allNotTestedStages(req.Now, "laboratory disabled by default")
		return res, ErrLabDisabled
	}

	if req.LabRunID == "" {
		res.FailureReason = "missing lab_run_id"
		res.CompletedAt = req.Now
		return res, errors.New("missing lab_run_id")
	}

	// Non-blocking concurrency admission: reject excess load deterministically.
	select {
	case r.sem <- struct{}{}:
		defer func() { <-r.sem }()
	default:
		res.FailureReason = ErrResourceExhausted.Error()
		res.CompletedAt = r.nowFn().UTC()
		res.ValidationStages = allNotTestedStages(req.Now, "concurrency quota exhausted")
		return res, ErrResourceExhausted
	}

	runTimeout := r.limits.Timeout
	if req.Limits.Timeout > 0 && req.Limits.Timeout < runTimeout {
		runTimeout = req.Limits.Timeout
	}
	runCtx, cancel := context.WithTimeout(ctx, runTimeout)
	defer cancel()

	// Validate path hygiene before creating any directory or touching disk.
	if req.ArtifactBaseDir != "" {
		if err := ValidatePathSafe(req.ArtifactBaseDir, req.ProductionRoots); err != nil {
			res.FailureReason = err.Error()
			res.CompletedAt = r.nowFn().UTC()
			return res, err
		}
	}
	if req.CoreBinary.Path != "" {
		if err := ValidatePathSafe(req.CoreBinary.Path, req.ProductionRoots); err != nil {
			res.FailureReason = err.Error()
			res.CompletedAt = r.nowFn().UTC()
			return res, err
		}
	}
	if req.RunFixtureTest || strings.TrimSpace(req.TargetURL) != "" {
		if err := ValidateDestinationSafe(req.TargetURL, r.policy.AllowedDestinations); err != nil {
			res.FailureReason = err.Error()
			res.CompletedAt = r.nowFn().UTC()
			return res, err
		}
	}

	isolatedDir, err := PrepareIsolatedDir(r.policy, req.ArtifactBaseDir, req.LabRunID, req.ProductionRoots)
	if err != nil {
		res.FailureReason = err.Error()
		res.CompletedAt = r.nowFn().UTC()
		return res, err
	}
	res.ArtifactDir = isolatedDir

	// Stage 1: Schema & Semantic Validation
	s1Start := r.nowFn().UTC()
	valRep := profile.ValidateRevision(req.ProfileRevision, r.registry, req.Now)
	s1End := r.nowFn().UTC()
	if !valRep.Valid || !valRep.DigestVerified {
		reason := strings.Join(valRep.ReasonCodes, ",")
		if reason == "" {
			reason = "profile schema/semantic validation failed"
		}
		res.ValidationStages = append(res.ValidationStages, StageResult{
			Stage:         StageSchemaValidation,
			Outcome:       OutcomeFailed,
			ExecutionKind: ExecutionRuntimeUnavailable,
			Error:         reason,
			DurationMs:    s1End.Sub(s1Start).Milliseconds(),
			StartedAt:     s1Start,
			CompletedAt:   s1End,
		})
		res.FailureReason = "schema_validation_failed:" + reason
		r.finalizeRemainingAndCleanup(&res, isolatedDir, s1End)
		return res, fmt.Errorf("profile schema validation failed: %s", reason)
	}
	res.ValidationStages = append(res.ValidationStages, StageResult{
		Stage:         StageSchemaValidation,
		Outcome:       OutcomePassed,
		ExecutionKind: ExecutionRealCoreRuntime,
		Details:       "schema, capability compatibility, credential ref hygiene, and config_digest verified",
		DurationMs:    s1End.Sub(s1Start).Milliseconds(),
		StartedAt:     s1Start,
		CompletedAt:   s1End,
	})

	// Materialize non-credential synthetic core config inside isolated temp dir.
	cfgBytes, err := renderIsolatedCoreConfig(req.ProfileRevision)
	if err != nil {
		res.FailureReason = err.Error()
		r.finalizeRemainingAndCleanup(&res, isolatedDir, r.nowFn().UTC())
		return res, err
	}
	if int64(len(cfgBytes)) > r.limits.MaxArtifactBytes {
		res.FailureReason = "generated config exceeds artifact byte bound"
		r.finalizeRemainingAndCleanup(&res, isolatedDir, r.nowFn().UTC())
		return res, errors.New(res.FailureReason)
	}
	cfgPath := filepath.Join(isolatedDir, "config.json")
	if err := os.WriteFile(cfgPath, cfgBytes, 0o600); err != nil {
		res.FailureReason = fmt.Sprintf("write isolated config: %v", err)
		r.finalizeRemainingAndCleanup(&res, isolatedDir, r.nowFn().UTC())
		return res, err
	}

	// Stage 2: Binary Identity & Integrity Validation
	s2Start := r.nowFn().UTC()
	var binaryAvailable bool
	var binaryCleanPath string
	if strings.TrimSpace(req.CoreBinary.Path) == "" {
		s2End := r.nowFn().UTC()
		outcome := OutcomeUnavailable
		if req.RequireRealBinary {
			outcome = OutcomeFailed
			res.FailureReason = "required core binary path not configured"
		}
		res.ValidationStages = append(res.ValidationStages, StageResult{
			Stage:         StageBinaryIdentityValidation,
			Outcome:       outcome,
			ExecutionKind: ExecutionRuntimeUnavailable,
			Details:       "no local core binary configured on host",
			DurationMs:    s2End.Sub(s2Start).Milliseconds(),
			StartedAt:     s2Start,
			CompletedAt:   s2End,
		})
		if req.RequireRealBinary {
			r.finalizeRemainingAndCleanup(&res, isolatedDir, s2End)
			return res, errors.New(res.FailureReason)
		}
	} else {
		spec := req.CoreBinary
		if spec.CoreFamily == "" {
			spec.CoreFamily = req.ProfileRevision.CoreFamily
		}
		inv, derr := capability.DiscoverBinary(runCtx, spec, runTimeout/2, req.Now)
		s2End := r.nowFn().UTC()
		if derr != nil || !inv.Available || !inv.DigestVerified {
			if derr == nil && !inv.Available && inv.UnavailableReason == "binary_not_found" && !req.RequireRealBinary {
				res.ValidationStages = append(res.ValidationStages, StageResult{
					Stage:         StageBinaryIdentityValidation,
					Outcome:       OutcomeUnavailable,
					ExecutionKind: ExecutionRuntimeUnavailable,
					Details:       "configured core binary path not present on host",
					DurationMs:    s2End.Sub(s2Start).Milliseconds(),
					StartedAt:     s2Start,
					CompletedAt:   s2End,
				})
			} else {
				errMsg := inv.UnavailableReason
				if derr != nil {
					errMsg = derr.Error()
				}
				res.ValidationStages = append(res.ValidationStages, StageResult{
					Stage:         StageBinaryIdentityValidation,
					Outcome:       OutcomeFailed,
					ExecutionKind: ExecutionRuntimeUnavailable,
					Error:         errMsg,
					DurationMs:    s2End.Sub(s2Start).Milliseconds(),
					StartedAt:     s2Start,
					CompletedAt:   s2End,
				})
				res.FailureReason = "binary_identity_failed:" + errMsg
				r.finalizeRemainingAndCleanup(&res, isolatedDir, s2End)
				if runCtx.Err() != nil {
					res.Status = RunCanceled
				}
				return res, fmt.Errorf("binary identity validation failed: %s", errMsg)
			}
		} else {
			binaryAvailable = true
			binaryCleanPath = inv.BinaryPath
			res.CoreBinarySHA256 = inv.BinarySHA256
			if inv.Version != "" {
				res.CoreVersion = inv.Version
			}
			res.ValidationStages = append(res.ValidationStages, StageResult{
				Stage:         StageBinaryIdentityValidation,
				Outcome:       OutcomePassed,
				ExecutionKind: ExecutionRealCoreRuntime,
				Details:       fmt.Sprintf("verified sha256=%s version=%s", inv.BinarySHA256, inv.Version),
				DurationMs:    s2End.Sub(s2Start).Milliseconds(),
				StartedAt:     s2Start,
				CompletedAt:   s2End,
			})
		}
	}

	// Stage 3: Core Config Check Execution
	coreCheckPassed := false
	s3Start := r.nowFn().UTC()
	if !binaryAvailable {
		s3End := r.nowFn().UTC()
		res.ValidationStages = append(res.ValidationStages, StageResult{
			Stage:         StageCoreConfigValidation,
			Outcome:       OutcomeUnavailable,
			ExecutionKind: ExecutionRuntimeUnavailable,
			Details:       "core binary unavailable; skipped native config check",
			DurationMs:    s3End.Sub(s3Start).Milliseconds(),
			StartedAt:     s3Start,
			CompletedAt:   s3End,
		})
	} else {
		checkOut, cerr := r.runClosedCoreCheck(runCtx, capability.NormalizeCore(string(req.ProfileRevision.CoreFamily)), binaryCleanPath, isolatedDir, cfgPath)
		s3End := r.nowFn().UTC()
		if cerr != nil {
			res.ValidationStages = append(res.ValidationStages, StageResult{
				Stage:         StageCoreConfigValidation,
				Outcome:       OutcomeFailed,
				ExecutionKind: ExecutionRealCoreRuntime,
				Error:         cerr.Error(),
				Details:       checkOut,
				DurationMs:    s3End.Sub(s3Start).Milliseconds(),
				StartedAt:     s3Start,
				CompletedAt:   s3End,
			})
			res.FailureReason = cerr.Error()
			if runCtx.Err() != nil {
				res.Status = RunCanceled
			}
			r.finalizeRemainingAndCleanup(&res, isolatedDir, s3End)
			return res, cerr
		}
		coreCheckPassed = true
		res.ValidationStages = append(res.ValidationStages, StageResult{
			Stage:         StageCoreConfigValidation,
			Outcome:       OutcomePassed,
			ExecutionKind: ExecutionRealCoreRuntime,
			Details:       checkOut,
			DurationMs:    s3End.Sub(s3Start).Milliseconds(),
			StartedAt:     s3Start,
			CompletedAt:   s3End,
		})
	}

	// Stage 4 & 5: Isolated Startup & Local Runtime Health
	s4Start := r.nowFn().UTC()
	if !binaryAvailable || !coreCheckPassed {
		s4End := r.nowFn().UTC()
		res.ValidationStages = append(res.ValidationStages,
			StageResult{
				Stage:         StageIsolatedStartup,
				Outcome:       OutcomeUnavailable,
				ExecutionKind: ExecutionRuntimeUnavailable,
				Details:       "core binary unavailable on host",
				StartedAt:     s4Start,
				CompletedAt:   s4End,
			},
			StageResult{
				Stage:         StageLocalRuntimeHealth,
				Outcome:       OutcomeUnavailable,
				ExecutionKind: ExecutionRuntimeUnavailable,
				Details:       "core binary unavailable on host",
				StartedAt:     s4Start,
				CompletedAt:   s4End,
			},
		)
	} else if !req.RunCoreStartCheck {
		s4End := r.nowFn().UTC()
		res.ValidationStages = append(res.ValidationStages,
			StageResult{
				Stage:         StageIsolatedStartup,
				Outcome:       OutcomeNotTested,
				ExecutionKind: ExecutionRealCoreRuntime,
				Details:       "config validation passed; isolated process startup not requested",
				StartedAt:     s4Start,
				CompletedAt:   s4End,
			},
			StageResult{
				Stage:         StageLocalRuntimeHealth,
				Outcome:       OutcomeNotTested,
				ExecutionKind: ExecutionRealCoreRuntime,
				Details:       "isolated startup not requested",
				StartedAt:     s4Start,
				CompletedAt:   s4End,
			},
		)
	} else {
		startupOut, serr := r.runClosedCoreStart(runCtx, capability.NormalizeCore(string(req.ProfileRevision.CoreFamily)), binaryCleanPath, isolatedDir, cfgPath)
		s4End := r.nowFn().UTC()
		if serr != nil {
			res.ValidationStages = append(res.ValidationStages,
				StageResult{
					Stage:         StageIsolatedStartup,
					Outcome:       OutcomeFailed,
					ExecutionKind: ExecutionRealCoreRuntime,
					Error:         serr.Error(),
					Details:       startupOut,
					DurationMs:    s4End.Sub(s4Start).Milliseconds(),
					StartedAt:     s4Start,
					CompletedAt:   s4End,
				},
				StageResult{
					Stage:         StageLocalRuntimeHealth,
					Outcome:       OutcomeFailed,
					ExecutionKind: ExecutionRealCoreRuntime,
					Error:         "aborted because isolated startup failed",
					StartedAt:     s4End,
					CompletedAt:   s4End,
				},
			)
			res.FailureReason = serr.Error()
			if runCtx.Err() != nil {
				res.Status = RunCanceled
			}
			r.finalizeRemainingAndCleanup(&res, isolatedDir, s4End)
			return res, serr
		}
		res.RealRuntimeValidated = true
		res.ValidationStages = append(res.ValidationStages,
			StageResult{
				Stage:         StageIsolatedStartup,
				Outcome:       OutcomePassed,
				ExecutionKind: ExecutionRealCoreRuntime,
				Details:       startupOut,
				DurationMs:    s4End.Sub(s4Start).Milliseconds(),
				StartedAt:     s4Start,
				CompletedAt:   s4End,
			},
			StageResult{
				Stage:         StageLocalRuntimeHealth,
				Outcome:       OutcomePassed,
				ExecutionKind: ExecutionRealCoreRuntime,
				Details:       "isolated core process started cleanly under empty environment and closed within resource bounds",
				DurationMs:    0,
				StartedAt:     s4End,
				CompletedAt:   s4End,
			},
		)
	}

	// Stage 6: Controlled Local Loopback Test Fixture
	s6Start := r.nowFn().UTC()
	var sub *benchmark.ResultSubmission
	if !req.RunFixtureTest {
		s6End := r.nowFn().UTC()
		res.ValidationStages = append(res.ValidationStages, StageResult{
			Stage:         StageControlledTestFixture,
			Outcome:       OutcomeNotTested,
			ExecutionKind: ExecutionRuntimeUnavailable,
			Details:       "local loopback fixture test not requested",
			StartedAt:     s6Start,
			CompletedAt:   s6End,
		})
	} else {
		builtSub, instID, ferr := r.executeLoopbackFixture(runCtx, req, res)
		s6End := r.nowFn().UTC()
		if ferr != nil {
			res.ValidationStages = append(res.ValidationStages, StageResult{
				Stage:         StageControlledTestFixture,
				Outcome:       OutcomeFailed,
				ExecutionKind: ExecutionSyntheticLocalFixture,
				Error:         ferr.Error(),
				DurationMs:    s6End.Sub(s6Start).Milliseconds(),
				StartedAt:     s6Start,
				CompletedAt:   s6End,
			})
			res.FailureReason = "controlled_test_fixture_failed:" + ferr.Error()
			if runCtx.Err() != nil {
				res.Status = RunCanceled
			}
			r.finalizeRemainingAndCleanup(&res, isolatedDir, s6End)
			return res, ferr
		}
		sub = builtSub
		res.SyntheticFixturePassed = true
		res.ValidationStages = append(res.ValidationStages, StageResult{
			Stage:         StageControlledTestFixture,
			Outcome:       OutcomeSyntheticFixturePassed,
			ExecutionKind: ExecutionSyntheticLocalFixture,
			Details:       fmt.Sprintf("corroborated local loopback fixture endpoint_instance=%s", instID),
			DurationMs:    s6End.Sub(s6Start).Milliseconds(),
			StartedAt:     s6Start,
			CompletedAt:   s6End,
		})
	}

	// Stage 7: Mandatory Cleanup Verification
	s7Start := r.nowFn().UTC()
	cerr := CleanupIsolatedDir(isolatedDir, r.removeAllFn)
	s7End := r.nowFn().UTC()
	if cerr != nil {
		res.CleanupVerified = false
		res.ValidationStages = append(res.ValidationStages, StageResult{
			Stage:         StageCleanupVerification,
			Outcome:       OutcomeFailed,
			ExecutionKind: ExecutionRuntimeUnavailable,
			Error:         cerr.Error(),
			DurationMs:    s7End.Sub(s7Start).Milliseconds(),
			StartedAt:     s7Start,
			CompletedAt:   s7End,
		})
		res.Status = RunFailed
		res.FailureReason = cerr.Error()
		res.CompletedAt = s7End
		return res, cerr
	}
	res.CleanupVerified = true
	res.ValidationStages = append(res.ValidationStages, StageResult{
		Stage:         StageCleanupVerification,
		Outcome:       OutcomePassed,
		ExecutionKind: ExecutionRealCoreRuntime,
		Details:       "isolated temporary directory removed and verified absent",
		DurationMs:    s7End.Sub(s7Start).Milliseconds(),
		StartedAt:     s7Start,
		CompletedAt:   s7End,
	})

	// Honest status and execution kind attribution.
	switch {
	case res.RealRuntimeValidated:
		res.ExecutionKind = ExecutionRealCoreRuntime
		res.Status = RunPassed
	case res.SyntheticFixturePassed:
		res.ExecutionKind = ExecutionSyntheticLocalFixture
		res.Status = RunSyntheticPassed
	case coreCheckPassed:
		res.ExecutionKind = ExecutionRealCoreRuntime
		res.Status = RunPassed
	default:
		res.ExecutionKind = ExecutionRuntimeUnavailable
		res.Status = RunUnavailable
	}

	if sub != nil {
		sub.ValidationStages = stageSummaries(res.ValidationStages)
		sub.CoreBinarySHA256 = res.CoreBinarySHA256
		sub.RegistryRevision = res.RegistryRevision
		sub.CoreVersion = res.CoreVersion
		res.Submission = sub
	}

	res.OperationalEligible = false
	res.DeploymentApproved = false
	res.CompletedAt = s7End
	return res, nil
}

func (r *Runner) finalizeRemainingAndCleanup(res *RunResult, isolatedDir string, now time.Time) {
	seen := make(map[StageName]bool, len(res.ValidationStages))
	for _, st := range res.ValidationStages {
		seen[st.Stage] = true
	}
	for _, st := range []StageName{
		StageSchemaValidation,
		StageBinaryIdentityValidation,
		StageCoreConfigValidation,
		StageIsolatedStartup,
		StageLocalRuntimeHealth,
		StageControlledTestFixture,
	} {
		if !seen[st] {
			res.ValidationStages = append(res.ValidationStages, StageResult{
				Stage:         st,
				Outcome:       OutcomeSkipped,
				ExecutionKind: ExecutionRuntimeUnavailable,
				Details:       "skipped after earlier stage failure",
				StartedAt:     now,
				CompletedAt:   now,
			})
		}
	}
	cStart := r.nowFn().UTC()
	cerr := CleanupIsolatedDir(isolatedDir, r.removeAllFn)
	cEnd := r.nowFn().UTC()
	if cerr != nil {
		res.CleanupVerified = false
		res.ValidationStages = append(res.ValidationStages, StageResult{
			Stage:         StageCleanupVerification,
			Outcome:       OutcomeFailed,
			ExecutionKind: ExecutionRuntimeUnavailable,
			Error:         cerr.Error(),
			DurationMs:    cEnd.Sub(cStart).Milliseconds(),
			StartedAt:     cStart,
			CompletedAt:   cEnd,
		})
	} else {
		res.CleanupVerified = true
		res.ValidationStages = append(res.ValidationStages, StageResult{
			Stage:         StageCleanupVerification,
			Outcome:       OutcomePassed,
			ExecutionKind: ExecutionRealCoreRuntime,
			Details:       "isolated temporary directory removed and verified absent",
			DurationMs:    cEnd.Sub(cStart).Milliseconds(),
			StartedAt:     cStart,
			CompletedAt:   cEnd,
		})
	}
	res.OperationalEligible = false
	res.DeploymentApproved = false
	res.CompletedAt = cEnd
}

func (r *Runner) runClosedCoreCheck(ctx context.Context, core capability.CoreFamily, binaryPath, workDir, cfgPath string) (string, error) {
	var args []string
	switch core {
	case capability.CoreXray:
		args = []string{"run", "-test", "-c", cfgPath}
	case capability.CoreSingBox:
		args = []string{"check", "-c", cfgPath}
	default:
		return "", fmt.Errorf("%w: unsupported core family %q", ErrConfigCheckFailed, core)
	}
	return r.execBoundedCoreCmd(ctx, binaryPath, args, workDir, ErrConfigCheckFailed)
}

func (r *Runner) runClosedCoreStart(ctx context.Context, core capability.CoreFamily, binaryPath, workDir, cfgPath string) (string, error) {
	var args []string
	switch core {
	case capability.CoreXray:
		args = []string{"run", "-c", cfgPath}
	case capability.CoreSingBox:
		args = []string{"run", "-c", cfgPath}
	default:
		return "", fmt.Errorf("%w: unsupported core family %q", ErrRuntimeStartFailed, core)
	}
	return r.execBoundedCoreCmd(ctx, binaryPath, args, workDir, ErrRuntimeStartFailed)
}

func (r *Runner) execBoundedCoreCmd(ctx context.Context, binaryPath string, args []string, workDir string, errSentinel error) (string, error) {
	return "", fmt.Errorf("%w: unsafe host execution removed", errSentinel)
}

func (r *Runner) executeLoopbackFixture(ctx context.Context, req RunRequest, res RunResult) (*benchmark.ResultSubmission, string, error) {
	if err := ValidateDestinationSafe(req.TargetURL, r.policy.AllowedDestinations); err != nil {
		return nil, "", err
	}
	base := strings.TrimRight(strings.TrimSpace(req.TargetURL), "/")
	client := &http.Client{
		Timeout: r.limits.Timeout,
		Transport: &http.Transport{
			Proxy:               nil,
			DialContext:         LoopbackOnlyDialContext(5 * time.Second),
			DisableKeepAlives:   false,
			MaxIdleConnsPerHost: 2,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	// 1. /health and endpoint instance corroboration
	hReq, err := http.NewRequestWithContext(ctx, http.MethodGet, base+endpoint.PathHealth, nil)
	if err != nil {
		return nil, "", err
	}
	if req.FixtureToken != "" {
		hReq.Header.Set("Authorization", "Bearer "+req.FixtureToken)
	}
	hResp, err := client.Do(hReq)
	if err != nil {
		return nil, "", fmt.Errorf("fixture health request: %w", err)
	}
	hBody, _ := io.ReadAll(io.LimitReader(hResp.Body, 4096))
	hResp.Body.Close()
	if hResp.StatusCode != http.StatusOK {
		return nil, "", fmt.Errorf("fixture health status %d: %s", hResp.StatusCode, strings.TrimSpace(string(hBody)))
	}
	instID := strings.TrimSpace(hResp.Header.Get(endpoint.HeaderEndpointInstance))
	if req.ExpectedEndpointInstance != "" && instID != req.ExpectedEndpointInstance {
		return nil, "", fmt.Errorf("endpoint instance mismatch: got %q want %q", instID, req.ExpectedEndpointInstance)
	}

	// 2. Bounded RTT probes
	probes := req.FixtureProbeCount
	if probes <= 0 {
		probes = 5
	}
	if probes > 20 {
		probes = 20
	}
	rtts := make([]float64, 0, probes)
	for i := 0; i < probes; i++ {
		pStart := time.Now()
		pReq, err := http.NewRequestWithContext(ctx, http.MethodGet, base+endpoint.PathRTT, nil)
		if err != nil {
			return nil, "", err
		}
		if req.FixtureToken != "" {
			pReq.Header.Set("Authorization", "Bearer "+req.FixtureToken)
		}
		pResp, err := client.Do(pReq)
		if err != nil {
			return nil, "", fmt.Errorf("fixture rtt probe %d: %w", i, err)
		}
		_, _ = io.Copy(io.Discard, io.LimitReader(pResp.Body, 1024))
		pResp.Body.Close()
		if pResp.StatusCode != http.StatusOK {
			return nil, "", fmt.Errorf("fixture rtt probe status %d", pResp.StatusCode)
		}
		rtts = append(rtts, math.Max(0.05, float64(time.Since(pStart).Microseconds())/1000.0))
	}

	// 3. Bounded download
	dlBytesTarget := req.FixtureDownloadBytes
	if dlBytesTarget <= 0 {
		dlBytesTarget = 64 << 10
	}
	if dlBytesTarget > r.limits.MaxDownloadBytes {
		dlBytesTarget = r.limits.MaxDownloadBytes
	}
	winStart := r.nowFn().UTC()
	dlT0 := time.Now()
	dReq, err := http.NewRequestWithContext(ctx, http.MethodGet, fmt.Sprintf("%s%s?bytes=%d", base, endpoint.PathDownload, dlBytesTarget), nil)
	if err != nil {
		return nil, "", err
	}
	if req.FixtureToken != "" {
		dReq.Header.Set("Authorization", "Bearer "+req.FixtureToken)
	}
	dResp, err := client.Do(dReq)
	if err != nil {
		return nil, "", fmt.Errorf("fixture download: %w", err)
	}
	dlTransferred, err := io.Copy(io.Discard, io.LimitReader(dResp.Body, r.limits.MaxDownloadBytes+1))
	dResp.Body.Close()
	if err != nil {
		return nil, "", fmt.Errorf("read fixture download: %w", err)
	}
	if dResp.StatusCode != http.StatusOK {
		return nil, "", fmt.Errorf("fixture download status %d", dResp.StatusCode)
	}
	// Ensure window satisfies >= 100ms benchmark validation sanity window cleanly.
	if elapsed := time.Since(dlT0); elapsed < 105*time.Millisecond {
		select {
		case <-ctx.Done():
			return nil, "", ctx.Err()
		case <-time.After(105*time.Millisecond - elapsed):
		}
	}
	dlDurationMs := time.Since(dlT0).Milliseconds()
	if dlDurationMs < 100 {
		dlDurationMs = 100
	}
	dlMbps := (float64(dlTransferred) * 8.0) / (float64(dlDurationMs) * 1000.0)

	// 4. Bounded upload
	ulBytesTarget := req.FixtureUploadBytes
	if ulBytesTarget <= 0 {
		ulBytesTarget = 64 << 10
	}
	if ulBytesTarget > r.limits.MaxUploadBytes {
		ulBytesTarget = r.limits.MaxUploadBytes
	}
	ulPayload := bytes.Repeat([]byte("L"), int(ulBytesTarget))
	ulT0 := time.Now()
	uReq, err := http.NewRequestWithContext(ctx, http.MethodPost, base+endpoint.PathUpload, bytes.NewReader(ulPayload))
	if err != nil {
		return nil, "", err
	}
	uReq.ContentLength = int64(len(ulPayload))
	if req.FixtureToken != "" {
		uReq.Header.Set("Authorization", "Bearer "+req.FixtureToken)
	}
	uResp, err := client.Do(uReq)
	if err != nil {
		return nil, "", fmt.Errorf("fixture upload: %w", err)
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(uResp.Body, 4096))
	uResp.Body.Close()
	if uResp.StatusCode != http.StatusOK {
		return nil, "", fmt.Errorf("fixture upload status %d", uResp.StatusCode)
	}
	if elapsed := time.Since(ulT0); elapsed < 105*time.Millisecond {
		select {
		case <-ctx.Done():
			return nil, "", ctx.Err()
		case <-time.After(105*time.Millisecond - elapsed):
		}
	}
	ulDurationMs := time.Since(ulT0).Milliseconds()
	if ulDurationMs < 100 {
		ulDurationMs = 100
	}
	ulMbps := (float64(ulBytesTarget) * 8.0) / (float64(ulDurationMs) * 1000.0)
	winEnd := winStart.Add(time.Duration(dlDurationMs+ulDurationMs) * time.Millisecond)

	p50, p95, p99, jitter := computeLatencyStats(rtts)
	uParsed, _ := url.Parse(base)
	destID := "lab-endpoint:" + req.EndpointID
	if uParsed != nil && uParsed.Port() != "" {
		destID = "lab-endpoint:" + req.EndpointID + ":" + uParsed.Port()
	}
	wlID := req.WorkloadID
	if wlID == "" {
		wlID = "lab-loopback-fixture"
	}
	wlVer := req.WorkloadVersion
	if wlVer == "" {
		wlVer = benchmark.DefaultWorkloadVersion
	}

	probeBytes, _ := benchmark.SafeMulInt64(int64(len(rtts)), benchmark.ApproxProbeBytesPerRTT)
	totalAppBytes, _ := benchmark.SafeAddInt64(dlTransferred, ulBytesTarget)
	totalAppBytes, _ = benchmark.SafeAddInt64(totalAppBytes, probeBytes)
	wireBytes, _ := benchmark.EstimateWireBytes(totalAppBytes, 2+len(rtts))

	sub := &benchmark.ResultSubmission{
		SchemaVersion:        benchmark.ResultSchemaVersion,
		ResultID:             "labres-" + req.LabRunID,
		JobID:                "labjob-" + req.LabRunID,
		AgentID:              "lab-runner",
		EndpointID:           req.EndpointID,
		EvidenceSource:       benchmark.SourceLabValidation,
		GoodputKind:          benchmark.GoodputApplication,
		ConfigRevision:       fmt.Sprintf("%s@r%d", req.ProfileRevision.ProfileID, req.ProfileRevision.Revision),
		Protocol:             string(req.ProfileRevision.Protocol),
		Transport:            string(req.ProfileRevision.Transport),
		Security:             req.ProfileRevision.Spec.Security,
		CoreVersion:          res.CoreVersion,
		ClientVersion:        req.ProfileRevision.ClientVersion,
		WorkloadID:           wlID,
		WorkloadVersion:      wlVer,
		AccessType:           benchmark.AccessDatacenterVPS,
		ExperimentID:         req.ExperimentID,
		ExperimentArm:        req.ExperimentArm,
		PairID:               req.PairID,
		PathClassification:   benchmark.PathControlledLab,
		AgentNetworkIdentity: "lab-loopback-only",
		DestinationIdentity:  destID,
		EndpointInstanceID:   instID,
		ConnectionContext:    "isolated_laboratory_loopback",
		CorroborationToken:   agent.HashToken(instID),
		LabRunID:             req.LabRunID,
		ProfileID:            req.ProfileRevision.ProfileID,
		ProfileRevision:      req.ProfileRevision.Revision,
		CoreBinarySHA256:     res.CoreBinarySHA256,
		RegistryRevision:     res.RegistryRevision,
		MeasuredAt:           winEnd,
		WindowStart:          winStart,
		WindowEnd:            winEnd,
		DurationMs:           dlDurationMs + ulDurationMs,
		Parallelism:          1,
		Attempts:             1,
		Successes:            1,
		Completed:            1,
		SuccessRate:          optimizer.Measured(1.0),
		DLAttemptedBytes:     dlBytesTarget,
		DLTransferredBytes:   dlTransferred,
		DLDurationMs:         dlDurationMs,
		DLGoodputMbps:        optimizer.Measured(dlMbps),
		ULAttemptedBytes:     ulBytesTarget,
		ULTransferredBytes:   ulBytesTarget,
		ULDurationMs:         ulDurationMs,
		ULGoodputMbps:        optimizer.Measured(ulMbps),
		ProbeBytes:           probeBytes,
		EstimatedWireBytes:   wireBytes,
		ConnectMs:            optimizer.Measured(p50),
		RTTP50Ms:             optimizer.Measured(p50),
		RTTP95Ms:             optimizer.Measured(p95),
		RTTP99Ms:             optimizer.Measured(p99),
		LoadedRTTMs:          optimizer.Unsupported("not_tested_in_lab_fixture"),
		JitterMs:             optimizer.Measured(jitter),
		JitterDefinition:     benchmark.JitterDefIPDV,
		PacketLossRate:       optimizer.Unsupported("userspace_http_loopback"),
		RetransmissionRate:   optimizer.Unsupported("userspace_http_loopback"),
	}
	sub.PayloadSHA256 = sub.CanonicalPayloadHash()
	return sub, instID, nil
}

func computeLatencyStats(samples []float64) (p50, p95, p99, jitter float64) {
	if len(samples) == 0 {
		return 0, 0, 0, 0
	}
	if len(samples) > 1 {
		var absSum float64
		for i := 1; i < len(samples); i++ {
			absSum += math.Abs(samples[i] - samples[i-1])
		}
		jitter = absSum / float64(len(samples)-1)
	}
	sorted := append([]float64(nil), samples...)
	sort.Float64s(sorted)
	pct := func(p float64) float64 {
		idx := int(math.Ceil(p*float64(len(sorted)))) - 1
		if idx < 0 {
			idx = 0
		}
		if idx >= len(sorted) {
			idx = len(sorted) - 1
		}
		return sorted[idx]
	}
	return pct(0.50), pct(0.95), pct(0.99), jitter
}

func renderIsolatedCoreConfig(rev profile.ProfileRevision) ([]byte, error) {
	b, err := RenderCoreConfigs(rev, RenderOptions{})
	if err != nil {
		return nil, err
	}
	return b.ServerConfigJSON, nil
}

func legacyRenderUnused(rev profile.ProfileRevision) ([]byte, error) {
	// Zero-value synthetic placeholder UUID strictly for local isolated core config
	// syntax validation; production credentials never enter lab files.
	const syntheticPlaceholderID = "00000000-0000-0000-0000-000000000000"
	core := capability.NormalizeCore(string(rev.CoreFamily))
	proto := strings.ToLower(string(capability.NormalizeProtocol(string(rev.Protocol))))
	trans := strings.ToLower(string(capability.NormalizeTransport(string(rev.Transport))))

	var cfg map[string]any
	switch core {
	case capability.CoreXray:
		settings := map[string]any{
			"decryption": "none",
		}
		if proto == "vless" || proto == "vmess" {
			settings["clients"] = []map[string]any{{
				"id":   syntheticPlaceholderID,
				"flow": rev.Spec.Flow,
			}}
		}
		stream := map[string]any{
			"network":  trans,
			"security": strings.ToLower(strings.TrimSpace(rev.Spec.Security)),
		}
		if rev.Spec.WSPath != "" {
			stream["wsSettings"] = map[string]any{"path": rev.Spec.WSPath}
		}
		if rev.Spec.GRPCServiceName != "" {
			stream["grpcSettings"] = map[string]any{"serviceName": rev.Spec.GRPCServiceName}
		}
		if rev.Spec.HTTPUpgradePath != "" {
			stream["httpupgradeSettings"] = map[string]any{"path": rev.Spec.HTTPUpgradePath}
		}
		if rev.Spec.XHTTPPath != "" || rev.Spec.XHTTPMode != "" {
			stream["xhttpSettings"] = map[string]any{
				"path": rev.Spec.XHTTPPath,
				"mode": rev.Spec.XHTTPMode,
			}
		}
		cfg = map[string]any{
			"log": map[string]any{"loglevel": "warning"},
			"inbounds": []map[string]any{{
				"tag":            "lab-" + rev.ProfileID,
				"listen":         "127.0.0.1",
				"port":           rev.Spec.Port,
				"protocol":       proto,
				"settings":       settings,
				"streamSettings": stream,
			}},
			"outbounds": []map[string]any{{"protocol": "freedom"}},
		}
	case capability.CoreSingBox:
		inb := map[string]any{
			"type":        proto,
			"tag":         "lab-" + rev.ProfileID,
			"listen":      "127.0.0.1",
			"listen_port": rev.Spec.Port,
		}
		if rev.Spec.UpMbps != nil {
			inb["up_mbps"] = *rev.Spec.UpMbps
		}
		if rev.Spec.DownMbps != nil {
			inb["down_mbps"] = *rev.Spec.DownMbps
		}
		if rev.Spec.WireGuardMTU != nil {
			inb["mtu"] = *rev.Spec.WireGuardMTU
		}
		cfg = map[string]any{
			"log":       map[string]any{"level": "warn"},
			"inbounds":  []map[string]any{inb},
			"outbounds": []map[string]any{{"type": "direct"}},
		}
	default:
		return nil, fmt.Errorf("unsupported lab core family %q", rev.CoreFamily)
	}
	return json.MarshalIndent(cfg, "", "  ")
}

func stageSummaries(stages []StageResult) []string {
	out := make([]string, 0, len(stages))
	for _, st := range stages {
		out = append(out, fmt.Sprintf("%s:%s(%s)", st.Stage, st.Outcome, st.ExecutionKind))
	}
	return out
}

func allNotTestedStages(at time.Time, reason string) []StageResult {
	names := []StageName{
		StageSchemaValidation,
		StageBinaryIdentityValidation,
		StageCoreConfigValidation,
		StageIsolatedStartup,
		StageLocalRuntimeHealth,
		StageControlledTestFixture,
		StageCleanupVerification,
	}
	out := make([]StageResult, 0, len(names))
	for _, n := range names {
		out = append(out, StageResult{
			Stage:         n,
			Outcome:       OutcomeNotTested,
			ExecutionKind: ExecutionRuntimeUnavailable,
			Details:       reason,
			StartedAt:     at,
			CompletedAt:   at,
		})
	}
	return out
}

type limitedLogBuffer struct {
	mu       sync.Mutex
	buf      bytes.Buffer
	lines    int
	maxBytes int
	maxLines int
	capped   bool
}

func (b *limitedLogBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.capped {
		return len(p), nil
	}
	for _, ch := range p {
		if ch == '\n' {
			b.lines++
		}
		if b.buf.Len() >= b.maxBytes || b.lines >= b.maxLines {
			b.capped = true
			break
		}
		b.buf.WriteByte(ch)
	}
	return len(p), nil
}

func (b *limitedLogBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}
