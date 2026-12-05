package lab

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"clivpn/internal/benchmark"
	"clivpn/internal/benchmark/agent"
	"clivpn/internal/capability"
	"clivpn/internal/optimizer"
	"clivpn/internal/profile"
)

func stageExecKind(synthetic bool, unavailable bool) ExecutionKind {
	if unavailable {
		return ExecutionRuntimeUnavailable
	}
	if synthetic {
		return ExecutionSyntheticLocalFixture
	}
	return ExecutionRealCoreRuntime
}

func makeStage(name StageName, outcome StageOutcome, kind ExecutionKind, details, errStr string, start, end time.Time) StageResult {
	return StageResult{
		Stage:         name,
		Outcome:       outcome,
		ExecutionKind: kind,
		Details:       details,
		Error:         errStr,
		DurationMs:    end.Sub(start).Milliseconds(),
		StartedAt:     start,
		CompletedAt:   end,
	}
}

func appendBlockedFrom(stages *[]StageResult, fromIdx int, outcome StageOutcome, detail string, now time.Time) {
	order := PipelineStageOrder()
	for i := fromIdx; i < len(order); i++ {
		if order[i] == StageCleanupAccounting {
			continue
		}
		*stages = append(*stages, makeStage(order[i], outcome, ExecutionRuntimeUnavailable, detail, "", now, now))
	}
}

func (r *Runner) runPipeline(ctx context.Context, req RunRequest) (RunResult, error) {
	nowFn := r.nowFn
	if req.Now.IsZero() {
		req.Now = nowFn().UTC()
	} else {
		req.Now = req.Now.UTC()
	}

	backend := r.backend
	if backend == nil {
		backend = NewUnavailableIsolationBackend("no container isolation backend configured")
	}

	res := RunResult{
		LabRunID:            strings.TrimSpace(req.LabRunID),
		ProfileID:           req.ProfileRevision.ProfileID,
		ProfileRevision:     req.ProfileRevision.Revision,
		ConfigDigest:        req.ProfileRevision.ConfigDigest,
		Status:              RunFailed,
		ExecutionKind:       ExecutionRuntimeUnavailable,
		IsolationBackend:    backend.Name(),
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
		res.FailureCategory = "policy_disabled"
		res.FailureReason = ErrLabDisabled.Error()
		res.CompletedAt = req.Now
		appendBlockedFrom(&res.ValidationStages, 0, OutcomeNotTested, "laboratory disabled by default", req.Now)
		res.ValidationStages = append(res.ValidationStages, makeStage(StageCleanupAccounting, OutcomeNotTested, ExecutionRuntimeUnavailable, "no directory created", "", req.Now, req.Now))
		return res, ErrLabDisabled
	}

	if res.LabRunID == "" {
		res.FailureCategory = "invalid_request"
		res.FailureReason = "missing lab_run_id"
		res.CompletedAt = req.Now
		return res, errors.New("missing lab_run_id")
	}

	// Non-blocking bounded concurrency admission.
	select {
	case r.sem <- struct{}{}:
		defer func() { <-r.sem }()
	default:
		res.FailureCategory = "resource_exhausted"
		res.FailureReason = ErrResourceExhausted.Error()
		res.CompletedAt = r.nowFn().UTC()
		appendBlockedFrom(&res.ValidationStages, 0, OutcomeNotTested, "concurrency quota exhausted", req.Now)
		res.ValidationStages = append(res.ValidationStages, makeStage(StageCleanupAccounting, OutcomeNotTested, ExecutionRuntimeUnavailable, "no directory created", "", req.Now, req.Now))
		return res, ErrResourceExhausted
	}

	runTimeout := r.limits.Timeout
	if req.Limits.Timeout > 0 && req.Limits.Timeout < runTimeout {
		runTimeout = req.Limits.Timeout
	}
	runCtx, cancel := context.WithTimeout(ctx, runTimeout)
	defer cancel()

	// Strict path hygiene checks before creating any directory.
	if req.ArtifactBaseDir != "" {
		if err := ValidatePathSafe(req.ArtifactBaseDir, req.ProductionRoots); err != nil {
			res.FailureCategory = "unsafe_path"
			res.FailureReason = err.Error()
			res.CompletedAt = r.nowFn().UTC()
			return res, err
		}
	}
	if req.CoreBinary.Path != "" {
		if _, err := ValidatePathSafeStrict("", req.CoreBinary.Path, req.ProductionRoots); err != nil {
			res.FailureCategory = "unsafe_path"
			res.FailureReason = err.Error()
			res.CompletedAt = r.nowFn().UTC()
			return res, err
		}
	}
	if req.RunFixtureTest || strings.TrimSpace(req.TargetURL) != "" {
		if err := ValidateDestinationSafe(req.TargetURL, r.policy.AllowedDestinations); err != nil {
			res.FailureCategory = "unauthorized_destination"
			res.FailureReason = err.Error()
			res.CompletedAt = r.nowFn().UTC()
			return res, err
		}
	}

	isolatedDir, err := PrepareIsolatedDir(r.policy, req.ArtifactBaseDir, req.LabRunID, req.ProductionRoots)
	if err != nil {
		res.FailureCategory = "sandbox_prepare"
		res.FailureReason = err.Error()
		res.CompletedAt = r.nowFn().UTC()
		return res, err
	}
	res.ArtifactDir = isolatedDir

	var activeHandle *RunningCore
	var dockerInvoked bool
	finishCleanup := func(failErr error) error {
		cStart := r.nowFn().UTC()
		var stopErr error
		if activeHandle != nil {
			stopErr = backend.Stop(context.Background(), *activeHandle)
			activeHandle = nil
		}
		dirErr := CleanupIsolatedDir(isolatedDir, r.removeAllFn)
		if dockerInvoked && !backend.IsSynthetic() && backend.Name() == "docker" {
			if orphErr := VerifyZeroOrphanContainers(context.Background(), "docker", req.LabRunID); orphErr != nil && stopErr == nil {
				stopErr = orphErr
			}
		}
		cEnd := r.nowFn().UTC()

		combinedCleanErr := errors.Join(stopErr, dirErr)
		if combinedCleanErr != nil {
			res.CleanupVerified = false
			res.ValidationStages = append(res.ValidationStages, makeStage(
				StageCleanupAccounting, OutcomeFailed, ExecutionRuntimeUnavailable,
				"", combinedCleanErr.Error(), cStart, cEnd,
			))
			res.Status = RunFailed
			if res.FailureReason == "" {
				res.FailureReason = combinedCleanErr.Error()
				res.FailureCategory = "cleanup_failed"
			}
			res.CompletedAt = cEnd
			res.RealRuntimeValidated = false
			res.OperationalEligible = false
			res.DeploymentApproved = false
			return combinedCleanErr
		}
		res.CleanupVerified = true
		res.ValidationStages = append(res.ValidationStages, makeStage(
			StageCleanupAccounting, OutcomePassed, stageExecKind(backend.IsSynthetic(), false),
			"container/process stopped and isolated temp dir verified absent", "", cStart, cEnd,
		))
		res.CompletedAt = cEnd
		res.OperationalEligible = false
		res.DeploymentApproved = false
		return failErr
	}

	// Stage 1: artifact_trust
	s1Start := r.nowFn().UTC()
	var (
		trustedArtifact bool
		binaryAvailable bool
		binaryCleanPath string
	)
	needsRuntime := req.RequireRealRuntime || req.RequireRealBinary || req.RunCoreStartCheck || strings.TrimSpace(req.CoreBinary.Path) != "" || req.RuntimeArtifact != nil

	if req.RuntimeArtifact != nil {
		art := *req.RuntimeArtifact
		artPath := firstStr(art.PinnedPath, art.BinaryPath)
		if _, pErr := ValidatePathSafeStrict("", artPath, req.ProductionRoots); pErr != nil {
			s1End := r.nowFn().UTC()
			res.FailureCategory = "unsafe_path"
			res.FailureReason = pErr.Error()
			res.ValidationStages = append(res.ValidationStages, makeStage(StageArtifactTrust, OutcomeFailed, ExecutionRuntimeUnavailable, "", pErr.Error(), s1Start, s1End))
			appendBlockedFrom(&res.ValidationStages, 1, OutcomeBlocked, "blocked by artifact_trust failure", s1End)
			return res, finishCleanup(pErr)
		}
		if art.Core != capability.NormalizeCore(string(req.ProfileRevision.CoreFamily)) {
			s1End := r.nowFn().UTC()
			msg := fmt.Sprintf("runtime_artifact core %q does not match profile core %q", art.Core, req.ProfileRevision.CoreFamily)
			res.FailureCategory = "artifact_core_mismatch"
			res.FailureReason = msg
			res.ValidationStages = append(res.ValidationStages, makeStage(StageArtifactTrust, OutcomeFailed, ExecutionRuntimeUnavailable, "", msg, s1Start, s1End))
			appendBlockedFrom(&res.ValidationStages, 1, OutcomeBlocked, "blocked by artifact_trust failure", s1End)
			return res, finishCleanup(fmt.Errorf("%w: %s", capability.ErrArtifactUntrusted, msg))
		}
		if r.registry != nil {
			for _, regArt := range r.registry.ListRuntimeArtifacts() {
				if (art.ArtifactID != "" && regArt.ArtifactID == art.ArtifactID) || (art.SHA256 != "" && strings.EqualFold(regArt.SHA256, art.SHA256)) {
					if regArt.Revoked {
						art.Revoked = true
					}
					if !regArt.ExpiresAt.IsZero() && (art.ExpiresAt.IsZero() || regArt.ExpiresAt.Before(art.ExpiresAt)) {
						art.ExpiresAt = regArt.ExpiresAt
					}
				}
			}
		}
		if !art.UsableInLabAt(req.Now) {
			s1End := r.nowFn().UTC()
			if art.Verified && !art.Revoked && art.IsExpired(req.Now) {
				msg := "runtime_artifact verification expired"
				res.FailureCategory = "artifact_expired"
				res.FailureReason = msg
				res.ValidationStages = append(res.ValidationStages, makeStage(StageArtifactTrust, OutcomeFailed, ExecutionRuntimeUnavailable, "", msg, s1Start, s1End))
				appendBlockedFrom(&res.ValidationStages, 1, OutcomeBlocked, "blocked by artifact_trust failure", s1End)
				return res, finishCleanup(fmt.Errorf("%w: %s", capability.ErrArtifactExpired, msg))
			}
			msg := "runtime_artifact not trusted or revoked"
			res.FailureCategory = "artifact_untrusted"
			res.FailureReason = msg
			res.ValidationStages = append(res.ValidationStages, makeStage(StageArtifactTrust, OutcomeFailed, ExecutionRuntimeUnavailable, "", msg, s1Start, s1End))
			appendBlockedFrom(&res.ValidationStages, 1, OutcomeBlocked, "blocked by artifact_trust failure", s1End)
			return res, finishCleanup(fmt.Errorf("%w: %s", capability.ErrArtifactUntrusted, msg))
		}
		actualSHA, hashErr := capability.ComputeFileSHA256(artPath)
		if hashErr != nil || subtle.ConstantTimeCompare([]byte(actualSHA), []byte(strings.ToLower(art.SHA256))) != 1 {
			s1End := r.nowFn().UTC()
			msg := fmt.Sprintf("runtime_artifact rehash mismatch err=%v", hashErr)
			res.FailureCategory = "artifact_digest_mismatch"
			res.FailureReason = msg
			res.ValidationStages = append(res.ValidationStages, makeStage(StageArtifactTrust, OutcomeFailed, ExecutionRuntimeUnavailable, "", msg, s1Start, s1End))
			appendBlockedFrom(&res.ValidationStages, 1, OutcomeBlocked, "blocked by artifact_trust failure", s1End)
			return res, finishCleanup(fmt.Errorf("%w: %s", capability.ErrBinaryDigestMismatch, msg))
		}
		binaryAvailable = true
		binaryCleanPath = artPath
		trustedArtifact = true
		res.CoreBinarySHA256 = actualSHA
		if art.Version != "" {
			res.CoreVersion = art.Version
		}
		s1End := r.nowFn().UTC()
		res.ValidationStages = append(res.ValidationStages, makeStage(StageArtifactTrust, OutcomePassed, ExecutionRealCoreRuntime,
			fmt.Sprintf("verified artifact %s sha256=%s", art.ArtifactID, actualSHA), "", s1Start, s1End))
	} else if strings.TrimSpace(req.CoreBinary.Path) != "" {
		spec := req.CoreBinary
		if spec.CoreFamily == "" {
			spec.CoreFamily = req.ProfileRevision.CoreFamily
		}
		if !backend.IsSynthetic() {
			// Real runtime requires strict ELF64 + SHA256 artifact trust verification!
			art, aerr := capability.VerifyRuntimeArtifact(spec.Path, capability.ArtifactVerifyOptions{
				Core:           spec.CoreFamily,
				Version:        firstStr(req.ProfileRevision.CoreVersion, "1.8.0"),
				Platform:       "linux",
				Arch:           "amd64",
				ExpectedSHA256: spec.ExpectedSHA256,
				SourceType:     capability.ArtifactSourceOperatorPinned,
				Now:            req.Now,
			})
			s1End := r.nowFn().UTC()
			if aerr != nil {
				res.FailureCategory = "artifact_untrusted"
				res.FailureReason = aerr.Error()
				res.ValidationStages = append(res.ValidationStages, makeStage(StageArtifactTrust, OutcomeFailed, ExecutionRuntimeUnavailable, "", aerr.Error(), s1Start, s1End))
				appendBlockedFrom(&res.ValidationStages, 1, OutcomeBlocked, "blocked by artifact_trust failure", s1End)
				if errors.Is(aerr, os.ErrNotExist) && !req.RequireRealBinary && !req.RequireRealRuntime {
					res.Status = RunUnavailable
				}
				return res, finishCleanup(aerr)
			}
			binaryAvailable = true
			binaryCleanPath = art.BinaryPath
			trustedArtifact = true
			res.CoreBinarySHA256 = art.SHA256
			res.ValidationStages = append(res.ValidationStages, makeStage(StageArtifactTrust, OutcomePassed, ExecutionRealCoreRuntime,
				fmt.Sprintf("ELF64+SHA256 verified sha256=%s machine=%s", art.SHA256, art.ELFMachine), "", s1Start, s1End))
		} else {
			// SyntheticTestBackend supports M3 mock script discovery checks ONLY without granting RealRuntimeValidated.
			inv, derr := capability.DiscoverBinary(runCtx, spec, runTimeout/2, req.Now)
			s1End := r.nowFn().UTC()
			if derr != nil || !inv.Available || !inv.DigestVerified {
				if derr == nil && !inv.Available && inv.UnavailableReason == "binary_not_found" && !req.RequireRealBinary && !req.RequireRealRuntime {
					res.ValidationStages = append(res.ValidationStages, makeStage(StageArtifactTrust, OutcomeUnavailable, ExecutionRuntimeUnavailable, "configured binary path missing", "", s1Start, s1End))
				} else {
					errMsg := inv.UnavailableReason
					if derr != nil {
						errMsg = derr.Error()
					}
					res.FailureCategory = "binary_identity_failed"
					res.FailureReason = errMsg
					if runCtx.Err() != nil {
						res.Status = RunCanceled
					}
					res.ValidationStages = append(res.ValidationStages, makeStage(StageArtifactTrust, OutcomeFailed, ExecutionRuntimeUnavailable, "", errMsg, s1Start, s1End))
					appendBlockedFrom(&res.ValidationStages, 1, OutcomeBlocked, "blocked by artifact_trust failure", s1End)
					return res, finishCleanup(fmt.Errorf("binary identity validation failed: %s", errMsg))
				}
			} else {
				binaryAvailable = true
				binaryCleanPath = inv.BinaryPath
				res.CoreBinarySHA256 = inv.BinarySHA256
				if inv.Version != "" {
					res.CoreVersion = inv.Version
				}
				res.ValidationStages = append(res.ValidationStages, makeStage(StageArtifactTrust, OutcomeSyntheticFixturePassed, ExecutionSyntheticLocalFixture,
					fmt.Sprintf("synthetic test script sha256=%s version=%s (not real ELF runtime)", inv.BinarySHA256, inv.Version), "", s1Start, s1End))
			}
		}
	} else {
		s1End := r.nowFn().UTC()
		if req.RequireRealBinary || req.RequireRealRuntime {
			msg := "required core binary/runtime artifact not configured"
			res.FailureCategory = "artifact_missing"
			res.FailureReason = msg
			res.ValidationStages = append(res.ValidationStages, makeStage(StageArtifactTrust, OutcomeFailed, ExecutionRuntimeUnavailable, "", msg, s1Start, s1End))
			appendBlockedFrom(&res.ValidationStages, 1, OutcomeBlocked, "blocked by missing core binary", s1End)
			return res, finishCleanup(errors.New(msg))
		}
		res.ValidationStages = append(res.ValidationStages, makeStage(StageArtifactTrust, OutcomeUnavailable, ExecutionRuntimeUnavailable, "no core binary configured", "", s1Start, s1End))
	}

	// Stage 2: isolation_check
	s2Start := r.nowFn().UTC()
	caps, capErr := backend.CheckAvailability(runCtx)
	s2End := r.nowFn().UTC()
	isolationOK := capErr == nil && caps.Available
	if !isolationOK {
		reason := ErrIsolationUnavailable.Error()
		if capErr != nil {
			reason = capErr.Error()
		} else if caps.Reason != "" {
			reason = caps.Reason
		}
		res.ValidationStages = append(res.ValidationStages, makeStage(StageIsolationCheck, OutcomeUnavailable, ExecutionRuntimeUnavailable, reason, reason, s2Start, s2End))
		if needsRuntime {
			res.Status = RunIsolationUnavailable
			res.FailureCategory = "isolation_unavailable"
			res.FailureReason = reason
			appendBlockedFrom(&res.ValidationStages, 2, OutcomeBlocked, "blocked because isolation backend is unavailable (unsandboxed host execution refused)", s2End)
			return res, finishCleanup(fmt.Errorf("%w: %s", ErrIsolationUnavailable, reason))
		}
	} else {
		detail := fmt.Sprintf("backend=%s synthetic=%v netns=%v ro=%v cap_drop=%v", caps.Backend, backend.IsSynthetic(), caps.NetworkIsolation, caps.ReadOnlyRootFS, caps.CapDropAll)
		outcome := OutcomePassed
		if backend.IsSynthetic() {
			outcome = OutcomeSyntheticFixturePassed
		}
		res.ValidationStages = append(res.ValidationStages, makeStage(StageIsolationCheck, outcome, stageExecKind(backend.IsSynthetic(), false), detail, "", s2Start, s2End))
	}

	// Stage 3: profile_schema
	s3Start := r.nowFn().UTC()
	valRep := profile.ValidateRevision(req.ProfileRevision, r.registry, req.Now)
	cfgMTU := 0
	if req.ProfileRevision.Spec.WireGuardMTU != nil {
		cfgMTU = *req.ProfileRevision.Spec.WireGuardMTU
	}
	baseMTU := capability.AssessMTUCompatibility(res.CoreFamily, req.ProfileRevision.Protocol, req.ProfileRevision.Transport, cfgMTU, false, nil)
	res.MTUAssessment = &baseMTU
	s3End := r.nowFn().UTC()
	if !valRep.Valid || !valRep.DigestVerified {
		reason := strings.Join(valRep.ReasonCodes, ",")
		if reason == "" {
			reason = "profile schema validation failed"
		}
		res.FailureCategory = "profile_schema_failed"
		res.FailureReason = "schema_validation_failed:" + reason
		res.ValidationStages = append(res.ValidationStages, makeStage(StageProfileSchema, OutcomeFailed, ExecutionRuntimeUnavailable, "", reason, s3Start, s3End))
		appendBlockedFrom(&res.ValidationStages, 3, OutcomeBlocked, "blocked by profile_schema failure", s3End)
		return res, finishCleanup(fmt.Errorf("profile schema validation failed: %s", reason))
	}
	res.ValidationStages = append(res.ValidationStages, makeStage(StageProfileSchema, OutcomePassed, ExecutionRealCoreRuntime,
		"schema, capability registry state, credential ref hygiene, and config_digest verified", "", s3Start, s3End))

	// Stage 4: config_render
	s4Start := r.nowFn().UTC()
	bundle, err := RenderCoreConfigs(req.ProfileRevision, RenderOptions{
		ServerPort:       DefaultContainerServerPort,
		SocksPort:        DefaultContainerSocksPort,
		CertDirInRuntime: DefaultContainerCertDir,
		Now:              req.Now,
	})
	if err != nil {
		s4End := r.nowFn().UTC()
		res.FailureCategory = "config_render_failed"
		res.FailureReason = err.Error()
		res.ValidationStages = append(res.ValidationStages, makeStage(StageConfigRender, OutcomeFailed, ExecutionRuntimeUnavailable, "", err.Error(), s4Start, s4End))
		appendBlockedFrom(&res.ValidationStages, 4, OutcomeBlocked, "blocked by config_render failure", s4End)
		return res, finishCleanup(err)
	}
	if int64(len(bundle.ServerConfigJSON)) > r.limits.MaxArtifactBytes {
		s4End := r.nowFn().UTC()
		err := errors.New("generated server config exceeds artifact byte bound")
		res.FailureCategory = "config_render_size_limit"
		res.FailureReason = err.Error()
		res.ValidationStages = append(res.ValidationStages, makeStage(StageConfigRender, OutcomeFailed, ExecutionRuntimeUnavailable, "", err.Error(), s4Start, s4End))
		appendBlockedFrom(&res.ValidationStages, 4, OutcomeBlocked, "blocked by config_render failure", s4End)
		return res, finishCleanup(err)
	}
	if _, _, merr := bundle.Materialize(isolatedDir); merr != nil {
		s4End := r.nowFn().UTC()
		res.FailureCategory = "config_materialize_failed"
		res.FailureReason = merr.Error()
		res.ValidationStages = append(res.ValidationStages, makeStage(StageConfigRender, OutcomeFailed, ExecutionRuntimeUnavailable, "", merr.Error(), s4Start, s4End))
		appendBlockedFrom(&res.ValidationStages, 4, OutcomeBlocked, "blocked by config_render failure", s4End)
		return res, finishCleanup(merr)
	}
	res.RendererVersion = bundle.RendererVersion
	res.ServerConfigSHA256 = bundle.ServerConfigSHA256
	res.ClientConfigSHA256 = bundle.ClientConfigSHA256
	res.MappedFields = bundle.MappedFields
	s4End := r.nowFn().UTC()
	res.ValidationStages = append(res.ValidationStages, makeStage(StageConfigRender, OutcomePassed, ExecutionRealCoreRuntime,
		fmt.Sprintf("renderer=%s server_sha=%s", bundle.RendererVersion, bundle.ServerConfigSHA256[:12]), "", s4Start, s4End))

	cspec := ContainerSpec{
		RunID:            res.LabRunID,
		CoreFamily:       res.CoreFamily,
		CoreBinaryPath:   binaryCleanPath,
		ConfigDirHost:    isolatedDir,
		ServerConfigName: "server.json",
		ClientConfigName: "client.json",
		ServerPort:       bundle.ServerPort,
		SocksPort:        bundle.SocksPort,
		DownloadBytes:    req.FixtureDownloadBytes,
		UploadBytes:      req.FixtureUploadBytes,
		ProbeCount:       req.FixtureProbeCount,
	}

	// Stage 5: core_syntax_check
	s5Start := r.nowFn().UTC()
	syntaxPassed := false
	if !binaryAvailable || !isolationOK {
		s5End := r.nowFn().UTC()
		res.ValidationStages = append(res.ValidationStages, makeStage(StageCoreSyntaxCheck, OutcomeUnavailable, ExecutionRuntimeUnavailable,
			"core binary or isolation backend unavailable", "", s5Start, s5End))
	} else {
		dockerInvoked = true
		chkOut, cerr := backend.RunConfigCheck(runCtx, cspec)
		s5End := r.nowFn().UTC()
		if cerr != nil {
			res.FailureCategory = "core_syntax_check_failed"
			res.FailureReason = cerr.Error()
			if runCtx.Err() != nil {
				res.Status = RunCanceled
			}
			res.ValidationStages = append(res.ValidationStages, makeStage(StageCoreSyntaxCheck, OutcomeFailed, stageExecKind(backend.IsSynthetic(), false), chkOut, cerr.Error(), s5Start, s5End))
			appendBlockedFrom(&res.ValidationStages, 5, OutcomeBlocked, "blocked by core_syntax_check failure", s5End)
			return res, finishCleanup(cerr)
		}
		syntaxPassed = true
		res.ValidationStages = append(res.ValidationStages, makeStage(StageCoreSyntaxCheck, OutcomePassed, stageExecKind(backend.IsSynthetic(), false), chkOut, "", s5Start, s5End))
	}

	// Stages 6-11: process_startup, listener_readiness, functional_tunnel, download_goodput, upload_goodput, latency_jitter
	var probeRes *ProbeResult
	var sub *benchmark.ResultSubmission
	startOK := false
	readinessOK := false
	tunnelOK := false

	s6Start := r.nowFn().UTC()
	if !binaryAvailable || !isolationOK || !syntaxPassed {
		s6End := r.nowFn().UTC()
		appendBlockedFrom(&res.ValidationStages, 5, OutcomeUnavailable, "runtime prerequisites unavailable", s6End)
	} else if !req.RunCoreStartCheck && !req.RequireRealRuntime {
		s6End := r.nowFn().UTC()
		appendBlockedFrom(&res.ValidationStages, 5, OutcomeNotTested, "core startup not requested", s6End)
	} else {
		if bundle.RequiresPrivilegedTun {
			s6End := r.nowFn().UTC()
			err := errors.New("wireguard TUN requires CAP_NET_ADMIN not allowed inside rootless cap-drop=ALL proxy container")
			res.FailureCategory = "tun_privilege_disallowed"
			res.FailureReason = err.Error()
			res.ValidationStages = append(res.ValidationStages, makeStage(StageProcessStartup, OutcomeFailed, ExecutionRuntimeUnavailable, "", err.Error(), s6Start, s6End))
			appendBlockedFrom(&res.ValidationStages, 6, OutcomeBlocked, "blocked by tun_privilege_disallowed", s6End)
			return res, finishCleanup(err)
		}

		handle, serr := backend.StartCore(runCtx, cspec)
		s6End := r.nowFn().UTC()
		if serr != nil {
			res.FailureCategory = "process_startup_failed"
			if errors.Is(serr, ErrPrematureProcessExit) {
				res.FailureCategory = "premature_process_exit"
			}
			res.FailureReason = serr.Error()
			if runCtx.Err() != nil {
				res.Status = RunCanceled
			}
			res.ValidationStages = append(res.ValidationStages, makeStage(StageProcessStartup, OutcomeFailed, stageExecKind(backend.IsSynthetic(), false), "", serr.Error(), s6Start, s6End))
			appendBlockedFrom(&res.ValidationStages, 6, OutcomeBlocked, "blocked by process_startup failure", s6End)
			return res, finishCleanup(serr)
		}
		activeHandle = &handle
		startOK = true
		res.ValidationStages = append(res.ValidationStages, makeStage(StageProcessStartup, OutcomePassed, stageExecKind(backend.IsSynthetic(), false),
			fmt.Sprintf("container=%s started cleanly", firstStr(handle.ContainerID, handle.Backend)), "", s6Start, s6End))

		// Collect bounded runtime stats snapshot before/during probe cleanly.
		if snap, snapErr := backend.CollectStats(runCtx, handle); snapErr == nil {
			res.ResourceSnapshot = &snap
		}

		if backend.IsSynthetic() {
			s7End := r.nowFn().UTC()
			if handle.supervisor != nil {
				if err := handle.supervisor.EnsureAliveFor(50 * time.Millisecond); err != nil {
					res.FailureCategory = "premature_exit_before_readiness"
					res.FailureReason = err.Error()
					res.ValidationStages = append(res.ValidationStages, makeStage(StageListenerReadiness, OutcomeFailed, ExecutionSyntheticLocalFixture, "", err.Error(), s6End, s7End))
					appendBlockedFrom(&res.ValidationStages, 7, OutcomeBlocked, "blocked by premature exit", s7End)
					return res, finishCleanup(err)
				}
			}
			res.ValidationStages = append(res.ValidationStages, makeStage(StageListenerReadiness, OutcomeNotTested, ExecutionSyntheticLocalFixture, "synthetic backend has no containerized listener probe", "", s6End, s7End))
			appendBlockedFrom(&res.ValidationStages, 7, OutcomeNotTested, "synthetic test backend cannot verify containerized end-to-end tunnel", s7End)
		} else {
			// Real container runtime: execute `clivpn lab-probe` inside `--network=container:<coreCID>`.
			s7Start := r.nowFn().UTC()
			pr, perr := backend.RunProbe(runCtx, handle, cspec)
			s7End := r.nowFn().UTC()
			probeRes = &pr
			res.ProbeMetrics = probeRes
			if snap2, snapErr := backend.CollectStats(context.Background(), handle); snapErr == nil {
				res.ResourceSnapshot = &snap2
			}
			if perr != nil || !pr.Ready {
				errMsg := perr.Error()
				if perr == nil {
					errMsg = "server listener readiness check failed"
				}
				res.FailureCategory = "listener_readiness_failed"
				if errors.Is(perr, ErrPrematureProcessExit) {
					res.FailureCategory = "premature_process_exit"
				}
				res.FailureReason = errMsg
				res.ValidationStages = append(res.ValidationStages, makeStage(StageListenerReadiness, OutcomeFailed, ExecutionRealCoreRuntime, pr.CoreClientLogs, errMsg, s7Start, s7End))
				appendBlockedFrom(&res.ValidationStages, 7, OutcomeBlocked, "blocked by listener_readiness failure", s7End)
				return res, finishCleanup(fmt.Errorf("listener_readiness: %s", errMsg))
			}
			readinessOK = true
			res.ValidationStages = append(res.ValidationStages, makeStage(StageListenerReadiness, OutcomePassed, ExecutionRealCoreRuntime,
				fmt.Sprintf("127.0.0.1:%d TCP dial=%.2fms", bundle.ServerPort, pr.ServerDialMs), "", s7Start, s7End))

			if !pr.ClientReady || !pr.TunnelVerified {
				errMsg := firstStr(pr.Error, "end-to-end tunnel verification failed")
				res.FailureCategory = "functional_tunnel_failed"
				res.FailureReason = errMsg
				res.ValidationStages = append(res.ValidationStages, makeStage(StageFunctionalTunnel, OutcomeFailed, ExecutionRealCoreRuntime, pr.CoreClientLogs, errMsg, s7Start, s7End))
				appendBlockedFrom(&res.ValidationStages, 8, OutcomeBlocked, "blocked by functional_tunnel failure", s7End)
				return res, finishCleanup(errors.New(errMsg))
			}
			tunnelOK = true
			res.ValidationStages = append(res.ValidationStages, makeStage(StageFunctionalTunnel, OutcomePassed, ExecutionRealCoreRuntime,
				fmt.Sprintf("verified SOCKS5->core->endpoint_instance=%s", pr.EndpointInstanceID), "", s7Start, s7End))

			if pr.DownloadTransferredBytes <= 0 || pr.DownloadTransferredBytes != pr.DownloadAttemptedBytes {
				errMsg := "tunneled download goodput incomplete"
				res.FailureCategory = "download_goodput_failed"
				res.FailureReason = errMsg
				res.ValidationStages = append(res.ValidationStages, makeStage(StageDownloadGoodput, OutcomeFailed, ExecutionRealCoreRuntime, "", errMsg, s7Start, s7End))
				appendBlockedFrom(&res.ValidationStages, 9, OutcomeBlocked, "blocked by download_goodput failure", s7End)
				return res, finishCleanup(errors.New(errMsg))
			}
			res.ValidationStages = append(res.ValidationStages, makeStage(StageDownloadGoodput, OutcomePassed, ExecutionRealCoreRuntime,
				fmt.Sprintf("%dB in %dms (%.2f Mbps)", pr.DownloadTransferredBytes, pr.DownloadDurationMs, pr.DownloadGoodputMbps), "", s7Start, s7End))

			if pr.UploadTransferredBytes <= 0 || pr.UploadTransferredBytes != pr.UploadAttemptedBytes {
				errMsg := "tunneled upload goodput incomplete"
				res.FailureCategory = "upload_goodput_failed"
				res.FailureReason = errMsg
				res.ValidationStages = append(res.ValidationStages, makeStage(StageUploadGoodput, OutcomeFailed, ExecutionRealCoreRuntime, "", errMsg, s7Start, s7End))
				appendBlockedFrom(&res.ValidationStages, 10, OutcomeBlocked, "blocked by upload_goodput failure", s7End)
				return res, finishCleanup(errors.New(errMsg))
			}
			res.ValidationStages = append(res.ValidationStages, makeStage(StageUploadGoodput, OutcomePassed, ExecutionRealCoreRuntime,
				fmt.Sprintf("%dB in %dms (%.2f Mbps)", pr.UploadTransferredBytes, pr.UploadDurationMs, pr.UploadGoodputMbps), "", s7Start, s7End))

			loadedNote := "unmeasured"
			if pr.LoadedRTTMeasured {
				loadedNote = fmt.Sprintf("%.2fms", pr.LoadedRTTMs)
			}
			res.MeasurementClass = pr.MeasurementClass
			res.ValidationStages = append(res.ValidationStages, makeStage(StageLatencyJitter, OutcomePassed, ExecutionRealCoreRuntime,
				fmt.Sprintf("p50=%.2fms p95=%.2fms loaded=%s ipdv_jitter=%.2fms class=%s", pr.RTTP50Ms, pr.RTTP95Ms, loadedNote, pr.JitterMs, pr.MeasurementClass), "", s7Start, s7End))

			// Update MTU compatibility verdict using real observed probe frame capability.
			obsMTU := capability.AssessMTUCompatibility(res.CoreFamily, req.ProfileRevision.Protocol, req.ProfileRevision.Transport, cfgMTU, false, &capability.MTUProbeObservation{
				CoreFamily:        res.CoreFamily,
				Protocol:          req.ProfileRevision.Protocol,
				Transport:         req.ProfileRevision.Transport,
				ConfiguredMTU:     cfgMTU,
				ProbePayloadBytes: 1200,
				LoopSucceeded:     true,
				LabRunID:          res.LabRunID,
			})
			res.MTUAssessment = &obsMTU
			sub = buildLabSubmissionFromProbe(req, res, pr)
		}
	}

	// Optional loopback httptest fixture (synthetic non-container fixture, never sets RealRuntimeValidated=true!)
	if req.RunFixtureTest && sub == nil {
		builtSub, instID, ferr := r.executeLoopbackFixture(runCtx, req, res)
		if ferr != nil {
			res.FailureCategory = "controlled_test_fixture_failed"
			res.FailureReason = "controlled_test_fixture_failed:" + ferr.Error()
			if runCtx.Err() != nil {
				res.Status = RunCanceled
			}
			return res, finishCleanup(ferr)
		}
		sub = builtSub
		res.SyntheticFixturePassed = true
		res.Details = "corroborated local loopback fixture endpoint_instance=" + instID
	}

	if err := finishCleanup(nil); err != nil {
		return res, err
	}

	// Authoritative honesty invariant:
	// RealRuntimeValidated is true ONLY when a non-synthetic isolation backend ran
	// an ELF+SHA256 trusted artifact through full startup, readiness, tunnel
	// goodput/latency probe, AND clean container/dir teardown.
	realValidated := !backend.IsSynthetic() && trustedArtifact && isolationOK && syntaxPassed && startOK && readinessOK && tunnelOK && res.CleanupVerified
	res.RealRuntimeValidated = realValidated

	switch {
	case realValidated:
		res.ExecutionKind = ExecutionRealCoreRuntime
		res.Status = RunPassed
	case res.SyntheticFixturePassed:
		res.ExecutionKind = ExecutionSyntheticLocalFixture
		res.Status = RunSyntheticPassed
	case syntaxPassed && startOK && !backend.IsSynthetic():
		res.ExecutionKind = ExecutionRealCoreRuntime
		res.Status = RunPassed
	case syntaxPassed && backend.IsSynthetic():
		res.ExecutionKind = ExecutionSyntheticLocalFixture
		res.Status = RunSyntheticPassed
	case syntaxPassed:
		res.ExecutionKind = ExecutionRealCoreRuntime
		res.Status = RunPassed
		if res.Details == "" {
			res.Details = "syntax check passed only; process startup and tunnel traversal not verified"
		}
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
	return res, nil
}

func buildLabSubmissionFromProbe(req RunRequest, res RunResult, pr ProbeResult) *benchmark.ResultSubmission {
	now := res.CompletedAt
	if now.IsZero() {
		now = time.Now().UTC()
	}
	winStart := res.StartedAt
	if winStart.IsZero() {
		winStart = now.Add(-time.Second)
	}
	wlID := firstStr(req.WorkloadID, "lab-real-runtime-tunnel")
	wlVer := firstStr(req.WorkloadVersion, benchmark.DefaultWorkloadVersion)
	totApp := pr.DownloadTransferredBytes + pr.UploadTransferredBytes
	wireBytes, _ := benchmark.EstimateWireBytes(totApp, pr.Attempts)

	sub := &benchmark.ResultSubmission{
		SchemaVersion:        benchmark.ResultSchemaVersion,
		ResultID:             "labres-" + req.LabRunID,
		JobID:                "labjob-" + req.LabRunID,
		AgentID:              "lab-docker-probe",
		EndpointID:           firstStr(req.EndpointID, "ep-lab-loopback"),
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
		TrustLevel:           benchmark.TrustLevelLaboratory,
		MeasurementClass:     pr.MeasurementClass,
		AgentNetworkIdentity: "lab-container-netns-none",
		DestinationIdentity:  "lab-endpoint:loopback",
		EndpointInstanceID:   pr.EndpointInstanceID,
		ConnectionContext:    "container_network_none_loopback_tunnel",
		CorroborationToken:   agent.HashToken(pr.EndpointInstanceID),
		LabRunID:             req.LabRunID,
		ProfileID:            req.ProfileRevision.ProfileID,
		ProfileRevision:      req.ProfileRevision.Revision,
		CoreBinarySHA256:     res.CoreBinarySHA256,
		RegistryRevision:     res.RegistryRevision,
		MeasuredAt:           now,
		WindowStart:          winStart,
		WindowEnd:            now,
		DurationMs:           pr.DownloadDurationMs + pr.UploadDurationMs,
		Parallelism:          1,
		Attempts:             pr.Attempts,
		Successes:            pr.Successes,
		Failures:             pr.Failures,
		Completed:            pr.Successes,
		SuccessRate:          optimizer.Measured(float64(pr.Successes) / float64(maxInt(1, pr.Attempts))),
		DLAttemptedBytes:     pr.DownloadAttemptedBytes,
		DLTransferredBytes:   pr.DownloadTransferredBytes,
		DLDurationMs:         pr.DownloadDurationMs,
		DLGoodputMbps:        optimizer.Measured(pr.DownloadGoodputMbps),
		ULAttemptedBytes:     pr.UploadAttemptedBytes,
		ULTransferredBytes:   pr.UploadTransferredBytes,
		ULDurationMs:         pr.UploadDurationMs,
		ULGoodputMbps:        optimizer.Measured(pr.UploadGoodputMbps),
		EstimatedWireBytes:   wireBytes,
		ConnectMs:            optimizer.Measured(pr.ConnectMs),
		RTTP50Ms:             optimizer.Measured(pr.RTTP50Ms),
		RTTP95Ms:             optimizer.Measured(pr.RTTP95Ms),
		RTTP99Ms:             optimizer.Measured(pr.RTTP99Ms),
		LoadedRTTMs:          loadedMetric(pr),
		JitterMs:             optimizer.Measured(pr.JitterMs),
		JitterDefinition:     benchmark.JitterDefIPDV,
		PacketLossRate:       optimizer.Unsupported("userspace_socks_tunnel_probe"),
		RetransmissionRate:   optimizer.Unsupported("userspace_socks_tunnel_probe"),
	}
	sub.PayloadSHA256 = sub.CanonicalPayloadHash()
	return sub
}

func loadedMetric(pr ProbeResult) optimizer.Metric {
	if pr.LoadedRTTMeasured {
		return optimizer.Measured(pr.LoadedRTTMs)
	}
	return optimizer.Missing("no_loaded_rtt_samples_collected")
}

func firstStr(a, b string) string {
	if strings.TrimSpace(a) != "" {
		return strings.TrimSpace(a)
	}
	return strings.TrimSpace(b)
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}
