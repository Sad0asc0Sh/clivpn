package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"strings"
	"time"

	"clivpn/internal/capability"
	"clivpn/internal/config"
	"clivpn/internal/lab"
	"clivpn/internal/profile"
	"clivpn/internal/storage"
)

// runLabProbeCLI runs inside an air-gapped `--network=container:<coreCID>`
// container namespace (`lo` only) to exercise a real proxy core tunnel end-to-end.
func runLabProbeCLI(out io.Writer, args []string) error {
	fs := flag.NewFlagSet("lab-probe", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	coreFlag := fs.String("core", "xray", "core family (xray|sing-box)")
	coreBin := fs.String("core-bin", "/usr/local/bin/core", "core binary path")
	serverAddr := fs.String("server-addr", "127.0.0.1:18443", "loopback server inbound addr")
	socksAddr := fs.String("socks-addr", "127.0.0.1:18080", "loopback client socks5 addr")
	clientCfg := fs.String("client-config", "/lab/client.json", "client core config path")
	epID := fs.String("endpoint-id", "ep-lab-loopback", "ephemeral endpoint id")
	dlBytes := fs.Int64("download-bytes", 64<<10, "download bytes")
	ulBytes := fs.Int64("upload-bytes", 32<<10, "upload bytes")
	probes := fs.Int("probes", 6, "rtt probe count")
	readyTimeout := fs.Duration("ready-timeout", 5*time.Second, "TCP readiness timeout")
	if shown, err := parseFlagsOrHelp(fs, args, out, "usage: clivpn lab-probe [--core xray|sing-box] [--core-bin PATH] [--client-config PATH]\n"); err != nil || shown {
		return err
	}

	ctx, cancel := context.WithTimeout(context.Background(), *readyTimeout+20*time.Second)
	defer cancel()

	res, err := lab.RunInternalProbe(ctx, lab.ProbeConfig{
		CoreFamily:       capability.NormalizeCore(*coreFlag),
		CoreBinaryPath:   strings.TrimSpace(*coreBin),
		ServerAddr:       strings.TrimSpace(*serverAddr),
		SocksAddr:        strings.TrimSpace(*socksAddr),
		ClientConfigPath: strings.TrimSpace(*clientCfg),
		EndpointID:       strings.TrimSpace(*epID),
		DownloadBytes:    *dlBytes,
		UploadBytes:      *ulBytes,
		ProbeCount:       *probes,
		ReadyTimeout:     *readyTimeout,
	})
	enc := json.NewEncoder(out)
	_ = enc.Encode(res)
	return err
}

func runAIOLabM4(out io.Writer, sub string, rest []string) error {
	fs := flag.NewFlagSet("aio lab "+sub, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	cfgFlag := fs.String("config", "", "config path")
	asJSON := fs.Bool("json", false, "json output")
	verifyFlag := fs.Bool("verify", false, "verify and register runtime binary")
	coreFlag := fs.String("core", "xray", "core family")
	verFlag := fs.String("version", "", "core version")
	binFlag := fs.String("bin", "", "binary path")
	shaFlag := fs.String("sha256", "", "expected 64-char sha256")
	pinDirFlag := fs.String("pin-dir", "", "optional immutable pin directory")
	runIDFlag := fs.String("run-id", "", "lab run id")
	profFlag := fs.String("profile", "", "lab profile id")
	revFlag := fs.Int("rev", 1, "lab profile revision")
	dlFlag := fs.Int64("dl-bytes", 64<<10, "download bytes")
	ulFlag := fs.Int64("ul-bytes", 32<<10, "upload bytes")
	limitFlag := fs.Int("limit", 20, "limit")
	realOnlyFlag := fs.Bool("real-only", false, "filter real runtime verified entries only")

	labM4Usage := fmt.Sprintf("usage: clivpn lab %s [flags]\n", sub)
	if sub == "research" {
		labM4Usage = "usage: clivpn lab research <list|enqueue|knowledge|help> [--profile ID] [--rev N] [--dl-bytes B] [--ul-bytes B] [--json]\n"
	}
	if shown, err := parseFlagsOrHelp(fs, reorderFlagsAndPositional(rest, map[string]bool{
		"config": true, "core": true, "version": true, "bin": true, "sha256": true,
		"pin-dir": true, "run-id": true, "profile": true, "rev": true,
		"dl-bytes": true, "ul-bytes": true, "limit": true,
	}), out, labM4Usage); err != nil || shown {
		return err
	}
	if sub == "research" && fs.NArg() > 0 && isHelpArg(fs.Arg(0)) {
		_, _ = io.WriteString(out, labM4Usage)
		return nil
	}

	cfg, st, err := loadAIOConfigAndStore(*cfgFlag)
	if err != nil {
		return err
	}
	defer st.Close()
	now := time.Now().UTC()

	switch sub {
	case "runtimes":
		if *verifyFlag {
			if strings.TrimSpace(*binFlag) == "" || strings.TrimSpace(*shaFlag) == "" {
				return fmt.Errorf("--bin and --sha256 are required with --verify")
			}
			art, err := capability.VerifyRuntimeArtifact(*binFlag, capability.ArtifactVerifyOptions{
				Core:           capability.NormalizeCore(*coreFlag),
				Version:        *verFlag,
				Platform:       "linux",
				Arch:           "amd64",
				ExpectedSHA256: *shaFlag,
				SourceType:     capability.ArtifactSourceOperatorPinned,
				VerifiedBy:     "cli",
				Now:            now,
			})
			if err != nil {
				return err
			}
			if strings.TrimSpace(*pinDirFlag) != "" {
				pinned, _, _, perr := capability.PinArtifactCopy(art.BinaryPath, *pinDirFlag, art.SHA256)
				if perr != nil {
					return perr
				}
				art.PinnedPath = pinned
			}
			if err := st.UpsertLabRuntimeArtifact(storage.LabRuntimeArtifactRecord{
				ArtifactID:     art.ArtifactID,
				CoreFamily:     string(art.Core),
				Version:        art.Version,
				Platform:       art.Platform,
				Arch:           art.Arch,
				ELFMachine:     art.ELFMachine,
				SourceType:     art.SourceType,
				SourceURL:      art.SourceURL,
				ReleaseTag:     art.ReleaseTag,
				BinaryPath:     art.BinaryPath,
				PinnedPath:     art.PinnedPath,
				SHA256:         art.SHA256,
				ExpectedSHA256: art.ExpectedSHA256,
				FileSizeBytes:  art.FileSizeBytes,
				Verified:       art.Verified,
				VerifiedAt:     art.VerifiedAt,
				ExpiresAt:      art.ExpiresAt,
				VerifiedBy:     art.VerifiedBy,
			}); err != nil {
				return err
			}
			if *asJSON {
				return writeJSONOut(out, art)
			}
			fmt.Fprintf(out, "verified artifact %s core=%s@%s sha256=%s machine=%s\n",
				art.ArtifactID, art.Core, art.Version, art.SHA256[:12], art.ELFMachine)
			return nil
		}

		catalog := capability.ApprovedUpstreamCatalog()
		arts, _ := st.ListLabRuntimeArtifacts(true)
		if arts == nil {
			arts = []storage.LabRuntimeArtifactRecord{}
		}
		if *asJSON {
			return writeJSONOut(out, map[string]any{
				"approved_upstream_catalog": catalog,
				"registered_artifacts":      arts,
			})
		}
		fmt.Fprintln(out, "Approved Upstream Releases:")
		for _, c := range catalog {
			fmt.Fprintf(out, "  %s %s (%s/%s) archive_sha256=%s\n", c.Core, c.Version, c.Platform, c.Arch, c.ArchiveSHA256)
		}
		fmt.Fprintf(out, "Registered Runtime Artifacts (%d):\n", len(arts))
		if len(arts) == 0 {
			_, _ = io.WriteString(out, formatEmptyListMessage("  Registered artifacts", "use 'clivpn lab runtimes --verify --bin PATH --sha256 HEX'"))
			return nil
		}
		for _, a := range arts {
			fmt.Fprintf(out, "  %s core=%s@%s verified=%v revoked=%v sha256=%s\n", a.ArtifactID, a.CoreFamily, a.Version, a.Verified, a.Revoked, a.SHA256)
		}
		return nil

	case "doctor":
		backend := labBackendFromConfig(cfg)
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		caps, capErr := backend.CheckAvailability(ctx)
		arts, _ := st.ListLabRuntimeArtifacts(false)
		payload := map[string]any{
			"lab_enabled":             cfg.Lab.Enabled,
			"mode":                    cfg.Lab.Mode,
			"allow_production_access": false,
			"auto_apply":              cfg.Optimizer.AutoApply,
			"configured_backend":      cfg.Lab.Backend,
			"probe_binary_configured": strings.TrimSpace(cfg.Lab.ProbeBinaryPath) != "",
			"isolation_capabilities":  caps,
			"isolation_error":         errStr(capErr),
			"verified_artifacts":      len(arts),
		}
		if *asJSON {
			return writeJSONOut(out, payload)
		}
		fmt.Fprintf(out, "Lab Doctor: enabled=%v mode=%s backend=%s available=%v netns=%v ro=%v cap_drop=%v verified_artifacts=%d\n",
			cfg.Lab.Enabled, cfg.Lab.Mode, caps.Backend, caps.Available, caps.NetworkIsolation, caps.ReadOnlyRootFS, caps.CapDropAll, len(arts))
		if capErr != nil {
			fmt.Fprintf(out, "  isolation_unavailable_reason: %v\n", capErr)
		}
		return nil

	case "inspect":
		rid := strings.TrimSpace(*runIDFlag)
		if rid == "" && fs.NArg() > 0 {
			rid = strings.TrimSpace(fs.Arg(0))
		}
		if rid == "" {
			return fmt.Errorf("--run-id or positional run_id is required")
		}
		runRec, err := st.GetLabRun(rid)
		if err != nil {
			return err
		}
		probeRec, pErr := st.GetLabProbeMetrics(rid)
		resUsage, _ := st.ListLabResourceUsage(rid)
		payload := map[string]any{
			"run":                 runRec,
			"probe_metrics":       probeRec,
			"probe_metrics_found": pErr == nil,
			"resource_usage":      resUsage,
			"deployment_approved": false,
		}
		if *asJSON {
			return writeJSONOut(out, payload)
		}
		fmt.Fprintf(out, "Run %s (%s@r%d) status=%s kind=%s real_runtime=%v cleanup=%v deployable=false\n",
			runRec.LabRunID, runRec.ProfileID, runRec.ProfileRevision, runRec.Status, runRec.ExecutionKind, runRec.RealRuntimeValidated, runRec.CleanupVerified)
		if pErr == nil {
			fmt.Fprintf(out, "  probe tunnel_verified=%v dl=%.2fMbps ul=%.2fMbps rtt_p50=%.2fms rtt_p95=%.2fms jitter=%.2fms\n",
				probeRec.TunnelVerified, probeRec.DLGoodputMbps, probeRec.ULGoodputMbps, probeRec.RTTP50Ms, probeRec.RTTP95Ms, probeRec.JitterMs)
		}
		return nil

	case "pause":
		if err := st.SetSetting("lab_research_paused", "1"); err != nil {
			return err
		}
		if *asJSON {
			return writeJSONOut(out, map[string]any{"lab_research_paused": true})
		}
		fmt.Fprintln(out, "lab research dispatch paused")
		return nil

	case "resume":
		if err := st.SetSetting("lab_research_paused", "0"); err != nil {
			return err
		}
		if *asJSON {
			return writeJSONOut(out, map[string]any{"lab_research_paused": false})
		}
		fmt.Fprintln(out, "lab research dispatch resumed")
		return nil

	case "recover":
		n, err := st.RecoverInterruptedLabJobs(now)
		if err != nil {
			return err
		}
		if *asJSON {
			return writeJSONOut(out, map[string]any{"recovered_interrupted_jobs": n})
		}
		fmt.Fprintf(out, "recovered %d interrupted lab research job(s)\n", n)
		return nil

	case "research":
		action := "list"
		if fs.NArg() > 0 {
			action = fs.Arg(0)
		}
		switch action {
		case "enqueue":
			if strings.TrimSpace(*profFlag) == "" {
				return fmt.Errorf("--profile is required for research enqueue")
			}
			revRec, err := st.GetLabProfileRevision(*profFlag, *revFlag)
			if err != nil {
				return err
			}
			reqBytes := *dlFlag + *ulFlag
			if reqBytes < 0 {
				return fmt.Errorf("download/upload bytes must be non-negative")
			}
			if cfg.Lab.MaxQueuedJobs > 0 {
				pending, perr := st.CountPendingLabResearchJobs()
				if perr != nil {
					return perr
				}
				if pending >= cfg.Lab.MaxQueuedJobs {
					return fmt.Errorf("lab research queue full (%d/%d pending jobs)", pending, cfg.Lab.MaxQueuedJobs)
				}
			}
			if cfg.Lab.DailyBudgetMB > 0 {
				usedBytes, berr := st.SumLabResearchBytesToday(now)
				if berr != nil {
					return berr
				}
				limitBytes := int64(cfg.Lab.DailyBudgetMB) << 20
				if usedBytes+reqBytes > limitBytes {
					return fmt.Errorf("lab daily byte budget exceeded (%d + %d > %d bytes)", usedBytes, reqBytes, limitBytes)
				}
			}
			jobID := fmt.Sprintf("rjob-%d", now.UnixNano())
			dedupe := fmt.Sprintf("%s:r%d:%s", revRec.ProfileID, revRec.Revision, now.Format("2006010215"))
			rec, dedup, err := st.EnqueueLabResearchJobIdempotent(storage.LabResearchJobRecord{
				JobID:           jobID,
				DedupeKey:       dedupe,
				ProfileID:       revRec.ProfileID,
				ProfileRevision: revRec.Revision,
				CoreFamily:      revRec.CoreFamily,
				Status:          "queued",
				EstimatedBytes:  reqBytes,
				RequestedBy:     "cli",
				CreatedAt:       now,
				UpdatedAt:       now,
			})
			if err != nil {
				return err
			}
			if *asJSON {
				return writeJSONOut(out, map[string]any{"job": rec, "deduplicated": dedup})
			}
			fmt.Fprintf(out, "enqueued lab research job %s profile=%s@r%d deduplicated=%v\n", rec.JobID, rec.ProfileID, rec.ProfileRevision, dedup)
			return nil

		case "knowledge":
			kn, err := st.ListLabKnowledge(*profFlag, *realOnlyFlag, *limitFlag)
			if err != nil {
				return err
			}
			if kn == nil {
				kn = []storage.LabKnowledgeRecord{}
			}
			if *asJSON {
				return writeJSONOut(out, map[string]any{
					"production_approved": false,
					"knowledge":           kn,
				})
			}
			fmt.Fprintf(out, "Lab Knowledge Records (%d, production_approved=false):\n", len(kn))
			if len(kn) == 0 {
				_, _ = io.WriteString(out, formatEmptyListMessage("  Knowledge records", "run an isolated lab test to record knowledge"))
				return nil
			}
			for _, k := range kn {
				fmt.Fprintf(out, "  %s (%s@r%d) real=%v verdict=%s backend=%s dl=%.2fMbps ul=%.2fMbps p50=%.2fms\n",
					k.KnowledgeID, k.ProfileID, k.ProfileRevision, k.RealRuntimeValidated, k.Verdict, k.IsolationBackend, k.DLGoodputMbps, k.ULGoodputMbps, k.RTTP50Ms)
			}
			return nil

		case "list":
			jobs, err := st.ListLabResearchJobs("", *limitFlag)
			if err != nil {
				return err
			}
			if jobs == nil {
				jobs = []storage.LabResearchJobRecord{}
			}
			pausedVal, _ := st.Setting("lab_research_paused")
			if *asJSON {
				return writeJSONOut(out, map[string]any{
					"paused": strings.TrimSpace(pausedVal) == "1",
					"jobs":   jobs,
				})
			}
			fmt.Fprintf(out, "Lab Research Jobs (%d, paused=%v):\n", len(jobs), strings.TrimSpace(pausedVal) == "1")
			if len(jobs) == 0 {
				_, _ = io.WriteString(out, formatEmptyListMessage("  Research jobs", "use 'clivpn lab research enqueue --profile ID'"))
				return nil
			}
			for _, j := range jobs {
				fmt.Fprintf(out, "  %s profile=%s@r%d status=%s run=%s bytes=%d/%d\n",
					j.JobID, j.ProfileID, j.ProfileRevision, j.Status, j.LabRunID, j.ActualBytes, j.EstimatedBytes)
			}
			return nil

		case "help", "--help", "-h":
			_, _ = io.WriteString(out, labM4Usage)
			return nil

		default:
			return fmt.Errorf("unknown lab research subcommand %q (want list|enqueue|knowledge|help)", action)
		}

	default:
		return fmt.Errorf("unknown lab subcommand %q (want status|run|history|runtimes|doctor|inspect|pause|resume|recover|research)", sub)
	}
}

func labBackendFromConfig(cfg *config.Config) lab.IsolationBackend {
	if cfg == nil {
		return lab.NewUnavailableIsolationBackend("nil config")
	}
	switch strings.ToLower(strings.TrimSpace(cfg.Lab.Backend)) {
	case "unavailable":
		return lab.NewUnavailableIsolationBackend("lab.backend configured unavailable")
	case "docker", "auto", "":
		return lab.NewDockerIsolationBackend(lab.DockerConfig{
			Image:           cfg.Lab.ContainerImage,
			ProbeBinaryPath: cfg.Lab.ProbeBinaryPath,
			CPULimit:        cfg.Lab.CPULimit,
			MemoryLimitMB:   cfg.Lab.MemoryLimitMB,
			PIDsLimit:       cfg.Lab.PIDsLimit,
		})
	default:
		return lab.NewUnavailableIsolationBackend("unsupported lab.backend " + cfg.Lab.Backend)
	}
}

func errStr(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

func persistLabM4Details(st *storage.Store, runRes lab.RunResult, now time.Time) {
	if st == nil {
		return
	}
	stages12 := make([]storage.LabStageResultRecord, 0, len(runRes.ValidationStages))
	for i, s := range runRes.ValidationStages {
		stages12 = append(stages12, storage.LabStageResultRecord{
			LabRunID:      runRes.LabRunID,
			StageOrder:    i + 1,
			Stage:         string(s.Stage),
			Outcome:       string(s.Outcome),
			ExecutionKind: string(s.ExecutionKind),
			Details:       s.Details,
			Error:         s.Error,
			DurationMs:    s.DurationMs,
			StartedAt:     s.StartedAt,
			CompletedAt:   s.CompletedAt,
		})
	}
	_ = st.SaveLabStages12(runRes.LabRunID, stages12)

	if runRes.ProbeMetrics != nil {
		pm := runRes.ProbeMetrics
		_ = st.SaveLabProbeMetrics(storage.LabProbeMetricsRecord{
			LabRunID:           runRes.LabRunID,
			Ready:              pm.Ready,
			ClientReady:        pm.ClientReady,
			TunnelVerified:     pm.TunnelVerified,
			EndpointInstanceID: pm.EndpointInstanceID,
			ServerDialMs:       pm.ServerDialMs,
			DLAttemptedBytes:   pm.DownloadAttemptedBytes,
			DLTransferredBytes: pm.DownloadTransferredBytes,
			DLDurationMs:       pm.DownloadDurationMs,
			DLGoodputMbps:      pm.DownloadGoodputMbps,
			ULAttemptedBytes:   pm.UploadAttemptedBytes,
			ULTransferredBytes: pm.UploadTransferredBytes,
			ULDurationMs:       pm.UploadDurationMs,
			ULGoodputMbps:      pm.UploadGoodputMbps,
			ConnectMs:          pm.ConnectMs,
			RTTP50Ms:           pm.RTTP50Ms,
			RTTP95Ms:           pm.RTTP95Ms,
			RTTP99Ms:           pm.RTTP99Ms,
			LoadedRTTMs:        pm.LoadedRTTMs,
			JitterMs:           pm.JitterMs,
			Attempts:           pm.Attempts,
			Successes:          pm.Successes,
			Failures:           pm.Failures,
			RecordedAt:         now,
		})
	}
	if runRes.ResourceSnapshot != nil {
		rs := runRes.ResourceSnapshot
		_ = st.SaveLabResourceUsage(storage.LabResourceUsageRecord{
			UsageID:     fmt.Sprintf("res-%s-%d", runRes.LabRunID, now.UnixNano()),
			LabRunID:    runRes.LabRunID,
			Backend:     rs.Backend,
			ContainerID: rs.ContainerID,
			CPUPercent:  rs.CPUPercent,
			MemoryUsage: rs.MemoryUsage,
			PIDsCurrent: rs.PIDsCurrent,
			NetworkMode: rs.NetworkMode,
			CapturedAt:  rs.CapturedAt,
		})
	}
	if runRes.MTUAssessment != nil {
		ma := runRes.MTUAssessment
		rawMTU, _ := json.Marshal(ma)
		_ = st.SaveLabMTUAssessment(storage.LabMTUAssessmentRecord{
			AssessmentID:       fmt.Sprintf("mtu-%s", runRes.LabRunID),
			LabRunID:           runRes.LabRunID,
			CoreFamily:         string(ma.CoreFamily),
			Protocol:           string(ma.Protocol),
			Transport:          string(ma.Transport),
			ConfiguredMTU:      ma.ConfiguredMTU,
			RecommendedCeiling: ma.RecommendedCeiling,
			Verdict:            string(ma.Verdict),
			ProbeVerified:      ma.ProbeVerified,
			PayloadJSON:        string(rawMTU),
			AssessedAt:         now,
		})
	}
	kn := lab.ProjectKnowledge(runRes, now)
	_ = st.SaveLabKnowledge(storage.LabKnowledgeRecord{
		KnowledgeID:          kn.KnowledgeID,
		LabRunID:             kn.LabRunID,
		ProfileID:            kn.ProfileID,
		ProfileRevision:      kn.ProfileRevision,
		CoreFamily:           string(kn.CoreFamily),
		CoreVersion:          kn.CoreVersion,
		CoreBinarySHA256:     kn.CoreBinarySHA256,
		ConfigSHA256:         kn.ConfigSHA256,
		IsolationBackend:     kn.IsolationBackend,
		RealRuntimeValidated: kn.RealRuntimeValidated,
		Verdict:              string(kn.Verdict),
		MTUVerdict:           string(kn.MTUVerdict),
		DLGoodputMbps:        kn.DownloadGoodputMbps,
		ULGoodputMbps:        kn.UploadGoodputMbps,
		RTTP50Ms:             kn.RTTP50Ms,
		RTTP95Ms:             kn.RTTP95Ms,
		JitterMs:             kn.JitterMs,
		FailureCategory:      kn.FailureCategory,
		FailureReason:        kn.FailureReason,
		ObservedAt:           kn.ObservedAt,
	})
	_ = profile.ProfileSchemaVersion
}
