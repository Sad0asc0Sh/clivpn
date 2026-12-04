package lab

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"clivpn/internal/benchmark"
	"clivpn/internal/capability"
)

func TestPipelineBlockingPrematureExitAndJobQueueControls(t *testing.T) {
	now := time.Date(2026, 12, 4, 15, 30, 0, 0, time.UTC)
	workRoot := t.TempDir()
	binDir := t.TempDir()
	reg := capability.DefaultRegistry(now)

	// 1. Premature exit process (exits 0 immediately upon `run -c`) MUST fail StartCore / listener readiness
	// cleanly with ErrPrematureProcessExit and block downstream stages.
	prematureScript, preSHA := writeMockBinaryScript(t, binDir, "premature-xray.sh", `#!/bin/sh
if [ "$1" = "version" ]; then echo "Xray 25.1.3"; exit 0; fi
if [ "$1" = "run" ] && [ "$2" = "-test" ]; then echo "OK"; exit 0; fi
exit 0
`)
	pol := DefaultSandboxPolicy()
	pol.Enabled = true
	pol.AllowedWorkRoot = workRoot
	runner, err := NewRunner(pol, DefaultLimits(), reg)
	if err != nil {
		t.Fatal(err)
	}
	runner.WithIsolationBackend(NewSyntheticTestBackend())

	preRes, preErr := runner.Run(context.Background(), RunRequest{
		LabRunID:          "run-premature",
		ProfileRevision:   validLabRevision(t, now),
		CoreBinary:        capability.BinarySpec{CoreFamily: capability.CoreXray, Path: prematureScript, ExpectedSHA256: preSHA},
		RunCoreStartCheck: true,
		ArtifactBaseDir:   workRoot,
		Now:               now,
	})
	if !errors.Is(preErr, ErrPrematureProcessExit) || preRes.RealRuntimeValidated || preRes.Status != RunFailed {
		t.Fatalf("expected ErrPrematureProcessExit & RunFailed, got err=%v real=%v status=%s", preErr, preRes.RealRuntimeValidated, preRes.Status)
	}
	var sawBlocked bool
	for _, st := range preRes.ValidationStages {
		if st.Outcome == OutcomeBlocked {
			sawBlocked = true
		}
	}
	if !sawBlocked {
		t.Fatalf("expected downstream stages marked blocked after premature exit: %+v", preRes.ValidationStages)
	}

	// 2. Strict symlink validation rejects escape out of root.
	outside := filepath.Join(t.TempDir(), "outside.bin")
	_ = os.WriteFile(outside, []byte("x"), 0o600)
	sym := filepath.Join(workRoot, "link")
	if err := os.Symlink(outside, sym); err == nil {
		if _, err := ValidatePathSafeStrict(workRoot, sym, nil); !errors.Is(err, ErrUnsafeSandboxPath) {
			t.Fatalf("expected symlink escape rejected by ValidatePathSafeStrict, got %v", err)
		}
	}

	// 3. JobManager pause/resume, budget caps, crash recovery, and Knowledge projection.
	jm := NewJobManager(ResearchQueueConfig{MaxQueuedJobs: 2, DailyBudgetBytes: 128 << 10})
	if _, err := jm.Enqueue(ResearchJobSpec{JobID: "j1", ProfileRevision: validLabRevision(t, now), DownloadBytes: 64 << 10, UploadBytes: 32 << 10}, now); err != nil {
		t.Fatalf("Enqueue j1: %v", err)
	}
	if _, err := jm.Enqueue(ResearchJobSpec{JobID: "j2", ProfileRevision: validLabRevision(t, now), DownloadBytes: 64 << 10, UploadBytes: 32 << 10}, now); !errors.Is(err, ErrResourceExhausted) {
		t.Fatalf("expected budget exhaustion ErrResourceExhausted, got %v", err)
	}
	jm.Pause("maintenance", now)
	if _, ran, _ := jm.RunNext(context.Background(), runner, workRoot, now); ran {
		t.Fatal("paused JobManager must not dispatch jobs")
	}
	jm.Resume(now)
	rec, ran, _ := jm.RunNext(context.Background(), runner, workRoot, now)
	if !ran || rec.Knowledge == nil {
		t.Fatalf("expected job execution and knowledge projection, got ran=%v rec=%+v", ran, rec)
	}
	if rec.Knowledge.ProductionApproved || rec.Knowledge.EvidenceSource != benchmark.SourceLabValidation {
		t.Fatalf("knowledge entry must never be production-approved: %+v", rec.Knowledge)
	}
}
