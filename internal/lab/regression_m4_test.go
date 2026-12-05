package lab

import (
	"context"
	"debug/elf"
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"clivpn/internal/benchmark"
	"clivpn/internal/capability"
	"clivpn/internal/optimizer"
)

func buildMinimalLabELF64(machine elf.Machine) []byte {
	buf := make([]byte, 64)
	copy(buf[0:4], []byte{0x7f, 'E', 'L', 'F'})
	buf[4] = byte(elf.ELFCLASS64)
	buf[5] = byte(elf.ELFDATA2LSB)
	buf[6] = byte(elf.EV_CURRENT)
	binary.LittleEndian.PutUint16(buf[16:18], uint16(elf.ET_DYN))
	binary.LittleEndian.PutUint16(buf[18:20], uint16(machine))
	binary.LittleEndian.PutUint32(buf[20:24], 1)
	binary.LittleEndian.PutUint16(buf[52:54], 64)
	return buf
}

func TestRegressionM4_DigestPinningArtifactExpiryAndSmokeSeparation(t *testing.T) {
	now := time.Date(2026, 12, 4, 18, 0, 0, 0, time.UTC)

	// 1. Unpinned image tags MUST be rejected.
	for _, unpinned := range []string{"", "alpine:3.21", "alpine:latest", "alpine:3.21@sha256:short"} {
		if _, err := ValidatePinnedImageRef(unpinned); !errors.Is(err, ErrImageNotDigestPinned) {
			t.Fatalf("expected ErrImageNotDigestPinned for %q, got %v", unpinned, err)
		}
	}
	if _, err := ValidatePinnedImageRef(DefaultDockerImage); err != nil {
		t.Fatalf("DefaultDockerImage must be valid pinned digest: %v", err)
	}
	unpinnedBackend := NewDockerIsolationBackend(DockerConfig{Image: "alpine:3.21"})
	if caps, err := unpinnedBackend.CheckAvailability(context.Background()); err == nil || caps.Available || caps.DigestPinned {
		t.Fatalf("unpinned docker image must fail closed: caps=%+v err=%v", caps, err)
	}

	// 2. Stage 1 rejects expired RuntimeArtifact and core-family mismatch.
	workRoot := t.TempDir()
	binDir := t.TempDir()
	elfBytes := buildMinimalLabELF64(elf.EM_X86_64)
	elfPath := filepath.Join(binDir, "xray-elf")
	if err := os.WriteFile(elfPath, elfBytes, 0o755); err != nil {
		t.Fatal(err)
	}
	art, err := capability.VerifyRuntimeArtifact(elfPath, capability.ArtifactVerifyOptions{
		Core: capability.CoreXray, Version: "26.11.9", Platform: "linux", Arch: "amd64",
		ExpectedSHA256: func() string { s, _ := capability.ComputeFileSHA256(elfPath); return s }(),
		TTL:            time.Hour, Now: now.Add(-2 * time.Hour),
	})
	if err != nil {
		t.Fatalf("VerifyRuntimeArtifact: %v", err)
	}
	pol := DefaultSandboxPolicy()
	pol.Enabled = true
	pol.AllowedWorkRoot = workRoot
	runner, err := NewRunner(pol, DefaultLimits(), capability.DefaultRegistry(now))
	if err != nil {
		t.Fatal(err)
	}
	expRes, expErr := runner.Run(context.Background(), RunRequest{
		LabRunID:        "run-expired-art",
		ProfileRevision: validLabRevision(t, now),
		RuntimeArtifact: &art,
		ArtifactBaseDir: workRoot,
		Now:             now,
	})
	if !errors.Is(expErr, capability.ErrArtifactExpired) || expRes.FailureCategory != "artifact_expired" {
		t.Fatalf("expected ErrArtifactExpired / artifact_expired, got err=%v cat=%q", expErr, expRes.FailureCategory)
	}

	// 3. buildLabSubmissionFromProbe never fabricates LoadedRTTMs when LoadedRTTMeasured=false.
	pr := ProbeResult{
		Ready:                    true,
		ClientReady:              true,
		TunnelVerified:           true,
		EndpointInstanceID:       "inst-1",
		DownloadAttemptedBytes:   64 << 10,
		DownloadTransferredBytes: 64 << 10,
		DownloadDurationMs:       1,
		UploadAttemptedBytes:     32 << 10,
		UploadTransferredBytes:   32 << 10,
		UploadDurationMs:         1,
		RTTP50Ms:                 0.5,
		RTTP95Ms:                 0.8,
		LoadedRTTMeasured:        false,
		MeasurementClass:         benchmark.ClassFunctionalSmoke,
		SmokeTestOnly:            true,
		Attempts:                 8,
		Successes:                8,
	}
	sub := buildLabSubmissionFromProbe(RunRequest{
		LabRunID:        "run-smoke",
		ProfileRevision: validLabRevision(t, now),
	}, RunResult{CompletedAt: now, StartedAt: now.Add(-time.Second)}, pr)
	if sub.LoadedRTTMs.State != optimizer.MetricMissing {
		t.Fatalf("unmeasured loaded RTT must be MetricMissing, got %+v", sub.LoadedRTTMs)
	}
	if sub.MeasurementClass != benchmark.ClassFunctionalSmoke || sub.TrustLevel != benchmark.TrustLevelLaboratory {
		t.Fatalf("unexpected submission class/trust: class=%q trust=%q", sub.MeasurementClass, sub.TrustLevel)
	}
}
