package capability

import (
	"context"
	"debug/elf"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

func TestRegressionM4_ArtifactAndCapabilityExpirationFailClosed(t *testing.T) {
	now := time.Date(2026, 12, 4, 18, 0, 0, 0, time.UTC)
	dir := t.TempDir()

	// Build minimal ELF64 binary.
	elfBytes := buildMinimalELF64(elf.EM_X86_64)
	elfPath := filepath.Join(dir, "xray")
	if err := os.WriteFile(elfPath, elfBytes, 0o755); err != nil {
		t.Fatal(err)
	}
	sum, err := ComputeFileSHA256(elfPath)
	if err != nil {
		t.Fatal(err)
	}

	// 1. VerifyRuntimeArtifact always assigns bounded ExpiresAt; expired artifacts fail closed.
	art, err := VerifyRuntimeArtifact(elfPath, ArtifactVerifyOptions{
		Core: CoreXray, Version: "26.11.9", Platform: "linux", Arch: "amd64",
		ExpectedSHA256: sum, SourceType: ArtifactSourceApprovedUpstream,
		TTL: 2 * time.Hour, Now: now,
	})
	if err != nil {
		t.Fatalf("VerifyRuntimeArtifact: %v", err)
	}
	if art.ExpiresAt.IsZero() || !art.UsableInLabAt(now.Add(time.Hour)) {
		t.Fatalf("expected artifact usable before expiry: %+v", art)
	}
	if art.UsableInLabAt(now.Add(2 * time.Hour)) {
		t.Fatal("expired artifact must NOT be usable in lab")
	}

	// Zero ExpiresAt fails closed even if Verified=true.
	noExp := art
	noExp.ExpiresAt = time.Time{}
	if !noExp.IsExpired(now) || noExp.UsableInLabAt(now) {
		t.Fatal("artifact with zero ExpiresAt must fail closed as expired")
	}

	// 2. Registry fails closed on zero now, zero ExpiresAt observations/inventories, and expired artifacts.
	reg := DefaultRegistry(now)
	if err := reg.RecordObservation(CapabilityObservation{
		ObservationID: "obs-no-exp", CapabilityID: CapabilityIDFor(CoreXray, ProtoVLESS, TransTCP),
		CoreFamily: CoreXray, CoreVersion: "26.11.9", ObservedState: StateSupported,
		EvidenceSource: SourceLocalBinary, ObservedAt: now,
	}); err == nil {
		t.Fatal("observation without ExpiresAt must be rejected")
	}

	if err := reg.RegisterRuntimeArtifact(art); err != nil {
		t.Fatalf("RegisterRuntimeArtifact: %v", err)
	}
	_ = reg.RecordObservation(CapabilityObservation{
		ObservationID: "obs-bin", CapabilityID: CapabilityIDFor(CoreXray, ProtoVLESS, TransTCP),
		CoreFamily: CoreXray, CoreVersion: "26.11.9", ObservedState: StateSupported,
		EvidenceSource: SourceLocalBinary, ObservedAt: now, ExpiresAt: now.Add(24 * time.Hour),
	})
	_ = reg.RecordObservation(CapabilityObservation{
		ObservationID: "obs-lab", CapabilityID: CapabilityIDFor(CoreXray, ProtoVLESS, TransTCP),
		CoreFamily: CoreXray, CoreVersion: "26.11.9", ObservedState: StateSupported,
		EvidenceSource: SourceLabValidation, ObservedAt: now, ExpiresAt: now.Add(24 * time.Hour),
	})
	afterArtExp := reg.Evaluate(EvaluationQuery{
		CoreFamily: CoreXray, CoreVersion: "26.11.9", ClientVersion: "26.11.9",
		Protocol: ProtoVLESS, Transport: TransTCP,
	}, now.Add(3*time.Hour))
	if afterArtExp.EffectiveState != StateUnknown {
		t.Fatalf("expired runtime artifact must downgrade evaluation to UNKNOWN, got %+v", afterArtExp)
	}

	// Zero now must NOT bypass expired definition.
	oldReg := DefaultRegistry(time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC))
	zeroNowRes := oldReg.Evaluate(EvaluationQuery{
		CoreFamily: CoreXray, CoreVersion: "1.8.24", Protocol: ProtoVLESS, Transport: TransTCP,
	}, time.Time{})
	if zeroNowRes.EffectiveState != StateUnknown {
		t.Fatalf("zero now must not bypass definition expiry, got %+v", zeroNowRes)
	}

	// 3. DiscoverBinary without ExpectedSHA256 must NOT claim DigestVerified=true, and respects custom TTL.
	if runtime.GOOS != "windows" {
		fakeBin := filepath.Join(dir, "mock-xray")
		if err := os.WriteFile(fakeBin, []byte("#!/bin/sh\necho \"Xray 1.8.24\"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		inv, derr := DiscoverBinaryWithTTL(context.Background(), BinarySpec{CoreFamily: CoreXray, Path: fakeBin}, time.Second, 6*time.Hour, now)
		if derr != nil || !inv.Available {
			t.Fatalf("DiscoverBinaryWithTTL failed: inv=%+v err=%v", inv, derr)
		}
		if inv.DigestVerified {
			t.Fatal("DiscoverBinary without ExpectedSHA256 must not report DigestVerified=true")
		}
		if !inv.ExpiresAt.Equal(now.Add(6 * time.Hour)) {
			t.Fatalf("expected ExpiresAt=now+6h, got %s", inv.ExpiresAt)
		}
	}
	_ = errors.Is
}
