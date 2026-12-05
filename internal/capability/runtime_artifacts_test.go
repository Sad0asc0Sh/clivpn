package capability

import (
	"crypto/sha256"
	"debug/elf"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func buildMinimalELF64(machine elf.Machine) []byte {
	buf := make([]byte, 64)
	// e_ident: \x7fELF, ELFCLASS64(2), ELFDATA2LSB(1), EV_CURRENT(1)
	buf[0], buf[1], buf[2], buf[3] = 0x7f, 'E', 'L', 'F'
	buf[4] = byte(elf.ELFCLASS64)
	buf[5] = byte(elf.ELFDATA2LSB)
	buf[6] = byte(elf.EV_CURRENT)
	binary.LittleEndian.PutUint16(buf[16:18], uint16(elf.ET_EXEC))
	binary.LittleEndian.PutUint16(buf[18:20], uint16(machine))
	binary.LittleEndian.PutUint32(buf[20:24], uint32(elf.EV_CURRENT))
	binary.LittleEndian.PutUint16(buf[52:54], 64)
	return buf
}

func shaHex(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

func TestApprovedUpstreamCatalogAndArtifactVerification(t *testing.T) {
	cat := ApprovedUpstreamCatalog()
	if len(cat) < 2 {
		t.Fatalf("expected pinned Xray-core and sing-box upstream entries, got %d", len(cat))
	}
	xrayEnt, ok := LookupApprovedUpstream(CoreXray, "26.11.9", "linux", "amd64")
	if !ok || xrayEnt.ReleaseTag != "v26.11.9" || len(xrayEnt.ArchiveSHA256) != 64 {
		t.Fatalf("unexpected Xray catalog entry: %+v ok=%v", xrayEnt, ok)
	}
	sbEnt, ok := LookupApprovedUpstream(CoreSingBox, "v1.14.7", "linux", "amd64")
	if !ok || sbEnt.ReleaseTag != "v1.14.7" || len(sbEnt.ArchiveSHA256) != 64 {
		t.Fatalf("unexpected sing-box catalog entry: %+v ok=%v", sbEnt, ok)
	}

	now := time.Date(2026, 12, 4, 15, 0, 0, 0, time.UTC)
	dir := t.TempDir()

	// Valid ELF64 x86_64 artifact with matching SHA-256 passes.
	elfBytes := buildMinimalELF64(elf.EM_X86_64)
	elfSum := shaHex(elfBytes)
	elfPath := filepath.Join(dir, "xray")
	if err := os.WriteFile(elfPath, elfBytes, 0o755); err != nil {
		t.Fatal(err)
	}

	art, err := VerifyRuntimeArtifact(elfPath, ArtifactVerifyOptions{
		Core:           CoreXray,
		Version:        "26.11.9",
		Platform:       "linux",
		Arch:           "amd64",
		ExpectedSHA256: elfSum,
		SourceType:     ArtifactSourceApprovedUpstream,
		VerifiedBy:     "ci-verifier",
		Now:            now,
	})
	if err != nil || !art.Verified || !art.UsableInLabAt(now) || art.SHA256 != elfSum || art.ExpiresAt.IsZero() {
		t.Fatalf("expected valid ELF64 artifact to verify cleanly, got art=%+v err=%v", art, err)
	}

	// Empty SHA-256 or mismatched digest MUST fail closed.
	if _, err := VerifyRuntimeArtifact(elfPath, ArtifactVerifyOptions{
		Core: CoreXray, Version: "26.11.9", Platform: "linux", Arch: "amd64",
		SourceType: ArtifactSourceOperatorPinned, Now: now,
	}); !errors.Is(err, ErrArtifactUntrusted) {
		t.Fatalf("expected missing ExpectedSHA256 to fail closed with ErrArtifactUntrusted, got %v", err)
	}
	if _, err := VerifyRuntimeArtifact(elfPath, ArtifactVerifyOptions{
		Core: CoreXray, Version: "26.11.9", Platform: "linux", Arch: "amd64",
		ExpectedSHA256: strings.Repeat("a", 64), SourceType: ArtifactSourceOperatorPinned, Now: now,
	}); !errors.Is(err, ErrBinaryDigestMismatch) {
		t.Fatalf("expected wrong SHA256 to fail with ErrBinaryDigestMismatch, got %v", err)
	}

	// unverified_local source_type NEVER passes trust verification.
	if _, err := VerifyRuntimeArtifact(elfPath, ArtifactVerifyOptions{
		Core: CoreXray, Version: "26.11.9", Platform: "linux", Arch: "amd64",
		ExpectedSHA256: elfSum, SourceType: ArtifactSourceUnverifiedLocal, Now: now,
	}); !errors.Is(err, ErrArtifactUntrusted) {
		t.Fatalf("unverified_local must fail closed, got %v", err)
	}

	// Wrong ELF architecture (ARM64 when expecting amd64) MUST fail.
	armBytes := buildMinimalELF64(elf.EM_AARCH64)
	armPath := filepath.Join(dir, "xray-arm64")
	if err := os.WriteFile(armPath, armBytes, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyRuntimeArtifact(armPath, ArtifactVerifyOptions{
		Core: CoreXray, Version: "26.11.9", Platform: "linux", Arch: "amd64",
		ExpectedSHA256: shaHex(armBytes), SourceType: ArtifactSourceOperatorPinned, Now: now,
	}); !errors.Is(err, ErrArtifactArchitectureMismatch) {
		t.Fatalf("expected ErrArtifactArchitectureMismatch, got %v", err)
	}

	// Non-ELF script claiming to be "xray" MUST fail.
	fakeScript := []byte("#!/bin/sh\necho Xray 26.11.9\n")
	scriptPath := filepath.Join(dir, "fake-xray")
	if err := os.WriteFile(scriptPath, fakeScript, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyRuntimeArtifact(scriptPath, ArtifactVerifyOptions{
		Core: CoreXray, Version: "26.11.9", Platform: "linux", Arch: "amd64",
		ExpectedSHA256: shaHex(fakeScript), SourceType: ArtifactSourceOperatorPinned, Now: now,
	}); !errors.Is(err, ErrArtifactUntrusted) {
		t.Fatalf("non-ELF script must fail ErrArtifactUntrusted, got %v", err)
	}

	// Pin immutable copy + rehash verification.
	pinDir := filepath.Join(dir, "pinned")
	pinnedPath, pinnedSHA, size, err := PinArtifactCopy(elfPath, pinDir, elfSum)
	if err != nil || pinnedSHA != elfSum || size != int64(len(elfBytes)) {
		t.Fatalf("PinArtifactCopy failed: path=%q sha=%q size=%d err=%v", pinnedPath, pinnedSHA, size, err)
	}

	// Symlink traversal check on Unix/when symlinks supported.
	outside := filepath.Join(t.TempDir(), "escape-bin")
	_ = os.WriteFile(outside, elfBytes, 0o755)
	symPath := filepath.Join(dir, "sym-escape")
	if err := os.Symlink(outside, symPath); err == nil {
		if _, err := VerifyRuntimeArtifact(symPath, ArtifactVerifyOptions{
			Core: CoreXray, Version: "26.11.9", Platform: "linux", Arch: "amd64",
			ExpectedSHA256: elfSum, SourceType: ArtifactSourceOperatorPinned,
			AllowSymlinkWithin: dir, Now: now,
		}); !errors.Is(err, ErrArtifactSymlinkRejected) {
			t.Fatalf("symlink escaping root must fail ErrArtifactSymlinkRejected, got %v", err)
		}
	} else if runtime.GOOS != "windows" {
		t.Fatalf("unexpected symlink failure: %v", err)
	}
}

func TestRegistryRevocationInvalidatesPriorObservations(t *testing.T) {
	now := time.Date(2026, 12, 4, 15, 30, 0, 0, time.UTC)
	reg := DefaultRegistry(now)

	sha := shaHex(buildMinimalELF64(elf.EM_X86_64))
	art := RuntimeArtifact{
		ArtifactID: "art_test_xray", Core: CoreXray, Version: "26.11.9", Platform: "linux", Arch: "amd64",
		SourceType: ArtifactSourceApprovedUpstream, BinaryPath: "/opt/xray", SHA256: sha, ExpectedSHA256: sha,
		Verified: true, VerifiedAt: now, ExpiresAt: now.Add(24 * time.Hour),
	}
	if err := reg.RegisterRuntimeArtifact(art); err != nil {
		t.Fatalf("RegisterRuntimeArtifact: %v", err)
	}

	capID := CapabilityIDFor(CoreXray, ProtoVLESS, TransTCP)
	_ = reg.RecordObservation(CapabilityObservation{
		ObservationID: "obs-bin", CapabilityID: capID, CoreFamily: CoreXray, CoreVersion: "26.11.9",
		BinarySHA256: sha, ObservedState: StateSupported, EvidenceSource: SourceLocalBinary,
		ObservedAt: now, ExpiresAt: now.Add(24 * time.Hour),
	})
	_ = reg.RecordObservation(CapabilityObservation{
		ObservationID: "obs-lab", CapabilityID: capID, CoreFamily: CoreXray, CoreVersion: "26.11.9",
		BinarySHA256: sha, ObservedState: StateSupported, EvidenceSource: SourceLabValidation,
		ObservedAt: now, ExpiresAt: now.Add(24 * time.Hour),
	})

	before := reg.Evaluate(EvaluationQuery{
		CoreFamily: CoreXray, CoreVersion: "26.11.9", ClientVersion: "26.11.9",
		Protocol: ProtoVLESS, Transport: TransTCP,
	}, now)
	if before.EffectiveState != StateSupported {
		t.Fatalf("expected SUPPORTED before revocation, got %+v", before)
	}

	if ok := reg.RevokeRuntimeArtifact("art_test_xray", "compromised_build", now.Add(time.Minute)); !ok {
		t.Fatalf("expected RevokeRuntimeArtifact to return true")
	}
	after := reg.Evaluate(EvaluationQuery{
		CoreFamily: CoreXray, CoreVersion: "26.11.9", ClientVersion: "26.11.9",
		Protocol: ProtoVLESS, Transport: TransTCP,
	}, now.Add(time.Minute))
	if after.EffectiveState != StateUnsupported || after.EffectiveState.IsUsable() {
		t.Fatalf("revoked runtime artifact must block SUPPORTED and downgrade to UNSUPPORTED, got %+v", after)
	}
}

func TestAssessMTUCompatibilitySemantics(t *testing.T) {
	// Stream proxy without configurable inbound MTU rejects nonzero configured MTU.
	badStream := AssessMTUCompatibility(CoreXray, ProtoVLESS, TransXHTTP, 1380, false, nil)
	if badStream.Verdict != MTUIncompatible {
		t.Fatalf("VLESS/XHTTP with explicit inbound MTU must be MTU_INCOMPATIBLE, got %+v", badStream)
	}

	// WireGuard valid static range without runtime probe stays MTU_UNKNOWN.
	unprobedWG := AssessMTUCompatibility(CoreXray, ProtoWireGuard, TransQUIC, 1380, false, nil)
	if unprobedWG.Verdict != MTUUnknown {
		t.Fatalf("unprobed WireGuard MTU must stay MTU_UNKNOWN, got %+v", unprobedWG)
	}

	// WireGuard exceeding 1500B unfragmented encapsulation ceiling (1440B IPv4) warns.
	warnWG := AssessMTUCompatibility(CoreXray, ProtoWireGuard, TransQUIC, 1480, false, nil)
	if warnWG.Verdict != MTUWarning {
		t.Fatalf("WireGuard MTU 1480 above 1440B ceiling must warn, got %+v", warnWG)
	}

	// Probe passing cleanly yields MTU_COMPATIBLE.
	okWG := AssessMTUCompatibility(CoreXray, ProtoWireGuard, TransQUIC, 1380, false, &MTUProbeObservation{
		CoreFamily: CoreXray, Protocol: ProtoWireGuard, Transport: TransQUIC,
		ConfiguredMTU: 1380, ProbePayloadBytes: 1200, LoopSucceeded: true,
	})
	if okWG.Verdict != MTUCompatible || !okWG.ProbeVerified {
		t.Fatalf("expected MTU_COMPATIBLE after clean lab probe, got %+v", okWG)
	}

	// Fragmentation seen fails as MTU_INCOMPATIBLE.
	fragHy2 := AssessMTUCompatibility(CoreSingBox, ProtoHysteria2, TransQUIC, 0, false, &MTUProbeObservation{
		CoreFamily: CoreSingBox, Protocol: ProtoHysteria2, Transport: TransQUIC,
		ProbePayloadBytes: 1450, LoopSucceeded: true, FragmentationSeen: true,
	})
	if fragHy2.Verdict != MTUIncompatible {
		t.Fatalf("expected MTU_INCOMPATIBLE when fragmentation seen, got %+v", fragHy2)
	}
}
