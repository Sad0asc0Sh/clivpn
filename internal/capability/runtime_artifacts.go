package capability

import (
	"crypto/sha256"
	"crypto/subtle"
	"debug/elf"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	ArtifactSourceApprovedUpstream = "approved_upstream"
	ArtifactSourceOperatorPinned   = "operator_pinned"
	ArtifactSourceUnverifiedLocal  = "unverified_local"

	DefaultArtifactTTL = 7 * 24 * time.Hour
	MaxArtifactTTL     = 30 * 24 * time.Hour
)

var (
	// ErrArtifactUntrusted indicates an artifact lacks a verifiable SHA-256 or fails trust checks.
	ErrArtifactUntrusted = errors.New("runtime artifact untrusted")
	// ErrArtifactArchitectureMismatch indicates an ELF binary does not match the required CPU architecture.
	ErrArtifactArchitectureMismatch = errors.New("runtime artifact architecture mismatch")
	// ErrArtifactSymlinkRejected indicates a symlink escaped the approved root or symlink traversal is disallowed.
	ErrArtifactSymlinkRejected = errors.New("runtime artifact symlink rejected")
	// ErrArtifactExpired indicates a runtime artifact verification has expired and must be re-verified.
	ErrArtifactExpired = errors.New("runtime artifact verification expired")
)

// UpstreamReleaseEntry documents a known pinned upstream core archive for
// explicit operator/CI artifact verification (never silently auto-downloaded by daemon).
type UpstreamReleaseEntry struct {
	Core           CoreFamily `json:"core"`
	Version        string     `json:"version"`
	Platform       string     `json:"platform"`
	Arch           string     `json:"arch"`
	ReleaseTag     string     `json:"release_tag"`
	ArchiveURL     string     `json:"archive_url"`
	ArchiveSHA256  string     `json:"archive_sha256"`
	ArchiveFormat  string     `json:"archive_format"` // zip | tar.gz
	BinaryName     string     `json:"binary_name"`
	MinBaselineTag string     `json:"min_baseline_tag"`
}

// RuntimeArtifact records a verified or unverified core runtime binary and its
// provenance, cryptographic digest, ELF architecture verification, pin location,
// and revocation status.
type RuntimeArtifact struct {
	ArtifactID       string     `json:"artifact_id"`
	Core             CoreFamily `json:"core"`
	Version          string     `json:"version"`
	Platform         string     `json:"platform"`
	Arch             string     `json:"arch"`
	ELFMachine       string     `json:"elf_machine,omitempty"`
	SourceType       string     `json:"source_type"`
	SourceURL        string     `json:"source_url,omitempty"`
	ReleaseTag       string     `json:"release_tag,omitempty"`
	BinaryPath       string     `json:"binary_path"`
	PinnedPath       string     `json:"pinned_path,omitempty"`
	SHA256           string     `json:"sha256"`
	ExpectedSHA256   string     `json:"expected_sha256"`
	FileSizeBytes    int64      `json:"file_size_bytes"`
	Verified         bool       `json:"verified"`
	Revoked          bool       `json:"revoked"`
	RevokedReason    string     `json:"revoked_reason,omitempty"`
	RevokedAt        time.Time  `json:"revoked_at,omitempty"`
	VerificationNote string     `json:"verification_note,omitempty"`
	VerifiedAt       time.Time  `json:"verified_at"`
	ExpiresAt        time.Time  `json:"expires_at,omitempty"`
	VerifiedBy       string     `json:"verified_by,omitempty"`
}

// IsExpired reports whether this artifact verification has expired at now.
// Zero ExpiresAt or zero now fails closed (expired) so un-expiring trust is impossible.
func (a RuntimeArtifact) IsExpired(now time.Time) bool {
	if now.IsZero() || a.ExpiresAt.IsZero() {
		return true
	}
	return !now.Before(a.ExpiresAt)
}

// UsableInLab reports whether this runtime artifact passed cryptographic, path,
// and architecture checks and has not been revoked. Use UsableInLabAt for
// explicit clock-aware expiration checks.
func (a RuntimeArtifact) UsableInLab() bool {
	return a.UsableInLabAt(time.Now().UTC())
}

// UsableInLabAt reports whether this runtime artifact is verified, unrevoked,
// has matching SHA-256 digest, and has not expired at now.
func (a RuntimeArtifact) UsableInLabAt(now time.Time) bool {
	return a.Verified && !a.Revoked && !a.IsExpired(now) && len(strings.TrimSpace(a.SHA256)) == 64 &&
		subtle.ConstantTimeCompare([]byte(strings.ToLower(a.SHA256)), []byte(strings.ToLower(a.ExpectedSHA256))) == 1
}

// ApprovedUpstreamCatalog returns pinned upstream archive coordinates and
// verified release checksums for supported laboratory cores.
func ApprovedUpstreamCatalog() []UpstreamReleaseEntry {
	return []UpstreamReleaseEntry{
		{
			Core:           CoreXray,
			Version:        "26.11.9",
			Platform:       "linux",
			Arch:           "amd64",
			ReleaseTag:     "v26.11.9",
			ArchiveURL:     "https://github.com/XTLS/Xray-core/releases/download/v26.11.9/Xray-linux-64.zip",
			ArchiveSHA256:  "b651f7e1d9966ee2c1b1ee1bf8b52c72771824d3065dce96bbc8bcc19ed95f82",
			ArchiveFormat:  "zip",
			BinaryName:     "xray",
			MinBaselineTag: "1.8.0",
		},
		{
			Core:           CoreSingBox,
			Version:        "1.14.7",
			Platform:       "linux",
			Arch:           "amd64",
			ReleaseTag:     "v1.14.7",
			ArchiveURL:     "https://github.com/SagerNet/sing-box/releases/download/v1.14.7/sing-box-1.14.7-linux-amd64-musl.tar.gz",
			ArchiveSHA256:  "eeefe94753321ecf679d5f12e5e7c287889304be50a7185b975a55a6e900fc39",
			ArchiveFormat:  "tar.gz",
			BinaryName:     "sing-box",
			MinBaselineTag: "1.8.0",
		},
	}
}

// LookupApprovedUpstream finds a pinned upstream catalog entry matching core,
// version (optional if latest/default matches), platform, and arch.
func LookupApprovedUpstream(core CoreFamily, version, platform, arch string) (UpstreamReleaseEntry, bool) {
	c := NormalizeCore(string(core))
	v := strings.TrimPrefix(strings.TrimSpace(version), "v")
	if platform == "" {
		platform = "linux"
	}
	if arch == "" {
		arch = "amd64"
	}
	for _, e := range ApprovedUpstreamCatalog() {
		if e.Core != c {
			continue
		}
		if !strings.EqualFold(e.Platform, platform) || !strings.EqualFold(e.Arch, arch) {
			continue
		}
		if v == "" || strings.EqualFold(strings.TrimPrefix(e.Version, "v"), v) {
			return e, true
		}
	}
	return UpstreamReleaseEntry{}, false
}

// ArtifactVerifyOptions specifies strict validation inputs for a runtime artifact.
type ArtifactVerifyOptions struct {
	Core               CoreFamily
	Version            string
	Platform           string
	Arch               string
	ExpectedSHA256     string
	SourceType         string
	SourceURL          string
	ReleaseTag         string
	AllowSymlinkWithin string
	VerifiedBy         string
	Note               string
	TTL                time.Duration
	ExpiresAt          time.Time
	Now                time.Time
}

func validHexSHA256(s string) (string, bool) {
	s = strings.ToLower(strings.TrimSpace(s))
	if len(s) != 64 {
		return "", false
	}
	for _, ch := range s {
		if !((ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f')) {
			return "", false
		}
	}
	return s, true
}

// InspectELFBinary validates that path is a regular ELF64 binary matching expectedArch.
func InspectELFBinary(path, expectedArch string) (string, error) {
	arch := strings.ToLower(strings.TrimSpace(expectedArch))
	if arch == "" {
		arch = "amd64"
	}
	var wantMachine elf.Machine
	switch arch {
	case "amd64", "x86_64":
		wantMachine = elf.EM_X86_64
	case "arm64", "aarch64":
		wantMachine = elf.EM_AARCH64
	default:
		return "", fmt.Errorf("%w: unsupported target architecture %q", ErrArtifactArchitectureMismatch, expectedArch)
	}

	ef, err := elf.Open(path)
	if err != nil {
		return "", fmt.Errorf("%w: invalid ELF header: %v", ErrArtifactUntrusted, err)
	}
	defer ef.Close()

	if ef.Class != elf.ELFCLASS64 {
		return ef.Machine.String(), fmt.Errorf("%w: expected 64-bit ELF, got %s", ErrArtifactArchitectureMismatch, ef.Class)
	}
	if ef.Type != elf.ET_EXEC && ef.Type != elf.ET_DYN {
		return ef.Machine.String(), fmt.Errorf("%w: expected executable/PIE ELF, got %s", ErrArtifactUntrusted, ef.Type)
	}
	if ef.Machine != wantMachine {
		return ef.Machine.String(), fmt.Errorf("%w: expected %s, got %s", ErrArtifactArchitectureMismatch, wantMachine, ef.Machine)
	}
	return ef.Machine.String(), nil
}

// VerifyRuntimeArtifact strictly verifies path safety, non-symlink / safe-root
// resolution, ELF64 architecture match, and constant-time SHA-256 digest match.
func VerifyRuntimeArtifact(binaryPath string, opts ArtifactVerifyOptions) (RuntimeArtifact, error) {
	now := opts.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}
	core := NormalizeCore(string(opts.Core))
	ver := strings.TrimPrefix(strings.TrimSpace(opts.Version), "v")
	platform := strings.ToLower(strings.TrimSpace(opts.Platform))
	if platform == "" {
		platform = "linux"
	}
	arch := strings.ToLower(strings.TrimSpace(opts.Arch))
	if arch == "" {
		arch = "amd64"
	}
	srcType := strings.TrimSpace(opts.SourceType)
	if srcType == "" {
		srcType = ArtifactSourceOperatorPinned
	}

	exp := opts.ExpiresAt
	if exp.IsZero() {
		ttl := opts.TTL
		if ttl <= 0 {
			ttl = DefaultArtifactTTL
		}
		if ttl > MaxArtifactTTL {
			ttl = MaxArtifactTTL
		}
		exp = now.UTC().Add(ttl)
	} else {
		exp = exp.UTC()
		if exp.After(now.UTC().Add(MaxArtifactTTL)) {
			exp = now.UTC().Add(MaxArtifactTTL)
		}
	}

	out := RuntimeArtifact{
		Core:             core,
		Version:          ver,
		Platform:         platform,
		Arch:             arch,
		SourceType:       srcType,
		SourceURL:        strings.TrimSpace(opts.SourceURL),
		ReleaseTag:       strings.TrimSpace(opts.ReleaseTag),
		VerifiedAt:       now.UTC(),
		ExpiresAt:        exp,
		VerifiedBy:       strings.TrimSpace(opts.VerifiedBy),
		VerificationNote: strings.TrimSpace(opts.Note),
	}

	if core == CoreUnknown {
		return out, fmt.Errorf("%w: unrecognized core_family %q", ErrArtifactUntrusted, opts.Core)
	}
	if ver == "" {
		return out, fmt.Errorf("%w: core version is required", ErrArtifactUntrusted)
	}
	if !IsCoreVersionSupported(core, ver) {
		return out, fmt.Errorf("%w: unsupported %s version %q", ErrArtifactUntrusted, core, ver)
	}
	if srcType != ArtifactSourceApprovedUpstream && srcType != ArtifactSourceOperatorPinned && srcType != ArtifactSourceUnverifiedLocal {
		return out, fmt.Errorf("%w: invalid source_type %q", ErrArtifactUntrusted, srcType)
	}
	if srcType == ArtifactSourceUnverifiedLocal {
		return out, fmt.Errorf("%w: unverified_local artifacts cannot pass trust verification", ErrArtifactUntrusted)
	}

	expHex, okHex := validHexSHA256(opts.ExpectedSHA256)
	if !okHex {
		return out, fmt.Errorf("%w: valid 64-char hex expected_sha256 is required", ErrArtifactUntrusted)
	}
	out.ExpectedSHA256 = expHex

	cleaned, err := validateBinaryPath(binaryPath)
	if err != nil {
		return out, err
	}
	out.BinaryPath = cleaned

	linfo, err := os.Lstat(cleaned)
	if err != nil {
		return out, fmt.Errorf("%w: stat failed: %v", ErrArtifactUntrusted, err)
	}
	if linfo.Mode()&os.ModeSymlink != 0 {
		root := strings.TrimSpace(opts.AllowSymlinkWithin)
		if root == "" {
			return out, fmt.Errorf("%w: symlinks disallowed without AllowSymlinkWithin root", ErrArtifactSymlinkRejected)
		}
		absRoot, errR := filepath.Abs(root)
		evalRoot, errER := filepath.EvalSymlinks(absRoot)
		evalBin, errEB := filepath.EvalSymlinks(cleaned)
		if errR != nil || errER != nil || errEB != nil || !isSubpath(evalRoot, evalBin) {
			return out, fmt.Errorf("%w: symlink resolves outside allowed root", ErrArtifactSymlinkRejected)
		}
		cleaned = evalBin
		linfo, err = os.Stat(cleaned)
		if err != nil {
			return out, fmt.Errorf("%w: resolved target stat failed: %v", ErrArtifactUntrusted, err)
		}
	}
	if !linfo.Mode().IsRegular() || linfo.Size() <= 0 {
		return out, fmt.Errorf("%w: artifact must be a non-empty regular file", ErrArtifactUntrusted)
	}
	out.FileSizeBytes = linfo.Size()

	if platform == "linux" {
		mach, err := InspectELFBinary(cleaned, arch)
		out.ELFMachine = mach
		if err != nil {
			return out, err
		}
	} else {
		return out, fmt.Errorf("%w: isolated container execution requires linux artifact, got %q", ErrArtifactUntrusted, platform)
	}

	actualSHA, err := ComputeFileSHA256(cleaned)
	if err != nil {
		return out, fmt.Errorf("%w: sha256 calculation failed: %v", ErrArtifactUntrusted, err)
	}
	out.SHA256 = actualSHA
	if subtle.ConstantTimeCompare([]byte(actualSHA), []byte(expHex)) != 1 {
		return out, fmt.Errorf("%w: expected %s got %s", ErrBinaryDigestMismatch, expHex, actualSHA)
	}

	out.ArtifactID = "art_" + actualSHA[:16]
	out.Verified = true
	return out, nil
}

// PinArtifactCopy copies srcPath atomically into destDir, verifies the SHA-256
// during streaming AND re-verifies the finished read-only file on disk to defeat
// TOCTOU swaps before mounting read-only into an isolated lab container.
func PinArtifactCopy(srcPath, destDir, expectedSHA256 string) (pinnedPath string, actualSHA string, sizeBytes int64, err error) {
	expHex, ok := validHexSHA256(expectedSHA256)
	if !ok {
		return "", "", 0, fmt.Errorf("%w: expected_sha256 required before pinning", ErrArtifactUntrusted)
	}
	cleanSrc, err := validateBinaryPath(srcPath)
	if err != nil {
		return "", "", 0, err
	}
	cleanDir, err := validateBinaryPath(destDir)
	if err != nil {
		return "", "", 0, err
	}
	linfo, err := os.Lstat(cleanSrc)
	if err != nil || linfo.Mode()&os.ModeSymlink != 0 || !linfo.Mode().IsRegular() {
		return "", "", 0, fmt.Errorf("%w: pin source must be a non-symlink regular file", ErrArtifactUntrusted)
	}
	if err := os.MkdirAll(cleanDir, 0o750); err != nil {
		return "", "", 0, err
	}

	dst := filepath.Join(cleanDir, expHex)
	tmpFile, err := os.CreateTemp(cleanDir, ".pin-"+expHex[:12]+"-*")
	if err != nil {
		return "", "", 0, err
	}
	tmpPath := tmpFile.Name()
	cleanupTmp := true
	defer func() {
		if cleanupTmp {
			_ = tmpFile.Close()
			_ = os.Remove(tmpPath)
		}
	}()

	srcF, err := os.Open(cleanSrc)
	if err != nil {
		return "", "", 0, err
	}
	defer srcF.Close()

	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(tmpFile, h), srcF)
	if err != nil {
		return "", "", 0, err
	}
	streamDigest := hex.EncodeToString(h.Sum(nil))
	if subtle.ConstantTimeCompare([]byte(streamDigest), []byte(expHex)) != 1 {
		return "", "", 0, fmt.Errorf("%w: stream digest mismatch expected %s got %s", ErrBinaryDigestMismatch, expHex, streamDigest)
	}
	if err := tmpFile.Sync(); err != nil {
		return "", "", 0, err
	}
	if err := tmpFile.Close(); err != nil {
		return "", "", 0, err
	}
	_ = os.Chmod(tmpPath, 0o555)
	if err := os.Rename(tmpPath, dst); err != nil {
		// If destination already exists, validate it instead of leaving tmp file behind.
		if _, statErr := os.Stat(dst); statErr != nil {
			return "", "", 0, err
		}
		_ = os.Remove(tmpPath)
	}
	cleanupTmp = false
	_ = os.Chmod(dst, 0o555)

	// Re-hash finalized path on disk to guard against TOCTOU modification.
	rehashed, err := ComputeFileSHA256(dst)
	if err != nil {
		return "", "", 0, fmt.Errorf("%w: pinned file rehash failed: %v", ErrArtifactUntrusted, err)
	}
	if subtle.ConstantTimeCompare([]byte(rehashed), []byte(expHex)) != 1 {
		_ = os.Remove(dst)
		return "", "", 0, fmt.Errorf("%w: post-pin TOCTOU mismatch expected %s got %s", ErrBinaryDigestMismatch, expHex, rehashed)
	}
	return dst, rehashed, n, nil
}

func isSubpath(root, target string) bool {
	rel, err := filepath.Rel(filepath.Clean(root), filepath.Clean(target))
	if err != nil {
		return false
	}
	return rel == "." || (rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)))
}
