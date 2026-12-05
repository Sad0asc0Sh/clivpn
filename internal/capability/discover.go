package capability

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
)

var (
	// ErrBinaryDigestMismatch indicates a discovered local core binary failed SHA-256 integrity verification.
	ErrBinaryDigestMismatch = errors.New("core binary sha256 digest mismatch")
	// ErrUnsafeBinaryPath indicates a non-absolute or unapproved binary path.
	ErrUnsafeBinaryPath = errors.New("unsafe core binary path")
)

const (
	defaultDiscoveryTimeout = 5 * time.Second
	maxDiscoveryTimeout     = 15 * time.Second
	maxVersionOutputBytes   = 64 << 10
	defaultDiscoveryTTL     = 24 * time.Hour
	maxDiscoveryTTL         = 168 * time.Hour
)

func clampDiscoveryTTL(ttl time.Duration) time.Duration {
	if ttl <= 0 {
		return defaultDiscoveryTTL
	}
	if ttl > maxDiscoveryTTL {
		return maxDiscoveryTTL
	}
	return ttl
}

// BinarySpec specifies an explicitly approved local core binary to inspect
// read-only. Auto-downloading or arbitrary shell arguments are strictly forbidden.
type BinarySpec struct {
	CoreFamily     CoreFamily `json:"core_family"`
	Path           string     `json:"path"`
	ExpectedSHA256 string     `json:"expected_sha256,omitempty"`
}

// ComputeFileSHA256 returns the lowercase hex SHA-256 digest of a regular file.
func ComputeFileSHA256(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func validateBinaryPath(p string) (string, error) {
	trimmed := strings.TrimSpace(p)
	if trimmed == "" {
		return "", fmt.Errorf("%w: empty path", ErrUnsafeBinaryPath)
	}
	if strings.ContainsAny(trimmed, ";|&$`><\n\r") {
		return "", fmt.Errorf("%w: disallowed characters in path", ErrUnsafeBinaryPath)
	}
	cleaned := filepath.Clean(trimmed)
	if !filepath.IsAbs(cleaned) {
		return "", fmt.Errorf("%w: path %q must be absolute", ErrUnsafeBinaryPath, p)
	}
	return cleaned, nil
}

// predefinedVersionArgs returns the closed set of allowed read-only version
// arguments per core family. Never accepts caller-supplied CLI flags.
func predefinedVersionArgs(core CoreFamily) ([]string, error) {
	switch NormalizeCore(string(core)) {
	case CoreXray:
		return []string{"version"}, nil
	case CoreSingBox:
		return []string{"version"}, nil
	default:
		return nil, fmt.Errorf("unsupported core_family %q for binary version discovery", core)
	}
}

var (
	xrayVerRe    = regexp.MustCompile(`(?i)\bXray\s+v?([0-9]+\.[0-9]+(?:\.[0-9]+)?)`)
	singboxVerRe = regexp.MustCompile(`(?i)\bsing-box\s+version\s+v?([0-9]+\.[0-9]+(?:\.[0-9]+)?)`)
	genericVerRe = regexp.MustCompile(`\bv?([0-9]+\.[0-9]+\.[0-9]+)\b`)
)

// ParseCoreVersion extracts the semantic version from version output without
// guessing when output is unrecognized.
func ParseCoreVersion(core CoreFamily, output string) (string, bool) {
	switch NormalizeCore(string(core)) {
	case CoreXray:
		if m := xrayVerRe.FindStringSubmatch(output); len(m) == 2 {
			return m[1], true
		}
	case CoreSingBox:
		if m := singboxVerRe.FindStringSubmatch(output); len(m) == 2 {
			return m[1], true
		}
	}
	if m := genericVerRe.FindStringSubmatch(output); len(m) == 2 {
		return m[1], true
	}
	return "", false
}

// DiscoverBinary inspects an explicitly configured local core binary using only
// SHA-256 verification and a bounded predefined `<core> version` invocation.
// Missing binaries are reported as Available=false cleanly without auto-download.
func DiscoverBinary(ctx context.Context, spec BinarySpec, timeout time.Duration, now time.Time) (CoreInventory, error) {
	return DiscoverBinaryWithTTL(ctx, spec, timeout, defaultDiscoveryTTL, now)
}

// DiscoverBinaryWithTTL behaves like DiscoverBinary with an explicit cache TTL.
func DiscoverBinaryWithTTL(ctx context.Context, spec BinarySpec, timeout, ttl time.Duration, now time.Time) (CoreInventory, error) {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	ttl = clampDiscoveryTTL(ttl)
	core := NormalizeCore(string(spec.CoreFamily))
	inv := CoreInventory{
		InventoryID:        fmt.Sprintf("core_binary:%s", core),
		ComponentKind:      "core_binary",
		CoreFamily:         core,
		ComponentName:      string(core),
		EvidenceSource:     SourceLocalBinary,
		VerificationMethod: "bounded_version_exec",
		DiscoveredAt:       now.UTC(),
		ExpiresAt:          now.UTC().Add(ttl),
	}

	cleaned, err := validateBinaryPath(spec.Path)
	if err != nil {
		inv.UnavailableReason = "unsafe_binary_path"
		inv.Confidence = "none"
		return inv, err
	}
	inv.BinaryPath = cleaned

	info, err := os.Stat(cleaned)
	if err != nil || info.IsDir() {
		inv.Available = false
		inv.UnavailableReason = "binary_not_found"
		inv.Confidence = "none"
		return inv, nil
	}

	actualSHA, err := ComputeFileSHA256(cleaned)
	if err != nil {
		inv.Available = false
		inv.UnavailableReason = "binary_hash_error"
		inv.Confidence = "none"
		return inv, err
	}
	inv.BinarySHA256 = actualSHA
	if exp := strings.ToLower(strings.TrimSpace(spec.ExpectedSHA256)); exp != "" {
		if actualSHA != exp {
			inv.Available = true
			inv.DigestVerified = false
			inv.VerificationMethod = "digest_mismatch"
			inv.UnavailableReason = "binary_digest_mismatch"
			inv.Confidence = "conflict"
			return inv, fmt.Errorf("%w: expected %s got %s", ErrBinaryDigestMismatch, exp, actualSHA)
		}
		inv.DigestVerified = true
	} else {
		// Without an explicit expected SHA-256, do not falsely claim digest verification.
		inv.DigestVerified = false
		inv.VerificationMethod = "hash_recorded_unpinned"
	}

	args, err := predefinedVersionArgs(core)
	if err != nil {
		inv.Available = false
		inv.UnavailableReason = "unsupported_core_family"
		return inv, err
	}
	if timeout <= 0 {
		timeout = defaultDiscoveryTimeout
	}
	if timeout > maxDiscoveryTimeout {
		timeout = maxDiscoveryTimeout
	}
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	cmd := exec.CommandContext(runCtx, cleaned, args...)
	cmd.Env = []string{}
	cmd.WaitDelay = 100 * time.Millisecond
	var outBuf cappedBuffer
	outBuf.max = maxVersionOutputBytes
	cmd.Stdout = &outBuf
	cmd.Stderr = &outBuf

	if err := cmd.Run(); err != nil {
		inv.Available = false
		if runCtx.Err() != nil {
			inv.UnavailableReason = "discovery_timeout_or_canceled"
		} else {
			inv.UnavailableReason = "version_command_failed"
		}
		inv.Confidence = "failed"
		return inv, fmt.Errorf("execute %s version: %w", core, err)
	}

	ver, ok := ParseCoreVersion(core, outBuf.buf.String())
	if !ok {
		inv.Available = false
		inv.UnavailableReason = "unrecognized_version_output"
		inv.Confidence = "unknown"
		return inv, nil
	}

	inv.Available = true
	inv.Version = ver
	inv.Confidence = "local_binary_verified"
	return inv, nil
}

type cappedBuffer struct {
	buf bytes.Buffer
	max int
}

func (c *cappedBuffer) Write(p []byte) (int, error) {
	origLen := len(p)
	if c.buf.Len() >= c.max {
		return origLen, nil
	}
	rem := c.max - c.buf.Len()
	if len(p) > rem {
		p = p[:rem]
	}
	_, _ = c.buf.Write(p)
	return origLen, nil
}

// PanelInboundMeta holds read-only protocol/transport summary metadata exposed
// by the installed panel without credentials or client secrets.
type PanelInboundMeta struct {
	NodeID    string
	InboundID int
	Protocol  string
	Transport string
	Security  string
}

// PanelSnapshotMeta carries read-only panel version, exposed protocols, and
// read-only MCP tool inventory.
type PanelSnapshotMeta struct {
	PanelName    string
	PanelVersion string
	Available    bool
	Inbounds     []PanelInboundMeta
	MCPToolNames []string
	Detail       string
}

// PanelMetadataReader provides bounded read-only inspection of installed panel
// metadata without importing internal/xui or internal/mcp inside internal/capability.
type PanelMetadataReader interface {
	ReadPanelMetadata(ctx context.Context) (PanelSnapshotMeta, error)
}

// DiscoverPanel queries reader read-only and returns a CoreInventory record
// documenting which protocols/transports and MCP tools the panel exposes.
func DiscoverPanel(ctx context.Context, reader PanelMetadataReader, now time.Time) (CoreInventory, error) {
	return DiscoverPanelWithTTL(ctx, reader, defaultDiscoveryTTL, now)
}

// DiscoverPanelWithTTL behaves like DiscoverPanel with an explicit cache TTL.
func DiscoverPanelWithTTL(ctx context.Context, reader PanelMetadataReader, ttl time.Duration, now time.Time) (CoreInventory, error) {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	ttl = clampDiscoveryTTL(ttl)
	inv := CoreInventory{
		InventoryID:        "panel:3x-ui",
		ComponentKind:      "panel",
		CoreFamily:         CoreXray,
		ComponentName:      "3x-ui",
		EvidenceSource:     SourcePanelAPI,
		VerificationMethod: "panel_readonly_list",
		DiscoveredAt:       now.UTC(),
		ExpiresAt:          now.UTC().Add(ttl),
	}
	if reader == nil {
		inv.Available = false
		inv.UnavailableReason = "panel_reader_unconfigured"
		inv.Confidence = "none"
		return inv, nil
	}

	meta, err := reader.ReadPanelMetadata(ctx)
	if err != nil {
		inv.Available = false
		inv.UnavailableReason = "panel_readonly_query_failed"
		inv.Confidence = "failed"
		return inv, err
	}
	if strings.TrimSpace(meta.PanelName) != "" {
		inv.ComponentName = strings.TrimSpace(meta.PanelName)
		inv.InventoryID = "panel:" + inv.ComponentName
	}
	inv.PanelVersion = strings.TrimSpace(meta.PanelVersion)
	inv.Version = inv.PanelVersion
	inv.Available = meta.Available
	if !meta.Available && meta.Detail != "" {
		inv.UnavailableReason = meta.Detail
	}

	pSeen := map[string]bool{}
	tSeen := map[string]bool{}
	for _, inb := range meta.Inbounds {
		if p := string(NormalizeProtocol(inb.Protocol)); p != "" {
			pSeen[p] = true
		}
		if tr := string(NormalizeTransport(inb.Transport)); tr != "" {
			tSeen[tr] = true
		}
	}
	for p := range pSeen {
		inv.ExposedProtocols = append(inv.ExposedProtocols, p)
	}
	for tr := range tSeen {
		inv.ExposedTransports = append(inv.ExposedTransports, tr)
	}
	inv.ExposedMCPTools = append([]string(nil), meta.MCPToolNames...)
	sort.Strings(inv.ExposedProtocols)
	sort.Strings(inv.ExposedTransports)
	sort.Strings(inv.ExposedMCPTools)
	if inv.Available {
		inv.Confidence = "panel_readonly_verified"
	} else {
		inv.Confidence = "unavailable"
	}
	return inv, nil
}
