package lab

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"clivpn/internal/profile"
)

var (
	// ErrLabDisabled is returned when laboratory execution is attempted while
	// lab mode is disabled (default).
	ErrLabDisabled = errors.New("isolated laboratory mode is disabled by default")
	// ErrUnsafeSandboxPath is returned when a path points to production state or traverses parents.
	ErrUnsafeSandboxPath = errors.New("unsafe or production laboratory path rejected")
	// ErrUnauthorizedDestination is returned when a lab fixture targets anything outside loopback.
	ErrUnauthorizedDestination = errors.New("unauthorized non-loopback laboratory destination rejected")
	// ErrCleanupFailed is returned when isolated workspace removal fails or leaves remnants.
	ErrCleanupFailed = errors.New("laboratory temporary artifact cleanup failed verification")
	// ErrIsolationUnavailable is returned when an enforced OS/container isolation
	// backend is required/unavailable and unsandboxed host execution is refused.
	ErrIsolationUnavailable = errors.New("ISOLATION_UNAVAILABLE: enforced laboratory isolation backend unavailable")
	// ErrPrematureProcessExit indicates a supervised process exited before readiness.
	ErrPrematureProcessExit = errors.New("process exited prematurely before listener readiness")
)

var extraForbiddenRoots = []string{
	"/etc/nginx",
	"/etc/systemd",
	"/var/lib/x-ui",
	"/opt/3x-ui",
	"/root/.ssh",
	"c:\\programdata\\x-ui",
	"c:\\clivpn\\prod",
}

var safeRunIDRe = regexp.MustCompile(`^[A-Za-z0-9._\-]{1,64}$`)

// SandboxPolicy defines mandatory isolation guarantees for local lab runs.
type SandboxPolicy struct {
	Enabled               bool     `json:"enabled"`
	Mode                  string   `json:"mode"`
	AllowProductionAccess bool     `json:"allow_production_access"`
	NoHostNetwork         bool     `json:"no_host_network"`
	NoPrivileged          bool     `json:"no_privileged"`
	AllowedWorkRoot       string   `json:"allowed_work_root,omitempty"`
	AllowedDestinations   []string `json:"allowed_destinations,omitempty"`
}

// DefaultSandboxPolicy returns the safe, disabled-by-default isolated policy.
func DefaultSandboxPolicy() SandboxPolicy {
	return SandboxPolicy{
		Enabled:               false,
		Mode:                  "isolated",
		AllowProductionAccess: false,
		NoHostNetwork:         true,
		NoPrivileged:          true,
		AllowedDestinations:   []string{"127.0.0.1", "::1", "localhost"},
	}
}

// EnforceInvariant forcibly restores non-negotiable sandbox safety bounds so no
// configuration override can grant production access or host-network escape.
func EnforceInvariant(p *SandboxPolicy) error {
	if p == nil {
		return errors.New("nil sandbox policy")
	}
	p.AllowProductionAccess = false
	p.Mode = "isolated"
	p.NoHostNetwork = true
	p.NoPrivileged = true
	if strings.TrimSpace(p.AllowedWorkRoot) != "" {
		if err := ValidatePathSafe(p.AllowedWorkRoot, nil); err != nil {
			return fmt.Errorf("allowed_work_root: %w", err)
		}
		p.AllowedWorkRoot = filepath.Clean(p.AllowedWorkRoot)
	}
	var safeDests []string
	for _, d := range p.AllowedDestinations {
		h := strings.ToLower(strings.TrimSpace(d))
		if h == "127.0.0.1" || h == "::1" || h == "localhost" {
			safeDests = append(safeDests, h)
		} else if h != "" {
			return fmt.Errorf("%w: allowed_destinations cannot contain %q", ErrUnauthorizedDestination, d)
		}
	}
	if len(safeDests) == 0 {
		safeDests = []string{"127.0.0.1", "::1", "localhost"}
	}
	p.AllowedDestinations = safeDests
	return nil
}

// ValidatePathSafe rejects empty paths, parent traversal, production paths, and
// explicitly disallowed production roots.
func ValidatePathSafe(path string, prodRoots []string) error {
	trimmed := strings.TrimSpace(path)
	if trimmed == "" {
		return fmt.Errorf("%w: empty path", ErrUnsafeSandboxPath)
	}
	if strings.Contains(trimmed, "..") {
		return fmt.Errorf("%w: parent traversal is forbidden", ErrUnsafeSandboxPath)
	}
	if profile.IsForbiddenProductionPath(trimmed) {
		return fmt.Errorf("%w: forbidden production path %q", ErrUnsafeSandboxPath, trimmed)
	}
	normSlash := strings.ToLower(strings.ReplaceAll(filepath.Clean(trimmed), "\\", "/"))
	if normSlash == "/" || (len(normSlash) == 2 && normSlash[1] == ':') {
		return fmt.Errorf("%w: root directory %q forbidden", ErrUnsafeSandboxPath, trimmed)
	}
	for _, r := range extraForbiddenRoots {
		rNorm := strings.ToLower(strings.ReplaceAll(r, "\\", "/"))
		if normSlash == rNorm || strings.HasPrefix(normSlash, rNorm+"/") {
			return fmt.Errorf("%w: production path %q forbidden", ErrUnsafeSandboxPath, trimmed)
		}
	}
	for _, pr := range prodRoots {
		prTrim := strings.TrimSpace(pr)
		if prTrim == "" {
			continue
		}
		prNorm := strings.ToLower(strings.ReplaceAll(filepath.Clean(prTrim), "\\", "/"))
		if normSlash == prNorm || strings.HasPrefix(normSlash, prNorm+"/") || strings.HasPrefix(prNorm, normSlash+"/") {
			return fmt.Errorf("%w: overlaps configured production root %q", ErrUnsafeSandboxPath, prTrim)
		}
	}
	return nil
}

// ValidateDestinationSafe rejects any target URL not strictly bound to loopback
// (127.0.0.1, ::1, or localhost) without embedded userinfo.
func ValidateDestinationSafe(rawURL string, allowedHosts []string) error {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return fmt.Errorf("%w: invalid url: %v", ErrUnauthorizedDestination, err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return fmt.Errorf("%w: unsupported scheme %q", ErrUnauthorizedDestination, u.Scheme)
	}
	if u.User != nil {
		return fmt.Errorf("%w: embedded credentials in url forbidden", ErrUnauthorizedDestination)
	}
	host := strings.ToLower(strings.TrimSpace(u.Hostname()))
	if host == "" {
		return fmt.Errorf("%w: missing hostname", ErrUnauthorizedDestination)
	}
	if ip := net.ParseIP(host); ip != nil {
		if !ip.IsLoopback() {
			return fmt.Errorf("%w: non-loopback IP %q is forbidden", ErrUnauthorizedDestination, host)
		}
	} else if host != "localhost" {
		return fmt.Errorf("%w: non-loopback hostname %q is forbidden", ErrUnauthorizedDestination, host)
	}
	if len(allowedHosts) > 0 {
		allowed := false
		for _, h := range allowedHosts {
			if strings.EqualFold(strings.TrimSpace(h), host) {
				allowed = true
				break
			}
		}
		if !allowed {
			return fmt.Errorf("%w: host %q not in loopback allowlist", ErrUnauthorizedDestination, host)
		}
	}
	return nil
}

// LoopbackOnlyDialContext ensures lab fixture connections never leave loopback,
// guarding against localhost aliasing DNS tricks.
func LoopbackOnlyDialContext(dialTimeout time.Duration) func(ctx context.Context, network, addr string) (net.Conn, error) {
	if dialTimeout <= 0 {
		dialTimeout = 5 * time.Second
	}
	baseDialer := &net.Dialer{Timeout: dialTimeout}
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, fmt.Errorf("%w: invalid address %q", ErrUnauthorizedDestination, addr)
		}
		if ip := net.ParseIP(host); ip != nil {
			if !ip.IsLoopback() {
				return nil, fmt.Errorf("%w: blocked non-loopback IP %s", ErrUnauthorizedDestination, ip)
			}
			return baseDialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
		}
		if !strings.EqualFold(host, "localhost") {
			return nil, fmt.Errorf("%w: non-loopback dial host %q blocked", ErrUnauthorizedDestination, host)
		}
		ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
		if err != nil {
			return nil, fmt.Errorf("%w: resolve localhost: %v", ErrUnauthorizedDestination, err)
		}
		for _, ipAddr := range ips {
			if ipAddr.IP.IsLoopback() {
				return baseDialer.DialContext(ctx, network, net.JoinHostPort(ipAddr.IP.String(), port))
			}
		}
		return nil, fmt.Errorf("%w: localhost resolved to no loopback IP", ErrUnauthorizedDestination)
	}
}

// ValidateRunID ensures lab run IDs cannot be used for directory escape.
func ValidateRunID(runID string) error {
	if !safeRunIDRe.MatchString(strings.TrimSpace(runID)) {
		return fmt.Errorf("%w: invalid lab_run_id %q", ErrUnsafeSandboxPath, runID)
	}
	return nil
}

// PrepareIsolatedDir creates an ephemeral 0700 working directory for a single
// lab run after validating baseDir does not touch production state.
func PrepareIsolatedDir(policy SandboxPolicy, baseDir, runID string, prodRoots []string) (string, error) {
	if err := ValidateRunID(runID); err != nil {
		return "", err
	}
	targetBase := strings.TrimSpace(baseDir)
	if targetBase == "" {
		targetBase = strings.TrimSpace(policy.AllowedWorkRoot)
	}
	if targetBase == "" {
		targetBase = os.TempDir()
	}
	if err := ValidatePathSafe(targetBase, prodRoots); err != nil {
		return "", err
	}
	cleanBase := filepath.Clean(targetBase)
	if policy.AllowedWorkRoot != "" {
		root := filepath.Clean(policy.AllowedWorkRoot)
		rel, err := filepath.Rel(root, cleanBase)
		if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) {
			return "", fmt.Errorf("%w: base %q escapes allowed_work_root %q", ErrUnsafeSandboxPath, cleanBase, root)
		}
	}
	if err := os.MkdirAll(cleanBase, 0o700); err != nil {
		return "", fmt.Errorf("create lab work base: %w", err)
	}
	dir, err := os.MkdirTemp(cleanBase, "clivpn-lab-"+runID+"-")
	if err != nil {
		return "", fmt.Errorf("create isolated temp dir: %w", err)
	}
	return dir, nil
}

// CleanupIsolatedDir deletes the ephemeral lab working directory and strictly
// verifies non-existence afterwards.
func CleanupIsolatedDir(dir string, removeFn func(string) error) error {
	if strings.TrimSpace(dir) == "" {
		return nil
	}
	if err := ValidatePathSafe(dir, nil); err != nil {
		return err
	}
	clean := filepath.Clean(dir)
	if !strings.Contains(filepath.Base(clean), "clivpn-lab-") {
		return fmt.Errorf("%w: refusing to clean non-lab directory %q", ErrUnsafeSandboxPath, clean)
	}
	if removeFn == nil {
		removeFn = os.RemoveAll
	}
	if err := removeFn(clean); err != nil {
		return fmt.Errorf("%w: %v", ErrCleanupFailed, err)
	}
	if _, err := os.Stat(clean); !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("%w: directory %q still exists after removal", ErrCleanupFailed, clean)
	}
	return nil
}

// ValidatePathSafeStrict performs strict path validation plus EvalSymlinks
// confinement inside root (if provided) and rejects null bytes or escapes.
func ValidatePathSafeStrict(root, candidate string, prodRoots []string) (string, error) {
	if strings.ContainsRune(candidate, '\x00') {
		return "", fmt.Errorf("%w: null byte in path", ErrUnsafeSandboxPath)
	}
	if err := ValidatePathSafe(candidate, prodRoots); err != nil {
		return "", err
	}
	absCand, err := filepath.Abs(filepath.Clean(strings.TrimSpace(candidate)))
	if err != nil {
		return "", fmt.Errorf("%w: abs path error: %v", ErrUnsafeSandboxPath, err)
	}
	evalCand := absCand
	if resolved, err := filepath.EvalSymlinks(absCand); err == nil {
		evalCand = resolved
		if err := ValidatePathSafe(evalCand, prodRoots); err != nil {
			return "", fmt.Errorf("%w: resolved symlink %q forbidden: %v", ErrUnsafeSandboxPath, evalCand, err)
		}
	} else if parentResolved, perr := filepath.EvalSymlinks(filepath.Dir(absCand)); perr == nil {
		evalCand = filepath.Join(parentResolved, filepath.Base(absCand))
		if err := ValidatePathSafe(evalCand, prodRoots); err != nil {
			return "", fmt.Errorf("%w: parent symlink %q forbidden: %v", ErrUnsafeSandboxPath, evalCand, err)
		}
	}
	if strings.TrimSpace(root) != "" {
		absRoot, errR := filepath.Abs(filepath.Clean(strings.TrimSpace(root)))
		if errR != nil {
			return "", fmt.Errorf("%w: root abs error: %v", ErrUnsafeSandboxPath, errR)
		}
		evalRoot := absRoot
		if rr, rerr := filepath.EvalSymlinks(absRoot); rerr == nil {
			evalRoot = rr
		}
		rel, rerr := filepath.Rel(evalRoot, evalCand)
		if rerr != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return "", fmt.Errorf("%w: path %q escapes root %q", ErrUnsafeSandboxPath, evalCand, evalRoot)
		}
	}
	return evalCand, nil
}

// SetContainerReadable adjusts runDir permissions cleanly so unprivileged UID
// 65534:65534 read-only container mounts can read rendered non-production configs.
func SetContainerReadable(runDir string, files ...string) error {
	if err := ValidatePathSafe(runDir, nil); err != nil {
		return err
	}
	if err := os.Chmod(runDir, 0o755); err != nil {
		return err
	}
	for _, f := range files {
		if strings.TrimSpace(f) != "" {
			if err := os.Chmod(f, 0o644); err != nil {
				return err
			}
		}
	}
	return nil
}
