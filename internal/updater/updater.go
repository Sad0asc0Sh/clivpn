// Package updater implements an atomic, SHA-256-verified self-updater backed
// by GitHub Releases. It never touches 3x-ui or Xray.
package updater

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"clivpn/internal/config"
)

const (
	maxSumsBytes      = 1 << 20   // 1 MiB
	maxArtifactBytes  = 256 << 20 // 256 MiB
	staleUpdateLock   = 30 * time.Minute
	defaultHealthWait = 10 * time.Second
)

// Config mirrors the update: section of config.yaml.
type Config struct {
	Repo      string `yaml:"repo"`
	ProxyURL  string `yaml:"proxy_url,omitempty"`
	AutoCheck bool   `yaml:"auto_check"`
	// Token authenticates GitHub API requests so a shared or busy host does not hit
	// the anonymous 60 requests/hour limit. Prefer TokenEnv or TokenFile; inline Token
	// is the lowest-precedence fallback.
	Token     string `yaml:"token,omitempty" json:"-"`
	TokenEnv  string `yaml:"token_env,omitempty"`
	TokenFile string `yaml:"token_file,omitempty"`
}

// ResolveToken resolves the GitHub API token using env > file > inline precedence.
func (c Config) ResolveToken() string {
	if envName := strings.TrimSpace(c.TokenEnv); envName != "" {
		if v := strings.TrimSpace(os.Getenv(envName)); v != "" {
			return v
		}
	}
	if filePath := strings.TrimSpace(c.TokenFile); filePath != "" {
		if raw, err := os.ReadFile(filePath); err == nil {
			if v := strings.TrimSpace(string(raw)); v != "" {
				return v
			}
		}
	}
	return strings.TrimSpace(c.Token)
}

// Asset is one GitHub release asset.
type Asset struct {
	Name               string `json:"name"`
	BrowserDownloadURL string `json:"browser_download_url"`
}

// Release is a GitHub release.
type Release struct {
	TagName string  `json:"tag_name"`
	HTMLURL string  `json:"html_url"`
	Body    string  `json:"body"`
	Assets  []Asset `json:"assets"`
}

// Asset returns the named asset (nil when absent).
func (r Release) Asset(name string) *Asset {
	for i := range r.Assets {
		if r.Assets[i].Name == name {
			return &r.Assets[i]
		}
	}
	return nil
}

// CompareVersions compares semantic versions (e.g. v1.9.3 vs v1.10.0-rc1 < v1.10.0).
// It returns -1 if a < b, 0 if equal, +1 if a > b.
func CompareVersions(a, b string) int {
	va, erra := config.ParseVersion(a)
	vb, errb := config.ParseVersion(b)
	if erra != nil || errb != nil {
		pa := versionCore(a)
		pb := versionCore(b)
		for i := 0; i < 3; i++ {
			if pa[i] != pb[i] {
				if pa[i] < pb[i] {
					return -1
				}
				return 1
			}
		}
		return 0
	}
	for _, pair := range [][2]int{{va.Major, vb.Major}, {va.Minor, vb.Minor}, {va.Patch, vb.Patch}} {
		if pair[0] != pair[1] {
			if pair[0] < pair[1] {
				return -1
			}
			return 1
		}
	}
	return comparePreRelease(va.Pre, vb.Pre)
}

func comparePreRelease(a, b string) int {
	switch {
	case a == b:
		return 0
	case a == "" && b != "":
		return 1
	case a != "" && b == "":
		return -1
	}
	pa := strings.Split(a, ".")
	pb := strings.Split(b, ".")
	n := len(pa)
	if len(pb) < n {
		n = len(pb)
	}
	for i := 0; i < n; i++ {
		if pa[i] == pb[i] {
			continue
		}
		ai, erra := strconv.Atoi(pa[i])
		bi, errb := strconv.Atoi(pb[i])
		if erra == nil && errb == nil {
			if ai < bi {
				return -1
			}
			return 1
		}
		if pa[i] < pb[i] {
			return -1
		}
		return 1
	}
	if len(pa) < len(pb) {
		return -1
	}
	return 1
}

func versionCore(v string) [3]int {
	v = strings.TrimPrefix(strings.TrimSpace(v), "v")
	if i := strings.IndexAny(v, "-+"); i >= 0 {
		v = v[:i]
	}
	var out [3]int
	for i, part := range strings.SplitN(v, ".", 3) {
		if i > 2 {
			break
		}
		n, _ := strconv.Atoi(part)
		out[i] = n
	}
	return out
}

// Options makes the updater testable without root or real GitHub access.
type Options struct {
	HTTPClient          *http.Client
	APIBase             string // default https://api.github.com
	BinaryPath          string // default /usr/local/bin/clivpn
	PanelBinDir         string // default /var/lib/clivpn/bin
	PanelMode           bool   // also publish into PanelBinDir with SHA256SUMS
	PinSHA256           string // optional comma-separated leaf TLS SHA-256 hex pins
	Smoke               func(path string) error
	Restart             func() error
	ServiceActive       func() bool
	HealthCheck         func(ctx context.Context) error
	HealthCheckTimeout  time.Duration
	HealthCheckInterval time.Duration
}

// Updater queries releases and applies verified updates.
type Updater struct {
	cfg     Config
	opts    Options
	hc      *http.Client
	initErr error
}

// New builds an updater with sane defaults.
func New(cfg Config, opts Options) *Updater {
	if cfg.Repo == "" {
		cfg.Repo = "sad0asc0sh/clivpn"
	}
	if opts.APIBase == "" {
		opts.APIBase = "https://api.github.com"
	}
	if opts.BinaryPath == "" {
		opts.BinaryPath = "/usr/local/bin/clivpn"
	}
	if opts.PanelBinDir == "" {
		opts.PanelBinDir = "/var/lib/clivpn/bin"
	}
	if opts.Smoke == nil {
		opts.Smoke = defaultSmoke
	}
	if opts.Restart == nil {
		opts.Restart = func() error { return exec.Command("systemctl", "restart", "clivpn").Run() }
	}
	if opts.ServiceActive == nil {
		opts.ServiceActive = func() bool { return exec.Command("systemctl", "is-active", "--quiet", "clivpn").Run() == nil }
	}
	if opts.HealthCheckTimeout <= 0 {
		opts.HealthCheckTimeout = defaultHealthWait
	}
	if opts.HealthCheckInterval <= 0 {
		opts.HealthCheckInterval = 200 * time.Millisecond
	}

	var initErr error
	hc := opts.HTTPClient
	if hc == nil {
		tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12}
		if strings.TrimSpace(opts.PinSHA256) != "" {
			pins := normalizePins(opts.PinSHA256)
			tlsCfg.InsecureSkipVerify = true
			tlsCfg.VerifyPeerCertificate = func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
				if len(rawCerts) == 0 {
					return errors.New("no peer certificate")
				}
				sum := sha256.Sum256(rawCerts[0])
				got := hex.EncodeToString(sum[:])
				for _, p := range pins {
					if subtle.ConstantTimeCompare([]byte(got), []byte(p)) == 1 {
						return nil
					}
				}
				return errors.New("certificate pin mismatch")
			}
		}
		tr := &http.Transport{TLSClientConfig: tlsCfg}
		if strings.TrimSpace(cfg.ProxyURL) != "" {
			u, err := url.Parse(strings.TrimSpace(cfg.ProxyURL))
			if err != nil || u.Scheme == "" || u.Host == "" {
				initErr = fmt.Errorf("invalid updater proxy URL %q", cfg.ProxyURL)
			} else {
				tr.Proxy = http.ProxyURL(u)
			}
		}
		hc = &http.Client{Timeout: 120 * time.Second, Transport: tr}
	}
	return &Updater{cfg: cfg, opts: opts, hc: hc, initErr: initErr}
}

func normalizePins(raw string) []string {
	var out []string
	for _, part := range strings.Split(raw, ",") {
		p := strings.ToLower(strings.TrimSpace(part))
		p = strings.TrimPrefix(p, "sha256:")
		p = strings.ReplaceAll(p, ":", "")
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}

func (u *Updater) getJSON(ctx context.Context, path string, out any) error {
	if u.initErr != nil {
		return u.initErr
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(u.opts.APIBase, "/")+path, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	req.Header.Set("User-Agent", "clivpn-updater")
	if tok := u.cfg.ResolveToken(); tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}
	resp, err := u.hc.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		return githubAPIError(path, resp, body)
	}
	return json.Unmarshal(body, out)
}

// githubAPIError turns GitHub's status into an actionable, secret-free error. Only the
// structured message and rate-limit headers are used; the raw body is never echoed.
func githubAPIError(path string, resp *http.Response, body []byte) error {
	var apiErr struct {
		Message string `json:"message"`
	}
	_ = json.Unmarshal(body, &apiErr)
	detail := ""
	if msg := strings.TrimSpace(apiErr.Message); msg != "" {
		detail = ": " + msg
	}
	limitInfo := ""
	if remaining := resp.Header.Get("X-RateLimit-Remaining"); remaining != "" {
		limitInfo = " (rate limit remaining=" + remaining
		if reset := resp.Header.Get("X-RateLimit-Reset"); reset != "" {
			if sec, err := strconv.ParseInt(reset, 10, 64); err == nil {
				limitInfo += ", resets=" + time.Unix(sec, 0).UTC().Format(time.RFC3339)
			}
		}
		limitInfo += ")"
	}
	hint := ""
	switch resp.StatusCode {
	case http.StatusForbidden, http.StatusTooManyRequests:
		hint = "; set update.token_env (for example GITHUB_TOKEN) or update.token_file to raise the GitHub API limit"
	}
	return fmt.Errorf("github api %s: HTTP %d%s%s%s", path, resp.StatusCode, detail, limitInfo, hint)
}

// LatestRelease fetches releases/latest.
func (u *Updater) LatestRelease(ctx context.Context) (Release, error) {
	var r Release
	err := u.getJSON(ctx, "/repos/"+u.cfg.Repo+"/releases/latest", &r)
	return r, err
}

// ReleaseByTag fetches releases/tags/<tag>.
func (u *Updater) ReleaseByTag(ctx context.Context, tag string) (Release, error) {
	var r Release
	err := u.getJSON(ctx, "/repos/"+u.cfg.Repo+"/releases/tags/"+tag, &r)
	return r, err
}

// Check resolves the target release (latest, or a pinned tag) and reports
// whether it is newer than current.
func (u *Updater) Check(ctx context.Context, current, pinnedTag string) (Release, bool, error) {
	if u.initErr != nil {
		return Release{}, false, u.initErr
	}
	var rel Release
	var err error
	if pinnedTag != "" {
		rel, err = u.ReleaseByTag(ctx, pinnedTag)
	} else {
		rel, err = u.LatestRelease(ctx)
	}
	if err != nil {
		return Release{}, false, err
	}
	return rel, CompareVersions(current, rel.TagName) < 0, nil
}

func (u *Updater) downloadSmallText(ctx context.Context, dlURL string, maxBytes int64) (string, error) {
	if u.initErr != nil {
		return "", u.initErr
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, dlURL, nil)
	if err != nil {
		return "", err
	}
	resp, err := u.hc.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("download %s: HTTP %d", dlURL, resp.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxBytes))
	if err != nil {
		return "", err
	}
	return string(b), nil
}

func (u *Updater) downloadAndHashToFile(ctx context.Context, dlURL, dir, pattern string) (tmpPath string, gotHex string, err error) {
	if u.initErr != nil {
		return "", "", u.initErr
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, dlURL, nil)
	if err != nil {
		return "", "", err
	}
	resp, err := u.hc.Do(req)
	if err != nil {
		return "", "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", "", fmt.Errorf("download %s: HTTP %d", dlURL, resp.StatusCode)
	}
	f, err := os.CreateTemp(dir, pattern)
	if err != nil {
		return "", "", err
	}
	path := f.Name()
	cleanup := func(e error) (string, string, error) {
		f.Close()
		_ = os.Remove(path)
		return "", "", e
	}
	h := sha256.New()
	if _, err := io.Copy(io.MultiWriter(f, h), io.LimitReader(resp.Body, maxArtifactBytes)); err != nil {
		return cleanup(err)
	}
	if err := f.Chmod(0o755); err != nil {
		return cleanup(err)
	}
	if err := f.Sync(); err != nil {
		return cleanup(err)
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(path)
		return "", "", err
	}
	return path, hex.EncodeToString(h.Sum(nil)), nil
}

// ParseExpectedChecksum extracts the SHA-256 hex digest for assetName from a
// SHA256SUMS manifest (handling optional leading '*' binary mode markers).
func ParseExpectedChecksum(sumsContent, assetName string) (string, error) {
	for _, line := range strings.Split(sumsContent, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		name := strings.TrimPrefix(fields[1], "*")
		if name != assetName {
			continue
		}
		rawHex := strings.ToLower(strings.TrimSpace(fields[0]))
		b, err := hex.DecodeString(rawHex)
		if err != nil || len(b) != sha256.Size {
			return "", fmt.Errorf("SHA256SUMS has malformed digest for %s", assetName)
		}
		return rawHex, nil
	}
	return "", fmt.Errorf("SHA256SUMS has no entry for %s", assetName)
}

// VerifyChecksum checks the downloaded file against SHA256SUMS content.
// It returns the expected hex digest. Any mismatch or missing entry is a hard abort.
func VerifyChecksum(fileBytes []byte, sumsContent string, assetName string) (string, error) {
	expected, err := ParseExpectedChecksum(sumsContent, assetName)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(fileBytes)
	actual := hex.EncodeToString(sum[:])
	if subtle.ConstantTimeCompare([]byte(actual), []byte(expected)) != 1 {
		return "", fmt.Errorf("checksum mismatch for %s: expected %s, got %s", assetName, expected, actual)
	}
	return expected, nil
}

func acquireUpdateLock(lockPath string) (func(), error) {
	if err := os.MkdirAll(filepath.Dir(lockPath), 0o755); err != nil {
		return nil, err
	}
	for attempt := 0; attempt < 2; attempt++ {
		f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err == nil {
			_, _ = fmt.Fprintf(f, "pid=%d at=%s\n", os.Getpid(), time.Now().UTC().Format(time.RFC3339))
			_ = f.Close()
			return func() { _ = os.Remove(lockPath) }, nil
		}
		if os.IsExist(err) {
			if info, serr := os.Stat(lockPath); serr == nil && time.Since(info.ModTime()) > staleUpdateLock {
				_ = os.Remove(lockPath)
				continue
			}
			return nil, fmt.Errorf("another update is already in progress (%s)", lockPath)
		}
		return nil, err
	}
	return nil, fmt.Errorf("failed to acquire update lock %s", lockPath)
}

func copyFileAtomic(src, dst string, mode os.FileMode) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(dst), "."+filepath.Base(dst)+".copy-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := func(e error) error {
		tmp.Close()
		_ = os.Remove(tmpPath)
		return e
	}
	if _, err := io.Copy(tmp, in); err != nil {
		return cleanup(err)
	}
	if err := tmp.Chmod(mode); err != nil {
		return cleanup(err)
	}
	if err := tmp.Sync(); err != nil {
		return cleanup(err)
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	if err := os.Rename(tmpPath, dst); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	return nil
}

// WriteDirSHA256SUMS generates an atomic SHA256SUMS manifest covering all
// clivpn-* binaries currently staged inside dir.
func WriteDirSHA256SUMS(dir string) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	var b strings.Builder
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !strings.HasPrefix(name, "clivpn-") || strings.HasSuffix(name, ".tmp") || strings.HasSuffix(name, ".bak") {
			continue
		}
		p := filepath.Join(dir, name)
		f, err := os.Open(p)
		if err != nil {
			continue
		}
		h := sha256.New()
		_, cerr := io.Copy(h, f)
		_ = f.Close()
		if cerr != nil {
			continue
		}
		fmt.Fprintf(&b, "%s  %s\n", hex.EncodeToString(h.Sum(nil)), name)
	}
	tmp, err := os.CreateTemp(dir, ".SHA256SUMS-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	if _, err := io.WriteString(tmp, b.String()); err != nil {
		tmp.Close()
		_ = os.Remove(tmpPath)
		return err
	}
	_ = tmp.Chmod(0o644)
	_ = tmp.Sync()
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	return os.Rename(tmpPath, filepath.Join(dir, "SHA256SUMS"))
}

// Apply downloads, verifies and atomically installs the release binary for
// runtime.GOARCH, running pre-swap smoke validation, atomic backup, and
// automatic rollback if restart or post-restart health verification fails.
func (u *Updater) Apply(ctx context.Context, rel Release) error {
	if u.initErr != nil {
		return u.initErr
	}
	arch := runtime.GOARCH
	assetName := "clivpn-linux-" + arch
	asset := rel.Asset(assetName)
	if asset == nil {
		return fmt.Errorf("release %s has no asset %s", rel.TagName, assetName)
	}
	sumsAsset := rel.Asset("SHA256SUMS")
	if sumsAsset == nil {
		return fmt.Errorf("release %s has no SHA256SUMS asset", rel.TagName)
	}

	dir := filepath.Dir(u.opts.BinaryPath)
	unlock, err := acquireUpdateLock(filepath.Join(dir, ".clivpn-update.lock"))
	if err != nil {
		return err
	}
	defer unlock()

	sums, err := u.downloadSmallText(ctx, sumsAsset.BrowserDownloadURL, maxSumsBytes)
	if err != nil {
		return fmt.Errorf("download SHA256SUMS: %w", err)
	}
	expectedHex, err := ParseExpectedChecksum(sums, assetName)
	if err != nil {
		return err
	}

	stagedBin, actualHex, err := u.downloadAndHashToFile(ctx, asset.BrowserDownloadURL, dir, ".clivpn-stage-"+arch+"-*")
	if err != nil {
		return fmt.Errorf("download binary: %w", err)
	}
	defer os.Remove(stagedBin)

	if subtle.ConstantTimeCompare([]byte(actualHex), []byte(expectedHex)) != 1 {
		return fmt.Errorf("checksum mismatch for %s: expected %s, got %s", assetName, expectedHex, actualHex)
	}

	// Pre-swap smoke validation: live binary has not been replaced yet.
	if err := u.opts.Smoke(stagedBin); err != nil {
		return fmt.Errorf("pre-swap smoke check failed (live binary untouched / rolled back): %w", err)
	}

	// Atomic backup of current live binary if present.
	bak := u.opts.BinaryPath + ".bak"
	hasBackup := false
	if _, err := os.Stat(u.opts.BinaryPath); err == nil {
		if err := copyFileAtomic(u.opts.BinaryPath, bak, 0o755); err != nil {
			return fmt.Errorf("backup current binary: %w", err)
		}
		hasBackup = true
	}

	if err := os.Rename(stagedBin, u.opts.BinaryPath); err != nil {
		return fmt.Errorf("atomic replace: %w", err)
	}

	rollbackBinary := func(cause error) error {
		if !hasBackup {
			return fmt.Errorf("%w (no previous binary backup to restore)", cause)
		}
		if rerr := copyFileAtomic(bak, u.opts.BinaryPath, 0o755); rerr != nil {
			return fmt.Errorf("%w (rollback restore failed: %v)", cause, rerr)
		}
		if u.opts.PanelMode {
			_ = copyFileAtomic(u.opts.BinaryPath, filepath.Join(u.opts.PanelBinDir, "clivpn-"+arch), 0o755)
			_ = WriteDirSHA256SUMS(u.opts.PanelBinDir)
		}
		if err := u.opts.Restart(); err != nil {
			return fmt.Errorf("%w (binary rolled back, restart failed: %v)", cause, err)
		}
		return fmt.Errorf("%w (rolled back)", cause)
	}

	// Panel mode: publish the verified binary + SHA256SUMS for remote nodes.
	if u.opts.PanelMode {
		_ = os.MkdirAll(u.opts.PanelBinDir, 0o755)
		_ = copyFileAtomic(u.opts.BinaryPath, filepath.Join(u.opts.PanelBinDir, "clivpn-"+arch), 0o755)
		_ = WriteDirSHA256SUMS(u.opts.PanelBinDir)
	}

	wasActive := u.opts.ServiceActive()
	if wasActive {
		if err := u.opts.Restart(); err != nil {
			return rollbackBinary(fmt.Errorf("service restart failed after upgrade: %w", err))
		}
	}

	if u.opts.HealthCheck != nil || wasActive {
		if err := u.verifyPostUpgradeHealth(ctx); err != nil {
			return rollbackBinary(fmt.Errorf("post-upgrade health check failed: %w", err))
		}
	}
	return nil
}

func (u *Updater) verifyPostUpgradeHealth(ctx context.Context) error {
	deadline := time.Now().Add(u.opts.HealthCheckTimeout)
	var lastErr error
	for {
		if u.opts.HealthCheck != nil {
			hctx, cancel := context.WithTimeout(ctx, u.opts.HealthCheckTimeout)
			err := u.opts.HealthCheck(hctx)
			cancel()
			if err == nil {
				return nil
			}
			lastErr = err
		} else {
			if u.opts.ServiceActive() {
				return nil
			}
			lastErr = errors.New("service not active after restart")
		}
		if time.Now().After(deadline) {
			return lastErr
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(u.opts.HealthCheckInterval):
		}
	}
}

func defaultSmoke(path string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, path, "version").CombinedOutput()
	if err != nil {
		return fmt.Errorf("%v: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

// --- update cache (for the menu badge & auto_check) ---

// Cache is the cached latest-release info shown as a menu badge.
type Cache struct {
	TagName   string    `json:"tag_name"`
	HTMLURL   string    `json:"html_url"`
	CheckedAt time.Time `json:"checked_at"`
}

// DefaultCachePath is where the cached release info lives.
const DefaultCachePath = "/var/lib/clivpn/update_cache.json"

// SaveCache writes the cache file (best effort).
func SaveCache(path string, c Cache) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	b, _ := json.Marshal(c)
	return os.WriteFile(path, b, 0o644)
}

// LoadCache reads the cache file (zero value when absent/invalid).
func LoadCache(path string) Cache {
	var c Cache
	b, err := os.ReadFile(path)
	if err == nil {
		_ = json.Unmarshal(b, &c)
	}
	return c
}
