// Package updater implements an atomic, SHA-256-verified self-updater backed
// by GitHub Releases. It never touches 3x-ui or Xray.
package updater

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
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
)

// Config mirrors the update: section of config.yaml.
type Config struct {
	Repo      string `yaml:"repo"`
	ProxyURL  string `yaml:"proxy_url,omitempty"`
	AutoCheck bool   `yaml:"auto_check"`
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

// CompareVersions compares semantic versions (v1.0.0 vs v1.1.0). It returns
// -1 if a < b, 0 if equal, +1 if a > b. Pre-release suffixes are ignored for
// ordering simplicity (numeric core comparison).
func CompareVersions(a, b string) int {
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
	HTTPClient    *http.Client
	APIBase       string // default https://api.github.com
	BinaryPath    string // default /usr/local/bin/clivpn
	PanelBinDir   string // default /var/lib/clivpn/bin
	PanelMode     bool   // also publish into PanelBinDir
	Smoke         func(path string) error
	Restart       func() error
	ServiceActive func() bool
}

// Updater queries releases and applies verified updates.
type Updater struct {
	cfg  Config
	opts Options
	hc   *http.Client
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
	hc := opts.HTTPClient
	if hc == nil {
		tr := &http.Transport{}
		if cfg.ProxyURL != "" {
			if u, err := url.Parse(cfg.ProxyURL); err == nil {
				tr.Proxy = http.ProxyURL(u)
			}
		}
		hc = &http.Client{Timeout: 120 * time.Second, Transport: tr}
	}
	return &Updater{cfg: cfg, opts: opts, hc: hc}
}

func (u *Updater) getJSON(ctx context.Context, path string, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(u.opts.APIBase, "/")+path, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	resp, err := u.hc.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("github api %s: HTTP %d", path, resp.StatusCode)
	}
	return json.Unmarshal(body, out)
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

// download fetches a URL into dest (a temp file next to the target binary).
func (u *Updater) download(ctx context.Context, dlURL, dest string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, dlURL, nil)
	if err != nil {
		return err
	}
	resp, err := u.hc.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("download %s: HTTP %d", dlURL, resp.StatusCode)
	}
	f, err := os.OpenFile(dest, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = io.Copy(f, io.LimitReader(resp.Body, 256<<20))
	return err
}

// VerifyChecksum checks the downloaded file against SHA256SUMS content.
// It returns the expected hex digest. Any mismatch is a hard abort.
func VerifyChecksum(fileBytes []byte, sumsContent string, assetName string) (string, error) {
	var expected string
	for _, line := range strings.Split(sumsContent, "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 2 && fields[1] == assetName {
			expected = strings.ToLower(fields[0])
			break
		}
	}
	if expected == "" {
		return "", fmt.Errorf("SHA256SUMS has no entry for %s", assetName)
	}
	sum := sha256.Sum256(fileBytes)
	actual := hex.EncodeToString(sum[:])
	if actual != expected {
		return "", fmt.Errorf("checksum mismatch for %s: expected %s, got %s", assetName, expected, actual)
	}
	return expected, nil
}

// Apply downloads, verifies and atomically installs the release binary for
// runtime.GOARCH, with backup + smoke-check + auto-rollback.
func (u *Updater) Apply(ctx context.Context, rel Release) error {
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
	tmpBin := filepath.Join(dir, ".clivpn-update-"+arch+".tmp")
	tmpSums := filepath.Join(dir, ".clivpn-update-SHA256SUMS.tmp")
	defer os.Remove(tmpBin)
	defer os.Remove(tmpSums)

	if err := u.download(ctx, sumsAsset.BrowserDownloadURL, tmpSums); err != nil {
		return fmt.Errorf("download SHA256SUMS: %w", err)
	}
	sums, err := os.ReadFile(tmpSums)
	if err != nil {
		return err
	}
	if err := u.download(ctx, asset.BrowserDownloadURL, tmpBin); err != nil {
		return fmt.Errorf("download binary: %w", err)
	}
	binBytes, err := os.ReadFile(tmpBin)
	if err != nil {
		return err
	}
	if _, err := VerifyChecksum(binBytes, string(sums), assetName); err != nil {
		return err // abort: current binary untouched
	}

	// Backup current binary (best effort if it exists).
	bak := u.opts.BinaryPath + ".bak"
	if cur, err := os.ReadFile(u.opts.BinaryPath); err == nil {
		if err := os.WriteFile(bak, cur, 0o755); err != nil {
			return fmt.Errorf("backup current binary: %w", err)
		}
	}

	if err := os.Chmod(tmpBin, 0o755); err != nil {
		return err
	}
	if err := os.Rename(tmpBin, u.opts.BinaryPath); err != nil {
		return fmt.Errorf("atomic replace: %w", err)
	}

	// Smoke check: the new binary must run. Auto-rollback on failure.
	if err := u.opts.Smoke(u.opts.BinaryPath); err != nil {
		if cur, rerr := os.ReadFile(bak); rerr == nil {
			_ = os.WriteFile(u.opts.BinaryPath, cur, 0o755)
		}
		return fmt.Errorf("smoke check failed (rolled back): %w", err)
	}

	// Panel mode: publish the updated binary for remote-node downloads.
	if u.opts.PanelMode {
		_ = os.MkdirAll(u.opts.PanelBinDir, 0o755)
		if b, err := os.ReadFile(u.opts.BinaryPath); err == nil {
			_ = os.WriteFile(filepath.Join(u.opts.PanelBinDir, "clivpn-"+arch), b, 0o755)
		}
	}

	// Restart the service only when it is active.
	if u.opts.ServiceActive() {
		if err := u.opts.Restart(); err != nil {
			return fmt.Errorf("binary updated but service restart failed: %w", err)
		}
	}
	return nil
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
