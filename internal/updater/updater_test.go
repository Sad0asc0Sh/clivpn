package updater

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestCompareVersions(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{
		{"v1.0.0", "v1.1.0", -1},
		{"v1.1.0", "v1.0.0", 1},
		{"v1.0.0", "v1.0.0", 0},
		{"1.0.0", "v1.0.0", 0},
		{"v1.9.0", "v1.10.0", -1},
		{"v2.0.0", "v1.99.99", 1},
		{"v1.0.0", "v1.0.1", -1},
		{"v1.10.0-rc1", "v1.10.0", -1},
		{"v1.10.0", "v1.10.0-rc1", 1},
		{"v1.10.0-rc1", "v1.10.0-rc2", -1},
		{"v1.10.0-alpha.1", "v1.10.0-beta", -1},
	}
	for _, c := range cases {
		if got := CompareVersions(c.a, c.b); got != c.want {
			t.Errorf("CompareVersions(%q,%q)=%d want %d", c.a, c.b, got, c.want)
		}
	}
}

// mockGitHub serves a release plus its binary and SHA256SUMS assets.
func mockGitHub(t *testing.T, binContent string, corruptSums bool) *httptest.Server {
	t.Helper()
	assetName := "clivpn-linux-" + runtime.GOARCH
	sum := sha256.Sum256([]byte(binContent))
	hexSum := hex.EncodeToString(sum[:])
	if corruptSums {
		hexSum = strings.Repeat("0", 64)
	}
	mux := http.NewServeMux()
	var srvURL string
	mux.HandleFunc("/repos/o/r/releases/latest", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, `{"tag_name":"v1.1.0","html_url":"%s/release/v1.1.0","body":"notes","assets":[
			{"name":%q,"browser_download_url":"%s/dl/bin"},
			{"name":"SHA256SUMS","browser_download_url":"%s/dl/sums"}]}`, srvURL, assetName, srvURL, srvURL)
	})
	mux.HandleFunc("/repos/o/r/releases/tags/v1.2.0", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, `{"tag_name":"v1.2.0","assets":[
			{"name":%q,"browser_download_url":"%s/dl/bin"},
			{"name":"SHA256SUMS","browser_download_url":"%s/dl/sums"}]}`, assetName, srvURL, srvURL)
	})
	mux.HandleFunc("/dl/bin", func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte(binContent)) })
	mux.HandleFunc("/dl/sums", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "%s *%s\n", hexSum, assetName)
	})
	srv := httptest.NewServer(mux)
	srvURL = srv.URL
	return srv
}

func TestCheckLatestAndPinned(t *testing.T) {
	srv := mockGitHub(t, "NEW", false)
	defer srv.Close()
	u := New(Config{Repo: "o/r"}, Options{APIBase: srv.URL, HTTPClient: srv.Client()})
	rel, newer, err := u.Check(context.Background(), "v1.0.0", "")
	if err != nil || !newer || rel.TagName != "v1.1.0" {
		t.Fatalf("latest check: rel=%+v newer=%v err=%v", rel, newer, err)
	}
	_, newer, err = u.Check(context.Background(), "v1.1.0", "")
	if err != nil || newer {
		t.Errorf("same version should not be newer: %v %v", newer, err)
	}
	rel, _, err = u.Check(context.Background(), "v1.0.0", "v1.2.0")
	if err != nil || rel.TagName != "v1.2.0" {
		t.Errorf("pinned tag: %+v %v", rel, err)
	}
}

func TestVerifyChecksum(t *testing.T) {
	content := []byte("binary-content")
	sum := sha256.Sum256(content)
	good := strings.ToUpper(hex.EncodeToString(sum[:])) + "  *clivpn-linux-amd64\n"
	if _, err := VerifyChecksum(content, good, "clivpn-linux-amd64"); err != nil {
		t.Errorf("valid checksum with * prefix rejected: %v", err)
	}
	bad := strings.Repeat("f", 64) + "  clivpn-linux-amd64\n"
	if _, err := VerifyChecksum(content, bad, "clivpn-linux-amd64"); err == nil || !strings.Contains(err.Error(), "mismatch") {
		t.Errorf("corrupted checksum not rejected: %v", err)
	}
	if _, err := VerifyChecksum(content, good, "clivpn-linux-arm64"); err == nil {
		t.Error("missing entry should error")
	}
}

func setupApply(t *testing.T, srv *httptest.Server, smoke func(string) error) (*Updater, string, string) {
	t.Helper()
	dir := t.TempDir()
	binPath := filepath.Join(dir, "clivpn")
	if err := os.WriteFile(binPath, []byte("OLD"), 0o755); err != nil {
		t.Fatal(err)
	}
	panelDir := filepath.Join(dir, "panelbin")
	u := New(Config{Repo: "o/r"}, Options{
		APIBase: srv.URL, HTTPClient: srv.Client(),
		BinaryPath: binPath, PanelBinDir: panelDir, PanelMode: true,
		Smoke: smoke, ServiceActive: func() bool { return false },
	})
	return u, binPath, panelDir
}

func TestApplyAtomicSuccessAndPanelSHA256SUMS(t *testing.T) {
	srv := mockGitHub(t, "NEW", false)
	defer srv.Close()
	u, binPath, panelDir := setupApply(t, srv, func(string) error { return nil })
	rel, _, err := u.Check(context.Background(), "v1.0.0", "")
	if err != nil {
		t.Fatal(err)
	}
	if err := u.Apply(context.Background(), rel); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	got, _ := os.ReadFile(binPath)
	if string(got) != "NEW" {
		t.Errorf("binary not replaced: %q", got)
	}
	bak, _ := os.ReadFile(binPath + ".bak")
	if string(bak) != "OLD" {
		t.Errorf("backup wrong: %q", bak)
	}
	pub, err := os.ReadFile(filepath.Join(panelDir, "clivpn-"+runtime.GOARCH))
	if err != nil || string(pub) != "NEW" {
		t.Errorf("panel publish wrong: %q %v", pub, err)
	}
	sumsBytes, err := os.ReadFile(filepath.Join(panelDir, "SHA256SUMS"))
	if err != nil || !strings.Contains(string(sumsBytes), "clivpn-"+runtime.GOARCH) {
		t.Errorf("panel SHA256SUMS not written: %q %v", string(sumsBytes), err)
	}
}

func TestApplyRollbackOnSmokeFailure(t *testing.T) {
	srv := mockGitHub(t, "NEW", false)
	defer srv.Close()
	var smokedPath string
	u, binPath, _ := setupApply(t, srv, func(p string) error {
		smokedPath = p
		return errors.New("segfault")
	})
	rel, _, _ := u.Check(context.Background(), "v1.0.0", "")
	err := u.Apply(context.Background(), rel)
	if err == nil || !strings.Contains(err.Error(), "rolled back") {
		t.Fatalf("expected rollback error, got %v", err)
	}
	if smokedPath == binPath {
		t.Fatalf("smoke check ran AFTER swap (%q == %q); expected pre-swap staging path", smokedPath, binPath)
	}
	got, _ := os.ReadFile(binPath)
	if string(got) != "OLD" {
		t.Errorf("auto-rollback failed: binary = %q", got)
	}
}

func TestApplyRollbackOnPostRestartHealthFailure(t *testing.T) {
	srv := mockGitHub(t, "NEW", false)
	defer srv.Close()
	dir := t.TempDir()
	binPath := filepath.Join(dir, "clivpn")
	_ = os.WriteFile(binPath, []byte("OLD"), 0o755)
	restarts := 0
	u := New(Config{Repo: "o/r"}, Options{
		APIBase: srv.URL, HTTPClient: srv.Client(),
		BinaryPath: binPath, PanelBinDir: filepath.Join(dir, "panelbin"), PanelMode: true,
		Smoke:               func(string) error { return nil },
		ServiceActive:       func() bool { return true },
		Restart:             func() error { restarts++; return nil },
		HealthCheck:         func(context.Context) error { return errors.New("daemon crashed on startup") },
		HealthCheckTimeout:  30 * time.Millisecond,
		HealthCheckInterval: 5 * time.Millisecond,
	})
	rel, _, _ := u.Check(context.Background(), "v1.0.0", "")
	err := u.Apply(context.Background(), rel)
	if err == nil || !strings.Contains(err.Error(), "rolled back") {
		t.Fatalf("expected post-restart rollback error, got %v", err)
	}
	if restarts != 2 {
		t.Fatalf("expected 2 restarts (upgrade + rollback), got %d", restarts)
	}
	got, _ := os.ReadFile(binPath)
	if string(got) != "OLD" {
		t.Fatalf("expected binary rolled back to OLD, got %q", got)
	}
}

func TestApplyAbortOnMissingOrCorruptedChecksumAndLockAndBadProxy(t *testing.T) {
	srv := mockGitHub(t, "NEW", true)
	defer srv.Close()
	u, binPath, _ := setupApply(t, srv, func(string) error { return nil })
	rel, _, _ := u.Check(context.Background(), "v1.0.0", "")
	if err := u.Apply(context.Background(), rel); err == nil || !strings.Contains(err.Error(), "mismatch") {
		t.Fatalf("expected checksum abort, got %v", err)
	}
	if got, _ := os.ReadFile(binPath); string(got) != "OLD" {
		t.Fatalf("binary touched despite checksum failure: %q", got)
	}

	// Missing SHA256SUMS asset must abort.
	relNoSums := Release{
		TagName: "v1.1.0",
		Assets:  []Asset{{Name: "clivpn-linux-" + runtime.GOARCH, BrowserDownloadURL: srv.URL + "/dl/bin"}},
	}
	if err := u.Apply(context.Background(), relNoSums); err == nil || !strings.Contains(err.Error(), "no SHA256SUMS") {
		t.Fatalf("expected missing SHA256SUMS error, got %v", err)
	}

	// Concurrent lock file prevents simultaneous Apply.
	lockPath := filepath.Join(filepath.Dir(binPath), ".clivpn-update.lock")
	_ = os.WriteFile(lockPath, []byte("locked"), 0o600)
	if err := u.Apply(context.Background(), rel); err == nil || !strings.Contains(err.Error(), "already in progress") {
		t.Fatalf("expected lock conflict error, got %v", err)
	}
	_ = os.Remove(lockPath)

	// Invalid ProxyURL surfaces error cleanly.
	bad := New(Config{ProxyURL: "://bad"}, Options{})
	if _, _, err := bad.Check(context.Background(), "v1.0.0", ""); err == nil {
		t.Fatal("expected error for invalid ProxyURL")
	}
}

func TestCacheRoundTrip(t *testing.T) {
	p := filepath.Join(t.TempDir(), "cache.json")
	if err := SaveCache(p, Cache{TagName: "v1.2.0", HTMLURL: "u"}); err != nil {
		t.Fatal(err)
	}
	c := LoadCache(p)
	if c.TagName != "v1.2.0" {
		t.Errorf("cache = %+v", c)
	}
	if z := LoadCache(filepath.Join(t.TempDir(), "absent.json")); z.TagName != "" {
		t.Errorf("absent cache should be zero: %+v", z)
	}
}

func TestUpdaterTokenResolutionPrecedence(t *testing.T) {
	t.Setenv("CLIVPN_TEST_GH_TOKEN", "env-token")
	cfg := Config{Token: "inline", TokenEnv: "CLIVPN_TEST_GH_TOKEN"}
	if got := cfg.ResolveToken(); got != "env-token" {
		t.Fatalf("env must win: %q", got)
	}
	cfg.TokenEnv = ""
	if got := cfg.ResolveToken(); got != "inline" {
		t.Fatalf("inline fallback: %q", got)
	}
	file := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(file, []byte("file-token\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg.TokenFile = file
	if got := cfg.ResolveToken(); got != "file-token" {
		t.Fatalf("file must beat inline: %q", got)
	}
}

func TestGitHubAPIErrorIsActionableAndSecretFree(t *testing.T) {
	const token = "ghp_supersecrettoken123"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.Header.Get("Authorization"); got != "Bearer "+token {
			t.Errorf("Authorization = %q", got)
		}
		if r.Header.Get("User-Agent") == "" || r.Header.Get("X-GitHub-Api-Version") == "" {
			t.Error("missing explicit GitHub headers")
		}
		w.Header().Set("X-RateLimit-Remaining", "0")
		w.Header().Set("X-RateLimit-Reset", "1893456000")
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"message":"API rate limit exceeded for 203.0.113.9","documentation_url":"https://docs.github.com"}`))
	}))
	defer srv.Close()
	u := New(Config{Repo: "o/r", Token: token}, Options{APIBase: srv.URL, HTTPClient: srv.Client()})
	_, err := u.LatestRelease(context.Background())
	if err == nil {
		t.Fatal("expected an error")
	}
	msg := err.Error()
	if !strings.Contains(msg, "HTTP 403") || !strings.Contains(msg, "rate limit") ||
		!strings.Contains(msg, "remaining=0") || !strings.Contains(msg, "GITHUB_TOKEN") {
		t.Fatalf("error is not actionable: %s", msg)
	}
	if strings.Contains(msg, token) {
		t.Fatalf("error leaked the token: %s", msg)
	}
}
