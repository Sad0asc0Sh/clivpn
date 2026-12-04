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
		{"v1.1.0-rc1", "v1.1.0", 0},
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
	mux.HandleFunc("/dl/bin", func(w http.ResponseWriter, r *http.Request) { w.Write([]byte(binContent)) })
	mux.HandleFunc("/dl/sums", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "%s  %s\n", hexSum, assetName)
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
	good := hex.EncodeToString(sum[:]) + "  clivpn-linux-amd64\n"
	if _, err := VerifyChecksum(content, good, "clivpn-linux-amd64"); err != nil {
		t.Errorf("valid checksum rejected: %v", err)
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

func TestApplyAtomicSuccess(t *testing.T) {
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
}

func TestApplyRollbackOnSmokeFailure(t *testing.T) {
	srv := mockGitHub(t, "NEW", false)
	defer srv.Close()
	u, binPath, _ := setupApply(t, srv, func(string) error { return errors.New("segfault") })
	rel, _, _ := u.Check(context.Background(), "v1.0.0", "")
	err := u.Apply(context.Background(), rel)
	if err == nil || !strings.Contains(err.Error(), "rolled back") {
		t.Fatalf("expected rollback error, got %v", err)
	}
	got, _ := os.ReadFile(binPath)
	if string(got) != "OLD" {
		t.Errorf("auto-rollback failed: binary = %q", got)
	}
}

func TestApplyAbortOnCorruptedChecksum(t *testing.T) {
	srv := mockGitHub(t, "NEW", true)
	defer srv.Close()
	u, binPath, _ := setupApply(t, srv, func(string) error { return nil })
	rel, _, _ := u.Check(context.Background(), "v1.0.0", "")
	err := u.Apply(context.Background(), rel)
	if err == nil || !strings.Contains(err.Error(), "mismatch") {
		t.Fatalf("expected checksum abort, got %v", err)
	}
	got, _ := os.ReadFile(binPath)
	if string(got) != "OLD" {
		t.Errorf("binary touched despite checksum failure: %q", got)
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
