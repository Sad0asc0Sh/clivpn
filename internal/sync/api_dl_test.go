package sync

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestArchBinaryDownloadAuthAndFallback(t *testing.T) {
	binDir := t.TempDir()
	amd64Path := filepath.Join(binDir, "clivpn-amd64")
	if err := os.WriteFile(amd64Path, []byte("AMD64-BINARY"), 0o755); err != nil {
		t.Fatal(err)
	}
	api := &PanelAPI{
		Tokens: map[string]string{"tok-1": "node-1"},
		BinDir: binDir,
	}
	srv := httptest.NewServer(api.Handler())
	defer srv.Close()

	get := func(path, auth string) *http.Response {
		req, _ := http.NewRequest("GET", srv.URL+path, nil)
		if auth != "" {
			req.Header.Set("Authorization", "Bearer "+auth)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		return resp
	}

	// Unauthorized without token.
	resp := get("/dl/clivpn-amd64", "")
	if resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("no token: status = %d", resp.StatusCode)
	}
	resp.Body.Close()

	// Bearer token serves the per-arch binary.
	resp = get("/dl/clivpn-amd64", "tok-1")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("bearer: status = %d", resp.StatusCode)
	}
	buf := make([]byte, 64)
	n, _ := resp.Body.Read(buf)
	resp.Body.Close()
	if string(buf[:n]) != "AMD64-BINARY" {
		t.Errorf("body = %q", buf[:n])
	}

	// Query-string ?token= must be rejected (401) to prevent secret leakage in logs.
	resp = get("/dl/clivpn-amd64?token=tok-1", "")
	if resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("query token must be rejected: status = %d", resp.StatusCode)
	}
	resp.Body.Close()

	// Unauthenticated /dl/clivpn must also be rejected (401).
	resp = get("/dl/clivpn", "")
	if resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("unauthenticated /dl/clivpn must be rejected: status = %d", resp.StatusCode)
	}
	resp.Body.Close()

	// Wrong token rejected.
	resp = get("/dl/clivpn-arm64", "bad")
	if resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("bad token: status = %d", resp.StatusCode)
	}
	resp.Body.Close()

	// arm64 absent and (on amd64 hosts) no matching fallback -> 404.
	if runtime.GOARCH == "amd64" {
		resp = get("/dl/clivpn-arm64", "tok-1")
		if resp.StatusCode != http.StatusNotFound {
			t.Errorf("missing arm64: status = %d", resp.StatusCode)
		}
		resp.Body.Close()
	}
}

func TestArchBinaryFallbackToRunningBinary(t *testing.T) {
	if runtime.GOARCH != "amd64" {
		t.Skip("fallback test assumes amd64 host")
	}
	exe := filepath.Join(t.TempDir(), "running-binary")
	if err := os.WriteFile(exe, []byte("RUNNING"), 0o755); err != nil {
		t.Fatal(err)
	}
	api := &PanelAPI{
		Tokens:     map[string]string{"tok": "n"},
		BinDir:     t.TempDir(), // empty: no per-arch file
		BinaryPath: exe,
	}
	srv := httptest.NewServer(api.Handler())
	defer srv.Close()
	req, _ := http.NewRequest("GET", srv.URL+"/dl/clivpn-amd64", nil)
	req.Header.Set("Authorization", "Bearer tok")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("fallback status = %d", resp.StatusCode)
	}
	buf := make([]byte, 32)
	n, _ := resp.Body.Read(buf)
	if string(buf[:n]) != "RUNNING" {
		t.Errorf("fallback body = %q", buf[:n])
	}
}
