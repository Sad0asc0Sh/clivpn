package endpoint

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

func testTokenHash(tok string) string {
	s := sha256.Sum256([]byte(tok))
	return hex.EncodeToString(s[:])
}

func TestAllowlistRejectsUnsafeDestinations(t *testing.T) {
	bad := []struct {
		name              string
		entry             AllowlistEntry
		allowLoopbackHTTP bool
	}{
		{"empty_id", AllowlistEntry{BaseURL: "https://bench.example.com"}, false},
		{"http_remote", AllowlistEntry{EndpointID: "ep1", BaseURL: "http://bench.example.com"}, true},
		{"userinfo", AllowlistEntry{EndpointID: "ep1", BaseURL: "https://user:pass@bench.example.com"}, false},
		{"query_string", AllowlistEntry{EndpointID: "ep1", BaseURL: "https://bench.example.com?proxy=1"}, false},
		{"non_root_path", AllowlistEntry{EndpointID: "ep1", BaseURL: "https://bench.example.com/proxy"}, false},
		{"metadata_ip", AllowlistEntry{EndpointID: "ep1", BaseURL: "https://169.254.169.254"}, false},
		{"metadata_host", AllowlistEntry{EndpointID: "ep1", BaseURL: "https://metadata.google.internal"}, false},
		{"unspecified", AllowlistEntry{EndpointID: "ep1", BaseURL: "https://0.0.0.0"}, false},
	}
	for _, tc := range bad {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := NewAllowlist([]AllowlistEntry{tc.entry}, tc.allowLoopbackHTTP); err == nil {
				t.Fatalf("expected error for unsafe allowlist entry %+v", tc.entry)
			}
		})
	}

	al, err := NewAllowlist([]AllowlistEntry{
		{EndpointID: "ep-https", BaseURL: "https://bench.example.com:8443"},
		{EndpointID: "ep-local", BaseURL: "http://127.0.0.1:9090"},
	}, true)
	if err != nil {
		t.Fatalf("valid allowlist failed: %v", err)
	}
	if _, _, err := al.Resolve("unknown-ep", PathRTT); err == nil {
		t.Fatal("expected rejection for unknown endpoint_id")
	}
	if _, _, err := al.Resolve("ep-https", "/etc/passwd"); err == nil {
		t.Fatal("expected rejection for arbitrary filesystem path")
	}
	if _, _, err := al.Resolve("ep-https", "/proxy/http://evil.com"); err == nil {
		t.Fatal("expected rejection for arbitrary proxy path")
	}
	u, _, err := al.Resolve("ep-https", PathDownload)
	if err != nil || u.String() != "https://bench.example.com:8443/bench/v1/download" {
		t.Fatalf("unexpected resolved URL: %v err=%v", u, err)
	}
}

func TestNoRedirectClientBlocksRedirects(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("secret"))
	}))
	defer target.Close()

	redirector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL, http.StatusFound)
	}))
	defer redirector.Close()

	hc := NoRedirectClient(redirector.Client())
	_, err := hc.Get(redirector.URL)
	if err == nil || !errors.Is(err, ErrRedirectForbidden) {
		t.Fatalf("expected ErrRedirectForbidden, got %v", err)
	}
}

func TestControlledEndpointAuthDownloadUploadAndBudgets(t *testing.T) {
	const token = "ep-secret-token-123"
	now := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)
	srv, err := NewServer(Config{
		EndpointID:       "ep-1",
		TokenHashes:      []string{testTokenHash(token)},
		MaxConcurrency:   2,
		MaxDownloadBytes: 64 * 1024,
		MaxUploadBytes:   32 * 1024,
		DailyBudgetBytes: 80 * 1024,
		RateLimitPerMin:  30,
		Now:              func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	ts := httptest.NewTLSServer(srv.Handler())
	defer ts.Close()
	hc := NoRedirectClient(ts.Client())

	// 1. Unauthenticated request rejected.
	req, _ := http.NewRequest(http.MethodGet, ts.URL+PathRTT, nil)
	resp, err := hc.Do(req)
	if err != nil {
		t.Fatalf("do unauth: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", resp.StatusCode)
	}

	// 2. Arbitrary path rejected with 404.
	req, _ = http.NewRequest(http.MethodGet, ts.URL+"/etc/passwd", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err = hc.Do(req)
	if err != nil {
		t.Fatalf("do 404: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 for unknown path, got %d", resp.StatusCode)
	}

	// 3. Download exact bytes and verify size cap.
	req, _ = http.NewRequest(http.MethodGet, ts.URL+PathDownload+"?bytes=40960", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err = hc.Do(req)
	if err != nil {
		t.Fatalf("download: %v", err)
	}
	dlBody, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || len(dlBody) != 40960 {
		t.Fatalf("expected 200 and 40960 bytes, got status=%d len=%d", resp.StatusCode, len(dlBody))
	}

	// Over MaxDownloadBytes -> 400.
	req, _ = http.NewRequest(http.MethodGet, ts.URL+PathDownload+"?bytes=65537", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	resp, _ = hc.Do(req)
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 over max_download_bytes, got %d", resp.StatusCode)
	}

	// 4. Upload exact byte count (discarded in memory, zero disk storage) & limit enforcement.
	payload := bytes.Repeat([]byte("A"), 20480)
	req, _ = http.NewRequest(http.MethodPost, ts.URL+PathUpload, bytes.NewReader(payload))
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err = hc.Do(req)
	if err != nil {
		t.Fatalf("upload: %v", err)
	}
	var upRes struct {
		OK            bool  `json:"ok"`
		ReceivedBytes int64 `json:"received_bytes"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&upRes)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !upRes.OK || upRes.ReceivedBytes != 20480 {
		t.Fatalf("expected 200 received_bytes=20480, got status=%d %+v", resp.StatusCode, upRes)
	}

	// Oversized upload -> 413 Request Entity Too Large.
	bigPayload := bytes.Repeat([]byte("B"), 32*1024+512)
	req, _ = http.NewRequest(http.MethodPost, ts.URL+PathUpload, bytes.NewReader(bigPayload))
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err = hc.Do(req)
	if err != nil {
		t.Fatalf("oversized upload: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413 for oversized upload, got %d", resp.StatusCode)
	}

	// 5. Daily budget exhaustion (40960 + 20480 = 61440 used of 81920; requesting 30000 more -> 429).
	req, _ = http.NewRequest(http.MethodGet, ts.URL+PathDownload+"?bytes=30000", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	resp, _ = hc.Do(req)
	resp.Body.Close()
	if resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("expected 429 on daily budget exhaustion, got %d", resp.StatusCode)
	}

	m := srv.Metrics()
	if m.TotalDownloadBytes != 40960 || m.TotalUploadBytes != 20480 || m.RejectedAuth != 1 || m.RejectedBudget != 1 {
		t.Fatalf("unexpected server metrics: %+v", m)
	}
}

func TestControlledEndpointConcurrencyRateLimitAndCancel(t *testing.T) {
	const token = "conc-token"
	srv, err := NewServer(Config{
		EndpointID:       "ep-conc",
		TokenHashes:      []string{testTokenHash(token)},
		MaxConcurrency:   1,
		MaxDownloadBytes: 10 << 20,
		MaxUploadBytes:   1 << 20,
		DailyBudgetBytes: 50 << 20,
		RateLimitPerMin:  5,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	// Simulate an active upload holding the concurrency semaphore while a second request arrives.
	blockCh := make(chan struct{})
	started := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		pr, pw := io.Pipe()
		req := httptest.NewRequest(http.MethodPost, PathUpload, pr)
		req.Header.Set("Authorization", "Bearer "+token)
		rec := httptest.NewRecorder()
		go func() {
			_, _ = pw.Write([]byte("hello"))
			close(started)
			<-blockCh
			_ = pw.Close()
		}()
		srv.Handler().ServeHTTP(rec, req)
	}()

	<-started
	req2 := httptest.NewRequest(http.MethodGet, PathDownload+"?bytes=1024", nil)
	req2.Header.Set("Authorization", "Bearer "+token)
	rec2 := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 when concurrency slot full, got %d", rec2.Code)
	}
	close(blockCh)
	wg.Wait()

	// Cancel a download context mid-stream and ensure server exits cleanly.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	reqCancel := httptest.NewRequest(http.MethodGet, PathDownload+"?bytes=1048576", nil).WithContext(ctx)
	reqCancel.Header.Set("Authorization", "Bearer "+token)
	recCancel := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recCancel, reqCancel)

	// Exhaust per-client rate limit (5/min: already used 3 so far).
	var got429 bool
	for i := 0; i < 6; i++ {
		r := httptest.NewRequest(http.MethodGet, PathRTT, nil)
		r.Header.Set("Authorization", "Bearer "+token)
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, r)
		if rec.Code == http.StatusTooManyRequests && strings.Contains(rec.Body.String(), "rate_limit_exceeded") {
			got429 = true
			break
		}
	}
	if !got429 {
		t.Fatal("expected 429 rate_limit_exceeded")
	}
}
