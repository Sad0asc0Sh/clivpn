package endpoint

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

type countingReader struct {
	rem  int64
	read atomic.Int64
}

func (c *countingReader) Read(p []byte) (int, error) {
	if c.rem <= 0 {
		return 0, io.EOF
	}
	if int64(len(p)) > c.rem {
		p = p[:c.rem]
	}
	for i := range p {
		p[i] = 'Z'
	}
	c.rem -= int64(len(p))
	c.read.Add(int64(len(p)))
	return len(p), nil
}

func TestSecurity_TransportProxyIsolationAndUploadBudgetCapBeforeConsume(t *testing.T) {
	t.Run("default_client_disables_ambient_env_proxy", func(t *testing.T) {
		t.Setenv("HTTPS_PROXY", "http://127.0.0.1:9999")
		hc := NoRedirectClient(nil)
		tr, ok := hc.Transport.(*http.Transport)
		if !ok || tr == nil {
			t.Fatalf("NoRedirectClient(nil) must configure an explicit *http.Transport with Proxy=nil, got %T", hc.Transport)
		}
		if tr.Proxy != nil {
			req, _ := http.NewRequest(http.MethodGet, "https://bench.example.com/bench/v1/rtt", nil)
			if p, _ := tr.Proxy(req); p != nil {
				t.Fatalf("benchmark transport unexpectedly inherited ambient env proxy %v", p)
			}
		}
	})

	t.Run("resolved_ip_blocks_metadata_linklocal_unspecified_and_private", func(t *testing.T) {
		blocked := []string{"169.254.169.254", "fd00:ec2::254", "169.254.1.2", "fe80::1", "0.0.0.0", "::", "224.0.0.1"}
		for _, ipStr := range blocked {
			if err := ValidateResolvedIP(net.ParseIP(ipStr), true, true); err == nil {
				t.Fatalf("expected ValidateResolvedIP to block %s", ipStr)
			}
		}
		if err := ValidateResolvedIP(net.ParseIP("10.0.0.5"), false, false); err == nil {
			t.Fatal("expected private IP blocked when allowPrivate=false")
		}
		if err := ValidateResolvedIP(net.ParseIP("127.0.0.1"), false, false); err == nil {
			t.Fatal("expected loopback IP blocked when allowLoopback=false")
		}
		if err := ValidateResolvedIP(net.ParseIP("1.1.1.1"), false, false); err != nil {
			t.Fatalf("expected public IP allowed, got %v", err)
		}
		dialFn := SafeDialContext(false, false)
		if _, err := dialFn(context.Background(), "tcp", "169.254.169.254:80"); err == nil {
			t.Fatal("expected SafeDialContext to reject metadata destination")
		}
	})

	t.Run("upload_caps_body_read_by_remaining_daily_budget_and_emits_instance_id", func(t *testing.T) {
		const token = "ep-sec-token"
		now := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)
		srv, err := NewServer(Config{
			EndpointID:       "ep-sec",
			InstanceID:       "inst-fixture-01",
			TokenHashes:      []string{testTokenHash(token)},
			MaxConcurrency:   2,
			MaxDownloadBytes: 1 << 20,
			MaxUploadBytes:   1 << 20, // 1 MiB per request allowed
			DailyBudgetBytes: 4096,    // only 4 KiB daily budget left!
			RateLimitPerMin:  60,
			Now:              func() time.Time { return now },
		})
		if err != nil {
			t.Fatalf("NewServer: %v", err)
		}
		ts := httptest.NewTLSServer(srv.Handler())
		defer ts.Close()
		hc := NoRedirectClient(ts.Client())

		rttReq, _ := http.NewRequest(http.MethodGet, ts.URL+PathRTT, nil)
		rttReq.Header.Set("Authorization", "Bearer "+token)
		rttResp, err := hc.Do(rttReq)
		if err != nil {
			t.Fatalf("rtt request failed: %v", err)
		}
		rttResp.Body.Close()
		if gotInst := rttResp.Header.Get(HeaderEndpointInstance); gotInst != "inst-fixture-01" {
			t.Fatalf("expected %s=inst-fixture-01, got %q", HeaderEndpointInstance, gotInst)
		}

		// 1. Direct handler call with unknown Content-Length (-1) proves server caps body read
		// strictly at remaining daily budget (4096 bytes) instead of MaxUploadBytes (1 MiB).
		directBody := &countingReader{rem: 1 << 20}
		directReq := httptest.NewRequest(http.MethodPost, ts.URL+PathUpload, directBody)
		directReq.Header.Set("Authorization", "Bearer "+token)
		directRec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(directRec, directReq)
		if directRec.Code != http.StatusTooManyRequests {
			t.Fatalf("expected 429 daily_budget_exhausted on direct handler, got %d: %s", directRec.Code, directRec.Body.String())
		}
		if directBody.read.Load() > 8192 {
			t.Fatalf("handleUpload consumed %d bytes on handler despite DailyBudgetBytes=4096", directBody.read.Load())
		}

		// 2. Content-Length exceeding remaining daily budget rejects with 429 before reading body.
		clBody := &countingReader{rem: 64 * 1024}
		clReq := httptest.NewRequest(http.MethodPost, ts.URL+PathUpload, clBody)
		clReq.ContentLength = 64 * 1024
		clReq.Header.Set("Authorization", "Bearer "+token)
		clRec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(clRec, clReq)
		if clRec.Code != http.StatusTooManyRequests {
			t.Fatalf("expected 429 daily_budget_exhausted for oversized Content-Length, got %d", clRec.Code)
		}
		if clBody.read.Load() != 0 {
			t.Fatalf("expected 0 body bytes read when Content-Length exceeds budget, got %d", clBody.read.Load())
		}
		// Ensure TLS endpoint request also returns 429 cleanly.
		respReq, _ := http.NewRequest(http.MethodPost, ts.URL+PathUpload, &countingReader{rem: 64 * 1024})
		respReq.ContentLength = 64 * 1024
		respReq.Header.Set("Authorization", "Bearer "+token)
		resp, err := hc.Do(respReq)
		if err != nil {
			t.Fatalf("TLS upload with oversized Content-Length failed: %v", err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusTooManyRequests {
			t.Fatalf("expected 429 from TLS server, got %d", resp.StatusCode)
		}
	})
}
