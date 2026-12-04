package agent

import (
	"context"
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"clivpn/internal/benchmark"
	"clivpn/internal/benchmark/endpoint"
	"clivpn/internal/optimizer"
	"clivpn/internal/storage"
)

func TestRequestSigningVerificationAndRateLimit(t *testing.T) {
	now := time.Date(2026, 6, 1, 10, 0, 0, 0, time.UTC)
	agID, err := GenerateAgentID()
	if err != nil || !strings.HasPrefix(agID, "ag_") {
		t.Fatalf("unexpected agent id: %q err=%v", agID, err)
	}
	rawTok, tokHash, kid, err := GenerateToken()
	if err != nil || !strings.HasPrefix(rawTok, "clivpn_ba_") || len(tokHash) != 64 || !strings.HasPrefix(kid, "k_") {
		t.Fatalf("unexpected token generation: raw=%q hash=%q kid=%q err=%v", rawTok, tokHash, kid, err)
	}
	nonce, err := GenerateNonce()
	if err != nil || len(nonce) < 16 {
		t.Fatalf("unexpected nonce: %q err=%v", nonce, err)
	}

	lookup := func(id string) (string, bool, error) {
		if id == agID {
			return tokHash, true, nil
		}
		return "", false, nil
	}

	body := []byte(`{"agent_id":"` + agID + `"}`)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/benchmark/heartbeat", nil)
	SignRequest(req, agID, rawTok, nonce, now, body)

	gotID, gotNonce, err := VerifyRequest(req, body, lookup, 2*time.Minute, now.Add(10*time.Second))
	if err != nil || gotID != agID || gotNonce != nonce {
		t.Fatalf("expected valid signature, got id=%q nonce=%q err=%v", gotID, gotNonce, err)
	}

	// Tampered body must fail HMAC.
	if _, _, err := VerifyRequest(req, []byte(`{"agent_id":"other"}`), lookup, 2*time.Minute, now); err == nil {
		t.Fatal("expected tampered body to fail verification")
	}

	// Excessive clock skew must fail.
	if _, _, err := VerifyRequest(req, body, lookup, 2*time.Minute, now.Add(5*time.Minute)); err == nil {
		t.Fatal("expected clock skew failure")
	}

	// Revoked / inactive agent must fail.
	revokedLookup := func(string) (string, bool, error) { return tokHash, false, nil }
	if _, _, err := VerifyRequest(req, body, revokedLookup, 2*time.Minute, now); err == nil {
		t.Fatal("expected revoked agent rejection")
	}

	// Per-agent rate limiter.
	rl := NewRateLimiter(2)
	if !rl.Allow(agID, now) || !rl.Allow(agID, now.Add(time.Second)) {
		t.Fatal("first two requests should be allowed")
	}
	if rl.Allow(agID, now.Add(2*time.Second)) {
		t.Fatal("third request within 1m should be rate limited")
	}
	if !rl.Allow(agID, now.Add(65*time.Second)) {
		t.Fatal("request after window expiration should be allowed")
	}
}

func TestRunnerExecutesSpeedAndGamingAgainstControlledEndpoint(t *testing.T) {
	const epToken = "ep-secret-999"
	srv, err := endpoint.NewServer(endpoint.Config{
		EndpointID:       "ep-local-tls",
		TokenHashes:      []string{HashToken(epToken)},
		MaxConcurrency:   4,
		MaxDownloadBytes: 8 << 20,
		MaxUploadBytes:   8 << 20,
		DailyBudgetBytes: 64 << 20,
		RateLimitPerMin:  300,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	ts := httptest.NewTLSServer(srv.Handler())
	defer ts.Close()

	al, err := endpoint.NewAllowlist([]endpoint.AllowlistEntry{
		{
			EndpointID:       "ep-local-tls",
			BaseURL:          ts.URL,
			Purpose:          "both",
			MaxDownloadBytes: 4 << 20,
			MaxUploadBytes:   4 << 20,
		},
	}, false)
	if err != nil {
		t.Fatalf("NewAllowlist: %v", err)
	}

	runner, err := NewRunner(RunnerConfig{
		Allowlist:     al,
		EndpointToken: epToken,
		HTTPClient:    ts.Client(),
		AgentVersion:  "v1.5.0-test",
		MaxJobBytes:   16 << 20,
	})
	if err != nil {
		t.Fatalf("NewRunner: %v", err)
	}

	// 1. Reject arbitrary/unknown job kinds (no arbitrary commands).
	if _, err := runner.ExecuteJob(context.Background(), JobSpec{
		JobID: "j-bad", AgentID: "ag-1", EndpointID: "ep-local-tls", JobKind: benchmark.JobKind("exec_shell"),
	}); err == nil {
		t.Fatal("expected unknown job kind rejection")
	}

	// 2. Reject non-allowlisted endpoint.
	if _, err := runner.ExecuteJob(context.Background(), JobSpec{
		JobID: "j-unauth", AgentID: "ag-1", EndpointID: "https://evil.example.com", JobKind: benchmark.JobDownload,
	}); err == nil {
		t.Fatal("expected non-allowlisted endpoint rejection")
	}

	// 3. Reject job exceeding budget.
	if _, err := runner.ExecuteJob(context.Background(), JobSpec{
		JobID: "j-over", AgentID: "ag-1", EndpointID: "ep-local-tls", JobKind: benchmark.JobDownload,
		ByteBudget: 1024, Params: benchmark.JobParams{DownloadBytes: 4096},
	}); err == nil {
		t.Fatal("expected byte_budget exceeded rejection")
	}

	// 4. Combined speed benchmark (download + upload + loaded RTT) -> server-side validation passes.
	now := time.Now().UTC()
	sub, err := runner.ExecuteJob(context.Background(), JobSpec{
		JobID:              "j-speed-1",
		AgentID:            "ag-1",
		EndpointID:         "ep-local-tls",
		JobKind:            benchmark.JobCombinedSpeed,
		WorkloadID:         "wl-speed-v1",
		WorkloadVersion:    benchmark.DefaultWorkloadVersion,
		ByteBudget:         8 << 20,
		NodeID:             "node-eu-1",
		InboundID:          101,
		ConfigRevision:     "rev-1",
		Protocol:           "vless",
		Transport:          "xhttp",
		Security:           "reality",
		Region:             "Tehran",
		AccessType:         benchmark.AccessMobile,
		PathClassification: benchmark.PathOperatorAttested,
		Params: benchmark.JobParams{
			DownloadBytes:    256 << 10,
			UploadBytes:      128 << 10,
			WarmupMs:         10,
			ProbeCount:       10,
			Parallelism:      2,
			MeasureLoadedRTT: true,
			TimeoutMs:        15000,
		},
	})
	if err != nil {
		t.Fatalf("ExecuteJob combined_speed: %v", err)
	}
	if sub.DLTransferredBytes != 256<<10 || sub.ULTransferredBytes != 128<<10 {
		t.Fatalf("unexpected transferred bytes: dl=%d ul=%d", sub.DLTransferredBytes, sub.ULTransferredBytes)
	}
	if !sub.DLGoodputMbps.Usable() || sub.DLGoodputMbps.Value <= 0 || !sub.ULGoodputMbps.Usable() || sub.ULGoodputMbps.Value <= 0 {
		t.Fatalf("expected positive goodputs, got dl=%+v ul=%+v", sub.DLGoodputMbps, sub.ULGoodputMbps)
	}
	if sub.GoodputKind != benchmark.GoodputApplication {
		t.Fatalf("expected application_goodput, got %s", sub.GoodputKind)
	}
	if !sub.RTTP50Ms.Usable() || !sub.RTTP95Ms.Usable() || sub.RTTP99Ms.State != optimizer.MetricMissing {
		t.Fatalf("unexpected RTT stats (n=10 should leave P99 missing): p50=%+v p95=%+v p99=%+v", sub.RTTP50Ms, sub.RTTP95Ms, sub.RTTP99Ms)
	}
	if !sub.JitterMs.Usable() || sub.JitterDefinition != benchmark.JitterDefIPDV {
		t.Fatalf("expected IPDV jitter, got %+v def=%q", sub.JitterMs, sub.JitterDefinition)
	}
	if sub.PacketLossRate.State != optimizer.MetricUnsupported || sub.RetransmissionRate.State != optimizer.MetricUnsupported {
		t.Fatalf("expected explicit unsupported loss/retrans metrics, got loss=%+v retrans=%+v", sub.PacketLossRate, sub.RetransmissionRate)
	}

	if sub.WarmupBytes <= 0 || sub.ProbeBytes <= 0 || sub.EstimatedWireBytes <= sub.DLTransferredBytes+sub.ULTransferredBytes {
		t.Fatalf("expected non-zero warmup/probe/wire byte accounting: warmup=%d probe=%d wire=%d",
			sub.WarmupBytes, sub.ProbeBytes, sub.EstimatedWireBytes)
	}
	if sub.EndpointInstanceID == "" {
		t.Fatal("expected endpoint instance corroboration header captured in EndpointInstanceID")
	}

	vr := benchmark.ValidateSubmission(sub, storage.BenchmarkAgent{
		AgentID:          "ag-1",
		EnrollmentStatus: "enrolled",
		ExpectedISP:      benchmark.ISPIrancell,
		ObservedISP:      benchmark.ISPIrancell,
		ObservedCountry:  "IR",
	}, storage.BenchmarkJob{
		JobID:           "j-speed-1",
		AgentID:         "ag-1",
		EndpointID:      "ep-local-tls",
		NodeID:          "node-eu-1",
		InboundID:       101,
		ConfigRevision:  "rev-1",
		Protocol:        "vless",
		Transport:       "xhttp",
		Security:        "reality",
		WorkloadID:      "wl-speed-v1",
		WorkloadVersion: benchmark.DefaultWorkloadVersion,
		ByteBudget:      8 << 20,
	}, benchmark.DefaultValidateOptions(), time.Now().UTC())
	if !vr.Valid {
		t.Fatalf("ValidateSubmission rejected agent output: reasons=%v flags=%v", vr.RejectedReasons, vr.Flags)
	}
	_ = now

	// 5. Gaming quality with >= 20 RTT probes populates P99 RTT cleanly.
	gsub, err := runner.ExecuteJob(context.Background(), JobSpec{
		JobID:      "j-game-1",
		AgentID:    "ag-1",
		EndpointID: "ep-local-tls",
		JobKind:    benchmark.JobGamingQuality,
		WorkloadID: "wl-game-v1",
		Params:     benchmark.JobParams{ProbeCount: 22, TimeoutMs: 15000},
	})
	if err != nil {
		t.Fatalf("ExecuteJob gaming_quality: %v", err)
	}
	if !gsub.RTTP99Ms.Usable() {
		t.Fatalf("expected P99 RTT to be measured at n=22, got %+v", gsub.RTTP99Ms)
	}
}

func TestRunnerBlocksRedirectsAndHandlesCancelAndNodeBridgeIsolation(t *testing.T) {
	redirectSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://example.com/evil", http.StatusFound)
	}))
	defer redirectSrv.Close()

	al, err := endpoint.NewAllowlist([]endpoint.AllowlistEntry{
		{EndpointID: "ep-redir", BaseURL: redirectSrv.URL},
	}, false)
	if err != nil {
		t.Fatalf("NewAllowlist: %v", err)
	}
	runner, err := NewRunner(RunnerConfig{
		Allowlist:  al,
		HTTPClient: redirectSrv.Client(),
	})
	if err != nil {
		t.Fatalf("NewRunner: %v", err)
	}

	sub, err := runner.ExecuteJob(context.Background(), JobSpec{
		JobID: "j-redir", AgentID: "ag-1", EndpointID: "ep-redir", JobKind: benchmark.JobDownload,
		WorkloadID: "wl-1", Params: benchmark.JobParams{DownloadBytes: 4096},
	})
	if err != nil {
		t.Fatalf("ExecuteJob should record failed attempt cleanly: %v", err)
	}
	if sub.Successes != 0 || sub.Failures != 1 {
		t.Fatalf("expected 0 successes and 1 failure when endpoint redirects, got succ=%d fail=%d", sub.Successes, sub.Failures)
	}

	// Cancel before running -> records cancellation/interruption cleanly.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	csub, err := runner.ExecuteJob(ctx, JobSpec{
		JobID: "j-cancel", AgentID: "ag-1", EndpointID: "ep-redir", JobKind: benchmark.JobRTT,
		WorkloadID: "wl-1", Params: benchmark.JobParams{ProbeCount: 5},
	})
	if err != nil {
		t.Fatalf("canceled ExecuteJob returned err: %v", err)
	}
	if csub.CancelReason == "" {
		t.Fatal("expected non-empty CancelReason on canceled context")
	}

	// Node bridge must refuse reusing production node token.
	if _, err := NewNodeMeasurementBridge(NodeBridgeConfig{
		PanelURL:       "https://127.0.0.1:8443",
		NodeTokenCheck: "same-secret",
		AgentID:        "ag-node-1",
		BenchmarkToken: "same-secret",
		EndpointID:     "ep-1",
		EndpointURL:    "https://bench.example.com:8443",
	}); err == nil {
		t.Fatal("expected node bridge to reject production node token reuse")
	}

	// Node bridge with distinct token sets AccessDatacenterVPS automatically.
	hc := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12}}}
	nb, err := NewNodeMeasurementBridge(NodeBridgeConfig{
		PanelURL:       "https://127.0.0.1:8443",
		NodeTokenCheck: "node-prod-secret",
		AgentID:        "ag-node-1",
		BenchmarkToken: "distinct-bench-secret",
		EndpointID:     "ep-1",
		EndpointURL:    "https://bench.example.com:8443",
		Region:         "DE-FRA",
		HTTPClient:     hc,
	})
	if err != nil {
		t.Fatalf("NewNodeMeasurementBridge: %v", err)
	}
	if nb.cfg.AccessType != benchmark.AccessDatacenterVPS {
		t.Fatalf("expected AccessDatacenterVPS on node bridge, got %s", nb.cfg.AccessType)
	}
}
