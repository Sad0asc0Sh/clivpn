package evidence

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"clivpn/internal/benchmark"
	"clivpn/internal/benchmark/agent"
	"clivpn/internal/benchmark/endpoint"
	"clivpn/internal/benchmark/scheduler"
	"clivpn/internal/storage"
)

func TestRegressionM3_ServerRejectsUnverifiedCorroboratedPathAndOperatorClaim(t *testing.T) {
	now := time.Date(2026, 10, 1, 12, 0, 0, 0, time.UTC)
	st, agID, rawTok := openEvidenceStore(t, now)

	sched := scheduler.New(st, benchmark.SchedulerConfig{
		Enabled: true, MaxConcurrentPerAgent: 4, MaxConcurrentPerEndpoint: 4, MaxConcurrentGlobal: 4,
		PerAgentDailyMB: 128, PerNodeDailyMB: 256, GlobalDailyMB: 512, JobTimeoutSeconds: 60,
	}, func() time.Time { return now })
	ph := NewPanelHandler(st, sched, nil, benchmark.Config{
		Enabled: true, MaxClockSkewSeconds: 120, MaxRequestBytes: 256 << 10, AgentRateLimitPerMin: 60,
	})
	ph.Now = func() time.Time { return now }
	handler := ph.Handler()

	// Job created WITHOUT ExpectedPathClass for InboundID=9.
	if err := st.CreateBenchmarkJob(storage.BenchmarkJob{
		JobID: "job-m3-attr", AgentID: agID, EndpointID: "ep-de-1",
		NodeID: "node-de", InboundID: 9, ConfigRevision: "rev-authoritative",
		Protocol: "vless", Transport: "xhttp", Security: "reality",
		JobKind: string(benchmark.JobCombinedSpeed), WorkloadID: "wl-1", WorkloadVersion: benchmark.DefaultWorkloadVersion,
		ExperimentID: "exp-1", ExperimentArm: "baseline", PairID: "pair-1",
		State: "leased", LeaseToken: "lease-m3", ByteBudget: 10 << 20, CreatedAt: now, StartedAt: now, ExpiresAt: now.Add(2 * time.Minute),
	}); err != nil {
		t.Fatalf("seed job: %v", err)
	}

	sub := buildValidSubmission(agID, "job-m3-attr", "res-m3-forged-corr", "ep-de-1", "lease-m3", now)
	sub.PathClassification = benchmark.PathIndependentlyCorroborated
	sub.EndpointInstanceID = "static-spoof-ep"
	sub.CorroborationToken = "fake-token"
	sub.PayloadSHA256 = sub.CanonicalPayloadHash()
	raw, _ := json.Marshal(sub)

	req, _ := http.NewRequest(http.MethodPost, "/api/v1/benchmark/results", bytes.NewReader(raw))
	req.RemoteAddr = "198.51.100.42:40000"
	agent.SignRequest(req, agID, rawTok, "nonce-m3-corr-0001", now, raw)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated && rec.Code != http.StatusOK {
		t.Fatalf("expected submission recorded/downgraded cleanly, got HTTP %d: %s", rec.Code, rec.Body.String())
	}
	var resp struct {
		PathClassification string `json:"path_classification"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &resp)
	if resp.PathClassification != string(benchmark.PathUnverified) {
		t.Fatalf("forged corroborated claim persisted without server downgrade: got %q, want path_unverified", resp.PathClassification)
	}
}

func TestRegressionM3_ServerAcceptsValidCryptographicCorroborationAndRejectsWrongSecret(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	st, agID, rawTok := openEvidenceStore(t, now)

	const (
		corrSecret      = "m4-test-corroboration-secret-key"
		traversalSecret = "m5-test-inbound-traversal-secret"
		epInstID        = "ep-inst-auth-01"
	)

	epTok := "ep-bearer-token-m4"
	epCfg := endpoint.DefaultConfig()
	epCfg.EndpointID = "ep-de-1"
	epCfg.InstanceID = epInstID
	epCfg.CorroborationSecret = corrSecret
	epCfg.TokenHashes = []string{agent.HashToken(epTok)}
	epCfg.Now = func() time.Time { return now }
	epSrv, err := endpoint.NewServer(epCfg)
	if err != nil {
		t.Fatalf("endpoint.NewServer: %v", err)
	}
	epHTTP := httptest.NewTLSServer(epSrv.Handler())
	defer epHTTP.Close()

	// Seed matching authoritative endpoint instance in store.
	if err := st.UpsertBenchmarkEndpoint(storage.BenchmarkEndpoint{
		EndpointID: "ep-de-1", BaseURL: epHTTP.URL, Purpose: "both", Region: "DE", NodeID: "node-de",
		AuthoritativeInstanceID: epInstID, Enabled: true, MaxConcurrency: 4, MaxDownloadMB: 64, MaxUploadMB: 64, DailyBudgetMB: 2048,
		CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("UpsertBenchmarkEndpoint: %v", err)
	}

	sched := scheduler.New(st, benchmark.SchedulerConfig{
		Enabled: true, MaxConcurrentPerAgent: 4, MaxConcurrentPerEndpoint: 4, MaxConcurrentGlobal: 4,
		PerAgentDailyMB: 128, PerNodeDailyMB: 256, GlobalDailyMB: 512, JobTimeoutSeconds: 60,
	}, func() time.Time { return now })
	ph := NewPanelHandler(st, sched, nil, benchmark.Config{
		Enabled: true, MaxClockSkewSeconds: 120, MaxRequestBytes: 256 << 10, AgentRateLimitPerMin: 60,
		CorroborationSecret:    corrSecret,
		InboundTraversalSecret: traversalSecret,
	})
	ph.Now = func() time.Time { return now }
	handler := ph.Handler()

	// Endpoint auth ONLY (without inbound traversal proof) must NOT claim PathIndependentlyCorroborated.
	if err := st.CreateBenchmarkJob(storage.BenchmarkJob{
		JobID: "job-m4-ep-auth-only", AgentID: agID, EndpointID: "ep-de-1",
		NodeID: "node-de", InboundID: 9, ConfigRevision: "rev-auth",
		Protocol: "vless", Transport: "xhttp", Security: "reality",
		ExpectedPathClass: string(benchmark.PathIndependentlyCorroborated),
		JobKind:           string(benchmark.JobRTT), WorkloadID: "wl-1", WorkloadVersion: benchmark.DefaultWorkloadVersion,
		State: "leased", LeaseToken: "lease-ep-auth", ByteBudget: 1 << 20, CreatedAt: now, StartedAt: now, ExpiresAt: now.Add(2 * time.Minute),
	}); err != nil {
		t.Fatalf("seed ep-auth-only job: %v", err)
	}

	al, err := endpoint.NewAllowlist([]endpoint.AllowlistEntry{{
		EndpointID: "ep-de-1", BaseURL: epHTTP.URL, Purpose: "both", MaxDownloadBytes: 64 << 20, MaxUploadBytes: 64 << 20,
	}}, false)
	if err != nil {
		t.Fatalf("NewAllowlist: %v", err)
	}
	runner, err := agent.NewRunner(agent.RunnerConfig{
		Allowlist: al, EndpointToken: epTok,
		AgentVersion:       "v1.8.0",
		PathClassification: benchmark.PathIndependentlyCorroborated,
		HTTPClient:         epHTTP.Client(),
		Now:                func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewRunner: %v", err)
	}
	epAuthSub, err := runner.ExecuteJob(context.Background(), agent.JobSpec{
		JobID: "job-m4-ep-auth-only", LeaseToken: "lease-ep-auth", AgentID: agID, EndpointID: "ep-de-1",
		NodeID: "node-de", InboundID: 9, ConfigRevision: "rev-auth",
		Protocol: "vless", Transport: "xhttp", Security: "reality",
		JobKind: benchmark.JobRTT, WorkloadID: "wl-1", WorkloadVersion: benchmark.DefaultWorkloadVersion,
		ByteBudget: 1 << 20, Params: benchmark.JobParams{ProbeCount: 6, TimeoutMs: 5000},
		PathClassification: benchmark.PathIndependentlyCorroborated,
	})
	if err != nil {
		t.Fatalf("ExecuteJob ep-auth-only: %v", err)
	}
	epAuthSub.Region = "Tehran"
	epAuthSub.AccessType = benchmark.AccessMobile
	epAuthSub.PayloadSHA256 = epAuthSub.CanonicalPayloadHash()
	rawEpAuth, _ := json.Marshal(epAuthSub)
	reqEpAuth, _ := http.NewRequest(http.MethodPost, "/api/v1/benchmark/results", bytes.NewReader(rawEpAuth))
	reqEpAuth.RemoteAddr = "198.51.100.42:40000"
	agent.SignRequest(reqEpAuth, agID, rawTok, "nonce-m4-ep-auth-01", now, rawEpAuth)
	recEpAuth := httptest.NewRecorder()
	handler.ServeHTTP(recEpAuth, reqEpAuth)
	if recEpAuth.Code != http.StatusCreated {
		t.Fatalf("expected HTTP 201 for endpoint-auth-only downgrade, got %d: %s", recEpAuth.Code, recEpAuth.Body.String())
	}
	var respEpAuth struct {
		PathClassification string `json:"path_classification"`
		ValidationStatus   string `json:"validation_status"`
	}
	_ = json.Unmarshal(recEpAuth.Body.Bytes(), &respEpAuth)
	if respEpAuth.PathClassification != string(benchmark.PathEndpointAuthenticated) || respEpAuth.ValidationStatus != benchmark.ValidationFlagged {
		t.Fatalf("endpoint auth without traversal proof must downgrade to endpoint_authenticated_only/flagged, got %+v", respEpAuth)
	}

	// Positive path: job authorizes independently_corroborated_path with BOTH endpoint HMAC and inbound traversal proof.
	if err := st.CreateBenchmarkJob(storage.BenchmarkJob{
		JobID: "job-m4-corr-ok", AgentID: agID, EndpointID: "ep-de-1",
		NodeID: "node-de", InboundID: 9, ConfigRevision: "rev-auth",
		Protocol: "vless", Transport: "xhttp", Security: "reality",
		ExpectedPathClass: string(benchmark.PathIndependentlyCorroborated),
		JobKind:           string(benchmark.JobRTT), WorkloadID: "wl-1", WorkloadVersion: benchmark.DefaultWorkloadVersion,
		State: "leased", LeaseToken: "lease-corr-ok", ByteBudget: 1 << 20, CreatedAt: now, StartedAt: now, ExpiresAt: now.Add(2 * time.Minute),
	}); err != nil {
		t.Fatalf("seed positive job: %v", err)
	}

	sub, err := runner.ExecuteJob(context.Background(), agent.JobSpec{
		JobID: "job-m4-corr-ok", LeaseToken: "lease-corr-ok", AgentID: agID, EndpointID: "ep-de-1",
		NodeID: "node-de", InboundID: 9, ConfigRevision: "rev-auth",
		Protocol: "vless", Transport: "xhttp", Security: "reality",
		JobKind: benchmark.JobRTT, WorkloadID: "wl-1", WorkloadVersion: benchmark.DefaultWorkloadVersion,
		ByteBudget: 1 << 20, Params: benchmark.JobParams{ProbeCount: 6, TimeoutMs: 5000},
		PathClassification: benchmark.PathIndependentlyCorroborated,
	})
	if err != nil {
		t.Fatalf("ExecuteJob: %v", err)
	}
	sub.Region = "Tehran"
	sub.AccessType = benchmark.AccessMobile
	sub.ObservedEgressHash = "egress-node-de-hash"
	sub.TraversalProofToken = benchmark.ComputeInboundTraversalProof("job-m4-corr-ok", "lease-corr-ok", "node-de", 9, epInstID, sub.ObservedEgressHash, traversalSecret)
	sub.PayloadSHA256 = sub.CanonicalPayloadHash()
	if sub.CorroborationToken == "" {
		t.Fatalf("expected Runner to capture endpoint X-CLIVPN-Corroboration-Proof header")
	}
	rawOK, _ := json.Marshal(sub)
	reqOK, _ := http.NewRequest(http.MethodPost, "/api/v1/benchmark/results", bytes.NewReader(rawOK))
	reqOK.RemoteAddr = "198.51.100.42:40000"
	agent.SignRequest(reqOK, agID, rawTok, "nonce-m4-corr-ok-01", now, rawOK)
	recOK := httptest.NewRecorder()
	handler.ServeHTTP(recOK, reqOK)
	if recOK.Code != http.StatusCreated {
		t.Fatalf("expected HTTP 201 for valid corroborated submission, got %d: %s", recOK.Code, recOK.Body.String())
	}
	var respOK struct {
		PathClassification string `json:"path_classification"`
		ValidationStatus   string `json:"validation_status"`
	}
	_ = json.Unmarshal(recOK.Body.Bytes(), &respOK)
	if respOK.PathClassification != string(benchmark.PathIndependentlyCorroborated) || respOK.ValidationStatus != benchmark.ValidationValid {
		t.Fatalf("expected valid independently_corroborated_path, got %+v", respOK)
	}

	// Negative check: tampered proof on second job must downgrade to path_unverified.
	if err := st.CreateBenchmarkJob(storage.BenchmarkJob{
		JobID: "job-m4-corr-bad", AgentID: agID, EndpointID: "ep-de-1",
		NodeID: "node-de", InboundID: 9, ConfigRevision: "rev-auth",
		Protocol: "vless", Transport: "xhttp", Security: "reality",
		ExpectedPathClass: string(benchmark.PathIndependentlyCorroborated),
		JobKind:           string(benchmark.JobRTT), WorkloadID: "wl-1", WorkloadVersion: benchmark.DefaultWorkloadVersion,
		State: "leased", LeaseToken: "lease-corr-bad", ByteBudget: 1 << 20, CreatedAt: now, StartedAt: now, ExpiresAt: now.Add(2 * time.Minute),
	}); err != nil {
		t.Fatalf("seed negative job: %v", err)
	}
	badSub := sub
	badSub.ResultID = "res-m4-corr-bad"
	badSub.JobID = "job-m4-corr-bad"
	badSub.LeaseToken = "lease-corr-bad"
	badSub.AttemptRecords = append([]benchmark.AttemptRecord(nil), sub.AttemptRecords...)
	for i := range badSub.AttemptRecords {
		badSub.AttemptRecords[i].AttemptID = fmt.Sprintf("att-m4-corr-bad-%d", i+1)
	}
	// Re-using lease-corr-ok's proof token on lease-corr-bad must fail HMAC binding!
	badSub.PayloadSHA256 = badSub.CanonicalPayloadHash()
	rawBad, _ := json.Marshal(badSub)
	reqBad, _ := http.NewRequest(http.MethodPost, "/api/v1/benchmark/results", bytes.NewReader(rawBad))
	reqBad.RemoteAddr = "198.51.100.42:40000"
	agent.SignRequest(reqBad, agID, rawTok, "nonce-m4-corr-bad-01", now, rawBad)
	recBad := httptest.NewRecorder()
	handler.ServeHTTP(recBad, reqBad)
	var respBad struct {
		PathClassification string `json:"path_classification"`
	}
	_ = json.Unmarshal(recBad.Body.Bytes(), &respBad)
	if respBad.PathClassification != string(benchmark.PathUnverified) {
		t.Fatalf("replayed corroboration proof across jobs must downgrade to path_unverified, got status=%d body=%s path=%q",
			recBad.Code, recBad.Body.String(), respBad.PathClassification)
	}
}
