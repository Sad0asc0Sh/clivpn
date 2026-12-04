package evidence

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"clivpn/internal/benchmark"
	"clivpn/internal/benchmark/agent"
	"clivpn/internal/benchmark/aggregate"
	"clivpn/internal/benchmark/scheduler"
	"clivpn/internal/config"
	"clivpn/internal/geoip"
	"clivpn/internal/optimizer"
	"clivpn/internal/storage"
)

func openEvidenceStore(t *testing.T, now time.Time) (*storage.Store, string, string) {
	t.Helper()
	st, err := storage.Open(filepath.Join(t.TempDir(), "evidence.db"))
	if err != nil {
		t.Fatalf("storage.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	agID, _ := agent.GenerateAgentID()
	rawTok, tokHash, kid, _ := agent.GenerateToken()
	if err := st.UpsertBenchmarkAgent(storage.BenchmarkAgent{
		AgentID:            agID,
		Name:               "irancell-tehran-1",
		TokenHash:          tokHash,
		TokenKeyID:         kid,
		EnrollmentStatus:   "enrolled",
		ExpectedISP:        benchmark.ISPIrancell,
		ExpectedASN:        44244,
		Region:             "Tehran",
		AccessType:         string(benchmark.AccessMobile),
		AccessTypeVerified: true,
		CreatedAt:          now,
		UpdatedAt:          now,
	}); err != nil {
		t.Fatalf("seed agent: %v", err)
	}
	if err := st.UpsertBenchmarkEndpoint(storage.BenchmarkEndpoint{
		EndpointID: "ep-de-1", BaseURL: "https://bench.example.com", Purpose: "both",
		Enabled: true, MaxConcurrency: 4, MaxDownloadMB: 64, MaxUploadMB: 64, DailyBudgetMB: 1024,
		CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("seed endpoint: %v", err)
	}
	return st, agID, rawTok
}

func TestPanelAPISecurityReplayIdempotencyAndNoRawIP(t *testing.T) {
	now := time.Date(2026, 9, 10, 12, 0, 0, 0, time.UTC)
	st, agID, rawTok := openEvidenceStore(t, now)

	schedCfg := config.BenchmarkSchedulerConfig{
		Enabled:                  true,
		MaxConcurrentPerAgent:    2,
		MaxConcurrentPerEndpoint: 4,
		MaxConcurrentGlobal:      4,
		PerAgentDailyMB:          128,
		PerNodeDailyMB:           256,
		GlobalDailyMB:            512,
		JobTimeoutSeconds:        60,
		MaxRetries:               1,
	}
	sched := scheduler.New(st, schedCfg, func() time.Time { return now })
	bCfg := config.BenchmarkConfig{
		Enabled:              true,
		MaxClockSkewSeconds:  120,
		MaxRequestBytes:      64 << 10,
		AgentRateLimitPerMin: 20,
		Scheduler:            schedCfg,
	}
	ph := NewPanelHandler(st, sched, nil, bCfg)
	ph.Now = func() time.Time { return now }
	// Inject in-memory GeoIP mapping without storing the synthetic IP in DB.
	const syntheticAgentIP = "198.51.100.42"
	ph.ResolveIP = func(ip string) geoip.Info {
		if ip == syntheticAgentIP {
			return geoip.Info{ASN: 44244, ISP: "Irancell", Country: "IR", Province: "Tehran"}
		}
		return geoip.Unknown
	}
	handler := ph.Handler()

	// Seed one job.
	if err := st.CreateBenchmarkJob(storage.BenchmarkJob{
		JobID: "job-api-1", AgentID: agID, EndpointID: "ep-de-1",
		NodeID: "node-de", InboundID: 9, ConfigRevision: "rev-1",
		Protocol: "vless", Transport: "xhttp", Security: "reality",
		JobKind: string(benchmark.JobCombinedSpeed), WorkloadID: "wl-1", WorkloadVersion: benchmark.DefaultWorkloadVersion,
		State: "leased", LeaseToken: "lease-api-1", ByteBudget: 10 << 20, CreatedAt: now, StartedAt: now, ExpiresAt: now.Add(time.Minute),
	}); err != nil {
		t.Fatalf("CreateBenchmarkJob: %v", err)
	}

	signedReq := func(path string, body []byte, nonce string, remoteAddr string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(body))
		req.RemoteAddr = remoteAddr
		agent.SignRequest(req, agID, rawTok, nonce, now, body)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec
	}

	// 1. Heartbeat records GeoIP ISP without keeping raw IP.
	hbBody, _ := json.Marshal(map[string]any{"agent_id": agID, "agent_version": "v1.5.0", "capabilities": []string{"rtt", "download"}})
	r1 := signedReq("/api/v1/benchmark/heartbeat", hbBody, "nonce-0000000000000001", syntheticAgentIP+":51234")
	if r1.Code != http.StatusOK {
		t.Fatalf("expected 200 heartbeat, got %d: %s", r1.Code, r1.Body.String())
	}
	// Verify replay with exact same nonce returns 409 Conflict.
	rDupNonce := signedReq("/api/v1/benchmark/heartbeat", hbBody, "nonce-0000000000000001", syntheticAgentIP+":51234")
	if rDupNonce.Code != http.StatusConflict {
		t.Fatalf("expected 409 on nonce replay, got %d", rDupNonce.Code)
	}

	// Confirm raw IP did NOT enter benchmark_agents table.
	agStored, _ := st.BenchmarkAgentByID(agID)
	rawAgentJSON, _ := json.Marshal(agStored)
	if strings.Contains(string(rawAgentJSON), syntheticAgentIP) {
		t.Fatalf("raw agent IP leaked into stored agent record: %s", string(rawAgentJSON))
	}
	if agStored.ObservedISP != benchmark.ISPIrancell || agStored.ObservedASN != 44244 {
		t.Fatalf("expected GeoIP-normalized Irancell/44244, got %+v", agStored)
	}

	// 2. Oversized request rejected with 413.
	oversized := bytes.Repeat([]byte("{"), 70<<10)
	rBig := signedReq("/api/v1/benchmark/results", oversized, "nonce-0000000000000002", syntheticAgentIP+":51234")
	if rBig.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413 for oversized request, got %d", rBig.Code)
	}

	// 3. Contradictory submission rejected with 422.
	badSub := benchmark.ResultSubmission{
		SchemaVersion:      benchmark.ResultSchemaVersion,
		ResultID:           "res-bad-1",
		JobID:              "job-api-1",
		LeaseToken:         "lease-api-1",
		AgentID:            agID,
		EndpointID:         "ep-de-1",
		EvidenceSource:     benchmark.SourceActiveBenchmark,
		PathClassification: benchmark.PathOperatorAttested,
		NodeID:             "node-de",
		InboundID:          9,
		ConfigRevision:     "rev-1",
		Protocol:           "vless",
		Transport:          "xhttp",
		Security:           "reality",
		WorkloadID:         "wl-1",
		WorkloadVersion:    benchmark.DefaultWorkloadVersion,
		MeasuredAt:         now,
		WindowStart:        now.Add(-time.Minute),
		WindowEnd:          now,
		Parallelism:        1,
		Attempts:           10,
		Successes:          5,
		Failures:           5,
		SuccessRate:        optimizer.Measured(0.99), // contradictory!
		DLAttemptedBytes:   1_000_000,
		DLTransferredBytes: 1_000_000,
		DLDurationMs:       1000,
		DLGoodputMbps:      optimizer.Measured(8.0),
		ULGoodputMbps:      optimizer.Missing("not_run"),
		ConnectMs:          optimizer.Measured(20),
		RTTP50Ms:           optimizer.Measured(50),
		RTTP95Ms:           optimizer.Measured(80),
		RTTP99Ms:           optimizer.Missing("n<20"),
		LoadedRTTMs:        optimizer.Missing("not_run"),
		JitterMs:           optimizer.Measured(5),
		PacketLossRate:     optimizer.Unsupported("http"),
		RetransmissionRate: optimizer.Unsupported("http"),
	}
	badBody, _ := json.Marshal(badSub)
	r422 := signedReq("/api/v1/benchmark/results", badBody, "nonce-0000000000000003", syntheticAgentIP+":51234")
	if r422.Code != http.StatusUnprocessableEntity {
		t.Fatalf("expected 422 for contradictory submission, got %d: %s", r422.Code, r422.Body.String())
	}

	// 4. Valid submission -> 201 Created; idempotent replay -> 200 OK; conflicting payload -> 409.
	goodSub := badSub
	goodSub.ResultID = "res-good-1"
	goodSub.SuccessRate = optimizer.Measured(0.5)
	goodSub.PayloadSHA256 = goodSub.CanonicalPayloadHash()
	goodBody, _ := json.Marshal(goodSub)
	r201 := signedReq("/api/v1/benchmark/results", goodBody, "nonce-0000000000000004", syntheticAgentIP+":51234")
	if r201.Code != http.StatusCreated {
		t.Fatalf("expected 201 on valid submission, got %d: %s", r201.Code, r201.Body.String())
	}
	r200 := signedReq("/api/v1/benchmark/results", goodBody, "nonce-0000000000000005", syntheticAgentIP+":51234")
	if r200.Code != http.StatusOK || !strings.Contains(r200.Body.String(), "idempotent_replay") {
		t.Fatalf("expected 200 idempotent_replay, got %d: %s", r200.Code, r200.Body.String())
	}
	conflictSub := goodSub
	conflictSub.DLTransferredBytes = 500_000
	conflictSub.DLGoodputMbps = optimizer.Measured(4.0)
	conflictSub.PayloadSHA256 = conflictSub.CanonicalPayloadHash()
	conflictBody, _ := json.Marshal(conflictSub)
	r409 := signedReq("/api/v1/benchmark/results", conflictBody, "nonce-0000000000000006", syntheticAgentIP+":51234")
	if r409.Code != http.StatusConflict {
		t.Fatalf("expected 409 on conflicting payload for same result_id, got %d: %s", r409.Code, r409.Body.String())
	}

	// 5. Revoked agent must immediately lose API access.
	_ = st.RevokeBenchmarkAgent(agID, "operator revoke test", now)
	rRev := signedReq("/api/v1/benchmark/heartbeat", hbBody, "nonce-0000000000000007", syntheticAgentIP+":51234")
	if rRev.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 after agent revocation, got %d", rRev.Code)
	}
}

func TestBridgeReportsAndExperimentPersistence(t *testing.T) {
	now := time.Date(2026, 9, 11, 12, 0, 0, 0, time.UTC)
	st, _, _ := openEvidenceStore(t, now)

	// Empty store ISP report must display INSUFFICIENT_EVIDENCE and Deployment authorization: false.
	covs := aggregate.BuildISPCoverage(nil, now)
	repText := FormatISPReport(covs[1]) // Irancell
	if !strings.Contains(repText, "INSUFFICIENT_EVIDENCE") || !strings.Contains(repText, "Deployment authorization: false") {
		t.Fatalf("unexpected empty ISP report:\n%s", repText)
	}
	repFA := FormatISPReportFA(covs[1])
	if !strings.Contains(repFA, "مجوز اعمال خودکار: false") {
		t.Fatalf("expected Persian authorization=false disclaimer:\n%s", repFA)
	}

	// Populate active results across 2 revisions for an experiment and test EvaluateExperiment.
	for _, id := range []string{"ag-a", "ag-b"} {
		sum := sha256.Sum256([]byte(id))
		_ = st.UpsertBenchmarkAgent(storage.BenchmarkAgent{
			AgentID: id, TokenHash: hex.EncodeToString(sum[:]), EnrollmentStatus: "enrolled",
			ExpectedISP: benchmark.ISPIrancell, ObservedISP: benchmark.ISPIrancell, ObservedASN: 44244,
			ObservedCountry: "IR", CreatedAt: now, UpdatedAt: now,
		})
	}
	if err := st.InsertExperimentDefinition(storage.ExperimentDefinitionRecord{
		ExperimentID:      "exp-bridge-1",
		Name:              "xhttp vs ws shadow test",
		BaselineArm:       "arm_a",
		CandidateArm:      "arm_b",
		BaselineRevision:  "rev-1",
		CandidateRevision: "rev-2",
		WorkloadID:        "wl-speed",
		WorkloadVersion:   benchmark.DefaultWorkloadVersion,
		EndpointID:        "ep-de-1",
		PolicyVersion:     optimizer.PolicyVersion,
		AllowProtocolDiff: true,
		Status:            "active",
		CreatedAt:         now,
	}); err != nil {
		t.Fatalf("InsertExperimentDefinition: %v", err)
	}

	for i := 0; i < 6; i++ {
		at := now.Add(-time.Duration(6-i) * 20 * time.Minute)
		ag := "ag-a"
		if i%2 == 1 {
			ag = "ag-b"
		}
		for armIdx, arm := range []string{"arm_a", "arm_b"} {
			rev := "rev-1"
			tr := "tcp"
			dl := 40.0
			ul := 20.0
			p95 := 100.0
			if armIdx == 1 {
				rev = "rev-2"
				tr = "xhttp"
				dl = 58.0
				ul = 30.0
				p95 = 90.0
			}
			jid := strings.Join([]string{"j", ag, arm, string(rune('a' + i))}, "-")
			rid := "res-" + jid
			_ = st.CreateBenchmarkJob(storage.BenchmarkJob{
				JobID: jid, AgentID: ag, EndpointID: "ep-de-1", NodeID: "n1", InboundID: 5,
				ConfigRevision: rev, Protocol: "vless", Transport: tr, Security: "reality",
				JobKind: "combined_speed", WorkloadID: "wl-speed", WorkloadVersion: benchmark.DefaultWorkloadVersion,
				ExperimentID: "exp-bridge-1", ExperimentArm: arm, PairID: "pair-" + string(rune('a'+i)),
				State: "completed", ByteBudget: 1 << 20, CreatedAt: at,
			})
			_, _, err := st.InsertBenchmarkResult(storage.BenchmarkResultRecord{
				ResultID: rid, JobID: jid, AgentID: ag, EndpointID: "ep-de-1",
				SchemaVersion: benchmark.ResultSchemaVersion, PayloadSHA256: rid,
				EvidenceSource:     string(benchmark.SourceActiveBenchmark),
				PathClassification: string(benchmark.PathOperatorAttested),
				NodeID:             "n1", InboundID: 5, ConfigRevision: rev, Protocol: "vless", Transport: tr, Security: "reality",
				WorkloadID: "wl-speed", WorkloadVersion: benchmark.DefaultWorkloadVersion,
				ISPFamily: benchmark.ISPIrancell, ASN: 44244, Region: "Tehran", AccessType: string(benchmark.AccessMobile),
				ExperimentID: "exp-bridge-1", ExperimentArm: arm, PairID: "pair-" + string(rune('a'+i)),
				MeasuredAt: at, ReceivedAt: at, WindowStart: at, WindowEnd: at.Add(time.Minute),
				Parallelism: 1, Attempts: 10, Successes: 10, Completed: 10,
				DLGoodputMbps: dl, DLGoodputState: string(optimizer.MetricMeasured),
				ULGoodputMbps: ul, ULGoodputState: string(optimizer.MetricMeasured),
				RTTP50Ms: 70, RTTP50State: string(optimizer.MetricMeasured),
				RTTP95Ms: p95, RTTP95State: string(optimizer.MetricMeasured),
				JitterMs: 4, JitterState: string(optimizer.MetricMeasured),
				PacketLossState: string(optimizer.MetricUnsupported), RetransState: string(optimizer.MetricUnsupported),
				ValidationStatus: benchmark.ValidationValid,
			}, nil)
			if err != nil {
				t.Fatalf("InsertBenchmarkResult: %v", err)
			}
		}
	}

	aggs, err := RefreshAggregates(st, aggregate.DefaultOptions(), now)
	if err != nil || len(aggs) != 2 {
		t.Fatalf("expected 2 arm aggregates persisted, got %d err=%v", len(aggs), err)
	}
	sum, err := EvaluateExperiment(st, "exp-bridge-1", optimizer.DefaultPolicy(), now)
	if err != nil {
		t.Fatalf("EvaluateExperiment: %v", err)
	}
	if sum.DeploymentApproved || sum.OptimizerResult.DeploymentApproved {
		t.Fatal("DeploymentApproved must always remain false")
	}
	if !sum.Comparable || !sum.OptimizerResult.ReviewEligible {
		t.Fatalf("expected comparable ReviewEligible experiment, got comparable=%v issues=%v res=%+v",
			sum.Comparable, sum.ComparabilityIssues, sum.OptimizerResult)
	}
	evals, err := st.ListExperimentEvaluations("exp-bridge-1", 10)
	if err != nil || len(evals) != 1 || evals[0].DeploymentApproved {
		t.Fatalf("expected persisted evaluation with DeploymentApproved=false, got %+v err=%v", evals, err)
	}
}
