package evidence

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"clivpn/internal/benchmark"
	"clivpn/internal/benchmark/agent"
	"clivpn/internal/benchmark/aggregate"
	"clivpn/internal/benchmark/scheduler"
	"clivpn/internal/config"
	"clivpn/internal/optimizer"
	"clivpn/internal/storage"
)

func buildValidSubmission(agID, jobID, resID, epID, lease string, now time.Time) benchmark.ResultSubmission {
	sub := benchmark.ResultSubmission{
		SchemaVersion:      benchmark.ResultSchemaVersion,
		ResultID:           resID,
		JobID:              jobID,
		LeaseToken:         lease,
		AgentID:            agID,
		EndpointID:         epID,
		EvidenceSource:     benchmark.SourceActiveBenchmark,
		GoodputKind:        benchmark.GoodputApplication,
		PathClassification: benchmark.PathOperatorAttested,
		NodeID:             "node-de",
		InboundID:          9,
		ConfigRevision:     "rev-authoritative",
		Protocol:           "vless",
		Transport:          "xhttp",
		Security:           "reality",
		WorkloadID:         "wl-1",
		WorkloadVersion:    benchmark.DefaultWorkloadVersion,
		ExperimentID:       "exp-1",
		ExperimentArm:      "baseline",
		PairID:             "pair-1",
		MeasuredAt:         now,
		WindowStart:        now.Add(-time.Minute),
		WindowEnd:          now,
		WarmupMs:           100,
		DurationMs:         2000,
		Parallelism:        1,
		Attempts:           10,
		Successes:          10,
		Failures:           0,
		Completed:          10,
		SuccessRate:        optimizer.Measured(1.0),
		DLAttemptedBytes:   1_000_000,
		DLTransferredBytes: 1_000_000,
		DLDurationMs:       1000,
		DLGoodputMbps:      optimizer.Measured(8.0),
		ULAttemptedBytes:   500_000,
		ULTransferredBytes: 500_000,
		ULDurationMs:       1000,
		ULGoodputMbps:      optimizer.Measured(4.0),
		ConnectMs:          optimizer.Measured(10),
		RTTP50Ms:           optimizer.Measured(20),
		RTTP95Ms:           optimizer.Measured(30),
		RTTP99Ms:           optimizer.Missing("insufficient_samples"),
		LoadedRTTMs:        optimizer.Missing("not_measured"),
		JitterMs:           optimizer.Measured(2),
		JitterDefinition:   benchmark.JitterDefIPDV,
		PacketLossRate:     optimizer.Unsupported("not_measurable"),
		RetransmissionRate: optimizer.Unsupported("not_measurable"),
	}
	sub.PayloadSHA256 = sub.CanonicalPayloadHash()
	return sub
}

func TestRegression_AuthoritativeJobBindingDuplicateResultAndCancelledJob(t *testing.T) {
	now := time.Date(2026, 9, 10, 12, 0, 0, 0, time.UTC)
	st, agID, rawTok := openEvidenceStore(t, now)

	schedCfg := config.BenchmarkSchedulerConfig{
		Enabled:                  true,
		MaxConcurrentPerAgent:    4,
		MaxConcurrentPerEndpoint: 4,
		MaxConcurrentGlobal:      4,
		PerAgentDailyMB:          128,
		PerNodeDailyMB:           256,
		GlobalDailyMB:            512,
		JobTimeoutSeconds:        60,
	}
	sched := scheduler.New(st, schedCfg, func() time.Time { return now })
	ph := NewPanelHandler(st, sched, nil, config.BenchmarkConfig{
		Enabled:              true,
		MaxClockSkewSeconds:  120,
		MaxRequestBytes:      256 << 10,
		AgentRateLimitPerMin: 60,
		Scheduler:            schedCfg,
	})
	ph.Now = func() time.Time { return now }
	handler := ph.Handler()

	if err := st.CreateBenchmarkJob(storage.BenchmarkJob{
		JobID: "job-auth-1", AgentID: agID, EndpointID: "ep-de-1",
		NodeID: "node-de", InboundID: 9, ConfigRevision: "rev-authoritative",
		Protocol: "vless", Transport: "xhttp", Security: "reality",
		JobKind: string(benchmark.JobCombinedSpeed), WorkloadID: "wl-1", WorkloadVersion: benchmark.DefaultWorkloadVersion,
		ExperimentID: "exp-1", ExperimentArm: "baseline", PairID: "pair-1",
		State: "leased", LeaseToken: "lease-1", ByteBudget: 10 << 20, CreatedAt: now, StartedAt: now, ExpiresAt: now.Add(2 * time.Minute),
	}); err != nil {
		t.Fatalf("seed job-auth-1: %v", err)
	}
	if err := st.CreateBenchmarkJob(storage.BenchmarkJob{
		JobID: "job-cancelled-1", AgentID: agID, EndpointID: "ep-de-1",
		NodeID: "node-de", InboundID: 9, ConfigRevision: "rev-authoritative",
		Protocol: "vless", Transport: "xhttp", Security: "reality",
		JobKind: string(benchmark.JobCombinedSpeed), WorkloadID: "wl-1", WorkloadVersion: benchmark.DefaultWorkloadVersion,
		State: "cancelled", LeaseToken: "lease-2", ByteBudget: 10 << 20, CreatedAt: now, FinishedAt: now,
	}); err != nil {
		t.Fatalf("seed job-cancelled-1: %v", err)
	}

	post := func(sub benchmark.ResultSubmission, nonce string) *httptest.ResponseRecorder {
		raw, _ := json.Marshal(sub)
		req := httptest.NewRequest(http.MethodPost, "/api/v1/benchmark/results", bytes.NewReader(raw))
		req.RemoteAddr = "198.51.100.42:40000"
		agent.SignRequest(req, agID, rawTok, nonce, now, raw)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec
	}

	// 1. Agent tries to override ConfigRevision and InboundID on job-auth-1 -> MUST be rejected.
	spoofed := buildValidSubmission(agID, "job-auth-1", "res-spoof-1", "ep-de-1", "lease-1", now)
	spoofed.InboundID = 999
	spoofed.ConfigRevision = "rev-spoofed"
	spoofed.ExperimentArm = "candidate"
	spoofed.PayloadSHA256 = spoofed.CanonicalPayloadHash()
	rSpoof := post(spoofed, "nonce-spoof-000000001")
	if rSpoof.Code == http.StatusCreated || rSpoof.Code == http.StatusOK {
		t.Fatalf("spoofed job metadata must be rejected, got HTTP %d: %s", rSpoof.Code, rSpoof.Body.String())
	}

	// 2. Cancelled job must reject result submission.
	forCancelled := buildValidSubmission(agID, "job-cancelled-1", "res-cancel-1", "ep-de-1", "lease-2", now)
	forCancelled.ExperimentID = ""
	forCancelled.ExperimentArm = ""
	forCancelled.PairID = ""
	forCancelled.PayloadSHA256 = forCancelled.CanonicalPayloadHash()
	rCancel := post(forCancelled, "nonce-cancel-00000001")
	if rCancel.Code == http.StatusCreated || rCancel.Code == http.StatusOK {
		t.Fatalf("cancelled job submission must be rejected, got HTTP %d: %s", rCancel.Code, rCancel.Body.String())
	}

	// 3. Valid submission succeeds once, replay returns 200 even after completion,
	// and second distinct result_id for same job MUST be rejected (409).
	valid1 := buildValidSubmission(agID, "job-auth-1", "res-valid-1", "ep-de-1", "lease-1", now)
	rOK := post(valid1, "nonce-valid-000000001")
	if rOK.Code != http.StatusCreated {
		t.Fatalf("expected 201 on valid submission, got %d: %s", rOK.Code, rOK.Body.String())
	}
	rReplay := post(valid1, "nonce-valid-000000001b")
	if rReplay.Code != http.StatusOK {
		t.Fatalf("expected 200 idempotent replay after job completion, got %d: %s", rReplay.Code, rReplay.Body.String())
	}
	validDupJob := buildValidSubmission(agID, "job-auth-1", "res-valid-SECOND-RESULT", "ep-de-1", "lease-1", now)
	rDupJob := post(validDupJob, "nonce-valid-000000002")
	if rDupJob.Code != http.StatusConflict {
		t.Fatalf("expected 409 conflict on duplicate execution result for same job, got HTTP %d: %s", rDupJob.Code, rDupJob.Body.String())
	}
}

func TestRegression_UnverifiedLegacyAggregateNeverTrustedForInboundEvaluation(t *testing.T) {
	now := time.Date(2026, 9, 10, 12, 0, 0, 0, time.UTC)
	// Legacy BenchmarkResultRecord without any verified tunnel/path evidence (e.g. from direct endpoint only or unverified path).
	var rows []storage.BenchmarkResultRecord
	for i := 0; i < 4; i++ {
		ag := "ag-1"
		if i%2 == 1 {
			ag = "ag-2"
		}
		rows = append(rows, storage.BenchmarkResultRecord{
			ResultID:           "legacy-" + string(rune('a'+i)),
			JobID:              "job-legacy-" + string(rune('a'+i)),
			AgentID:            ag,
			EndpointID:         "ep-1",
			SchemaVersion:      benchmark.ResultSchemaVersion,
			EvidenceSource:     string(benchmark.SourceActiveBenchmark),
			NodeID:             "node-1",
			InboundID:          7,
			ConfigRevision:     "rev-1",
			Protocol:           "vless",
			Transport:          "xhttp",
			Security:           "reality",
			WorkloadID:         "wl-speed",
			WorkloadVersion:    benchmark.DefaultWorkloadVersion,
			ISPFamily:          benchmark.ISPIrancell,
			ASN:                44244,
			Region:             "Tehran",
			AccessType:         string(benchmark.AccessMobile),
			AccessTypeVerified: true,
			MeasuredAt:         now.Add(-time.Duration(i+1) * 20 * time.Minute),
			WindowStart:        now.Add(-time.Duration(i+1) * 20 * time.Minute),
			WindowEnd:          now.Add(-time.Duration(i) * 20 * time.Minute),
			Parallelism:        1,
			Attempts:           15,
			Successes:          15,
			DLGoodputMbps:      60,
			DLGoodputState:     string(optimizer.MetricMeasured),
			ULGoodputMbps:      25,
			ULGoodputState:     string(optimizer.MetricMeasured),
			ValidationStatus:   benchmark.ValidationValid,
		})
	}
	aggs := aggregate.Compute(rows, aggregate.DefaultOptions(), now)
	if len(aggs) == 1 && aggs[0].OperationalEligible {
		t.Fatalf("legacy/unverified inbound result without path attribution must NOT be operationally eligible: %+v", aggs[0])
	}
}
