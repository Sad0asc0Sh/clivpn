package storage

import (
	"errors"
	"testing"
	"time"
)

func seedAgentAndEndpoint(t *testing.T, s *Store, now time.Time) {
	t.Helper()
	if err := s.UpsertBenchmarkAgent(BenchmarkAgent{
		AgentID:          "agt-1",
		Name:             "tehran-irancell",
		TokenHash:        "hash-1",
		TokenKeyID:       "ak-1",
		EnrollmentStatus: "enrolled",
		ExpectedISP:      "Irancell (ایرانسل)",
		ExpectedASN:      44244,
		AccessType:       "mobile",
		Capabilities:     []string{"download", "upload", "rtt"},
		CreatedAt:        now,
		UpdatedAt:        now,
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.UpsertBenchmarkEndpoint(BenchmarkEndpoint{
		EndpointID:     "ep-1",
		BaseURL:        "https://bench.example.com:9444",
		Purpose:        "both",
		Region:         "de-fra",
		NodeID:         "master",
		Enabled:        true,
		MaxConcurrency: 4,
		MaxDownloadMB:  64,
		MaxUploadMB:    64,
		DailyBudgetMB:  2048,
		CreatedAt:      now,
		UpdatedAt:      now,
	}); err != nil {
		t.Fatal(err)
	}
}

func TestBenchmarkAgentLifecycleAndTokenRotation(t *testing.T) {
	s := openTest(t)
	now := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	seedAgentAndEndpoint(t, s, now)

	if err := s.UpdateBenchmarkAgentHeartbeat("agt-1", "v1.5.0", []string{"download", "rtt"}, "Irancell (ایرانسل)", 44244, "IR", "Tehran", now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	agt, err := s.BenchmarkAgentByTokenHash("hash-1")
	if err != nil {
		t.Fatal(err)
	}
	if agt.AgentID != "agt-1" || agt.ObservedASN != 44244 || agt.AgentVersion != "v1.5.0" {
		t.Fatalf("unexpected agent: %+v", agt)
	}

	if err := s.RotateBenchmarkAgentToken("agt-1", "hash-2", "ak-2", now.Add(2*time.Minute)); err != nil {
		t.Fatal(err)
	}
	if _, err := s.BenchmarkAgentByTokenHash("hash-1"); err == nil {
		t.Fatal("old token hash must not resolve after rotation")
	}
	if _, err := s.BenchmarkAgentByTokenHash("hash-2"); err != nil {
		t.Fatalf("new token hash failed: %v", err)
	}

	if err := s.RevokeBenchmarkAgent("agt-1", "compromised", now.Add(3*time.Minute)); err != nil {
		t.Fatal(err)
	}
	revoked, err := s.BenchmarkAgentByID("agt-1")
	if err != nil {
		t.Fatal(err)
	}
	if revoked.EnrollmentStatus != "revoked" || revoked.RevokedAt.IsZero() {
		t.Fatalf("revocation not persisted: %+v", revoked)
	}
	if err := s.UpdateBenchmarkAgentHeartbeat("agt-1", "v1.5.0", nil, "", 0, "", "", now.Add(4*time.Minute)); err == nil {
		t.Fatal("revoked agent heartbeat must be rejected")
	}
}

func TestBenchmarkJobDedupeClaimAndForeignKeys(t *testing.T) {
	s := openTest(t)
	now := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	seedAgentAndEndpoint(t, s, now)

	// Foreign key enforcement must reject unknown agent/endpoint.
	err := s.CreateBenchmarkJob(BenchmarkJob{
		JobID: "job-bad-fk", AgentID: "missing", EndpointID: "ep-1",
		JobKind: "rtt", WorkloadID: "w1", State: "pending", CreatedAt: now,
	})
	if err == nil {
		t.Fatal("foreign key must reject unknown agent_id")
	}

	job := BenchmarkJob{
		JobID: "job-1", DedupeKey: "dedupe-1", AgentID: "agt-1", EndpointID: "ep-1",
		NodeID: "master", InboundID: 1, ConfigRevision: "rev-1",
		Protocol: "vless", Transport: "xhttp", Security: "reality",
		JobKind: "combined_speed", WorkloadID: "bench-workload/v1", WorkloadVersion: "v1",
		ParamsJSON: `{"download_bytes":1048576}`, State: "pending",
		ByteBudget: 20 << 20, MaxRetries: 2, CreatedAt: now,
	}
	if err := s.CreateBenchmarkJob(job); err != nil {
		t.Fatal(err)
	}
	dup := job
	dup.JobID = "job-2"
	if err := s.CreateBenchmarkJob(dup); !errors.Is(err, ErrConflict) {
		t.Fatalf("duplicate active dedupe key err = %v, want ErrConflict", err)
	}

	claimed, ok, err := s.ClaimNextBenchmarkJob("agt-1", "lease-1", now.Add(time.Second), now.Add(2*time.Minute))
	if err != nil || !ok || claimed.State != "leased" || claimed.JobID != "job-1" {
		t.Fatalf("ClaimNextBenchmarkJob = %+v ok=%v err=%v", claimed, ok, err)
	}
	if _, ok2, err := s.ClaimNextBenchmarkJob("agt-1", "lease-2", now.Add(2*time.Second), now.Add(3*time.Minute)); err != nil || ok2 {
		t.Fatalf("second claim while leased must return ok=false, got ok=%v err=%v", ok2, err)
	}

	used, err := s.BenchmarkBytesUsedSince("agt-1", "", now.Add(-time.Hour))
	if err != nil || used != 20<<20 {
		t.Fatalf("inflight byte budget accounting = %d, err=%v", used, err)
	}

	cancelled, err := s.CancelActiveBenchmarkJobs("operator stop", now.Add(3*time.Second))
	if err != nil || cancelled != 1 {
		t.Fatalf("cancelled = %d, err=%v", cancelled, err)
	}
	afterCancel, err := s.BenchmarkJobByID("job-1")
	if err != nil || afterCancel.State != "cancelled" {
		t.Fatalf("afterCancel = %+v err=%v", afterCancel, err)
	}
}

func TestBenchmarkResultIdempotencyNonceInvalidationAndPrune(t *testing.T) {
	s := openTest(t)
	now := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	seedAgentAndEndpoint(t, s, now)

	fresh, err := s.RecordBenchmarkNonce("agt-1", "nonce-1", now, now.Add(5*time.Minute))
	if err != nil || !fresh {
		t.Fatalf("first nonce must succeed: fresh=%v err=%v", fresh, err)
	}
	replayNonce, err := s.RecordBenchmarkNonce("agt-1", "nonce-1", now, now.Add(5*time.Minute))
	if err != nil || replayNonce {
		t.Fatalf("replayed nonce must return false: replay=%v err=%v", replayNonce, err)
	}

	oldTime := now.AddDate(0, 0, -40)
	for _, id := range []string{"job-old", "job-fresh"} {
		if err := s.CreateBenchmarkJob(BenchmarkJob{
			JobID: id, AgentID: "agt-1", EndpointID: "ep-1", NodeID: "master", InboundID: 44,
			ConfigRevision: "rev-1", JobKind: "combined_speed", WorkloadID: "w1",
			State: "completed", CreatedAt: oldTime,
		}); err != nil {
			t.Fatal(err)
		}
	}

	resOld := BenchmarkResultRecord{
		ResultID: "res-old", JobID: "job-old", AgentID: "agt-1", EndpointID: "ep-1",
		SchemaVersion: 1, PayloadSHA256: "sha-old", EvidenceSource: "active_benchmark",
		NodeID: "master", InboundID: 44, ConfigRevision: "rev-1",
		WorkloadID: "w1", ISPFamily: "Irancell (ایرانسل)", ASN: 44244,
		MeasuredAt: oldTime, ReceivedAt: oldTime, WindowStart: oldTime, WindowEnd: oldTime.Add(time.Minute),
		Attempts: 10, Successes: 10, DLTransferredBytes: 1000, ValidationStatus: "valid",
	}
	if _, _, err := s.InsertBenchmarkResult(resOld, []BenchmarkAttemptRecord{{
		AttemptID: "att-old", ResultID: "res-old", JobID: "job-old", Seq: 1,
		Direction: "download", AttemptedBytes: 1000, TransferredBytes: 1000, Succeeded: true, RecordedAt: oldTime,
	}}); err != nil {
		t.Fatal(err)
	}

	resFresh := resOld
	resFresh.ResultID = "res-fresh"
	resFresh.JobID = "job-fresh"
	resFresh.PayloadSHA256 = "sha-fresh"
	resFresh.MeasuredAt = now.Add(-10 * time.Minute)
	resFresh.ReceivedAt = now.Add(-10 * time.Minute)
	resFresh.WindowStart = now.Add(-15 * time.Minute)
	resFresh.WindowEnd = now.Add(-10 * time.Minute)
	if replayed, conflict, err := s.InsertBenchmarkResult(resFresh, nil); err != nil || replayed || conflict {
		t.Fatalf("fresh insert = replayed:%v conflict:%v err:%v", replayed, conflict, err)
	}
	// Exact duplicate -> idempotent replay.
	if replayed, conflict, err := s.InsertBenchmarkResult(resFresh, nil); err != nil || !replayed || conflict {
		t.Fatalf("idempotent insert = replayed:%v conflict:%v err:%v", replayed, conflict, err)
	}
	// Different payload for same result_id -> conflict.
	tampered := resFresh
	tampered.PayloadSHA256 = "sha-tampered"
	if replayed, conflict, err := s.InsertBenchmarkResult(tampered, nil); !errors.Is(err, ErrConflict) || replayed || !conflict {
		t.Fatalf("conflicting result_id = replayed:%v conflict:%v err:%v", replayed, conflict, err)
	}

	// Auditable soft-invalidation.
	if err := s.InvalidateBenchmarkResult("res-fresh", "admin", "bad clock", now); err != nil {
		t.Fatal(err)
	}
	visible, err := s.QueryBenchmarkResults(BenchmarkResultFilter{ISPFamily: "Irancell (ایرانسل)"})
	if err != nil || len(visible) != 1 || visible[0].ResultID != "res-old" {
		t.Fatalf("invalidated result leaked into default query: %+v err=%v", visible, err)
	}
	all, err := s.QueryBenchmarkResults(BenchmarkResultFilter{IncludeInvalidated: true})
	if err != nil || len(all) != 2 {
		t.Fatalf("IncludeInvalidated = %d, want 2", len(all))
	}

	// Retention prune deletes expired nonces, expired aggregates, and old results/attempts/jobs.
	if err := s.UpsertBenchmarkAggregate(BenchmarkAggregateRecord{
		AggregateKey: "agg-exp", EvidenceSource: "active_benchmark", ISPFamily: "Irancell (ایرانسل)",
		WorkloadID: "w1", CoverageStatus: "VERIFIED_COVERAGE", EvidenceQuality: "valid",
		PayloadJSON: "{}", LastMeasuredAt: oldTime, ComputedAt: oldTime, ExpiresAt: now.Add(-time.Minute),
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.PruneBenchmark(30, now); err != nil {
		t.Fatal(err)
	}
	if _, err := s.BenchmarkResultByID("res-old"); err == nil {
		t.Fatal("expired result must be pruned")
	}
	if _, err := s.BenchmarkResultByID("res-fresh"); err != nil {
		t.Fatalf("fresh result must survive prune: %v", err)
	}
}

func TestExperimentDefinitionAndEvaluationStorage(t *testing.T) {
	s := openTest(t)
	now := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)

	def := ExperimentDefinitionRecord{
		ExperimentID: "exp-1", Name: "tcp vs xhttp",
		BaselineArm: "baseline", CandidateArm: "candidate",
		BaselineRevision: "rev-1", CandidateRevision: "rev-2",
		WorkloadID: "w1", WorkloadVersion: "v1", EndpointID: "ep-1",
		ContextJSON: `{"asn":44244}`, PolicyVersion: "aio-eval/v1",
		Status: "active", CreatedBy: "op", CreatedAt: now,
	}
	if err := s.InsertExperimentDefinition(def); err != nil {
		t.Fatal(err)
	}
	if err := s.InsertExperimentEvaluation(ExperimentEvaluationRecord{
		EvaluationID: "eval-1", ExperimentID: "exp-1", PairID: "pair-1",
		PolicyVersion: "aio-eval/v1", DecisionID: "sha256:abc",
		ReviewEligible: true, DeploymentApproved: true, Comparable: true,
		SummaryJSON: `{"ok":true}`, EvaluatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	evals, err := s.ListExperimentEvaluations("exp-1", 10)
	if err != nil || len(evals) != 1 {
		t.Fatalf("ListExperimentEvaluations: %+v err=%v", evals, err)
	}
	if evals[0].DeploymentApproved {
		t.Fatal("storage must never persist deployment_approved=true")
	}
}
