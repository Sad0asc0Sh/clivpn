package benchmark

import (
	"math"
	"strings"
	"testing"
	"time"

	"clivpn/internal/optimizer"
	"clivpn/internal/storage"
)

func validFixture(now time.Time) (ResultSubmission, storage.BenchmarkAgent, storage.BenchmarkJob) {
	agent := storage.BenchmarkAgent{
		AgentID:          "agt-1",
		EnrollmentStatus: "enrolled",
		ExpectedISP:      ISPIrancell,
		ExpectedASN:      44244,
		ObservedISP:      ISPIrancell,
		ObservedASN:      44244,
		ObservedCountry:  "IR",
		ObservedRegion:   "Tehran",
		AccessType:       string(AccessMobile),
	}
	job := storage.BenchmarkJob{
		JobID:             "job-1",
		AgentID:           "agt-1",
		EndpointID:        "ep-1",
		NodeID:            "master",
		InboundID:         44,
		ConfigRevision:    "rev-1",
		Protocol:          "vless",
		Transport:         "xhttp",
		Security:          "reality",
		ExpectedPathClass: string(PathOperatorAttested),
		WorkloadID:        "bench-workload/v1",
		WorkloadVersion:   "v1",
		State:             "leased",
		LeaseToken:        "lease-1",
		ByteBudget:        64 << 20,
		ExpiresAt:         now.Add(time.Minute),
	}
	sub := ResultSubmission{
		SchemaVersion:      ResultSchemaVersion,
		ResultID:           "res-1",
		JobID:              "job-1",
		LeaseToken:         "lease-1",
		AgentID:            "agt-1",
		EndpointID:         "ep-1",
		EvidenceSource:     SourceActiveBenchmark,
		GoodputKind:        GoodputApplication,
		PathClassification: PathOperatorAttested,
		NodeID:             "master",
		InboundID:          44,
		ConfigRevision:     "rev-1",
		Protocol:           "vless",
		Transport:          "xhttp",
		Security:           "reality",
		WorkloadID:         "bench-workload/v1",
		WorkloadVersion:    "v1",
		Region:             "Tehran",
		AccessType:         AccessMobile,
		MeasuredAt:         now.Add(-10 * time.Second),
		WindowStart:        now.Add(-60 * time.Second),
		WindowEnd:          now.Add(-10 * time.Second),
		WarmupMs:           500,
		DurationMs:         5000,
		Parallelism:        2,
		Attempts:           30,
		Successes:          30,
		Failures:           0,
		Completed:          30,
		SuccessRate:        optimizer.Measured(1.0),
		DLAttemptedBytes:   12_500_000,
		DLTransferredBytes: 12_500_000,
		DLDurationMs:       2000,
		DLGoodputMbps:      optimizer.Measured(50.0),
		ULAttemptedBytes:   6_250_000,
		ULTransferredBytes: 6_250_000,
		ULDurationMs:       2000,
		ULGoodputMbps:      optimizer.Measured(25.0),
		ConnectMs:          optimizer.Measured(15.0),
		RTTP50Ms:           optimizer.Measured(42.0),
		RTTP95Ms:           optimizer.Measured(58.0),
		RTTP99Ms:           optimizer.Measured(64.0),
		LoadedRTTMs:        optimizer.Measured(72.0),
		JitterMs:           optimizer.Measured(4.5),
		JitterDefinition:   JitterDefIPDV,
		PacketLossRate:     optimizer.Unsupported("not_measurable"),
		RetransmissionRate: optimizer.Unsupported("not_measurable"),
	}
	return sub, agent, job
}

func TestValidateSubmissionAcceptsValidAndRejectsTampering(t *testing.T) {
	now := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	opts := DefaultValidateOptions()
	opts.AuthoritativeSource = SourceActiveBenchmark

	sub, agent, job := validFixture(now)
	rep := ValidateSubmission(sub, agent, job, opts, now)
	if !rep.Valid || rep.Status != ValidationValid {
		t.Fatalf("valid submission rejected: %+v", rep)
	}
	if rep.AuthoritativeDLGoodput.Value != 50.0 || rep.AuthoritativeULGoodput.Value != 25.0 {
		t.Fatalf("unexpected authoritative goodput: dl=%+v ul=%+v", rep.AuthoritativeDLGoodput, rep.AuthoritativeULGoodput)
	}

	cases := []struct {
		name   string
		mutate func(*ResultSubmission, *storage.BenchmarkAgent, *storage.BenchmarkJob)
	}{
		{"wrong_schema", func(s *ResultSubmission, _ *storage.BenchmarkAgent, _ *storage.BenchmarkJob) { s.SchemaVersion = 99 }},
		{"revoked_agent", func(_ *ResultSubmission, a *storage.BenchmarkAgent, _ *storage.BenchmarkJob) {
			a.EnrollmentStatus = "revoked"
		}},
		{"source_escalation", func(s *ResultSubmission, _ *storage.BenchmarkAgent, _ *storage.BenchmarkJob) {
			s.EvidenceSource = SourceSyntheticDemo
		}},
		{"clock_skew_future", func(s *ResultSubmission, _ *storage.BenchmarkAgent, _ *storage.BenchmarkJob) {
			s.MeasuredAt = now.Add(10 * time.Minute)
		}},
		{"clock_skew_past", func(s *ResultSubmission, _ *storage.BenchmarkAgent, _ *storage.BenchmarkJob) {
			s.MeasuredAt = now.Add(-10 * time.Minute)
		}},
		{"contradictory_success_rate", func(s *ResultSubmission, _ *storage.BenchmarkAgent, _ *storage.BenchmarkJob) {
			s.Successes = 15
			s.Failures = 15
			s.Completed = 15
			s.SuccessRate = optimizer.Measured(0.99)
		}},
		{"contradictory_dl_goodput", func(s *ResultSubmission, _ *storage.BenchmarkAgent, _ *storage.BenchmarkJob) {
			s.DLGoodputMbps = optimizer.Measured(500.0)
		}},
		{"nan_rtt", func(s *ResultSubmission, _ *storage.BenchmarkAgent, _ *storage.BenchmarkJob) {
			s.RTTP95Ms = optimizer.Measured(math.NaN())
		}},
		{"p95_below_p50", func(s *ResultSubmission, _ *storage.BenchmarkAgent, _ *storage.BenchmarkJob) {
			s.RTTP95Ms = optimizer.Measured(20.0)
		}},
		{"p95_minus_p50_jitter", func(s *ResultSubmission, _ *storage.BenchmarkAgent, _ *storage.BenchmarkJob) {
			s.JitterDefinition = "p95_minus_p50"
		}},
		{"exceeds_job_budget", func(s *ResultSubmission, _ *storage.BenchmarkAgent, _ *storage.BenchmarkJob) {
			s.DLAttemptedBytes = 100 << 20
			s.DLTransferredBytes = 100 << 20
		}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s2, a2, j2 := validFixture(now)
			tc.mutate(&s2, &a2, &j2)
			r := ValidateSubmission(s2, a2, j2, opts, now)
			if r.Valid || r.Status != ValidationRejected {
				t.Fatalf("expected rejection for %s, got %+v", tc.name, r)
			}
		})
	}
}

func TestValidateSubmissionFlagsMismatchVPSAndScrubsPII(t *testing.T) {
	now := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	sub, agent, job := validFixture(now)
	agent.ObservedCountry = "DE"
	agent.ObservedISP = "Hetzner"
	agent.ObservedASN = 24940
	sub.Region = "Tehran 198.51.100.42"
	sub.CoreVersion = "xray 550e8400-e29b-41d4-a716-446655440000"

	rep := ValidateSubmission(sub, agent, job, DefaultValidateOptions(), now)
	if !rep.Valid || rep.Status != ValidationFlagged {
		t.Fatalf("expected flagged valid status, got %+v", rep)
	}
	joined := strings.Join(rep.Flags, ",")
	for _, want := range []string{"isp_identity_mismatch", "foreign_vps_not_last_mile", "sensitive_literal_scrubbed:region"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("missing flag %q in %v", want, rep.Flags)
		}
	}
	if strings.Contains(rep.SanitizedSubmission.Region, "198.51.100.42") ||
		strings.Contains(rep.SanitizedSubmission.CoreVersion, "550e8400") {
		t.Fatalf("PII not scrubbed: %+v", rep.SanitizedSubmission)
	}
}
