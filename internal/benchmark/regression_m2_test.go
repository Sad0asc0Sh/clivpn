package benchmark

import (
	"math"
	"testing"
	"time"

	"clivpn/internal/storage"
)

func TestRegression_AuthoritativeJobMetadataMismatchRejected(t *testing.T) {
	now := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	opts := DefaultValidateOptions()
	opts.AuthoritativeSource = SourceActiveBenchmark

	baseSub, baseAgent, baseJob := validFixture(now)
	baseJob.NodeID = "master"
	baseJob.InboundID = 44
	baseJob.ConfigRevision = "rev-1"
	baseJob.Protocol = "vless"
	baseJob.Transport = "xhttp"
	baseJob.Security = "reality"
	baseJob.WorkloadVersion = "v1"
	baseJob.ExperimentID = "exp-1"
	baseJob.ExperimentArm = "baseline"
	baseJob.PairID = "pair-1"
	baseJob.State = "leased"
	baseJob.LeaseToken = "lease-authoritative-1"
	baseJob.ExpiresAt = now.Add(5 * time.Minute)

	baseSub.LeaseToken = "lease-authoritative-1"
	baseSub.PathClassification = PathOperatorAttested
	baseSub.ExperimentID = "exp-1"
	baseSub.ExperimentArm = "baseline"
	baseSub.PairID = "pair-1"

	cases := []struct {
		name   string
		mutate func(*ResultSubmission, *storage.BenchmarkJob)
	}{
		{"mismatched_node_id", func(s *ResultSubmission, _ *storage.BenchmarkJob) { s.NodeID = "other-node" }},
		{"mismatched_inbound_id", func(s *ResultSubmission, _ *storage.BenchmarkJob) { s.InboundID = 999 }},
		{"mismatched_config_revision", func(s *ResultSubmission, _ *storage.BenchmarkJob) { s.ConfigRevision = "rev-999" }},
		{"mismatched_protocol", func(s *ResultSubmission, _ *storage.BenchmarkJob) { s.Protocol = "vmess" }},
		{"mismatched_transport", func(s *ResultSubmission, _ *storage.BenchmarkJob) { s.Transport = "ws" }},
		{"mismatched_security", func(s *ResultSubmission, _ *storage.BenchmarkJob) { s.Security = "tls" }},
		{"mismatched_workload_version", func(s *ResultSubmission, _ *storage.BenchmarkJob) { s.WorkloadVersion = "v99" }},
		{"mismatched_experiment_id", func(s *ResultSubmission, _ *storage.BenchmarkJob) { s.ExperimentID = "exp-other" }},
		{"mismatched_experiment_arm", func(s *ResultSubmission, _ *storage.BenchmarkJob) { s.ExperimentArm = "candidate" }},
		{"mismatched_pair_id", func(s *ResultSubmission, _ *storage.BenchmarkJob) { s.PairID = "pair-other" }},
		{"mismatched_lease_token", func(s *ResultSubmission, _ *storage.BenchmarkJob) { s.LeaseToken = "lease-wrong" }},
		{"missing_lease_token", func(s *ResultSubmission, _ *storage.BenchmarkJob) { s.LeaseToken = "" }},
		{"cancelled_job_state", func(_ *ResultSubmission, j *storage.BenchmarkJob) { j.State = "cancelled" }},
		{"completed_job_state", func(_ *ResultSubmission, j *storage.BenchmarkJob) { j.State = "completed" }},
		{"pending_job_state", func(_ *ResultSubmission, j *storage.BenchmarkJob) { j.State = "pending" }},
		{"expired_job_lease", func(_ *ResultSubmission, j *storage.BenchmarkJob) { j.ExpiresAt = now.Add(-time.Second) }},
		{"byte_accounting_overflow", func(s *ResultSubmission, _ *storage.BenchmarkJob) {
			s.WarmupBytes = math.MaxInt64
			s.ProbeBytes = 100
		}},
		{"warmup_exceeds_job_budget", func(s *ResultSubmission, _ *storage.BenchmarkJob) {
			s.WarmupBytes = 60 << 20
		}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := baseSub
			j := baseJob
			tc.mutate(&s, &j)
			rep := ValidateSubmission(s, baseAgent, j, opts, now)
			if rep.Valid {
				t.Fatalf("%s: expected submission rejection, but ValidateSubmission returned valid", tc.name)
			}
		})
	}
}

func TestRegression_SafeArithmeticOverflowGuards(t *testing.T) {
	if _, ok := SafeAddInt64(math.MaxInt64, 1); ok {
		t.Fatal("expected SafeAddInt64 overflow")
	}
	if _, ok := SafeMulInt64(math.MaxInt64/2, 3); ok {
		t.Fatal("expected SafeMulInt64 overflow")
	}
	if _, ok := SafeMBToBytes(math.MaxInt); ok {
		t.Fatal("expected SafeMBToBytes overflow")
	}
	d := SafeDurationMs(math.MaxInt64, 5*time.Minute)
	if d != 5*time.Minute {
		t.Fatalf("SafeDurationMs overflow wrapped or exceeded cap: got %s", d)
	}
}
