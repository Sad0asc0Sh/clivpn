package lab

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"clivpn/internal/benchmark"
	"clivpn/internal/benchmark/agent"
	"clivpn/internal/benchmark/aggregate"
	"clivpn/internal/benchmark/endpoint"
	"clivpn/internal/capability"
	"clivpn/internal/profile"
	"clivpn/internal/storage"
)

func validLabRevision(t *testing.T, now time.Time) profile.ProfileRevision {
	t.Helper()
	_, examples := profile.FixtureExamples(now)
	if len(examples) == 0 {
		t.Fatal("expected fixture examples")
	}
	return examples[0]
}

func writeMockBinaryScript(t *testing.T, dir, name, body string) (string, string) {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(body), 0o755); err != nil {
		t.Fatalf("write script %s: %v", name, err)
	}
	sum, err := capability.ComputeFileSHA256(p)
	if err != nil {
		t.Fatalf("hash script %s: %v", name, err)
	}
	return p, sum
}

func TestLabDisabledByDefaultFailsClosed(t *testing.T) {
	now := time.Date(2026, 7, 1, 12, 0, 0, 0, time.UTC)
	reg := capability.DefaultRegistry(now)
	runner, err := NewRunner(DefaultSandboxPolicy(), DefaultLimits(), reg)
	if err != nil {
		t.Fatalf("NewRunner: %v", err)
	}
	res, runErr := runner.Run(context.Background(), RunRequest{
		LabRunID:        "run-disabled",
		ProfileRevision: validLabRevision(t, now),
		ArtifactBaseDir: t.TempDir(),
		Now:             now,
	})
	if !errors.Is(runErr, ErrLabDisabled) {
		t.Fatalf("expected ErrLabDisabled, got %v", runErr)
	}
	if res.OperationalEligible || res.DeploymentApproved || res.RealRuntimeValidated {
		t.Fatalf("disabled lab run unexpectedly set approval flags: %+v", res)
	}
}

func TestSandboxRejectsUnauthorizedDestinationsAndProductionPaths(t *testing.T) {
	policy := DefaultSandboxPolicy()
	policy.Enabled = true
	policy.AllowProductionAccess = true // must be forcibly reset to false
	if err := EnforceInvariant(&policy); err != nil {
		t.Fatalf("EnforceInvariant: %v", err)
	}
	if policy.AllowProductionAccess {
		t.Fatal("AllowProductionAccess must always be forcibly reset to false")
	}

	reg := capability.DefaultRegistry(time.Now().UTC())
	runner, err := NewRunner(policy, DefaultLimits(), reg)
	if err != nil {
		t.Fatalf("NewRunner: %v", err)
	}
	now := time.Date(2026, 7, 1, 12, 0, 0, 0, time.UTC)
	rev := validLabRevision(t, now)

	// Reject public or LAN non-loopback targets
	for _, badURL := range []string{
		"https://example.com:8443",
		"http://10.0.0.5:8080",
		"http://192.168.1.10:8080",
		"http://user:pass@127.0.0.1:8080",
	} {
		_, rerr := runner.Run(context.Background(), RunRequest{
			LabRunID:        "run-bad-dest",
			ProfileRevision: rev,
			RunFixtureTest:  true,
			TargetURL:       badURL,
			EndpointID:      "ep-1",
			ArtifactBaseDir: t.TempDir(),
			Now:             now,
		})
		if !errors.Is(rerr, ErrUnauthorizedDestination) {
			t.Fatalf("target %q should fail ErrUnauthorizedDestination, got %v", badURL, rerr)
		}
	}

	// Reject production directory access
	_, perr := runner.Run(context.Background(), RunRequest{
		LabRunID:        "run-prod-path",
		ProfileRevision: rev,
		ArtifactBaseDir: "/var/lib/clivpn",
		Now:             now,
	})
	if !errors.Is(perr, ErrUnsafeSandboxPath) {
		t.Fatalf("production path should fail ErrUnsafeSandboxPath, got %v", perr)
	}

	// Reject caller-declared production root overlap
	customProd := t.TempDir()
	_, rerr := runner.Run(context.Background(), RunRequest{
		LabRunID:        "run-prod-root",
		ProfileRevision: rev,
		ArtifactBaseDir: customProd,
		ProductionRoots: []string{customProd},
		Now:             now,
	})
	if !errors.Is(rerr, ErrUnsafeSandboxPath) {
		t.Fatalf("custom production root overlap should fail ErrUnsafeSandboxPath, got %v", rerr)
	}
}

func TestLabHandlesMissingBinaryHonestlyWithoutFakeRuntime(t *testing.T) {
	now := time.Date(2026, 7, 1, 12, 0, 0, 0, time.UTC)
	policy := DefaultSandboxPolicy()
	policy.Enabled = true
	workRoot := t.TempDir()
	policy.AllowedWorkRoot = workRoot
	reg := capability.DefaultRegistry(now)
	runner, err := NewRunner(policy, DefaultLimits(), reg)
	if err != nil {
		t.Fatalf("NewRunner: %v", err)
	}

	res, rerr := runner.Run(context.Background(), RunRequest{
		LabRunID:        "run-no-bin",
		ProfileRevision: validLabRevision(t, now),
		ArtifactBaseDir: workRoot,
		Now:             now,
	})
	if rerr != nil {
		t.Fatalf("unexpected error when binary optional/unavailable: %v", rerr)
	}
	if res.Status != RunUnavailable || res.ExecutionKind != ExecutionRuntimeUnavailable {
		t.Fatalf("expected UNAVAILABLE runtime status, got status=%s kind=%s", res.Status, res.ExecutionKind)
	}
	if res.RealRuntimeValidated || res.OperationalEligible || res.DeploymentApproved {
		t.Fatalf("missing binary must never set RealRuntimeValidated or approvals: %+v", res)
	}
	if !res.CleanupVerified {
		t.Fatal("expected cleanup verification true")
	}
}

func TestLabHandlesProcessTimeoutCancellationAndInvalidConfig(t *testing.T) {
	now := time.Date(2026, 7, 1, 12, 0, 0, 0, time.UTC)
	workRoot := t.TempDir()
	binDir := t.TempDir()

	// 1. Slow sleeping script simulating core config check timeout
	slowBin, slowSHA := writeMockBinaryScript(t, binDir, "slow-xray.sh", `#!/bin/sh
if [ "$1" = "version" ]; then
  echo "Xray 25.1.1 (mock)"
  exit 0
fi
sleep 5
exit 0
`)
	policy := DefaultSandboxPolicy()
	policy.Enabled = true
	policy.AllowedWorkRoot = workRoot
	limits := DefaultLimits()
	limits.Timeout = 250 * time.Millisecond
	reg := capability.DefaultRegistry(now)
	runner, err := NewRunner(policy, limits, reg)
	if err != nil {
		t.Fatalf("NewRunner: %v", err)
	}
	runner.WithIsolationBackend(NewSyntheticTestBackend())

	res, rerr := runner.Run(context.Background(), RunRequest{
		LabRunID:        "run-timeout",
		ProfileRevision: validLabRevision(t, now),
		CoreBinary: capability.BinarySpec{
			CoreFamily:     capability.CoreXray,
			Path:           slowBin,
			ExpectedSHA256: slowSHA,
		},
		ArtifactBaseDir: workRoot,
		Now:             now,
	})
	if rerr == nil {
		t.Fatal("expected timeout error on slow binary")
	}
	if !res.CleanupVerified {
		t.Fatal("expected temp directory cleaned even on timeout")
	}

	// 2. Context cancellation
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, cerr := runner.Run(ctx, RunRequest{
		LabRunID:        "run-cancel",
		ProfileRevision: validLabRevision(t, now),
		CoreBinary: capability.BinarySpec{
			CoreFamily:     capability.CoreXray,
			Path:           slowBin,
			ExpectedSHA256: slowSHA,
		},
		ArtifactBaseDir: workRoot,
		Now:             now,
	})
	if cerr == nil {
		t.Fatal("expected canceled error")
	}

	// 3. Invalid configuration fails at StageSchemaValidation cleanly
	badRev := validLabRevision(t, now)
	badRev.Spec.Port = 0
	badRes, berr := runner.Run(context.Background(), RunRequest{
		LabRunID:        "run-bad-schema",
		ProfileRevision: badRev,
		ArtifactBaseDir: workRoot,
		Now:             now,
	})
	if berr == nil || badRes.Status != RunFailed || !badRes.CleanupVerified {
		t.Fatalf("expected clean failed bad schema with cleanup, got err=%v status=%s cleanup=%v", berr, badRes.Status, badRes.CleanupVerified)
	}
}

func TestLabConcurrencyExhaustionAndCleanupFailureDetection(t *testing.T) {
	now := time.Date(2026, 7, 1, 12, 0, 0, 0, time.UTC)
	workRoot := t.TempDir()
	binDir := t.TempDir()
	slowBin, slowSHA := writeMockBinaryScript(t, binDir, "hold-xray.sh", `#!/bin/sh
if [ "$1" = "version" ]; then
  echo "Xray 25.1.1 (mock)"
  exit 0
fi
sleep 1
exit 0
`)

	policy := DefaultSandboxPolicy()
	policy.Enabled = true
	policy.AllowedWorkRoot = workRoot
	limits := DefaultLimits()
	limits.Timeout = 2 * time.Second
	limits.MaxConcurrentRuns = 1
	reg := capability.DefaultRegistry(now)
	runner, err := NewRunner(policy, limits, reg)
	if err != nil {
		t.Fatalf("NewRunner: %v", err)
	}
	runner.WithIsolationBackend(NewSyntheticTestBackend())

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		_, _ = runner.Run(context.Background(), RunRequest{
			LabRunID:        "run-hold",
			ProfileRevision: validLabRevision(t, now),
			CoreBinary:      capability.BinarySpec{CoreFamily: capability.CoreXray, Path: slowBin, ExpectedSHA256: slowSHA},
			ArtifactBaseDir: workRoot,
			Now:             now,
		})
	}()
	time.Sleep(80 * time.Millisecond)
	_, exErr := runner.Run(context.Background(), RunRequest{
		LabRunID:        "run-overflow",
		ProfileRevision: validLabRevision(t, now),
		ArtifactBaseDir: workRoot,
		Now:             now,
	})
	wg.Wait()
	if !errors.Is(exErr, ErrResourceExhausted) {
		t.Fatalf("expected ErrResourceExhausted when concurrency slot saturated, got %v", exErr)
	}

	// Cleanup failure must fail overall run explicitly
	failRunner, err := NewRunner(policy, limits, reg)
	if err != nil {
		t.Fatalf("NewRunner: %v", err)
	}
	failRunner.removeAllFn = func(string) error {
		return errors.New("simulated EACCES cleanup failure")
	}
	res, cerr := failRunner.Run(context.Background(), RunRequest{
		LabRunID:        "run-cleanup-fail",
		ProfileRevision: validLabRevision(t, now),
		ArtifactBaseDir: workRoot,
		Now:             now,
	})
	if !errors.Is(cerr, ErrCleanupFailed) || res.CleanupVerified || res.Status != RunFailed {
		t.Fatalf("expected ErrCleanupFailed & RunFailed, got err=%v verified=%v status=%s", cerr, res.CleanupVerified, res.Status)
	}
}

func TestLabControlledLoopbackFixtureWithMockCoreStubAndCoverageIsolation(t *testing.T) {
	now := time.Now().UTC()
	workRoot := t.TempDir()
	binDir := t.TempDir()
	// Controlled mock core script exercising schema, binary hash, check & start hooks.
	// Honest tests also assert that synthetic fixture results NEVER promote to Iranian ISP field evidence.
	mockBin, mockSHA := writeMockBinaryScript(t, binDir, "mock-xray.sh", `#!/bin/sh
if [ "$1" = "version" ]; then
  echo "Xray 25.1.3 (stub)"
  exit 0
fi
if [ "$1" = "run" ] && [ "$2" = "-test" ]; then
  echo "Configuration OK."
  exit 0
fi
if [ "$1" = "run" ] && [ "$2" = "-c" ]; then
  echo "mock isolated startup ok"
  sleep 2
  exit 0
fi
exit 1
`)

	rawToken := "lab-ep-token-123"
	epSrv, err := endpoint.NewServer(endpoint.Config{
		EndpointID:       "ep-lab-loopback",
		InstanceID:       "inst-lab-01",
		TokenHashes:      []string{agent.HashToken(rawToken)},
		MaxConcurrency:   4,
		MaxDownloadBytes: 2 << 20,
		MaxUploadBytes:   2 << 20,
		DailyBudgetBytes: 64 << 20,
		RateLimitPerMin:  120,
		RequestTimeout:   10 * time.Second,
	})
	if err != nil {
		t.Fatalf("endpoint.NewServer: %v", err)
	}
	ts := httptest.NewServer(epSrv.Handler())
	defer ts.Close()

	policy := DefaultSandboxPolicy()
	policy.Enabled = true
	policy.AllowedWorkRoot = workRoot
	reg := capability.DefaultRegistry(now)
	runner, err := NewRunner(policy, DefaultLimits(), reg)
	if err != nil {
		t.Fatalf("NewRunner: %v", err)
	}
	runner.WithIsolationBackend(NewSyntheticTestBackend())

	rev := validLabRevision(t, now)
	res, rerr := runner.Run(context.Background(), RunRequest{
		LabRunID:                 "run-loopback-01",
		ProfileRevision:          rev,
		CoreBinary:               capability.BinarySpec{CoreFamily: capability.CoreXray, Path: mockBin, ExpectedSHA256: mockSHA},
		RunCoreStartCheck:        true,
		RunFixtureTest:           true,
		TargetURL:                ts.URL,
		EndpointID:               "ep-lab-loopback",
		ExpectedEndpointInstance: "inst-lab-01",
		FixtureToken:             rawToken,
		FixtureDownloadBytes:     32 << 10,
		FixtureUploadBytes:       16 << 10,
		FixtureProbeCount:        4,
		ArtifactBaseDir:          workRoot,
		Now:                      now,
	})
	if rerr != nil {
		t.Fatalf("Runner.Run failed: %v", rerr)
	}
	if res.RealRuntimeValidated || !res.SyntheticFixturePassed || !res.CleanupVerified {
		t.Fatalf("synthetic mock backend must NEVER set RealRuntimeValidated=true; got real=%v fixture=%v cleanup=%v",
			res.RealRuntimeValidated, res.SyntheticFixturePassed, res.CleanupVerified)
	}
	if res.OperationalEligible || res.DeploymentApproved {
		t.Fatalf("lab result must never be operationally eligible or approved: %+v", res)
	}
	if res.Submission == nil {
		t.Fatal("expected lab ResultSubmission to be produced")
	}

	// Verify submission passes strict server validation ONLY as lab_validation + controlled_lab_path
	// and is strictly excluded from Iranian ISP coverage.
	benchAgent := storage.BenchmarkAgent{
		AgentID:          res.Submission.AgentID,
		EnrollmentStatus: "enrolled",
	}
	job := storage.BenchmarkJob{
		JobID:             res.Submission.JobID,
		AgentID:           res.Submission.AgentID,
		EndpointID:        res.Submission.EndpointID,
		Protocol:          res.Submission.Protocol,
		Transport:         res.Submission.Transport,
		Security:          res.Submission.Security,
		CoreVersion:       res.Submission.CoreVersion,
		ClientVersion:     res.Submission.ClientVersion,
		ConfigRevision:    res.Submission.ConfigRevision,
		WorkloadID:        res.Submission.WorkloadID,
		WorkloadVersion:   res.Submission.WorkloadVersion,
		ExpectedPathClass: string(benchmark.PathControlledLab),
		State:             "running",
	}
	vrep := benchmark.ValidateSubmission(*res.Submission, benchAgent, job, benchmark.ValidateOptions{
		AuthoritativeSource: benchmark.SourceLabValidation,
		MaxClockSkew:        5 * time.Minute,
	}, time.Now().UTC())
	if !vrep.Valid {
		t.Fatalf("expected validated lab submission acceptance, got rejected=%v flags=%v", vrep.RejectedReasons, vrep.Flags)
	}
	if vrep.SanitizedSubmission.EvidenceSource.IsOperationalEligible() {
		t.Fatal("validated lab submission must NEVER have IsOperationalEligible()=true")
	}

	// Aggregation engine must NOT promote lab validation into Iranian ISP verified coverage
	labRow := storage.BenchmarkResultRecord{
		ResultID:           res.Submission.ResultID,
		JobID:              res.Submission.JobID,
		AgentID:            res.Submission.AgentID,
		EndpointID:         res.Submission.EndpointID,
		SchemaVersion:      res.Submission.SchemaVersion,
		EvidenceSource:     string(res.Submission.EvidenceSource),
		PathClassification: string(res.Submission.PathClassification),
		ConfigRevision:     res.Submission.ConfigRevision,
		Protocol:           res.Submission.Protocol,
		Transport:          res.Submission.Transport,
		Security:           res.Submission.Security,
		WorkloadID:         res.Submission.WorkloadID,
		WorkloadVersion:    res.Submission.WorkloadVersion,
		ISPFamily:          "unknown",
		AccessType:         string(res.Submission.AccessType),
		MeasuredAt:         res.Submission.MeasuredAt,
		WindowStart:        res.Submission.WindowStart,
		WindowEnd:          res.Submission.WindowEnd,
		Parallelism:        res.Submission.Parallelism,
		Attempts:           res.Submission.Attempts,
		Successes:          res.Submission.Successes,
		DLGoodputMbps:      res.Submission.DLGoodputMbps.Value,
		DLGoodputState:     string(res.Submission.DLGoodputMbps.State),
		ULGoodputMbps:      res.Submission.ULGoodputMbps.Value,
		ULGoodputState:     string(res.Submission.ULGoodputMbps.State),
		ValidationStatus:   benchmark.ValidationValid,
		LabRunID:           res.LabRunID,
		ProfileID:          res.ProfileID,
		ProfileRevision:    res.ProfileRevision,
	}
	compRep := aggregate.ComputeDetailed([]storage.BenchmarkResultRecord{labRow}, aggregate.DefaultOptions(), now)
	for _, a := range compRep.Aggregates {
		if a.OperationalEligible {
			t.Fatalf("lab aggregate must NEVER have OperationalEligible=true: %+v", a)
		}
	}
	covs := aggregate.BuildISPCoverage(compRep.Aggregates, now)
	for _, cov := range covs {
		if cov.CoverageStatus != benchmark.CoverageInsufficient {
			t.Fatalf("Iranian ISP coverage must remain INSUFFICIENT_EVIDENCE from lab fixture: %+v", cov)
		}
	}

	// Verify endpoint instance corroboration fails closed when mismatched.
	_, merr := runner.Run(context.Background(), RunRequest{
		LabRunID:                 "run-bad-inst",
		ProfileRevision:          rev,
		RunFixtureTest:           true,
		TargetURL:                ts.URL,
		EndpointID:               "ep-lab-loopback",
		ExpectedEndpointInstance: "wrong-instance",
		FixtureToken:             rawToken,
		ArtifactBaseDir:          workRoot,
		Now:                      now,
	})
	if merr == nil {
		t.Fatal("expected instance mismatch error")
	}

	// Guard against unused import if http changed
	_ = http.StatusOK
	_ = fmt.Sprint(rev.ProfileID)
}
