//go:build labruntime

package lab

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"

	"clivpn/internal/benchmark"
	"clivpn/internal/capability"
	"clivpn/internal/experiment"
	"clivpn/internal/optimizer"
	"clivpn/internal/profile"
)

func requireRealRuntimeEnv(t *testing.T) (xrayBin, xraySHA, sbBin, sbSHA, probeBin string) {
	t.Helper()
	xrayBin = strings.TrimSpace(os.Getenv("CLIVPN_LAB_XRAY_BIN"))
	xraySHA = strings.TrimSpace(os.Getenv("CLIVPN_LAB_XRAY_SHA256"))
	sbBin = strings.TrimSpace(os.Getenv("CLIVPN_LAB_SINGBOX_BIN"))
	sbSHA = strings.TrimSpace(os.Getenv("CLIVPN_LAB_SINGBOX_SHA256"))
	probeBin = strings.TrimSpace(os.Getenv("CLIVPN_LAB_PROBE_BIN"))
	if xrayBin == "" || xraySHA == "" || sbBin == "" || sbSHA == "" || probeBin == "" {
		t.Fatalf("missing required labruntime env vars: CLIVPN_LAB_XRAY_BIN, CLIVPN_LAB_XRAY_SHA256, CLIVPN_LAB_SINGBOX_BIN, CLIVPN_LAB_SINGBOX_SHA256, CLIVPN_LAB_PROBE_BIN")
	}
	return xrayBin, xraySHA, sbBin, sbSHA, probeBin
}

func makeRealLabRevision(
	id string,
	revNum int,
	core capability.CoreFamily,
	coreVer string,
	proto capability.ProtocolFamily,
	trans capability.TransportFamily,
	spec profile.ConfigSpec,
	now time.Time,
) profile.ProfileRevision {
	rev := profile.ProfileRevision{
		ProfileID:      id,
		Revision:       revNum,
		Label:          "Real Runtime Lab " + string(core) + " " + string(proto) + "/" + string(trans),
		CoreFamily:     core,
		CoreVersion:    coreVer,
		ClientVersion:  coreVer,
		Protocol:       proto,
		Transport:      trans,
		SchemaVersion:  profile.ProfileSchemaVersion,
		LabEnvironment: "isolated-docker-network-none",
		CreatedAt:      now,
		CreatedSource:  "labruntime-gate",
		Status:         profile.StatusSchemaValidated,
		Spec:           spec,
	}
	rev.ConfigDigest = profile.ComputeConfigDigest(rev)
	return rev
}

func TestRealRuntimeAcceptanceXrayAndSingBoxEnforcedDockerIsolation(t *testing.T) {
	xrayBin, xraySHA, sbBin, sbSHA, probeBin := requireRealRuntimeEnv(t)
	now := time.Now().UTC()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()

	// 1. Artifact cryptographic + ELF64 architecture verification and pinning.
	pinDir := t.TempDir()
	xrayArt, err := capability.VerifyRuntimeArtifact(xrayBin, capability.ArtifactVerifyOptions{
		Core: capability.CoreXray, Version: "26.11.9", Platform: "linux", Arch: "amd64",
		ExpectedSHA256: xraySHA, SourceType: capability.ArtifactSourceApprovedUpstream,
		VerifiedBy: "labruntime-gate", Now: now,
	})
	if err != nil {
		t.Fatalf("VerifyRuntimeArtifact(xray): %v", err)
	}
	pinnedXray, _, _, err := capability.PinArtifactCopy(xrayArt.BinaryPath, pinDir, xrayArt.SHA256)
	if err != nil {
		t.Fatalf("PinArtifactCopy(xray): %v", err)
	}
	xrayArt.PinnedPath = pinnedXray

	sbArt, err := capability.VerifyRuntimeArtifact(sbBin, capability.ArtifactVerifyOptions{
		Core: capability.CoreSingBox, Version: "1.14.7", Platform: "linux", Arch: "amd64",
		ExpectedSHA256: sbSHA, SourceType: capability.ArtifactSourceApprovedUpstream,
		VerifiedBy: "labruntime-gate", Now: now,
	})
	if err != nil {
		t.Fatalf("VerifyRuntimeArtifact(sing-box): %v", err)
	}
	pinnedSB, _, _, err := capability.PinArtifactCopy(sbArt.BinaryPath, pinDir, sbArt.SHA256)
	if err != nil {
		t.Fatalf("PinArtifactCopy(sing-box): %v", err)
	}
	sbArt.PinnedPath = pinnedSB

	// Probe binary must also be valid Linux amd64 ELF64.
	if mach, perr := capability.InspectELFBinary(probeBin, "amd64"); perr != nil {
		t.Fatalf("InspectELFBinary(clivpn-probe): %v", perr)
	} else {
		t.Logf("verified Linux probe ELF machine=%s", mach)
	}

	// 2. Construct enforced DockerIsolationBackend (--network=none, --read-only, --cap-drop=ALL, --user=65534:65534).
	backend := NewDockerIsolationBackend(DockerConfig{
		Image:           DefaultDockerImage,
		ProbeBinaryPath: probeBin,
		CPULimit:        "0.5",
		MemoryLimitMB:   128,
		PIDsLimit:       64,
	})
	caps, err := backend.CheckAvailability(ctx)
	if err != nil || !caps.Available || !caps.NetworkIsolation || !caps.ReadOnlyRootFS || !caps.CapDropAll {
		t.Fatalf("DockerIsolationBackend unavailable or missing hardening flags: caps=%+v err=%v", caps, err)
	}
	t.Logf("docker isolation verified: version=%s cgroup=%s image=%s", caps.DockerVersion, caps.CgroupVersion, caps.Image)

	workRoot := t.TempDir()
	pol := DefaultSandboxPolicy()
	pol.Enabled = true
	pol.AllowedWorkRoot = workRoot
	lim := DefaultLimits()
	lim.Timeout = 45 * time.Second
	reg := capability.DefaultRegistry(now)
	_ = reg.RegisterRuntimeArtifact(xrayArt)
	_ = reg.RegisterRuntimeArtifact(sbArt)

	runner, err := NewRunner(pol, lim, reg)
	if err != nil {
		t.Fatalf("NewRunner: %v", err)
	}
	runner.WithIsolationBackend(backend)

	// 3. Real Xray-core v26.11.9 runtime runs: VLESS/WS+TLS AND VLESS/XHTTP+TLS.
	xrayWSRev := makeRealLabRevision("real-xray-ws", 1, capability.CoreXray, "26.11.9",
		capability.ProtoVLESS, capability.TransWebSocket,
		profile.ConfigSpec{
			Port: 18443, Security: "tls", ServerName: "localhost",
			WSPath: "/lab-ws", CredentialRef: "lab-secret://xray/ws/1",
		}, now)
	xrayWSRes, err := runner.Run(ctx, RunRequest{
		LabRunID: "real-xray-ws-01", ProfileRevision: xrayWSRev,
		RuntimeArtifact: &xrayArt, RequireRealRuntime: true, RunCoreStartCheck: true,
		FixtureDownloadBytes: 128 << 10, FixtureUploadBytes: 64 << 10, FixtureProbeCount: 6,
		ArtifactBaseDir: workRoot, Now: now,
	})
	if err != nil {
		t.Fatalf("Xray VLESS/WS+TLS real runtime failed: %v\nstages=%+v", err, xrayWSRes.ValidationStages)
	}
	assertRealRuntimePassed(t, "xray-vless-ws-tls", xrayWSRes)

	xrayXHTTPRev := makeRealLabRevision("real-xray-xhttp", 1, capability.CoreXray, "26.11.9",
		capability.ProtoVLESS, capability.TransXHTTP,
		profile.ConfigSpec{
			Port: 18443, Security: "tls", ServerName: "localhost",
			XHTTPPath: "/lab-xhttp", XHTTPMode: "auto", CredentialRef: "lab-secret://xray/xhttp/1",
		}, now)
	xrayXHTTPRes, err := runner.Run(ctx, RunRequest{
		LabRunID: "real-xray-xhttp-01", ProfileRevision: xrayXHTTPRev,
		RuntimeArtifact: &xrayArt, RequireRealRuntime: true, RunCoreStartCheck: true,
		FixtureDownloadBytes: 128 << 10, FixtureUploadBytes: 64 << 10, FixtureProbeCount: 6,
		ArtifactBaseDir: workRoot, Now: now,
	})
	if err != nil {
		t.Fatalf("Xray VLESS/XHTTP+TLS real runtime failed: %v\nstages=%+v", err, xrayXHTTPRes.ValidationStages)
	}
	assertRealRuntimePassed(t, "xray-vless-xhttp-tls", xrayXHTTPRes)

	// 4. Real sing-box v1.14.7 runtime runs: VLESS/WS+TLS AND Trojan/TCP+TLS.
	sbWSRev := makeRealLabRevision("real-sb-ws", 1, capability.CoreSingBox, "1.14.7",
		capability.ProtoVLESS, capability.TransWebSocket,
		profile.ConfigSpec{
			Port: 18443, Security: "tls", ServerName: "localhost",
			WSPath: "/lab-sb-ws", CredentialRef: "lab-secret://sb/ws/1",
		}, now)
	sbWSRes, err := runner.Run(ctx, RunRequest{
		LabRunID: "real-sb-ws-01", ProfileRevision: sbWSRev,
		RuntimeArtifact: &sbArt, RequireRealRuntime: true, RunCoreStartCheck: true,
		FixtureDownloadBytes: 128 << 10, FixtureUploadBytes: 64 << 10, FixtureProbeCount: 6,
		ArtifactBaseDir: workRoot, Now: now,
	})
	if err != nil {
		t.Fatalf("sing-box VLESS/WS+TLS real runtime failed: %v\nstages=%+v", err, sbWSRes.ValidationStages)
	}
	assertRealRuntimePassed(t, "singbox-vless-ws-tls", sbWSRes)

	sbTrojanRev := makeRealLabRevision("real-sb-trojan", 1, capability.CoreSingBox, "1.14.7",
		capability.ProtoTrojan, capability.TransTCP,
		profile.ConfigSpec{
			Port: 18443, Security: "tls", ServerName: "localhost",
			CredentialRef: "lab-secret://sb/trojan/1",
		}, now)
	sbTrojanRes, err := runner.Run(ctx, RunRequest{
		LabRunID: "real-sb-trojan-01", ProfileRevision: sbTrojanRev,
		RuntimeArtifact: &sbArt, RequireRealRuntime: true, RunCoreStartCheck: true,
		FixtureDownloadBytes: 128 << 10, FixtureUploadBytes: 64 << 10, FixtureProbeCount: 6,
		ArtifactBaseDir: workRoot, Now: now,
	})
	if err != nil {
		t.Fatalf("sing-box Trojan/TCP+TLS real runtime failed: %v\nstages=%+v", err, sbTrojanRes.ValidationStages)
	}
	assertRealRuntimePassed(t, "singbox-trojan-tcp-tls", sbTrojanRes)

	// 5. Verify FieldReadinessReport preserves INSUFFICIENT_EVIDENCE for Iranian ISPs even after 4 real lab runs!
	readiness := benchmark.BuildFieldReadinessReport(benchmark.LabRuntimeEvidenceSummary{
		LabRunCount:          4,
		RealRuntimePassCount: 4,
		VerifiedProfiles:     []string{"real-xray-ws@r1", "real-xray-xhttp@r1", "real-sb-ws@r1", "real-sb-trojan@r1"},
	}, nil, now)
	if !readiness.LabSummary.RealRuntimeVerified || readiness.AnyISPFieldVerified || readiness.ProductionAutoApply {
		t.Fatalf("unexpected readiness separation: %+v", readiness)
	}
	for _, isp := range readiness.ISPs {
		if isp.LiveFieldVerified || isp.CoverageStatus != benchmark.CoverageInsufficient || isp.DeploymentAuthorized {
			t.Fatalf("ISP %s erroneously promoted from real lab runs: %+v", isp.ISPFamily, isp)
		}
	}

	// 6. Paired A/B lab smoke test rejection by default + explicit smoke-comparison mode (still non-deployable!).
	if xrayWSRes.Submission == nil || xrayXHTTPRes.Submission == nil {
		t.Fatal("expected non-nil ResultSubmissions on passed real runtime runs")
	}
	if xrayWSRes.MeasurementClass != benchmark.ClassFunctionalSmoke || !xrayWSRes.ProbeMetrics.SmokeTestOnly {
		t.Fatalf("expected short loopback probe to classify as functional_smoke, got class=%q smoke=%v",
			xrayWSRes.MeasurementClass, xrayWSRes.ProbeMetrics.SmokeTestOnly)
	}
	bSub := *xrayWSRes.Submission
	cSub := *xrayXHTTPRes.Submission
	bSub.ExperimentID, cSub.ExperimentID = "exp-real-lab-1", "exp-real-lab-1"
	bSub.ExperimentArm, cSub.ExperimentArm = "ws", "xhttp"
	bSub.ConfigRevision, cSub.ConfigRevision = "real-xray-ws@r1", "real-xray-xhttp@r1"
	bSub.WorkloadID, cSub.WorkloadID = "lab-real-runtime-tunnel", "lab-real-runtime-tunnel"
	bSub.WorkloadVersion, cSub.WorkloadVersion = benchmark.DefaultWorkloadVersion, benchmark.DefaultWorkloadVersion
	bSub.EndpointID, cSub.EndpointID = "ep-lab-loopback", "ep-lab-loopback"
	bSub.ClientVersion, cSub.ClientVersion = "26.11.9", "26.11.9"

	def := experiment.Definition{
		ExperimentID: "exp-real-lab-1", Name: "Xray WS vs XHTTP Real Container Comparison",
		BaselineArm: "ws", CandidateArm: "xhttp",
		BaselineRevision: "real-xray-ws@r1", CandidateRevision: "real-xray-xhttp@r1",
		WorkloadID: "lab-real-runtime-tunnel", WorkloadVersion: benchmark.DefaultWorkloadVersion,
		EndpointID: "ep-lab-loopback", PolicyVersion: optimizer.PolicyVersion,
		AllowProtocolDiff: true, AllowLabEvidence: true, Authenticated: true,
		Context: experiment.MeasurementContext{AccessType: benchmark.AccessDatacenterVPS, CoreVersion: "26.11.9", ClientVersion: "26.11.9", MaxPairingSkew: 10 * time.Minute},
	}
	bAgg := optimizer.Measurement{Source: string(benchmark.SourceLabValidation), WorkloadID: def.WorkloadID, Protocol: "VLESS", Transport: "WebSocket", Attempts: 10, Successes: optimizer.Measured(10), SuccessRate: optimizer.Measured(1), DownloadMbps: bSub.DLGoodputMbps, UploadMbps: bSub.ULGoodputMbps, P50Millis: bSub.RTTP50Ms, P95Millis: bSub.RTTP95Ms, JitterMillis: bSub.JitterMs, RetransmissionRate: optimizer.Unsupported("socks")}
	cAgg := optimizer.Measurement{Source: string(benchmark.SourceLabValidation), WorkloadID: def.WorkloadID, Protocol: "VLESS", Transport: "XHTTP", Attempts: 10, Successes: optimizer.Measured(10), SuccessRate: optimizer.Measured(1), DownloadMbps: cSub.DLGoodputMbps, UploadMbps: cSub.ULGoodputMbps, P50Millis: cSub.RTTP50Ms, P95Millis: cSub.RTTP95Ms, JitterMillis: cSub.JitterMs, RetransmissionRate: optimizer.Unsupported("socks")}
	// Default experiment MUST reject short functional smoke probes as sustained performance evidence.
	expRejected := experiment.Evaluate(def, []experiment.PairedObservation{{PairID: "pair-1", ObservedAt: now, Baseline: bSub, Candidate: cSub}}, bAgg, cAgg, optimizer.DefaultPolicy(), now)
	if expRejected.Comparable || expRejected.DeploymentApproved {
		t.Fatalf("short smoke tests must not pass sustained performance experiment comparability by default: %+v", expRejected)
	}
	// When AllowSmokeComparison is explicitly opted in, pairing succeeds for diagnostic review but ReviewEligible & DeploymentApproved remain false.
	def.AllowSmokeComparison = true
	expSum := experiment.Evaluate(def, []experiment.PairedObservation{{PairID: "pair-1", ObservedAt: now, Baseline: bSub, Candidate: cSub}}, bAgg, cAgg, optimizer.DefaultPolicy(), now)
	if !expSum.Comparable || expSum.OptimizerResult.ReviewEligible || expSum.DeploymentApproved {
		t.Fatalf("expected comparable non-review-eligible smoke comparison: comparable=%v issues=%v review=%v dep=%v",
			expSum.Comparable, expSum.ComparabilityIssues, expSum.OptimizerResult.ReviewEligible, expSum.DeploymentApproved)
	}

	// 7. Negative corrupted/invalid configuration test fails cleanly with downstream blocked stages & cleanup.
	badRev := xrayWSRev
	badRev.ProfileID = "real-xray-bad"
	badRev.Spec.Port = 0 // invalid port
	badRev.ConfigDigest = profile.ComputeConfigDigest(badRev)
	badRes, badErr := runner.Run(ctx, RunRequest{
		LabRunID: "real-xray-bad-01", ProfileRevision: badRev,
		RuntimeArtifact: &xrayArt, RequireRealRuntime: true, RunCoreStartCheck: true,
		ArtifactBaseDir: workRoot, Now: now,
	})
	if badErr == nil || badRes.RealRuntimeValidated || !badRes.CleanupVerified || badRes.Status != RunFailed {
		t.Fatalf("negative corrupted config must fail cleanly with cleanup: err=%v real=%v clean=%v status=%s",
			badErr, badRes.RealRuntimeValidated, badRes.CleanupVerified, badRes.Status)
	}

	// 8. Final zero-orphan container verification.
	if err := VerifyZeroOrphanContainers(ctx, "docker", ""); err != nil {
		t.Fatalf("leaked lab containers after acceptance suite: %v", err)
	}
}

func assertRealRuntimePassed(t *testing.T, label string, res RunResult) {
	t.Helper()
	if !res.RealRuntimeValidated || res.Status != RunPassed || res.ExecutionKind != ExecutionRealCoreRuntime || !res.CleanupVerified {
		t.Fatalf("%s did not achieve clean RealRuntimeValidated=true: status=%s kind=%s real=%v clean=%v stages=%+v",
			label, res.Status, res.ExecutionKind, res.RealRuntimeValidated, res.CleanupVerified, res.ValidationStages)
	}
	if res.OperationalEligible || res.DeploymentApproved {
		t.Fatalf("%s leaked approval flags: op=%v dep=%v", label, res.OperationalEligible, res.DeploymentApproved)
	}
	if res.ProbeMetrics == nil || !res.ProbeMetrics.TunnelVerified ||
		res.ProbeMetrics.DownloadGoodputMbps <= 0 || res.ProbeMetrics.UploadGoodputMbps <= 0 || res.ProbeMetrics.RTTP50Ms <= 0 {
		t.Fatalf("%s probe metrics incomplete: %+v", label, res.ProbeMetrics)
	}
	t.Logf("%s PASSED REAL CONTAINER RUNTIME: backend=%s dl=%.2fMbps ul=%.2fMbps rtt_p50=%.2fms rtt_p95=%.2fms loaded=%.2fms jitter=%.2fms cpu=%s mem=%s",
		label, res.IsolationBackend, res.ProbeMetrics.DownloadGoodputMbps, res.ProbeMetrics.UploadGoodputMbps,
		res.ProbeMetrics.RTTP50Ms, res.ProbeMetrics.RTTP95Ms, res.ProbeMetrics.LoadedRTTMs, res.ProbeMetrics.JitterMs,
		safeResField(res.ResourceSnapshot, true), safeResField(res.ResourceSnapshot, false))
}

func safeResField(rs *ResourceSnapshot, cpu bool) string {
	if rs == nil {
		return "n/a"
	}
	if cpu {
		return rs.CPUPercent
	}
	return rs.MemoryUsage
}
