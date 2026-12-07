package lifecycle

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"clivpn/internal/config"
	"clivpn/internal/storage"
)

func TestControllerIdempotencyConvergenceSkipAndRequiredFailureTruth(t *testing.T) {
	st, err := storage.Open(filepath.Join(t.TempDir(), "lc.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	// 1. Required stage fails after retry -> Run returns error and OverallState=failed.
	attempts := 0
	var out bytes.Buffer
	resFail, err := (Controller{}).Run(context.Background(), ControllerOptions{
		Mode: "panel", Version: "v1.10.0", Store: st, Out: &out,
	}, []StageSpec{
		{
			ID: "req_stage", Title: "Required stage", Required: true, Retries: 1,
			Run: func(context.Context, func(string)) StageOutcome {
				attempts++
				return StageOutcome{Status: StageFail, Detail: "fatal failure token=sk-secret99999", Err: errors.New("boom")}
			},
		},
	})
	if err == nil || resFail.OK || resFail.OverallState != StateFailed {
		t.Fatalf("expected required stage failure to fail controller: err=%v res=%+v", err, resFail)
	}
	if attempts != 2 {
		t.Fatalf("expected 2 attempts (1 + 1 retry), got %d", attempts)
	}
	if strings.Contains(resFail.Stages[0].Detail, "sk-secret99999") {
		t.Fatalf("detail leaked secret: %s", resFail.Stages[0].Detail)
	}

	// Interrupted state detected after failed run.
	det := DetectInstallState(filepath.Join(t.TempDir(), "missing.yaml"), config.Default(), st, "v1.10.0")
	if !det.Interrupted {
		t.Fatalf("expected failed/incomplete setup run to set Interrupted=true: %+v", det)
	}

	// 2. Optional stage warning does not fail platform; converged stage skips cleanly.
	ranSecond := 0
	out.Reset()
	resOK, err := (Controller{}).Run(context.Background(), ControllerOptions{
		Mode: "panel", Version: "v1.10.0", Store: st, Out: &out, JSON: true,
	}, []StageSpec{
		{
			ID: "converged", Title: "Converged stage", Required: true,
			CheckConverged: func(context.Context) (bool, string) { return true, "already converged" },
			Run:            func(context.Context, func(string)) StageOutcome { ranSecond++; return StageOutcome{Status: StageOK} },
		},
		{
			ID: "optional_ai", Title: "Optional AI", Required: false,
			Run: func(context.Context, func(string)) StageOutcome {
				return StageOutcome{Status: StageWarn, TruthState: StateDegraded, Detail: "optional AI unreachable", MissingPrereq: "Fix AI endpoint"}
			},
		},
	})
	if err != nil || !resOK.OK || resOK.OverallState != StateDegraded {
		t.Fatalf("expected optional warning -> OK=true degraded: err=%v res=%+v", err, resOK)
	}
	if ranSecond != 0 || resOK.Stages[0].Status != StageSkippedConverged {
		t.Fatalf("converged stage should skip Run: ranSecond=%d stage=%+v", ranSecond, resOK.Stages[0])
	}
	// Strictly valid JSON mode: stdout buffer kept untouched by Controller human prints.
	if out.Len() != 0 {
		t.Fatalf("JSON mode wrote non-JSON progress lines to stdout: %s", out.String())
	}
}

func TestPanelSmartDefaultsAndBenchmarkReadinessTruth(t *testing.T) {
	cfg := config.Default()
	cfg.Mode = "panel"
	cfg.AI.Enabled = true
	cfg.AI.APIBaseURL = "https://api.example.com/v1"
	ApplyPanelSmartDefaults(cfg)

	if !cfg.Capability.Enabled || cfg.Capability.DiscoveryMode != "read_only" {
		t.Fatalf("Panel capability default must be enabled read_only: %+v", cfg.Capability)
	}
	if !cfg.Benchmark.Enabled || cfg.Benchmark.Scheduler.Enabled {
		t.Fatalf("Panel benchmark should be enabled with scheduler off until prereqs met: %+v", cfg.Benchmark)
	}
	if !cfg.AI.DailyDigest {
		t.Fatalf("Panel AI daily_digest should default on when AI configured")
	}

	// Explicit opt-out respected.
	optOut := config.Default()
	f := false
	optOut.Operator.Notifications = &config.OperatorNotificationConfig{DailyDigest: &f}
	optOut.AI.Enabled = true
	optOut.AI.APIBaseURL = "https://api.example.com/v1"
	ApplyPanelSmartDefaults(optOut)
	if optOut.AI.DailyDigest {
		t.Fatalf("explicit operator daily_digest=false must be preserved")
	}

	// Benchmark readiness without field agents must report insufficient_evidence + missing ISPs.
	st, err := storage.Open(filepath.Join(t.TempDir(), "bench.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	snap := EvaluatePlatformHealth(cfg, st, "v1.10.0", time.Now().UTC())
	if snap.BenchmarkReadiness.EvidenceState != StateInsufficientEvidence || len(snap.BenchmarkReadiness.MissingISPs) != 4 {
		t.Fatalf("expected 4 missing ISPs and insufficient_evidence: %+v", snap.BenchmarkReadiness)
	}
	if raw, _ := json.Marshal(snap); !strings.Contains(string(raw), `"insufficient_evidence"`) {
		t.Fatalf("unexpected health JSON: %s", raw)
	}
}
