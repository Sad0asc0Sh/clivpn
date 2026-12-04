package optimizer

import (
	"go/parser"
	"go/token"
	"io/fs"
	"math"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestMetricStatesAreDistinct(t *testing.T) {
	measured := Measured(0)
	if !measured.Usable() || measured.State != MetricMeasured {
		t.Fatal("a measured zero must be a usable observation")
	}
	for name, m := range map[string]Metric{
		"missing":     Missing("x"),
		"unsupported": Unsupported("x"),
		"invalid":     Invalid("x"),
	} {
		if m.Usable() {
			t.Fatalf("%s metric must not be usable", name)
		}
		if m.State == MetricMeasured {
			t.Fatalf("%s metric must not claim to be measured", name)
		}
	}
	if Measured(0).String() != "0" {
		t.Fatalf("measured zero renders as %q", Measured(0).String())
	}
	if !strings.Contains(Missing("why").String(), "why") {
		t.Fatal("missing metric must expose its detail")
	}
}

func TestMeasurementValidationDistinguishesStates(t *testing.T) {
	base := validBaseline()
	if issues := base.validate(); len(issues) != 0 {
		t.Fatalf("valid baseline reported issues: %v", describe(issues))
	}

	missing := base
	missing.JitterMillis = Missing("absent")
	issues := missing.validate()
	if len(issues) != 1 || issues[0].state != MetricMissing {
		t.Fatalf("missing metric must be reported as missing: %v", describe(issues))
	}

	unsupported := base
	unsupported.RetransmissionRate = Unsupported("n/a")
	issues = unsupported.validate()
	if len(issues) != 1 || issues[0].state != MetricUnsupported {
		t.Fatalf("unsupported metric must be reported as unsupported: %v", describe(issues))
	}

	invalid := base
	invalid.SuccessRate = Measured(2)
	issues = invalid.validate()
	if len(issues) != 1 || issues[0].state != MetricInvalid {
		t.Fatalf("out-of-range rate must be reported as invalid: %v", describe(issues))
	}
}

func TestMeasurementRejectsInconsistentCounts(t *testing.T) {
	m := validBaseline()
	m.Attempts = 10
	m.Successes = Measured(9)
	m.Failures = Measured(9)
	issues := m.validate()
	found := false
	for _, i := range issues {
		if i.detail == "counts_exceed_attempts" {
			found = true
		}
	}
	if !found {
		t.Fatalf("inconsistent counts must be rejected: %v", describe(issues))
	}
}

func TestMeasurementRejectsNonFiniteAndNegative(t *testing.T) {
	for name, mutate := range map[string]func(*Measurement){
		"nan":      func(m *Measurement) { m.DownloadMbps = Measured(math.NaN()) },
		"inf":      func(m *Measurement) { m.UploadMbps = Measured(math.Inf(1)) },
		"negative": func(m *Measurement) { m.P95Millis = Measured(-1) },
	} {
		m := validBaseline()
		mutate(&m)
		if len(m.validate()) == 0 {
			t.Fatalf("%s must be rejected", name)
		}
	}
}

func TestMeasurementRejectsNegativeDuration(t *testing.T) {
	m := validBaseline()
	m.ObservationDuration = -time.Second
	found := false
	for _, i := range m.validate() {
		if i.detail == "negative_duration" {
			found = true
		}
	}
	if !found {
		t.Fatal("negative observation duration must be rejected")
	}
}

func TestContextIdentityIncludesEveryComparabilityField(t *testing.T) {
	base := validBaseline().context()
	if base.WorkloadID == "" || base.Source == "" || base.ASN == 0 ||
		base.NodeID == "" || base.InboundID == 0 || base.ConfigRevision == "" ||
		base.Protocol == "" || base.Transport == "" || base.Security == "" {
		t.Fatalf("baseline context is incomplete: %+v", base)
	}
	// Identity is trimmed so whitespace cannot create phantom mismatches.
	spaced := validBaseline()
	spaced.WorkloadID = "  workload-v1  "
	if spaced.context().WorkloadID != base.WorkloadID {
		t.Fatal("context identity must be trimmed")
	}
}

func TestPolicyVersionIsStable(t *testing.T) {
	if PolicyVersion != "aio-eval/v1" {
		t.Fatalf("policy version changed to %q; stored decisions reference it", PolicyVersion)
	}
}

func TestDemoScenariosAreLabelledSyntheticAndDeterministic(t *testing.T) {
	first := DemoScenarios(refNow)
	second := DemoScenarios(refNow)
	if len(first) == 0 {
		t.Fatal("demo scenarios must not be empty")
	}
	if len(first) != len(second) {
		t.Fatal("demo scenarios must be deterministic in count")
	}
	seen := map[string]bool{}
	for i, s := range first {
		if !s.Synthetic {
			t.Fatalf("scenario %s must be labelled synthetic", s.Name)
		}
		if s.Baseline.Source != SyntheticLabel || s.Candidate.Source != SyntheticLabel {
			t.Fatalf("scenario %s measurements must carry the synthetic source label", s.Name)
		}
		if s.TitleFA == "" || s.PurposeFA == "" {
			t.Fatalf("scenario %s must carry Persian operator text", s.Name)
		}
		if seen[s.Name] {
			t.Fatalf("duplicate scenario name %s", s.Name)
		}
		seen[s.Name] = true
		if s.Baseline.MeasuredAt != second[i].Baseline.MeasuredAt {
			t.Fatalf("scenario %s is not deterministic", s.Name)
		}
	}
}

func TestDemoScenariosProduceExpectedOutcomes(t *testing.T) {
	want := map[string]struct {
		eligible bool
		gate     string
	}{
		"balanced_improvement":             {true, ""},
		"download_hides_upload_regression": {false, ReasonDirectionRegress},
		"insufficient_samples":             {false, ReasonInsufficient},
		"missing_ranking_metrics":          {true, ""},
		"stale_measurement":                {false, ReasonStaleEvidence},
		"incompatible_workload":            {false, ReasonIncompatible},
		"zero_baseline_goodput":            {false, ReasonZeroDenominator},
	}
	for _, s := range DemoScenarios(refNow) {
		expect, ok := want[s.Name]
		if !ok {
			t.Fatalf("unexpected demo scenario %q", s.Name)
		}
		got := Evaluate(s.Baseline, s.Candidate, DefaultPolicy(), refNow)
		if got.ReviewEligible != expect.eligible {
			t.Fatalf("scenario %s eligible = %v, want %v (gates=%v)", s.Name, got.ReviewEligible, expect.eligible, got.FailedGates)
		}
		if expect.gate != "" && !containsString(got.FailedGates, expect.gate) {
			t.Fatalf("scenario %s expected gate %q, got %v", s.Name, expect.gate, got.FailedGates)
		}
		if got.DeploymentApproved {
			t.Fatalf("scenario %s must never approve deployment", s.Name)
		}
	}
}

// forbiddenImports are the capabilities the evaluation engine must never be
// able to reach. This is a structural guarantee, not a convention.
var forbiddenImports = []string{
	"clivpn/internal/mcp",
	"clivpn/internal/storage",
	"clivpn/internal/xui",
	"clivpn/internal/remediate",
	"clivpn/internal/notify",
	"clivpn/internal/tgbot",
	"clivpn/internal/daemon",
	"clivpn/internal/config",
	"clivpn/internal/tuner",
	"clivpn/internal/subproxy",
	"clivpn/internal/collector",
	"net",
	"net/http",
	"os",
	"os/exec",
	"syscall",
	"database/sql",
}

func TestEvaluationEngineHasNoMutationOrIOImports(t *testing.T) {
	fset := token.NewFileSet()
	pkgs, err := parser.ParseDir(fset, ".", func(info fs.FileInfo) bool {
		return !strings.HasSuffix(info.Name(), "_test.go")
	}, parser.ImportsOnly)
	if err != nil {
		t.Fatalf("parse package: %v", err)
	}
	if len(pkgs) == 0 {
		t.Fatal("no package parsed")
	}
	for pkgName, pkg := range pkgs {
		for fileName, file := range pkg.Files {
			for _, imp := range file.Imports {
				path, err := strconv.Unquote(imp.Path.Value)
				if err != nil {
					t.Fatalf("%s: unquote import: %v", fileName, err)
				}
				for _, forbidden := range forbiddenImports {
					if path == forbidden || strings.HasPrefix(path, forbidden+"/") {
						t.Fatalf("%s/%s imports forbidden package %q; the evaluation engine must stay pure and side-effect free",
							pkgName, filepath.Base(fileName), path)
					}
				}
			}
		}
	}
}
