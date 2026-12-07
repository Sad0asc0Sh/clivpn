package tui

import (
	"strings"
	"testing"
	"time"

	"clivpn/internal/doctor"
	"clivpn/internal/remediate"
)

func TestRenderDoctor(t *testing.T) {
	out := RenderDoctor(doctor.DemoChecks())
	for _, want := range []string{"[PASS]", "[WARN]", "OS & Kernel", "BPF Filter Self-Test", "Kernel Tuning (BBR/Upload)", "3x-ui MCP", "Autopilot", "Zero-Touch n8n", "Field Agents", "Capability & Cores", "Isolated Lab", "Config Sync", "Summary:"} {
		if !strings.Contains(out, want) {
			t.Errorf("doctor output missing %q", want)
		}
	}
	if !strings.Contains(out, Green) || !strings.Contains(out, Yellow) {
		t.Error("doctor output missing ANSI colors")
	}
	// 17 pass, 4 warn, 0 fail in the v1.9.2 fixture.
	if !strings.Contains(out, "17 pass, 4 warn, 0 fail") {
		t.Errorf("summary counts wrong: %s", out)
	}
}

func TestRenderDoctorFail(t *testing.T) {
	out := RenderDoctor([]doctor.Check{{Name: "SQLite DB", Status: doctor.Fail, Detail: "corrupt"}})
	if !strings.Contains(out, "[FAIL]") || !strings.Contains(out, Red) {
		t.Errorf("fail rendering wrong: %s", out)
	}
	if !strings.Contains(out, "0 pass, 0 warn, 1 fail") {
		t.Errorf("summary wrong: %s", out)
	}
}

func TestRemediationPlansRenderer(t *testing.T) {
	out := RemediationPlans(remediate.DemoPlans())
	for _, want := range []string{"ROTATE_PORT", "ROTATE_REALITY_TARGET", "DISABLE_DEGRADED_INBOUND", "dry-run", "master/1"} {
		if !strings.Contains(out, want) {
			t.Errorf("plan output missing %q", want)
		}
	}
	if empty := RemediationPlans(nil); !strings.Contains(empty, "No remediation needed") {
		t.Errorf("empty plan output = %q", empty)
	}
}

func TestRemediationHistoryRenderer(t *testing.T) {
	out := RemediationHistory(remediate.DemoHistory(), time.Now())
	for _, want := range []string{"applied", "rolled_back", "rollback", "ROTATE_PORT"} {
		if !strings.Contains(out, want) {
			t.Errorf("history output missing %q", want)
		}
	}
}
