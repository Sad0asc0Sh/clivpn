package doctor

import (
	"context"
	"path/filepath"
	"strings"
	"testing"

	"clivpn/internal/automation"
	"clivpn/internal/config"
	"clivpn/internal/storage"
)

func TestControlPlaneChecksSurfaceSafetyAutopilotEmergencyAndFallbacks(t *testing.T) {
	cfg := config.Default()
	cfg.Storage.DBPath = filepath.Join(t.TempDir(), "doc.db")
	cfg.Automation.Enabled = true
	cfg.Automation.Mode = automation.ModeApproval
	cfg.DNSManager.Enabled = true
	cfg.DNSManager.Provider = "mock"
	cfg.DNSManager.AllowedZones = []string{"example.com"}

	st, err := storage.Open(cfg.Storage.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	rt, err := automation.NewRuntime(cfg, st)
	if err != nil {
		t.Fatal(err)
	}
	_ = rt.Orchestrator.EngageEmergencyStop("admin:1", "drill")
	_ = rt.Close()

	checks := ControlPlaneChecks(context.Background(), cfg, st)
	byName := map[string]Check{}
	for _, c := range checks {
		byName[c.Name] = c
	}
	if byName["Safety Invariants"].Status != Pass {
		t.Fatalf("expected Safety Invariants Pass, got %+v", byName["Safety Invariants"])
	}
	if byName["Autopilot"].Status != Warn || !strings.Contains(byName["Autopilot"].Detail, "EMERGENCY STOP") {
		t.Fatalf("expected Autopilot EMERGENCY STOP warning, got %+v", byName["Autopilot"])
	}
	if byName["Managed DNS"].Status != Pass {
		t.Fatalf("expected Managed DNS Pass, got %+v", byName["Managed DNS"])
	}
	if byName["Zero-Touch n8n"].Status != Warn {
		t.Fatalf("expected disabled n8n Warn, got %+v", byName["Zero-Touch n8n"])
	}
	if byName["AI Supervisor"].Status != Warn {
		t.Fatalf("expected disabled AI Warn, got %+v", byName["AI Supervisor"])
	}

	// Verify safety invariant drift fails closed in doctor.
	cfg.Remediation.AutoApply = true
	drifted := ControlPlaneChecks(context.Background(), cfg, st)
	if drifted[0].Status != Fail {
		t.Fatalf("expected Safety Invariants Fail when auto_apply=true, got %+v", drifted[0])
	}
}

func TestRunWithStoreChecksGeoIPRealDNSWarningsAndVisibilityChecks(t *testing.T) {
	cfg := config.Default()
	cfg.Storage.DBPath = filepath.Join(t.TempDir(), "doc-v192.db")
	cfg.Panel.XUIURL = ""
	cfg.Automation.Enabled = true
	cfg.Automation.Mode = automation.ModeShadow
	cfg.DNSManager.Enabled = true
	cfg.DNSManager.Provider = "cloudflare"
	cfg.DNSManager.AllowedZones = []string{"example.com"}
	// Deliberately omit Cloudflare token and service endpoints to trigger truthful Warn.

	st, err := storage.Open(cfg.Storage.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	_ = st.SetSetting(automation.SettingAutomationMode, automation.ModeApproval) // conflict with YAML shadow

	checks := RunWithStore(context.Background(), cfg, st, "")
	byName := map[string]Check{}
	for _, c := range checks {
		byName[c.Name] = c
	}
	for _, mustWarn := range []string{"GeoIP MMDB", "Managed DNS", "Field Agents", "Capability & Cores", "Isolated Lab", "Config Sync"} {
		chk, ok := byName[mustWarn]
		if !ok {
			t.Fatalf("missing doctor check %q", mustWarn)
		}
		if chk.Status != Warn {
			t.Fatalf("expected %q Warn, got %+v", mustWarn, chk)
		}
	}
	if !strings.Contains(byName["Field Agents"].Detail, "TCI/Irancell/MCI/Shatel") {
		t.Fatalf("expected Field Agents check to mention Iranian target ISPs, got %+v", byName["Field Agents"])
	}
}
