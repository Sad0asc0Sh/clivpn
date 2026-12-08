package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestObjectiveOverridesAreValidated(t *testing.T) {
	cfg := Default()
	cfg.Optimizer.ObjectiveOverrides = map[string]string{"Edge Focus": "gaming", "Lab": "speed"}
	if err := Validate(cfg); err != nil {
		t.Fatalf("valid objective overrides rejected: %v", err)
	}
	cfg.Optimizer.ObjectiveOverrides = map[string]string{"Edge Focus": "turbo"}
	if err := Validate(cfg); err == nil {
		t.Fatal("unknown objective override value must be rejected")
	}
	cfg.Optimizer.ObjectiveOverrides = map[string]string{"": "speed"}
	if err := Validate(cfg); err == nil {
		t.Fatal("empty override key must be rejected")
	}
}

func TestAIAutoRecoveryOptInRequiresValidControlledAuto(t *testing.T) {
	write := func(t *testing.T, body string) string {
		t.Helper()
		path := filepath.Join(t.TempDir(), "config.yaml")
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}

	// Opt-in outside controlled_auto is forced off (fail closed).
	cfg, err := Load(write(t, "automation:\n  enabled: true\n  mode: shadow\n  ai_auto_recovery_opt_in: true\n"))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Automation.AIAutoRecoveryOptIn {
		t.Fatal("ai_auto_recovery_opt_in must be forced off unless controlled_auto is authorized")
	}

	// controlled_auto without an explicit authorizer is rejected outright.
	if _, err := Load(write(t, "automation:\n  enabled: true\n  mode: controlled_auto\n  ai_auto_recovery_opt_in: true\n")); err == nil {
		t.Fatal("controlled_auto without controlled_auto_authorized_by must fail validation")
	}

	// Explicit authorizer keeps the operator opt-in.
	cfg, err = Load(write(t, "automation:\n  enabled: true\n  mode: controlled_auto\n  controlled_auto_authorized_by: admin:1\n  ai_auto_recovery_opt_in: true\n"))
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.Automation.AIAutoRecoveryOptIn {
		t.Fatal("explicit operator opt-in must survive valid controlled_auto configuration")
	}
}
