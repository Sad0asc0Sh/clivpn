package lab

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"clivpn/internal/capability"
)

func TestRegressionM3_NoHostFallbackWhenIsolationUnavailableAndNoPrematureExitRealRuntime(t *testing.T) {
	now := time.Date(2026, 12, 4, 14, 0, 0, 0, time.UTC)
	workRoot := t.TempDir()
	binDir := t.TempDir()
	marker := filepath.Join(t.TempDir(), "host-exec-marker")

	// Script simulates a mock binary that immediately exits 0 upon `run -c`
	// without keeping a daemon alive or binding a listener, AND writes a marker
	// file proving whether the Runner executed it unsandboxed directly on host.
	fakeCore, sha := writeMockBinaryScript(t, binDir, "instant-exit-xray.sh", `#!/bin/sh
if [ "$1" = "version" ]; then
  echo "Xray 25.1.3 (fake)"
  exit 0
fi
if [ "$1" = "run" ] && [ "$2" = "-test" ]; then
  echo "Configuration OK."
  exit 0
fi
if [ "$1" = "run" ] && [ "$2" = "-c" ]; then
  touch "`+filepath.ToSlash(marker)+`"
  exit 0
fi
exit 1
`)

	policy := DefaultSandboxPolicy()
	policy.Enabled = true
	policy.AllowedWorkRoot = workRoot
	reg := capability.DefaultRegistry(now)
	runner, err := NewRunner(policy, DefaultLimits(), reg)
	if err != nil {
		t.Fatalf("NewRunner: %v", err)
	}

	res, _ := runner.Run(context.Background(), RunRequest{
		LabRunID:          "m3-repro-no-host-fallback",
		ProfileRevision:   validLabRevision(t, now),
		CoreBinary:        capability.BinarySpec{CoreFamily: capability.CoreXray, Path: fakeCore, ExpectedSHA256: sha},
		RequireRealBinary: true,
		RunCoreStartCheck: true,
		ArtifactBaseDir:   workRoot,
		Now:               now,
	})

	if res.RealRuntimeValidated {
		t.Fatalf("unsandboxed/instant-exit binary must NEVER achieve RealRuntimeValidated=true: status=%s stages=%+v",
			res.Status, res.ValidationStages)
	}
	if _, statErr := os.Stat(marker); statErr == nil {
		t.Fatalf("default Runner fell back to executing binary unsandboxed directly on host without an isolation backend")
	}
}

func TestRegressionM3_RendererRejectsUnmappedAndIncompleteFields(t *testing.T) {
	now := time.Date(2026, 12, 4, 14, 0, 0, 0, time.UTC)
	base := validLabRevision(t, now)

	// Case 1: unmapped ExtraFields must NEVER be silently ignored.
	revExtra := base
	revExtra.Spec.ExtraFields = map[string]any{"undocumented_dialer_opt": true}
	if _, err := renderIsolatedCoreConfig(revExtra); err == nil {
		t.Fatalf("renderer silently ignored unmapped extra_fields")
	}

	// Case 2: Shadowsocks missing required cipher must fail rendering.
	revSS := base
	revSS.Protocol = capability.ProtoShadowsocks
	revSS.Transport = capability.TransTCP
	revSS.Spec.Security = "none"
	revSS.Spec.Cipher = ""
	if _, err := renderIsolatedCoreConfig(revSS); err == nil {
		t.Fatalf("renderer silently accepted Shadowsocks with missing cipher")
	}

	// Case 3: Reality security cannot be silently stripped down to insecure plaintext none.
	revReality := base
	revReality.Protocol = capability.ProtoVLESS
	revReality.Transport = capability.TransTCP
	revReality.Spec.Security = "reality"
	if _, err := renderIsolatedCoreConfig(revReality); err == nil {
		t.Fatalf("renderer silently stripped security=reality instead of failing or rendering complete Reality config")
	}
}
