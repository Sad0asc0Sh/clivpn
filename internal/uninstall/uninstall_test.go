package uninstall

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func layout(t *testing.T) (Options, string) {
	t.Helper()
	root := t.TempDir()
	mk := func(rel, content string) string {
		p := filepath.Join(root, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if content != "" {
			if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
				t.Fatal(err)
			}
		} else if err := os.MkdirAll(p, 0o755); err != nil {
			t.Fatal(err)
		}
		return p
	}
	opts := Options{
		BinaryPath:     mk("usr/local/bin/clivpn", "BIN"),
		BinDir:         mk("var/lib/clivpn/bin", ""),
		ConfigDir:      mk("etc/clivpn", ""),
		DataDir:        mk("var/lib/clivpn", ""),
		UnitPath:       mk("etc/systemd/system/clivpn.service", "UNIT"),
		LegacyUnitPath: mk("etc/systemd/system/xui-insight.service", "LEGACY"),
		LegacyConfig:   mk("etc/xui-insight", ""),
		LegacyData:     mk("var/lib/xui-insight", ""),
		Run:            func(name string, args ...string) error { return nil },
		Remove:         os.RemoveAll,
	}
	mk("etc/clivpn/config.yaml", "cfg")
	mk("var/lib/clivpn/clivpn.db", "db")
	// An unrelated path that must never be touched (stands in for 3x-ui).
	mk("usr/local/x-ui/x-ui", "3XUI")
	return opts, root
}

func TestUninstallKeepData(t *testing.T) {
	opts, root := layout(t)
	res, err := Run(opts, false)
	if err != nil {
		t.Fatal(err)
	}
	// Binary, unit and legacy unit removed.
	for _, p := range []string{opts.BinaryPath, opts.UnitPath, opts.LegacyUnitPath, opts.BinDir} {
		if _, err := os.Stat(p); !os.IsNotExist(err) {
			t.Errorf("expected removed: %s", p)
		}
	}
	// Config & data preserved.
	for _, p := range []string{opts.ConfigDir, opts.DataDir, opts.LegacyConfig, opts.LegacyData} {
		if _, err := os.Stat(p); err != nil {
			t.Errorf("expected preserved: %s (%v)", p, err)
		}
	}
	if len(res.Kept) != 4 {
		t.Errorf("kept = %v", res.Kept)
	}
	// Unrelated 3x-ui stand-in untouched.
	if b, err := os.ReadFile(filepath.Join(root, "usr/local/x-ui/x-ui")); err != nil || string(b) != "3XUI" {
		t.Errorf("unrelated path touched: %q %v", b, err)
	}
	// Assurance note present.
	found := false
	for _, n := range res.Notes {
		if strings.Contains(n, "NOT modified") {
			found = true
		}
	}
	if !found {
		t.Errorf("missing assurance note: %v", res.Notes)
	}
}

func TestUninstallPurge(t *testing.T) {
	opts, root := layout(t)
	if _, err := Run(opts, true); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{opts.ConfigDir, opts.DataDir, opts.LegacyConfig, opts.LegacyData, opts.BinaryPath} {
		if _, err := os.Stat(p); !os.IsNotExist(err) {
			t.Errorf("expected purged: %s", p)
		}
	}
	if b, err := os.ReadFile(filepath.Join(root, "usr/local/x-ui/x-ui")); err != nil || string(b) != "3XUI" {
		t.Errorf("unrelated path touched: %q %v", b, err)
	}
}

func TestPlanAndExists(t *testing.T) {
	opts, _ := layout(t)
	if !Exists(opts) {
		t.Error("Exists should be true")
	}
	keep := Plan(opts, false)
	purge := Plan(opts, true)
	if len(purge) <= len(keep) {
		t.Errorf("purge plan should list more paths: keep=%v purge=%v", keep, purge)
	}
}
