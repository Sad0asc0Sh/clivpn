// Package uninstall implements a clean one-command uninstaller for clivpn.
// It NEVER touches 3x-ui or Xray binaries, configs, or databases.
package uninstall

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
)

// Options makes the uninstaller testable against temp directories.
type Options struct {
	BinaryPath     string // /usr/local/bin/clivpn
	BinDir         string // /var/lib/clivpn/bin
	ConfigDir      string // /etc/clivpn
	DataDir        string // /var/lib/clivpn
	UnitPath       string // /etc/systemd/system/clivpn.service
	LegacyUnitPath string // /etc/systemd/system/xui-insight.service
	LegacyConfig   string // /etc/xui-insight
	LegacyData     string // /var/lib/xui-insight
	Run            func(name string, args ...string) error
	Remove         func(path string) error
}

// DefaultOptions returns the standard Linux layout.
func DefaultOptions() Options {
	return Options{
		BinaryPath:     "/usr/local/bin/clivpn",
		BinDir:         "/var/lib/clivpn/bin",
		ConfigDir:      "/etc/clivpn",
		DataDir:        "/var/lib/clivpn",
		UnitPath:       "/etc/systemd/system/clivpn.service",
		LegacyUnitPath: "/etc/systemd/system/xui-insight.service",
		LegacyConfig:   "/etc/xui-insight",
		LegacyData:     "/var/lib/xui-insight",
		Run:            func(name string, args ...string) error { return exec.Command(name, args...).Run() },
		Remove:         os.RemoveAll,
	}
}

// Result reports what was removed and what was preserved.
type Result struct {
	Removed []string
	Kept    []string
	Notes   []string
}

// Run performs the uninstall. When purge is false, config and data directories
// are preserved as backup. Service stop/disable failures are non-fatal (the
// service may simply not exist).
func Run(opts Options, purge bool) (Result, error) {
	var res Result
	remove := func(path string) {
		if path == "" {
			return
		}
		if _, err := os.Stat(path); err != nil {
			return // nothing there
		}
		if err := opts.Remove(path); err != nil {
			res.Notes = append(res.Notes, fmt.Sprintf("could not remove %s: %v", path, err))
			return
		}
		res.Removed = append(res.Removed, path)
	}

	// 1. Stop & disable current and legacy services (best effort).
	for _, svc := range []string{"clivpn", "xui-insight"} {
		_ = opts.Run("systemctl", "stop", svc)
		_ = opts.Run("systemctl", "disable", svc)
	}
	// 2. Remove unit files, then reload systemd.
	remove(opts.UnitPath)
	remove(opts.LegacyUnitPath)
	_ = opts.Run("systemctl", "daemon-reload")

	// 3. Remove binaries.
	remove(opts.BinaryPath)
	remove(opts.BinaryPath + ".bak")
	remove(opts.BinDir)

	// 4. Config & data: purge or preserve.
	dataPaths := []string{opts.ConfigDir, opts.DataDir, opts.LegacyConfig, opts.LegacyData}
	if purge {
		for _, p := range dataPaths {
			remove(p)
		}
	} else {
		for _, p := range dataPaths {
			if _, err := os.Stat(p); err == nil {
				res.Kept = append(res.Kept, p)
			}
		}
	}

	// 5. Explicit assurance.
	res.Notes = append(res.Notes, "3x-ui and Xray were NOT modified or touched (binaries, configs, and databases left intact).")
	return res, nil
}

// Plan lists the paths that would be affected, for the confirmation prompt.
func Plan(opts Options, purge bool) []string {
	paths := []string{opts.UnitPath, opts.LegacyUnitPath, opts.BinaryPath, opts.BinaryPath + ".bak", opts.BinDir}
	if purge {
		paths = append(paths, opts.ConfigDir, opts.DataDir, opts.LegacyConfig, opts.LegacyData)
	}
	var out []string
	for _, p := range paths {
		if p == "" {
			continue
		}
		if _, err := os.Stat(p); err == nil {
			out = append(out, p)
		}
	}
	return out
}

// Exists reports whether any clivpn footprint is present.
func Exists(opts Options) bool {
	for _, p := range []string{opts.BinaryPath, opts.ConfigDir, opts.DataDir, opts.UnitPath} {
		if _, err := os.Stat(filepath.Clean(p)); err == nil {
			return true
		}
	}
	return false
}
