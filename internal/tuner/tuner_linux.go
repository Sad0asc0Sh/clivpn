//go:build linux

package tuner

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

type linuxBackend struct{}

func newOSBackend() Backend { return linuxBackend{} }

func (linuxBackend) Supported() bool { return true }

func (linuxBackend) ReadParam(key string) (string, error) {
	b, err := os.ReadFile("/proc/sys/" + strings.ReplaceAll(key, ".", "/"))
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(b)), nil
}

func (linuxBackend) WriteParam(key, val string) error {
	return os.WriteFile("/proc/sys/"+strings.ReplaceAll(key, ".", "/"), []byte(val+"\n"), 0o644)
}

func (linuxBackend) AvailableCC() ([]string, error) {
	b, err := os.ReadFile("/proc/sys/net/ipv4/tcp_available_congestion_control")
	if err != nil {
		return nil, err
	}
	return strings.Fields(string(b)), nil
}

func (linuxBackend) Modprobe(module string) error {
	return exec.Command("modprobe", module).Run()
}

func (linuxBackend) ReadFile(path string) ([]byte, error) {
	return os.ReadFile(path)
}

func (linuxBackend) WriteFile(path string, data []byte, perm os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	return os.WriteFile(path, data, perm)
}

func (linuxBackend) RemoveFile(path string) error {
	return os.Remove(path)
}

func (linuxBackend) ApplySystem(sysctlPath string) error {
	out, err := exec.Command("sysctl", "--system").CombinedOutput()
	if err == nil {
		return nil
	}
	// If another unrelated host sysctl file returned a warning/error, ensure our
	// own generated file loads cleanly before failing.
	if out2, err2 := exec.Command("sysctl", "-p", sysctlPath).CombinedOutput(); err2 != nil {
		return fmt.Errorf("sysctl --system (%v: %s); sysctl -p %s (%v: %s)",
			err, strings.TrimSpace(string(out)), sysctlPath, err2, strings.TrimSpace(string(out2)))
	}
	return nil
}
