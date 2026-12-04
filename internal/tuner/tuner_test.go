package tuner

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
)

type mockBackend struct {
	supported   bool
	params      map[string]string
	availableCC []string
	modprobed   []string
	modprobeOK  bool
	files       map[string][]byte
	applied     bool
}

func (m *mockBackend) Supported() bool { return m.supported }
func (m *mockBackend) ReadParam(k string) (string, error) {
	v, ok := m.params[k]
	if !ok {
		return "", os.ErrNotExist
	}
	return v, nil
}
func (m *mockBackend) WriteParam(k, v string) error {
	m.params[k] = v
	return nil
}
func (m *mockBackend) AvailableCC() ([]string, error) { return m.availableCC, nil }
func (m *mockBackend) Modprobe(mod string) error {
	m.modprobed = append(m.modprobed, mod)
	if m.modprobeOK {
		m.availableCC = append(m.availableCC, "bbr")
		return nil
	}
	return os.ErrPermission
}
func (m *mockBackend) ReadFile(p string) ([]byte, error) {
	b, ok := m.files[p]
	if !ok {
		return nil, os.ErrNotExist
	}
	return b, nil
}
func (m *mockBackend) WriteFile(p string, data []byte, _ os.FileMode) error {
	m.files[p] = append([]byte(nil), data...)
	return nil
}
func (m *mockBackend) RemoveFile(p string) error {
	if _, ok := m.files[p]; !ok {
		return os.ErrNotExist
	}
	delete(m.files, p)
	return nil
}
func (m *mockBackend) ApplySystem(sysctlPath string) error {
	m.applied = true
	raw, ok := m.files[sysctlPath]
	if !ok {
		return os.ErrNotExist
	}
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if ok {
			m.params[strings.TrimSpace(k)] = strings.TrimSpace(v)
		}
	}
	return nil
}

func newDefaultMock() *mockBackend {
	return &mockBackend{
		supported:   true,
		availableCC: []string{"cubic", "reno"},
		modprobeOK:  true,
		files:       map[string][]byte{},
		params: map[string]string{
			"net.core.default_qdisc":             "pfifo_fast",
			"net.ipv4.tcp_congestion_control":    "cubic",
			"net.core.rmem_max":                  "212992",
			"net.core.wmem_max":                  "212992",
			"net.core.rmem_default":              "212992",
			"net.core.wmem_default":              "212992",
			"net.ipv4.tcp_rmem":                  "4096\t131072\t6291456",
			"net.ipv4.tcp_wmem":                  "4096\t16384\t4194304",
			"net.ipv4.tcp_mtu_probing":           "0",
			"net.ipv4.tcp_slow_start_after_idle": "1",
			"net.ipv4.tcp_fastopen":              "1",
			"net.core.netdev_max_backlog":        "1000",
		},
	}
}

func TestCheckApplyAndRollback(t *testing.T) {
	b := newDefaultMock()
	tn := New(b, DefaultSysctlPath, DefaultBackupPath)

	// 1) Initial check detects all 12 suboptimal settings and handles tabs.
	rep := tn.Check()
	if !rep.Supported || rep.AllOK() || rep.SuboptimalCount() != 12 {
		t.Fatalf("initial check unexpected: %+v", rep)
	}
	rendered := RenderCheck(rep)
	if !strings.Contains(rendered, "[SUBOPTIMAL]") || !strings.Contains(rendered, "net.ipv4.tcp_rmem") {
		t.Fatalf("rendered check unexpected:\n%s", rendered)
	}

	// 2) Apply modprobes tcp_bbr, writes backup JSON once, writes drop-in, applies & verifies.
	appliedRep, err := tn.Apply()
	if err != nil {
		t.Fatalf("Apply failed: %v", err)
	}
	if !b.applied || len(b.modprobed) != 1 || b.modprobed[0] != "tcp_bbr" {
		t.Fatalf("expected modprobe tcp_bbr + ApplySystem: mod=%v applied=%v", b.modprobed, b.applied)
	}
	if !appliedRep.AllOK() || !appliedRep.ConfigExists || !appliedRep.BackupExists {
		t.Fatalf("after Apply report must be AllOK: %+v", appliedRep)
	}
	if !strings.Contains(RenderCheck(appliedRep), "[OK]") {
		t.Fatalf("expected [OK] in rendered report:\n%s", RenderCheck(appliedRep))
	}
	var bk Backup
	if err := json.Unmarshal(b.files[DefaultBackupPath], &bk); err != nil {
		t.Fatalf("backup JSON unreadable: %v", err)
	}
	if bk.Values["net.ipv4.tcp_congestion_control"] != "cubic" || bk.Values["net.ipv4.tcp_rmem"] != "4096 131072 6291456" {
		t.Fatalf("original values not backed up properly: %+v", bk.Values)
	}

	// Higher existing buffers remain [OK].
	b.params["net.core.rmem_max"] = "67108864"
	if okRep := tn.Check(); !okRep.AllOK() {
		t.Fatalf("higher rmem_max should still be OK: %+v", okRep)
	}

	// 3) Rollback removes drop-in and restores original pre-clivpn values cleanly.
	rbRep, err := tn.Rollback()
	if err != nil {
		t.Fatalf("Rollback failed: %v", err)
	}
	if rbRep.ConfigExists || rbRep.BackupExists || rbRep.AllOK() {
		t.Fatalf("after Rollback config/backup must be gone and original values restored: %+v", rbRep)
	}
	if b.params["net.ipv4.tcp_congestion_control"] != "cubic" || b.params["net.core.rmem_max"] != "212992" {
		t.Fatalf("original sysctl values not restored: %+v", b.params)
	}
}

func TestApplyFailsCleanlyWhenBBRUnavailable(t *testing.T) {
	b := newDefaultMock()
	b.modprobeOK = false
	tn := New(b, DefaultSysctlPath, DefaultBackupPath)
	if _, err := tn.Apply(); err == nil {
		t.Fatal("expected error when BBR remains unavailable")
	}
	if len(b.files) != 0 {
		t.Fatalf("no files should be written when BBR check fails: %+v", b.files)
	}
}
