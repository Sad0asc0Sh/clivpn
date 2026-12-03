// Package tuner implements a safe, reversible Linux kernel optimizer for
// high-BDP Direct & Upload throughput (BBR, fq, TCP window buffers, MTU probing).
// All changes are persisted to /etc/sysctl.d/99-clivpn-direct.conf after
// backing up pre-existing values to /var/lib/clivpn/sysctl-backup.json.
package tuner

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"
)

const (
	DefaultSysctlPath = "/etc/sysctl.d/99-clivpn-direct.conf"
	DefaultBackupPath = "/var/lib/clivpn/sysctl-backup.json"
)

var ErrUnsupportedOS = errors.New("kernel sysctl tuning is only supported on Linux")

type checkKind uint8

const (
	checkExact checkKind = iota
	checkGTE
	checkTriadGTE
	checkMTUProbing
)

// ParamSpec describes one recommended kernel sysctl setting.
type ParamSpec struct {
	Key         string
	Recommended string
	Reason      string
	kind        checkKind
}

// ParamStatus reports the live vs recommended value of one sysctl parameter.
type ParamStatus struct {
	Key         string `json:"key"`
	Current     string `json:"current"`
	Recommended string `json:"recommended"`
	OK          bool   `json:"ok"`
	Reason      string `json:"reason"`
}

// Report summarizes all kernel tuning checks.
type Report struct {
	Supported    bool          `json:"supported"`
	BBRAvailable bool          `json:"bbr_available"`
	ConfigExists bool          `json:"config_exists"`
	BackupExists bool          `json:"backup_exists"`
	Params       []ParamStatus `json:"params"`
	Err          string        `json:"err,omitempty"`
}

// AllOK returns true when the OS is supported, BBR is available, and every
// parameter meets or exceeds its recommended value.
func (r Report) AllOK() bool {
	if !r.Supported || !r.BBRAvailable || len(r.Params) == 0 {
		return false
	}
	for _, p := range r.Params {
		if !p.OK {
			return false
		}
	}
	return true
}

// SuboptimalCount returns how many parameters are currently below target.
func (r Report) SuboptimalCount() int {
	n := 0
	for _, p := range r.Params {
		if !p.OK {
			n++
		}
	}
	return n
}

// Backup stores original sysctl values before clivpn modified them.
type Backup struct {
	CreatedAt time.Time         `json:"created_at"`
	Values    map[string]string `json:"values"`
}

// Backend abstracts Linux /proc/sys and sysctl operations for unit testing.
type Backend interface {
	Supported() bool
	ReadParam(key string) (string, error)
	WriteParam(key, val string) error
	AvailableCC() ([]string, error)
	Modprobe(module string) error
	ReadFile(path string) ([]byte, error)
	WriteFile(path string, data []byte, perm os.FileMode) error
	RemoveFile(path string) error
	ApplySystem(sysctlPath string) error
}

// Profile returns the exact ordered list of recommended kernel sysctls for
// high-BDP Upload & Download proxy performance on Iranian routes.
func Profile() []ParamSpec {
	return []ParamSpec{
		{Key: "net.core.default_qdisc", Recommended: "fq", Reason: "Required pacing qdisc for BBR", kind: checkExact},
		{Key: "net.ipv4.tcp_congestion_control", Recommended: "bbr", Reason: "Resilient throughput over lossy high-RTT paths", kind: checkExact},
		{Key: "net.core.rmem_max", Recommended: "33554432", Reason: "32MB max socket receive buffer (Upload BDP)", kind: checkGTE},
		{Key: "net.core.wmem_max", Recommended: "33554432", Reason: "32MB max socket send buffer (Download BDP)", kind: checkGTE},
		{Key: "net.core.rmem_default", Recommended: "1048576", Reason: "1MB default receive buffer", kind: checkGTE},
		{Key: "net.core.wmem_default", Recommended: "1048576", Reason: "1MB default send buffer", kind: checkGTE},
		{Key: "net.ipv4.tcp_rmem", Recommended: "4096 262144 33554432", Reason: "Maximizes receive window for client Upload", kind: checkTriadGTE},
		{Key: "net.ipv4.tcp_wmem", Recommended: "4096 262144 33554432", Reason: "Maximizes send window for client Download", kind: checkTriadGTE},
		{Key: "net.ipv4.tcp_mtu_probing", Recommended: "1", Reason: "Prevents PMTUD blackholes on ISP paths", kind: checkMTUProbing},
		{Key: "net.ipv4.tcp_slow_start_after_idle", Recommended: "0", Reason: "Keeps XHTTP/WS connections fast after idle", kind: checkExact},
		{Key: "net.ipv4.tcp_fastopen", Recommended: "3", Reason: "Enables client+server TCP Fast Open", kind: checkExact},
		{Key: "net.core.netdev_max_backlog", Recommended: "16384", Reason: "Prevents NIC ring drops under burst traffic", kind: checkGTE},
	}
}

// Tuner performs check, apply, and rollback operations against a Backend.
type Tuner struct {
	backend    Backend
	sysctlPath string
	backupPath string
}

// New constructs a Tuner with custom backend/paths (useful for unit tests).
func New(backend Backend, sysctlPath, backupPath string) *Tuner {
	if sysctlPath == "" {
		sysctlPath = DefaultSysctlPath
	}
	if backupPath == "" {
		backupPath = DefaultBackupPath
	}
	return &Tuner{backend: backend, sysctlPath: sysctlPath, backupPath: backupPath}
}

// Default constructs the production OS Tuner.
func Default() *Tuner {
	return New(newOSBackend(), DefaultSysctlPath, DefaultBackupPath)
}

// Check inspects live kernel sysctl settings in read-only mode.
func Check() Report { return Default().Check() }

// Apply backs up current settings, writes the sysctl drop-in, applies it, and verifies.
func Apply() (Report, error) { return Default().Apply() }

// Rollback removes the clivpn sysctl drop-in and restores backed-up values.
func Rollback() (Report, error) { return Default().Rollback() }

func normalizeSpaces(s string) string {
	return strings.Join(strings.Fields(s), " ")
}

func isParamOK(spec ParamSpec, cur string) bool {
	normCur := normalizeSpaces(cur)
	normRec := normalizeSpaces(spec.Recommended)
	if normCur == "" {
		return false
	}
	switch spec.kind {
	case checkExact:
		return normCur == normRec
	case checkGTE:
		cv, cerr := strconv.ParseInt(normCur, 10, 64)
		rv, rerr := strconv.ParseInt(normRec, 10, 64)
		return cerr == nil && rerr == nil && cv >= rv
	case checkTriadGTE:
		cf := strings.Fields(normCur)
		rf := strings.Fields(normRec)
		if len(cf) < 3 || len(rf) < 3 {
			return false
		}
		cDef, err1 := strconv.ParseInt(cf[1], 10, 64)
		cMax, err2 := strconv.ParseInt(cf[2], 10, 64)
		rDef, err3 := strconv.ParseInt(rf[1], 10, 64)
		rMax, err4 := strconv.ParseInt(rf[2], 10, 64)
		return err1 == nil && err2 == nil && err3 == nil && err4 == nil && cDef >= rDef && cMax >= rMax
	case checkMTUProbing:
		return normCur == "1" || normCur == "2"
	default:
		return normCur == normRec
	}
}

func containsString(items []string, target string) bool {
	for _, it := range items {
		if strings.TrimSpace(it) == target {
			return true
		}
	}
	return false
}

// Check runs a read-only comparison between active sysctls and Profile().
func (t *Tuner) Check() Report {
	if t.backend == nil || !t.backend.Supported() {
		return Report{Supported: false, Err: ErrUnsupportedOS.Error()}
	}
	rep := Report{Supported: true}
	if cc, err := t.backend.AvailableCC(); err == nil {
		rep.BBRAvailable = containsString(cc, "bbr")
	}
	if _, err := t.backend.ReadFile(t.sysctlPath); err == nil {
		rep.ConfigExists = true
	}
	if _, err := t.backend.ReadFile(t.backupPath); err == nil {
		rep.BackupExists = true
	}
	for _, spec := range Profile() {
		cur, err := t.backend.ReadParam(spec.Key)
		if err != nil {
			rep.Params = append(rep.Params, ParamStatus{
				Key: spec.Key, Current: "missing", Recommended: spec.Recommended,
				OK: false, Reason: spec.Reason,
			})
			continue
		}
		norm := normalizeSpaces(cur)
		if spec.Key == "net.ipv4.tcp_congestion_control" && norm == "bbr" {
			rep.BBRAvailable = true
		}
		rep.Params = append(rep.Params, ParamStatus{
			Key:         spec.Key,
			Current:     norm,
			Recommended: spec.Recommended,
			OK:          isParamOK(spec, norm),
			Reason:      spec.Reason,
		})
	}
	return rep
}

// Apply verifies BBR availability (modprobing tcp_bbr if needed), saves a
// one-time backup of original values, writes sysctlPath, runs sysctl --system,
// and returns the verified Report.
func (t *Tuner) Apply() (Report, error) {
	if t.backend == nil || !t.backend.Supported() {
		return Report{Supported: false, Err: ErrUnsupportedOS.Error()}, ErrUnsupportedOS
	}
	cc, err := t.backend.AvailableCC()
	if err != nil || !containsString(cc, "bbr") {
		_ = t.backend.Modprobe("tcp_bbr")
		cc, err = t.backend.AvailableCC()
		if err != nil || !containsString(cc, "bbr") {
			return Report{Supported: true}, fmt.Errorf("BBR congestion control is unavailable on this kernel (modprobe tcp_bbr failed or unsupported)")
		}
	}

	// Only write backup if one doesn't already exist so original pre-clivpn
	// values are preserved across repeated apply calls.
	if existing, readErr := t.backend.ReadFile(t.backupPath); readErr != nil || len(existing) == 0 {
		bk := Backup{
			CreatedAt: time.Now().UTC(),
			Values:    make(map[string]string, len(Profile())),
		}
		for _, spec := range Profile() {
			if val, err := t.backend.ReadParam(spec.Key); err == nil {
				bk.Values[spec.Key] = normalizeSpaces(val)
			}
		}
		raw, err := json.MarshalIndent(bk, "", "  ")
		if err != nil {
			return Report{}, fmt.Errorf("marshal sysctl backup: %w", err)
		}
		if err := t.backend.WriteFile(t.backupPath, raw, 0o600); err != nil {
			return Report{}, fmt.Errorf("write sysctl backup %s: %w", t.backupPath, err)
		}
	}

	var conf strings.Builder
	conf.WriteString("# Managed by clivpn tune apply — Direct & Upload high-BDP optimizer\n")
	conf.WriteString("# Rollback safely with: clivpn tune rollback\n")
	for _, spec := range Profile() {
		fmt.Fprintf(&conf, "%s = %s\n", spec.Key, spec.Recommended)
	}
	if err := t.backend.WriteFile(t.sysctlPath, []byte(conf.String()), 0o644); err != nil {
		return Report{}, fmt.Errorf("write %s: %w", t.sysctlPath, err)
	}
	if err := t.backend.ApplySystem(t.sysctlPath); err != nil {
		return Report{}, fmt.Errorf("apply sysctl: %w", err)
	}

	rep := t.Check()
	if !rep.AllOK() {
		var bad []string
		for _, p := range rep.Params {
			if !p.OK {
				bad = append(bad, fmt.Sprintf("%s=%s (want %s)", p.Key, p.Current, p.Recommended))
			}
		}
		return rep, fmt.Errorf("kernel parameters did not verify after apply: %s", strings.Join(bad, ", "))
	}
	return rep, nil
}

// Rollback removes the clivpn sysctl file and restores original backed-up values.
func (t *Tuner) Rollback() (Report, error) {
	if t.backend == nil || !t.backend.Supported() {
		return Report{Supported: false, Err: ErrUnsupportedOS.Error()}, ErrUnsupportedOS
	}
	raw, err := t.backend.ReadFile(t.backupPath)
	if err != nil {
		return Report{}, fmt.Errorf("read sysctl backup %s: %w", t.backupPath, err)
	}
	var bk Backup
	if err := json.Unmarshal(raw, &bk); err != nil {
		return Report{}, fmt.Errorf("parse sysctl backup %s: %w", t.backupPath, err)
	}
	if err := t.backend.RemoveFile(t.sysctlPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return Report{}, fmt.Errorf("remove %s: %w", t.sysctlPath, err)
	}
	for _, spec := range Profile() {
		if orig, ok := bk.Values[spec.Key]; ok && orig != "" {
			if err := t.backend.WriteParam(spec.Key, orig); err != nil {
				return Report{}, fmt.Errorf("restore %s=%q: %w", spec.Key, orig, err)
			}
		}
	}
	if err := t.backend.RemoveFile(t.backupPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return Report{}, fmt.Errorf("remove backup %s: %w", t.backupPath, err)
	}
	return t.Check(), nil
}

// RenderCheck formats a clean CLI comparison table for `clivpn tune check`.
func RenderCheck(rep Report) string {
	if !rep.Supported {
		return fmt.Sprintf("Kernel tuning unavailable: %s\n", rep.Err)
	}
	var b strings.Builder
	b.WriteString("clivpn kernel tuning check (Direct & Upload optimizer)\n")
	fmt.Fprintf(&b, "BBR module: %v | Config: %s (%v) | Backup: %v\n\n",
		rep.BBRAvailable, DefaultSysctlPath, rep.ConfigExists, rep.BackupExists)
	fmt.Fprintf(&b, "%-36s %-22s %-22s %s\n", "PARAMETER", "CURRENT", "RECOMMENDED", "STATUS")
	b.WriteString(strings.Repeat("-", 96) + "\n")
	for _, p := range rep.Params {
		status := "[SUBOPTIMAL]"
		if p.OK {
			status = "[OK]"
		}
		fmt.Fprintf(&b, "%-36s %-22s %-22s %s\n", p.Key, p.Current, p.Recommended, status)
	}
	b.WriteString("\n")
	if rep.AllOK() {
		b.WriteString("All 12 kernel parameters are optimal (BBR + fq + high-BDP Upload/Download buffers).\n")
	} else {
		fmt.Fprintf(&b, "%d suboptimal parameter(s). Run: clivpn tune apply\n", rep.SuboptimalCount())
	}
	return b.String()
}
