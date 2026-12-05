package lab

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"time"

	"clivpn/internal/capability"
)

const DefaultDockerImage = "alpine:3.21@sha256:bc21487101ae47172509130ee1092cc273a831968d64b617776d1f69c81e42ab"

// ErrImageNotDigestPinned indicates a container image reference lacks an immutable @sha256 digest pin.
var ErrImageNotDigestPinned = errors.New("container image must be pinned by immutable @sha256 digest")

// ValidatePinnedImageRef enforces that ref carries a valid immutable @sha256:<64 hex> digest.
func ValidatePinnedImageRef(ref string) (string, error) {
	trimmed := strings.TrimSpace(ref)
	idx := strings.LastIndex(trimmed, "@sha256:")
	if idx <= 0 {
		return "", fmt.Errorf("%w: %q", ErrImageNotDigestPinned, ref)
	}
	digest := strings.ToLower(strings.TrimSpace(trimmed[idx+1:]))
	hexPart := strings.TrimPrefix(digest, "sha256:")
	if len(hexPart) != 64 {
		return "", fmt.Errorf("%w: invalid sha256 digest length in %q", ErrImageNotDigestPinned, ref)
	}
	for _, ch := range hexPart {
		if !((ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f')) {
			return "", fmt.Errorf("%w: invalid sha256 hex in %q", ErrImageNotDigestPinned, ref)
		}
	}
	return digest, nil
}

// IsolationCapabilities summarizes enforced runtime containment primitives.
type IsolationCapabilities struct {
	Backend          string `json:"backend"`
	Available        bool   `json:"available"`
	NetworkIsolation bool   `json:"network_isolation"`
	ReadOnlyRootFS   bool   `json:"read_only_root_fs"`
	CapDropAll       bool   `json:"cap_drop_all"`
	NoNewPrivileges  bool   `json:"no_new_privileges"`
	ResourceLimits   bool   `json:"resource_limits"`
	UnprivilegedUser bool   `json:"unprivileged_user"`
	DockerVersion    string `json:"docker_version,omitempty"`
	CgroupVersion    string `json:"cgroup_version,omitempty"`
	Image            string `json:"image,omitempty"`
	ImageDigest      string `json:"image_digest,omitempty"`
	DigestPinned     bool   `json:"digest_pinned"`
	Reason           string `json:"reason,omitempty"`
}

// ContainerSpec describes one isolated container run configuration and mount sources.
type ContainerSpec struct {
	RunID            string
	CoreFamily       capability.CoreFamily
	CoreBinaryPath   string
	ConfigDirHost    string
	ServerConfigName string
	ClientConfigName string
	ServerPort       int
	SocksPort        int
	DownloadBytes    int64
	UploadBytes      int64
	ProbeCount       int
}

// RunningCore tracks an active detached isolated core runtime instance.
type RunningCore struct {
	Backend       string
	RunID         string
	ContainerID   string
	ContainerName string
	StartedAt     time.Time
	supervisor    *ProcessSupervisor
}

// ResourceSnapshot captures observed bounded CPU/memory/PID metrics from the runtime backend.
type ResourceSnapshot struct {
	Backend     string    `json:"backend"`
	ContainerID string    `json:"container_id,omitempty"`
	CPUPercent  string    `json:"cpu_percent,omitempty"`
	MemoryUsage string    `json:"memory_usage,omitempty"`
	PIDsCurrent int       `json:"pids_current,omitempty"`
	NetworkMode string    `json:"network_mode,omitempty"`
	CapturedAt  time.Time `json:"captured_at"`
	Note        string    `json:"note,omitempty"`
}

// IsolationBackend defines an enforced execution boundary for laboratory cores.
// Production code NEVER silently falls back to an unisolated host shell.
type IsolationBackend interface {
	Name() string
	IsSynthetic() bool
	CheckAvailability(ctx context.Context) (IsolationCapabilities, error)
	RunConfigCheck(ctx context.Context, spec ContainerSpec) (string, error)
	StartCore(ctx context.Context, spec ContainerSpec) (RunningCore, error)
	RunProbe(ctx context.Context, handle RunningCore, spec ContainerSpec) (ProbeResult, error)
	CollectStats(ctx context.Context, handle RunningCore) (ResourceSnapshot, error)
	Stop(ctx context.Context, handle RunningCore) error
}

// UnavailableIsolationBackend fails closed whenever container isolation is not available.
type UnavailableIsolationBackend struct {
	reason string
}

// NewUnavailableIsolationBackend constructs a fail-closed backend returning ErrIsolationUnavailable.
func NewUnavailableIsolationBackend(reason string) *UnavailableIsolationBackend {
	return &UnavailableIsolationBackend{reason: strings.TrimSpace(reason)}
}

func (u *UnavailableIsolationBackend) Name() string      { return "unavailable" }
func (u *UnavailableIsolationBackend) IsSynthetic() bool { return false }

func (u *UnavailableIsolationBackend) err() error {
	if u != nil && u.reason != "" {
		return fmt.Errorf("%w: %s", ErrIsolationUnavailable, u.reason)
	}
	return ErrIsolationUnavailable
}

func (u *UnavailableIsolationBackend) CheckAvailability(context.Context) (IsolationCapabilities, error) {
	return IsolationCapabilities{Backend: u.Name(), Available: false, Reason: u.err().Error()}, u.err()
}

func (u *UnavailableIsolationBackend) RunConfigCheck(context.Context, ContainerSpec) (string, error) {
	return "", u.err()
}

func (u *UnavailableIsolationBackend) StartCore(context.Context, ContainerSpec) (RunningCore, error) {
	return RunningCore{}, u.err()
}

func (u *UnavailableIsolationBackend) RunProbe(context.Context, RunningCore, ContainerSpec) (ProbeResult, error) {
	return ProbeResult{}, u.err()
}

func (u *UnavailableIsolationBackend) CollectStats(context.Context, RunningCore) (ResourceSnapshot, error) {
	return ResourceSnapshot{Backend: u.Name(), CapturedAt: time.Now().UTC(), Note: u.err().Error()}, u.err()
}

func (u *UnavailableIsolationBackend) Stop(context.Context, RunningCore) error { return nil }

// DockerConfig configures the hardened container isolation backend.
type DockerConfig struct {
	DockerBin       string
	Image           string
	ProbeBinaryPath string
	CPULimit        string
	MemoryLimitMB   int
	PIDsLimit       int
	ContainerPrefix string
}

// DefaultDockerConfig returns strict defaults for air-gapped rootless container isolation.
func DefaultDockerConfig() DockerConfig {
	return DockerConfig{
		DockerBin:       "docker",
		Image:           DefaultDockerImage,
		CPULimit:        "0.5",
		MemoryLimitMB:   128,
		PIDsLimit:       64,
		ContainerPrefix: "clivpn-lab-",
	}
}

// DockerIsolationBackend executes laboratory cores strictly inside `--network=none`
// read-only unprivileged containers with all Linux capabilities dropped and resource caps.
type DockerIsolationBackend struct {
	cfg DockerConfig
}

// NewDockerIsolationBackend constructs a Docker isolation backend with sane bounded defaults.
func NewDockerIsolationBackend(cfg DockerConfig) *DockerIsolationBackend {
	def := DefaultDockerConfig()
	if strings.TrimSpace(cfg.DockerBin) == "" {
		cfg.DockerBin = def.DockerBin
	}
	if strings.TrimSpace(cfg.Image) == "" {
		cfg.Image = def.Image
	}
	if strings.TrimSpace(cfg.CPULimit) == "" {
		cfg.CPULimit = def.CPULimit
	}
	if cfg.MemoryLimitMB <= 0 {
		cfg.MemoryLimitMB = def.MemoryLimitMB
	}
	if cfg.PIDsLimit <= 0 {
		cfg.PIDsLimit = def.PIDsLimit
	}
	if strings.TrimSpace(cfg.ContainerPrefix) == "" {
		cfg.ContainerPrefix = def.ContainerPrefix
	}
	return &DockerIsolationBackend{cfg: cfg}
}

func (d *DockerIsolationBackend) Name() string      { return "docker" }
func (d *DockerIsolationBackend) IsSynthetic() bool { return false }

func (d *DockerIsolationBackend) CheckAvailability(ctx context.Context) (IsolationCapabilities, error) {
	caps := IsolationCapabilities{
		Backend:          d.Name(),
		NetworkIsolation: true,
		ReadOnlyRootFS:   true,
		CapDropAll:       true,
		NoNewPrivileges:  true,
		ResourceLimits:   true,
		UnprivilegedUser: true,
		Image:            d.cfg.Image,
	}
	wantDigest, pinErr := ValidatePinnedImageRef(d.cfg.Image)
	if pinErr != nil {
		caps.Reason = pinErr.Error()
		return caps, fmt.Errorf("%w: %s", ErrIsolationUnavailable, caps.Reason)
	}
	caps.DigestPinned = true
	caps.ImageDigest = wantDigest

	cctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	out, err := exec.CommandContext(cctx, d.cfg.DockerBin, "info", "--format", "{{.ServerVersion}}|{{.OSType}}|{{.CgroupVersion}}").CombinedOutput()
	if err != nil {
		caps.Reason = fmt.Sprintf("docker info failed: %v (%s)", err, strings.TrimSpace(string(out)))
		return caps, fmt.Errorf("%w: %s", ErrIsolationUnavailable, caps.Reason)
	}
	parts := strings.Split(strings.TrimSpace(string(out)), "|")
	if len(parts) >= 1 {
		caps.DockerVersion = parts[0]
	}
	if len(parts) >= 3 {
		caps.CgroupVersion = parts[2]
	}
	imgOut, imgErr := exec.CommandContext(cctx, d.cfg.DockerBin, "image", "inspect", d.cfg.Image, "--format", "{{json .RepoDigests}}").CombinedOutput()
	if imgErr != nil {
		caps.Reason = fmt.Sprintf("container image %q unavailable locally: %v (%s)", d.cfg.Image, imgErr, strings.TrimSpace(string(imgOut)))
		return caps, fmt.Errorf("%w: %s", ErrIsolationUnavailable, caps.Reason)
	}
	var repoDigests []string
	if jerr := json.Unmarshal(bytes.TrimSpace(imgOut), &repoDigests); jerr != nil {
		caps.Reason = fmt.Sprintf("invalid docker image RepoDigests output for %q: %v", d.cfg.Image, jerr)
		return caps, fmt.Errorf("%w: %s", ErrIsolationUnavailable, caps.Reason)
	}
	digestMatched := false
	for _, rd := range repoDigests {
		if strings.HasSuffix(strings.ToLower(strings.TrimSpace(rd)), "@"+wantDigest) {
			digestMatched = true
			break
		}
	}
	if !digestMatched {
		caps.Reason = fmt.Sprintf("local container image %q digest mismatch (expected %s in %v)", d.cfg.Image, wantDigest, repoDigests)
		return caps, fmt.Errorf("%w: %s", ErrIsolationUnavailable, caps.Reason)
	}
	caps.Available = true
	return caps, nil
}

func (d *DockerIsolationBackend) baseContainerFlags(name, runID, netMode string) []string {
	mem := fmt.Sprintf("%dm", d.cfg.MemoryLimitMB)
	return []string{
		"--name", name,
		"--label", "clivpn.lab.run=" + sanitizeLabel(runID),
		"--network=" + netMode,
		"--read-only",
		"--cap-drop=ALL",
		"--security-opt=no-new-privileges:true",
		"--pids-limit=" + strconv.Itoa(d.cfg.PIDsLimit),
		"--memory=" + mem,
		"--memory-swap=" + mem,
		"--cpus=" + d.cfg.CPULimit,
		"--user=65534:65534",
		"--tmpfs", "/tmp:rw,noexec,nosuid,size=16m",
	}
}

func coreCheckCommand(core capability.CoreFamily, cfgInContainer string) ([]string, error) {
	switch capability.NormalizeCore(string(core)) {
	case capability.CoreXray:
		return []string{"/usr/local/bin/core", "run", "-test", "-c", cfgInContainer}, nil
	case capability.CoreSingBox:
		return []string{"/usr/local/bin/core", "check", "-c", cfgInContainer}, nil
	default:
		return nil, fmt.Errorf("unsupported core family %q", core)
	}
}

func (d *DockerIsolationBackend) RunConfigCheck(ctx context.Context, spec ContainerSpec) (string, error) {
	if _, err := ValidatePinnedImageRef(d.cfg.Image); err != nil {
		return "", fmt.Errorf("%w: %v", ErrConfigCheckFailed, err)
	}
	if err := ValidateRunID(spec.RunID); err != nil {
		return "", err
	}
	cfgInContainer := "/lab/" + spec.ServerConfigName
	coreCmd, err := coreCheckCommand(spec.CoreFamily, cfgInContainer)
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrConfigCheckFailed, err)
	}
	cname := uniqueContainerName(d.cfg.ContainerPrefix+"chk-", spec.RunID)
	args := append([]string{"run", "--rm"}, d.baseContainerFlags(cname, spec.RunID, "none")...)
	args = append(args,
		"-v", spec.CoreBinaryPath+":/usr/local/bin/core:ro",
		"-v", spec.ConfigDirHost+":/lab:ro",
		d.cfg.Image,
	)
	args = append(args, coreCmd...)

	out, err := exec.CommandContext(ctx, d.cfg.DockerBin, args...).CombinedOutput()
	redacted := redactSensitiveText(string(out))
	if err != nil {
		return redacted, fmt.Errorf("%w: %v (%s)", ErrConfigCheckFailed, err, strings.TrimSpace(redacted))
	}
	return strings.TrimSpace(redacted), nil
}

func (d *DockerIsolationBackend) StartCore(ctx context.Context, spec ContainerSpec) (RunningCore, error) {
	if _, err := ValidatePinnedImageRef(d.cfg.Image); err != nil {
		return RunningCore{}, fmt.Errorf("%w: %v", ErrRuntimeStartFailed, err)
	}
	if err := ValidateRunID(spec.RunID); err != nil {
		return RunningCore{}, err
	}
	cname := uniqueContainerName(d.cfg.ContainerPrefix+"core-", spec.RunID)
	cfgInContainer := "/lab/" + spec.ServerConfigName
	args := append([]string{"run", "-d"}, d.baseContainerFlags(cname, spec.RunID, "none")...)
	args = append(args,
		"-v", spec.CoreBinaryPath+":/usr/local/bin/core:ro",
		"-v", spec.ConfigDirHost+":/lab:ro",
		d.cfg.Image,
		"/usr/local/bin/core", "run", "-c", cfgInContainer,
	)
	out, err := exec.CommandContext(ctx, d.cfg.DockerBin, args...).CombinedOutput()
	if err != nil {
		return RunningCore{}, fmt.Errorf("%w: docker start failed: %v (%s)", ErrRuntimeStartFailed, err, strings.TrimSpace(redactSensitiveText(string(out))))
	}
	cid := strings.TrimSpace(string(out))
	handle := RunningCore{
		Backend:       d.Name(),
		RunID:         spec.RunID,
		ContainerID:   cid,
		ContainerName: cname,
		StartedAt:     time.Now().UTC(),
	}

	// Detect immediate premature exit or startup panic inside container before declaring running.
	select {
	case <-ctx.Done():
		_ = d.Stop(context.Background(), handle)
		return RunningCore{}, ctx.Err()
	case <-time.After(180 * time.Millisecond):
	}
	running, exitCode, detail := d.inspectRunning(ctx, cid)
	if !running {
		logs := d.fetchLogs(cid)
		_ = d.Stop(context.Background(), handle)
		return RunningCore{}, fmt.Errorf("%w: exit_code=%d detail=%q logs=%q", ErrPrematureProcessExit, exitCode, detail, logs)
	}
	return handle, nil
}

func (d *DockerIsolationBackend) inspectRunning(ctx context.Context, cid string) (running bool, exitCode int, detail string) {
	cctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	out, err := exec.CommandContext(cctx, d.cfg.DockerBin, "inspect", "-f", "{{.State.Running}}|{{.State.ExitCode}}|{{.State.Error}}", cid).CombinedOutput()
	if err != nil {
		return false, -1, strings.TrimSpace(string(out))
	}
	parts := strings.Split(strings.TrimSpace(string(out)), "|")
	running = len(parts) >= 1 && parts[0] == "true"
	if len(parts) >= 2 {
		exitCode, _ = strconv.Atoi(parts[1])
	}
	if len(parts) >= 3 {
		detail = parts[2]
	}
	return running, exitCode, detail
}

func (d *DockerIsolationBackend) fetchLogs(cid string) string {
	cctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	out, _ := exec.CommandContext(cctx, d.cfg.DockerBin, "logs", "--tail", "40", cid).CombinedOutput()
	return strings.TrimSpace(redactSensitiveText(string(out)))
}

func (d *DockerIsolationBackend) RunProbe(ctx context.Context, handle RunningCore, spec ContainerSpec) (ProbeResult, error) {
	if strings.TrimSpace(d.cfg.ProbeBinaryPath) == "" {
		return ProbeResult{}, fmt.Errorf("%w: ProbeBinaryPath (clivpn linux ELF) is required for real container tunnel probe", ErrIsolationUnavailable)
	}
	if ok, code, det := d.inspectRunning(ctx, handle.ContainerID); !ok {
		return ProbeResult{}, fmt.Errorf("%w: core container exited before probe (code=%d detail=%s)", ErrPrematureProcessExit, code, det)
	}

	dlBytes := spec.DownloadBytes
	if dlBytes <= 0 {
		dlBytes = 64 << 10
	}
	ulBytes := spec.UploadBytes
	if ulBytes <= 0 {
		ulBytes = 32 << 10
	}
	probes := spec.ProbeCount
	if probes <= 0 {
		probes = 5
	}

	cname := uniqueContainerName(d.cfg.ContainerPrefix+"prb-", spec.RunID)
	netMode := "container:" + handle.ContainerID
	args := append([]string{"run", "--rm"}, d.baseContainerFlags(cname, spec.RunID, netMode)...)
	args = append(args,
		"-v", d.cfg.ProbeBinaryPath+":/usr/local/bin/clivpn:ro",
		"-v", spec.CoreBinaryPath+":/usr/local/bin/core:ro",
		"-v", spec.ConfigDirHost+":/lab:ro",
		d.cfg.Image,
		"/usr/local/bin/clivpn", "lab-probe",
		"--core="+string(capability.NormalizeCore(string(spec.CoreFamily))),
		"--core-bin=/usr/local/bin/core",
		fmt.Sprintf("--server-addr=127.0.0.1:%d", spec.ServerPort),
		fmt.Sprintf("--socks-addr=127.0.0.1:%d", spec.SocksPort),
		"--client-config=/lab/"+spec.ClientConfigName,
		fmt.Sprintf("--download-bytes=%d", dlBytes),
		fmt.Sprintf("--upload-bytes=%d", ulBytes),
		fmt.Sprintf("--probes=%d", probes),
		"--ready-timeout=5s",
	)
	var stdout, stderr bytes.Buffer
	cmd := exec.CommandContext(ctx, d.cfg.DockerBin, args...)
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	runErr := cmd.Run()

	var res ProbeResult
	rawOut := strings.TrimSpace(stdout.String())
	if rawOut != "" {
		_ = json.Unmarshal([]byte(rawOut), &res)
	}
	if ok, code, _ := d.inspectRunning(context.Background(), handle.ContainerID); !ok && runErr == nil && !res.TunnelVerified {
		return res, fmt.Errorf("%w: server container exited prematurely (code=%d)", ErrPrematureProcessExit, code)
	}
	if runErr != nil {
		errTxt := strings.TrimSpace(redactSensitiveText(stderr.String()))
		if res.Error != "" {
			errTxt = res.Error + "; " + errTxt
		}
		if srvLogs := d.fetchLogs(handle.ContainerID); srvLogs != "" {
			errTxt = errTxt + "; server_logs=" + srvLogs
		}
		return res, fmt.Errorf("container lab-probe failed: %v (%s)", runErr, errTxt)
	}
	if !res.Ready || !res.ClientReady || !res.TunnelVerified {
		return res, fmt.Errorf("lab-probe incomplete readiness/tunnel verification: ready=%v client=%v tunnel=%v err=%s",
			res.Ready, res.ClientReady, res.TunnelVerified, res.Error)
	}
	return res, nil
}

func (d *DockerIsolationBackend) CollectStats(ctx context.Context, handle RunningCore) (ResourceSnapshot, error) {
	snap := ResourceSnapshot{
		Backend:     d.Name(),
		ContainerID: handle.ContainerID,
		NetworkMode: "none",
		CapturedAt:  time.Now().UTC(),
	}
	if strings.TrimSpace(handle.ContainerID) == "" {
		return snap, nil
	}
	cctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	out, err := exec.CommandContext(cctx, d.cfg.DockerBin, "stats", "--no-stream", "--format",
		"{{.CPUPerc}}|{{.MemUsage}}|{{.PIDs}}", handle.ContainerID).CombinedOutput()
	if err != nil {
		snap.Note = strings.TrimSpace(redactSensitiveText(string(out)))
		return snap, nil
	}
	parts := strings.Split(strings.TrimSpace(string(out)), "|")
	if len(parts) >= 1 {
		snap.CPUPercent = parts[0]
	}
	if len(parts) >= 2 {
		snap.MemoryUsage = parts[1]
	}
	if len(parts) >= 3 {
		snap.PIDsCurrent, _ = strconv.Atoi(strings.TrimSpace(parts[2]))
	}
	return snap, nil
}

func (d *DockerIsolationBackend) Stop(ctx context.Context, handle RunningCore) error {
	if strings.TrimSpace(handle.ContainerID) == "" {
		return nil
	}
	cctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	out, err := exec.CommandContext(cctx, d.cfg.DockerBin, "rm", "-f", handle.ContainerID).CombinedOutput()
	// Inspect verifies container is genuinely gone.
	_, inspErr := exec.CommandContext(cctx, d.cfg.DockerBin, "inspect", handle.ContainerID).CombinedOutput()
	if inspErr == nil {
		return fmt.Errorf("%w: container %s still exists after rm -f (%s)", ErrCleanupFailed, handle.ContainerID, strings.TrimSpace(string(out)))
	}
	if err != nil && !strings.Contains(string(out), "No such container") {
		return fmt.Errorf("%w: rm -f %s: %v", ErrCleanupFailed, handle.ContainerID, err)
	}
	return nil
}

// VerifyZeroOrphanContainers checks docker ps -a for any remaining containers
// labeled with the given CLIVPN lab run ID or prefix.
func VerifyZeroOrphanContainers(ctx context.Context, dockerBin, runID string) error {
	if strings.TrimSpace(dockerBin) == "" {
		dockerBin = "docker"
	}
	cctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	args := []string{"ps", "-aq", "--filter", "label=clivpn.lab.run"}
	if strings.TrimSpace(runID) != "" {
		args = []string{"ps", "-aq", "--filter", "label=clivpn.lab.run=" + sanitizeLabel(runID)}
	}
	out, err := exec.CommandContext(cctx, dockerBin, args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("docker ps check failed: %v (%s)", err, strings.TrimSpace(string(out)))
	}
	if leftover := strings.TrimSpace(string(out)); leftover != "" {
		return fmt.Errorf("%w: leaked containers still exist: %s", ErrCleanupFailed, leftover)
	}
	return nil
}

// SyntheticTestBackend is strictly for controlled unit/component testing and
// ALWAYS reports IsSynthetic()=true so RealRuntimeValidated stays false.
type SyntheticTestBackend struct {
	mu           sync.Mutex
	RequireReady bool
	ReadyAddr    string
}

func NewSyntheticTestBackend() *SyntheticTestBackend {
	return &SyntheticTestBackend{}
}

func (s *SyntheticTestBackend) Name() string      { return "synthetic_test" }
func (s *SyntheticTestBackend) IsSynthetic() bool { return true }

func (s *SyntheticTestBackend) CheckAvailability(context.Context) (IsolationCapabilities, error) {
	return IsolationCapabilities{
		Backend:          s.Name(),
		Available:        true,
		NetworkIsolation: false,
		Reason:           "synthetic test harness only; never valid for RealRuntimeValidated=true",
	}, nil
}

func (s *SyntheticTestBackend) RunConfigCheck(ctx context.Context, spec ContainerSpec) (string, error) {
	args, err := coreCheckCommand(spec.CoreFamily, spec.ConfigDirHost+"/"+spec.ServerConfigName)
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrConfigCheckFailed, err)
	}
	args[0] = spec.CoreBinaryPath
	outBuf := &limitedLogBuffer{maxBytes: 64 << 10, maxLines: 200}
	cmd := exec.CommandContext(ctx, args[0], args[1:]...)
	cmd.Dir = spec.ConfigDirHost
	cmd.Env = []string{}
	cmd.Stdout = outBuf
	cmd.Stderr = outBuf
	if err := cmd.Run(); err != nil {
		return outBuf.String(), fmt.Errorf("%w: %v (%s)", ErrConfigCheckFailed, err, strings.TrimSpace(outBuf.String()))
	}
	return strings.TrimSpace(outBuf.String()), nil
}

func (s *SyntheticTestBackend) StartCore(ctx context.Context, spec ContainerSpec) (RunningCore, error) {
	sup, err := StartSupervisedProcess(ctx, spec.CoreBinaryPath, []string{"run", "-c", spec.ConfigDirHost + "/" + spec.ServerConfigName}, spec.ConfigDirHost, 128)
	if err != nil {
		return RunningCore{}, fmt.Errorf("%w: %v", ErrRuntimeStartFailed, err)
	}
	s.mu.Lock()
	reqReady := s.RequireReady
	addr := s.ReadyAddr
	s.mu.Unlock()
	if reqReady && strings.TrimSpace(addr) != "" {
		if err := sup.WaitTCPReady(ctx, addr, 2*time.Second); err != nil {
			_ = sup.Stop(200 * time.Millisecond)
			return RunningCore{}, err
		}
	} else {
		// Still ensure process does not exit prematurely before brief stabilization window unless caller allows fast script.
		if err := sup.EnsureAliveFor(80 * time.Millisecond); err != nil {
			_ = sup.Stop(200 * time.Millisecond)
			return RunningCore{}, err
		}
	}
	return RunningCore{
		Backend:     s.Name(),
		RunID:       spec.RunID,
		ContainerID: "syn-" + spec.RunID,
		StartedAt:   time.Now().UTC(),
		supervisor:  sup,
	}, nil
}

func (s *SyntheticTestBackend) RunProbe(ctx context.Context, handle RunningCore, spec ContainerSpec) (ProbeResult, error) {
	if handle.supervisor != nil && !handle.supervisor.Alive() {
		return ProbeResult{}, fmt.Errorf("%w: synthetic process terminated before probe", ErrPrematureProcessExit)
	}
	return ProbeResult{
		Ready:          false,
		ClientReady:    false,
		TunnelVerified: false,
		Error:          "synthetic_test_backend does not execute real container tunnel probes",
	}, nil
}

func (s *SyntheticTestBackend) CollectStats(_ context.Context, handle RunningCore) (ResourceSnapshot, error) {
	return ResourceSnapshot{Backend: s.Name(), ContainerID: handle.ContainerID, CapturedAt: time.Now().UTC(), Note: "synthetic test backend"}, nil
}

func (s *SyntheticTestBackend) Stop(_ context.Context, handle RunningCore) error {
	if handle.supervisor != nil {
		return handle.supervisor.Stop(500 * time.Millisecond)
	}
	return nil
}

// ProcessSupervisor supervises a child core process with premature-exit detection,
// TCP readiness probing, redacted log buffering, and guaranteed cleanup.
type ProcessSupervisor struct {
	cmd    *exec.Cmd
	cancel context.CancelFunc
	doneCh chan error
	logs   *limitedLogBuffer

	mu      sync.Mutex
	exited  bool
	exitErr error
}

// StartSupervisedProcess starts binaryPath with an empty environment and captures
// bounded redacted stdout+stderr asynchronously.
func StartSupervisedProcess(parent context.Context, binaryPath string, args []string, workDir string, maxLogLines int) (*ProcessSupervisor, error) {
	ctx, cancel := context.WithCancel(parent)
	cmd := exec.CommandContext(ctx, binaryPath, args...)
	cmd.Dir = workDir
	cmd.Env = []string{}
	cmd.WaitDelay = 200 * time.Millisecond
	if maxLogLines <= 0 {
		maxLogLines = 300
	}
	logs := &limitedLogBuffer{maxBytes: 64 << 10, maxLines: maxLogLines}
	cmd.Stdout = logs
	cmd.Stderr = logs

	if err := cmd.Start(); err != nil {
		cancel()
		return nil, err
	}
	ps := &ProcessSupervisor{
		cmd:    cmd,
		cancel: cancel,
		doneCh: make(chan error, 1),
		logs:   logs,
	}
	go func() {
		err := cmd.Wait()
		ps.mu.Lock()
		ps.exited = true
		ps.exitErr = err
		ps.mu.Unlock()
		ps.doneCh <- err
		close(ps.doneCh)
	}()
	return ps, nil
}

func (p *ProcessSupervisor) Alive() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return !p.exited
}

func (p *ProcessSupervisor) Logs() string {
	return strings.TrimSpace(redactSensitiveText(p.logs.String()))
}

// EnsureAliveFor fails with ErrPrematureProcessExit if the child exits during d
// (for example exiting 0 immediately after startup without serving traffic).
func (p *ProcessSupervisor) EnsureAliveFor(d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case err, ok := <-p.doneCh:
		if !ok {
			p.mu.Lock()
			err = p.exitErr
			p.mu.Unlock()
		}
		return fmt.Errorf("%w: err=%v logs=%q", ErrPrematureProcessExit, err, p.Logs())
	case <-t.C:
		return nil
	}
}

// WaitTCPReady polls tcp dial to addr until connected or timeout, aborting
// immediately with ErrPrematureProcessExit if the supervised process terminates.
func (p *ProcessSupervisor) WaitTCPReady(ctx context.Context, addr string, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for {
		if !p.Alive() {
			return fmt.Errorf("%w: exited before %s became ready; logs=%q", ErrPrematureProcessExit, addr, p.Logs())
		}
		c, err := net.DialTimeout("tcp", addr, 150*time.Millisecond)
		if err == nil {
			_ = c.Close()
			if !p.Alive() {
				return fmt.Errorf("%w: exited immediately on dial; logs=%q", ErrPrematureProcessExit, p.Logs())
			}
			return nil
		}
		if time.Now().After(deadline) || ctx.Err() != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return fmt.Errorf("%w: listener %s not ready within %s; logs=%q", ErrRuntimeStartFailed, addr, timeout, p.Logs())
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-p.doneCh:
			return fmt.Errorf("%w: process exited while polling %s; logs=%q", ErrPrematureProcessExit, addr, p.Logs())
		case <-time.After(25 * time.Millisecond):
		}
	}
}

// Stop terminates the supervised process and waits for clean exit.
func (p *ProcessSupervisor) Stop(grace time.Duration) error {
	p.cancel()
	if grace <= 0 {
		grace = 300 * time.Millisecond
	}
	t := time.NewTimer(grace)
	defer t.Stop()
	select {
	case <-p.doneCh:
		return nil
	case <-t.C:
		if p.cmd.Process != nil {
			_ = p.cmd.Process.Kill()
		}
		<-p.doneCh
		return nil
	}
}

func uniqueContainerName(prefix, runID string) string {
	var b [3]byte
	_, _ = rand.Read(b[:])
	clean := sanitizeLabel(runID)
	if len(clean) > 20 {
		clean = clean[:20]
	}
	return prefix + clean + "-" + hex.EncodeToString(b[:])
}

func sanitizeLabel(s string) string {
	var b strings.Builder
	for _, r := range strings.TrimSpace(s) {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' || r == '.' {
			b.WriteRune(r)
		} else {
			b.WriteByte('-')
		}
	}
	if b.Len() == 0 {
		return "lab"
	}
	return b.String()
}

func redactSensitiveText(s string) string {
	lines := strings.Split(s, "\n")
	for i, line := range lines {
		lo := strings.ToLower(line)
		if strings.Contains(lo, "bearer ") || strings.Contains(lo, "password") || strings.Contains(lo, "private") {
			lines[i] = "[redacted-line]"
		}
	}
	return strings.Join(lines, "\n")
}

// Unused error guard helper
var _ = errors.Is
