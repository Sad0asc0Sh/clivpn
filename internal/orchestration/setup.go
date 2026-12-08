package orchestration

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"

	bundle "clivpn/deploy/n8n"
	"clivpn/internal/config"
	"clivpn/internal/storage"
)

// Setup step outcomes.
const (
	StepOK      = "ok"
	StepWarn    = "warn"
	StepFail    = "fail"
	StepSkipped = "skipped"
)

// Finding severities. A required finding blocks every change; a recommended one is reported
// for the operator and never blocks.
const (
	FindingRequired    = "required"
	FindingRecommended = "recommended"
)

// Workflow states as observed on the instance.
const (
	WorkflowStateMissing = "missing"
	WorkflowStateCurrent = "current"
	WorkflowStateUpdate  = "update-available"
	WorkflowStateDrift   = "drift"
	WorkflowStateForeign = "foreign-conflict"
)

// MinSigningSecretBytes is the smallest accepted shared HMAC secret.
const MinSigningSecretBytes = 32

// registrationWait bounds how long a published webhook may take to answer.
const registrationWait = 45 * time.Second

// ProgressFunc receives live, redacted progress updates during long-running setup operations.
type ProgressFunc func(stage, detail string)

func emitProgress(fn ProgressFunc, stage, format string, args ...any) {
	if fn == nil {
		return
	}
	fn(stage, RedactString(fmt.Sprintf(format, args...)))
}

// SetupOptions controls what RunSetup may change. Without Install the run is strictly read-only.
type SetupOptions struct {
	// Install converges the bundled workflows onto the instance (docker management only).
	Install bool
	// OverwriteDrift replaces a workflow changed outside CLIVPN since its last install.
	OverwriteDrift bool
	Actor          string
	Now            func() time.Time
	HTTPClient     *http.Client
	// RegistrationWait bounds how long a published webhook may take to answer
	// (default 45s).
	RegistrationWait time.Duration
	// ReadyWait bounds how long n8n may take to finish starting (default 120s).
	ReadyWait time.Duration
	// Progress receives live step/retry status messages while setup executes.
	Progress ProgressFunc
	// SkipCallbackProbe skips the live container-to-daemon callback reachability network probe
	// during RunSetup when the daemon has not yet started or reloaded (static checks still run).
	SkipCallbackProbe bool
	// WorkflowRetries sets total attempts per workflow on retryable errors when Install=true (default 3).
	WorkflowRetries int
	// WorkflowRetryDelay sets the base backoff between workflow retry attempts (default 3s).
	WorkflowRetryDelay time.Duration
	// WorkflowTimeout sets an independent timeout per workflow installation attempt (default 2m).
	WorkflowTimeout time.Duration
}

// SetupStep is one guided setup stage.
type SetupStep struct {
	ID     string `json:"id"`
	Title  string `json:"title"`
	Status string `json:"status"`
	Detail string `json:"detail,omitempty"`
}

// SetupFinding is one security-review observation about the instance.
type SetupFinding struct {
	Severity string `json:"severity"`
	Code     string `json:"code"`
	Message  string `json:"message"`
}

// WorkflowSetupResult reports one bundled workflow against the instance.
type WorkflowSetupResult struct {
	File            string `json:"file"`
	Name            string `json:"name"`
	WorkflowVersion string `json:"workflow_version,omitempty"`
	TemplateID      string `json:"template_id"`
	RemoteID        string `json:"remote_id,omitempty"`
	State           string `json:"state"`
	Action          string `json:"action,omitempty"`
	Published       bool   `json:"published"`
	Registered      bool   `json:"registered"`
	// NeedsAttention marks a workflow the operator has to act on.
	NeedsAttention bool   `json:"needs_attention"`
	Attempts       int    `json:"attempts,omitempty"`
	Detail         string `json:"detail,omitempty"`
}

// SetupReport is the outcome of one guided setup run.
type SetupReport struct {
	Mode                string                `json:"mode"`
	Container           string                `json:"container,omitempty"`
	BaseURL             string                `json:"base_url,omitempty"`
	Version             string                `json:"version,omitempty"`
	MinSupportedVersion string                `json:"min_supported_version"`
	InstallRequested    bool                  `json:"install_requested"`
	Changed             bool                  `json:"changed"`
	OK                  bool                  `json:"ok"`
	Steps               []SetupStep           `json:"steps"`
	Findings            []SetupFinding        `json:"findings"`
	Workflows           []WorkflowSetupResult `json:"workflows"`
	CheckedAt           time.Time             `json:"checked_at"`
}

// Warnings returns the recommended findings and workflow notes as operator text.
func (r SetupReport) Warnings() []string {
	var out []string
	for _, f := range r.Findings {
		if f.Severity == FindingRecommended {
			out = append(out, f.Message)
		}
	}
	for _, w := range r.Workflows {
		if w.Detail != "" {
			out = append(out, fmt.Sprintf("%s: %s", w.Name, w.Detail))
		}
	}
	return out
}

// MinSupportedVersion returns the reviewed baseline an instance must meet.
func MinSupportedVersion(cfg config.N8NConfig) string {
	if v := strings.TrimSpace(cfg.MinSupportedVersion); v != "" {
		return v
	}
	return config.DefaultN8NMinSupportedVersion
}

// RunSetup performs the guided zero-touch review of one n8n instance and, when opts.Install is
// set and management is docker, converges the bundled workflows onto it. It never touches a
// workflow CLIVPN cannot prove it installed, never reveals secrets, and records every change in
// the unified audit history. Without opts.Install the run only reads.
func RunSetup(ctx context.Context, cfg config.N8NConfig, store *storage.Store, mgr WorkflowManager, opts SetupOptions) SetupReport {
	now := opts.Now
	if now == nil {
		now = func() time.Time { return time.Now().UTC() }
	}
	hc := opts.HTTPClient
	if hc == nil {
		hc = &http.Client{Timeout: 15 * time.Second}
	}
	rep := SetupReport{
		Mode:                NormalizeManagement(cfg.Management),
		Container:           strings.TrimSpace(cfg.ContainerName),
		BaseURL:             strings.TrimSpace(cfg.BaseURL),
		MinSupportedVersion: MinSupportedVersion(cfg),
		InstallRequested:    opts.Install,
		CheckedAt:           now().UTC(),
	}
	if mgr != nil {
		rep.Mode = mgr.Mode()
	}

	emitProgress(opts.Progress, "templates", "validating bundled workflow templates...")
	templates, err := LoadWorkflowTemplates(cfg.TemplateDir)
	if err != nil {
		rep.add(SetupStep{ID: "templates", Title: "Bundled workflows", Status: StepFail, Detail: err.Error()})
		return rep
	}
	rep.add(SetupStep{ID: "templates", Title: "Bundled workflows", Status: StepOK,
		Detail: fmt.Sprintf("%d bundled workflows valid for n8n %s", len(templates), bundle.Version)})
	if rep.Mode == "none" {
		rep.add(SetupStep{ID: "management", Title: "Zero-touch management", Status: StepSkipped,
			Detail: "n8n.management is none: nothing is installed or verified. Use management: docker with container_name for a dedicated instance, or management: api for read-only verification of an external one."})
		rep.OK = true
		return rep
	}

	if err := ValidateEndpointURL(rep.BaseURL, cfg.AllowInsecureLoopback); err != nil {
		rep.add(SetupStep{ID: "connection", Title: "Connection", Status: StepFail, Detail: err.Error()})
		return rep
	}
	emitProgress(opts.Progress, "connection", "checking n8n readiness at %s...", rep.BaseURL)
	if ok, detail := waitReady(ctx, hc, rep.BaseURL, opts.ReadyWait, opts.Progress); ok {
		rep.add(SetupStep{ID: "connection", Title: "Connection", Status: StepOK, Detail: detail})
	} else {
		rep.add(SetupStep{ID: "connection", Title: "Connection", Status: StepFail, Detail: detail})
		return rep
	}

	verCtx, verCancel := context.WithTimeout(ctx, 30*time.Second)
	ver, detail := readVersion(verCtx, cfg, mgr)
	verCancel()
	if detail != "" {
		rep.add(SetupStep{ID: "version", Title: "Supported version", Status: StepFail, Detail: detail})
		return rep
	}
	rep.Version = ver
	step := SetupStep{ID: "version", Title: "Supported version", Status: StepOK,
		Detail: fmt.Sprintf("n8n %s meets the reviewed baseline %s", ver, rep.MinSupportedVersion)}
	if note := unvalidatedRelease(ver); note != "" {
		step.Status, step.Detail = StepWarn, step.Detail+" "+note
	}
	rep.add(step)

	emitProgress(opts.Progress, "security", "reviewing n8n container and callback security...")
	secCtx, secCancel := context.WithTimeout(ctx, 30*time.Second)
	blocked := reviewSecurity(secCtx, cfg, mgr, hc, opts, &rep)
	secCancel()
	if blocked {
		rep.add(SetupStep{ID: "security", Title: "Security requirements", Status: StepFail,
			Detail: "a required security finding is open; fix it before any workflow change"})
		rep.add(SetupStep{ID: "workflows", Title: "Workflows", Status: StepSkipped,
			Detail: "skipped because a required security finding is open"})
		return rep
	}
	security := SetupStep{ID: "security", Title: "Security requirements", Status: StepOK, Detail: "all checks passed"}
	if hasSeverity(rep.Findings, FindingRecommended) {
		security.Status, security.Detail = StepWarn, "all required checks passed; recommended hardening remains"
	}
	rep.add(security)

	reconcileWorkflows(ctx, cfg, store, mgr, templates, opts, hc, now, &rep)
	return rep
}

func (r *SetupReport) add(s SetupStep) { r.Steps = append(r.Steps, s) }

func hasSeverity(findings []SetupFinding, severity string) bool {
	for _, f := range findings {
		if f.Severity == severity {
			return true
		}
	}
	return false
}

func probeHealth(ctx context.Context, hc *http.Client, base string) (bool, string) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(base, "/")+"/healthz", nil)
	if err != nil {
		return false, err.Error()
	}
	resp, err := hc.Do(req)
	if err != nil {
		return false, fmt.Sprintf("n8n is not reachable at %s (%s). Is the instance running, and does n8n.base_url point at it?", base, shortError(err))
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), `"ok"`) {
		return false, fmt.Sprintf("n8n answered %d at %s/healthz", resp.StatusCode, base)
	}
	return true, fmt.Sprintf("n8n is reachable at %s", base)
}

func shortError(err error) string {
	s := err.Error()
	if len(s) > 160 {
		s = s[:160]
	}
	return s
}

// readVersion applies the version policy: docker management reads the version from the
// container; api management trusts the operator declaration because the Public API does not
// expose the instance version.
func readVersion(ctx context.Context, cfg config.N8NConfig, mgr WorkflowManager) (string, string) {
	ver := strings.TrimSpace(cfg.ServerVersion)
	if mgr.Mode() != "api" {
		v, err := mgr.Version(ctx)
		if err != nil {
			return "", err.Error()
		}
		ver = v
	} else if ver == "" {
		return "", "n8n.server_version must declare the external instance version; the public api does not expose it"
	}
	parsed, err := config.ParseVersion(ver)
	if err != nil {
		return "", err.Error()
	}
	minimum, err := config.ParseVersion(MinSupportedVersion(cfg))
	if err != nil {
		return "", err.Error()
	}
	if !parsed.AtLeast(minimum) {
		return "", fmt.Sprintf("n8n %s is older than the security-reviewed baseline %s; upgrade the instance before use", parsed, minimum)
	}
	return parsed.String(), ""
}

// unvalidatedRelease notes when an instance runs a release line this build was not validated
// against, without blocking it.
func unvalidatedRelease(ver string) string {
	v, err := config.ParseVersion(ver)
	if err != nil {
		return ""
	}
	reviewed, err := config.ParseVersion(bundle.Version)
	if err != nil {
		return ""
	}
	if v.Major != reviewed.Major || v.Minor != reviewed.Minor {
		return fmt.Sprintf("(this build was validated against n8n %s, not %s)", reviewed, v)
	}
	return ""
}

// reviewSecurity appends the security findings and reports whether a required one blocks all
// changes. Secret values are compared but never reported.
func reviewSecurity(ctx context.Context, cfg config.N8NConfig, mgr WorkflowManager, hc *http.Client, opts SetupOptions, rep *SetupReport) bool {
	if dm, ok := mgr.(*DockerCLIManager); ok {
		ins, err := dm.Inspect(ctx)
		if err != nil {
			rep.Findings = append(rep.Findings, SetupFinding{Severity: FindingRequired, Code: "container-unavailable", Message: err.Error()})
			return true
		}
		rep.Findings = append(rep.Findings, ReviewContainer(ins)...)
		rep.Findings = append(rep.Findings, reviewSharedAuth(cfg, ins)...)
		rep.Findings = append(rep.Findings, reviewCallback(ctx, cfg, dm, ins, opts.SkipCallbackProbe, opts.Progress)...)
	} else {
		rep.Findings = append(rep.Findings, SetupFinding{Severity: FindingRecommended, Code: "review-read-only",
			Message: "api management is read-only: the hardening of the external instance cannot be reviewed from here"})
	}
	if ProbeSettings(ctx, hc, rep.BaseURL) == SettingsPendingOwner {
		rep.Findings = append(rep.Findings, SetupFinding{Severity: FindingRecommended, Code: "owner-account-missing",
			Message: "the n8n owner account has not been created yet, so the editor is open to whoever reaches it first. Initialize it over loopback via 'clivpn n8n setup --setup-owner' (or an SSH tunnel on 127.0.0.1:5678) and keep the editor private"})
	}
	return hasSeverity(rep.Findings, FindingRequired)
}

// ExpectedCallbackURL derives the callback URL workflows should post to from cfg, if declared.
func ExpectedCallbackURL(cfg config.N8NConfig) string {
	ext := strings.TrimSpace(cfg.CallbackExternalURL)
	if ext == "" {
		return ""
	}
	return strings.TrimRight(ext, "/") + "/api/v1/n8n/callback"
}

// reviewSharedAuth verifies that the CLIVPN signing secret is strong and shared with the
// container. Only lengths and equality are used; no value leaves this function.
func reviewSharedAuth(cfg config.N8NConfig, ins *ContainerInspect) []SetupFinding {
	secret := ResolveSigningSecret(cfg)
	remote := strings.TrimSpace(ins.Env["CLIVPN_N8N_SIGNING_SECRET"])
	switch {
	case len(secret) < MinSigningSecretBytes:
		return []SetupFinding{{Severity: FindingRequired, Code: "signing-secret-missing",
			Message: fmt.Sprintf("CLIVPN has no usable n8n signing secret (need at least %d bytes): set n8n.signing_secret, signing_secret_env or signing_secret_file", MinSigningSecretBytes)}}
	case remote == "":
		return []SetupFinding{{Severity: FindingRequired, Code: "signing-secret-not-shared",
			Message: "the n8n container does not receive CLIVPN_N8N_SIGNING_SECRET; add it to the container environment (deploy/n8n/.env with the bundled compose file)"}}
	case subtle.ConstantTimeCompare([]byte(secret), []byte(remote)) != 1:
		return []SetupFinding{{Severity: FindingRequired, Code: "signing-secret-mismatch",
			Message: "the container's CLIVPN_N8N_SIGNING_SECRET differs from the CLIVPN signing secret; signed dispatch and callbacks would be rejected"}}
	}
	return nil
}

// reviewCallback checks that workflows know the daemon callback listener and that the listener
// is reachable from inside the container unless skipNetworkProbe is true.
func reviewCallback(ctx context.Context, cfg config.N8NConfig, dm *DockerCLIManager, ins *ContainerInspect, skipNetworkProbe bool, progress ProgressFunc) []SetupFinding {
	out, probe := staticCallbackFindings(cfg, ins)
	if probe == "" {
		return out
	}
	if skipNetworkProbe {
		emitProgress(progress, "security", "callback reachability probe deferred until clivpn service starts/reloads")
		return out
	}
	if f := probeCallbackOnce(ctx, dm, probe); f != nil {
		out = append(out, *f)
	}
	return out
}

func staticCallbackFindings(cfg config.N8NConfig, ins *ContainerInspect) ([]SetupFinding, string) {
	cb := strings.TrimSpace(ins.Env["CLIVPN_CALLBACK_URL"])
	if cb == "" {
		return []SetupFinding{{Severity: FindingRecommended, Code: "callback-url-missing",
			Message: "the n8n container does not receive CLIVPN_CALLBACK_URL; workflows would accept dispatches but never post signed callbacks"}}, ""
	}
	u, err := url.Parse(cb)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return []SetupFinding{{Severity: FindingRecommended, Code: "callback-url-invalid",
			Message: "CLIVPN_CALLBACK_URL in the container is not a valid URL"}}, ""
	}
	var out []SetupFinding
	if expected := ExpectedCallbackURL(cfg); expected != "" && strings.TrimRight(cb, "/") != strings.TrimRight(expected, "/") {
		out = append(out, SetupFinding{Severity: FindingRecommended, Code: "callback-url-differs",
			Message: fmt.Sprintf("the container callback URL differs from n8n.callback_external_url (expected %s)", expected)})
	}
	if ins.NetworkMode != "host" && isLoopbackHost(u.Hostname()) {
		out = append(out, SetupFinding{Severity: FindingRecommended, Code: "callback-loopback-unreachable",
			Message: "the n8n container cannot reach a loopback callback URL over the docker bridge; use host networking, or the docker host address with n8n.callback_listen bound to it"})
	}
	return out, u.Scheme + "://" + u.Host + "/healthz"
}

func probeCallbackOnce(ctx context.Context, dm *DockerCLIManager, probe string) *SetupFinding {
	status, networkErr, err := dm.ReachURL(ctx, probe)
	switch {
	case err != nil:
		return &SetupFinding{Severity: FindingRecommended, Code: "callback-probe-failed", Message: err.Error()}
	case networkErr != "":
		return &SetupFinding{Severity: FindingRecommended, Code: "callback-unreachable",
			Message: fmt.Sprintf("the CLIVPN callback listener is not reachable from the n8n container (%s at %s); start the daemon, or bind n8n.callback_listen to an address the container can reach", networkErr, probe)}
	case status != http.StatusOK:
		return &SetupFinding{Severity: FindingRecommended, Code: "callback-listener-missing",
			Message: fmt.Sprintf("something answers %s but it is not the CLIVPN callback listener (expected 200)", probe)}
	default:
		return nil
	}
}

// VerifyCallbackReachability checks from inside the n8n container that the CLIVPN callback
// listener is serving /healthz (polling up to wait after daemon start or restart).
func VerifyCallbackReachability(ctx context.Context, cfg config.N8NConfig, dm *DockerCLIManager, wait time.Duration, progress ProgressFunc) (bool, []SetupFinding) {
	if dm == nil {
		return false, []SetupFinding{{Severity: FindingRecommended, Code: "container-unavailable",
			Message: "docker container manager unavailable for callback reachability check"}}
	}
	if wait <= 0 {
		wait = 15 * time.Second
	}
	insCtx, insCancel := context.WithTimeout(ctx, 15*time.Second)
	ins, err := dm.Inspect(insCtx)
	insCancel()
	if err != nil {
		return false, []SetupFinding{{Severity: FindingRecommended, Code: "container-unavailable", Message: err.Error()}}
	}
	staticFindings, probe := staticCallbackFindings(cfg, ins)
	if probe == "" {
		return false, staticFindings
	}
	emitProgress(progress, "callback", "verifying n8n -> clivpn callback listener at %s...", probe)
	deadline := time.Now().Add(wait)
	var lastFinding *SetupFinding
	for {
		pCtx, pCancel := context.WithTimeout(ctx, 8*time.Second)
		f := probeCallbackOnce(pCtx, dm, probe)
		pCancel()
		if f == nil {
			emitProgress(progress, "callback", "callback listener verified reachable from n8n (%s returned HTTP 200)", probe)
			return len(staticFindings) == 0, staticFindings
		}
		lastFinding = f
		if !time.Now().Before(deadline) {
			break
		}
		select {
		case <-ctx.Done():
			out := append([]SetupFinding(nil), staticFindings...)
			out = append(out, *lastFinding)
			return false, out
		case <-time.After(1 * time.Second):
		}
	}
	out := append([]SetupFinding(nil), staticFindings...)
	if lastFinding != nil {
		out = append(out, *lastFinding)
	}
	return false, out
}

// SettingsState is what the public settings endpoint reveals about an instance.
type SettingsState int

const (
	// SettingsUnreachable means the endpoint could not be queried.
	SettingsUnreachable SettingsState = iota
	// SettingsStarting means n8n answered but is still initialising (verified on 3.4.4:
	// /healthz already returns 200 while /rest/settings still says "n8n is starting up").
	SettingsStarting
	// SettingsPendingOwner means no owner account exists yet and the editor is open.
	SettingsPendingOwner
	// SettingsProtected means an owner exists and the endpoint demands a session.
	SettingsProtected
	// SettingsOther covers any other definitive answer.
	SettingsOther
)

// ProbeSettings reads the public settings endpoint once.
func ProbeSettings(ctx context.Context, hc *http.Client, base string) SettingsState {
	if hc == nil {
		hc = &http.Client{Timeout: 10 * time.Second}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(base, "/")+"/rest/settings", nil)
	if err != nil {
		return SettingsUnreachable
	}
	resp, err := hc.Do(req)
	if err != nil {
		return SettingsUnreachable
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	switch resp.StatusCode {
	case http.StatusOK:
		if strings.Contains(strings.ToLower(string(body)), "starting up") {
			return SettingsStarting
		}
		var doc struct {
			Data *struct {
				UserManagement struct {
					ShowSetupOnFirstLoad bool `json:"showSetupOnFirstLoad"`
				} `json:"userManagement"`
			} `json:"data"`
		}
		if err := json.Unmarshal(body, &doc); err == nil && doc.Data != nil {
			if doc.Data.UserManagement.ShowSetupOnFirstLoad {
				return SettingsPendingOwner
			}
			// Owner already exists (`showSetupOnFirstLoad: false`); instance is ready.
			return SettingsProtected
		}
		return SettingsOther
	case http.StatusUnauthorized, http.StatusForbidden:
		return SettingsProtected
	default:
		return SettingsOther
	}
}

// settingsGrace bounds how long an inconclusive settings answer is treated as transient.
const settingsGrace = 10 * time.Second

// WaitReady waits until n8n has finished starting. /healthz alone is not enough: n8n keeps
// initialising its database after it answers, and CLI commands run in that window fail.
func WaitReady(ctx context.Context, hc *http.Client, base string, budget time.Duration) (bool, string) {
	return waitReady(ctx, hc, base, budget, nil)
}

func waitReady(ctx context.Context, hc *http.Client, base string, budget time.Duration, progress ProgressFunc) (bool, string) {
	if budget <= 0 {
		budget = 120 * time.Second
	}
	started := time.Now()
	deadline := started.Add(budget)
	detail := fmt.Sprintf("n8n did not become ready at %s", base)
	var answered time.Time
	lastPhase := ""
	lastNotice := started.Add(-10 * time.Second)
	notify := func(phase, msg string) {
		now := time.Now()
		if phase != lastPhase || now.Sub(lastNotice) >= 10*time.Second {
			lastPhase = phase
			lastNotice = now
			emitProgress(progress, "ready", "%s (%s/%s)", msg, now.Sub(started).Round(time.Second), budget.Round(time.Second))
		}
	}
	for {
		if ok, d := probeHealth(ctx, hc, base); !ok {
			detail = d
			answered = time.Time{}
			notify("health", fmt.Sprintf("waiting for n8n HTTP health at %s", base))
		} else {
			if answered.IsZero() {
				answered = time.Now()
			}
			switch ProbeSettings(ctx, hc, base) {
			case SettingsPendingOwner, SettingsProtected:
				emitProgress(progress, "ready", "n8n is ready at %s (%s)", base, time.Since(started).Round(time.Second))
				return true, fmt.Sprintf("n8n is ready at %s", base)
			case SettingsStarting, SettingsUnreachable:
				detail = fmt.Sprintf("n8n is still starting up at %s", base)
				notify("starting", detail)
			default:
				// n8n 3.4.4 answers 404 for about a second between its "starting up" banner and
				// the real settings. A layout change in a future release would also land here,
				// so the instance is accepted once the answer clearly is not transient.
				if time.Since(answered) > settingsGrace {
					emitProgress(progress, "ready", "n8n is ready at %s (%s)", base, time.Since(started).Round(time.Second))
					return true, fmt.Sprintf("n8n is ready at %s (its owner-account state could not be read)", base)
				}
				detail = fmt.Sprintf("n8n is still starting up at %s", base)
				notify("settling", detail)
			}
		}
		if !time.Now().Before(deadline) {
			return false, detail
		}
		select {
		case <-ctx.Done():
			return false, "cancelled while waiting for n8n to start"
		case <-time.After(2 * time.Second):
		}
	}
}

// secretEnvNameRe matches environment variable names that look like they carry a secret. Values
// are never inspected; only names are reported.
var secretEnvNameRe = regexp.MustCompile(`(?i)(SECRET|PASSWORD|PASSWD|TOKEN|API_?KEY|PRIVATE|CREDENTIAL)`)

// ReviewContainer audits the declared configuration of the dedicated n8n container against the
// threat model of this integration: workflow code can read the process environment, so nothing
// secret other than the shared signing secret may be in it, and the admin interface must stay
// private.
func ReviewContainer(ins *ContainerInspect) []SetupFinding {
	var out []SetupFinding
	add := func(severity, code, msg string) {
		out = append(out, SetupFinding{Severity: severity, Code: code, Message: msg})
	}
	if !ins.Running {
		add(FindingRequired, "container-not-running", fmt.Sprintf("the n8n container is not running (%s)", ins.Status))
	}
	if ins.Env["N8N_BLOCK_ENV_ACCESS_IN_NODE"] != "false" {
		add(FindingRequired, "env-access", `N8N_BLOCK_ENV_ACCESS_IN_NODE must be exactly "false": n8n 3.x otherwise denies all environment access to workflow code and the bundled workflows cannot read the signing secret`)
	}
	if _, plain := ins.Env["N8N_ENCRYPTION_KEY"]; plain {
		add(FindingRequired, "encryption-key-in-env", "N8N_ENCRYPTION_KEY is present in the container environment, where every workflow can read it; supply it by file with N8N_ENCRYPTION_KEY_FILE")
	}
	var exposed []string
	for _, k := range ins.EnvOrder {
		if k == "N8N_ENCRYPTION_KEY" || strings.HasSuffix(k, "_FILE") || k == "CLIVPN_N8N_SIGNING_SECRET" {
			continue
		}
		if secretEnvNameRe.MatchString(k) {
			exposed = append(exposed, k)
		}
	}
	if len(exposed) > 0 {
		sort.Strings(exposed)
		add(FindingRequired, "secrets-in-env", fmt.Sprintf("secret-bearing variables are readable by workflow code: %s (supply them by file or remove them)", strings.Join(exposed, ", ")))
	}
	if !strings.Contains(ins.Image, "@sha256:") {
		add(FindingRecommended, "image-not-pinned", fmt.Sprintf("image %q is not pinned by digest; pin it to the reviewed release %s", ins.Image, bundle.Image))
	}
	switch {
	case ins.Env["N8N_COMMUNITY_PACKAGES_ENABLED"] == "true" && ins.Env["N8N_COMMUNITY_PACKAGES_PREVENT_LOADING"] != "true":
		add(FindingRecommended, "community-packages", "community packages are enabled, so anyone with editor access can install and run arbitrary packages; set N8N_COMMUNITY_PACKAGES_ENABLED=false")
	case ins.Env["N8N_COMMUNITY_PACKAGES_ENABLED"] != "false":
		add(FindingRecommended, "community-packages-unset", "N8N_COMMUNITY_PACKAGES_ENABLED is not disabled; set it to false on a dedicated instance")
	}
	if ins.Env["N8N_PUBLIC_API_DISABLED"] != "true" {
		add(FindingRecommended, "public-api", "the n8n Public API is enabled; disable it (N8N_PUBLIC_API_DISABLED=true) on a dedicated instance managed through its own CLI")
	}
	if listensEverywhere(ins) {
		add(FindingRecommended, "admin-interface-exposed", "the n8n editor and webhooks listen beyond loopback; keep the admin interface private (loopback binding, or TLS behind an authenticating reverse proxy)")
	}
	if ins.Env["N8N_SECURE_COOKIE"] == "true" && !strings.HasPrefix(strings.ToLower(ins.Env["N8N_PROTOCOL"]), "https") {
		add(FindingRecommended, "secure-cookie-over-http", "N8N_SECURE_COOKIE=true over plain HTTP prevents editor login; set it to false for a loopback-only deployment or serve the editor over TLS")
	}
	return out
}

// listensEverywhere reports whether the container serves n8n beyond loopback.
func listensEverywhere(ins *ContainerInspect) bool {
	if ins.NetworkMode == "host" {
		addr := strings.ToLower(strings.TrimSpace(ins.Env["N8N_LISTEN_ADDRESS"]))
		return addr == "" || addr == "0.0.0.0" || addr == "::"
	}
	for _, p := range ins.Published {
		ip := strings.ToLower(strings.TrimSpace(p.HostIP))
		if ip == "" || ip == "0.0.0.0" || ip == "::" {
			return true
		}
	}
	return false
}

type exportedWorkflow struct {
	active bool
	name   string
}

func parseExport(raw []byte) (exportedWorkflow, error) {
	var doc struct {
		Name   string `json:"name"`
		Active bool   `json:"active"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return exportedWorkflow{}, err
	}
	if strings.TrimSpace(doc.Name) == "" {
		return exportedWorkflow{}, fmt.Errorf("n8n export does not declare a workflow name")
	}
	return exportedWorkflow{active: doc.Active, name: strings.TrimSpace(doc.Name)}, nil
}

// WebhookRegistered distinguishes an unregistered production webhook (HTTP 404) from a
// registered one. The probe is intentionally unsigned so the workflow rejects it before any
// side effect; a registered workflow answers with an error instead of 404.
func WebhookRegistered(ctx context.Context, hc *http.Client, baseURL, path string) (bool, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(baseURL, "/")+path, strings.NewReader("{}"))
	if err != nil {
		return false, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := hc.Do(req)
	if err != nil {
		return false, err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	return resp.StatusCode != http.StatusNotFound, nil
}

type reconciler struct {
	ctx        context.Context
	cfg        config.N8NConfig
	store      *storage.Store
	mgr        WorkflowManager
	hc         *http.Client
	now        func() time.Time
	actor      string
	canChange  bool
	overwrite  bool
	byID       map[string]RemoteWorkflow
	byName     map[string][]RemoteWorkflow
	registry   map[string]storage.N8NInstalledWorkflow
	changed    bool
	wait       time.Duration
	progress   ProgressFunc
	retries    int
	retryDelay time.Duration
	wfTimeout  time.Duration
}

// reconcileWorkflows brings every bundled workflow to its reviewed definition without ever
// touching a workflow CLIVPN cannot prove it installed.
func reconcileWorkflows(ctx context.Context, cfg config.N8NConfig, store *storage.Store, mgr WorkflowManager,
	templates []WorkflowTemplate, opts SetupOptions, hc *http.Client, now func() time.Time, rep *SetupReport) {
	listCtx, listCancel := context.WithTimeout(ctx, 30*time.Second)
	remote, err := mgr.List(listCtx)
	listCancel()
	if err != nil {
		rep.add(SetupStep{ID: "workflows", Title: "Workflows", Status: StepFail, Detail: err.Error()})
		return
	}
	canChange := opts.Install && mgr.Mode() == "docker"
	retries := opts.WorkflowRetries
	if retries <= 0 {
		if canChange {
			retries = 3
		} else {
			retries = 1
		}
	}
	if !canChange {
		retries = 1
	}
	retryDelay := opts.WorkflowRetryDelay
	if retryDelay <= 0 {
		retryDelay = 3 * time.Second
	}
	wfTimeout := opts.WorkflowTimeout
	if wfTimeout <= 0 {
		wfTimeout = 2 * time.Minute
	}
	r := &reconciler{
		ctx: ctx, cfg: cfg, store: store, mgr: mgr, hc: hc, now: now,
		actor: opts.Actor, canChange: canChange, overwrite: opts.OverwriteDrift,
		wait: opts.RegistrationWait, progress: opts.Progress,
		retries: retries, retryDelay: retryDelay, wfTimeout: wfTimeout,
		byID: map[string]RemoteWorkflow{}, byName: map[string][]RemoteWorkflow{}, registry: map[string]storage.N8NInstalledWorkflow{},
	}
	for _, w := range remote {
		r.byID[w.ID] = w
		r.byName[w.Name] = append(r.byName[w.Name], w)
	}
	for _, group := range r.byName {
		sort.Slice(group, func(i, j int) bool { return group[i].ID < group[j].ID })
	}
	if store != nil {
		if installed, err := store.ListN8NInstalledWorkflows(); err == nil {
			for _, w := range installed {
				r.registry[w.Name] = w
			}
		}
	}

	problems := 0
	for i, tpl := range templates {
		res := r.reconcileWithRetry(i+1, len(templates), tpl)
		if res.NeedsAttention {
			problems++
		}
		rep.Workflows = append(rep.Workflows, res)
	}
	step := SetupStep{ID: "workflows", Title: "Workflows", Status: StepOK}
	switch {
	case problems > 0:
		step.Status, step.Detail = StepFail, fmt.Sprintf("%d of %d bundled workflows need attention", problems, len(templates))
	case r.changed:
		step.Detail = "bundled workflows installed, updated or published, and verified"
	default:
		step.Detail = "every bundled workflow matches its reviewed definition and is serving"
	}
	if !r.canChange {
		step.Detail = "verified read-only: " + step.Detail
	}
	rep.Changed = r.changed
	rep.OK = problems == 0
	rep.add(step)
}

func isRetryableWorkflowError(err error) bool {
	if err == nil {
		return false
	}
	return !errors.Is(err, ErrInvalidWorkflowID) && !errors.Is(err, ErrReadOnlyManagement)
}

func (r *reconciler) reconcileWithRetry(idx, total int, tpl WorkflowTemplate) WorkflowSetupResult {
	emitProgress(r.progress, "workflows", "[%d/%d] reconciling workflow %q...", idx, total, tpl.Name)
	maxAttempts := r.retries
	if maxAttempts <= 0 {
		maxAttempts = 1
	}
	var res WorkflowSetupResult
	for attempt := 1; attempt <= maxAttempts; attempt++ {
		wfCtx, wfCancel := context.WithTimeout(r.ctx, r.wfTimeout)
		var retryable bool
		res, retryable = r.reconcileAttempt(wfCtx, tpl)
		wfErr := wfCtx.Err()
		wfCancel()
		res.Attempts = attempt
		if errors.Is(wfErr, context.DeadlineExceeded) && res.NeedsAttention && !strings.Contains(strings.ToLower(res.Detail), "timed out") {
			res.Detail = fmt.Sprintf("%s (timed out after %s)", res.Detail, r.wfTimeout.Round(time.Second))
		}
		if !res.NeedsAttention {
			if attempt > 1 {
				emitProgress(r.progress, "workflows", "[%d/%d] %q succeeded on attempt %d/%d (%s)", idx, total, tpl.Name, attempt, maxAttempts, res.State)
			} else {
				emitProgress(r.progress, "workflows", "[%d/%d] %q ready (state=%s)", idx, total, tpl.Name, res.State)
			}
			return res
		}
		if !r.canChange || !retryable || attempt == maxAttempts || r.ctx.Err() != nil {
			if maxAttempts > 1 && r.canChange && retryable && !strings.Contains(res.Detail, "failed after") {
				res.Detail = fmt.Sprintf("%s (failed after %d attempts)", res.Detail, attempt)
			}
			if r.canChange && retryable {
				r.audit("n8n_workflow_failed", tpl.File, res.Detail, res.RemoteID)
			}
			emitProgress(r.progress, "workflows", "[%d/%d] %q failed: %s", idx, total, tpl.Name, res.Detail)
			return res
		}
		delay := r.retryDelay * time.Duration(attempt)
		if delay > 10*time.Second {
			delay = 10 * time.Second
		}
		emitProgress(r.progress, "workflows", "[%d/%d] %q attempt %d/%d failed (%s); retrying in %s...", idx, total, tpl.Name, attempt, maxAttempts, res.Detail, delay.Round(time.Millisecond))
		select {
		case <-r.ctx.Done():
			res.Detail = fmt.Sprintf("%s (cancelled after %d attempts)", res.Detail, attempt)
			return res
		case <-time.After(delay):
		}
	}
	return res
}

func (r *reconciler) reconcileAttempt(ctx context.Context, tpl WorkflowTemplate) (WorkflowSetupResult, bool) {
	res := WorkflowSetupResult{File: tpl.File, Name: tpl.Name, WorkflowVersion: tpl.WorkflowVersion, TemplateID: tpl.ID, State: WorkflowStateMissing}

	// A same-name workflow only belongs to CLIVPN when it carries the provenance tag.
	ours := map[string][]byte{}
	for _, rw := range r.byName[tpl.Name] {
		raw, err := r.mgr.Export(ctx, rw.ID)
		if err != nil {
			res.RemoteID, res.Detail, res.NeedsAttention = rw.ID, fmt.Sprintf("reading workflow %q failed: %v", rw.Name, err), true
			return res, isRetryableWorkflowError(err)
		}
		if HasCLIVPNTag(raw) {
			ours[rw.ID] = raw
		}
	}

	// The deterministic CLIVPN identity must not belong to another workflow.
	if other, ok := r.byID[tpl.ID]; ok && other.Name != tpl.Name {
		res.State, res.RemoteID = WorkflowStateForeign, other.ID
		res.Detail, res.NeedsAttention = fmt.Sprintf("another workflow (%q) uses the CLIVPN identity %q and was left untouched", other.Name, tpl.ID), true
		r.audit("n8n_workflow_conflict", tpl.File, res.Detail, other.ID)
		return res, false
	}

	// Converge on the identity recorded at the last install, else the deterministic id, else
	// the oldest same-name copy installed by an earlier CLIVPN release.
	targetID := ""
	if reg, ok := r.registry[tpl.Name]; ok {
		if _, isOurs := ours[reg.RemoteID]; isOurs {
			targetID = reg.RemoteID
		}
	}
	if targetID == "" {
		if _, isOurs := ours[tpl.ID]; isOurs {
			targetID = tpl.ID
		}
	}
	if targetID == "" {
		for _, rw := range r.byName[tpl.Name] {
			if _, isOurs := ours[rw.ID]; isOurs {
				targetID = rw.ID
				break
			}
		}
	}

	if targetID == "" {
		if len(r.byName[tpl.Name]) > 0 {
			res.State, res.RemoteID = WorkflowStateForeign, r.byName[tpl.Name][0].ID
			res.Detail, res.NeedsAttention = fmt.Sprintf("a workflow named %q exists that CLIVPN did not install; rename or remove it before installing the bundled one", tpl.Name), true
			r.audit("n8n_workflow_conflict", tpl.File, res.Detail, res.RemoteID)
			return res, false
		}
		if !r.canChange {
			res.Detail, res.NeedsAttention = "not installed", true
			return res, false
		}
		return r.apply(ctx, tpl, res, tpl.ID, tpl.Raw, nil, "installed")
	}

	raw := ours[targetID]
	sum, err := DefinitionChecksum(raw)
	if err != nil {
		res.RemoteID, res.Detail, res.NeedsAttention = targetID, fmt.Sprintf("workflow %q has an unreadable definition: %v", tpl.Name, err), true
		return res, false
	}
	info, err := parseExport(raw)
	if err != nil {
		res.RemoteID, res.Detail, res.NeedsAttention = targetID, fmt.Sprintf("workflow %q has an unreadable export: %v", tpl.Name, err), true
		return res, false
	}
	res.RemoteID, res.Published = targetID, info.active
	reg, registered := r.registry[tpl.Name]
	registered = registered && reg.RemoteID == targetID
	switch {
	case sum == tpl.Checksum:
		res.State = WorkflowStateCurrent
	case registered && sum == reg.Checksum, !registered:
		// Untouched since our install, or installed by an earlier CLIVPN release: an upgrade.
		res.State = WorkflowStateUpdate
	default:
		res.State = WorkflowStateDrift
	}

	// Every other CLIVPN copy of this workflow is a duplicate: only one may serve its webhook.
	var duplicates []RemoteWorkflow
	for id := range ours {
		if id != targetID {
			duplicates = append(duplicates, RemoteWorkflow{ID: id, Name: tpl.Name})
		}
	}

	switch res.State {
	case WorkflowStateDrift:
		if !r.canChange || !r.overwrite {
			res.Detail, res.NeedsAttention = "changed outside CLIVPN since its last install and was left untouched; rerun with --overwrite-drift to replace it", true
			r.audit("n8n_workflow_drift", tpl.File, res.Detail, targetID)
			return res, false
		}
		return r.apply(ctx, tpl, res, targetID, withID(tpl.Raw, targetID), duplicates, "replaced")
	case WorkflowStateUpdate:
		if !r.canChange {
			res.Detail, res.NeedsAttention = "an update to the bundled definition is available; rerun the installer", true
			return res, false
		}
		return r.apply(ctx, tpl, res, targetID, withID(tpl.Raw, targetID), duplicates, "updated")
	}

	// Current: publish when needed, retire duplicates, and record the verification.
	if !info.active {
		if !r.canChange {
			res.Detail, res.NeedsAttention = "not published", true
			return res, false
		}
		if err := r.mgr.Publish(ctx, targetID); err != nil {
			res.Detail, res.NeedsAttention = fmt.Sprintf("publishing workflow %q failed: %v", tpl.Name, err), true
			return res, isRetryableWorkflowError(err)
		}
		r.changed = true
		res.Published, res.Action = true, "published"
		r.audit("n8n_workflow_published", tpl.File, "published", targetID)
	}
	if res.Registered = r.waitUntilRegistered(ctx, tpl); !res.Registered {
		res.Detail, res.NeedsAttention = "published but its webhook is not answering", true
		return res, true
	}
	if !r.retireDuplicates(ctx, tpl, duplicates, &res) {
		return res, r.canChange
	}
	if err := r.record(tpl, targetID); err != nil {
		res.Detail, res.NeedsAttention = err.Error(), true
		return res, false
	}
	return res, false
}

// apply imports and publishes one definition, then proves identity and registration.
func (r *reconciler) apply(ctx context.Context, tpl WorkflowTemplate, res WorkflowSetupResult, id string, definition []byte, duplicates []RemoteWorkflow, action string) (WorkflowSetupResult, bool) {
	if err := r.mgr.Import(ctx, id, definition); err != nil {
		res.Detail, res.NeedsAttention = fmt.Sprintf("importing workflow %q failed: %v", tpl.Name, err), true
		return res, isRetryableWorkflowError(err)
	}
	if err := r.mgr.Publish(ctx, id); err != nil {
		res.Detail, res.NeedsAttention = fmt.Sprintf("publishing workflow %q failed: %v", tpl.Name, err), true
		return res, isRetryableWorkflowError(err)
	}
	r.changed = true
	res.RemoteID, res.Published, res.Action = id, true, action
	if res.Registered = r.waitUntilRegistered(ctx, tpl); !res.Registered {
		res.Detail, res.NeedsAttention = "imported and published but its webhook is not answering", true
		return res, true
	}
	raw, err := r.mgr.Export(ctx, id)
	if err != nil {
		res.Detail, res.NeedsAttention = fmt.Sprintf("workflow %q was imported but cannot be read back: %v", tpl.Name, err), true
		return res, isRetryableWorkflowError(err)
	}
	if sum, err := DefinitionChecksum(raw); err != nil || sum != tpl.Checksum {
		res.Detail, res.NeedsAttention = fmt.Sprintf("workflow %q does not match the bundled definition after the import", tpl.Name), true
		return res, true
	}
	res.State = WorkflowStateCurrent
	if !r.retireDuplicates(ctx, tpl, duplicates, &res) {
		return res, r.canChange
	}
	if err := r.record(tpl, id); err != nil {
		res.Detail, res.NeedsAttention = err.Error(), true
		return res, false
	}
	r.audit("n8n_workflow_"+action, tpl.File, action, id)
	return res, false
}

func withID(raw []byte, id string) []byte {
	out, err := WithWorkflowID(raw, id)
	if err != nil {
		return raw
	}
	return out
}

// waitUntilRegistered waits for the production webhook to answer: a published workflow only
// serves once n8n has registered it. Read-only runs probe once.
func (r *reconciler) waitUntilRegistered(ctx context.Context, tpl WorkflowTemplate) bool {
	wait := r.wait
	if wait <= 0 {
		wait = registrationWait
	}
	deadline := time.Now().Add(wait)
	for {
		ok, err := WebhookRegistered(ctx, r.hc, r.cfg.BaseURL, tpl.WebhookPath)
		if err == nil && ok {
			return true
		}
		if !r.canChange || (!time.Now().Before(deadline)) {
			return false
		}
		select {
		case <-ctx.Done():
			return false
		case <-time.After(2 * time.Second):
		}
	}
}

// retireDuplicates unpublishes older same-name copies left by earlier releases. n8n has no CLI
// deletion, so they are reported for removal in the editor. It reports whether the caller may
// continue.
func (r *reconciler) retireDuplicates(ctx context.Context, tpl WorkflowTemplate, duplicates []RemoteWorkflow, res *WorkflowSetupResult) bool {
	if len(duplicates) == 0 {
		return true
	}
	if !r.canChange {
		res.Detail, res.NeedsAttention = fmt.Sprintf("%d duplicate copy of this workflow is still published", len(duplicates)), true
		return false
	}
	var retired []string
	for _, dup := range duplicates {
		if err := r.mgr.Unpublish(ctx, dup.ID); err != nil {
			res.Detail, res.NeedsAttention = fmt.Sprintf("duplicate workflow %q could not be unpublished: %v", tpl.Name, err), true
			return false
		}
		retired = append(retired, dup.ID)
	}
	r.changed = true
	res.Action = strings.TrimSpace(res.Action + " (duplicates unpublished)")
	r.audit("n8n_duplicate_unpublished", tpl.File, "unpublished duplicate copies "+strings.Join(retired, ", "), "")
	return true
}

// record stores what CLIVPN installed, preserving the original installation identity.
func (r *reconciler) record(tpl WorkflowTemplate, remoteID string) error {
	if r.store == nil {
		return nil
	}
	now := r.now().UTC()
	rec := storage.N8NInstalledWorkflow{
		Name: tpl.Name, RemoteID: remoteID, Checksum: tpl.Checksum, WorkflowVersion: tpl.WorkflowVersion,
		Published: true, InstalledBy: r.installedBy(), InstalledAt: now, LastVerifiedAt: now,
	}
	if prev, ok := r.registry[tpl.Name]; ok && prev.RemoteID == remoteID {
		if prev.InstalledBy != "" {
			rec.InstalledBy = prev.InstalledBy
		}
		if !prev.InstalledAt.IsZero() {
			rec.InstalledAt = prev.InstalledAt
		}
	}
	if err := r.store.UpsertN8NInstalledWorkflow(rec); err != nil {
		return fmt.Errorf("installed but the installation record could not be saved: %w", err)
	}
	return nil
}

func (r *reconciler) installedBy() string {
	if r.actor != "" {
		return r.actor
	}
	return "clivpn"
}

func (r *reconciler) audit(eventType, file, summary, remoteID string) {
	if r.store == nil {
		return
	}
	detail := ""
	if remoteID != "" {
		detail = "remote_id=" + remoteID
	}
	_ = r.store.InsertAutomationAuditEvent(storage.AutomationAuditEvent{
		EventID:        newID("aud"),
		Actor:          r.installedBy(),
		EventType:      eventType,
		Summary:        fmt.Sprintf("n8n workflow %s: %s", file, summary),
		DetailRedacted: detail,
		CreatedAt:      r.now().UTC(),
	})
}

// DetectDedicatedN8NContainer checks docker for a running CLIVPN-managed or configured n8n container.
func DetectDedicatedN8NContainer(ctx context.Context, runner CommandRunner, configured string) (name string, running bool) {
	if runner == nil {
		runner = ExecCommandRunner
	}
	cands := []string{}
	if t := strings.TrimSpace(configured); t != "" {
		cands = append(cands, t)
	}
	if len(cands) == 0 || cands[0] != "clivpn-n8n" {
		cands = append(cands, "clivpn-n8n")
	}
	out, err := runner(ctx, "docker", "ps", "--format", "{{.Names}}")
	if err != nil {
		return "", false
	}
	lines := strings.Split(strings.TrimSpace(string(out)), "\n")
	active := map[string]bool{}
	for _, line := range lines {
		if t := strings.TrimSpace(line); t != "" {
			active[t] = true
		}
	}
	for _, cand := range cands {
		if active[cand] {
			return cand, true
		}
	}
	return "", false
}
