package orchestration

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	bundle "clivpn/deploy/n8n"
	"clivpn/internal/config"
)

// DefaultDedicatedBaseURL is where the bundled compose file serves n8n (host loopback).
const DefaultDedicatedBaseURL = "http://127.0.0.1:5678"

// DeployOptions configures the operator-approved deployment of a dedicated n8n instance. It is
// only ever invoked by an explicit operator command.
type DeployOptions struct {
	// Dir receives docker-compose.yml, workflow templates, .env and secrets/ (default deploy/n8n).
	Dir string
	// Runner executes docker; the compose plugin is driven through `docker compose`.
	Runner           CommandRunner
	Actor            string
	Now              func() time.Time
	HTTPClient       *http.Client
	Progress         ProgressFunc
	StreamOutput     io.Writer
	PullStartTimeout time.Duration
	ReadyTimeout     time.Duration
}

// DeployResult reports what the deployment wrote and started. SigningSecret is set only when
// CLIVPN generated a new shared secret; the caller persists it in the configuration.
type DeployResult struct {
	Dir                    string
	BaseURL                string
	CallbackURL            string
	SigningSecret          string
	EncryptionKeyGenerated bool
	ComposeFileWritten     bool
	ComposeFileKept        bool
	Started                bool
	Ready                  bool
	TemplatesWritten       []string
	TemplatesUpdated       []string
	TemplatesKept          []string
	Steps                  []SetupStep
}

// OK reports whether the dedicated n8n deployment started and reached full readiness without failed steps.
func (r DeployResult) OK() bool {
	if !r.Started || !r.Ready {
		return false
	}
	for _, s := range r.Steps {
		if s.Status == StepFail {
			return false
		}
	}
	return true
}

// FirstError returns the redacted detail of the first failed deployment step, if any.
func (r DeployResult) FirstError() string {
	for _, s := range r.Steps {
		if s.Status == StepFail && strings.TrimSpace(s.Detail) != "" {
			return RedactString(s.Detail)
		}
	}
	return ""
}

// GenerateSecret returns n cryptographically random bytes as lower-case hex.
func GenerateSecret(n int) (string, error) {
	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("generate secret: %w", err)
	}
	return hex.EncodeToString(buf), nil
}

// DeployDedicated performs the operator-approved deployment of the bundled dedicated n8n
// instance: it writes the hardened compose file, installs the bundled workflow templates,
// generates the two secrets that do not exist yet, shares the signing secret with the container
// through .env, starts the instance, and verifies readiness. It never replaces an
// operator-customised compose file or an existing encryption key, and returns a non-nil error
// whenever any step fails.
func DeployDedicated(ctx context.Context, cfg config.N8NConfig, opts DeployOptions) (DeployResult, error) {
	run := opts.Runner
	if run == nil {
		run = StreamingCommandRunner(opts.StreamOutput)
	}
	hc := opts.HTTPClient
	if hc == nil {
		hc = &http.Client{Timeout: 10 * time.Second}
	}
	pullStartTimeout := opts.PullStartTimeout
	if pullStartTimeout <= 0 {
		pullStartTimeout = 10 * time.Minute
	}
	readyTimeout := opts.ReadyTimeout
	if readyTimeout <= 0 {
		readyTimeout = 180 * time.Second
	}
	dir := strings.TrimSpace(opts.Dir)
	if dir == "" {
		dir = filepath.Join("deploy", "n8n")
	}
	res := DeployResult{
		Dir:         dir,
		BaseURL:     strings.TrimSpace(cfg.BaseURL),
		CallbackURL: ExpectedCallbackURL(cfg),
	}
	if res.BaseURL == "" {
		res.BaseURL = DefaultDedicatedBaseURL
	}
	if res.CallbackURL == "" {
		res.CallbackURL = defaultCallbackURL(cfg)
	}
	failStep := func(id, title string, err error) (DeployResult, error) {
		detail := RedactString(err.Error())
		res.Steps = append(res.Steps, SetupStep{ID: id, Title: title, Status: StepFail, Detail: detail})
		emitProgress(opts.Progress, "deploy", "%s failed: %s", title, detail)
		return res, fmt.Errorf("deploy n8n (%s): %w", id, err)
	}
	okStep := func(id, title, detail string) {
		res.Steps = append(res.Steps, SetupStep{ID: id, Title: title, Status: StepOK, Detail: detail})
		emitProgress(opts.Progress, "deploy", "%s: %s", title, detail)
	}

	if err := os.MkdirAll(filepath.Join(dir, "secrets"), 0o700); err != nil {
		return failStep("directory", "Deployment directory", err)
	}
	okStep("directory", "Deployment directory", dir)

	if err := writeCompose(dir, &res); err != nil {
		return failStep("compose", "Hardened compose file", err)
	}
	okStep("compose", "Hardened compose file", "docker-compose.yml for n8n "+bundle.Version)

	tplRes, err := InstallBundledTemplates(dir, false)
	res.TemplatesWritten = tplRes.Written
	res.TemplatesUpdated = tplRes.Updated
	res.TemplatesKept = tplRes.Kept
	if err != nil {
		return failStep("templates", "Bundled workflow templates", err)
	}
	okStep("templates", "Bundled workflow templates", fmt.Sprintf("installed=%d current=%d kept=%d in %s", len(tplRes.Written), len(tplRes.Current), len(tplRes.Kept), dir))

	keyGenerated, err := ensureEncryptionKey(filepath.Join(dir, "secrets", "encryption_key"))
	res.EncryptionKeyGenerated = keyGenerated
	if err != nil {
		return failStep("encryption-key", "n8n encryption key", err)
	}
	okStep("encryption-key", "n8n encryption key", map[bool]string{true: "generated and stored as secrets/encryption_key (0600)", false: "existing secrets/encryption_key kept"}[keyGenerated])

	secret := ResolveSigningSecret(cfg)
	if len(secret) < MinSigningSecretBytes {
		if secret, err = GenerateSecret(32); err != nil {
			return failStep("signing-secret", "Shared signing secret", err)
		}
		res.SigningSecret = secret
	}
	if err := writeDotEnv(filepath.Join(dir, ".env"), secret, res.CallbackURL); err != nil {
		return failStep("env", "Container environment", err)
	}
	okStep("env", "Container environment", ".env written (0600) with the shared signing secret and callback URL")

	composeFile := filepath.Join(dir, "docker-compose.yml")
	emitProgress(opts.Progress, "deploy", "pulling image / starting dedicated n8n container (timeout %s)...", pullStartTimeout.Round(time.Second))
	pullCtx, pullCancel := context.WithTimeout(ctx, pullStartTimeout)
	_, err = run(pullCtx, "docker", "compose", "-f", composeFile, "up", "-d")
	pullErr := pullCtx.Err()
	pullCancel()
	if err != nil {
		if errors.Is(pullErr, context.DeadlineExceeded) {
			err = fmt.Errorf("docker compose up -d timed out after %s: %w", pullStartTimeout.Round(time.Second), err)
		} else {
			err = fmt.Errorf("docker compose failed: %w", err)
		}
		return failStep("start", "Start n8n", err)
	}
	res.Started = true

	emitProgress(opts.Progress, "deploy", "container started; waiting up to %s for n8n readiness at %s...", readyTimeout.Round(time.Second), res.BaseURL)
	readyCtx, readyCancel := context.WithTimeout(ctx, readyTimeout)
	ok, detail := waitReady(readyCtx, hc, res.BaseURL, readyTimeout, opts.Progress)
	readyErr := readyCtx.Err()
	readyCancel()
	if !ok {
		if errors.Is(readyErr, context.DeadlineExceeded) {
			detail = fmt.Sprintf("%s (timed out after %s)", detail, readyTimeout.Round(time.Second))
		}
		return failStep("health", "Start n8n", errors.New(detail))
	}
	res.Ready = true
	okStep("health", "Start n8n", detail)
	return res, nil
}

func writeCompose(dir string, res *DeployResult) error {
	path := filepath.Join(dir, "docker-compose.yml")
	bundled, err := bundle.Compose()
	if err != nil {
		return err
	}
	existing, readErr := os.ReadFile(path)
	switch {
	case readErr == nil && bytes.Equal(bytes.ReplaceAll(existing, []byte("\r\n"), []byte("\n")), bytes.ReplaceAll(bundled, []byte("\r\n"), []byte("\n"))):
		return nil
	case readErr == nil:
		// An operator-customised file is never replaced.
		res.ComposeFileKept = true
		return nil
	default:
		if err := os.WriteFile(path, bundled, 0o644); err != nil {
			return fmt.Errorf("write docker-compose.yml: %w", err)
		}
		res.ComposeFileWritten = true
		return nil
	}
}

func ensureEncryptionKey(path string) (generated bool, err error) {
	if raw, err := os.ReadFile(path); err == nil && len(strings.TrimSpace(string(raw))) >= MinSigningSecretBytes {
		return false, nil
	}
	key, err := GenerateSecret(32)
	if err != nil {
		return false, err
	}
	// Create exclusively so a concurrent writer never has its key replaced.
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if os.IsExist(err) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("write encryption key: %w", err)
	}
	_, werr := f.WriteString(key + "\n")
	cerr := f.Close()
	if werr != nil {
		return false, fmt.Errorf("write encryption key: %w", werr)
	}
	if cerr != nil {
		return false, fmt.Errorf("write encryption key: %w", cerr)
	}
	// The container runs as uid 1000 and must be able to read its own key file.
	if os.Getuid() == 0 {
		_ = os.Chown(path, 1000, 1000)
	}
	return true, nil
}

func writeDotEnv(path, secret, callbackURL string) error {
	const (
		secretName   = "CLIVPN_N8N_SIGNING_SECRET"
		callbackName = "CLIVPN_CALLBACK_URL"
		timezoneName = "GENERIC_TIMEZONE"
	)
	replace := map[string]string{secretName: secret, callbackName: callbackURL}
	var lines []string
	if raw, err := os.ReadFile(path); err == nil {
		for _, line := range strings.Split(string(raw), "\n") {
			name, _, _ := strings.Cut(strings.TrimSpace(line), "=")
			if _, managed := replace[name]; managed || name == timezoneName {
				continue
			}
			lines = append(lines, strings.TrimRight(line, "\r"))
		}
	}
	// Drop trailing empty lines so the rewritten file stays tidy.
	for len(lines) > 0 && strings.TrimSpace(lines[len(lines)-1]) == "" {
		lines = lines[:len(lines)-1]
	}
	lines = append(lines,
		"# Written by `clivpn n8n setup --deploy`; edits to the two CLIVPN keys are overwritten.",
		timezoneName+"=UTC",
		secretName+"="+secret,
		callbackName+"="+callbackURL,
	)
	if err := os.WriteFile(path, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		return fmt.Errorf("write .env: %w", err)
	}
	return os.Chmod(path, 0o600)
}

// defaultCallbackURL derives the callback URL for the bundled host-networked instance from
// the daemon's callback listener, always expressed as host loopback.
func defaultCallbackURL(cfg config.N8NConfig) string {
	scheme := "http"
	if strings.TrimSpace(cfg.CallbackTLSCert) != "" && strings.TrimSpace(cfg.CallbackTLSKey) != "" {
		scheme = "https"
	}
	_, port, err := net.SplitHostPort(strings.TrimSpace(cfg.CallbackListen))
	if err != nil || port == "" {
		port = "9455"
	}
	return fmt.Sprintf("%s://127.0.0.1:%s/api/v1/n8n/callback", scheme, port)
}
