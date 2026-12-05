package orchestration

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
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
	// Dir receives docker-compose.yml, .env and secrets/ (default deploy/n8n).
	Dir string
	// Runner executes docker; the compose plugin is driven through `docker compose`.
	Runner     CommandRunner
	Actor      string
	Now        func() time.Time
	HTTPClient *http.Client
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
	Steps                  []SetupStep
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
// instance: it writes the hardened compose file, generates the two secrets that do not exist
// yet, shares the signing secret with the container through .env, and starts the instance. It
// never replaces an operator-customised compose file or an existing encryption key.
func DeployDedicated(ctx context.Context, cfg config.N8NConfig, opts DeployOptions) (DeployResult, error) {
	run := opts.Runner
	if run == nil {
		run = ExecCommandRunner
	}
	hc := opts.HTTPClient
	if hc == nil {
		hc = &http.Client{Timeout: 10 * time.Second}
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
	step := func(id, title string, err error, okDetail string) bool {
		if err != nil {
			res.Steps = append(res.Steps, SetupStep{ID: id, Title: title, Status: StepFail, Detail: err.Error()})
			return false
		}
		res.Steps = append(res.Steps, SetupStep{ID: id, Title: title, Status: StepOK, Detail: okDetail})
		return true
	}

	if !step("directory", "Deployment directory", os.MkdirAll(filepath.Join(dir, "secrets"), 0o700), dir) {
		return res, nil
	}
	if !step("compose", "Hardened compose file", writeCompose(dir, &res), "docker-compose.yml for n8n "+bundle.Version) {
		return res, nil
	}
	keyGenerated, err := ensureEncryptionKey(filepath.Join(dir, "secrets", "encryption_key"))
	res.EncryptionKeyGenerated = keyGenerated
	if !step("encryption-key", "n8n encryption key", err, map[bool]string{true: "generated and stored as secrets/encryption_key (0600)", false: "existing secrets/encryption_key kept"}[keyGenerated]) {
		return res, nil
	}

	secret := ResolveSigningSecret(cfg)
	if len(secret) < MinSigningSecretBytes {
		if secret, err = GenerateSecret(32); err != nil {
			res.Steps = append(res.Steps, SetupStep{ID: "signing-secret", Title: "Shared signing secret", Status: StepFail, Detail: err.Error()})
			return res, nil
		}
		res.SigningSecret = secret
	}
	if !step("env", "Container environment", writeDotEnv(filepath.Join(dir, ".env"), secret, res.CallbackURL),
		".env written (0600) with the shared signing secret and callback URL") {
		return res, nil
	}

	composeFile := filepath.Join(dir, "docker-compose.yml")
	if _, err = run(ctx, "docker", "compose", "-f", composeFile, "up", "-d"); err != nil {
		res.Steps = append(res.Steps, SetupStep{ID: "start", Title: "Start n8n", Status: StepFail,
			Detail: fmt.Sprintf("docker compose failed: %v", err)})
		return res, nil
	}
	res.Started = true
	if ok, detail := WaitReady(ctx, hc, res.BaseURL, 150*time.Second); ok {
		res.Steps = append(res.Steps, SetupStep{ID: "health", Title: "Start n8n", Status: StepOK, Detail: detail})
	} else {
		res.Steps = append(res.Steps, SetupStep{ID: "health", Title: "Start n8n", Status: StepFail, Detail: detail})
	}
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
