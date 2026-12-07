package orchestration

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/mail"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	DefaultOwnerEmail     = "admin@clivpn.local"
	DefaultOwnerFirstName = "CLIVPN"
	DefaultOwnerLastName  = "Admin"
)

// OwnerSetupOptions configures non-public initial owner account creation on an n8n instance.
type OwnerSetupOptions struct {
	BaseURL          string
	CredentialsFile  string
	Email            string
	FirstName        string
	LastName         string
	Password         string
	HTTPClient       *http.Client
	AllowNonLoopback bool
	Progress         ProgressFunc
}

// OwnerSetupResult describes the outcome of ensuring an initial n8n owner account exists.
// Passwords are intentionally excluded so they can never be serialized into JSON logs or reports.
type OwnerSetupResult struct {
	Status          string `json:"status"` // created | already_configured | skipped | failed
	Email           string `json:"email,omitempty"`
	CredentialsFile string `json:"credentials_file,omitempty"`
	Detail          string `json:"detail"`
}

// GenerateOwnerPassword produces a cryptographically random 24-character password that satisfies
// n8n's length (8..64), uppercase, and digit rules without shell-quoting hazards.
func GenerateOwnerPassword() (string, error) {
	const (
		upper   = "ABCDEFGHJKLMNPQRSTUVWXYZ"
		lower   = "abcdefghijkmnopqrstuvwxyz"
		digits  = "23456789"
		allChar = upper + lower + digits
		length  = 24
	)
	pick := func(alphabet string) (byte, error) {
		n, err := rand.Int(rand.Reader, big.NewInt(int64(len(alphabet))))
		if err != nil {
			return 0, err
		}
		return alphabet[n.Int64()], nil
	}

	buf := make([]byte, length)
	var err error
	if buf[0], err = pick(upper); err != nil {
		return "", err
	}
	if buf[1], err = pick(lower); err != nil {
		return "", err
	}
	if buf[2], err = pick(digits); err != nil {
		return "", err
	}
	for i := 3; i < length; i++ {
		if buf[i], err = pick(allChar); err != nil {
			return "", err
		}
	}
	// Shuffle uniformly with crypto/rand so guaranteed classes are not in fixed indices.
	for i := length - 1; i > 0; i-- {
		jBig, err := rand.Int(rand.Reader, big.NewInt(int64(i+1)))
		if err != nil {
			return "", err
		}
		j := int(jBig.Int64())
		buf[i], buf[j] = buf[j], buf[i]
	}
	return string(buf), nil
}

func validateOwnerEmail(raw string) (string, error) {
	email := strings.TrimSpace(raw)
	if email == "" {
		email = DefaultOwnerEmail
	}
	addr, err := mail.ParseAddress(email)
	if err != nil || strings.TrimSpace(addr.Address) != email {
		return "", fmt.Errorf("invalid n8n owner email %q", email)
	}
	_, domain, ok := strings.Cut(email, "@")
	if !ok || !strings.Contains(domain, ".") || strings.HasPrefix(domain, ".") || strings.HasSuffix(domain, ".") {
		return "", fmt.Errorf("invalid n8n owner email domain in %q", email)
	}
	return email, nil
}

func validateOwnerPassword(pw string) error {
	if len(pw) < 8 || len(pw) > 64 {
		return errors.New("n8n owner password must be 8 to 64 characters long")
	}
	hasUpper, hasDigit := false, false
	for i := 0; i < len(pw); i++ {
		c := pw[i]
		if c <= ' ' || c == 0x7f {
			return errors.New("n8n owner password cannot contain whitespace or control characters")
		}
		if c >= 'A' && c <= 'Z' {
			hasUpper = true
		}
		if c >= '0' && c <= '9' {
			hasDigit = true
		}
	}
	if !hasUpper || !hasDigit {
		return errors.New("n8n owner password must include at least 1 uppercase letter and 1 digit")
	}
	return nil
}

// EnsureOwnerAccount checks whether an n8n instance already has an owner account and, if open,
// initializes one securely over loopback without exposing the editor publicly.
func EnsureOwnerAccount(ctx context.Context, opts OwnerSetupOptions) (OwnerSetupResult, error) {
	base := strings.TrimRight(strings.TrimSpace(opts.BaseURL), "/")
	u, err := url.Parse(base)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return OwnerSetupResult{Status: "failed", Detail: fmt.Sprintf("invalid n8n base URL %q", opts.BaseURL)},
			fmt.Errorf("invalid n8n base URL %q", opts.BaseURL)
	}
	if !isLoopbackHost(u.Hostname()) && !(opts.AllowNonLoopback && strings.EqualFold(u.Scheme, "https")) {
		msg := fmt.Sprintf("refusing automatic n8n owner setup on non-loopback host %q: keep n8n bound to 127.0.0.1 (access via SSH tunnel: ssh -L 5678:127.0.0.1:5678 <host>) or use HTTPS explicitly", u.Hostname())
		return OwnerSetupResult{Status: "failed", Detail: msg}, errors.New(msg)
	}

	hc := opts.HTTPClient
	if hc == nil {
		hc = &http.Client{Timeout: 15 * time.Second}
	}
	credsPath := strings.TrimSpace(opts.CredentialsFile)
	existingCredsPath := func() string {
		if credsPath == "" {
			return ""
		}
		if st, serr := os.Stat(credsPath); serr == nil && !st.IsDir() {
			return credsPath
		}
		return ""
	}

	emitProgress(opts.Progress, "owner", "checking initial n8n owner account state at %s...", base)
	switch ProbeSettings(ctx, hc, base) {
	case SettingsProtected:
		emitProgress(opts.Progress, "owner", "n8n owner account already configured (editor protected)")
		return OwnerSetupResult{
			Status:          "already_configured",
			CredentialsFile: existingCredsPath(),
			Detail:          "n8n owner account already configured (editor locked down)",
		}, nil
	case SettingsUnreachable, SettingsStarting:
		msg := fmt.Sprintf("n8n is not ready at %s for owner account setup", base)
		return OwnerSetupResult{Status: "failed", Detail: msg}, errors.New(msg)
	}

	email, err := validateOwnerEmail(opts.Email)
	if err != nil {
		return OwnerSetupResult{Status: "failed", Detail: err.Error()}, err
	}
	firstName := strings.TrimSpace(opts.FirstName)
	if firstName == "" {
		firstName = DefaultOwnerFirstName
	}
	lastName := strings.TrimSpace(opts.LastName)
	if lastName == "" {
		lastName = DefaultOwnerLastName
	}

	password := opts.Password
	if password == "" {
		if password, err = GenerateOwnerPassword(); err != nil {
			msg := fmt.Sprintf("generate n8n owner password: %v", err)
			return OwnerSetupResult{Status: "failed", Detail: msg}, err
		}
	} else if err := validateOwnerPassword(password); err != nil {
		return OwnerSetupResult{Status: "failed", Detail: err.Error()}, err
	}

	var tmpCredsPath string
	cleanupTemp := func() {
		if tmpCredsPath != "" {
			_ = os.Remove(tmpCredsPath)
			tmpCredsPath = ""
		}
	}
	defer cleanupTemp()

	if credsPath != "" {
		var werr error
		tmpCredsPath, werr = stageOwnerCredentials0600(credsPath, base, email, password)
		if werr != nil {
			msg := fmt.Sprintf("prepare owner credentials file %s: %v", credsPath, werr)
			return OwnerSetupResult{Status: "failed", Detail: msg}, werr
		}
	}

	payloadBytes, err := json.Marshal(map[string]string{
		"email":     email,
		"firstName": firstName,
		"lastName":  lastName,
		"password":  password,
	})
	if err != nil {
		return OwnerSetupResult{Status: "failed", Detail: "marshal owner setup payload"}, err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, base+"/rest/owner/setup", bytes.NewReader(payloadBytes))
	if err != nil {
		return OwnerSetupResult{Status: "failed", Detail: err.Error()}, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := hc.Do(req)
	if err != nil {
		msg := sanitizeOwnerDetail(err.Error(), password)
		return OwnerSetupResult{Status: "failed", Detail: msg}, fmt.Errorf("request n8n owner setup: %s", msg)
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 16<<10))
	_ = resp.Body.Close()

	switch resp.StatusCode {
	case http.StatusOK, http.StatusCreated:
		verified := false
		for i := 0; i < 5; i++ {
			if ProbeSettings(ctx, hc, base) == SettingsProtected {
				verified = true
				break
			}
			select {
			case <-ctx.Done():
			case <-time.After(300 * time.Millisecond):
			}
		}
		if !verified {
			msg := "n8n accepted owner setup request, but settings did not transition to protected state"
			return OwnerSetupResult{Status: "failed", Detail: msg}, errors.New(msg)
		}
		if tmpCredsPath != "" {
			if rerr := os.Rename(tmpCredsPath, credsPath); rerr != nil {
				msg := fmt.Sprintf("persist owner credentials file: %v", rerr)
				return OwnerSetupResult{Status: "failed", Detail: msg}, rerr
			}
			tmpCredsPath = ""
			_ = os.Chmod(credsPath, 0o600)
		}
		emitProgress(opts.Progress, "owner", "n8n owner account created over loopback (%s); credentials saved with 0600 permissions", email)
		return OwnerSetupResult{
			Status:          "created",
			Email:           email,
			CredentialsFile: credsPath,
			Detail:          fmt.Sprintf("owner account initialized over loopback for %s", email),
		}, nil

	case http.StatusBadRequest, http.StatusForbidden, http.StatusConflict:
		if ProbeSettings(ctx, hc, base) == SettingsProtected {
			emitProgress(opts.Progress, "owner", "n8n owner account already configured (editor protected)")
			return OwnerSetupResult{
				Status:          "already_configured",
				CredentialsFile: existingCredsPath(),
				Detail:          "n8n owner account already configured (editor locked down)",
			}, nil
		}
	}

	msg := fmt.Sprintf("n8n owner setup failed (HTTP %d): %s", resp.StatusCode, sanitizeOwnerDetail(extractErrorMessage(body), password))
	return OwnerSetupResult{Status: "failed", Detail: msg}, errors.New(msg)
}

func stageOwnerCredentials0600(targetPath, baseURL, email, password string) (string, error) {
	dir := filepath.Dir(targetPath)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	f, err := os.CreateTemp(dir, ".owner_credentials_*.tmp")
	if err != nil {
		return "", err
	}
	tmpPath := f.Name()
	if err := os.Chmod(tmpPath, 0o600); err != nil {
		_ = f.Close()
		_ = os.Remove(tmpPath)
		return "", err
	}
	content := fmt.Sprintf(
		"# CLIVPN-managed local n8n owner credentials (keep n8n bound to 127.0.0.1)\n"+
			"# Access via SSH tunnel when needed: ssh -L 5678:127.0.0.1:5678 root@<host>\n"+
			"url=%s\nemail=%s\npassword=%s\ncreated_at=%s\n",
		baseURL, email, password, time.Now().UTC().Format(time.RFC3339),
	)
	if _, err := f.WriteString(content); err != nil {
		_ = f.Close()
		_ = os.Remove(tmpPath)
		return "", err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(tmpPath)
		return "", err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return "", err
	}
	return tmpPath, nil
}

func extractErrorMessage(body []byte) string {
	trimmed := strings.TrimSpace(string(body))
	if trimmed == "" {
		return "empty response"
	}
	var doc struct {
		Message string `json:"message"`
		Error   string `json:"error"`
	}
	if json.Unmarshal(body, &doc) == nil {
		if strings.TrimSpace(doc.Message) != "" {
			return doc.Message
		}
		if strings.TrimSpace(doc.Error) != "" {
			return doc.Error
		}
	}
	if len(trimmed) > 200 {
		trimmed = trimmed[:200] + "..."
	}
	return trimmed
}

func sanitizeOwnerDetail(msg, password string) string {
	out := RedactString(msg)
	if password != "" {
		out = strings.ReplaceAll(out, password, "[REDACTED]")
	}
	return out
}
