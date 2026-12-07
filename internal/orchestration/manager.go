package orchestration

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"clivpn/internal/config"
)

// WorkflowManager is the narrow, audited surface the zero-touch n8n setup may use against one
// instance. Docker management drives the dedicated instance's own CLI inside its container;
// API management is strictly read-only through a scoped Public API key. Nothing here can run
// arbitrary commands inside n8n or touch workflows the caller has not named explicitly.
type WorkflowManager interface {
	// Mode is "docker" or "api".
	Mode() string
	// Version reports the instance version, or ErrVersionUnavailable when it cannot be read.
	Version(ctx context.Context) (string, error)
	List(ctx context.Context) ([]RemoteWorkflow, error)
	Export(ctx context.Context, id string) (json.RawMessage, error)
	Import(ctx context.Context, id string, definition json.RawMessage) error
	Publish(ctx context.Context, id string) error
	// Unpublish stops one workflow from serving; n8n offers no CLI deletion.
	Unpublish(ctx context.Context, id string) error
}

// RemoteWorkflow is one workflow known to the instance.
type RemoteWorkflow struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

var (
	ErrWorkflowNotFound   = errors.New("n8n workflow not found")
	ErrReadOnlyManagement = errors.New("n8n api management is read-only")
	ErrInvalidWorkflowID  = errors.New("invalid n8n workflow id")
	ErrVersionUnavailable = errors.New("n8n version is not exposed by the public api; declare server_version")
	ErrNotManaged         = errors.New("n8n management is not configured")
)

// ValidateRemoteWorkflowID enforces the only identifier shape accepted on any management path.
func ValidateRemoteWorkflowID(id string) error {
	if !remoteIDRe.MatchString(strings.TrimSpace(id)) {
		return fmt.Errorf("%w: %q", ErrInvalidWorkflowID, id)
	}
	return nil
}

// CommandRunner runs one command and returns its standard output. A non-zero exit must be
// reported as an error; standard error is not part of the returned bytes.
type CommandRunner func(ctx context.Context, name string, args ...string) ([]byte, error)

// ExecCommandRunner is the real CommandRunner.
func ExecCommandRunner(ctx context.Context, name string, args ...string) ([]byte, error) {
	return StreamingCommandRunner(nil)(ctx, name, args...)
}

// StreamingCommandRunner runs one command, captures stdout/stderr, and optionally tees
// line-buffered redacted progress output live to stream while the command executes.
func StreamingCommandRunner(stream io.Writer) CommandRunner {
	return func(ctx context.Context, name string, args ...string) ([]byte, error) {
		cmd := exec.CommandContext(ctx, name, args...)
		var stdout, stderr bytes.Buffer
		cmd.Stdout = &stdout
		cmd.Stderr = &stderr
		var lw *redactingLineWriter
		if stream != nil {
			lw = &redactingLineWriter{dst: stream}
			cmd.Stdout = io.MultiWriter(&stdout, lw)
			cmd.Stderr = io.MultiWriter(&stderr, lw)
		}
		err := cmd.Run()
		if lw != nil {
			lw.Flush()
		}
		if err != nil {
			detail := strings.TrimSpace(stderr.String())
			if detail == "" {
				detail = strings.TrimSpace(stdout.String())
			}
			return stdout.Bytes(), fmt.Errorf("%s %s: %w%s", name, firstArg(args), err, suffix(commandDetail(detail)))
		}
		return stdout.Bytes(), nil
	}
}

type redactingLineWriter struct {
	mu  sync.Mutex
	dst io.Writer
	buf []byte
}

func (w *redactingLineWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.buf = append(w.buf, p...)
	w.drainLocked(false)
	return len(p), nil
}

func (w *redactingLineWriter) Flush() {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.drainLocked(true)
}

func (w *redactingLineWriter) drainLocked(flushRemainder bool) {
	for {
		idx := bytes.IndexAny(w.buf, "\r\n")
		if idx < 0 {
			break
		}
		line := strings.TrimSpace(string(w.buf[:idx]))
		w.buf = w.buf[idx+1:]
		if line != "" {
			_, _ = fmt.Fprintf(w.dst, "  [n8n] %s\n", RedactString(line))
		}
	}
	if flushRemainder && len(w.buf) > 0 {
		line := strings.TrimSpace(string(w.buf))
		w.buf = nil
		if line != "" {
			_, _ = fmt.Fprintf(w.dst, "  [n8n] %s\n", RedactString(line))
		}
	}
}

// commandDetail condenses command output for an error message. CLI tools such as n8n print the
// reason first and a long stack trace after it, so the head matters more than the tail.
func commandDetail(s string) string {
	lines := strings.Split(s, "\n")
	compact := make([]string, 0, len(lines))
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "at ") {
			continue
		}
		compact = append(compact, line)
	}
	joined := strings.Join(compact, " | ")
	if len(joined) > 500 {
		joined = joined[:500] + "..."
	}
	return joined
}

func firstArg(args []string) string {
	if len(args) == 0 {
		return ""
	}
	return args[0]
}

func suffix(tail string) string {
	if tail == "" {
		return ""
	}
	return ": " + tail
}

// DockerCLIManager manages a dedicated local n8n container through its own CLI. Templates are
// staged with `docker cp` into the container's temporary directory, so no bind mount of the
// template directory is required, and removed again after the import.
type DockerCLIManager struct {
	Container string
	Runner    CommandRunner
	// StagingDir is a directory inside the container (default /tmp).
	StagingDir string
	// RetryAttempts and RetryDelay govern retries of CLI calls that collide with a busy or
	// still-starting server (defaults 6 attempts, 2s apart).
	RetryAttempts int
	RetryDelay    time.Duration
}

func (m *DockerCLIManager) Mode() string { return "docker" }

func (m *DockerCLIManager) runner() (CommandRunner, error) {
	if strings.TrimSpace(m.Container) == "" {
		return nil, errors.New("docker management has no container name")
	}
	if m.Runner == nil {
		m.Runner = ExecCommandRunner
	}
	return m.Runner, nil
}

func (m *DockerCLIManager) staging() string {
	if d := strings.TrimSpace(m.StagingDir); d != "" {
		return "/" + strings.Trim(d, "/")
	}
	return "/tmp"
}

func (m *DockerCLIManager) n8n(ctx context.Context, args ...string) ([]byte, error) {
	run, err := m.runner()
	if err != nil {
		return nil, err
	}
	full := append([]string{"exec", m.Container, "n8n"}, args...)
	// The CLI is a second process on the instance database: a call that collides with the
	// starting or busy server is retried instead of failing the whole setup.
	attempts, delay := m.RetryAttempts, m.RetryDelay
	if attempts <= 0 {
		attempts = 6
	}
	if delay <= 0 {
		delay = 2 * time.Second
	}
	var out []byte
	for i := 0; ; i++ {
		out, err = run(ctx, "docker", full...)
		if err == nil || !isTransientCLIError(err) || i == attempts-1 {
			return out, err
		}
		select {
		case <-ctx.Done():
			return out, err
		case <-time.After(delay):
		}
	}
}

// isTransientCLIError reports whether an n8n CLI call failed because the server momentarily
// holds the database or is still finishing startup / socket setup.
func isTransientCLIError(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	for _, needle := range []string{
		"sqlite_busy",
		"sqlite_locked",
		"database is locked",
		"cannot connect to the database",
		"starting up",
		"ebusy",
		"econnreset",
		"econnrefused",
		"socket hang up",
		"resource temporarily unavailable",
		"timed out",
	} {
		if strings.Contains(msg, needle) {
			return true
		}
	}
	return false
}

var versionTokenRe = regexp.MustCompile(`(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?)`)

// Version reads the version through the container's own CLI.
func (m *DockerCLIManager) Version(ctx context.Context) (string, error) {
	out, err := m.n8n(ctx, "--version")
	if err != nil {
		return "", fmt.Errorf("read n8n version: %w", err)
	}
	v := versionTokenRe.FindString(string(out))
	if v == "" {
		return "", fmt.Errorf("read n8n version: unrecognised output %q", strings.TrimSpace(string(out)))
	}
	return v, nil
}

// List returns every workflow as `ID|Name` lines printed by the CLI.
func (m *DockerCLIManager) List(ctx context.Context) ([]RemoteWorkflow, error) {
	out, err := m.n8n(ctx, "list:workflow")
	if err != nil {
		return nil, fmt.Errorf("list n8n workflows: %w", err)
	}
	return ParseWorkflowListing(out), nil
}

// ParseWorkflowListing parses the `ID|Name` lines of `n8n list:workflow`.
func ParseWorkflowListing(out []byte) []RemoteWorkflow {
	seen := map[string]bool{}
	var list []RemoteWorkflow
	for _, line := range strings.Split(string(out), "\n") {
		id, name, ok := strings.Cut(strings.TrimSpace(line), "|")
		id, name = strings.TrimSpace(id), strings.TrimSpace(name)
		if !ok || id == "" || !remoteIDRe.MatchString(id) || seen[id] {
			continue
		}
		seen[id] = true
		list = append(list, RemoteWorkflow{ID: id, Name: name})
	}
	return list
}

// Export returns the stored definition of one workflow.
func (m *DockerCLIManager) Export(ctx context.Context, id string) (json.RawMessage, error) {
	if err := ValidateRemoteWorkflowID(id); err != nil {
		return nil, err
	}
	out, err := m.n8n(ctx, "export:workflow", "--id="+id)
	if err != nil {
		return nil, fmt.Errorf("export n8n workflow: %w", err)
	}
	return FirstExportedWorkflow(out)
}

// Import upserts one workflow definition by id. n8n deactivates the workflow on import, so a
// publish must follow.
func (m *DockerCLIManager) Import(ctx context.Context, id string, definition json.RawMessage) error {
	if err := ValidateRemoteWorkflowID(id); err != nil {
		return err
	}
	run, err := m.runner()
	if err != nil {
		return err
	}
	f, err := os.CreateTemp("", "clivpn-n8n-*.json")
	if err != nil {
		return fmt.Errorf("stage n8n workflow: %w", err)
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	// Workflow definitions carry no secrets, but the n8n CLI runs as an unprivileged user
	// inside the container, so the staged copy must stay readable after `docker cp` chowns it.
	if _, err = f.Write(definition); err != nil {
		f.Close()
		return fmt.Errorf("stage n8n workflow: %w", err)
	}
	if err = f.Close(); err != nil {
		return fmt.Errorf("stage n8n workflow: %w", err)
	}
	if err = os.Chmod(tmp, 0o644); err != nil {
		return fmt.Errorf("stage n8n workflow: %w", err)
	}
	dst := m.staging() + "/clivpn-n8n-" + id + ".json"
	if _, err = run(ctx, "docker", "cp", tmp, m.Container+":"+dst); err != nil {
		return fmt.Errorf("stage n8n workflow: %w", err)
	}
	defer func() {
		cleanup, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		_, _ = run(cleanup, "docker", "exec", m.Container, "rm", "-f", dst)
	}()
	if _, err = m.n8n(ctx, "import:workflow", "--input="+dst); err != nil {
		return fmt.Errorf("import n8n workflow: %w", err)
	}
	return nil
}

// Publish activates the current version of one workflow.
func (m *DockerCLIManager) Publish(ctx context.Context, id string) error {
	if err := ValidateRemoteWorkflowID(id); err != nil {
		return err
	}
	out, err := m.n8n(ctx, "publish:workflow", "--id="+id)
	if err != nil {
		if strings.Contains(strings.ToLower(string(out))+strings.ToLower(err.Error()), "not found") {
			return fmt.Errorf("publish n8n workflow %s: %w", id, ErrWorkflowNotFound)
		}
		return fmt.Errorf("publish n8n workflow: %w", err)
	}
	if strings.Contains(strings.ToLower(string(out)), "not found") {
		return fmt.Errorf("publish n8n workflow %s: %w", id, ErrWorkflowNotFound)
	}
	return nil
}

// Unpublish stops one workflow from serving.
func (m *DockerCLIManager) Unpublish(ctx context.Context, id string) error {
	if err := ValidateRemoteWorkflowID(id); err != nil {
		return err
	}
	out, err := m.n8n(ctx, "unpublish:workflow", "--id="+id)
	if err != nil {
		return fmt.Errorf("unpublish n8n workflow: %w", err)
	}
	if strings.Contains(strings.ToLower(string(out)), "not found") {
		return fmt.Errorf("unpublish n8n workflow %s: %w", id, ErrWorkflowNotFound)
	}
	return nil
}

// ContainerInspect is the subset of `docker inspect` the security review relies on.
type ContainerInspect struct {
	Image       string            `json:"-"`
	Env         map[string]string `json:"-"`
	EnvOrder    []string          `json:"-"`
	Running     bool              `json:"-"`
	Status      string            `json:"-"`
	NetworkMode string            `json:"-"`
	Published   []PublishedPort   `json:"-"`
}

// PublishedPort is one host port binding of the container.
type PublishedPort struct {
	Container string `json:"container"`
	HostIP    string `json:"host_ip"`
	HostPort  string `json:"host_port"`
}

type dockerInspectDoc struct {
	Image  string `json:"Image"`
	Config struct {
		Image string   `json:"Image"`
		Env   []string `json:"Env"`
	} `json:"Config"`
	State struct {
		Running bool   `json:"Running"`
		Status  string `json:"Status"`
	} `json:"State"`
	HostConfig struct {
		NetworkMode  string `json:"NetworkMode"`
		PortBindings map[string][]struct {
			HostIP   string `json:"HostIp"`
			HostPort string `json:"HostPort"`
		} `json:"PortBindings"`
	} `json:"HostConfig"`
}

// Inspect reads the container's declared environment, image reference and port bindings.
func (m *DockerCLIManager) Inspect(ctx context.Context) (*ContainerInspect, error) {
	run, err := m.runner()
	if err != nil {
		return nil, err
	}
	out, err := run(ctx, "docker", "inspect", m.Container)
	if err != nil {
		return nil, fmt.Errorf("inspect n8n container: %w", err)
	}
	return ParseContainerInspect(out)
}

// ParseContainerInspect parses the `docker inspect <container>` document.
func ParseContainerInspect(out []byte) (*ContainerInspect, error) {
	var docs []dockerInspectDoc
	if err := json.Unmarshal(bytes.TrimSpace(out), &docs); err != nil || len(docs) == 0 {
		return nil, fmt.Errorf("inspect n8n container: unrecognised docker inspect output")
	}
	d := docs[0]
	// The configured reference (tag and digest) identifies what the container was created
	// from; the local image id alone cannot tell a pinned image from a floating tag.
	ins := &ContainerInspect{
		Image: d.Config.Image, Running: d.State.Running, Status: d.State.Status,
		NetworkMode: d.HostConfig.NetworkMode, Env: map[string]string{},
	}
	if ins.Image == "" {
		ins.Image = d.Image
	}
	for _, kv := range d.Config.Env {
		k, v, _ := strings.Cut(kv, "=")
		if _, seen := ins.Env[k]; !seen {
			ins.EnvOrder = append(ins.EnvOrder, k)
		}
		ins.Env[k] = v
	}
	var ports []string
	for p := range d.HostConfig.PortBindings {
		ports = append(ports, p)
	}
	sort.Strings(ports)
	for _, p := range ports {
		for _, b := range d.HostConfig.PortBindings[p] {
			ins.Published = append(ins.Published, PublishedPort{Container: p, HostIP: b.HostIP, HostPort: b.HostPort})
		}
	}
	return ins, nil
}

// ReachURL reports the HTTP status n8n's own runtime observes for a URL, proving what the
// container can reach (used for the daemon's signed-callback listener). A network failure is
// returned as the error text observed inside the container.
func (m *DockerCLIManager) ReachURL(ctx context.Context, target string) (int, string, error) {
	if _, err := url.Parse(target); err != nil {
		return 0, "", err
	}
	const script = `const u=process.argv[1];fetch(u,{signal:AbortSignal.timeout(5000)}).then(r=>{console.log(r.status);}).catch(e=>{console.log('ERR '+(e&&e.cause&&e.cause.code?e.cause.code:e.name));});`
	run, err := m.runner()
	if err != nil {
		return 0, "", err
	}
	out, err := run(ctx, "docker", "exec", m.Container, "node", "-e", script, target)
	if err != nil {
		return 0, "", fmt.Errorf("probe from n8n container: %w", err)
	}
	line := strings.TrimSpace(string(out))
	if strings.HasPrefix(line, "ERR ") {
		return 0, strings.TrimPrefix(line, "ERR "), nil
	}
	var status int
	if _, err := fmt.Sscanf(line, "%d", &status); err != nil {
		return 0, "", fmt.Errorf("probe from n8n container: unrecognised output %q", line)
	}
	return status, "", nil
}

// APIManager verifies an external instance read-only through a scoped Public API key. It can
// never import, publish or execute anything.
type APIManager struct {
	BaseURL string
	APIKey  string
	Client  *http.Client
}

func (m *APIManager) Mode() string { return "api" }

func (m *APIManager) Version(context.Context) (string, error) { return "", ErrVersionUnavailable }

func (m *APIManager) Import(context.Context, string, json.RawMessage) error {
	return ErrReadOnlyManagement
}
func (m *APIManager) Publish(context.Context, string) error   { return ErrReadOnlyManagement }
func (m *APIManager) Unpublish(context.Context, string) error { return ErrReadOnlyManagement }

func (m *APIManager) client() *http.Client {
	if m.Client != nil {
		return m.Client
	}
	return &http.Client{Timeout: 20 * time.Second}
}

func (m *APIManager) get(ctx context.Context, path string) ([]byte, int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(m.BaseURL, "/")+path, nil)
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("X-N8N-API-KEY", m.APIKey)
	resp, err := m.client().Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	return body, resp.StatusCode, err
}

// List follows the Public API cursor. Field selection is applied client side from the ids.
func (m *APIManager) List(ctx context.Context) ([]RemoteWorkflow, error) {
	var list []RemoteWorkflow
	cursor := ""
	for page := 0; page < 40; page++ {
		path := "/api/v1/workflows?limit=250"
		if cursor != "" {
			path += "&cursor=" + url.QueryEscape(cursor)
		}
		body, status, err := m.get(ctx, path)
		if err != nil {
			return nil, fmt.Errorf("list n8n workflows: %w", err)
		}
		if status != http.StatusOK {
			return nil, fmt.Errorf("list n8n workflows: n8n answered %d", status)
		}
		var pageDoc struct {
			Data []struct {
				ID   remoteID `json:"id"`
				Name string   `json:"name"`
			} `json:"data"`
			NextCursor string `json:"nextCursor"`
		}
		if err := json.Unmarshal(body, &pageDoc); err != nil {
			return nil, fmt.Errorf("list n8n workflows: %w", err)
		}
		for _, w := range pageDoc.Data {
			if id := string(w.ID); remoteIDRe.MatchString(id) {
				list = append(list, RemoteWorkflow{ID: id, Name: w.Name})
			}
		}
		if pageDoc.NextCursor == "" {
			return list, nil
		}
		cursor = pageDoc.NextCursor
	}
	return nil, errors.New("list n8n workflows: pagination did not terminate")
}

// remoteID accepts the workflow id as the Public API serialises it: SQLite-backed instances
// report numbers, Postgres-backed ones report uuid strings.
type remoteID string

func (id *remoteID) UnmarshalJSON(b []byte) error {
	var v any
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	if err := dec.Decode(&v); err != nil {
		return err
	}
	switch t := v.(type) {
	case string:
		*id = remoteID(t)
	case json.Number:
		*id = remoteID(t.String())
	default:
		return fmt.Errorf("unexpected workflow id %s", b)
	}
	return nil
}

// Export returns the stored definition of one workflow.
func (m *APIManager) Export(ctx context.Context, id string) (json.RawMessage, error) {
	if err := ValidateRemoteWorkflowID(id); err != nil {
		return nil, err
	}
	body, status, err := m.get(ctx, "/api/v1/workflows/"+id)
	if err != nil {
		return nil, fmt.Errorf("export n8n workflow: %w", err)
	}
	switch status {
	case http.StatusOK:
		var doc struct {
			Data json.RawMessage `json:"data"`
		}
		if err := json.Unmarshal(body, &doc); err != nil || len(doc.Data) == 0 {
			return nil, fmt.Errorf("export n8n workflow: unrecognised response")
		}
		return doc.Data, nil
	case http.StatusNotFound:
		return nil, ErrWorkflowNotFound
	default:
		return nil, fmt.Errorf("export n8n workflow: n8n answered %d", status)
	}
}

// NormalizeManagement maps the configured management mode onto none|docker|api.
func NormalizeManagement(v string) string {
	v = strings.ToLower(strings.TrimSpace(v))
	if v == "" {
		return "none"
	}
	return v
}

// NewWorkflowManager builds the manager selected by cfg; no management means ErrNotManaged.
// The Public API key is read from the environment variable named by api_key_env.
func NewWorkflowManager(cfg config.N8NConfig, runner CommandRunner) (WorkflowManager, error) {
	switch NormalizeManagement(cfg.Management) {
	case "docker":
		if strings.TrimSpace(cfg.ContainerName) == "" {
			return nil, errors.New("n8n management docker requires container_name")
		}
		return &DockerCLIManager{Container: strings.TrimSpace(cfg.ContainerName), Runner: runner}, nil
	case "api":
		return &APIManager{BaseURL: cfg.BaseURL, APIKey: os.Getenv(strings.TrimSpace(cfg.APIKeyEnv))}, nil
	default:
		return nil, ErrNotManaged
	}
}
