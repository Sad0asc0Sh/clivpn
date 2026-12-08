package orchestration

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	bundle "clivpn/deploy/n8n"
	"clivpn/internal/config"
	"clivpn/internal/storage"
)

const testSecret = "unit-test-shared-signing-secret-0123456789abcdef"

type fakeRemote struct {
	name   string
	raw    []byte
	active bool
}

// fakeDocker simulates the docker CLI surface used by DockerCLIManager and the private n8n
// instance behind it. Its CLI output mirrors n8n 3.4.4 as observed in the real-runtime probes.
type fakeDocker struct {
	mu           sync.Mutex
	env          []string
	image        string
	running      bool
	network      string
	version      string
	reach        string // output of the reach probe run with node inside the container
	workflows    map[string]fakeRemote
	staged       map[string][]byte
	calls        []string
	imports      int
	publishes    int
	importErrSeq map[string][]error
	reachFn      func() string
}

func newFakeDocker() *fakeDocker {
	return &fakeDocker{
		image: bundle.Image, running: true, network: "host", version: bundle.Version, reach: "200",
		workflows: map[string]fakeRemote{}, staged: map[string][]byte{},
		env: []string{
			"PATH=/usr/local/bin:/usr/bin",
			"N8N_BLOCK_ENV_ACCESS_IN_NODE=false",
			"N8N_ENCRYPTION_KEY_FILE=/run/secrets/n8n_encryption_key",
			"N8N_COMMUNITY_PACKAGES_ENABLED=false",
			"N8N_COMMUNITY_PACKAGES_PREVENT_LOADING=true",
			"N8N_PUBLIC_API_DISABLED=true",
			"N8N_LISTEN_ADDRESS=127.0.0.1",
			"N8N_SECURE_COOKIE=false",
			"CLIVPN_N8N_SIGNING_SECRET=" + testSecret,
			"CLIVPN_CALLBACK_URL=http://127.0.0.1:9455/api/v1/n8n/callback",
		},
	}
}

func (f *fakeDocker) setEnv(kv string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.env = append(f.env, kv)
}

func (f *fakeDocker) workflow(id string) fakeRemote {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.workflows[id]
}

func (f *fakeDocker) putWorkflow(id string, w fakeRemote) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.workflows[id] = w
}

func (f *fakeDocker) callCount(prefix string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for _, c := range f.calls {
		if strings.HasPrefix(c, prefix) {
			n++
		}
	}
	return n
}

func (f *fakeDocker) runner(ctx context.Context, name string, args ...string) ([]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if name != "docker" {
		return nil, fmt.Errorf("unexpected command %q", name)
	}
	f.calls = append(f.calls, strings.Join(args, " "))
	switch args[0] {
	case "inspect":
		status := "exited"
		if f.running {
			status = "running"
		}
		doc := map[string]any{
			"Image":      "sha256:deadbeef",
			"Config":     map[string]any{"Image": f.image, "Env": f.env},
			"State":      map[string]any{"Running": f.running, "Status": status},
			"HostConfig": map[string]any{"NetworkMode": f.network, "PortBindings": map[string]any{}},
		}
		return json.Marshal([]any{doc})
	case "cp":
		raw, err := os.ReadFile(args[1])
		if err != nil {
			return nil, err
		}
		_, dst, _ := strings.Cut(args[2], ":")
		f.staged[dst] = raw
		return nil, nil
	case "exec":
		switch args[2] {
		case "n8n":
			return f.n8n(args[3:])
		case "node":
			if f.reachFn != nil {
				return []byte(f.reachFn() + "\n"), nil
			}
			return []byte(f.reach + "\n"), nil
		case "rm":
			delete(f.staged, args[len(args)-1])
			return nil, nil
		}
	}
	return nil, fmt.Errorf("unexpected docker arguments: %v", args)
}

func (f *fakeDocker) n8n(args []string) ([]byte, error) {
	flagValue := func(prefix string) string {
		for _, a := range args[1:] {
			if strings.HasPrefix(a, prefix) {
				return strings.TrimPrefix(a, prefix)
			}
		}
		return ""
	}
	switch args[0] {
	case "--version":
		return []byte(f.version + "\n"), nil
	case "list:workflow":
		ids := make([]string, 0, len(f.workflows))
		for id := range f.workflows {
			ids = append(ids, id)
		}
		sortStrings(ids)
		var b strings.Builder
		for _, id := range ids {
			fmt.Fprintf(&b, "%s|%s\n", id, f.workflows[id].name)
		}
		return []byte(b.String()), nil
	case "export:workflow":
		id := flagValue("--id=")
		w, ok := f.workflows[id]
		if !ok {
			return []byte("No workflows found with specified filters\n"), nil
		}
		// Like the real export, the document reflects the publish state rather than the
		// active flag of the imported definition.
		doc := map[string]json.RawMessage{}
		if err := json.Unmarshal(w.raw, &doc); err != nil {
			return nil, err
		}
		doc["active"], _ = json.Marshal(w.active)
		doc["updatedAt"], _ = json.Marshal("2026-12-05T09:15:21.031Z")
		exported, err := json.Marshal([]map[string]json.RawMessage{doc})
		return exported, err
	case "import:workflow":
		path := flagValue("--input=")
		raw, ok := f.staged[path]
		if !ok {
			return nil, fmt.Errorf("ENOENT: no such file, open '%s'", path)
		}
		var doc struct {
			ID string `json:"id"`
		}
		if err := json.Unmarshal(raw, &doc); err != nil {
			return nil, err
		}
		if seq := f.importErrSeq[doc.ID]; len(seq) > 0 {
			err := seq[0]
			f.importErrSeq[doc.ID] = seq[1:]
			return nil, err
		}
		name, _ := WorkflowName(raw)
		f.workflows[doc.ID] = fakeRemote{name: name, raw: raw}
		f.imports++
		return []byte("Importing 1 workflows...\nSuccessfully imported 1 workflow.\n"), nil
	case "publish:workflow", "unpublish:workflow":
		id := flagValue("--id=")
		w, ok := f.workflows[id]
		if !ok {
			return []byte(fmt.Sprintf("%s: %s (current version)\nWorkflow \"%s\" not found.\n", args[0], id, id)), nil
		}
		w.active = args[0] == "publish:workflow"
		f.workflows[id] = w
		if w.active {
			f.publishes++
		}
		return []byte(fmt.Sprintf("%s: %s (current version)\n", args[0], id)), nil
	}
	return nil, fmt.Errorf("unexpected n8n command %v", args)
}

func sortStrings(s []string) {
	for i := 1; i < len(s); i++ {
		for j := i; j > 0 && s[j] < s[j-1]; j-- {
			s[j], s[j-1] = s[j-1], s[j]
		}
	}
}

func webhookPaths(raw []byte) []string {
	var doc struct {
		Nodes []struct {
			Type       string `json:"type"`
			Parameters struct {
				Path string `json:"path"`
			} `json:"parameters"`
		} `json:"nodes"`
	}
	_ = json.Unmarshal(raw, &doc)
	var out []string
	for _, n := range doc.Nodes {
		if strings.HasSuffix(n.Type, ".webhook") && n.Parameters.Path != "" {
			out = append(out, n.Parameters.Path)
		}
	}
	return out
}

// newFakeN8NHTTP serves the HTTP surface of n8n: health, the settings probe and production
// webhooks (a published workflow answers with an error, an unknown path with 404).
func newFakeN8NHTTP(d *fakeDocker) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/healthz":
			_, _ = w.Write([]byte(`{"status":"ok"}`))
		case r.URL.Path == "/rest/settings":
			_, _ = w.Write([]byte(`{"data":{"userManagement":{"showSetupOnFirstLoad":false}}}`))
		case strings.HasPrefix(r.URL.Path, "/webhook/"):
			path := strings.TrimPrefix(r.URL.Path, "/webhook/")
			d.mu.Lock()
			defer d.mu.Unlock()
			for _, wf := range d.workflows {
				if !wf.active {
					continue
				}
				for _, p := range webhookPaths(wf.raw) {
					if p == path {
						w.WriteHeader(http.StatusInternalServerError)
						_, _ = w.Write([]byte(`{"message":"Error in workflow"}`))
						return
					}
				}
			}
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"message":"The requested webhook is not registered."}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
}

func testN8NConfig(base string) config.N8NConfig {
	return config.N8NConfig{
		Enabled: true, BaseURL: base, AllowInsecureLoopback: true, SigningSecret: testSecret,
		Management: "docker", ContainerName: "clivpn-n8n", MinSupportedVersion: bundle.Version,
	}
}

type setupFixture struct {
	d   *fakeDocker
	srv *httptest.Server
	st  *storage.Store
	cfg config.N8NConfig
	mgr *DockerCLIManager
}

func newSetupFixture(t *testing.T) *setupFixture {
	t.Helper()
	d := newFakeDocker()
	srv := newFakeN8NHTTP(d)
	t.Cleanup(srv.Close)
	f := &setupFixture{d: d, srv: srv, st: openTestStore(t), cfg: testN8NConfig(srv.URL)}
	f.cfg.AllowInsecureLoopback = true
	f.mgr = &DockerCLIManager{Container: "clivpn-n8n", Runner: d.runner}
	return f
}

func (f *setupFixture) run(t *testing.T, opts SetupOptions) SetupReport {
	t.Helper()
	if opts.HTTPClient == nil {
		opts.HTTPClient = f.srv.Client()
	}
	if opts.Now == nil {
		fixed := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)
		opts.Now = func() time.Time { return fixed }
	}
	if opts.RegistrationWait <= 0 {
		opts.RegistrationWait = 3 * time.Second
	}
	if opts.ReadyWait <= 0 {
		opts.ReadyWait = 3 * time.Second
	}
	if opts.WorkflowRetryDelay <= 0 {
		opts.WorkflowRetryDelay = 5 * time.Millisecond
	}
	if opts.WorkflowTimeout <= 0 {
		opts.WorkflowTimeout = 10 * time.Second
	}
	return RunSetup(context.Background(), f.cfg, f.st, f.mgr, opts)
}

func (f *setupFixture) result(t *testing.T, rep SetupReport, file string) WorkflowSetupResult {
	t.Helper()
	for _, w := range rep.Workflows {
		if w.File == file {
			return w
		}
	}
	t.Fatalf("workflow %s missing from the report: %+v", file, rep.Workflows)
	return WorkflowSetupResult{}
}

func auditTypes(t *testing.T, st *storage.Store) []string {
	t.Helper()
	events, err := st.ListAutomationAuditEvents(200)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range events {
		out = append(out, e.EventType)
	}
	return out
}

func TestRunSetupInstallsIdempotentlyAndVerifies(t *testing.T) {
	f := newSetupFixture(t)
	templates, err := LoadWorkflowTemplates("")
	if err != nil {
		t.Fatal(err)
	}

	first := f.run(t, SetupOptions{Install: true, Actor: "admin:1"})
	if !first.OK || !first.Changed || first.Version != bundle.Version {
		t.Fatalf("first install must succeed: ok=%v changed=%v steps=%+v workflows=%+v findings=%+v",
			first.OK, first.Changed, first.Steps, first.Workflows, first.Findings)
	}
	for _, tpl := range templates {
		w := f.result(t, first, tpl.File)
		if w.State != WorkflowStateCurrent || w.Action != "installed" || !w.Published || !w.Registered || w.RemoteID != tpl.ID {
			t.Fatalf("workflow %s: %+v", tpl.File, w)
		}
		// Identity and revision are proven by reading the definition back.
		if got := f.d.workflow(tpl.ID); string(got.raw) != string(tpl.Raw) || !got.active {
			t.Fatalf("remote copy of %s must equal the bundled definition and be published", tpl.File)
		}
		if f.d.callCount("exec clivpn-n8n n8n publish:workflow --id=") != 4 {
			t.Fatalf("each workflow must be published exactly once, calls=%v", f.d.calls)
		}
	}
	if f.d.imports != 4 || len(f.d.staged) != 0 {
		t.Fatalf("expected 4 imports and no leftover staged files: imports=%d staged=%v", f.d.imports, f.d.staged)
	}
	installed, err := f.st.ListN8NInstalledWorkflows()
	if err != nil || len(installed) != 4 {
		t.Fatalf("installation records: %v %d", err, len(installed))
	}
	for _, rec := range installed {
		if rec.InstalledBy != "admin:1" || rec.Published != true || rec.Checksum == "" {
			t.Fatalf("installation record incomplete: %+v", rec)
		}
	}
	if types := auditTypes(t, f.st); len(types) != 4 || types[0] != "n8n_workflow_installed" {
		t.Fatalf("every install must be audited: %v", types)
	}

	// A second run is a no-op: nothing imported, nothing published.
	second := f.run(t, SetupOptions{Install: true, Actor: "admin:1"})
	if !second.OK || second.Changed || f.d.imports != 4 || f.d.publishes != 4 {
		t.Fatalf("second install must change nothing: ok=%v changed=%v imports=%d publishes=%d steps=%+v",
			second.OK, second.Changed, f.d.imports, f.d.publishes, second.Steps)
	}
	for _, w := range second.Workflows {
		if w.State != WorkflowStateCurrent || w.Action != "" || !w.Registered {
			t.Fatalf("steady state reported as %+v", w)
		}
	}

	// A read-only run verifies without touching anything.
	before := len(f.d.calls)
	verify := f.run(t, SetupOptions{})
	if !verify.OK || verify.Changed || verify.InstallRequested {
		t.Fatalf("read-only verification: %+v", verify)
	}
	for _, c := range f.d.calls[before:] {
		if strings.Contains(c, "import:workflow") || strings.Contains(c, "publish:workflow") {
			t.Fatalf("read-only run must not change workflows: %s", c)
		}
	}
}

func TestRunSetupReportsDriftAndOnlyOverwritesWhenAsked(t *testing.T) {
	f := newSetupFixture(t)
	if rep := f.run(t, SetupOptions{Install: true}); !rep.OK {
		t.Fatalf("install: %+v", rep.Steps)
	}
	const file = "authorized-dns-recovery.json"
	// Someone edits the workflow in the n8n editor after CLIVPN installed it.
	edited := editWorkflow(f.d.workflow("ClivpnAuthDnsRec").raw, "edited by hand")
	f.d.putWorkflow("ClivpnAuthDnsRec", fakeRemote{name: "CLIVPN Authorized DNS Recovery", raw: edited, active: true})

	seen := f.run(t, SetupOptions{Install: true})
	w := f.result(t, seen, file)
	if w.State != WorkflowStateDrift || !w.NeedsAttention || seen.OK || seen.Changed {
		t.Fatalf("drift must be reported and left untouched: %+v ok=%v", w, seen.OK)
	}
	if got := string(f.d.workflow("ClivpnAuthDnsRec").raw); got != string(edited) {
		t.Fatal("a drifted workflow must not be overwritten without the operator flag")
	}

	over := f.run(t, SetupOptions{Install: true, OverwriteDrift: true})
	w = f.result(t, over, file)
	if w.State != WorkflowStateCurrent || w.Action != "replaced" || !over.OK || !over.Changed {
		t.Fatalf("explicit overwrite must converge the workflow: %+v", w)
	}
	// The other workflows are untouched by the overwrite.
	if f.result(t, over, "incident-notification.json").Action != "" {
		t.Fatal("only the drifted workflow may change")
	}
	var types []string
	for _, ty := range auditTypes(t, f.st) {
		types = append(types, ty)
	}
	joined := strings.Join(types, ",")
	if !strings.Contains(joined, "n8n_workflow_drift") || !strings.Contains(joined, "n8n_workflow_replaced") {
		t.Fatalf("drift and replacement must be audited: %v", types)
	}
}

func TestRunSetupUpgradesWhenTheBundledTemplateMovesOn(t *testing.T) {
	f := newSetupFixture(t)
	if rep := f.run(t, SetupOptions{Install: true}); !rep.OK {
		t.Fatalf("install: %+v", rep.Steps)
	}
	// The remote copy is exactly what an earlier release installed, while the bundled
	// template has moved on: the registry remembers that older definition.
	const remoteID = "ClivpnRcvryVer01"
	older := editWorkflow(f.d.workflow(remoteID).raw, "previous release")
	f.d.putWorkflow(remoteID, fakeRemote{name: "CLIVPN Recovery Verification", raw: older, active: true})
	installed, _ := f.st.ListN8NInstalledWorkflows()
	for _, rec := range installed {
		if rec.Name == "CLIVPN Recovery Verification" {
			rec.Checksum = mustChecksum(older)
			if err := f.st.UpsertN8NInstalledWorkflow(rec); err != nil {
				t.Fatal(err)
			}
		}
	}
	rep := f.run(t, SetupOptions{Install: true})
	w := f.result(t, rep, "recovery-verification.json")
	if w.State != WorkflowStateCurrent || w.Action != "updated" || !rep.OK || !rep.Changed {
		t.Fatalf("an untouched older copy is upgraded in place: %+v", w)
	}
	if f.result(t, rep, "recovery-failure-report.json").Action != "" {
		t.Fatal("unchanged workflows must not be re-imported")
	}
}

func TestRunSetupAdoptsLegacyWorkflowInPlace(t *testing.T) {
	f := newSetupFixture(t)
	templates, _ := LoadWorkflowTemplates("")
	var incident WorkflowTemplate
	for _, tpl := range templates {
		if tpl.File == "incident-notification.json" {
			incident = tpl
		}
	}
	// v1.8 imported by name only and created a new numeric id on every run.
	older, _ := WithWorkflowID(incident.Raw, "7")
	older = editWorkflow(older, "v1.8 definition")
	extra := editWorkflow(older, "second v1.8 copy")
	f.d.putWorkflow("7", fakeRemote{name: incident.Name, raw: older, active: true})
	f.d.putWorkflow("9", fakeRemote{name: incident.Name, raw: extra, active: true})

	rep := f.run(t, SetupOptions{Install: true})
	w := f.result(t, rep, "incident-notification.json")
	if w.State != WorkflowStateCurrent || w.RemoteID != "7" || !rep.OK {
		t.Fatalf("legacy workflow must be upgraded in place: %+v", w)
	}
	if got := f.d.workflow("7"); got.name != incident.Name || mustChecksum(got.raw) != incident.Checksum || !got.active {
		t.Fatal("the legacy copy must now carry the bundled definition and stay published")
	}
	if dup := f.d.workflow("9"); dup.active {
		t.Fatal("a duplicate legacy copy must be unpublished")
	}
	if _, exists := f.d.workflows[incident.ID]; exists {
		t.Fatal("adopting a legacy copy must not create a second workflow")
	}
	installed, _ := f.st.ListN8NInstalledWorkflows()
	for _, rec := range installed {
		if rec.Name == incident.Name && rec.RemoteID != "7" {
			t.Fatalf("registry must remember the adopted identity: %+v", rec)
		}
	}
}

func TestRunSetupNeverTouchesForeignWorkflow(t *testing.T) {
	f := newSetupFixture(t)
	foreign := []byte(`{"id":"5","name":"CLIVPN Incident Notification","active":true,"nodes":[],"connections":{},"settings":{},"tags":[{"name":"team-a"}]}`)
	f.d.putWorkflow("5", fakeRemote{name: "CLIVPN Incident Notification", raw: foreign, active: true})

	rep := f.run(t, SetupOptions{Install: true})
	w := f.result(t, rep, "incident-notification.json")
	if w.State != WorkflowStateForeign || !w.NeedsAttention || rep.OK {
		t.Fatalf("a same-name workflow without CLIVPN provenance is a conflict: %+v", w)
	}
	if got := string(f.d.workflow("5").raw); got != string(foreign) || !f.d.workflow("5").active {
		t.Fatal("a foreign workflow must never be modified or unpublished")
	}
	if f.result(t, rep, "recovery-verification.json").Action != "installed" {
		t.Fatal("unrelated workflows must still install")
	}
	if _, exists := f.d.workflows["ClivpnIncidentN1"]; exists {
		t.Fatal("no workflow may be installed under a name a foreign workflow already uses")
	}
}

func TestRunSetupBlocksEveryChangeOnRequiredFinding(t *testing.T) {
	f := newSetupFixture(t)
	f.d.setEnv("N8N_ENCRYPTION_KEY=plaintext-key-that-must-stay-private")

	rep := f.run(t, SetupOptions{Install: true})
	if rep.OK || rep.Changed || f.d.imports != 0 || len(f.d.workflows) != 0 {
		t.Fatalf("a required finding must block every change: ok=%v changed=%v", rep.OK, rep.Changed)
	}
	var security, workflows SetupStep
	for _, s := range rep.Steps {
		switch s.ID {
		case "security":
			security = s
		case "workflows":
			workflows = s
		}
	}
	if security.Status != StepFail || workflows.Status != StepSkipped {
		t.Fatalf("steps: security=%+v workflows=%+v", security, workflows)
	}
	for _, finding := range rep.Findings {
		if strings.Contains(finding.Message, "plaintext-key") || strings.Contains(finding.Message, testSecret) {
			t.Fatalf("findings must name variables, never values: %q", finding.Message)
		}
	}
	if !hasSeverity(rep.Findings, FindingRequired) {
		t.Fatal("an exposed encryption key is a required finding")
	}
}

func TestRunSetupDetectsMismatchedSharedSecretWithoutRevealingIt(t *testing.T) {
	f := newSetupFixture(t)
	f.d.setEnv("CLIVPN_N8N_SIGNING_SECRET=another-shared-secret-0123456789abcdef-value")
	rep := f.run(t, SetupOptions{Install: true})
	if rep.OK || f.d.imports != 0 {
		t.Fatalf("a mismatched signing secret must block installation: %+v", rep.Steps)
	}
	for _, finding := range rep.Findings {
		if finding.Code == "signing-secret-mismatch" && strings.Contains(finding.Message, "another-shared-secret") {
			t.Fatal("the mismatch finding must not reveal either secret")
		}
	}
}

func TestReviewContainerFindings(t *testing.T) {
	base := func() *ContainerInspect {
		ins, err := ParseContainerInspect([]byte(`[{"Image":"sha256:abc","Config":{"Image":"` + bundle.Image + `","Env":[
			"PATH=/usr/bin","N8N_BLOCK_ENV_ACCESS_IN_NODE=false","N8N_ENCRYPTION_KEY_FILE=/run/secrets/k",
			"N8N_COMMUNITY_PACKAGES_ENABLED=false","N8N_PUBLIC_API_DISABLED=true","N8N_LISTEN_ADDRESS=127.0.0.1",
			"CLIVPN_N8N_SIGNING_SECRET=x"]},"State":{"Running":true,"Status":"running"},
			"HostConfig":{"NetworkMode":"host","PortBindings":{}}}]`))
		if err != nil {
			t.Fatal(err)
		}
		return ins
	}
	codes := func(findings []SetupFinding) string {
		var out []string
		for _, f := range findings {
			out = append(out, f.Severity+":"+f.Code)
		}
		return strings.Join(out, ",")
	}
	if got := codes(ReviewContainer(base())); got != "" {
		t.Fatalf("the hardened reference container must produce no finding: %s", got)
	}

	blocked := base()
	delete(blocked.Env, "N8N_BLOCK_ENV_ACCESS_IN_NODE")
	if !hasSeverity(ReviewContainer(blocked), FindingRequired) {
		t.Fatal("blocked env access is required for the bundled workflows and must fail the review")
	}
	plain := base()
	plain.Env["N8N_ENCRYPTION_KEY"] = "k"
	plain.EnvOrder = append(plain.EnvOrder, "N8N_ENCRYPTION_KEY", "N8N_RUNNERS_AUTH_TOKEN", "DB_POSTGRESDB_PASSWORD_FILE")
	plain.Env["N8N_RUNNERS_AUTH_TOKEN"] = "t"
	plain.Env["DB_POSTGRESDB_PASSWORD_FILE"] = "/run/secrets/db"
	findings := ReviewContainer(plain)
	if !hasSeverity(findings, FindingRequired) || !strings.Contains(codes(findings), "secrets-in-env") {
		t.Fatalf("plaintext encryption key and secret-bearing variables are required findings: %s", codes(findings))
	}
	var names string
	for _, f := range findings {
		if f.Code == "secrets-in-env" {
			names = f.Message
		}
	}
	if !strings.Contains(names, "N8N_RUNNERS_AUTH_TOKEN") || strings.Contains(names, "_FILE") || strings.Contains(names, `"t"`) {
		t.Fatalf("only the exposed variable names are named: %q", names)
	}

	exposed := base()
	exposed.NetworkMode = "bridge"
	exposed.Published = []PublishedPort{{Container: "5678/tcp", HostIP: "0.0.0.0", HostPort: "5678"}}
	if !strings.Contains(codes(ReviewContainer(exposed)), "admin-interface-exposed") {
		t.Fatal("a publicly bound editor port must be reported")
	}
	stopped := base()
	stopped.Running = false
	if !hasSeverity(ReviewContainer(stopped), FindingRequired) {
		t.Fatal("a stopped container must be a required finding")
	}
}

func TestRunSetupFlagsUnreachableCallbackListener(t *testing.T) {
	f := newSetupFixture(t)
	f.d.reach = "ERR ECONNREFUSED"
	rep := f.run(t, SetupOptions{Install: true})
	var found bool
	for _, finding := range rep.Findings {
		if finding.Code == "callback-unreachable" {
			found = true
		}
	}
	if !found {
		t.Fatalf("an unreachable callback listener must be reported: %+v", rep.Findings)
	}
	// It is a warning, not a blocker: workflows can be installed before the daemon runs.
	if !rep.OK || !rep.Changed {
		t.Fatalf("an unreachable listener must not block installation: ok=%v", rep.OK)
	}
}

func TestRunSetupRefusesOlderAndUnvalidatedVersions(t *testing.T) {
	f := newSetupFixture(t)
	f.d.version = "1.95.3"
	if rep := f.run(t, SetupOptions{Install: true}); rep.OK || f.d.imports != 0 {
		t.Fatal("an instance below the reviewed baseline must be refused")
	}
	f.d.version = "9.0.0"
	rep := f.run(t, SetupOptions{Install: true})
	if !rep.OK {
		t.Fatalf("a newer release is allowed: %+v", rep.Steps)
	}
	var versionStep SetupStep
	for _, s := range rep.Steps {
		if s.ID == "version" {
			versionStep = s
		}
	}
	if versionStep.Status != StepWarn || !strings.Contains(versionStep.Detail, "validated against n8n 3.4.4") {
		t.Fatalf("an unvalidated release line must be flagged: %+v", versionStep)
	}
}

func TestAPIManagerIsReadOnly(t *testing.T) {
	template, err := bundle.Template("incident-notification.json")
	if err != nil {
		t.Fatal(err)
	}
	var gotKey string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotKey = r.Header.Get("X-N8N-API-KEY")
		switch r.URL.Path {
		case "/api/v1/workflows":
			_, _ = w.Write([]byte(`{"data":[{"id":"ClivpnIncidentN1","name":"CLIVPN Incident Notification"},{"id":5,"name":"Other"}],"nextCursor":null}`))
		case "/api/v1/workflows/ClivpnIncidentN1":
			_, _ = w.Write([]byte(`{"data":` + string(template) + `}`))
		case "/healthz":
			_, _ = w.Write([]byte(`{"status":"ok"}`))
		case "/rest/settings":
			w.WriteHeader(http.StatusUnauthorized)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	mgr := &APIManager{BaseURL: srv.URL, APIKey: "scoped-key", Client: srv.Client()}
	for name, call := range map[string]func() error{
		"Import":    func() error { return mgr.Import(context.Background(), "ClivpnIncidentN1", template) },
		"Publish":   func() error { return mgr.Publish(context.Background(), "ClivpnIncidentN1") },
		"Unpublish": func() error { return mgr.Unpublish(context.Background(), "ClivpnIncidentN1") },
	} {
		if err := call(); !errors.Is(err, ErrReadOnlyManagement) {
			t.Fatalf("%s through the Public API must be refused: %v", name, err)
		}
	}
	list, err := mgr.List(context.Background())
	if err != nil || len(list) != 2 || list[0].ID != "ClivpnIncidentN1" || list[1].ID != "5" || gotKey != "scoped-key" {
		t.Fatalf("list: %v %+v key=%q", err, list, gotKey)
	}
	raw, err := mgr.Export(context.Background(), "ClivpnIncidentN1")
	if err != nil {
		t.Fatal(err)
	}
	if sum, _ := DefinitionChecksum(raw); sum != mustChecksum(template) {
		t.Fatal("export must round-trip the stored definition")
	}
	if _, err := mgr.Export(context.Background(), "DoesNotExist001"); !errors.Is(err, ErrWorkflowNotFound) {
		t.Fatalf("unknown workflow: %v", err)
	}
	if _, err := mgr.Version(context.Background()); !errors.Is(err, ErrVersionUnavailable) {
		t.Fatal("the Public API does not expose the version")
	}

	// Read-only verification of an external instance: one workflow present, three missing.
	f := newSetupFixture(t)
	cfg := f.cfg
	cfg.Management, cfg.ServerVersion = "api", bundle.Version
	st := openTestStore(t)
	rep := RunSetup(context.Background(), cfg, st, mgr, SetupOptions{Install: true, HTTPClient: srv.Client()})
	if rep.OK || rep.Changed || rep.Mode != "api" {
		t.Fatalf("api management must verify read-only and report what is missing: %+v", rep.Steps)
	}
	if w := f.result(t, rep, "incident-notification.json"); w.State != WorkflowStateCurrent {
		t.Fatalf("present workflow: %+v", w)
	}
	if w := f.result(t, rep, "recovery-verification.json"); w.State != WorkflowStateMissing || !w.NeedsAttention {
		t.Fatalf("missing workflow: %+v", w)
	}

	// Without a declared version the review refuses to guess.
	cfg.ServerVersion = ""
	if rep := RunSetup(context.Background(), cfg, st, mgr, SetupOptions{Install: true, HTTPClient: srv.Client()}); rep.OK {
		t.Fatal("api management without server_version must not pass")
	}
}

func mustChecksum(raw []byte) string {
	sum, err := DefinitionChecksum(raw)
	if err != nil {
		panic(err)
	}
	return sum
}

func editWorkflow(raw []byte, marker string) []byte {
	var doc map[string]any
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.UseNumber()
	if err := dec.Decode(&doc); err != nil {
		panic(err)
	}
	nodes, _ := doc["nodes"].([]any)
	if len(nodes) == 0 {
		panic("no nodes")
	}
	node, _ := nodes[0].(map[string]any)
	node["name"] = marker
	out, _ := json.Marshal(doc)
	return out
}

func TestDefinitionChecksumIgnoresBookkeepingOnly(t *testing.T) {
	template, _ := bundle.Template("recovery-failure-report.json")
	base := mustChecksum(template)
	reordered := `{"tags":` + tagsWithBookkeepingJSON(template) + `,"active":true,"activeVersionId":"abc",
		"updatedAt":"2026-12-05T09:15:21.031Z","versionCounter":3,"staticData":null,"name":"CLIVPN Recovery Failure Report",
		"nodes":` + nodesJSON(template) + `,"connections":` + connectionsJSON(template) + `,"settings":{"executionOrder":"v1"},"pinData":{}}`
	if got := mustChecksum([]byte(reordered)); got != base {
		t.Fatalf("n8n export bookkeeping must not change the checksum: %s vs %s", got, base)
	}
	if got := mustChecksum(editWorkflow(template, "edited")); got == base {
		t.Fatal("a behavioural change must change the checksum")
	}
}

func tagsWithBookkeepingJSON(raw []byte) string {
	var doc map[string]any
	_ = json.Unmarshal(raw, &doc)
	tags, _ := doc["tags"].([]any)
	out := make([]map[string]any, 0, len(tags))
	for i := len(tags) - 1; i >= 0; i-- { // reverse order + bookkeeping metadata
		name := ""
		switch tv := tags[i].(type) {
		case string:
			name = tv
		case map[string]any:
			name, _ = tv["name"].(string)
		}
		if name != "" {
			out = append(out, map[string]any{
				"id":        fmt.Sprintf("tag-%d", i),
				"name":      name,
				"createdAt": "2026-12-05T09:15:21.035Z",
			})
		}
	}
	b, _ := json.Marshal(out)
	return string(b)
}

func nodesJSON(raw []byte) string {
	var doc map[string]json.RawMessage
	_ = json.Unmarshal(raw, &doc)
	return string(doc["nodes"])
}

func connectionsJSON(raw []byte) string {
	var doc map[string]json.RawMessage
	_ = json.Unmarshal(raw, &doc)
	return string(doc["connections"])
}

func TestWithWorkflowIDAndValidation(t *testing.T) {
	template, _ := bundle.Template("incident-notification.json")
	out, err := WithWorkflowID(template, "7")
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		ID string `json:"id"`
	}
	if json.Unmarshal(out, &doc) != nil || doc.ID != "7" {
		t.Fatal("the id must be rewritten for in-place legacy upgrades")
	}
	for _, bad := range []string{"", "../etc", "a b", "x;rm", "../../tmp", strings.Repeat("a", 65)} {
		if err := ValidateRemoteWorkflowID(bad); err == nil {
			t.Fatalf("%q must be rejected as a workflow id", bad)
		}
	}
	if !HasCLIVPNTag(template) || HasCLIVPNTag([]byte(`{"name":"x","tags":[{"name":"team-a"}]}`)) {
		t.Fatal("provenance is the clivpn-v* tag")
	}
}

func TestWebhookRegisteredDistinguishesUnknownWebhooks(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/webhook/known" {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()
	ok, err := WebhookRegistered(context.Background(), srv.Client(), srv.URL, "/webhook/known")
	if err != nil || !ok {
		t.Fatalf("a rejecting workflow is registered: %v %v", ok, err)
	}
	ok, err = WebhookRegistered(context.Background(), srv.Client(), srv.URL, "/webhook/unknown")
	if err != nil || ok {
		t.Fatalf("an unknown webhook is not registered: %v %v", ok, err)
	}
}

func TestDeployDedicatedWritesSecretsAndStartsCompose(t *testing.T) {
	dir := t.TempDir()
	var mu sync.Mutex
	var calls []string
	healthy := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if healthy {
			_, _ = w.Write([]byte(`{"status":"ok"}`))
			return
		}
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer srv.Close()
	runner := func(_ context.Context, name string, args ...string) ([]byte, error) {
		mu.Lock()
		defer mu.Unlock()
		calls = append(calls, strings.Join(append([]string{name}, args...), " "))
		if strings.Contains(calls[len(calls)-1], "up -d") {
			healthy = true // the instance answers once compose has started it
		}
		return nil, nil
	}
	cfg := config.N8NConfig{Enabled: true, BaseURL: srv.URL, AllowInsecureLoopback: true,
		Management: "docker", ContainerName: "clivpn-n8n", CallbackListen: "127.0.0.1:9455"}

	res, err := DeployDedicated(context.Background(), cfg, DeployOptions{Dir: dir, Runner: runner, HTTPClient: srv.Client()})
	if err != nil {
		t.Fatal(err)
	}
	if !res.Started || !res.ComposeFileWritten || !res.EncryptionKeyGenerated || len(res.SigningSecret) != 64 {
		t.Fatalf("deployment result: %+v steps=%+v", res, res.Steps)
	}
	composeOnDisk, _ := os.ReadFile(filepath.Join(dir, "docker-compose.yml"))
	bundled, _ := bundle.Compose()
	if normalizeNewlines(composeOnDisk) != normalizeNewlines(bundled) {
		t.Fatal("the bundled compose file must be deployed unchanged")
	}
	envRaw, err := os.ReadFile(filepath.Join(dir, ".env"))
	if err != nil {
		t.Fatal(err)
	}
	env := string(envRaw)
	if !strings.Contains(env, "CLIVPN_N8N_SIGNING_SECRET="+res.SigningSecret) ||
		!strings.Contains(env, "CLIVPN_CALLBACK_URL=http://127.0.0.1:9455/api/v1/n8n/callback") {
		t.Fatalf(".env must share the signing secret and the callback URL: %q", env)
	}
	if strings.Contains(env, "replace-with") {
		t.Fatal("placeholder secrets must never be deployed")
	}
	if runtime.GOOS != "windows" {
		if mode(t, filepath.Join(dir, ".env")) != 0o600 || mode(t, filepath.Join(dir, "secrets", "encryption_key")) != 0o600 {
			t.Fatal("secrets must be written owner-only")
		}
	}
	if len(calls) != 1 || !strings.HasPrefix(calls[0], "docker compose -f ") || !strings.HasSuffix(calls[0], "up -d") {
		t.Fatalf("exactly one compose start is expected: %v", calls)
	}

	// A second deployment keeps the encryption key, the custom compose file and the secret.
	custom := []byte("services:\n  n8n:\n    image: custom\n")
	if err := os.WriteFile(filepath.Join(dir, "docker-compose.yml"), custom, 0o600); err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(dir, "secrets", "encryption_key")
	keyBefore, _ := os.ReadFile(keyPath)
	cfg.SigningSecret = testSecret
	res, err = DeployDedicated(context.Background(), cfg, DeployOptions{Dir: dir, Runner: runner, HTTPClient: srv.Client()})
	if err != nil {
		t.Fatal(err)
	}
	if res.EncryptionKeyGenerated || res.ComposeFileWritten || !res.ComposeFileKept || res.SigningSecret != "" {
		t.Fatalf("existing material must be kept: %+v", res)
	}
	keyAfter, _ := os.ReadFile(keyPath)
	if string(keyAfter) != string(keyBefore) {
		t.Fatal("an existing encryption key must never be replaced")
	}
	kept, _ := os.ReadFile(filepath.Join(dir, "docker-compose.yml"))
	if string(kept) != string(custom) {
		t.Fatal("an operator-customised compose file must never be replaced")
	}
	envRaw, _ = os.ReadFile(filepath.Join(dir, ".env"))
	if !strings.Contains(string(envRaw), "CLIVPN_N8N_SIGNING_SECRET="+testSecret) {
		t.Fatal(".env must carry the configured signing secret")
	}
}

func normalizeNewlines(b []byte) string { return strings.ReplaceAll(string(b), "\r\n", "\n") }

func mode(t *testing.T, path string) os.FileMode {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	return info.Mode().Perm()
}
