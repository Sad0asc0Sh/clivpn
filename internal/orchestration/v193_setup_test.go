package orchestration

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	bundle "clivpn/deploy/n8n"
	"clivpn/internal/config"
)

func TestInstallBundledTemplatesAndKeepCustom(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "n8n")
	res, err := InstallBundledTemplates(dir, false)
	if err != nil {
		t.Fatalf("InstallBundledTemplates initial failed: %v", err)
	}
	if !HasAllBundledTemplates(dir) {
		t.Fatal("HasAllBundledTemplates returned false after install")
	}
	if len(res.Written) != len(bundle.TemplateFiles())+1 { // 4 templates + .env.example
		t.Fatalf("expected %d written files, got %v", len(bundle.TemplateFiles())+1, res.Written)
	}

	// Second install is idempotent.
	res2, err := InstallBundledTemplates(dir, false)
	if err != nil {
		t.Fatalf("InstallBundledTemplates second pass failed: %v", err)
	}
	if len(res2.Current) != len(bundle.TemplateFiles())+1 || len(res2.Written) != 0 {
		t.Fatalf("expected all files current on second pass, got %+v", res2)
	}

	// Operator-modified valid workflow is preserved when overwrite=false, replaced when overwrite=true.
	tplPath := filepath.Join(dir, "incident-notification.json")
	raw, err := os.ReadFile(tplPath)
	if err != nil {
		t.Fatal(err)
	}
	custom := strings.Replace(string(raw), `"CLIVPN Incident Notification"`, `"Custom Incident Notification"`, 1)
	if err := os.WriteFile(tplPath, []byte(custom), 0o644); err != nil {
		t.Fatal(err)
	}
	resKept, err := InstallBundledTemplates(dir, false)
	if err != nil {
		t.Fatalf("InstallBundledTemplates keep custom failed: %v", err)
	}
	if len(resKept.Kept) != 1 || resKept.Kept[0] != "incident-notification.json" {
		t.Fatalf("expected custom template kept, got %+v", resKept)
	}
	afterKeep, _ := os.ReadFile(tplPath)
	if !strings.Contains(string(afterKeep), "Custom Incident Notification") {
		t.Fatal("operator modification was overwritten when overwrite=false")
	}

	resOver, err := InstallBundledTemplates(dir, true)
	if err != nil {
		t.Fatalf("InstallBundledTemplates overwrite failed: %v", err)
	}
	if len(resOver.Updated) != 1 || resOver.Updated[0] != "incident-notification.json" {
		t.Fatalf("expected custom template updated when overwrite=true, got %+v", resOver)
	}

	// Corrupt JSON must still surface validation failure cleanly.
	if err := os.WriteFile(tplPath, []byte(`{"not-valid`), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := InstallBundledTemplates(dir, false); err == nil {
		t.Fatal("expected corrupted template JSON on disk to return validation error")
	}
}

func TestDeployDedicatedLiveProgressTimeoutsAndFailures(t *testing.T) {
	t.Run("ComposeFailureReturnsErrorAndWritesTemplates", func(t *testing.T) {
		dir := t.TempDir()
		var mu sync.Mutex
		var events []string
		runner := func(ctx context.Context, name string, args ...string) ([]byte, error) {
			if _, ok := ctx.Deadline(); !ok {
				t.Error("docker compose runner expected independent timeout deadline on context")
			}
			return []byte("no daemon"), errors.New("exit status 1: docker daemon not running")
		}
		cfg := config.N8NConfig{Enabled: true, BaseURL: DefaultDedicatedBaseURL, AllowInsecureLoopback: true}
		res, err := DeployDedicated(context.Background(), cfg, DeployOptions{
			Dir:              dir,
			Runner:           runner,
			PullStartTimeout: 5 * time.Second,
			ReadyTimeout:     200 * time.Millisecond,
			Progress: func(stage, detail string) {
				mu.Lock()
				events = append(events, stage+":"+detail)
				mu.Unlock()
			},
		})
		if err == nil {
			t.Fatal("expected non-nil error when docker compose fails")
		}
		if res.OK() || res.Started || res.Ready {
			t.Fatalf("expected Started=false Ready=false OK=false, got %+v", res)
		}
		if !HasAllBundledTemplates(dir) {
			t.Fatal("expected DeployDedicated to install bundled templates into deployment dir")
		}
		if len(events) == 0 {
			t.Fatal("expected live progress events during DeployDedicated")
		}
	})

	t.Run("ReadinessTimeoutReturnsErrorAfterStart", func(t *testing.T) {
		dir := t.TempDir()
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusServiceUnavailable)
		}))
		defer srv.Close()

		runner := func(_ context.Context, name string, args ...string) ([]byte, error) {
			return []byte("started"), nil
		}
		cfg := config.N8NConfig{Enabled: true, BaseURL: srv.URL, AllowInsecureLoopback: true}
		res, err := DeployDedicated(context.Background(), cfg, DeployOptions{
			Dir:              dir,
			Runner:           runner,
			HTTPClient:       srv.Client(),
			PullStartTimeout: 5 * time.Second,
			ReadyTimeout:     80 * time.Millisecond,
		})
		if err == nil {
			t.Fatal("expected non-nil error when n8n never becomes ready")
		}
		if !res.Started || res.Ready || res.OK() {
			t.Fatalf("expected Started=true Ready=false OK=false, got %+v", res)
		}
	})
}

func TestRunSetupWorkflowRetriesAndSkipsNonRetryable(t *testing.T) {
	t.Run("TransientImportFailureRecoversOnThirdAttempt", func(t *testing.T) {
		f := newSetupFixture(t)
		var mu sync.Mutex
		var progress []string
		f.d.importErrSeq = map[string][]error{
			"ClivpnIncidentN1": {errors.New("exit status 1: webhook worker restarting"), errors.New("exit status 1: transient import failure")},
		}
		rep := f.run(t, SetupOptions{
			Install:            true,
			WorkflowRetries:    3,
			WorkflowRetryDelay: 5 * time.Millisecond,
			Progress: func(stage, detail string) {
				mu.Lock()
				progress = append(progress, stage+":"+detail)
				mu.Unlock()
			},
		})
		if !rep.OK {
			t.Fatalf("expected transient failure recovery on attempt 3, got workflows=%+v", rep.Workflows)
		}
		w := f.result(t, rep, "incident-notification.json")
		if w.Attempts != 3 {
			t.Fatalf("expected 3 attempts for ClivpnIncidentN1, got %d", w.Attempts)
		}
		joined := strings.Join(progress, "\n")
		if !strings.Contains(joined, "attempt 1/3 failed") || !strings.Contains(joined, "succeeded on attempt 3/3") {
			t.Fatalf("expected retry progress logs, got:\n%s", joined)
		}
	})

	t.Run("ExhaustedRetriesAuditFailure", func(t *testing.T) {
		f := newSetupFixture(t)
		f.d.importErrSeq = map[string][]error{
			"ClivpnAuthDnsRec": {errors.New("busy 1"), errors.New("busy 2"), errors.New("busy 3")},
		}
		rep := f.run(t, SetupOptions{Install: true, WorkflowRetries: 3, WorkflowRetryDelay: 5 * time.Millisecond})
		if rep.OK {
			t.Fatal("expected setup to fail when all 3 attempts fail")
		}
		w := f.result(t, rep, "authorized-dns-recovery.json")
		if w.Attempts != 3 || !strings.Contains(w.Detail, "failed after 3 attempts") {
			t.Fatalf("expected 3 attempts failure detail, got %+v", w)
		}
		if !hasAuditType(auditTypes(t, f.st), "n8n_workflow_failed") {
			t.Fatalf("expected n8n_workflow_failed audit event, got %v", auditTypes(t, f.st))
		}
	})

	t.Run("ForeignConflictNeverRetried", func(t *testing.T) {
		f := newSetupFixture(t)
		f.d.putWorkflow("foreign-1", fakeRemote{
			name:   "CLIVPN Incident Notification",
			raw:    []byte(`{"id":"foreign-1","name":"CLIVPN Incident Notification","active":true,"nodes":[]}`),
			active: true,
		})
		rep := f.run(t, SetupOptions{Install: true, WorkflowRetries: 3, WorkflowRetryDelay: 5 * time.Millisecond})
		if rep.OK {
			t.Fatal("expected foreign conflict failure")
		}
		w := f.result(t, rep, "incident-notification.json")
		if w.State != WorkflowStateForeign || w.Attempts != 1 {
			t.Fatalf("foreign conflict must never retry (want Attempts=1): %+v", w)
		}
	})
}

func TestRunSetupSkipCallbackProbeAndVerifyCallbackReachability(t *testing.T) {
	f := newSetupFixture(t)
	var polls atomic.Int32
	f.d.reachFn = func() string {
		if polls.Add(1) < 2 {
			return "ERR ECONNREFUSED"
		}
		return "200"
	}

	rep := f.run(t, SetupOptions{Install: true, SkipCallbackProbe: true})
	if !rep.OK {
		t.Fatalf("expected setup OK with deferred callback probe: %+v", rep.Steps)
	}
	for _, fd := range rep.Findings {
		if fd.Code == "callback-unreachable" || fd.Code == "callback-probe-failed" {
			t.Fatalf("network callback probe should have been deferred: %+v", fd)
		}
	}
	if polls.Load() != 0 {
		t.Fatalf("expected zero ReachURL calls when SkipCallbackProbe=true, got %d", polls.Load())
	}

	// Simulate service starting up: 1st poll refuses, 2nd returns 200 -> succeeds.
	ok, findings := VerifyCallbackReachability(context.Background(), f.cfg, &DockerCLIManager{
		Container: "clivpn-n8n",
		Runner:    f.d.runner,
	}, 4*time.Second, nil)
	if !ok || len(findings) != 0 {
		t.Fatalf("expected VerifyCallbackReachability success on poll 2, got ok=%v findings=%+v", ok, findings)
	}

	// Unreachable daemon returns callback-unreachable finding.
	f.d.reachFn = func() string { return "ERR ECONNREFUSED" }
	ok2, findings2 := VerifyCallbackReachability(context.Background(), f.cfg, &DockerCLIManager{
		Container: "clivpn-n8n",
		Runner:    f.d.runner,
	}, 200*time.Millisecond, nil)
	if ok2 || len(findings2) == 0 || findings2[0].Code != "callback-unreachable" {
		t.Fatalf("expected callback-unreachable finding, got ok=%v findings=%+v", ok2, findings2)
	}
}

func TestEnsureOwnerAccountLoopbackSecurityAndCredentials(t *testing.T) {
	// 1. Refuse plain non-loopback endpoint.
	if res, err := EnsureOwnerAccount(context.Background(), OwnerSetupOptions{
		BaseURL: "http://203.0.113.10:5678",
	}); err == nil || res.Status != "failed" {
		t.Fatalf("must refuse plain non-loopback URL, got res=%+v err=%v", res, err)
	}

	// 2. Password complexity check.
	pw, err := GenerateOwnerPassword()
	if err != nil {
		t.Fatal(err)
	}
	if err := validateOwnerPassword(pw); err != nil {
		t.Fatalf("generated password rejected by validator: %v", err)
	}

	// 3. Full loopback setup + idempotency + redaction.
	var mu sync.Mutex
	hasOwner := false
	var failSetup bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch r.URL.Path {
		case "/rest/settings":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"data":{"userManagement":{"showSetupOnFirstLoad":` + map[bool]string{true: "false", false: "true"}[hasOwner] + `}}}`))
		case "/rest/owner/setup":
			var body struct {
				Email     string `json:"email"`
				FirstName string `json:"firstName"`
				LastName  string `json:"lastName"`
				Password  string `json:"password"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			if failSetup {
				w.WriteHeader(http.StatusInternalServerError)
				_, _ = w.Write([]byte(`{"message":"boom password=` + body.Password + `"}`))
				return
			}
			if body.Email == "" || body.FirstName == "" || body.LastName == "" || validateOwnerPassword(body.Password) != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			hasOwner = true
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"data":{"id":"owner-1"}}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	// Failure path must leave zero temp files and sanitize password from errors.
	mu.Lock()
	failSetup = true
	mu.Unlock()
	failDir := t.TempDir()
	failCreds := filepath.Join(failDir, "secrets", "owner_credentials")
	_, ferr := EnsureOwnerAccount(context.Background(), OwnerSetupOptions{
		BaseURL:         srv.URL,
		CredentialsFile: failCreds,
		HTTPClient:      srv.Client(),
	})
	if ferr == nil {
		t.Fatal("expected HTTP 500 from /rest/owner/setup to fail")
	}
	if _, serr := os.Stat(failCreds); !os.IsNotExist(serr) {
		t.Fatal("credentials file must not be written when setup fails")
	}
	if matches, _ := filepath.Glob(filepath.Join(failDir, "secrets", ".*")); len(matches) != 0 {
		t.Fatalf("leftover temporary files on setup failure: %v", matches)
	}

	// Happy path creates owner, writes 0600 credentials file, never serializes password.
	mu.Lock()
	failSetup = false
	mu.Unlock()
	okDir := t.TempDir()
	credsPath := filepath.Join(okDir, "secrets", "owner_credentials")
	var events []string
	res, err := EnsureOwnerAccount(context.Background(), OwnerSetupOptions{
		BaseURL:         srv.URL,
		CredentialsFile: credsPath,
		HTTPClient:      srv.Client(),
		Progress: func(stage, detail string) {
			events = append(events, stage+":"+detail)
		},
	})
	if err != nil || res.Status != "created" {
		t.Fatalf("EnsureOwnerAccount failed: res=%+v err=%v", res, err)
	}
	rawCreds, rerr := os.ReadFile(credsPath)
	if rerr != nil {
		t.Fatalf("read owner credentials: %v", rerr)
	}
	if !strings.Contains(string(rawCreds), "email="+DefaultOwnerEmail) || !strings.Contains(string(rawCreds), "password=") {
		t.Fatalf("unexpected credentials file content: %s", string(rawCreds))
	}
	if runtime.GOOS != "windows" {
		info, _ := os.Stat(credsPath)
		if info.Mode().Perm() != 0o600 {
			t.Fatalf("owner credentials must be mode 0600, got %o", info.Mode().Perm())
		}
	}
	var savedPw string
	for _, line := range strings.Split(string(rawCreds), "\n") {
		if strings.HasPrefix(line, "password=") {
			savedPw = strings.TrimPrefix(strings.TrimSpace(line), "password=")
		}
	}
	jsonRes, _ := json.Marshal(res)
	if savedPw == "" || strings.Contains(string(jsonRes), savedPw) || strings.Contains(strings.Join(events, "\n"), savedPw) {
		t.Fatal("owner password must never appear in OwnerSetupResult JSON or progress output")
	}

	// Idempotent rerun detects already_configured and keeps credentials intact.
	res2, err := EnsureOwnerAccount(context.Background(), OwnerSetupOptions{
		BaseURL:         srv.URL,
		CredentialsFile: credsPath,
		HTTPClient:      srv.Client(),
	})
	if err != nil || res2.Status != "already_configured" || res2.CredentialsFile != credsPath {
		t.Fatalf("expected idempotent already_configured, got res=%+v err=%v", res2, err)
	}
}

func hasAuditType(list []string, want string) bool {
	for _, it := range list {
		if it == want {
			return true
		}
	}
	return false
}
