//go:build n8nintegration

package automation

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	bundle "clivpn/deploy/n8n"
	"clivpn/internal/ai"
	"clivpn/internal/config"
	"clivpn/internal/dnsmanager"
	"clivpn/internal/orchestration"
	"clivpn/internal/storage"
)

func freeTCPPort(t *testing.T, bindAddr string) int {
	t.Helper()
	ln, err := net.Listen("tcp", bindAddr)
	if err != nil {
		t.Fatalf("listen %s: %v", bindAddr, err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return port
}

// envProbeWorkflow reports, from inside workflow code, which environment variables are
// readable. It carries a webhookId, without which n8n 3.x never registers a webhook.
const envProbeWorkflow = `{
  "id": "ClivpnEnvProbeIT",
  "name": "CLIVPN Integration Env Isolation Probe",
  "active": false,
  "nodes": [
    {"parameters": {"httpMethod": "GET", "path": "clivpn/it-env-probe", "responseMode": "responseNode", "options": {}},
     "id": "e0000001-1111-4111-8111-000000000001", "name": "Probe Webhook", "type": "n8n-nodes-base.webhook",
     "typeVersion": 2, "position": [220, 300], "webhookId": "clivpn-it-env-probe"},
    {"parameters": {"jsCode": "const names = ['CLIVPN_N8N_SIGNING_SECRET', 'N8N_ENCRYPTION_KEY']; const out = {}; for (const n of names) { out[n] = ($env[n] === undefined || $env[n] === null) ? 'UNDEFINED' : 'READABLE'; } return [{ json: out }];"},
     "id": "e0000001-1111-4111-8111-000000000002", "name": "Probe Env", "type": "n8n-nodes-base.code",
     "typeVersion": 2, "position": [480, 300]},
    {"parameters": {"respondWith": "json", "responseBody": "={{ JSON.stringify($json) }}", "options": {"responseCode": 200}},
     "id": "e0000001-1111-4111-8111-000000000003", "name": "Probe Respond", "type": "n8n-nodes-base.respondToWebhook",
     "typeVersion": 1.1, "position": [760, 300]}
  ],
  "connections": {
    "Probe Webhook": {"main": [[{"node": "Probe Env", "type": "main", "index": 0}]]},
    "Probe Env": {"main": [[{"node": "Probe Respond", "type": "main", "index": 0}]]}
  },
  "settings": {"executionOrder": "v1"},
  "pinData": {},
  "tags": [{"name": "clivpn-v1.9.0-it-probe"}]
}`

// TestRealSelfHostedN8NIntegration boots a real containerized n8n instance from the reviewed
// release, installs the bundled workflows through the production zero-touch manager (twice, to
// prove idempotency), proves the environment isolation of workflow code, and verifies signed
// outbound dispatch plus real signed inbound callbacks across BOTH the successful failover and
// the verified rollback paths. It then proves drift detection and explicit replacement.
func TestRealSelfHostedN8NIntegration(t *testing.T) {
	if _, err := exec.LookPath("docker"); err != nil {
		t.Fatalf("docker binary not found on PATH: %v", err)
	}
	if out, err := exec.Command("docker", "version", "--format", "{{.Server.Version}}").CombinedOutput(); err != nil {
		t.Fatalf("docker daemon unreachable (%v): %s", err, strings.TrimSpace(string(out)))
	}
	const signingSecret = "clivpn-n8n-real-integration-secret-32b!"

	// The CLIVPN callback listener has to be reachable from the container.
	cbLn, err := net.Listen("tcp", "0.0.0.0:0")
	if err != nil {
		t.Fatalf("listen callback listener: %v", err)
	}
	defer cbLn.Close()
	cbPort := cbLn.Addr().(*net.TCPAddr).Port
	// CI hosts reach the listener through the docker gateway; other Docker hosts can name
	// their own routable address.
	callbackHost := os.Getenv("CLIVPN_IT_CALLBACK_HOST")
	if callbackHost == "" {
		callbackHost = "host.docker.internal"
	}
	callbackURLFromContainer := fmt.Sprintf("http://%s:%d/api/v1/n8n/callback", callbackHost, cbPort)

	n8nHostPort := freeTCPPort(t, "127.0.0.1:0")
	n8nBaseURL := fmt.Sprintf("http://127.0.0.1:%d", n8nHostPort)

	containerName := fmt.Sprintf("clivpn-n8n-it-%d", time.Now().UnixNano())
	t.Cleanup(func() {
		out, _ := exec.Command("docker", "rm", "-f", containerName).CombinedOutput()
		t.Logf("docker cleanup %s: %s", containerName, strings.TrimSpace(string(out)))
	})

	// The same hardening the bundled compose file applies: workflow code may read the two
	// CLIVPN variables, while the encryption key reaches n8n by file only.
	const encryptionKey = "clivpn-it-encryption-key-0123456789abcdef-0004"
	args := []string{
		"run", "-d",
		"--name", containerName,
		"--add-host=host.docker.internal:host-gateway",
		"-p", fmt.Sprintf("127.0.0.1:%d:5678", n8nHostPort),
		"-e", "N8N_ENCRYPTION_KEY_FILE=/home/node/.n8n/clivpn-encryption-key",
		"-e", "N8N_BLOCK_ENV_ACCESS_IN_NODE=false",
		"-e", "N8N_COMMUNITY_PACKAGES_ENABLED=false",
		"-e", "N8N_COMMUNITY_PACKAGES_PREVENT_LOADING=true",
		"-e", "N8N_PUBLIC_API_DISABLED=true",
		"-e", "N8N_SECURE_COOKIE=false",
		"-e", "N8N_DIAGNOSTICS_ENABLED=false",
		"-e", "N8N_PERSONALIZATION_ENABLED=false",
		"-e", "N8N_VERSION_NOTIFICATIONS_ENABLED=false",
		"-e", "N8N_ENFORCE_SETTINGS_FILE_PERMISSIONS=true",
		"-e", "N8N_LISTEN_ADDRESS=0.0.0.0",
		"-e", "N8N_PORT=5678",
		"-e", "WEBHOOK_URL=" + n8nBaseURL + "/",
		"-e", "CLIVPN_N8N_SIGNING_SECRET=" + signingSecret,
		"-e", "CLIVPN_CALLBACK_URL=" + callbackURLFromContainer,
		"--entrypoint", "sh",
		bundle.Image,
		"-c", "umask 077; printf %s \"" + encryptionKey + "\" > /home/node/.n8n/clivpn-encryption-key; exec n8n start",
	}
	if out, err := exec.Command("docker", args...).CombinedOutput(); err != nil {
		t.Fatalf("failed starting n8n container: %v\n%s", err, string(out))
	}

	hcHTTP := &http.Client{Timeout: 15 * time.Second}
	deadline := time.Now().Add(150 * time.Second)
	ready := false
	for time.Now().Before(deadline) {
		resp, err := hcHTTP.Get(n8nBaseURL + "/healthz")
		if err == nil {
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				ready = true
				break
			}
		}
		time.Sleep(1500 * time.Millisecond)
	}
	if !ready {
		t.Fatalf("n8n did not become healthy within 150s; logs:\n%s", containerLogs(containerName))
	}

	// CLIVPN state and the real callback listener.
	dir := t.TempDir()
	now := time.Now().UTC()
	nowFn := func() time.Time { return time.Now().UTC() }
	cfg := baseTestConfig(dir, ModeControlledAuto)
	cfg.Automation.ControlledAutoAuthorizedBy = "admin:ci"
	cfg.Automation.CooldownSeconds = 0
	cfg.Automation.MaxActionsPerWindow = 10
	cfg.N8N = config.N8NConfig{
		Enabled:               true,
		BaseURL:               n8nBaseURL,
		AllowInsecureLoopback: true,
		SigningSecret:         signingSecret,
		Management:            "docker",
		ContainerName:         containerName,
		AllowedWorkflows: []string{
			orchestration.WorkflowIncidentNotification,
			orchestration.WorkflowAuthorizedDNSRecovery,
			orchestration.WorkflowRecoveryVerification,
			orchestration.WorkflowRecoveryFailureReport,
		},
		MaxClockSkewSeconds:   300,
		RequestTimeoutSeconds: 15,
		MaxResponseBytes:      64 * 1024,
		CallbackMaxBytes:      256 * 1024,
		MaxRetries:            2,
	}
	st, err := storage.Open(cfg.Storage.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })

	var cbMu sync.Mutex
	seenCallbacks := map[string]orchestration.WorkflowCallbackPayload{}
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	})
	// The signed callback handler is attached once the orchestrator exists; until then the
	// endpoint answers like a listener that is up but not yet serving callbacks.
	var handlerMu sync.RWMutex
	var callbackHandler http.Handler
	mux.HandleFunc("/api/v1/n8n/callback", func(w http.ResponseWriter, r *http.Request) {
		handlerMu.RLock()
		h := callbackHandler
		handlerMu.RUnlock()
		if h == nil {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		h.ServeHTTP(w, r)
	})
	cbSrv := &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	go func() { _ = cbSrv.Serve(cbLn) }()
	defer cbSrv.Close()

	// 1. Zero-touch install: the manager stages, imports, publishes and verifies every workflow.
	mgr := &orchestration.DockerCLIManager{Container: containerName}
	setup := func(opts orchestration.SetupOptions) orchestration.SetupReport {
		t.Helper()
		if opts.RegistrationWait <= 0 {
			opts.RegistrationWait = 90 * time.Second
		}
		if opts.ReadyWait <= 0 {
			opts.ReadyWait = 150 * time.Second
		}
		rep := orchestration.RunSetup(context.Background(), cfg.N8N, st, mgr, opts)
		steps, _ := json.Marshal(rep.Steps)
		workflows, _ := json.Marshal(rep.Workflows)
		t.Logf("n8n setup (install=%v): ok=%v changed=%v steps=%s findings=%+v workflows=%s",
			opts.Install, rep.OK, rep.Changed, steps, rep.Findings, workflows)
		return rep
	}
	rep := setup(orchestration.SetupOptions{Install: true, Actor: "admin:ci", HTTPClient: hcHTTP})
	if !rep.OK || !rep.Changed || rep.Version != bundle.Version {
		t.Fatalf("zero-touch install failed: ok=%v changed=%v version=%q steps=%+v findings=%+v workflows=%+v",
			rep.OK, rep.Changed, rep.Version, rep.Steps, rep.Findings, rep.Workflows)
	}
	if len(rep.Workflows) != 4 {
		t.Fatalf("expected 4 bundled workflows, got %d", len(rep.Workflows))
	}
	for _, w := range rep.Workflows {
		if w.State != orchestration.WorkflowStateCurrent || w.Action != "installed" || !w.Published || !w.Registered || w.NeedsAttention {
			t.Fatalf("workflow not installed and serving: %+v", w)
		}
	}
	var ownerNote bool
	for _, f := range rep.Findings {
		if f.Severity == orchestration.FindingRequired {
			t.Fatalf("required finding on the hardened test instance: %+v", f)
		}
		if strings.Contains(f.Message, signingSecret) {
			t.Fatalf("findings must never reveal secrets: %q", f.Message)
		}
		ownerNote = ownerNote || f.Code == "owner-account-missing"
	}
	// A fresh instance has no owner account yet: that is the one manual step and must be said.
	if !ownerNote {
		t.Fatalf("a fresh instance must be reported as needing its one-time owner account: %+v", rep.Findings)
	}
	installed, err := st.ListN8NInstalledWorkflows()
	if err != nil || len(installed) != 4 {
		t.Fatalf("installation records: %v %d", err, len(installed))
	}

	// 2. Idempotency: a second install changes nothing and creates no duplicate.
	again := setup(orchestration.SetupOptions{Install: true, Actor: "admin:ci", HTTPClient: hcHTTP})
	if !again.OK || again.Changed {
		t.Fatalf("second install must be a no-op: ok=%v changed=%v steps=%+v", again.OK, again.Changed, again.Steps)
	}
	if listed := listedWorkflows(t, containerName); len(listed) != 4 {
		t.Fatalf("repeated installation must not create duplicates, got %d workflows: %q", len(listed), listed)
	}

	// 3. An unsigned production request is rejected by the workflow itself.
	resp, err := hcHTTP.Post(n8nBaseURL+"/webhook/clivpn/incident-notification", "application/json", strings.NewReader(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusInternalServerError {
		t.Fatalf("an unsigned request must be rejected by the workflow, got %d", resp.StatusCode)
	}

	// 4. Environment isolation inside workflow code, on the real instance.
	if err := mgr.Import(context.Background(), "ClivpnEnvProbeIT", []byte(envProbeWorkflow)); err != nil {
		t.Fatalf("import env probe: %v", err)
	}
	if err := mgr.Publish(context.Background(), "ClivpnEnvProbeIT"); err != nil {
		t.Fatalf("publish env probe: %v", err)
	}
	visibility := map[string]string{}
	probeDeadline := time.Now().Add(90 * time.Second)
	for time.Now().Before(probeDeadline) {
		r, err := hcHTTP.Get(n8nBaseURL + "/webhook/clivpn/it-env-probe")
		if err == nil {
			body, _ := io.ReadAll(io.LimitReader(r.Body, 4096))
			_ = r.Body.Close()
			if r.StatusCode == http.StatusOK && json.Unmarshal(body, &visibility) == nil {
				break
			}
		}
		time.Sleep(2 * time.Second)
	}
	if visibility["CLIVPN_N8N_SIGNING_SECRET"] != "READABLE" || visibility["N8N_ENCRYPTION_KEY"] != "UNDEFINED" {
		t.Fatalf("workflow code must read the shared signing secret but never the encryption key: %v", visibility)
	}

	// 5. Real recovery scenarios through the orchestrator and the real n8n workflows.
	epOK := storage.ServiceEndpointRecord{
		ServiceID: "svc-ok", DNSZone: "example.com", RecordID: "rec-ok", RecordName: "ok.example.com",
		RecordType: "A", CurrentDestination: "203.0.113.10", ApprovedBackups: []string{"203.0.113.20"},
		CertSNI: "*.example.com", CertValidUntil: now.Add(30 * 24 * time.Hour), CertCompatible: true,
		OwnershipVerified: true, Authorized: true, UpdatedAt: now,
	}
	epRB := storage.ServiceEndpointRecord{
		ServiceID: "svc-rb", DNSZone: "example.com", RecordID: "rec-rb", RecordName: "rb.example.com",
		RecordType: "A", CurrentDestination: "203.0.113.30", ApprovedBackups: []string{"203.0.113.99"},
		CertSNI: "*.example.com", CertValidUntil: now.Add(30 * 24 * time.Hour), CertCompatible: true,
		OwnershipVerified: true, Authorized: true, UpdatedAt: now,
	}
	_ = st.UpsertServiceEndpoint(epOK)
	_ = st.UpsertServiceEndpoint(epRB)

	mp := dnsmanager.NewMockProvider([]string{"example.com"})
	mp.SeedRecord(dnsmanager.DNSRecord{ID: "rec-ok", Zone: "example.com", Name: "ok.example.com", Type: "A", Content: "203.0.113.10", TTL: 60, OwnerTag: "clivpn-managed"})
	mp.SeedRecord(dnsmanager.DNSRecord{ID: "rec-rb", Zone: "example.com", Name: "rb.example.com", Type: "A", Content: "203.0.113.30", TTL: 60, OwnerTag: "clivpn-managed"})

	hc := &stubDNSHealthChecker{results: map[string]dnsmanager.HealthCheckResult{
		"203.0.113.20": {Healthy: true, TLSCertValid: true, HTTPStatus: 200},
		"203.0.113.99": {Healthy: false, TLSCertValid: false, HTTPStatus: 503, Error: "simulated unhealthy backup"},
	}}
	av := &dnsmanager.NetAuthoritativeVerifier{
		LookupIP: func(_ context.Context, fqdn string) ([]string, error) {
			rec, err := mp.GetRecord(context.Background(), "example.com", fqdn, "A")
			if err != nil {
				return nil, err
			}
			return []string{rec.Content}, nil
		},
	}
	dnsEng := dnsmanager.NewEngine(st, mp, av, hc, nil, dnsmanager.EngineConfig{
		Enabled:            true,
		AllowedZones:       []string{"example.com"},
		ManagedRecordOwner: "clivpn-managed",
		SnapshotKeyPath:    cfg.Automation.SnapshotKeyPath,
	}, nowFn)

	n8nClient, err := orchestration.NewClient(cfg.N8N, st, nowFn)
	if err != nil {
		t.Fatal(err)
	}
	adv := ai.New(ai.Config{
		Enabled: cfg.AI.Enabled, APIBaseURL: cfg.AI.APIBaseURL, APIKey: cfg.AI.APIKey,
		Model: cfg.AI.Model, Language: cfg.AI.Language, DailyDigest: cfg.AI.DailyDigest, ProxyURL: cfg.AI.ProxyURL,
	}, nil)
	orch := NewOrchestrator(cfg, st, dnsEng, n8nClient, adv, nil, nowFn)
	orch.SetCoordinatorHolder("n8n-integration")

	cbHandler := orchestration.NewCallbackHandler(cfg.N8N, st, n8nClient, func(ctx context.Context, p orchestration.WorkflowCallbackPayload) error {
		cbMu.Lock()
		seenCallbacks[p.WorkflowName] = p
		cbMu.Unlock()
		return orch.HandleN8NCallback(ctx, p)
	}, nowFn)
	handlerMu.Lock()
	callbackHandler = cbHandler
	handlerMu.Unlock()

	// Scenario A: real n8n workflows on a healthy backup failover -> RECOVERED.
	resOK, err := orch.EvaluateObservations(context.Background(), epOK, downObservations(nowFn()), nil)
	if err != nil || resOK.Operation == nil || resOK.Operation.Status != storage.AutoStateRecovered {
		t.Fatalf("Scenario A failed: res=%+v err=%v\nn8n logs:\n%s", resOK, err, containerLogs(containerName))
	}
	// Scenario B: the real failure-report workflow on an unhealthy backup -> VERIFIED ROLLBACK.
	resRB, err := orch.EvaluateObservations(context.Background(), epRB, downObservations(nowFn()), nil)
	if err == nil || resRB.Operation == nil || resRB.Operation.Status != storage.AutoStateRolledBack || !resRB.Operation.RollbackVerified {
		t.Fatalf("Scenario B expected rolled_back with RollbackVerified=true, got res=%+v err=%v\nn8n logs:\n%s", resRB, err, containerLogs(containerName))
	}

	wantWorkflows := []string{
		orchestration.WorkflowIncidentNotification,
		orchestration.WorkflowAuthorizedDNSRecovery,
		orchestration.WorkflowRecoveryVerification,
		orchestration.WorkflowRecoveryFailureReport,
	}
	cbDeadline := time.Now().Add(60 * time.Second)
	for time.Now().Before(cbDeadline) {
		cbMu.Lock()
		gotAll := len(seenCallbacks) == len(wantWorkflows)
		cbMu.Unlock()
		if gotAll {
			break
		}
		time.Sleep(500 * time.Millisecond)
	}
	cbMu.Lock()
	seen := make([]string, 0, len(seenCallbacks))
	for wf, cb := range seenCallbacks {
		seen = append(seen, wf)
		if cb.Status != "succeeded" {
			t.Errorf("callback for %s had non-succeeded status: %+v", wf, cb)
		}
		rawCB, _ := json.Marshal(cb)
		if strings.Contains(string(rawCB), signingSecret) {
			t.Errorf("callback leaked the signing secret: %s", rawCB)
		}
	}
	cbMu.Unlock()
	for _, wf := range wantWorkflows {
		if !contains(seen, wf) {
			t.Fatalf("missing signed callback from real n8n workflow %q (seen=%v)\nn8n logs:\n%s", wf, seen, containerLogs(containerName))
		}
	}

	// 6. Drift is detected on the real instance and only replaced when the operator asks.
	const driftedID = "ClivpnAuthDnsRec"
	drifted, err := mgr.Export(context.Background(), driftedID)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(drifted, &doc); err != nil {
		t.Fatal(err)
	}
	// Moving the first node on the canvas changes the definition, not its behaviour.
	nodes, _ := doc["nodes"].([]any)
	if len(nodes) == 0 {
		t.Fatalf("unexpected export: %s", drifted)
	}
	if node, ok := nodes[0].(map[string]any); ok {
		node["position"] = []int{9999, 9999}
	} else {
		t.Fatalf("unexpected node shape: %s", drifted)
	}
	edited, _ := json.Marshal(doc)
	if err := mgr.Import(context.Background(), driftedID, edited); err != nil {
		t.Fatal(err)
	}
	if err := mgr.Publish(context.Background(), driftedID); err != nil {
		t.Fatal(err)
	}
	time.Sleep(4 * time.Second)

	verify := setup(orchestration.SetupOptions{HTTPClient: hcHTTP})
	var driftSeen bool
	for _, w := range verify.Workflows {
		if w.RemoteID == driftedID {
			driftSeen = w.State == orchestration.WorkflowStateDrift && w.NeedsAttention
		}
	}
	if verify.OK || verify.Changed || !driftSeen {
		t.Fatalf("read-only verification must report the drift without touching it: ok=%v changed=%v workflows=%+v", verify.OK, verify.Changed, verify.Workflows)
	}
	if raw, _ := mgr.Export(context.Background(), driftedID); !strings.Contains(string(raw), "9999") {
		t.Fatal("a drifted workflow must not be replaced without the operator flag")
	}
	over := setup(orchestration.SetupOptions{Install: true, OverwriteDrift: true, Actor: "admin:ci", HTTPClient: hcHTTP})
	if !over.OK || !over.Changed {
		t.Fatalf("explicit replacement must converge the drifted workflow: ok=%v changed=%v workflows=%+v", over.OK, over.Changed, over.Workflows)
	}
	if raw, _ := mgr.Export(context.Background(), driftedID); strings.Contains(string(raw), "9999") {
		t.Fatal("the drifted workflow must carry the bundled definition after replacement")
	}
	final := setup(orchestration.SetupOptions{HTTPClient: hcHTTP})
	if !final.OK || final.Changed {
		t.Fatalf("final verification: ok=%v changed=%v workflows=%+v", final.OK, final.Changed, final.Workflows)
	}

	// 7. Secure loopback owner bootstrap + idempotency + redaction + live callback reachability.
	credsFile := filepath.Join(dir, "secrets", "owner_credentials")
	ownerRes, oerr := orchestration.EnsureOwnerAccount(context.Background(), orchestration.OwnerSetupOptions{
		BaseURL:         n8nBaseURL,
		CredentialsFile: credsFile,
		HTTPClient:      hcHTTP,
	})
	if oerr != nil || ownerRes.Status != "created" || ownerRes.Email != orchestration.DefaultOwnerEmail {
		t.Fatalf("live n8n owner setup failed: res=%+v err=%v\nn8n logs:\n%s", ownerRes, oerr, containerLogs(containerName))
	}
	rawCreds, rerr := os.ReadFile(credsFile)
	if rerr != nil {
		t.Fatalf("read owner credentials file: %v", rerr)
	}
	if !strings.Contains(string(rawCreds), "email="+orchestration.DefaultOwnerEmail) || !strings.Contains(string(rawCreds), "password=") {
		t.Fatalf("unexpected credentials content: %s", string(rawCreds))
	}
	if runtime.GOOS != "windows" {
		if info, err := os.Stat(credsFile); err != nil || info.Mode().Perm() != 0o600 {
			t.Fatalf("owner credentials must be 0600, err=%v", err)
		}
	}
	var ownerPw string
	for _, line := range strings.Split(string(rawCreds), "\n") {
		if strings.HasPrefix(line, "password=") {
			ownerPw = strings.TrimPrefix(strings.TrimSpace(line), "password=")
		}
	}
	if ownerPw == "" {
		t.Fatal("missing password line in owner_credentials")
	}
	if state := orchestration.ProbeSettings(context.Background(), hcHTTP, n8nBaseURL); state != orchestration.SettingsProtected {
		t.Fatalf("expected SettingsProtected after owner setup, got %v", state)
	}

	ownerAgain, oerr2 := orchestration.EnsureOwnerAccount(context.Background(), orchestration.OwnerSetupOptions{
		BaseURL:         n8nBaseURL,
		CredentialsFile: credsFile,
		HTTPClient:      hcHTTP,
	})
	if oerr2 != nil || ownerAgain.Status != "already_configured" {
		t.Fatalf("expected already_configured on second EnsureOwnerAccount call, got res=%+v err=%v", ownerAgain, oerr2)
	}
	afterCreds, _ := os.ReadFile(credsFile)
	if string(afterCreds) != string(rawCreds) {
		t.Fatal("existing owner_credentials file must remain untouched on idempotent rerun")
	}

	afterOwnerSetup := setup(orchestration.SetupOptions{HTTPClient: hcHTTP})
	if !afterOwnerSetup.OK {
		t.Fatalf("setup verification after owner creation failed: %+v", afterOwnerSetup)
	}
	for _, f := range afterOwnerSetup.Findings {
		if f.Code == "owner-account-missing" {
			t.Fatalf("owner-account-missing must clear once owner is configured: %+v", f)
		}
	}
	rawRep, _ := json.Marshal(afterOwnerSetup)
	if strings.Contains(string(rawRep), ownerPw) {
		t.Fatal("owner password leaked into SetupReport JSON")
	}
	if evs, _ := st.ListAutomationAuditEvents(100); len(evs) > 0 {
		rawEvs, _ := json.Marshal(evs)
		if strings.Contains(string(rawEvs), ownerPw) {
			t.Fatal("owner password leaked into SQLite audit events")
		}
	}

	dm := &orchestration.DockerCLIManager{Container: containerName}
	cbOK, cbFindings := orchestration.VerifyCallbackReachability(context.Background(), cfg.N8N, dm, 20*time.Second, nil)
	if !cbOK || len(cbFindings) != 0 {
		t.Fatalf("expected live callback reachability from container, got ok=%v findings=%+v", cbOK, cbFindings)
	}
}

// listedWorkflows returns the `ID|Name` rows printed by the n8n CLI inside the container.
func listedWorkflows(t *testing.T, containerName string) []string {
	t.Helper()
	out, err := exec.Command("docker", "exec", containerName, "n8n", "list:workflow").Output()
	if err != nil {
		t.Fatalf("list workflows: %v", err)
	}
	var listed []string
	for _, line := range strings.Split(string(out), "\n") {
		if line = strings.TrimSpace(line); strings.Contains(line, "|") {
			listed = append(listed, line)
		}
	}
	return listed
}

func contains(list []string, want string) bool {
	for _, v := range list {
		if v == want {
			return true
		}
	}
	return false
}

func containerLogs(containerName string) string {
	logs, _ := exec.Command("docker", "logs", containerName).CombinedOutput()
	return string(logs)
}
