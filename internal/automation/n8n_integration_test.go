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
	"strings"
	"sync"
	"testing"
	"time"

	"clivpn/internal/ai"
	"clivpn/internal/config"
	"clivpn/internal/dnsmanager"
	"clivpn/internal/orchestration"
	"clivpn/internal/storage"
)

const pinnedN8NImage = "docker.n8n.io/n8nio/n8n:1.95.3@sha256:509c9138e88a94bc0a5396f1ce3d3040034206ef74c99b5a72128d95f8101adb"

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

// TestRealSelfHostedN8NIntegration boots a real containerized n8n v1.95.3 instance, imports
// and activates all 4 deploy/n8n/*.json workflows, verifies signed outbound dispatch and real
// signed inbound callbacks across BOTH successful failover and verified rollback paths.
func TestRealSelfHostedN8NIntegration(t *testing.T) {
	if _, err := exec.LookPath("docker"); err != nil {
		t.Fatalf("docker binary not found on PATH: %v", err)
	}
	if out, err := exec.Command("docker", "version", "--format", "{{.Server.Version}}").CombinedOutput(); err != nil {
		t.Fatalf("docker daemon unreachable (%v): %s", err, strings.TrimSpace(string(out)))
	}

	candA := filepath.Join("..", "..", "deploy", "n8n")
	candB := filepath.Join("deploy", "n8n")
	deployRel := candA
	if _, serr := os.Stat(deployRel); serr != nil {
		deployRel = candB
	}
	absDeployDir, err := filepath.Abs(deployRel)
	if err != nil {
		t.Fatal(err)
	}
	reports, err := orchestration.ValidateWorkflowTemplates(absDeployDir)
	if err != nil {
		t.Fatalf("workflow templates invalid: %v (%+v)", err, reports)
	}

	const signingSecret = "clivpn-n8n-real-integration-secret-32b!"

	// Bind CLIVPN callback receiver on 0.0.0.0 so the Dockerized n8n instance can call back via host.docker.internal.
	cbLn, err := net.Listen("tcp", "0.0.0.0:0")
	if err != nil {
		t.Fatalf("listen callback listener: %v", err)
	}
	defer cbLn.Close()
	cbPort := cbLn.Addr().(*net.TCPAddr).Port

	n8nHostPort := freeTCPPort(t, "127.0.0.1:0")
	n8nBaseURL := fmt.Sprintf("http://127.0.0.1:%d", n8nHostPort)
	callbackURLFromContainer := fmt.Sprintf("http://host.docker.internal:%d/api/v1/n8n/callback", cbPort)

	containerName := fmt.Sprintf("clivpn-n8n-it-%d", time.Now().UnixNano())
	t.Cleanup(func() {
		out, _ := exec.Command("docker", "rm", "-f", containerName).CombinedOutput()
		t.Logf("docker cleanup %s: %s", containerName, strings.TrimSpace(string(out)))
	})

	startupScript := strings.Join([]string{
		"n8n import:workflow --input=/templates/incident-notification.json",
		"n8n import:workflow --input=/templates/authorized-dns-recovery.json",
		"n8n import:workflow --input=/templates/recovery-verification.json",
		"n8n import:workflow --input=/templates/recovery-failure-report.json",
		"n8n update:workflow --all --active=true",
		"exec n8n start",
	}, " && ")

	args := []string{
		"run", "-d",
		"--name", containerName,
		"--add-host=host.docker.internal:host-gateway",
		"-p", fmt.Sprintf("127.0.0.1:%d:5678", n8nHostPort),
		"-v", absDeployDir + ":/templates:ro",
		"-e", "N8N_LISTEN_ADDRESS=0.0.0.0",
		"-e", "N8N_PORT=5678",
		"-e", fmt.Sprintf("WEBHOOK_URL=%s/", n8nBaseURL),
		"-e", "N8N_DIAGNOSTICS_ENABLED=false",
		"-e", "N8N_PERSONALIZATION_ENABLED=false",
		"-e", "N8N_VERSION_NOTIFICATIONS_ENABLED=false",
		"-e", "N8N_BLOCK_ENV_ACCESS_IN_NODE=false",
		"-e", "N8N_ENFORCE_SETTINGS_FILE_PERMISSIONS=false",
		"-e", "CLIVPN_N8N_SIGNING_SECRET=" + signingSecret,
		"-e", "CLIVPN_CALLBACK_URL=" + callbackURLFromContainer,
		"--entrypoint", "sh",
		pinnedN8NImage,
		"-c", startupScript,
	}

	if out, err := exec.Command("docker", args...).CombinedOutput(); err != nil {
		t.Fatalf("failed starting n8n container: %v\n%s", err, string(out))
	}

	// Wait until n8n /healthz is 200 and webhook routes finished registering.
	deadline := time.Now().Add(90 * time.Second)
	ready := false
	hcHTTP := &http.Client{Timeout: 3 * time.Second}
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
		logs, _ := exec.Command("docker", "logs", containerName).CombinedOutput()
		t.Fatalf("n8n did not become healthy within 90s; logs:\n%s", string(logs))
	}
	// Allow brief webhook mount stabilization inside Express router after import+activation.
	time.Sleep(2 * time.Second)

	// Setup CLIVPN store, DNS engine, real n8n client, real CallbackHandler, and Orchestrator.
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

	var cbMu sync.Mutex
	seenCallbacks := map[string]orchestration.WorkflowCallbackPayload{}
	cbHandler := orchestration.NewCallbackHandler(cfg.N8N, st, n8nClient, func(ctx context.Context, p orchestration.WorkflowCallbackPayload) error {
		cbMu.Lock()
		seenCallbacks[p.WorkflowName] = p
		cbMu.Unlock()
		return orch.HandleN8NCallback(ctx, p)
	}, nowFn)

	mux := http.NewServeMux()
	mux.Handle("/api/v1/n8n/callback", cbHandler)
	cbSrv := &http.Server{Handler: mux}
	go func() { _ = cbSrv.Serve(cbLn) }()
	defer cbSrv.Close()

	// Scenario A: Real n8n workflows on healthy backup failover -> RECOVERED.
	resOK, err := orch.EvaluateObservations(context.Background(), epOK, downObservations(nowFn()), nil)
	if err != nil || resOK.Operation == nil || resOK.Operation.Status != storage.AutoStateRecovered {
		logs, _ := exec.Command("docker", "logs", containerName).CombinedOutput()
		t.Fatalf("Scenario A failed: res=%+v err=%v\nn8n logs:\n%s", resOK, err, string(logs))
	}

	// Scenario B: Real n8n failure report workflow on unhealthy backup -> VERIFIED ROLLBACK.
	resRB, err := orch.EvaluateObservations(context.Background(), epRB, downObservations(nowFn()), nil)
	if err == nil || resRB.Operation == nil || resRB.Operation.Status != storage.AutoStateRolledBack || !resRB.Operation.RollbackVerified {
		logs, _ := exec.Command("docker", "logs", containerName).CombinedOutput()
		t.Fatalf("Scenario B expected rolled_back with RollbackVerified=true, got res=%+v err=%v\nn8n logs:\n%s", resRB, err, string(logs))
	}

	// Wait up to 20s for real signed callbacks across all 4 workflows from container -> host CallbackHandler.
	wantWorkflows := []string{
		orchestration.WorkflowIncidentNotification,
		orchestration.WorkflowAuthorizedDNSRecovery,
		orchestration.WorkflowRecoveryVerification,
		orchestration.WorkflowRecoveryFailureReport,
	}
	cbDeadline := time.Now().Add(20 * time.Second)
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
	defer cbMu.Unlock()
	for _, wf := range wantWorkflows {
		cb, ok := seenCallbacks[wf]
		if !ok {
			logs, _ := exec.Command("docker", "logs", containerName).CombinedOutput()
			t.Fatalf("missing signed callback from real n8n workflow %q (seen=%v)\nn8n logs:\n%s", wf, seenCallbacks, string(logs))
		}
		if cb.Status != "succeeded" {
			t.Fatalf("callback for %s had non-succeeded status: %+v", wf, cb)
		}
		rawCB, _ := json.Marshal(cb)
		if strings.Contains(string(rawCB), signingSecret) {
			t.Fatalf("callback leaked signing secret! %s", string(rawCB))
		}
	}
}
