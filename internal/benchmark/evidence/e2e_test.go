package evidence

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"clivpn/internal/benchmark"
	"clivpn/internal/benchmark/agent"
	"clivpn/internal/benchmark/aggregate"
	"clivpn/internal/benchmark/endpoint"
	"clivpn/internal/benchmark/scheduler"
	"clivpn/internal/geoip"
	"clivpn/internal/optimizer"
	"clivpn/internal/storage"
)

func sha256CertPin(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

// TestEndToEndAgentEndpointEvidenceFlow runs the entire Milestone 2 pipeline
// over real local TLS servers using certificate pinning:
// Endpoint TLS Server <-> Agent Runner & Pinned PanelClient <-> Panel API <-> SQLite <-> Aggregate <-> Optimizer Experiment.
func TestEndToEndAgentEndpointEvidenceFlow(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	st, err := storage.Open(filepath.Join(t.TempDir(), "e2e.db"))
	if err != nil {
		t.Fatalf("storage.Open: %v", err)
	}
	defer st.Close()

	// Seed existing production inbound metadata and verify it stays unmodified.
	origInbound := storage.Inbound{ID: 77, NodeID: "node-de", Port: 443, Protocol: "vless", Transport: "tcp", Security: "reality", Tag: "DE-Main", Direct: true}
	if err := st.UpsertInbounds([]storage.Inbound{origInbound}); err != nil {
		t.Fatalf("UpsertInbounds: %v", err)
	}

	const epToken = "e2e-endpoint-token"
	epSrv, err := endpoint.NewServer(endpoint.Config{
		EndpointID:       "ep-e2e-1",
		TokenHashes:      []string{agent.HashToken(epToken)},
		MaxConcurrency:   4,
		MaxDownloadBytes: 8 << 20,
		MaxUploadBytes:   8 << 20,
		DailyBudgetBytes: 64 << 20,
		RateLimitPerMin:  300,
	})
	if err != nil {
		t.Fatalf("endpoint.NewServer: %v", err)
	}
	baseEP := epSrv.Handler()
	epHTTP := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, endpoint.PathDownload) || strings.HasPrefix(r.URL.Path, endpoint.PathUpload) {
			time.Sleep(110 * time.Millisecond)
		}
		baseEP.ServeHTTP(w, r)
	}))
	defer epHTTP.Close()

	schedCfg := benchmark.SchedulerConfig{
		Enabled:                  true,
		MaxConcurrentPerAgent:    1,
		MaxConcurrentPerEndpoint: 4,
		MaxConcurrentGlobal:      4,
		PerAgentDailyMB:          64,
		PerNodeDailyMB:           128,
		GlobalDailyMB:            256,
		JobTimeoutSeconds:        60,
		MaxRetries:               1,
	}
	sched := scheduler.New(st, schedCfg, nil)
	bCfg := benchmark.Config{
		Enabled:              true,
		RetentionDays:        30,
		MaxClockSkewSeconds:  120,
		MaxRequestBytes:      2 << 20,
		AgentRateLimitPerMin: 120,
		Scheduler:            schedCfg,
	}
	ph := NewPanelHandler(st, sched, nil, bCfg)
	ph.ResolveIP = func(ip string) geoip.Info {
		// Map loopback TLS test client strictly inside this controlled test harness.
		return geoip.Info{ASN: 44244, ISP: "Irancell", Country: "IR", Province: "Tehran"}
	}
	panelHTTP := httptest.NewTLSServer(ph.Handler())
	defer panelHTTP.Close()
	panelPin := sha256CertPin(panelHTTP.Certificate().Raw)

	// Register 2 independent Irancell test agents and allowlisted endpoint.
	type seededAgent struct {
		id, token string
		client    *agent.PanelClient
	}
	al, err := endpoint.NewAllowlist([]endpoint.AllowlistEntry{
		{EndpointID: "ep-e2e-1", BaseURL: epHTTP.URL, Purpose: "both", MaxDownloadBytes: 4 << 20, MaxUploadBytes: 4 << 20},
	}, false)
	if err != nil {
		t.Fatalf("NewAllowlist: %v", err)
	}
	if err := st.UpsertBenchmarkEndpoint(storage.BenchmarkEndpoint{
		EndpointID: "ep-e2e-1", BaseURL: epHTTP.URL, Purpose: "both",
		Enabled: true, MaxConcurrency: 4, MaxDownloadMB: 8, MaxUploadMB: 8, DailyBudgetMB: 64,
		CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("UpsertBenchmarkEndpoint: %v", err)
	}

	pinnedPanelHTTP, err := agent.NewPanelHTTPClient(panelPin, "")
	if err != nil {
		t.Fatalf("NewPanelHTTPClient: %v", err)
	}

	var agents []seededAgent
	for i := 0; i < 2; i++ {
		agID, _ := agent.GenerateAgentID()
		tok, hash, kid, _ := agent.GenerateToken()
		if err := st.UpsertBenchmarkAgent(storage.BenchmarkAgent{
			AgentID: agID, Name: "e2e-irancell-" + string(rune('1'+i)), TokenHash: hash, TokenKeyID: kid,
			EnrollmentStatus: "enrolled", ExpectedISP: benchmark.ISPIrancell, ExpectedASN: 44244,
			Region: "Tehran", AccessType: string(benchmark.AccessMobile), AccessTypeVerified: true,
			CreatedAt: now, UpdatedAt: now,
		}); err != nil {
			t.Fatalf("UpsertBenchmarkAgent: %v", err)
		}
		pc, err := agent.NewPanelClient(agent.ClientConfig{
			PanelURL:           panelHTTP.URL,
			AgentID:            agID,
			Token:              tok,
			AgentVersion:       "v1.5.0-e2e",
			Capabilities:       []string{"rtt", "download", "upload", "loaded_rtt"},
			AccessType:         benchmark.AccessMobile,
			PathClassification: benchmark.PathOperatorAttested,
			Region:             "Tehran",
			Allowlist:          al,
			EndpointToken:      epToken,
			HTTPClient:         pinnedPanelHTTP,
			EndpointHTTP:       epHTTP.Client(),
		})
		if err != nil {
			t.Fatalf("NewPanelClient: %v", err)
		}
		agents = append(agents, seededAgent{id: agID, token: tok, client: pc})
	}

	ctx := context.Background()
	for i, sa := range agents {
		if err := sa.client.Heartbeat(ctx); err != nil {
			t.Fatalf("agent %d Heartbeat: %v", i, err)
		}
		paramsBytes, _ := json.Marshal(benchmark.JobParams{
			DownloadBytes:    128 << 10,
			UploadBytes:      64 << 10,
			WarmupMs:         5,
			ProbeCount:       15,
			Parallelism:      1,
			MeasureLoadedRTT: true,
			TimeoutMs:        15000,
		})
		if _, err := sched.Enqueue(ctx, storage.BenchmarkJob{
			AgentID: sa.id, EndpointID: "ep-e2e-1", NodeID: "node-de", InboundID: 77,
			ConfigRevision: "rev-e2e-1", Protocol: "vless", Transport: "tcp", Security: "reality",
			ExpectedPathClass: string(benchmark.PathOperatorAttested),
			JobKind:           string(benchmark.JobCombinedSpeed), WorkloadID: "wl-e2e-speed",
			WorkloadVersion: benchmark.DefaultWorkloadVersion, ParamsJSON: string(paramsBytes),
			ByteBudget: 1 << 20, CreatedBy: "e2e-test",
		}); err != nil {
			t.Fatalf("Enqueue agent %d: %v", i, err)
		}
		executed, err := sa.client.Step(ctx)
		if err != nil || !executed {
			t.Fatalf("agent %d Step failed: executed=%v err=%v", i, executed, err)
		}
	}

	// Verify results, attempts, aggregates, ISP coverage, and untouched production inbound.
	results, err := st.QueryBenchmarkResults(storage.BenchmarkResultFilter{Limit: 10})
	if err != nil || len(results) != 2 {
		t.Fatalf("expected 2 stored e2e results, got %d err=%v", len(results), err)
	}
	for _, r := range results {
		atts, _ := st.BenchmarkAttemptsByJob(r.JobID)
		if len(atts) < 15 {
			t.Fatalf("expected attempt records persisted for job %s, got %d", r.JobID, len(atts))
		}
		if r.ISPFamily != benchmark.ISPIrancell {
			t.Fatalf("expected GeoIP Irancell ISPFamily, got %s", r.ISPFamily)
		}
		if r.ValidationStatus != benchmark.ValidationValid || len(r.ValidationFlags) > 0 {
			t.Fatalf("expected valid unflagged E2E result, got status=%s flags=%v path=%s", r.ValidationStatus, r.ValidationFlags, r.PathClassification)
		}
	}
	if _, err := RefreshAggregates(st, aggregate.DefaultOptions(), time.Now().UTC()); err != nil {
		t.Fatalf("RefreshAggregates error: %v", err)
	}

	aggs, err := LoadAggregates(st, storage.BenchmarkAggregateFilter{}, time.Now().UTC())
	if err != nil || len(aggs) != 1 {
		t.Fatalf("expected 1 persisted aggregate cohort, got %d err=%v", len(aggs), err)
	}
	if aggs[0].IndependentAgents != 2 {
		t.Fatalf("expected 2 independent agents in aggregate, got %d", aggs[0].IndependentAgents)
	}
	if aggs[0].DownloadMbps.Median <= 0 || aggs[0].UploadMbps.Median <= 0 {
		t.Fatalf("expected positive E2E goodputs, got dl=%+v ul=%+v", aggs[0].DownloadMbps, aggs[0].UploadMbps)
	}
	covs := aggregate.BuildISPCoverage(aggs, time.Now().UTC())
	if len(covs) != 4 || covs[1].VerifiedAgents != 2 {
		t.Fatalf("unexpected ISP coverage after E2E: %+v", covs)
	}
	for _, c := range covs {
		if c.DeploymentAuthorized {
			t.Fatalf("E2E must never authorize deployment: %+v", c)
		}
	}
	meas := AggregateToMeasurement(aggs[0])
	if !meas.DownloadMbps.Usable() || !meas.UploadMbps.Usable() || meas.RetransmissionRate.State != optimizer.MetricUnsupported {
		t.Fatalf("unexpected AggregateToMeasurement projection: %+v", meas)
	}

	// Verify production inbound remained completely untouched. Lifecycle
	// bookkeeping (last_seen_at) is intentionally not part of the identity.
	inbs, err := st.Inbounds()
	if err != nil || len(inbs) != 1 {
		t.Fatalf("production inbound missing: got %+v err=%v", inbs, err)
	}
	got := inbs[0]
	if got.ID != origInbound.ID || got.NodeID != origInbound.NodeID || got.Port != origInbound.Port ||
		got.Protocol != origInbound.Protocol || got.Transport != origInbound.Transport ||
		got.Security != origInbound.Security || got.Tag != origInbound.Tag || got.Direct != origInbound.Direct ||
		got.Stale {
		t.Fatalf("production inbound mutated unexpectedly: got %+v want %+v", got, origInbound)
	}
}
