package automation

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"clivpn/internal/config"
	"clivpn/internal/dnsmanager"
	"clivpn/internal/orchestration"
	"clivpn/internal/storage"
	"clivpn/internal/xui"
)

type stubPhase3Prober struct {
	mu          sync.Mutex
	certValid   bool
	tlsErr      string
	maxInFlight atomic.Int32
	curInFlight atomic.Int32
}

func (p *stubPhase3Prober) Observe(ctx context.Context, ep storage.ServiceEndpointRecord) ([]Observation, error) {
	cur := p.curInFlight.Add(1)
	defer p.curInFlight.Add(-1)
	for {
		prev := p.maxInFlight.Load()
		if cur <= prev || p.maxInFlight.CompareAndSwap(prev, cur) {
			break
		}
	}
	select {
	case <-time.After(15 * time.Millisecond):
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	p.mu.Lock()
	valid := p.certValid
	terr := p.tlsErr
	p.mu.Unlock()
	return []Observation{{
		SourceID:          "probe-test",
		ObservedAt:        time.Now().UTC(),
		ProbeInfraHealthy: true,
		DNSResolvedOK:     true,
		DNSConsistent:     true,
		TCPConnectOK:      true,
		HTTPHealthOK:      true,
		TLSHandshakeOK:    true,
		TLSCertValid:      valid,
		TLSError:          terr,
		NodeOnline:        true,
	}}, nil
}

type phase3MockPanelState struct {
	mu          sync.Mutex
	inbounds    []map[string]any
	nodes       []map[string]any
	failHTTP    bool
	blockGate   chan struct{}
	listCalls   atomic.Int64
	writeCalls  atomic.Int64
	eventsFeed  bool
	eventsDirty bool
	eventCursor string
}

func newPhase3MockPanel(t testing.TB, state *phase3MockPanelState) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/login", func(w http.ResponseWriter, r *http.Request) {
		state.mu.Lock()
		fail := state.failHTTP
		state.mu.Unlock()
		if fail {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		http.SetCookie(w, &http.Cookie{Name: "3x-ui", Value: "ok", Path: "/"})
		_ = json.NewEncoder(w).Encode(map[string]any{"success": true})
	})
	mux.HandleFunc("/panel/api/inbounds/events", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			state.writeCalls.Add(1)
			http.Error(w, "writes forbidden", http.StatusMethodNotAllowed)
			return
		}
		state.mu.Lock()
		supported := state.eventsFeed
		dirty := state.eventsDirty
		cur := state.eventCursor
		state.mu.Unlock()
		if !supported {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"success": true,
			"obj": map[string]any{
				"has_changes": dirty,
				"cursor":      cur,
			},
		})
	})
	mux.HandleFunc("/panel/api/inbounds/list/slim", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	})
	mux.HandleFunc("/panel/api/inbounds/list", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			state.writeCalls.Add(1)
			http.Error(w, "writes forbidden", http.StatusMethodNotAllowed)
			return
		}
		state.listCalls.Add(1)
		state.mu.Lock()
		gate := state.blockGate
		state.mu.Unlock()
		if gate != nil {
			<-gate
		}
		state.mu.Lock()
		fail := state.failHTTP
		inbs := append([]map[string]any(nil), state.inbounds...)
		state.mu.Unlock()
		if fail {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "obj": inbs})
	})
	mux.HandleFunc("/panel/api/nodes/list", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			state.writeCalls.Add(1)
			http.Error(w, "writes forbidden", http.StatusMethodNotAllowed)
			return
		}
		state.mu.Lock()
		fail := state.failHTTP
		nodes := append([]map[string]any(nil), state.nodes...)
		state.mu.Unlock()
		if fail {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "obj": nodes})
	})
	return httptest.NewServer(mux)
}

func TestPhase3SyncDriftDetectionNoAutoRevertAndActorAttribution(t *testing.T) {
	st, err := storage.Open(filepath.Join(t.TempDir(), "phase3-drift.db"))
	if err != nil {
		t.Fatalf("storage.Open: %v", err)
	}
	defer st.Close()

	now := time.Date(2026, 12, 8, 17, 0, 0, 0, time.UTC)
	nowMu := sync.Mutex{}
	nowFn := func() time.Time {
		nowMu.Lock()
		defer nowMu.Unlock()
		return now
	}
	advance := func(d time.Duration) {
		nowMu.Lock()
		now = now.Add(d)
		nowMu.Unlock()
	}

	const leakedUUID = "99999999-1111-2222-3333-444444444444"
	const panelTok = "tok-secret-panel-token"
	pState := &phase3MockPanelState{
		nodes: []map[string]any{
			{"id": "master", "name": "Master DE", "address": "198.51.100.10", "online": true},
		},
		inbounds: []map[string]any{
			{
				"id":       1,
				"port":     2053,
				"listen":   "0.0.0.0",
				"protocol": "vless",
				"remark":   "Master Speed Edge",
				"tag":      "inb-1",
				"enable":   true,
				"settings": map[string]any{"clients": []map[string]any{{"id": leakedUUID, "enable": true}}},
				"streamSettings": map[string]any{
					"network":  "ws",
					"security": "tls",
					"externalProxy": []map[string]any{
						{"dest": "edge.dgkkala.ir", "port": 8443},
					},
					"tlsSettings": map[string]any{
						"serverName": "cert1.dgkkala.ir",
						"certificates": []map[string]any{
							{"certificateFile": "/etc/ssl/c.pem", "serverName": "cert1.dgkkala.ir"},
						},
					},
					"wsSettings": map[string]any{"path": "/ws1", "headers": map[string]any{"Host": "edge.dgkkala.ir"}},
				},
			},
			{
				"id":       2,
				"port":     8444,
				"listen":   "0.0.0.0",
				"protocol": "vless",
				"remark":   "DE G1 Gaming",
				"enable":   true,
			},
		},
	}
	pSrv := newPhase3MockPanel(t, pState)
	defer pSrv.Close()

	mp := dnsmanager.NewMockProvider([]string{"dgkkala.ir", "dgkkala1.ir"})
	mp.SeedRecord(dnsmanager.DNSRecord{
		ID: "cf-rec-1", Zone: "dgkkala.ir", Name: "edge.dgkkala.ir", Type: "A",
		Content: "198.51.100.10", TTL: 60, Proxied: false, OwnerTag: "clivpn-managed",
	})
	mp.SeedRecord(dnsmanager.DNSRecord{
		ID: "cf-rec-del", Zone: "dgkkala1.ir", Name: "old.dgkkala1.ir", Type: "A",
		Content: "198.51.100.50", TTL: 120, Proxied: false,
	})

	_ = st.UpsertServiceEndpoint(storage.ServiceEndpointRecord{
		ServiceID: "svc-edge", DisplayName: "Edge Service", NodeID: "master", InboundID: 1,
		DNSZone: "dgkkala.ir", RecordID: "cf-rec-1", RecordName: "edge.dgkkala.ir", RecordType: "A",
		CurrentDestination: "198.51.100.10", CertSNI: "cert1.dgkkala.ir", CertCompatible: true,
		OwnershipVerified: true, Authorized: true, UpdatedAt: nowFn(),
	})

	dnsEng := dnsmanager.NewEngine(st, mp, nil, nil, nil, dnsmanager.EngineConfig{
		Enabled:            true,
		ProviderName:       "mock",
		AllowedZones:       []string{"dgkkala.ir", "dgkkala1.ir"},
		ManagedRecordOwner: "clivpn-managed",
	}, nowFn)

	cfg := config.Default()
	cfg.Panel.XUIURL = pSrv.URL
	cfg.Panel.APIToken = panelTok
	cfg.Panel.SyncMaxRetries = 1
	cfg.Automation.SyncConcurrency = 2
	cfg.DNSManager.Enabled = true
	cfg.DNSManager.Provider = "mock"
	cfg.DNSManager.AllowedZones = []string{"dgkkala.ir", "dgkkala1.ir"}
	cfg.DNSManager.PreferChangeEvents = true

	prober := &stubPhase3Prober{certValid: true}
	coord := NewSyncCoordinator(cfg, st, dnsEng, nil, prober, nowFn)

	// 1. Initial baseline startup sync cleanly establishes inventory without bogus drift noise.
	res1, err := coord.SyncAll(context.Background(), SyncOptions{Trigger: "startup"})
	if err != nil {
		t.Fatalf("startup SyncAll failed: %v", err)
	}
	if res1.PanelOutcome.SyncMode != "polling_fallback" || res1.DNSOutcome.SyncMode != "polling_fallback" {
		t.Fatalf("expected polling_fallback when upstream events unsupported, got panel=%s dns=%s",
			res1.PanelOutcome.SyncMode, res1.DNSOutcome.SyncMode)
	}

	// 2. Apply external/manual edits across ALL 12 configuration drift categories!
	advance(2 * time.Minute)
	pState.mu.Lock()
	pState.nodes[0]["online"] = false
	pState.inbounds[0] = map[string]any{
		"id":       1,
		"port":     2096, // port drift
		"listen":   "0.0.0.0",
		"protocol": "vmess",                      // protocol drift
		"remark":   "Master Edge Renamed Manual", // name drift
		"tag":      "inb-1-new",
		"enable":   false, // enable status drift
		"streamSettings": map[string]any{
			"network":  "xhttp",
			"security": "tls",
			"externalProxy": []map[string]any{
				{"dest": "edge2.dgkkala.ir", "port": 8443}, // public hostname drift
			},
			"tlsSettings": map[string]any{
				"serverName": "cert2.dgkkala.ir", // cert drift
			},
			"xhttpSettings": map[string]any{"path": "/xh2", "mode": "stream-one"},
		},
	}
	pState.mu.Unlock()

	mp.SeedRecord(dnsmanager.DNSRecord{
		ID: "cf-rec-1", Zone: "dgkkala.ir", Name: "edge.dgkkala.ir", Type: "A",
		Content: "198.51.100.77", TTL: 300, Proxied: true, OwnerTag: "manual-ops",
	})
	mp.SeedRecord(dnsmanager.DNSRecord{
		ID: "cf-rec-added", Zone: "dgkkala1.ir", Name: "new.dgkkala1.ir", Type: "A",
		Content: "203.0.113.10", TTL: 60, Proxied: false,
	})
	mp.SimulateExternalDelete("cf-rec-del")
	prober.mu.Lock()
	prober.certValid = false
	prober.tlsErr = "certificate expired"
	prober.mu.Unlock()

	res2, err := coord.SyncAll(context.Background(), SyncOptions{Trigger: "periodic"})
	if err != nil {
		t.Fatalf("second SyncAll failed: %v", err)
	}

	events, err := st.ListInfraDriftEvents(storage.InfraDriftFilter{Limit: 100})
	if err != nil {
		t.Fatalf("ListInfraDriftEvents: %v", err)
	}
	kinds := map[string]bool{}
	for _, ev := range events {
		kinds[ev.ChangeKind] = true
		if ev.AutoReverted {
			t.Fatalf("manual change must NEVER be auto-reverted: %+v", ev)
		}
		if ev.ActorTrustworthy || ev.Actor != "" {
			t.Fatalf("external manual drift must not fabricate trusted actor: %+v", ev)
		}
		raw, _ := json.Marshal(ev)
		if strings.Contains(string(raw), leakedUUID) || strings.Contains(string(raw), panelTok) {
			t.Fatalf("secret leaked into drift event: %s", string(raw))
		}
	}
	requiredKinds := []string{
		"inbound_renamed",
		"inbound_port_changed",
		"inbound_enable_changed",
		"inbound_protocol_transport_changed",
		"inbound_public_hostname_changed",
		"certificate_status_changed",
		"node_availability_changed",
		"dns_record_added",
		"dns_record_removed",
		"dns_destination_changed",
		"dns_ttl_changed",
		"dns_proxy_changed",
		"dns_ownership_changed",
		"dependency_added",
	}
	for _, k := range requiredKinds {
		if !kinds[k] {
			t.Fatalf("missing expected drift category %q in %v (events=%d)", k, kinds, len(events))
		}
	}
	if pState.writeCalls.Load() != 0 {
		t.Fatalf("sync mutated panel (%d writes)", pState.writeCalls.Load())
	}
	for _, c := range mp.Calls() {
		if c.Op == "create" || c.Op == "update" || c.Op == "restore" {
			t.Fatalf("sync mutated DNS provider: %+v", c)
		}
	}

	// 3. Trustworthy Actor Attribution: when a verified AutomationOperation matches target & revision hash.
	advance(2 * time.Minute)
	nextRec := dnsmanager.DNSRecord{
		ID: "cf-rec-1", Zone: "dgkkala.ir", Name: "edge.dgkkala.ir", Type: "A",
		Content: "198.51.100.88", TTL: 60, Proxied: false, OwnerTag: "clivpn-managed",
	}
	expectedRev := dnsmanager.RecordRevisionHash(nextRec)
	_ = st.InsertAutomationOperation(storage.AutomationOperationRecord{
		OperationID:      "op-trusted-1",
		IncidentID:       "inc-1",
		ServiceID:        "svc-edge",
		RecordKey:        dnsmanager.CanonicalRecordKey("mock", "dgkkala.ir", "edge.dgkkala.ir", "A"),
		Action:           dnsmanager.ActionFailoverDNS,
		AutomationMode:   ModeApproval,
		Actor:            "tg-admin:42",
		Status:           storage.AutoStateRecovered,
		ObservedRevision: expectedRev,
		DNSReadbackOK:    true,
		CreatedAt:        nowFn(),
		UpdatedAt:        nowFn(),
	})
	mp.SeedRecord(nextRec)

	if _, err := coord.SyncDNS(context.Background(), SyncOptions{Trigger: "on_demand"}); err != nil {
		t.Fatalf("SyncDNS after trusted op: %v", err)
	}
	dnsDrifts, _ := st.ListInfraDriftEvents(storage.InfraDriftFilter{EntityType: "dns_record", ChangeKind: "dns_destination_changed", Limit: 5})
	if len(dnsDrifts) == 0 || !dnsDrifts[0].ActorTrustworthy || dnsDrifts[0].Actor != "tg-admin:42" {
		t.Fatalf("expected verified actor attribution for matching operation, got %+v", dnsDrifts)
	}

	// 4. Verify Change-Event stream mode vs fast-path no-changes & delta trigger.
	mp.EnableChangeEvents(true)
	if _, err := coord.SyncDNS(context.Background(), SyncOptions{Trigger: "periodic"}); err != nil {
		t.Fatalf("SyncDNS seeding cursor: %v", err)
	}
	callsBefore := len(mp.Calls())
	oSkip, err := coord.SyncDNS(context.Background(), SyncOptions{Trigger: "periodic"})
	if err != nil || !oSkip.SkippedNoChanges || oSkip.SyncMode != "change_events" {
		t.Fatalf("expected change_events fast-path skip when unchanged, got %+v err=%v", oSkip, err)
	}
	// Confirm change event triggers refresh on next run.
	mp.EmitChangeEvent(dnsmanager.DNSChangeEvent{Zone: "dgkkala.ir", RecordID: "cf-rec-1", Action: "update"})
	mp.SeedRecord(dnsmanager.DNSRecord{
		ID: "cf-rec-1", Zone: "dgkkala.ir", Name: "edge.dgkkala.ir", Type: "A",
		Content: "198.51.100.89", TTL: 60, Proxied: false, OwnerTag: "clivpn-managed",
	})
	oRefreshed, err := coord.SyncDNS(context.Background(), SyncOptions{Trigger: "periodic"})
	if err != nil || oRefreshed.SkippedNoChanges || oRefreshed.DriftDetected == 0 {
		t.Fatalf("expected change event to trigger refresh & detect drift (prevCalls=%d), got %+v err=%v", callsBefore, oRefreshed, err)
	}
	// The persisted panel status must not claim zero drift after real drift was detected.
	panelStatuses, _ := st.ListInfraSyncStatuses(storage.InfraSyncTargetPanel)
	if len(panelStatuses) != 1 || panelStatuses[0].DriftDetectedCount == 0 {
		t.Fatalf("panel status hid detected drift: %+v", panelStatuses)
	}
	_ = res2
}

func TestPhase3SyncFailureStaleSingleFlightTimeoutAndRestartRecovery(t *testing.T) {
	st, err := storage.Open(filepath.Join(t.TempDir(), "phase3-resilience.db"))
	if err != nil {
		t.Fatalf("storage.Open: %v", err)
	}
	defer st.Close()

	now := time.Date(2026, 12, 8, 18, 0, 0, 0, time.UTC)
	pState := &phase3MockPanelState{
		nodes: []map[string]any{{"id": "master", "name": "Master", "address": "198.51.100.10", "online": true}},
		inbounds: []map[string]any{{
			"id": 1, "port": 443, "listen": "0.0.0.0", "protocol": "vless", "remark": "Edge", "enable": true,
		}},
	}
	pSrv := newPhase3MockPanel(t, pState)
	defer pSrv.Close()

	mp := dnsmanager.NewMockProvider([]string{"dgkkala.ir"})
	mp.SeedRecord(dnsmanager.DNSRecord{
		ID: "r-1", Zone: "dgkkala.ir", Name: "a.dgkkala.ir", Type: "A", Content: "198.51.100.10", TTL: 60,
	})
	dnsEng := dnsmanager.NewEngine(st, mp, nil, nil, nil, dnsmanager.EngineConfig{
		Enabled: true, ProviderName: "mock", AllowedZones: []string{"dgkkala.ir"},
	}, func() time.Time { return now })

	cfg := config.Default()
	cfg.Panel.XUIURL = pSrv.URL
	cfg.Panel.APIToken = "panel-secret"
	cfg.Panel.SyncMaxRetries = 0
	cfg.Automation.SyncConcurrency = 2
	cfg.DNSManager.Enabled = true
	cfg.DNSManager.Provider = "mock"
	cfg.DNSManager.AllowedZones = []string{"dgkkala.ir"}

	prober := &stubPhase3Prober{certValid: true}
	coord := NewSyncCoordinator(cfg, st, dnsEng, nil, prober, func() time.Time { return now })

	// 1. Seed initial good state.
	if _, err := coord.SyncAll(context.Background(), SyncOptions{Trigger: "startup"}); err != nil {
		t.Fatalf("initial sync failed: %v", err)
	}
	stPanelOK, _, _ := st.GetInfraSyncStatus("panel:" + func() string {
		c, _ := xui.NewClient(pSrv.URL, "", "", "")
		return c.PanelIdentity()
	}())
	if stPanelOK.LastSuccessAt.IsZero() || stPanelOK.Status != storage.InfraSyncStatusOK {
		t.Fatalf("expected OK panel sync status, got %+v", stPanelOK)
	}

	// 2. Simulate panel & DNS outages: snapshots MUST be preserved. The panel twin
	// stays last-known-good current (failure is in sync status); DNS keeps its stale mark.
	pState.mu.Lock()
	pState.failHTTP = true
	pState.mu.Unlock()
	mp.SimulateListError("dgkkala.ir", fmt.Errorf("%w: timeout", dnsmanager.ErrProviderUnavailable))

	_, failErr := coord.SyncAll(context.Background(), SyncOptions{Trigger: "periodic"})
	if failErr == nil {
		t.Fatal("expected error when both panel and DNS fail")
	}
	tws, _ := st.ListInboundDigitalTwins(storage.InboundTwinFilter{IncludeStale: true})
	dnsRecs, _ := st.ListDiscoveredDNSRecords(storage.DiscoveredDNSFilter{IncludeMissingUpstream: true})
	if len(tws) != 1 || tws[0].Stale || !tws[0].PresentUpstream || len(dnsRecs) != 1 || !dnsRecs[0].Stale {
		t.Fatalf("expected preserved snapshots on outage (panel LKG current, DNS stale), got tws=%+v dns=%+v", tws, dnsRecs)
	}
	stPanelFail, _, _ := st.GetInfraSyncStatus(stPanelOK.TargetKey)
	if stPanelFail.ConsecutiveFailures != 1 || stPanelFail.LastSuccessAt.IsZero() {
		t.Fatalf("expected failure counter incremented while preserving last_success_at, got %+v", stPanelFail)
	}

	// Recover upstream cleanly.
	pState.mu.Lock()
	pState.failHTTP = false
	pState.mu.Unlock()

	// 3. Single-flight deduplication: two overlapping SyncPanel calls share one upstream list request.
	gate := make(chan struct{})
	pState.mu.Lock()
	pState.blockGate = gate
	pState.mu.Unlock()
	beforeCalls := pState.listCalls.Load()

	var wg sync.WaitGroup
	var err1, err2 error
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, err1 = coord.SyncPanel(context.Background(), SyncOptions{Trigger: "periodic"})
	}()
	go func() {
		defer wg.Done()
		_, err2 = coord.SyncPanel(context.Background(), SyncOptions{Trigger: "on_demand"})
	}()
	time.Sleep(40 * time.Millisecond)
	close(gate)
	wg.Wait()
	pState.mu.Lock()
	pState.blockGate = nil
	pState.mu.Unlock()

	if err1 != nil || err2 != nil {
		t.Fatalf("single-flight callers failed: err1=%v err2=%v", err1, err2)
	}
	if delta := pState.listCalls.Load() - beforeCalls; delta != 1 {
		t.Fatalf("expected single-flight to invoke panel list once, got %d calls", delta)
	}

	// 4. Context cancellation & bounded health concurrency check.
	for i := 0; i < 6; i++ {
		_ = st.UpsertServiceEndpoint(storage.ServiceEndpointRecord{
			ServiceID: fmt.Sprintf("svc-conc-%d", i), DNSZone: "dgkkala.ir", RecordName: fmt.Sprintf("c%d.dgkkala.ir", i),
			RecordType: "A", UpdatedAt: now,
		})
	}
	if _, err := coord.SyncServiceHealth(context.Background(), "periodic"); err != nil {
		t.Fatalf("SyncServiceHealth: %v", err)
	}
	if prober.maxInFlight.Load() > 2 {
		t.Fatalf("SyncConcurrency bound 2 violated: observed %d concurrent probes", prober.maxInFlight.Load())
	}
	canceledCtx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := coord.SyncAll(canceledCtx, SyncOptions{Trigger: "on_demand"}); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled on pre-canceled sync, got %v", err)
	}

	// 5. Crash/Restart reconciliation clears dangling in_progress while retaining last-known-good state.
	_ = st.BeginInfraSyncAttempt(stPanelOK.TargetKey, storage.InfraSyncTargetPanel, "3x-ui", "3x-ui", "periodic", now)
	nRec, err := coord.ReconcileRestart(context.Background())
	if err != nil || nRec < 1 {
		t.Fatalf("expected interrupted in-flight sync reconciled, got n=%d err=%v", nRec, err)
	}
	afterRestart, _, _ := st.GetInfraSyncStatus(stPanelOK.TargetKey)
	if afterRestart.InProgress || afterRestart.Status != storage.InfraSyncStatusInterrupted || afterRestart.LastKnownGoodRevision == "" {
		t.Fatalf("restart reconciliation lost LKG or left in_progress: %+v", afterRestart)
	}
}

func TestPhase6SyncCoordinatorEmitsAsyncAIIEvents(t *testing.T) {
	st, err := storage.Open(filepath.Join(t.TempDir(), "phase6-sync.db"))
	if err != nil {
		t.Fatalf("storage.Open: %v", err)
	}
	defer st.Close()

	now := time.Date(2026, 12, 8, 19, 0, 0, 0, time.UTC)
	pState := &phase3MockPanelState{
		nodes: []map[string]any{{"id": "master", "name": "Master", "address": "198.51.100.10", "online": true}},
		inbounds: []map[string]any{{
			"id": 1, "port": 443, "listen": "0.0.0.0", "protocol": "vless", "remark": "Edge", "enable": true,
		}},
	}
	pSrv := newPhase3MockPanel(t, pState)
	defer pSrv.Close()

	mp := dnsmanager.NewMockProvider([]string{"dgkkala.ir"})
	mp.SeedRecord(dnsmanager.DNSRecord{
		ID: "r-1", Zone: "dgkkala.ir", Name: "edge.dgkkala.ir", Type: "A", Content: "198.51.100.10", TTL: 60,
	})
	dnsEng := dnsmanager.NewEngine(st, mp, nil, nil, nil, dnsmanager.EngineConfig{
		Enabled: true, ProviderName: "mock", AllowedZones: []string{"dgkkala.ir"},
	}, func() time.Time { return now })

	cfg := config.Default()
	cfg.Panel.XUIURL = pSrv.URL
	cfg.Panel.APIToken = "panel-secret"
	cfg.DNSManager.Enabled = true
	cfg.DNSManager.Provider = "mock"
	cfg.DNSManager.AllowedZones = []string{"dgkkala.ir"}
	cfg.N8N.Enabled = true
	cfg.N8N.BaseURL = "http://127.0.0.1:59992" // unreachable: SyncAll must never fail or block
	cfg.N8N.AllowInsecureLoopback = true
	cfg.N8N.SigningSecret = "sync-phase6-secret-0123456789abcdef"
	cfg.N8N.AllowedWorkflows = []string{
		orchestration.WorkflowIncidentNotification,
		orchestration.WorkflowAuthorizedDNSRecovery,
		orchestration.WorkflowRecoveryVerification,
		orchestration.WorkflowRecoveryFailureReport,
	}

	n8nClient, err := orchestration.NewClient(cfg.N8N, st, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}

	_ = st.UpsertServiceEndpoint(storage.ServiceEndpointRecord{
		ServiceID: "svc-sync-1", DNSZone: "dgkkala.ir", RecordName: "edge.dgkkala.ir",
		RecordType: "A", NodeID: "master", InboundID: 1, CertCompatible: true, UpdatedAt: now,
	})

	prober := &stubPhase3Prober{certValid: false, tlsErr: "tls expired"}
	coord := NewSyncCoordinator(cfg, st, dnsEng, nil, prober, func() time.Time { return now })
	coord.SetN8NClient(n8nClient)

	if _, err := coord.SyncAll(context.Background(), SyncOptions{Trigger: "manual"}); err != nil {
		t.Fatalf("SyncAll must succeed despite offline n8n, got err=%v", err)
	}

	// Mutate panel inbound port to trigger config drift notification.
	pState.mu.Lock()
	pState.inbounds[0]["port"] = 8443
	pState.mu.Unlock()
	now = now.Add(30 * time.Second)
	if _, err := coord.SyncPanel(context.Background(), SyncOptions{Trigger: "periodic"}); err != nil {
		t.Fatalf("SyncPanel drift check: %v", err)
	}

	outbox, err := st.ListOutbox(50)
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, it := range outbox {
		seen[it.EventType] = true
	}
	for _, want := range []string{
		orchestration.EventInboundInventorySynced,
		orchestration.EventDNSInventorySynced,
		orchestration.EventServiceQualityMonitored,
		orchestration.EventInfraDiscoveryReport,
		orchestration.EventConfigDriftDetected,
	} {
		if !seen[want] {
			t.Fatalf("expected async outbox event %q from SyncCoordinator, got %v", want, seen)
		}
	}
}

func TestSyncPanelDryRunNeverWritesInventoryOrStatus(t *testing.T) {
	st, err := storage.Open(filepath.Join(t.TempDir(), "dry-run.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	now := time.Date(2026, 12, 8, 21, 0, 0, 0, time.UTC)
	for id := 1; id <= 20; id++ {
		if err := st.UpsertInbounds([]storage.Inbound{{ID: id, NodeID: "master", Port: uint16(10000 + id), Protocol: "vless"}}); err != nil {
			t.Fatal(err)
		}
	}
	state := &phase3MockPanelState{}
	for id := 1; id <= 15; id++ {
		state.inbounds = append(state.inbounds, map[string]any{
			"id": id, "port": 10000 + id, "listen": "0.0.0.0", "protocol": "vless",
			"remark": fmt.Sprintf("Edge %d", id), "enable": true,
		})
	}
	srv := newPhase3MockPanel(t, state)
	defer srv.Close()
	cfg := config.Default()
	cfg.Panel.XUIURL = srv.URL
	cfg.Panel.APIToken = "tok"
	coord := NewSyncCoordinator(cfg, st, nil, nil, nil, func() time.Time { return now })

	out, err := coord.SyncPanel(context.Background(), SyncOptions{Trigger: "cli", DryRun: true})
	if err != nil {
		t.Fatal(err)
	}
	if !out.DryRun || out.Preview == nil {
		t.Fatalf("dry-run outcome missing preview: %+v", out)
	}
	if out.Preview.Current != 15 || out.Preview.Stale != 5 || out.Preview.Total != 20 {
		t.Fatalf("preview = %+v, want current=15 stale=5 total=20", out.Preview)
	}
	if out.Preview.TombstonedByReason[storage.InboundStaleMissingUpstream] != 5 {
		t.Fatalf("preview reasons = %v, want 5 missing_upstream", out.Preview.TombstonedByReason)
	}
	// Nothing from the preview may persist: no tombstones, no claims, no status, no twins.
	counts, _ := st.InboundCounts()
	if counts.Current != 20 || counts.Stale != 0 {
		t.Fatalf("dry-run changed inventory: %+v", counts)
	}
	if statuses, _ := st.ListInfraSyncStatuses(storage.InfraSyncTargetPanel); len(statuses) != 0 {
		t.Fatalf("dry-run wrote sync status: %+v", statuses)
	}
	if twins, _ := st.ListInboundDigitalTwins(storage.InboundTwinFilter{IncludeStale: true}); len(twins) != 0 {
		t.Fatalf("dry-run wrote twins: %+v", twins)
	}
}

func TestSyncPanelTombstonesLegacyInboundsAndIsIdempotent(t *testing.T) {
	st, err := storage.Open(filepath.Join(t.TempDir(), "legacy-tombstones.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	now := time.Date(2026, 12, 8, 20, 0, 0, 0, time.UTC)
	nowFn := func() time.Time { return now }

	// Legacy pre-source-scoped inventory: 20 identities, 14 distinct names.
	for id := 1; id <= 20; id++ {
		if err := st.UpsertInbounds([]storage.Inbound{{
			ID: id, NodeID: "master", Port: uint16(10000 + id), Protocol: "vless",
			Transport: "tcp", Security: "tls", Tag: fmt.Sprintf("Edge %d", ((id-1)%14)+1),
		}}); err != nil {
			t.Fatal(err)
		}
	}

	// No separate panel node identities: the panel is the single local identity, so
	// observed inbounds are attributed to master exactly like the legacy rows.
	state := &phase3MockPanelState{}
	for id := 1; id <= 15; id++ {
		state.inbounds = append(state.inbounds, map[string]any{
			"id": id, "port": 10000 + id, "listen": "0.0.0.0", "protocol": "vless",
			"remark": fmt.Sprintf("Edge %d", ((id-1)%14)+1), "tag": fmt.Sprintf("tag-%d", id), "enable": true,
		})
	}
	srv := newPhase3MockPanel(t, state)
	defer srv.Close()

	cfg := config.Default()
	cfg.Panel.XUIURL = srv.URL
	cfg.Panel.APIToken = "panel-token-not-secret"
	cfg.Panel.NodeID = "master"
	cfg.DNSManager.PreferChangeEvents = true
	coord := NewSyncCoordinator(cfg, st, nil, nil, nil, nowFn)

	if _, err := coord.SyncPanel(context.Background(), SyncOptions{Trigger: "startup"}); err != nil {
		t.Fatalf("initial SyncPanel: %v", err)
	}
	counts, err := st.InboundCounts()
	if err != nil {
		t.Fatal(err)
	}
	if counts.Current != 15 || counts.Stale != 5 || counts.Total != 20 {
		t.Fatalf("after sync counts = %+v, want current=15 stale=5 total=20", counts)
	}
	if counts.StaleMissingUpstream != 5 || counts.StaleSuperseded != 0 {
		t.Fatalf("tombstone reasons = missing:%d superseded:%d, want 5/0", counts.StaleMissingUpstream, counts.StaleSuperseded)
	}
	// Inventory sync is read-only against x-ui: subscription/inbound configuration
	// is never rewritten from CliVPN.
	if writes := state.writeCalls.Load(); writes != 0 {
		t.Fatalf("sync issued %d panel write(s)", writes)
	}
	rep, err := BuildInfraInventoryReport(st, now)
	if err != nil {
		t.Fatal(err)
	}
	// 14 is the distinct display-name count over 15 current twins; it is not an
	// inbound identity count. The 5 retired rows live in the legacy inbounds table.
	if rep.InboundCount != 15 || rep.StaleInbounds != 0 || rep.TotalInboundRecords != 15 || rep.UniqueInboundNames != 14 {
		t.Fatalf("report = current:%d stale:%d total:%d unique_names:%d, want 15/0/15/14",
			rep.InboundCount, rep.StaleInbounds, rep.TotalInboundRecords, rep.UniqueInboundNames)
	}
	if rep.DuplicateInboundRows != 2 {
		t.Fatalf("duplicate-name rows = %d, want 2", rep.DuplicateInboundRows)
	}
	statuses, err := st.ListInfraSyncStatuses(storage.InfraSyncTargetPanel)
	if err != nil || len(statuses) != 1 {
		t.Fatalf("panel sync status: len=%d err=%v", len(statuses), err)
	}
	if statuses[0].RecordsObserved != 15 || statuses[0].CurrentRecords != 15 || statuses[0].StaleRecords != 5 || statuses[0].PrunedRecords != 0 {
		t.Fatalf("sync status = obs:%d current:%d stale:%d pruned:%d, want 15/15/5/0",
			statuses[0].RecordsObserved, statuses[0].CurrentRecords, statuses[0].StaleRecords, statuses[0].PrunedRecords)
	}
	if !strings.Contains(statuses[0].LastKnownGoodSummary, "stale=5") || !strings.Contains(statuses[0].LastKnownGoodSummary, "total=20") {
		t.Fatalf("sync summary does not expose stale/total drift: %q", statuses[0].LastKnownGoodSummary)
	}

	// The change-event no-op path must report current/tombstone counts, not all
	// rows as "observed".
	state.eventsFeed = true
	state.eventsDirty = false
	noChange, err := coord.SyncPanel(context.Background(), SyncOptions{Trigger: "periodic"})
	if err != nil {
		t.Fatalf("change-event no-op SyncPanel: %v", err)
	}
	if !noChange.SkippedNoChanges || noChange.RecordsObserved != 15 || noChange.StaleRecords != 5 {
		t.Fatalf("no-change outcome = skipped:%v obs:%d stale:%d, want true/15/5",
			noChange.SkippedNoChanges, noChange.RecordsObserved, noChange.StaleRecords)
	}
	state.eventsFeed = false

	all, _ := st.InboundsIncludingStale()
	staleSince := map[int]time.Time{}
	for _, in := range all {
		if in.Stale {
			staleSince[in.ID] = in.StaleSince
		}
	}

	// A second identical pass must not duplicate rows or rewrite tombstone times.
	now = now.Add(time.Minute)
	if _, err := coord.SyncPanel(context.Background(), SyncOptions{Trigger: "periodic"}); err != nil {
		t.Fatalf("second SyncPanel: %v", err)
	}
	counts2, _ := st.InboundCounts()
	if counts2 != counts {
		t.Fatalf("second sync changed counts: %+v -> %+v", counts, counts2)
	}
	all2, _ := st.InboundsIncludingStale()
	if len(all2) != 20 {
		t.Fatalf("second sync duplicated inbounds: %d", len(all2))
	}
	for _, in := range all2 {
		if ts, ok := staleSince[in.ID]; ok && !ts.Equal(in.StaleSince) {
			t.Fatalf("tombstone %d rewritten on idempotent sync: %s -> %s", in.ID, ts, in.StaleSince)
		}
	}
}
