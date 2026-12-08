package dnsmanager

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"clivpn/internal/storage"
)

type cfMockZone struct {
	ID      string
	Records []cfDNSRecordPayload
}

type cfDiscoveryHarness struct {
	mu           sync.Mutex
	srv          *httptest.Server
	token        string
	zones        map[string]*cfMockZone
	zoneByID     map[string]string
	methodCounts map[string]int
	listCalls    map[string]int
	forcedErr    map[string]func(callNum, page int) (status int, headers map[string]string, body string, rawOverride bool)
}

func newCFDiscoveryHarness(t *testing.T, token string) *cfDiscoveryHarness {
	t.Helper()
	h := &cfDiscoveryHarness{
		token:        token,
		zones:        make(map[string]*cfMockZone),
		zoneByID:     make(map[string]string),
		methodCounts: make(map[string]int),
		listCalls:    make(map[string]int),
		forcedErr:    make(map[string]func(int, int) (int, map[string]string, string, bool)),
	}
	h.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h.mu.Lock()
		h.methodCounts[r.Method]++
		tok := h.token
		h.mu.Unlock()

		if r.Header.Get("Authorization") != "Bearer "+tok {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"success":false,"errors":[{"code":10000,"message":"Authentication error"}]}`))
			return
		}
		w.Header().Set("Content-Type", "application/json")

		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/zones":
			zName := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("name")))
			h.mu.Lock()
			if fn, ok := h.forcedErr["zones:"+zName]; ok {
				h.listCalls["zones:"+zName]++
				call := h.listCalls["zones:"+zName]
				h.mu.Unlock()
				if status, hdrs, body, over := fn(call, 0); over {
					for k, v := range hdrs {
						w.Header().Set(k, v)
					}
					w.WriteHeader(status)
					_, _ = w.Write([]byte(body))
					return
				}
				h.mu.Lock()
			}
			z, ok := h.zones[zName]
			h.mu.Unlock()
			if !ok {
				_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "result": []any{}})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success": true,
				"result":  []map[string]any{{"id": z.ID, "name": zName, "status": "active"}},
			})

		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/zones/") && strings.HasSuffix(r.URL.Path, "/dns_records"):
			parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
			if len(parts) != 3 {
				http.NotFound(w, r)
				return
			}
			zid := parts[1]
			page, _ := strconv.Atoi(r.URL.Query().Get("page"))
			if page <= 0 {
				page = 1
			}
			perPage, _ := strconv.Atoi(r.URL.Query().Get("per_page"))
			if perPage <= 0 {
				perPage = 100
			}

			h.mu.Lock()
			zName := h.zoneByID[zid]
			h.listCalls[zName]++
			call := h.listCalls[zName]
			fn := h.forcedErr[zName]
			z := h.zones[zName]
			var all []cfDNSRecordPayload
			if z != nil {
				all = append([]cfDNSRecordPayload(nil), z.Records...)
			}
			h.mu.Unlock()

			if fn != nil {
				if status, hdrs, body, over := fn(call, page); over {
					for k, v := range hdrs {
						w.Header().Set(k, v)
					}
					w.WriteHeader(status)
					_, _ = w.Write([]byte(body))
					return
				}
			}

			total := len(all)
			totalPages := 1
			if total > 0 {
				totalPages = (total + perPage - 1) / perPage
			}
			start := (page - 1) * perPage
			if start > total {
				start = total
			}
			end := start + perPage
			if end > total {
				end = total
			}
			slice := all[start:end]
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success": true,
				"result":  slice,
				"result_info": map[string]any{
					"page":        page,
					"per_page":    perPage,
					"count":       len(slice),
					"total_count": total,
					"total_pages": totalPages,
				},
			})

		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(h.srv.Close)
	return h
}

func (h *cfDiscoveryHarness) setZone(name, id string, recs []cfDNSRecordPayload) {
	h.mu.Lock()
	defer h.mu.Unlock()
	clean := strings.ToLower(name)
	h.zones[clean] = &cfMockZone{ID: id, Records: append([]cfDNSRecordPayload(nil), recs...)}
	h.zoneByID[id] = clean
}

func (h *cfDiscoveryHarness) assertZeroWrites(t *testing.T) {
	t.Helper()
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, m := range []string{http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete} {
		if h.methodCounts[m] != 0 {
			t.Fatalf("discovery MUST perform zero %s writes, got %d", m, h.methodCounts[m])
		}
	}
}

func openDiscoveryStore(t *testing.T) (*storage.Store, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "disc.db")
	st, err := storage.Open(path)
	if err != nil {
		t.Fatalf("storage.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st, path
}

func TestPhase1DiscoveryAllowedZonesScaleDuplicatesAmbiguityAndRestart(t *testing.T) {
	now := time.Date(2026, 12, 8, 2, 0, 0, 0, time.UTC)
	h := newCFDiscoveryHarness(t, "cf-secret-phase1")

	// Seed 650 records in dgkkala.ir (including duplicate IDs, multi-host A sharing, AAAA, CNAME, TXT, MX)
	// plus 600 records in dgkkala1.ir => 1,250 total unique records (> 1000) across 13 pages at pageSize=100!
	var dgk1, dgk2 []cfDNSRecordPayload
	dgk1 = append(dgk1,
		cfDNSRecordPayload{ID: "dgk1-a-matched", ZoneID: "zid-dgk1", ZoneName: "dgkkala.ir", Name: "edge.dgkkala.ir", Type: "A", Content: "203.0.113.10", TTL: 60, Proxied: false, Comment: "clivpn-owner=clivpn-managed", ModifiedOn: "2026-12-08T01:00:00Z"},
		// Unmatched record missing clivpn-owner comment (comment is human text only!)
		cfDNSRecordPayload{ID: "dgk1-aaaa-unverified", ZoneID: "zid-dgk1", ZoneName: "dgkkala.ir", Name: "edge.dgkkala.ir", Type: "AAAA", Content: "2001:db8::10", TTL: 120, Proxied: true, Comment: "edge ipv6 without owner prefix", ModifiedOn: "2026-12-08T01:05:00Z"},
		// Two A records sharing exact hostname ambig.dgkkala.ir -> must be Ambiguous!
		cfDNSRecordPayload{ID: "dgk1-rr-1", ZoneID: "zid-dgk1", ZoneName: "dgkkala.ir", Name: "ambig.dgkkala.ir", Type: "A", Content: "198.51.100.1", TTL: 60, Comment: "clivpn-owner=clivpn-managed"},
		cfDNSRecordPayload{ID: "dgk1-rr-2", ZoneID: "zid-dgk1", ZoneName: "dgkkala.ir", Name: "ambig.dgkkala.ir", Type: "A", Content: "198.51.100.2", TTL: 60, Comment: "clivpn-owner=clivpn-managed"},
		cfDNSRecordPayload{ID: "dgk1-cname-1", ZoneID: "zid-dgk1", ZoneName: "dgkkala.ir", Name: "cdn.dgkkala.ir", Type: "CNAME", Content: "origin.dgkkala.ir", TTL: 300, Proxied: true},
		cfDNSRecordPayload{ID: "dgk1-mx-1", ZoneID: "zid-dgk1", ZoneName: "dgkkala.ir", Name: "dgkkala.ir", Type: "MX", Content: "mail.dgkkala.ir", TTL: 3600},
	)
	for i := len(dgk1); i < 650; i++ {
		dgk1 = append(dgk1, cfDNSRecordPayload{
			ID: fmt.Sprintf("dgk1-syn-%04d", i), ZoneID: "zid-dgk1", ZoneName: "dgkkala.ir",
			Name: fmt.Sprintf("n%04d.dgkkala.ir", i), Type: "A",
			Content: fmt.Sprintf("192.0.2.%d", (i%200)+1), TTL: 60,
		})
	}
	// Inject a duplicate provider ID within dgkkala.ir across pages to test stable-ID deduplication!
	dgk1 = append(dgk1, dgk1[0])

	for i := 0; i < 600; i++ {
		rtype := "A"
		content := fmt.Sprintf("198.18.%d.%d", i/200, (i%200)+1)
		switch i % 4 {
		case 1:
			rtype = "AAAA"
			content = fmt.Sprintf("2001:db8:1::%x", i)
		case 2:
			rtype = "CNAME"
			content = fmt.Sprintf("target%d.dgkkala1.ir", i)
		case 3:
			rtype = "TXT"
			content = fmt.Sprintf("txt-val-%d", i)
		}
		dgk2 = append(dgk2, cfDNSRecordPayload{
			ID: fmt.Sprintf("dgk2-syn-%04d", i), ZoneID: "zid-dgk2", ZoneName: "dgkkala1.ir",
			Name: fmt.Sprintf("node%04d.dgkkala1.ir", i), Type: rtype, Content: content, TTL: 120,
			Comment: func() string {
				if i == 0 {
					return "clivpn-owner=clivpn-managed"
				}
				return ""
			}(),
		})
	}
	h.setZone("dgkkala.ir", "zid-dgk1", dgk1)
	h.setZone("dgkkala1.ir", "zid-dgk2", dgk2)

	st, dbPath := openDiscoveryStore(t)
	// Pre-register only 1 endpoint matched to edge.dgkkala.ir (already operator-authorized),
	// and 1 endpoint matched to ambig.dgkkala.ir to verify ambiguity still blocks authorization.
	_ = st.UpsertServiceEndpoint(storage.ServiceEndpointRecord{
		ServiceID: "svc-edge", DNSZone: "dgkkala.ir", RecordID: "dgk1-a-matched",
		RecordName: "edge.dgkkala.ir", RecordType: "A", CurrentDestination: "203.0.113.10",
		OwnershipVerified: true, Authorized: true, UpdatedAt: now,
	})
	_ = st.UpsertServiceEndpoint(storage.ServiceEndpointRecord{
		ServiceID: "svc-ambig", DNSZone: "dgkkala.ir", RecordName: "ambig.dgkkala.ir",
		RecordType: "A", CurrentDestination: "198.51.100.1",
		OwnershipVerified: true, Authorized: true, UpdatedAt: now,
	})

	cf, err := NewCloudflareProvider(CloudflareConfig{
		BaseURL:               h.srv.URL,
		APIToken:              "cf-secret-phase1",
		AllowedZones:          []string{"dgkkala.ir", "dgkkala1.ir"},
		AllowInsecureLoopback: true,
		PageSize:              100,
	})
	if err != nil {
		t.Fatalf("NewCloudflareProvider: %v", err)
	}
	cfg := EngineConfig{
		Enabled:            true,
		ProviderName:       "cloudflare",
		AllowedZones:       []string{"dgkkala.ir", "dgkkala1.ir"},
		ManagedRecordOwner: "clivpn-managed",
	}

	// Before discovery, status must report not_yet_executed (not verified zero).
	beforeStatus, err := InspectInventoryStatus(st, cfg, cf, now, time.Hour)
	if err != nil || beforeStatus.DiscoveryState != DiscoveryStateNotExecuted || beforeStatus.DiscoveryExecuted || beforeStatus.VerifiedZero {
		t.Fatalf("expected not_yet_executed before discovery, got %+v err=%v", beforeStatus, err)
	}

	// Execute full discovery across dgkkala.ir & dgkkala1.ir.
	rep, err := DiscoverInventory(context.Background(), st, cf, cfg, DiscoveryOptions{Now: func() time.Time { return now }})
	if err != nil {
		t.Fatalf("DiscoverInventory: %v", err)
	}
	h.assertZeroWrites(t)

	if rep.TotalRecords != 1250 {
		t.Fatalf("expected 1250 unique records across both zones, got %d (zones=%+v)", rep.TotalRecords, rep.ZoneReports)
	}
	if rep.ZoneReports[0].DuplicatesRemoved != 1 || rep.ZoneReports[0].PagesFetched != 7 || rep.ZoneReports[1].PagesFetched != 6 {
		t.Fatalf("unexpected pagination/dedup counts: %+v", rep.ZoneReports)
	}
	if rep.MatchedCount != 1 || rep.AmbiguousCount != 2 || rep.AuthorizedCount != 1 {
		t.Fatalf("unexpected reconciliation counts (matched=%d ambig=%d auth=%d): %+v",
			rep.MatchedCount, rep.AmbiguousCount, rep.AuthorizedCount, rep)
	}
	// Crucial invariant: unmatched records MUST NOT auto-create service_endpoints or managed_dns_records!
	epsAfter, _ := st.ListServiceEndpoints()
	mRecsAfter, _ := st.ListManagedDNSRecords()
	if len(epsAfter) != 2 || len(mRecsAfter) != 0 {
		t.Fatalf("discovery mutated managed registries! eps=%d managed=%d", len(epsAfter), len(mRecsAfter))
	}

	// Repeated sync: remove n0649.dgkkala.ir upstream and verify missing_upstream + preserved discovered_at.
	t2 := now.Add(30 * time.Minute)
	dgk1V2 := append([]cfDNSRecordPayload(nil), dgk1[:len(dgk1)-2]...) // drops duplicate & n0649
	h.setZone("dgkkala.ir", "zid-dgk1", dgk1V2)

	rep2, err := DiscoverInventory(context.Background(), st, cf, cfg, DiscoveryOptions{Now: func() time.Time { return t2 }})
	if err != nil {
		t.Fatalf("DiscoverInventory repeat: %v", err)
	}
	if rep2.TotalRecords != 1249 || rep2.MissingUpstream != 1 {
		t.Fatalf("expected 1249 active and 1 missing_upstream on second sync, got total=%d missing=%d", rep2.TotalRecords, rep2.MissingUpstream)
	}

	// Simulate restart: reopen SQLite from disk and check persisted status + records without hitting API.
	_ = st.Close()
	st2, err := storage.Open(dbPath)
	if err != nil {
		t.Fatalf("reopen store: %v", err)
	}
	defer st2.Close()

	afterStatus, err := InspectInventoryStatus(st2, cfg, cf, t2, time.Hour)
	if err != nil {
		t.Fatalf("InspectInventoryStatus after restart: %v", err)
	}
	if afterStatus.DiscoveredRecords != 1249 || afterStatus.ManagedRecords != 0 || afterStatus.MissingUpstream != 1 || afterStatus.DiscoveryState != DiscoveryStateSynchronized {
		t.Fatalf("unexpected status after restart: %+v", afterStatus)
	}
	ambigRows, err := st2.ListDiscoveredDNSRecords(storage.DiscoveredDNSFilter{State: storage.DNSInventoryAmbiguous})
	if err != nil || len(ambigRows) != 2 {
		t.Fatalf("expected 2 persisted ambiguous rows, got %d err=%v", len(ambigRows), err)
	}
	for _, r := range ambigRows {
		if r.Authorized {
			t.Fatalf("ambiguous record must never be marked authorized: %+v", r)
		}
	}
	missingRows, err := st2.ListDiscoveredDNSRecords(storage.DiscoveredDNSFilter{State: storage.DNSInventoryMissingUpstream})
	if err != nil || len(missingRows) != 1 || missingRows[0].ProviderRecordID != "dgk1-syn-0649" {
		t.Fatalf("expected dgk1-syn-0649 marked missing_upstream, got %+v err=%v", missingRows, err)
	}
	edgeRows, err := st2.ListDiscoveredDNSRecords(storage.DiscoveredDNSFilter{Zone: "dgkkala.ir", RecordType: "A", State: storage.DNSInventoryMatched})
	if err != nil || len(edgeRows) != 1 || !edgeRows[0].DiscoveredAt.Equal(now) || !edgeRows[0].LastSeenAt.Equal(t2) {
		t.Fatalf("expected matched edge record preserving discovered_at=%v and updating last_seen_at=%v, got %+v err=%v", now, t2, edgeRows, err)
	}
	h.assertZeroWrites(t)
}

func TestPhase1EmptyZonesUnauthorizedScopeAuthRateLimitAndPartialFailure(t *testing.T) {
	now := time.Date(2026, 12, 8, 4, 0, 0, 0, time.UTC)

	t.Run("genuine_verified_empty_zones", func(t *testing.T) {
		h := newCFDiscoveryHarness(t, "cf-empty-tok")
		h.setZone("dgkkala.ir", "zid-1", nil)
		h.setZone("dgkkala1.ir", "zid-2", nil)
		st, _ := openDiscoveryStore(t)

		cf, err := NewCloudflareProvider(CloudflareConfig{
			BaseURL: h.srv.URL, APIToken: "cf-empty-tok",
			AllowedZones: []string{"dgkkala.ir", "dgkkala1.ir"}, AllowInsecureLoopback: true,
		})
		if err != nil {
			t.Fatal(err)
		}
		cfg := EngineConfig{Enabled: true, ProviderName: "cloudflare", AllowedZones: []string{"dgkkala.ir", "dgkkala1.ir"}, ManagedRecordOwner: "clivpn-managed"}
		rep, err := DiscoverInventory(context.Background(), st, cf, cfg, DiscoveryOptions{Now: func() time.Time { return now }})
		if err != nil || rep.OverallStatus != DiscoveryStateVerifiedZero || rep.TotalRecords != 0 {
			t.Fatalf("expected verified_zero, got rep=%+v err=%v", rep, err)
		}
		status, err := InspectInventoryStatus(st, cfg, cf, now, time.Hour)
		if err != nil || status.DiscoveryState != DiscoveryStateVerifiedZero || !status.VerifiedZero || !status.DiscoveryExecuted || !status.ProviderAvailable {
			t.Fatalf("unexpected empty-zone status: %+v err=%v", status, err)
		}
		h.assertZeroWrites(t)
	})

	t.Run("unauthorized_zone_and_out_of_scope_record_rejection", func(t *testing.T) {
		h := newCFDiscoveryHarness(t, "cf-scope-tok")
		h.setZone("dgkkala.ir", "zid-1", []cfDNSRecordPayload{
			{ID: "bad-scope", ZoneID: "zid-1", ZoneName: "dgkkala.ir", Name: "steal.evil.com", Type: "A", Content: "198.51.100.99", TTL: 60},
		})
		st, _ := openDiscoveryStore(t)
		cf, _ := NewCloudflareProvider(CloudflareConfig{
			BaseURL: h.srv.URL, APIToken: "cf-scope-tok", AllowedZones: []string{"dgkkala.ir"}, AllowInsecureLoopback: true,
		})
		if _, err := cf.ListRecords(context.Background(), "dgkkala1.ir"); !errors.Is(err, ErrZoneUnauthorized) {
			t.Fatalf("expected ErrZoneUnauthorized for unauthorized zone, got %v", err)
		}
		if _, err := DiscoverInventory(context.Background(), st, cf, EngineConfig{Enabled: true, ProviderName: "cloudflare", AllowedZones: []string{"dgkkala.ir"}}, DiscoveryOptions{
			Zones: []string{"evil.com"},
		}); !errors.Is(err, ErrZoneUnauthorized) {
			t.Fatalf("expected ErrZoneUnauthorized in DiscoverInventory, got %v", err)
		}
		if _, err := cf.ListRecords(context.Background(), "dgkkala.ir"); !errors.Is(err, ErrZoneUnauthorized) {
			t.Fatalf("expected ErrZoneUnauthorized when API payload returns out-of-scope FQDN, got %v", err)
		}
		h.assertZeroWrites(t)
	})

	t.Run("rate_limit_retry_after_and_exponential_backoff", func(t *testing.T) {
		h := newCFDiscoveryHarness(t, "cf-rl-tok")
		h.setZone("dgkkala.ir", "zid-1", []cfDNSRecordPayload{
			{ID: "r-ok", ZoneID: "zid-1", ZoneName: "dgkkala.ir", Name: "ok.dgkkala.ir", Type: "A", Content: "203.0.113.5", TTL: 60},
		})
		h.forcedErr["dgkkala.ir"] = func(call, _ int) (int, map[string]string, string, bool) {
			switch call {
			case 1:
				return http.StatusTooManyRequests, map[string]string{"Retry-After": "2"}, `{"success":false,"errors":[{"code":429}]}`, true
			case 2:
				return http.StatusServiceUnavailable, nil, `{"success":false}`, true
			default:
				return 0, nil, "", false
			}
		}
		var slept []time.Duration
		cf, err := NewCloudflareProvider(CloudflareConfig{
			BaseURL:               h.srv.URL,
			APIToken:              "cf-rl-tok",
			AllowedZones:          []string{"dgkkala.ir"},
			AllowInsecureLoopback: true,
			MaxRetries:            3,
			BaseRetryDelay:        100 * time.Millisecond,
			MaxRetryDelay:         5 * time.Second,
			MaxRetryAfter:         10 * time.Second,
			Sleep: func(_ context.Context, d time.Duration) error {
				slept = append(slept, d)
				return nil
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		recs, err := cf.ListRecords(context.Background(), "dgkkala.ir")
		if err != nil || len(recs) != 1 {
			t.Fatalf("expected successful recovery after 429 + 503 retries, recs=%+v err=%v", recs, err)
		}
		if len(slept) != 2 || slept[0] != 2*time.Second || slept[1] != 200*time.Millisecond {
			t.Fatalf("unexpected retry sleeps (want Retry-After 2s then exp backoff 200ms): %v", slept)
		}

		// Oversized Retry-After > MaxRetryAfter must fail promptly cleanly without sleeping past cap.
		h.forcedErr["dgkkala.ir"] = func(_, _ int) (int, map[string]string, string, bool) {
			return http.StatusTooManyRequests, map[string]string{"Retry-After": "3600"}, `{"success":false}`, true
		}
		if _, err := cf.ListRecords(context.Background(), "dgkkala.ir"); !errors.Is(err, ErrRateLimited) {
			t.Fatalf("expected ErrRateLimited for huge Retry-After, got %v", err)
		}
		h.assertZeroWrites(t)
	})

	t.Run("auth_failure_and_partial_pagination_preserve_previous_snapshot", func(t *testing.T) {
		h := newCFDiscoveryHarness(t, "cf-auth-secret-xyz")
		recs := []cfDNSRecordPayload{
			{ID: "p1", ZoneID: "zid-1", ZoneName: "dgkkala.ir", Name: "a.dgkkala.ir", Type: "A", Content: "203.0.113.1", TTL: 60},
			{ID: "p2", ZoneID: "zid-1", ZoneName: "dgkkala.ir", Name: "b.dgkkala.ir", Type: "A", Content: "203.0.113.2", TTL: 60},
			{ID: "p3", ZoneID: "zid-1", ZoneName: "dgkkala.ir", Name: "c.dgkkala.ir", Type: "A", Content: "203.0.113.3", TTL: 60},
		}
		h.setZone("dgkkala.ir", "zid-1", recs)
		st, _ := openDiscoveryStore(t)

		cf, err := NewCloudflareProvider(CloudflareConfig{
			BaseURL:               h.srv.URL,
			APIToken:              "cf-auth-secret-xyz",
			AllowedZones:          []string{"dgkkala.ir"},
			AllowInsecureLoopback: true,
			PageSize:              2,
			MaxRetries:            1,
			BaseRetryDelay:        time.Millisecond,
			Sleep:                 func(context.Context, time.Duration) error { return nil },
		})
		if err != nil {
			t.Fatal(err)
		}
		cfg := EngineConfig{Enabled: true, ProviderName: "cloudflare", AllowedZones: []string{"dgkkala.ir"}, ManagedRecordOwner: "clivpn-managed"}

		// Initial complete discovery populates 3 records cleanly.
		if _, err := DiscoverInventory(context.Background(), st, cf, cfg, DiscoveryOptions{Now: func() time.Time { return now }}); err != nil {
			t.Fatalf("initial DiscoverInventory: %v", err)
		}

		// Fail page 2 with HTTP 500 -> partial pagination error MUST preserve all 3 records!
		h.forcedErr["dgkkala.ir"] = func(_, page int) (int, map[string]string, string, bool) {
			if page == 2 {
				return http.StatusInternalServerError, nil, `{"success":false,"errors":[{"code":500}]}`, true
			}
			return 0, nil, "", false
		}
		tPartial := now.Add(5 * time.Minute)
		repPart, err := DiscoverInventory(context.Background(), st, cf, cfg, DiscoveryOptions{Now: func() time.Time { return tPartial }})
		if !errors.Is(err, ErrPartialDiscovery) {
			t.Fatalf("expected ErrPartialDiscovery on page 2 failure, got %v", err)
		}
		if len(repPart.ZoneReports) != 1 || !repPart.ZoneReports[0].PreservedPreviousSnapshot || repPart.ZoneReports[0].Status != storage.DNSZoneDiscoveryPartial {
			t.Fatalf("expected partial status preserving snapshot, got %+v", repPart.ZoneReports)
		}
		kept, _ := st.ListDiscoveredDNSRecords(storage.DiscoveredDNSFilter{Zone: "dgkkala.ir", IncludeMissingUpstream: true})
		if len(kept) != 3 {
			t.Fatalf("expected all 3 records preserved on partial failure, got %d", len(kept))
		}
		for _, r := range kept {
			if r.MissingUpstream || !r.Stale {
				t.Fatalf("partial failure must set stale=true and missing_upstream=false, got %+v", r)
			}
		}

		// Auth failure on rotated/revoked token must fail fast without wiping snapshot or leaking secret.
		badCF, _ := NewCloudflareProvider(CloudflareConfig{
			BaseURL: h.srv.URL, APIToken: "wrong-secret-token-leaked-check",
			AllowedZones: []string{"dgkkala.ir"}, AllowInsecureLoopback: true,
		})
		tAuth := now.Add(10 * time.Minute)
		repAuth, err := DiscoverInventory(context.Background(), st, badCF, cfg, DiscoveryOptions{Now: func() time.Time { return tAuth }})
		if !errors.Is(err, ErrProviderAuthFailed) {
			t.Fatalf("expected ErrProviderAuthFailed, got %v", err)
		}
		if strings.Contains(err.Error(), "wrong-secret-token-leaked-check") {
			t.Fatalf("token leaked in error string: %v", err)
		}
		if !repAuth.ZoneReports[0].PreservedPreviousSnapshot {
			t.Fatalf("auth failure must preserve previous snapshot: %+v", repAuth.ZoneReports[0])
		}
		status, _ := InspectInventoryStatus(st, cfg, badCF, tAuth, time.Hour)
		if status.DiscoveryState != DiscoveryStateProviderUnavail || status.DiscoveredRecords != 3 || !status.LastSuccessAt.Equal(now) {
			t.Fatalf("expected provider_unavailable preserving 3 records and last_success_at=%v, got %+v", now, status)
		}
		h.assertZeroWrites(t)
	})

	t.Run("mock_provider_multi_host_out_of_scope_and_partial_list_parity", func(t *testing.T) {
		mp := NewMockProvider([]string{"dgkkala.ir", "dgkkala1.ir"})
		mp.SeedRecord(DNSRecord{ID: "m1", Zone: "dgkkala.ir", Name: "edge.dgkkala.ir", Type: "A", Content: "203.0.113.10", TTL: 60, OwnerTag: "clivpn-managed"})
		mp.SeedRecord(DNSRecord{ID: "m2", Zone: "dgkkala.ir", Name: "edge.dgkkala.ir", Type: "A", Content: "203.0.113.11", TTL: 60, OwnerTag: "clivpn-managed"})
		mp.SeedRecord(DNSRecord{ID: "m3", Zone: "dgkkala1.ir", Name: "cdn.dgkkala1.ir", Type: "CNAME", Content: "edge.dgkkala.ir", TTL: 120})

		if _, err := mp.GetRecord(context.Background(), "dgkkala.ir", "edge.dgkkala.ir", "A"); err == nil || !strings.Contains(err.Error(), "ambiguous") {
			t.Fatalf("expected ambiguous error on single GetRecord for shared hostname, got %v", err)
		}
		recs, err := mp.ListRecords(context.Background(), "dgkkala.ir")
		if err != nil || len(recs) != 2 {
			t.Fatalf("expected 2 mock records in dgkkala.ir, got %+v err=%v", recs, err)
		}
		if _, err := mp.ListRecords(context.Background(), "unauthorized.ir"); !errors.Is(err, ErrZoneUnauthorized) {
			t.Fatalf("expected ErrZoneUnauthorized on mock provider, got %v", err)
		}

		// Partial list simulation must fail with ErrPartialDiscovery and preserve existing SQLite inventory.
		st, _ := openDiscoveryStore(t)
		cfg := EngineConfig{Enabled: true, ProviderName: "mock", AllowedZones: []string{"dgkkala.ir", "dgkkala1.ir"}, ManagedRecordOwner: "clivpn-managed"}
		if _, err := DiscoverInventory(context.Background(), st, mp, cfg, DiscoveryOptions{Now: func() time.Time { return now }}); err != nil {
			t.Fatalf("initial mock discover: %v", err)
		}
		mp.SimulatePartialListError("dgkkala.ir", []DNSRecord{recs[0]}, ErrPartialDiscovery)
		if _, err := DiscoverInventory(context.Background(), st, mp, cfg, DiscoveryOptions{Now: func() time.Time { return now.Add(time.Minute) }}); !errors.Is(err, ErrPartialDiscovery) {
			t.Fatalf("expected ErrPartialDiscovery, got %v", err)
		}
		kept, _ := st.ListDiscoveredDNSRecords(storage.DiscoveredDNSFilter{Zone: "dgkkala.ir", IncludeMissingUpstream: true})
		if len(kept) != 2 {
			t.Fatalf("expected partial mock failure to preserve 2 records, got %d", len(kept))
		}

		// HTTP-date Retry-After parsing helper check.
		httpDate := now.Add(7 * time.Second).UTC().Format(http.TimeFormat)
		if d, ok := parseRetryAfter(httpDate, now); !ok || d != 7*time.Second {
			t.Fatalf("parseRetryAfter(HTTP-date) = (%v, %v), want (7s, true)", d, ok)
		}
	})
}
