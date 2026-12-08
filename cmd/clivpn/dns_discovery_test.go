package main

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

type cliCFMock struct {
	mu       sync.Mutex
	srv      *httptest.Server
	token    string
	zones    map[string][]map[string]any
	zoneIDs  map[string]string
	failMode string // "" | "auth" | "rate_limit" | "partial_page2" | "unavailable"
	gets     atomic.Int64
	writes   atomic.Int64
}

func newCLICFMock(t *testing.T, token string) *cliCFMock {
	t.Helper()
	m := &cliCFMock{
		token:   token,
		zones:   make(map[string][]map[string]any),
		zoneIDs: make(map[string]string),
	}
	m.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			m.writes.Add(1)
			http.Error(w, "writes forbidden in Phase 1 discovery", http.StatusMethodNotAllowed)
			return
		}
		m.gets.Add(1)
		w.Header().Set("Content-Type", "application/json")

		m.mu.Lock()
		mode := m.failMode
		expectedTok := m.token
		m.mu.Unlock()

		if mode == "auth" || r.Header.Get("Authorization") != "Bearer "+expectedTok {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"success":false,"errors":[{"code":10000,"message":"auth failed"}]}`))
			return
		}
		if mode == "rate_limit" {
			w.Header().Set("Retry-After", "3600")
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = w.Write([]byte(`{"success":false,"errors":[{"code":429}]}`))
			return
		}
		if mode == "unavailable" {
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte(`{"success":false}`))
			return
		}

		switch {
		case r.URL.Path == "/zones":
			z := strings.ToLower(r.URL.Query().Get("name"))
			m.mu.Lock()
			zid := m.zoneIDs[z]
			m.mu.Unlock()
			if zid == "" {
				_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "result": []any{}})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success": true,
				"result":  []map[string]any{{"id": zid, "name": z, "status": "active"}},
			})

		case strings.HasPrefix(r.URL.Path, "/zones/") && strings.HasSuffix(r.URL.Path, "/dns_records"):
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
			if mode == "partial_page2" && page == 2 {
				w.WriteHeader(http.StatusInternalServerError)
				_, _ = w.Write([]byte(`{"success":false}`))
				return
			}

			m.mu.Lock()
			var all []map[string]any
			for zn, id := range m.zoneIDs {
				if id == zid {
					all = append([]map[string]any(nil), m.zones[zn]...)
					break
				}
			}
			m.mu.Unlock()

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
	t.Cleanup(m.srv.Close)
	return m
}

func writeCLIDNSTestConfig(t *testing.T, dir, dbPath, baseURL, tokenEnv string, zones []string) string {
	t.Helper()
	cfgPath := filepath.Join(dir, "config.yaml")
	var zb strings.Builder
	for _, z := range zones {
		zb.WriteString("    - " + z + "\n")
	}
	content := fmt.Sprintf(`mode: panel
storage:
  db_path: %s
automation:
  enabled: false
dns_manager:
  enabled: true
  provider: cloudflare
  api_base_url: %s
  api_token_env: %s
  allow_insecure_loopback: true
  managed_record_owner: clivpn-managed
  verify_timeout_seconds: 5
  allowed_zones:
%sn8n:
  enabled: false
`, filepath.ToSlash(dbPath), baseURL, tokenEnv, zb.String())
	if err := os.WriteFile(cfgPath, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return cfgPath
}

func TestPhase1CLIDiscoverInventoryStatusAndFailureModes(t *testing.T) {
	tmp := t.TempDir()
	dbPath := filepath.Join(tmp, "phase1-cli.db")
	const tokEnv = "CLIVPN_PHASE1_CF_TEST_TOKEN"
	t.Setenv(tokEnv, "cf-cli-secret-token")

	cfMock := newCLICFMock(t, "cf-cli-secret-token")
	cfMock.zoneIDs["dgkkala.ir"] = "zid-dgk1"
	cfMock.zoneIDs["dgkkala1.ir"] = "zid-dgk2"

	// Populate > 1000 synthetic records across dgkkala.ir (550 + 1 duplicate) and dgkkala1.ir (500),
	// including shared hostname ambiguity, A, AAAA, CNAME, TXT, and unowned comments.
	var r1, r2 []map[string]any
	r1 = append(r1,
		map[string]any{"id": "d1-matched", "zone_id": "zid-dgk1", "zone_name": "dgkkala.ir", "name": "edge.dgkkala.ir", "type": "A", "content": "203.0.113.10", "ttl": 60, "proxied": false, "comment": "clivpn-owner=clivpn-managed", "modified_on": "2026-12-08T00:00:00Z"},
		map[string]any{"id": "d1-ambig-1", "zone_id": "zid-dgk1", "zone_name": "dgkkala.ir", "name": "rr.dgkkala.ir", "type": "A", "content": "198.51.100.1", "ttl": 60, "proxied": false, "comment": ""},
		map[string]any{"id": "d1-ambig-2", "zone_id": "zid-dgk1", "zone_name": "dgkkala.ir", "name": "rr.dgkkala.ir", "type": "A", "content": "198.51.100.2", "ttl": 60, "proxied": false, "comment": ""},
		map[string]any{"id": "d1-cname", "zone_id": "zid-dgk1", "zone_name": "dgkkala.ir", "name": "alias.dgkkala.ir", "type": "CNAME", "content": "edge.dgkkala.ir", "ttl": 120, "proxied": true, "comment": "cdn alias"},
	)
	for i := len(r1); i < 550; i++ {
		r1 = append(r1, map[string]any{
			"id": fmt.Sprintf("d1-%04d", i), "zone_id": "zid-dgk1", "zone_name": "dgkkala.ir",
			"name": fmt.Sprintf("h%04d.dgkkala.ir", i), "type": "A", "content": fmt.Sprintf("192.0.2.%d", (i%200)+1), "ttl": 60, "proxied": false,
		})
	}
	r1 = append(r1, r1[0]) // Duplicate record ID within paginated zone!

	for i := 0; i < 500; i++ {
		rt, c := "AAAA", fmt.Sprintf("2001:db8::%x", i)
		if i%5 == 0 {
			rt, c = "TXT", fmt.Sprintf("v=%d", i)
		}
		r2 = append(r2, map[string]any{
			"id": fmt.Sprintf("d2-%04d", i), "zone_id": "zid-dgk2", "zone_name": "dgkkala1.ir",
			"name": fmt.Sprintf("s%04d.dgkkala1.ir", i), "type": rt, "content": c, "ttl": 300, "proxied": false,
		})
	}
	cfMock.zones["dgkkala.ir"] = r1
	cfMock.zones["dgkkala1.ir"] = r2

	cfgPath := writeCLIDNSTestConfig(t, tmp, dbPath, cfMock.srv.URL, tokEnv, []string{"dgkkala.ir", "dgkkala1.ir"})

	// 1. Before running discovery: status must state not_yet_executed (NOT silent zero).
	var out bytes.Buffer
	if err := runDNSCLI(&out, []string{"status", "--config", cfgPath, "--json"}); err != nil {
		t.Fatalf("dns status before discover: %v", err)
	}
	var stBefore map[string]any
	if err := json.Unmarshal(out.Bytes(), &stBefore); err != nil {
		t.Fatalf("decode status json: %v\n%s", err, out.String())
	}
	if stBefore["discovery_state"] != "not_yet_executed" || stBefore["discovery_executed"] != false || stBefore["verified_zero"] != false {
		t.Fatalf("expected not_yet_executed status, got %v", stBefore)
	}

	// 2. Reject unauthorized zone discovery cleanly.
	out.Reset()
	if err := runDNSCLI(&out, []string{"discover", "--config", cfgPath, "--zone", "evil.com", "--json"}); err == nil {
		t.Fatal("expected discover --zone evil.com to fail")
	}

	// 3. Register one manual endpoint ONLY for edge.dgkkala.ir, leaving 1,049 unmatched/ambiguous!
	out.Reset()
	if err := runDNSCLI(&out, []string{
		"register-endpoint", "--config", cfgPath, "--id", "svc-edge",
		"--zone", "dgkkala.ir", "--name", "edge.dgkkala.ir", "--dest", "203.0.113.10",
	}); err != nil {
		t.Fatalf("register-endpoint: %v", err)
	}

	// 4. Run `clivpn dns discover --json` across both allowed zones (>1000 records).
	out.Reset()
	if err := runDNSCLI(&out, []string{"discover", "--config", cfgPath, "--json"}); err != nil {
		t.Fatalf("dns discover failed: %v\n%s", err, out.String())
	}
	var discRep struct {
		OverallStatus       string `json:"overall_status"`
		TotalRecords        int    `json:"total_records"`
		ACount              int    `json:"a_count"`
		AAAACount           int    `json:"aaaa_count"`
		CNAMECount          int    `json:"cname_count"`
		OtherCount          int    `json:"other_count"`
		MatchedCount        int    `json:"matched_count"`
		UnmatchedCount      int    `json:"unmatched_count"`
		AmbiguousCount      int    `json:"ambiguous_count"`
		AuthorizedCount     int    `json:"authorized_count"`
		OwnershipUnverified int    `json:"ownership_unverified_count"`
	}
	if err := json.Unmarshal(out.Bytes(), &discRep); err != nil {
		t.Fatalf("decode discover json: %v", err)
	}
	if discRep.TotalRecords != 1050 || discRep.MatchedCount != 1 || discRep.AmbiguousCount != 2 || discRep.AuthorizedCount != 1 || discRep.CNAMECount != 1 {
		t.Fatalf("unexpected discover summary: %+v", discRep)
	}
	if cfMock.writes.Load() != 0 {
		t.Fatalf("expected 0 write HTTP calls during discovery, got %d", cfMock.writes.Load())
	}

	// 5. Inspect offline `inventory` & `status` (both JSON and text output, making 0 upstream API calls!).
	getsBefore := cfMock.gets.Load()
	out.Reset()
	if err := runDNSCLI(&out, []string{"inventory", "--config", cfgPath, "--class", "CNAME", "--json"}); err != nil {
		t.Fatalf("dns inventory --class CNAME: %v", err)
	}
	var invOut struct {
		FilteredCount int `json:"filtered_count"`
		Records       []struct {
			Name        string `json:"name"`
			RecordClass string `json:"record_class"`
			Authorized  bool   `json:"authorized"`
		} `json:"records"`
	}
	if err := json.Unmarshal(out.Bytes(), &invOut); err != nil {
		t.Fatalf("decode inventory json: %v", err)
	}
	if invOut.FilteredCount != 1 || invOut.Records[0].Name != "alias.dgkkala.ir" || invOut.Records[0].RecordClass != "CNAME" || invOut.Records[0].Authorized {
		t.Fatalf("unexpected CNAME inventory: %+v", invOut)
	}
	out.Reset()
	if err := runDNSCLI(&out, []string{"inventory", "--config", cfgPath, "--zone", "dgkkala.ir", "--state", "ambiguous"}); err != nil {
		t.Fatalf("dns inventory text: %v", err)
	}
	if !strings.Contains(out.String(), "rr.dgkkala.ir") || !strings.Contains(out.String(), "state=ambiguous") {
		t.Fatalf("expected text inventory to show ambiguous rr.dgkkala.ir records, got:\n%s", out.String())
	}
	out.Reset()
	if err := runDNSCLI(&out, []string{"status", "--config", cfgPath}); err != nil {
		t.Fatalf("dns status text: %v", err)
	}
	if !strings.Contains(out.String(), "ManagedRecords=0") || !strings.Contains(out.String(), "DiscoveredRecords=1050") || !strings.Contains(out.String(), "DiscoveryState=synchronized") {
		t.Fatalf("expected text status to separate ManagedRecords vs DiscoveredRecords, got:\n%s", out.String())
	}
	if cfMock.gets.Load() != getsBefore {
		t.Fatalf("inventory and status commands unexpectedly contacted live API!")
	}
	// Verify remote Cloudflare record comments, values, TTLs, and proxy settings stayed completely untouched.
	cfMock.mu.Lock()
	origAlias := cfMock.zones["dgkkala.ir"][3]
	cfMock.mu.Unlock()
	if origAlias["comment"] != "cdn alias" || origAlias["ttl"] != 120 || origAlias["proxied"] != true {
		t.Fatalf("remote DNS metadata was mutated during discovery: %+v", origAlias)
	}

	// 6. Rate-limit / partial pagination / auth failures preserve 1,050 snapshot and mark status provider_unavailable!
	for _, fm := range []string{"rate_limit", "partial_page2", "auth"} {
		cfMock.mu.Lock()
		cfMock.failMode = fm
		cfMock.mu.Unlock()
		out.Reset()
		if err := runDNSCLI(&out, []string{"discover", "--config", cfgPath, "--json"}); err == nil {
			t.Fatalf("expected error in failMode=%s", fm)
		}
		out.Reset()
		if err := runDNSCLI(&out, []string{"status", "--config", cfgPath, "--json"}); err != nil {
			t.Fatalf("dns status after %s failed: %v", fm, err)
		}
		var stAfter map[string]any
		_ = json.Unmarshal(out.Bytes(), &stAfter)
		if stAfter["discovery_state"] != "provider_unavailable" || int(stAfter["discovered_records"].(float64)) != 1050 || stAfter["stale"] != true {
			t.Fatalf("failMode=%s corrupted preserved snapshot in status: %v", fm, stAfter)
		}
		if strings.Contains(out.String(), "cf-cli-secret-token") {
			t.Fatalf("token leaked in status output after %s!", fm)
		}
	}

	// 7. Database failure rolls back cleanly without corrupting snapshot.
	rawDB, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	_, err = rawDB.Exec(`CREATE TRIGGER deny_disc_write BEFORE UPDATE ON dns_zone_discovery_status BEGIN SELECT RAISE(ABORT, 'simulated db error'); END;`)
	if err != nil {
		t.Fatal(err)
	}
	_ = rawDB.Close()

	cfMock.mu.Lock()
	cfMock.failMode = ""
	cfMock.mu.Unlock()
	out.Reset()
	if err := runDNSCLI(&out, []string{"discover", "--config", cfgPath, "--json"}); err == nil {
		t.Fatal("expected DB failure during discover")
	}
	rawDB2, _ := sql.Open("sqlite", dbPath)
	_, _ = rawDB2.Exec(`DROP TRIGGER deny_disc_write;`)
	_ = rawDB2.Close()

	// 8. Genuine empty zone verification transition (verified_zero vs not_yet_executed).
	cfMock.mu.Lock()
	cfMock.zones["dgkkala.ir"] = nil
	cfMock.zones["dgkkala1.ir"] = nil
	cfMock.mu.Unlock()
	out.Reset()
	if err := runDNSCLI(&out, []string{"discover", "--config", cfgPath, "--json"}); err != nil {
		t.Fatalf("discover empty zones: %v", err)
	}
	out.Reset()
	if err := runDNSCLI(&out, []string{"status", "--config", cfgPath, "--json"}); err != nil {
		t.Fatalf("status empty zones: %v", err)
	}
	var stZero map[string]any
	_ = json.Unmarshal(out.Bytes(), &stZero)
	if stZero["discovery_state"] != "verified_zero" || stZero["verified_zero"] != true || int(stZero["discovered_records"].(float64)) != 0 || int(stZero["missing_upstream_records"].(float64)) != 1050 {
		t.Fatalf("expected verified_zero with 1050 missing_upstream audit records, got %v", stZero)
	}
	if cfMock.writes.Load() != 0 {
		t.Fatalf("total write calls must be 0, got %d", cfMock.writes.Load())
	}
}
