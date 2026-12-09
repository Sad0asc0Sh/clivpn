package daemon

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"clivpn/internal/storage"
	xuisync "clivpn/internal/sync"
)

// TestNodeTokenAuthEndToEnd reproduces the live 401 bug: joinCommands persists
// nodeID -> token, and PanelAPI must authenticate token -> nodeID. It walks
// SaveTokens -> loadTokens -> PanelAPI config & download endpoints.
func TestNodeTokenAuthEndToEnd(t *testing.T) {
	store, err := storage.Open(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	// joinCommands writes nodeID -> token.
	if err := SaveTokens(store, map[string]string{"node-2": "tokABC"}); err != nil {
		t.Fatal(err)
	}
	// loadTokens must invert to token -> nodeID.
	tokens := loadTokens(store)
	if tokens["tokABC"] != "node-2" {
		t.Fatalf("loadTokens did not invert: %+v", tokens)
	}

	binDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(binDir, "clivpn-amd64"), []byte("BIN"), 0o755); err != nil {
		t.Fatal(err)
	}
	api := &xuisync.PanelAPI{
		Store:  store,
		Tokens: tokens,
		BinDir: binDir,
		Assign: func(nid string) []xuisync.Assignment {
			return []xuisync.Assignment{{InboundID: 1, Port: 443}}
		},
	}
	srv := httptest.NewServer(api.Handler())
	defer srv.Close()

	get := func(path, bearer string) (int, string) {
		req, _ := http.NewRequest("GET", srv.URL+path, nil)
		if bearer != "" {
			req.Header.Set("Authorization", "Bearer "+bearer)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}

	// Config endpoint with the real Bearer token -> 200, correct node id.
	code, body := get("/api/v1/nodes/config", "tokABC")
	if code != http.StatusOK {
		t.Fatalf("config with valid token: status %d (want 200), body %s", code, body)
	}
	var cfg xuisync.ConfigResp
	if err := json.Unmarshal([]byte(body), &cfg); err != nil || cfg.NodeID != "node-2" {
		t.Fatalf("config body wrong: %s (%v)", body, err)
	}

	// Download with Bearer -> 200.
	if code, _ := get("/dl/clivpn-amd64", "tokABC"); code != http.StatusOK {
		t.Errorf("dl with Bearer: status %d (want 200)", code)
	}
	// Download with ?token= must be rejected (401) to prevent secret leaks.
	if code, _ := get("/dl/clivpn-amd64?token=tokABC", ""); code != http.StatusUnauthorized {
		t.Errorf("dl with query token: status %d (want 401)", code)
	}
	// Wrong token -> 401.
	if code, _ := get("/api/v1/nodes/config", "wrong"); code != http.StatusUnauthorized {
		t.Errorf("wrong token: status %d (want 401)", code)
	}

	// Thread-safe reload: add a node, reload, new token works.
	if err := SaveTokens(store, map[string]string{"node-2": "tokABC", "node-3": "tokXYZ"}); err != nil {
		t.Fatal(err)
	}
	api.SetTokens(loadTokens(store))
	if code, _ := get("/api/v1/nodes/config", "tokXYZ"); code != http.StatusOK {
		t.Errorf("reloaded token: status %d (want 200)", code)
	}
}

func TestAssignmentsForFallback(t *testing.T) {
	inbs := []storage.Inbound{
		{ID: 1, NodeID: "master", Port: 443, Protocol: "vless", Transport: "tcp"},
		{ID: 2, NodeID: "master", Port: 8443, Protocol: "vless", Transport: "ws"},
	}
	// Explicitly tagged node gets only its inbounds.
	tagged := append(inbs, storage.Inbound{ID: 3, NodeID: "node-2", Port: 2087})
	got := assignmentsFor(tagged, "node-2", "master")
	if len(got) != 1 || got[0].InboundID != 3 {
		t.Fatalf("explicit assignment wrong: %+v", got)
	}
	// Untagged remote node falls back to all inbounds (not zero).
	got = assignmentsFor(inbs, "node-2", "master")
	if len(got) != 2 {
		t.Fatalf("fallback should return all inbounds, got %+v", got)
	}
	// Empty store -> empty.
	if got := assignmentsFor(nil, "node-2", "master"); len(got) != 0 {
		t.Fatalf("empty store should yield empty, got %+v", got)
	}
}
