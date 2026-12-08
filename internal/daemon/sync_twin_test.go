package daemon

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync/atomic"
	"testing"

	"clivpn/internal/config"
	"clivpn/internal/storage"
)

func TestSyncOncePopulatesTwinsAndPreservesSnapshotOnPanelFailure(t *testing.T) {
	var failMode atomic.Bool
	var writes atomic.Int64

	mux := http.NewServeMux()
	mux.HandleFunc("/login", func(w http.ResponseWriter, r *http.Request) {
		if failMode.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		http.SetCookie(w, &http.Cookie{Name: "3x-ui", Value: "ok", Path: "/"})
		_ = json.NewEncoder(w).Encode(map[string]any{"success": true})
	})
	mux.HandleFunc("/panel/api/inbounds/list", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			writes.Add(1)
			http.Error(w, "writes forbidden", http.StatusMethodNotAllowed)
			return
		}
		if failMode.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"success": true,
			"obj": []map[string]any{
				{
					"id":             1,
					"port":           2053,
					"listen":         "0.0.0.0",
					"protocol":       "vless",
					"remark":         "Edge G1",
					"enable":         true,
					"streamSettings": `{"network":"ws","security":"tls","externalProxy":[{"dest":"edge.dgkkala.ir","port":443}]}`,
				},
			},
		})
	})
	mux.HandleFunc("/server/status", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	})

	srv := httptest.NewServer(mux)
	defer srv.Close()

	st, err := storage.Open(filepath.Join(t.TempDir(), "daemon-sync.db"))
	if err != nil {
		t.Fatalf("storage.Open: %v", err)
	}
	defer st.Close()

	cfg := config.Default()
	cfg.Panel.XUIURL = srv.URL
	cfg.Panel.Username = "admin"
	cfg.Panel.Password = "pw"

	if _, err := SyncOnce(cfg, st); err != nil {
		t.Fatalf("initial SyncOnce failed: %v", err)
	}
	tw, ok, err := st.GetInboundDigitalTwin("master", 1)
	if err != nil || !ok || tw.Stale || tw.ObjectiveClass != "gaming" {
		t.Fatalf("unexpected twin after SyncOnce: ok=%v err=%v tw=%+v", ok, err, tw)
	}
	edges, err := st.ListInfraDependencyEdges(storage.InfraEdgeFilter{InboundID: 1})
	if err != nil || len(edges) == 0 {
		t.Fatalf("expected dependency edges after SyncOnce, got len=%d err=%v", len(edges), err)
	}

	// Simulate panel downtime: existing twin must be retained and marked stale (no silent deletion).
	failMode.Store(true)
	if _, err := SyncOnce(cfg, st); err == nil {
		t.Fatal("expected SyncOnce error when panel is unavailable")
	}
	twAfterErr, ok, err := st.GetInboundDigitalTwin("master", 1)
	if err != nil || !ok || !twAfterErr.Stale {
		t.Fatalf("expected retained stale twin after panel error: ok=%v err=%v tw=%+v", ok, err, twAfterErr)
	}
	if writes.Load() != 0 {
		t.Fatalf("expected zero panel writes, got %d", writes.Load())
	}
}
