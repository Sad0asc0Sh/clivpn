package notify

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"xui-insight/internal/analyzer"
	"xui-insight/internal/storage"
)

// TestCooldownSurvivesRestart verifies that a second Notifier sharing the same
// SQLite store honors the cooldown recorded by the first (daemon restart).
func TestCooldownSurvivesRestart(t *testing.T) {
	var hits int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	store, err := storage.Open(filepath.Join(t.TempDir(), "cd.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	cfg := Config{
		Telegram:        ChannelConfig{BotToken: "tok", ChatID: "1", APIBaseURL: srv.URL},
		Language:        "en",
		CooldownMinutes: 30,
	}
	a := analyzer.Alert{Kind: analyzer.KindRouteDisrupted, NodeID: "master", InboundID: 1, ASN: 44244, Province: "Tehran"}

	n1 := New(cfg)
	n1.SetCooldownStore(store)
	if res := n1.Send(a); len(res) == 0 {
		t.Fatal("first send should deliver")
	}
	if hits != 1 {
		t.Fatalf("hits after first send = %d", hits)
	}

	// Simulate a daemon restart: brand-new Notifier, same store.
	n2 := New(cfg)
	n2.SetCooldownStore(store)
	if res := n2.Send(a); res != nil {
		t.Errorf("second send after restart should be skipped by persisted cooldown, got %+v", res)
	}
	if hits != 1 {
		t.Errorf("cooldown did not survive restart: hits = %d", hits)
	}

	// RECOVERED bypasses the cooldown even after restart.
	rec := a
	rec.Kind = analyzer.KindRecovered
	if res := n2.Send(rec); len(res) == 0 {
		t.Error("RECOVERED should bypass cooldown")
	}
}

func TestCooldownWithoutStoreStillDedups(t *testing.T) {
	var hits int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	cfg := Config{Telegram: ChannelConfig{BotToken: "t", ChatID: "1", APIBaseURL: srv.URL}, CooldownMinutes: 30}
	n := New(cfg)
	a := analyzer.Alert{Kind: analyzer.KindProbingWarning, NodeID: "m", InboundID: 1}
	n.Send(a)
	n.Send(a)
	if hits != 1 {
		t.Errorf("in-memory cooldown failed: hits = %d", hits)
	}
}