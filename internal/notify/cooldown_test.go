package notify

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"clivpn/internal/analyzer"
	"clivpn/internal/storage"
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

func TestProbingWarning4hCooldownAndScoreJumpReAlert(t *testing.T) {
	var hits int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	store, err := storage.Open(filepath.Join(t.TempDir(), "probe-cd.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	n := New(Config{
		Telegram:        ChannelConfig{BotToken: "t", ChatID: "1", APIBaseURL: srv.URL},
		CooldownMinutes: 30,
	})
	if n.cfg.ProbeCooldownMinutes != 240 {
		t.Fatalf("default ProbeCooldownMinutes = %d, want 240 (4h)", n.cfg.ProbeCooldownMinutes)
	}
	n.SetCooldownStore(store)

	// Initial warning at score 40 sends.
	if res := n.Send(analyzer.Alert{Kind: analyzer.KindProbingWarning, NodeID: "master", InboundID: 44, Success: 40}); len(res) != 1 {
		t.Fatalf("initial probing warning must send: %+v", res)
	}
	// Small score bump (+20 -> 60) within 4h must be suppressed.
	if res := n.Send(analyzer.Alert{Kind: analyzer.KindProbingWarning, NodeID: "master", InboundID: 44, Success: 60}); res != nil {
		t.Fatalf("score 40->60 (<40 jump) within 4h must be suppressed: %+v", res)
	}
	// Restart simulation: score 60 still suppressed; jump >= 40 (40->80) re-alerts early!
	n2 := New(Config{Telegram: ChannelConfig{BotToken: "t", ChatID: "1", APIBaseURL: srv.URL}})
	n2.SetCooldownStore(store)
	if res := n2.Send(analyzer.Alert{Kind: analyzer.KindProbingWarning, NodeID: "master", InboundID: 44, Success: 60}); res != nil {
		t.Fatalf("post-restart score 60 within 4h must stay suppressed: %+v", res)
	}
	if res := n2.Send(analyzer.Alert{Kind: analyzer.KindProbingWarning, NodeID: "master", InboundID: 44, Success: 80}); len(res) != 1 {
		t.Fatalf("score jump 40->80 (>=40) must re-alert early: %+v", res)
	}
	if hits != 2 {
		t.Fatalf("expected 2 total hits, got %d", hits)
	}
}
