package collector

import (
	"fmt"
	"testing"
	"time"
)

func TestReplayScoring(t *testing.T) {
	d := NewProbeDetector("master")
	t0 := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)

	d.ObserveClientHello(1, "fpA", "203.0.113.0:50000->443", t0)
	if s, r, _ := d.Score(1, t0); s != 0 || r != 0 {
		t.Fatalf("first hello must not score: %d %d", s, r)
	}
	d.ObserveClientHello(1, "fpA", "203.0.113.0:50001->443", t0.Add(time.Minute))
	if s, r, _ := d.Score(1, t0.Add(time.Minute)); s != 20 || r != 1 {
		t.Fatalf("one replay on new port = 20, got %d (r=%d)", s, r)
	}
	for i := 2; i <= 6; i++ {
		d.ObserveClientHello(1, "fpA", fmt.Sprintf("203.0.113.0:%d->443", 50000+i), t0.Add(time.Duration(i)*time.Minute))
	}
	s, r, _ := d.Score(1, t0.Add(7*time.Minute))
	if s != 80 {
		t.Fatalf("replay score must cap at 80, got %d", s)
	}
	if r != 6 {
		t.Fatalf("replay count = %d, want 6", r)
	}
}

func TestSameTupleRetransmitDoesNotScoreAndDifferentPortReplayScores(t *testing.T) {
	d := NewProbeDetector("master")
	t0 := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)

	// Same 4-tuple TCP retransmission of identical ClientHello (same 32-byte random) must NOT score.
	d.ObserveClientHello(44, "fpSameRandom", "203.0.113.0:51234->2053", t0)
	d.ObserveClientHello(44, "fpSameRandom", "203.0.113.0:51234->2053", t0.Add(200*time.Millisecond))
	d.ObserveClientHello(44, "fpSameRandom", "203.0.113.0:51234->2053", t0.Add(600*time.Millisecond))
	d.ObserveClientHello(44, "fpSameRandom", "203.0.113.0:51234->2053", t0.Add(2*time.Second))
	if s, r, _ := d.Score(44, t0.Add(3*time.Second)); s != 0 || r != 0 {
		t.Fatalf("same 4-tuple TCP retransmissions must NOT score as replay: score=%d replays=%d", s, r)
	}
	if ev := d.DrainEvents(); len(ev) != 0 {
		t.Fatalf("same 4-tuple retransmissions must emit no events: %+v", ev)
	}

	// Replay of exact ClientHello on a DIFFERENT client port (DPI active prober) MUST score +20.
	d.ObserveClientHello(44, "fpSameRandom", "203.0.113.0:59999->2053", t0.Add(10*time.Second))
	if s, r, _ := d.Score(44, t0.Add(10*time.Second)); s != 20 || r != 1 {
		t.Fatalf("different-port replay must score 20, got score=%d replays=%d", s, r)
	}
}

func TestReplayTTLExpiry(t *testing.T) {
	d := NewProbeDetector("master")
	t0 := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	d.ObserveClientHello(1, "fpA", "203.0.113.0:50000->443", t0)
	d.ObserveClientHello(1, "fpA", "203.0.113.0:50001->443", t0.Add(11*time.Minute)) // TTL 10m expired
	if s, _, _ := d.Score(1, t0.Add(11*time.Minute)); s != 0 {
		t.Fatalf("expired fingerprint must not count as replay, score=%d", s)
	}
}

func TestPostClientBurstScoring(t *testing.T) {
	d := NewProbeDetector("master")
	t0 := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)

	d.ObserveHandshakeOK(1, t0)
	d.ObserveHandshakeFail(1, t0.Add(5*time.Second))
	d.ObserveHandshakeFail(1, t0.Add(10*time.Second))
	if s, _, b := d.Score(1, t0.Add(10*time.Second)); b != 0 || s != 0 {
		t.Fatalf("2 failures must not fire burst yet: %d %d", s, b)
	}
	d.ObserveHandshakeFail(1, t0.Add(20*time.Second))
	s, _, b := d.Score(1, t0.Add(20*time.Second))
	if b != 1 || s != 20 {
		t.Fatalf("3 failures within 60s = burst +20, got score=%d bursts=%d", s, b)
	}
	// Further failures without a new valid handshake must not add bursts.
	d.ObserveHandshakeFail(1, t0.Add(30*time.Second))
	d.ObserveHandshakeFail(1, t0.Add(40*time.Second))
	d.ObserveHandshakeFail(1, t0.Add(50*time.Second))
	if _, _, b := d.Score(1, t0.Add(50*time.Second)); b != 1 {
		t.Fatalf("burst must fire once per armed episode, got %d", b)
	}
}

func TestBurstOutsideWindowIgnored(t *testing.T) {
	d := NewProbeDetector("master")
	t0 := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	d.ObserveHandshakeOK(1, t0)
	d.ObserveHandshakeFail(1, t0.Add(61*time.Second))
	d.ObserveHandshakeFail(1, t0.Add(62*time.Second))
	d.ObserveHandshakeFail(1, t0.Add(63*time.Second))
	if _, _, b := d.Score(1, t0.Add(63*time.Second)); b != 0 {
		t.Fatal("failures >60s after valid handshake must not count")
	}
}

func TestWarningThresholdAndCombinedCap(t *testing.T) {
	d := NewProbeDetector("master")
	t0 := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	d.ObserveClientHello(1, "fpA", "203.0.113.0:50000->443", t0)
	d.ObserveClientHello(1, "fpA", "203.0.113.0:50001->443", t0.Add(time.Minute))
	d.ObserveClientHello(1, "fpA", "203.0.113.0:50002->443", t0.Add(2*time.Minute))
	s, _, _ := d.Score(1, t0.Add(2*time.Minute))
	if s < WarningThreshold {
		t.Fatalf("2 replays = 40 must reach warning threshold, got %d", s)
	}
	d.ObserveHandshakeOK(1, t0.Add(3*time.Minute))
	for i := 0; i < 3; i++ {
		d.ObserveHandshakeFail(1, t0.Add(3*time.Minute+time.Duration(i+1)*time.Second))
	}
	s, _, _ = d.Score(1, t0.Add(4*time.Minute))
	if s != 60 {
		t.Fatalf("40 replay + 20 burst = 60, got %d", s)
	}
}

func TestRollingWindowPrune(t *testing.T) {
	d := NewProbeDetector("master")
	t0 := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	d.ObserveClientHello(1, "fpA", "203.0.113.0:50000->443", t0)
	d.ObserveClientHello(1, "fpA", "203.0.113.0:50001->443", t0.Add(time.Minute))
	if s, _, _ := d.Score(1, t0.Add(7*time.Hour)); s != 0 {
		t.Fatalf("6h rolling window must prune old replays, got %d", s)
	}
}

func TestDrainEvents(t *testing.T) {
	d := NewProbeDetector("master")
	t0 := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	d.ObserveClientHello(1, "fpA", "203.0.113.0:50000->443", t0)
	d.ObserveClientHello(1, "fpA", "203.0.113.0:50001->443", t0.Add(time.Minute))
	ev := d.DrainEvents()
	if len(ev) != 1 || ev[0].Kind != "replay" || ev[0].NodeID != "master" || ev[0].InboundID != 1 {
		t.Fatalf("bad events: %+v", ev)
	}
	if len(d.DrainEvents()) != 0 {
		t.Fatal("drain must clear pending events")
	}
}
