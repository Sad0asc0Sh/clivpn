package collector

import (
	"testing"
	"time"

	"clivpn/internal/geoip"
)

func TestFlowTrackerPhase4HandshakeDurationAndConcurrency(t *testing.T) {
	resolve := func(string) geoip.Info {
		return geoip.Info{ASN: 44244, ISP: "Irancell (ایرانسل)", Country: "IR", Province: "Tehran"}
	}
	meta := InboundMeta{
		NodeID: "eu-1", InboundID: 7, Port: 443,
		Protocol: "vless", Transport: "tcp", Security: "tls",
	}
	ft := NewFlowTracker([]InboundMeta{meta}, resolve, NewProbeDetector("eu-1"))
	t0 := time.Date(2026, 4, 1, 10, 0, 0, 0, time.UTC)

	pktC := func(ts time.Time, ip string, sport uint16, flags uint8, payload []byte) *Packet {
		p, _ := Parse(buildTCPFrame(ip, "198.51.100.10", sport, 443, flags, payload), ts)
		return p
	}
	pktS := func(ts time.Time, ip string, dport uint16, flags uint8, tlsHT uint8, payload []byte) *Packet {
		p, _ := Parse(buildTCPFrame("198.51.100.10", ip, 443, dport, flags, payload), ts)
		p.TLSHandshakeType = tlsHT
		return p
	}

	// Flow 1: full TCP+TLS handshake, completes in 60ms, stays open past first flush, closes cleanly in minute 2.
	ft.HandlePacket(pktC(t0, "203.0.113.1", 40001, SYN, nil))
	ft.HandlePacket(pktS(t0.Add(15*time.Millisecond), "203.0.113.1", 40001, SYN|ACK, 0, nil))
	ft.HandlePacket(pktC(t0.Add(35*time.Millisecond), "203.0.113.1", 40001, ACK, nil))
	ft.HandlePacket(pktS(t0.Add(60*time.Millisecond), "203.0.113.1", 40001, ACK, 2, nil))

	// Flow 2: opens in minute 1 (30ms handshake), closes via FIN after 5s inside minute 1.
	t2 := t0.Add(10 * time.Second)
	ft.HandlePacket(pktC(t2, "203.0.113.2", 40002, SYN, nil))
	ft.HandlePacket(pktS(t2.Add(10*time.Millisecond), "203.0.113.2", 40002, SYN|ACK, 0, nil))
	ft.HandlePacket(pktC(t2.Add(20*time.Millisecond), "203.0.113.2", 40002, ACK, nil))
	ft.HandlePacket(pktS(t2.Add(30*time.Millisecond), "203.0.113.2", 40002, ACK, 2, nil))
	ft.HandlePacket(pktC(t2.Add(5*time.Second), "203.0.113.2", 40002, FIN|ACK, make([]byte, 1200)))

	// Trigger activity on Flow 1 at +50s (stays live during minute 1 Flush; Flow 2 idle > FlowTTL clears).
	ft.HandlePacket(pktS(t0.Add(50*time.Second), "203.0.113.1", 40001, ACK, 0, make([]byte, 500)))

	if got := ft.ConcurrentConns(); got != 2 {
		t.Fatalf("expected 2 live concurrent flows before sweep, got %d", got)
	}

	ft.Flush(t0) // anchor window
	buckets, _ := ft.Flush(t0.Add(65 * time.Second))
	if len(buckets) != 1 {
		t.Fatalf("expected 1 bucket snapshot, got %d", len(buckets))
	}
	b := buckets[0]
	if len(b.HandshakeSamples) != 2 || b.HandshakeSamples[0] != 60 || b.HandshakeSamples[1] != 30 {
		t.Fatalf("unexpected handshake samples: %+v", b.HandshakeSamples)
	}
	if b.PeakConcurrentConns == nil || *b.PeakConcurrentConns != 2 {
		t.Fatalf("expected peak concurrent conns = 2, got %v", b.PeakConcurrentConns)
	}
	if len(b.SessionDurations) != 1 || b.SessionDurations[0] < 4.9 {
		t.Fatalf("expected 5s recorded session duration for flow 2, got %+v", b.SessionDurations)
	}

	// Flow 1 closes cleanly in minute 2 -> next flush reports session duration ~90s.
	ft.HandlePacket(pktC(t0.Add(90*time.Second), "203.0.113.1", 40001, RST, nil))
	buckets2, _ := ft.Flush(t0.Add(130 * time.Second))
	if len(buckets2) != 1 {
		t.Fatalf("expected second bucket snapshot, got %d", len(buckets2))
	}
	if len(buckets2[0].SessionDurations) != 1 || buckets2[0].SessionDurations[0] < 89.0 {
		t.Fatalf("expected ~90s session duration for flow 1, got %+v", buckets2[0].SessionDurations)
	}
}
