package collector

import (
	"testing"
	"time"

	"xui-insight/internal/geoip"
)

var testGeo = geoip.Info{ASN: 197207, ISP: "MCI", Country: "IR", Province: "Tehran"}

func testResolver(string) geoip.Info { return testGeo }

func testMetas() []InboundMeta {
	return []InboundMeta{
		{NodeID: "master", InboundID: 1, Port: 443, Protocol: "vless", Transport: "tcp", Security: "reality"},
		{NodeID: "master", InboundID: 2, Port: 8443, Protocol: "vless", Transport: "ws", Security: "tls"},
		{NodeID: "master", InboundID: 3, Port: 4433, Protocol: "hysteria2", Transport: "quic", Security: "tls"},
	}
}

const clientIP = "203.0.113.77"
const serverIP = "198.51.100.10"

func tcpC2S(t time.Time, flags uint8, payload []byte) *Packet {
	p, _ := Parse(buildTCPFrame(clientIP, serverIP, 50000, 443, flags, payload), t)
	return p
}

func tcpS2C(t time.Time, flags uint8, payload []byte) *Packet {
	p, _ := Parse(buildTCPFrame(serverIP, clientIP, 443, 50000, flags, payload), t)
	return p
}

func flushAll(t *testing.T, ft *FlowTracker, start time.Time) []BucketSnapshot {
	t.Helper()
	ft.Flush(start) // anchor window
	out, _ := ft.Flush(start.Add(2 * time.Minute))
	return out
}

func TestTCPHandshakeRTTAndSuccess(t *testing.T) {
	ft := NewFlowTracker(testMetas(), testResolver, NewProbeDetector("master"))
	t0 := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	ft.Flush(t0)

	ft.HandlePacket(tcpC2S(t0, SYN, nil))
	ft.HandlePacket(tcpS2C(t0.Add(20*time.Millisecond), SYN|ACK, nil))
	ft.HandlePacket(tcpC2S(t0.Add(55*time.Millisecond), ACK, nil))
	ft.HandlePacket(tcpC2S(t0.Add(60*time.Millisecond), ACK, clientHello(make([]byte, 32))))
	ft.HandlePacket(tcpS2C(t0.Add(90*time.Millisecond), ACK, serverHello()))

	out, _ := ft.Flush(t0.Add(2 * time.Minute))
	if len(out) != 1 {
		t.Fatalf("want 1 bucket, got %d", len(out))
	}
	b := out[0]
	if b.Attempts != 1 || b.HandshakeOK != 1 || b.HandshakeFail != 0 || b.EarlyDrops != 0 {
		t.Fatalf("bad counters: %+v", b)
	}
	if b.P50 < 34.9 || b.P50 > 35.1 {
		t.Fatalf("RTT p50 = %v, want ~35ms (SYN-ACK->ACK)", b.P50)
	}
	if b.Route.ISP != "MCI" || b.Route.Province != "Tehran" || b.Route.ASN != 197207 {
		t.Fatalf("route geo wrong: %+v", b.Route)
	}
	if b.Route.NodeID != "master" || b.Route.InboundID != 1 || b.Route.Port != 443 {
		t.Fatalf("route identity wrong: %+v", b.Route)
	}
}

func TestTLSHandshakeFailOnRST(t *testing.T) {
	ft := NewFlowTracker(testMetas(), testResolver, NewProbeDetector("master"))
	t0 := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	ft.Flush(t0)

	ft.HandlePacket(tcpC2S(t0, SYN, nil))
	ft.HandlePacket(tcpS2C(t0.Add(20*time.Millisecond), SYN|ACK, nil))
	ft.HandlePacket(tcpC2S(t0.Add(55*time.Millisecond), ACK, nil))
	ft.HandlePacket(tcpC2S(t0.Add(60*time.Millisecond), ACK, clientHello(make([]byte, 32))))
	ft.HandlePacket(tcpS2C(t0.Add(200*time.Millisecond), RST, nil)) // DPI reset mid-TLS

	out, _ := ft.Flush(t0.Add(2 * time.Minute))
	if len(out) != 1 || out[0].HandshakeFail != 1 || out[0].HandshakeOK != 0 {
		t.Fatalf("want 1 fail / 0 ok, got %+v", out)
	}
}

func TestEarlyRSTWithin5s(t *testing.T) {
	ft := NewFlowTracker(testMetas(), testResolver, NewProbeDetector("master"))
	t0 := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	ft.Flush(t0)

	ft.HandlePacket(tcpC2S(t0, SYN, nil))
	ft.HandlePacket(tcpS2C(t0.Add(20*time.Millisecond), SYN|ACK, nil))
	ft.HandlePacket(tcpC2S(t0.Add(55*time.Millisecond), ACK, nil))
	ft.HandlePacket(tcpC2S(t0.Add(60*time.Millisecond), ACK, clientHello(make([]byte, 32))))
	ft.HandlePacket(tcpS2C(t0.Add(90*time.Millisecond), ACK, serverHello()))
	// Established at ~90ms; tiny payload then RST at +2s => classic early drop.
	ft.HandlePacket(tcpC2S(t0.Add(150*time.Millisecond), ACK|PSH, []byte("hello")))
	ft.HandlePacket(tcpS2C(t0.Add(2*time.Second), RST, nil))

	out, _ := ft.Flush(t0.Add(2 * time.Minute))
	if len(out) != 1 || out[0].EarlyDrops != 1 || out[0].HandshakeOK != 1 {
		t.Fatalf("want early drop 1 / ok 1, got %+v", out)
	}
}

func TestLateRSTIsNotEarlyDrop(t *testing.T) {
	ft := NewFlowTracker(testMetas(), testResolver, NewProbeDetector("master"))
	t0 := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	ft.Flush(t0)

	ft.HandlePacket(tcpC2S(t0, SYN, nil))
	ft.HandlePacket(tcpS2C(t0.Add(20*time.Millisecond), SYN|ACK, nil))
	ft.HandlePacket(tcpC2S(t0.Add(55*time.Millisecond), ACK, nil))
	ft.HandlePacket(tcpC2S(t0.Add(60*time.Millisecond), ACK, clientHello(make([]byte, 32))))
	ft.HandlePacket(tcpS2C(t0.Add(90*time.Millisecond), ACK, serverHello()))
	ft.HandlePacket(tcpS2C(t0.Add(30*time.Second), RST, nil))

	out, _ := ft.Flush(t0.Add(2 * time.Minute))
	if len(out) != 1 || out[0].EarlyDrops != 0 {
		t.Fatalf("late RST must not count as early drop: %+v", out)
	}
}

func TestHandshakeTimeoutCountsFail(t *testing.T) {
	ft := NewFlowTracker(testMetas(), testResolver, NewProbeDetector("master"))
	t0 := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	ft.Flush(t0)

	ft.HandlePacket(tcpC2S(t0, SYN, nil)) // stalled attempt, no reply
	ft.Flush(t0.Add(15 * time.Second))    // sweep marks fail

	out, _ := ft.Flush(t0.Add(2 * time.Minute))
	if len(out) != 1 || out[0].HandshakeFail != 1 || out[0].Attempts != 1 {
		t.Fatalf("want timeout fail, got %+v", out)
	}
}

func TestQUICInitialResponseRTT(t *testing.T) {
	ft := NewFlowTracker(testMetas(), testResolver, NewProbeDetector("master"))
	t0 := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	ft.Flush(t0)

	c2s, _ := Parse(buildUDPFrame(clientIP, serverIP, 50000, 4433, quicInitial()), t0)
	s2c, _ := Parse(buildUDPFrame(serverIP, clientIP, 4433, 50000, quicServerResponse()), t0.Add(40*time.Millisecond))
	ft.HandlePacket(c2s)
	ft.HandlePacket(s2c)

	out, _ := ft.Flush(t0.Add(2 * time.Minute))
	if len(out) != 1 || out[0].Attempts != 1 || out[0].HandshakeOK != 1 {
		t.Fatalf("QUIC handshake not tracked: %+v", out)
	}
	if out[0].P50 < 39.9 || out[0].P50 > 40.1 {
		t.Fatalf("QUIC RTT = %v, want ~40ms", out[0].P50)
	}
}

func TestSilentEarlyDropSweep(t *testing.T) {
	ft := NewFlowTracker(testMetas(), testResolver, NewProbeDetector("master"))
	t0 := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	ft.Flush(t0)

	ft.HandlePacket(tcpC2S(t0, SYN, nil))
	ft.HandlePacket(tcpS2C(t0.Add(20*time.Millisecond), SYN|ACK, nil))
	ft.HandlePacket(tcpC2S(t0.Add(55*time.Millisecond), ACK, nil))
	ft.HandlePacket(tcpC2S(t0.Add(60*time.Millisecond), ACK, clientHello(make([]byte, 32))))
	ft.HandlePacket(tcpS2C(t0.Add(90*time.Millisecond), ACK, serverHello()))
	// Client sends a small request after establishment, then silence (no FIN,
	// no RST) for 6s => silent early drop.
	ft.HandlePacket(tcpC2S(t0.Add(150*time.Millisecond), ACK|PSH, []byte("GET /")))
	ft.Flush(t0.Add(6 * time.Second))

	out, _ := ft.Flush(t0.Add(2 * time.Minute))
	if len(out) != 1 || out[0].EarlyDrops != 1 {
		t.Fatalf("silent early drop not detected: %+v", out)
	}
}

func TestUnobservedPortIgnored(t *testing.T) {
	ft := NewFlowTracker(testMetas(), testResolver, NewProbeDetector("master"))
	t0 := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	ft.Flush(t0)
	p, _ := Parse(buildTCPFrame(clientIP, serverIP, 50000, 9999, SYN, nil), t0)
	ft.HandlePacket(p)
	out, _ := ft.Flush(t0.Add(2 * time.Minute))
	if len(out) != 0 {
		t.Fatalf("port 9999 must be ignored: %+v", out)
	}
}