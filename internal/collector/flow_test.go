package collector

import (
	"encoding/binary"
	"testing"
	"time"

	"clivpn/internal/geoip"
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
	// Server reply arrives 0.5ms after FirstClientPkt (local server CPU time — MUST NOT be used as RTT).
	s2c, _ := Parse(buildUDPFrame(serverIP, clientIP, 4433, 50000, quicServerResponse()), t0.Add(500*time.Microsecond))
	// Second client packet arrives 40ms after server reply (true network RTT).
	c2s2, _ := Parse(buildUDPFrame(clientIP, serverIP, 50000, 4433, quicInitial()), t0.Add(500*time.Microsecond+40*time.Millisecond))
	ft.HandlePacket(c2s)
	ft.HandlePacket(s2c)
	ft.HandlePacket(c2s2)

	out, _ := ft.Flush(t0.Add(2 * time.Minute))
	if len(out) != 1 || out[0].Attempts != 1 || out[0].HandshakeOK != 1 {
		t.Fatalf("QUIC handshake not tracked: %+v", out)
	}
	if out[0].P50 < 39.9 || out[0].P50 > 40.1 {
		t.Fatalf("QUIC RTT = %v, want ~40ms (ServerReply -> SecondClientPkt, never 0.5ms CPU latency)", out[0].P50)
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

func tcpS2CSeq(t time.Time, seq uint32, flags uint8, payload []byte) *Packet {
	p, _ := Parse(buildTCPFrameSeq(serverIP, clientIP, 443, 50000, seq, flags, payload), t)
	return p
}

func tcpC2SSeq(t time.Time, port uint16, seq uint32, flags uint8, payload []byte) *Packet {
	p, _ := Parse(buildTCPFrameSeq(clientIP, serverIP, port, 443, seq, flags, payload), t)
	return p
}

func tcpS2CSeqPort(t time.Time, cport uint16, seq uint32, flags uint8, payload []byte) *Packet {
	p, _ := Parse(buildTCPFrameSeq(serverIP, clientIP, 443, cport, seq, flags, payload), t)
	return p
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

func establishFlow(ft *FlowTracker, t0 time.Time, cport uint16, startSeq uint32) uint32 {
	ft.HandlePacket(tcpC2SSeq(t0, cport, 100, SYN, nil))
	ft.HandlePacket(tcpS2CSeqPort(t0.Add(20*time.Millisecond), cport, startSeq, SYN|ACK, nil))
	ft.HandlePacket(tcpC2SSeq(t0.Add(55*time.Millisecond), cport, 101, ACK, nil))
	ft.HandlePacket(tcpC2SSeq(t0.Add(60*time.Millisecond), cport, 101, ACK, clientHello(make([]byte, 32))))
	sh := serverHello()
	ft.HandlePacket(tcpS2CSeqPort(t0.Add(90*time.Millisecond), cport, startSeq+1, ACK, sh))
	return startSeq + 1 + uint32(len(sh))
}

func TestCleanSequenceZeroRetransmits(t *testing.T) {
	ft := NewFlowTracker(testMetas(), testResolver, NewProbeDetector("master"))
	t0 := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	ft.Flush(t0)

	seq := establishFlow(ft, t0, 50001, 1000)
	chunk := make([]byte, 1000)
	for i := 0; i < 10; i++ {
		ft.HandlePacket(tcpS2CSeqPort(t0.Add(time.Duration(200+i*20)*time.Millisecond), 50001, seq, ACK, chunk))
		seq += uint32(len(chunk))
	}

	out, _ := ft.Flush(t0.Add(2 * time.Minute))
	if len(out) != 1 {
		t.Fatalf("want 1 bucket, got %d", len(out))
	}
	b := out[0]
	if b.Route.Security != "reality" {
		t.Fatalf("Route.Security = %q, want reality", b.Route.Security)
	}
	// 1 ServerHello + 10 app-data segments = 11 downstream data packets, 0 retransmits.
	if b.DataPkts != 11 || b.RetransPkts != 0 {
		t.Fatalf("clean progression got DataPkts=%d RetransPkts=%d, want 11 / 0", b.DataPkts, b.RetransPkts)
	}
}

func TestTCPWrapAroundAndRetransmissions(t *testing.T) {
	ft := NewFlowTracker(testMetas(), testResolver, NewProbeDetector("master"))
	t0 := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	ft.Flush(t0)

	// Start near uint32 max so sequence numbers wrap across 0xFFFFFFFF -> 0x00000000.
	seq := establishFlow(ft, t0, 50002, 0xFFFFF800)
	chunk := make([]byte, 1000)
	var retransSeqs []uint32
	for i := 0; i < 22; i++ {
		if i == 2 || i == 10 {
			retransSeqs = append(retransSeqs, seq)
		}
		ft.HandlePacket(tcpS2CSeqPort(t0.Add(time.Duration(150+i*25)*time.Millisecond), 50002, seq, ACK, chunk))
		seq += uint32(len(chunk))
	}
	// Inject 2 retransmissions: one from before 32-bit wrap-around, one from after wrap-around.
	for idx, rseq := range retransSeqs {
		ft.HandlePacket(tcpS2CSeqPort(t0.Add(time.Duration(800+idx*20)*time.Millisecond), 50002, rseq, ACK, chunk))
	}
	ft.HandlePacket(tcpS2CSeqPort(t0.Add(time.Second), 50002, seq, FIN|ACK, nil))

	out, _ := ft.Flush(t0.Add(2 * time.Minute))
	if len(out) != 1 {
		t.Fatalf("want 1 bucket, got %d", len(out))
	}
	b := out[0]
	// 1 ServerHello + 22 fresh segments + 2 retransmissions = 25 DataPkts, 2 RetransPkts (8.0%).
	if b.DataPkts != 25 || b.RetransPkts != 2 {
		t.Fatalf("got DataPkts=%d RetransPkts=%d, want 25 / 2", b.DataPkts, b.RetransPkts)
	}
	if b.ActiveFlows != 1 || b.ThrottledFlows != 1 {
		t.Fatalf("8%% retransmission over >=20 pkts must flag throttled flow: %+v", b)
	}
}

func TestBurstThenThrottleAndHealthyGoodput(t *testing.T) {
	ft := NewFlowTracker(testMetas(), testResolver, NewProbeDetector("master"))
	t0 := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	ft.Flush(t0)

	// Flow 1 (port 50010): Burst-then-Throttle.
	// First 3s: 500 KB (500*1024 bytes => 166.7 KB/s >= 150 KB/s).
	// Next 10s (3s..13s]: 100 KB (100*1024 bytes => 10.0 KB/s < 40 KB/s).
	seq := establishFlow(ft, t0, 50010, 10000)
	burstChunk := make([]byte, 25*1024)
	for i := 0; i < 20; i++ {
		ts := t0.Add(150*time.Millisecond + time.Duration(i*140)*time.Millisecond)
		ft.HandlePacket(tcpS2CSeqPort(ts, 50010, seq, ACK, burstChunk))
		seq += uint32(len(burstChunk))
	}
	slowChunk := make([]byte, 10*1024)
	for i := 0; i < 10; i++ {
		ts := t0.Add(4*time.Second + time.Duration(i)*time.Second) // t0+4s .. t0+13s (estTime = t0+90ms)
		ft.HandlePacket(tcpS2CSeqPort(ts, 50010, seq, ACK, slowChunk))
		seq += uint32(len(slowChunk))
	}
	// Inject 2 retransmitted segments in phase B confirming DPI packet loss alongside collapse.
	retransSeq := seq - uint32(len(slowChunk))
	ft.HandlePacket(tcpS2CSeqPort(t0.Add(13*time.Second+20*time.Millisecond), 50010, retransSeq, ACK, slowChunk))
	ft.HandlePacket(tcpS2CSeqPort(t0.Add(13*time.Second+40*time.Millisecond), 50010, retransSeq, ACK, slowChunk))
	ft.HandlePacket(tcpS2CSeqPort(t0.Add(13*time.Second+90*time.Millisecond), 50010, seq, FIN|ACK, nil))

	out, _ := ft.Flush(t0.Add(2 * time.Minute))
	if len(out) != 1 {
		t.Fatalf("want 1 bucket, got %d", len(out))
	}
	b := out[0]
	if b.ActiveFlows != 1 || b.ThrottledFlows != 1 {
		t.Fatalf("burst-then-throttle not flagged: %+v", b)
	}
	if b.GoodputKBps < 11.0 || b.GoodputKBps > 13.0 {
		t.Fatalf("GoodputKBps = %.2f, want ~12.0", b.GoodputKBps)
	}

	// Flow 2 (port 50011): Healthy sustained 300 KB/s flow must NOT be flagged as throttled.
	t1 := t0.Add(3 * time.Minute)
	seq2 := establishFlow(ft, t1, 50011, 20000)
	for i := 0; i < 20; i++ {
		ts := t1.Add(150*time.Millisecond + time.Duration(i*140)*time.Millisecond)
		ft.HandlePacket(tcpS2CSeqPort(ts, 50011, seq2, ACK, burstChunk))
		seq2 += uint32(len(burstChunk))
	}
	fastChunk := make([]byte, 30*1024)
	for i := 0; i < 100; i++ {
		ts := t1.Add(4*time.Second + time.Duration(i*90)*time.Millisecond)
		ft.HandlePacket(tcpS2CSeqPort(ts, 50011, seq2, ACK, fastChunk))
		seq2 += uint32(len(fastChunk))
	}
	ft.HandlePacket(tcpS2CSeqPort(t1.Add(13*time.Second+90*time.Millisecond), 50011, seq2, FIN|ACK, nil))

	out2, _ := ft.Flush(t1.Add(2 * time.Minute))
	if len(out2) != 1 || out2[0].ActiveFlows != 1 || out2[0].ThrottledFlows != 0 {
		t.Fatalf("healthy flow must not be throttled: %+v", out2)
	}
	if out2[0].GoodputKBps < 290 || out2[0].GoodputKBps > 310 {
		t.Fatalf("healthy GoodputKBps = %.2f, want ~300", out2[0].GoodputKBps)
	}
}

func TestScannerCountryIsolationStillDetectsProbes(t *testing.T) {
	probes := NewProbeDetector("master")
	resolve := func(prefix string) geoip.Info {
		switch prefix {
		case "203.0.113.0":
			return geoip.Info{ASN: 197207, ISP: "MCI (همراه اول)", Country: "IR", Province: "Tehran"}
		case "198.18.0.0":
			return geoip.Info{ASN: 24940, ISP: "Hetzner Online GmbH", Country: "DE"}
		default:
			return geoip.Info{ASN: 4134, ISP: "Chinanet", Country: "CN"}
		}
	}
	ft := NewFlowTracker(testMetas(), resolve, probes)
	ft.SetCountryFilter([]string{"IR"}, false)

	t0 := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	ft.Flush(t0)

	// 1 valid IR handshake arms the burst detector on inbound 1.
	establishFlow(ft, t0, 50020, 5000)

	// Foreign scanners from DE and CN send ClientHello replays + 3 failed handshakes.
	// Use a distinct cipher suite byte so scannerHello differs from the valid IR ClientHello.
	scannerHello := clientHello(make([]byte, 32))
	scannerHello[len(scannerHello)-3] = 0x02
	for idx, scanIP := range []string{"198.18.0.10", "198.18.0.11"} {
		p1, _ := Parse(buildTCPFrameSeq(scanIP, serverIP, uint16(60001+idx), 443, 1, ACK, scannerHello), t0.Add(time.Second))
		ft.HandlePacket(p1)
	}
	for i := 0; i < 3; i++ {
		cport := uint16(61000 + i)
		syn, _ := Parse(buildTCPFrameSeq("1.2.3.4", serverIP, cport, 443, 1, SYN, nil), t0.Add(2*time.Second))
		rst, _ := Parse(buildTCPFrameSeq(serverIP, "1.2.3.4", 443, cport, 1, RST, nil), t0.Add(2*time.Second+10*time.Millisecond))
		ft.HandlePacket(syn)
		ft.HandlePacket(rst)
	}

	if got := ft.ScannerPacketsFiltered(); got != 8 {
		t.Fatalf("ScannerPacketsFiltered = %d, want 8", got)
	}
	out, events := ft.Flush(t0.Add(2 * time.Minute))
	if len(out) != 1 || out[0].Route.ISP != "MCI (همراه اول)" {
		t.Fatalf("foreign scanner packets leaked into ISP matrix: %+v", out)
	}
	score, replays, bursts := probes.Score(1, t0.Add(2*time.Minute))
	if replays != 1 || bursts != 1 || score != 40 || len(events) != 2 {
		t.Fatalf("filtered scanner traffic must still trigger ProbeDetector: score=%d replays=%d bursts=%d events=%+v", score, replays, bursts, events)
	}
}

func TestHysteria2BidirectionalUDPHandshakeAndTimeout(t *testing.T) {
	metas := []InboundMeta{
		{NodeID: "master", InboundID: 3, Port: 4433, Protocol: "hysteria", Transport: "hysteria", Security: "tls"},
		{NodeID: "master", InboundID: 4, Port: 4434, Protocol: "hysteria2", Transport: "udp", Security: "tls"},
		{NodeID: "master", InboundID: 5, Port: 51820, Protocol: "wireguard", Transport: "udp", Security: "none"},
	}
	ft := NewFlowTracker(metas, testResolver, NewProbeDetector("master"))
	t0 := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	ft.Flush(t0)

	// 1) Obfuscated Hysteria2 UDP packet (non-QUIC header) -> server reply at +0.5ms (CPU latency ignored) ->
	// SecondClientPkt at +45ms => true ~45ms RTT, plus 80KB down over 2.5s.
	obfReq := []byte{0x42, 0x99, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66}
	obfResp := []byte{0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc}
	c1, _ := Parse(buildUDPFrame(clientIP, serverIP, 51000, 4434, obfReq), t0)
	s1Time := t0.Add(500 * time.Microsecond)
	s1, _ := Parse(buildUDPFrame(serverIP, clientIP, 4434, 51000, obfResp), s1Time)
	c2, _ := Parse(buildUDPFrame(clientIP, serverIP, 51000, 4434, obfReq), s1Time.Add(45*time.Millisecond))
	ft.HandlePacket(c1)
	ft.HandlePacket(s1)
	ft.HandlePacket(c2)
	udpChunk := make([]byte, 8*1024)
	for i := 1; i <= 10; i++ {
		ts := s1Time.Add(time.Duration(i*250) * time.Millisecond)
		pkt, _ := Parse(buildUDPFrame(serverIP, clientIP, 4434, 51000, udpChunk), ts)
		ft.HandlePacket(pkt)
	}

	// 2) Blocked one-way Hysteria UDP (client retries at +2s, zero server reply) -> fails after 5s.
	bc1, _ := Parse(buildUDPFrame(clientIP, serverIP, 51001, 4433, obfReq), t0)
	bc2, _ := Parse(buildUDPFrame(clientIP, serverIP, 51001, 4433, obfReq), t0.Add(2*time.Second))
	ft.HandlePacket(bc1)
	ft.HandlePacket(bc2)

	// 3) WireGuard inbound: random non-WG UDP packet is ignored, while WGType 1 -> WGType 2 (+0.5ms) -> WGType 4 (+30ms) succeeds with 30ms RTT.
	wgNoise, _ := Parse(buildUDPFrame(clientIP, serverIP, 51002, 51820, obfReq), t0)
	ft.HandlePacket(wgNoise)
	wgInit := make([]byte, 148)
	binary.LittleEndian.PutUint32(wgInit[0:4], 1)
	wgResp := make([]byte, 92)
	binary.LittleEndian.PutUint32(wgResp[0:4], 2)
	wgData := make([]byte, 128)
	binary.LittleEndian.PutUint32(wgData[0:4], 4)
	w1, _ := Parse(buildUDPFrame(clientIP, serverIP, 51003, 51820, wgInit), t0)
	w2Time := t0.Add(500 * time.Microsecond)
	w2, _ := Parse(buildUDPFrame(serverIP, clientIP, 51820, 51003, wgResp), w2Time)
	w3, _ := Parse(buildUDPFrame(clientIP, serverIP, 51003, 51820, wgData), w2Time.Add(30*time.Millisecond))
	ft.HandlePacket(w1)
	ft.HandlePacket(w2)
	ft.HandlePacket(w3)

	ft.Flush(t0.Add(6 * time.Second))
	out, _ := ft.Flush(t0.Add(2 * time.Minute))
	byPort := map[uint16]BucketSnapshot{}
	for _, b := range out {
		byPort[b.Route.Port] = b
	}
	hy2 := byPort[4434]
	if hy2.Attempts != 1 || hy2.HandshakeOK != 1 || hy2.HandshakeFail != 0 || hy2.P50 < 44.9 || hy2.P50 > 45.1 {
		t.Fatalf("hysteria2 handshake/RTT wrong: %+v", hy2)
	}
	if hy2.GoodputKBps < 30.0 || hy2.GoodputKBps > 34.0 {
		t.Fatalf("hysteria2 GoodputKBps = %.2f, want ~32.0", hy2.GoodputKBps)
	}
	hy1 := byPort[4433]
	if hy1.Attempts != 1 || hy1.HandshakeOK != 0 || hy1.HandshakeFail != 1 {
		t.Fatalf("one-way blocked hysteria must fail: %+v", hy1)
	}
	wg := byPort[51820]
	if wg.Attempts != 1 || wg.HandshakeOK != 1 || wg.P50 < 29.9 || wg.P50 > 30.1 {
		t.Fatalf("wireguard handshake regression: %+v", wg)
	}
}

func TestIdleTabAfterFastBurstNotThrottledAndNoZeroGoodput(t *testing.T) {
	ft := NewFlowTracker(testMetas(), testResolver, NewProbeDetector("master"))
	t0 := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	ft.Flush(t0)

	// Flow A (inbound 1, port 443): 500KB burst in [0..2.5s], then idle until FIN at +15s (0 retrans, 0 phase-B bytes).
	seq := establishFlow(ft, t0, 50030, 30000)
	burstChunk := make([]byte, 25*1024)
	for i := 0; i < 20; i++ {
		ts := t0.Add(90*time.Millisecond + time.Duration(i+1)*125*time.Millisecond)
		ft.HandlePacket(tcpS2CSeqPort(ts, 50030, seq, ACK, burstChunk))
		seq += uint32(len(burstChunk))
	}
	ft.HandlePacket(tcpS2CSeqPort(t0.Add(15*time.Second), 50030, seq, FIN|ACK, nil))

	// Flow B (inbound 2, port 8443): 100KB burst in [0..0.8s] (< 2s), then idle until FIN at +15s.
	ft.HandlePacket(tcpC2SSeqPort(t0, 50031, 8443, 1, SYN, nil))
	ft.HandlePacket(tcpS2CSeqPortCustom(t0.Add(20*time.Millisecond), 8443, 50031, 1, SYN|ACK, nil))
	ft.HandlePacket(tcpC2SSeqPort(t0.Add(50*time.Millisecond), 50031, 8443, 2, ACK, nil))
	ft.HandlePacket(tcpC2SSeqPort(t0.Add(60*time.Millisecond), 50031, 8443, 2, ACK, clientHello(make([]byte, 32))))
	sh := serverHello()
	ft.HandlePacket(tcpS2CSeqPortCustom(t0.Add(90*time.Millisecond), 8443, 50031, 2, ACK, sh))
	seqB := uint32(2 + len(sh))
	for i := 0; i < 4; i++ {
		ts := t0.Add(90*time.Millisecond + time.Duration(i+1)*200*time.Millisecond)
		ft.HandlePacket(tcpS2CSeqPortCustom(ts, 8443, 50031, seqB, ACK, burstChunk))
		seqB += uint32(len(burstChunk))
	}
	ft.HandlePacket(tcpS2CSeqPortCustom(t0.Add(15*time.Second), 8443, 50031, seqB, FIN|ACK, nil))

	out, _ := ft.Flush(t0.Add(2 * time.Minute))
	byPort := map[uint16]BucketSnapshot{}
	for _, b := range out {
		byPort[b.Route.Port] = b
	}
	b1 := byPort[443]
	if b1.ThrottledFlows != 0 {
		t.Fatalf("idle tab after burst must NOT be flagged as throttled: %+v", b1)
	}
	if b1.GoodputKBps < 195 || b1.GoodputKBps > 205 {
		t.Fatalf("burst-only >=2s GoodputKBps = %.2f, want ~200 (not 0 KB/s)", b1.GoodputKBps)
	}
	b2 := byPort[8443]
	if b2.HandshakeOK != 1 || b2.ThrottledFlows != 0 || b2.ActiveFlows != 0 || b2.GoodputKBps != 0 {
		t.Fatalf("sub-2s idle tab must record neither throttle nor 0 KB/s sample: %+v", b2)
	}
}

func TestActiveFlowGoodputAndTrueBurstThrottleWithRST(t *testing.T) {
	ft := NewFlowTracker(testMetas(), testResolver, NewProbeDetector("master"))
	t0 := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	ft.Flush(t0)

	// Flow A (port 8443): 128KB active transfer over 2.5s -> ~51.2 KB/s, 0 throttle.
	ft.HandlePacket(tcpC2SSeqPort(t0, 50040, 8443, 1, SYN, nil))
	ft.HandlePacket(tcpS2CSeqPortCustom(t0.Add(20*time.Millisecond), 8443, 50040, 1, SYN|ACK, nil))
	ft.HandlePacket(tcpC2SSeqPort(t0.Add(50*time.Millisecond), 50040, 8443, 2, ACK, nil))
	ft.HandlePacket(tcpC2SSeqPort(t0.Add(60*time.Millisecond), 50040, 8443, 2, ACK, clientHello(make([]byte, 32))))
	sh := serverHello()
	ft.HandlePacket(tcpS2CSeqPortCustom(t0.Add(90*time.Millisecond), 8443, 50040, 2, ACK, sh))
	seqA := uint32(2 + len(sh))
	chunk16 := make([]byte, 16*1024)
	for i := 1; i <= 8; i++ {
		ts := t0.Add(90*time.Millisecond + time.Duration(i)*312500*time.Microsecond)
		ft.HandlePacket(tcpS2CSeqPortCustom(ts, 8443, 50040, seqA, ACK, chunk16))
		seqA += uint32(len(chunk16))
	}
	ft.HandlePacket(tcpS2CSeqPortCustom(t0.Add(3*time.Second), 8443, 50040, seqA, FIN|ACK, nil))

	// Flow B (port 443): 500KB burst in [0..3s], 8KB in phase B (+4s), then DPI RST at +10s (0 retrans).
	seqB := establishFlow(ft, t0, 50041, 40000)
	burstChunk := make([]byte, 25*1024)
	for i := 0; i < 20; i++ {
		ts := t0.Add(150*time.Millisecond + time.Duration(i*140)*time.Millisecond)
		ft.HandlePacket(tcpS2CSeqPort(ts, 50041, seqB, ACK, burstChunk))
		seqB += uint32(len(burstChunk))
	}
	ft.HandlePacket(tcpS2CSeqPort(t0.Add(4*time.Second), 50041, seqB, ACK, make([]byte, 8*1024)))
	ft.HandlePacket(tcpS2CSeqPort(t0.Add(10*time.Second), 50041, seqB+8*1024, RST, nil))

	out, _ := ft.Flush(t0.Add(2 * time.Minute))
	byPort := map[uint16]BucketSnapshot{}
	for _, b := range out {
		byPort[b.Route.Port] = b
	}
	if byPort[8443].GoodputKBps < 50.0 || byPort[8443].GoodputKBps > 53.0 || byPort[8443].ThrottledFlows != 0 {
		t.Fatalf("active 128KB/2.5s goodput wrong: %+v", byPort[8443])
	}
	if byPort[443].ActiveFlows != 1 || byPort[443].ThrottledFlows != 1 {
		t.Fatalf("burst-then-throttle with phase-B RST must be flagged: %+v", byPort[443])
	}
}

func TestUnknownISPFilteredWhenTargetCountriesEnabled(t *testing.T) {
	t0 := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)

	// Case 1: FlowTracker drops both Country="??" and Country="IR" with ISP="unknown".
	resolve := func(prefix string) geoip.Info {
		if prefix == "203.0.113.0" {
			return geoip.Info{ASN: 0, ISP: "unknown", Country: "IR"}
		}
		return geoip.Unknown
	}
	ft := NewFlowTracker(testMetas(), resolve, NewProbeDetector("master"))
	ft.SetCountryFilter([]string{"IR"}, false)
	ft.Flush(t0)

	p1, _ := Parse(buildTCPFrame("203.0.113.77", serverIP, 50050, 443, SYN, nil), t0)
	p2, _ := Parse(buildTCPFrame("198.18.0.1", serverIP, 50051, 443, SYN, nil), t0.Add(time.Second))
	ft.HandlePacket(p1)
	ft.HandlePacket(p2)

	if got := ft.ScannerPacketsFiltered(); got != 2 {
		t.Fatalf("ScannerPacketsFiltered = %d, want 2", got)
	}
	out, _ := ft.Flush(t0.Add(2 * time.Minute))
	if len(out) != 0 {
		t.Fatalf("unknown ISP traffic leaked into buckets: %+v", out)
	}

	// Case 2: Collector without MMDB (!HasData) still honors target_countries=["IR"] so unknown nodes never pollute master DB.
	res, err := geoip.NewResolver("", "")
	if err != nil {
		t.Fatal(err)
	}
	defer res.Close()
	col := New("node-no-mmdb", res, testMetas())
	col.SetCountryFilter([]string{"IR"}, false)
	col.tracker.Flush(t0)
	col.tracker.HandlePacket(p2)
	if col.tracker.ScannerPacketsFiltered() != 1 {
		t.Fatalf("collector without MMDB must filter unknown packets when target_countries=[IR]")
	}
	if out2, _ := col.tracker.Flush(t0.Add(2 * time.Minute)); len(out2) != 0 {
		t.Fatalf("collector without MMDB leaked unknown buckets: %+v", out2)
	}
}

func tcpC2SSeqPort(t time.Time, sport, dport uint16, seq uint32, flags uint8, payload []byte) *Packet {
	p, _ := Parse(buildTCPFrameSeq(clientIP, serverIP, sport, dport, seq, flags, payload), t)
	return p
}

func tcpS2CSeqPortCustom(t time.Time, sport, dport uint16, seq uint32, flags uint8, payload []byte) *Packet {
	p, _ := Parse(buildTCPFrameSeq(serverIP, clientIP, sport, dport, seq, flags, payload), t)
	return p
}

func TestUDPRTTIgnoresSub5msAndLeavesZeroWhenUnmeasured(t *testing.T) {
	ft := NewFlowTracker(testMetas(), testResolver, NewProbeDetector("master"))
	t0 := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	ft.Flush(t0)

	// Flow 1: C->S + S->C (at +0.4ms CPU time) + sub-5ms C->S burst (+1ms) + no further C->S packets => RTT stays 0.
	c1, _ := Parse(buildUDPFrame(clientIP, serverIP, 52001, 4433, quicInitial()), t0)
	s1Time := t0.Add(400 * time.Microsecond)
	s1, _ := Parse(buildUDPFrame(serverIP, clientIP, 4433, 52001, quicServerResponse()), s1Time)
	burst, _ := Parse(buildUDPFrame(clientIP, serverIP, 52001, 4433, quicInitial()), s1Time.Add(1*time.Millisecond))
	ft.HandlePacket(c1)
	ft.HandlePacket(s1)
	ft.HandlePacket(burst)

	out, _ := ft.Flush(t0.Add(2 * time.Minute))
	if len(out) != 1 || out[0].HandshakeOK != 1 || out[0].P50 != 0 || out[0].P95 != 0 {
		t.Fatalf("unmeasured/sub-5ms UDP RTT must stay 0 (not 0.4ms or 1ms): %+v", out)
	}

	// Flow 2: C->S + S->C (+0.4ms) + sub-5ms C->S (+1ms ignored) + genuine C->S reply (+52ms) => ~52ms.
	t1 := t0.Add(3 * time.Minute)
	c2, _ := Parse(buildUDPFrame(clientIP, serverIP, 52002, 4433, quicInitial()), t1)
	s2Time := t1.Add(400 * time.Microsecond)
	s2, _ := Parse(buildUDPFrame(serverIP, clientIP, 4433, 52002, quicServerResponse()), s2Time)
	b2, _ := Parse(buildUDPFrame(clientIP, serverIP, 52002, 4433, quicInitial()), s2Time.Add(1*time.Millisecond))
	realC2, _ := Parse(buildUDPFrame(clientIP, serverIP, 52002, 4433, quicInitial()), s2Time.Add(52*time.Millisecond))
	ft.HandlePacket(c2)
	ft.HandlePacket(s2)
	ft.HandlePacket(b2)
	ft.HandlePacket(realC2)

	out2, _ := ft.Flush(t1.Add(2 * time.Minute))
	if len(out2) != 1 || out2[0].P50 < 51.9 || out2[0].P50 > 52.1 {
		t.Fatalf("expected ~52ms after ignoring sub-5ms burst, got: %+v", out2)
	}
}

func TestSymmetricUploadTrackingAndUploadThrottling(t *testing.T) {
	ft := NewFlowTracker(testMetas(), testResolver, NewProbeDetector("master"))
	t0 := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	ft.Flush(t0)

	// 1) Clean upload TCP flow on port 443 (with client seq wrap-around across 0xFFFFFFFF):
	//    25 chunks of 8KB over 2.5s (~80 KB/s upload goodput), 0 upload retransmits.
	ch := clientHello(make([]byte, 32))
	clientStart := uint32(0xFFFE0000)
	ft.HandlePacket(tcpC2SSeq(t0, 53001, clientStart, SYN, nil))
	ft.HandlePacket(tcpS2CSeqPort(t0.Add(20*time.Millisecond), 53001, 1000, SYN|ACK, nil))
	ft.HandlePacket(tcpC2SSeq(t0.Add(55*time.Millisecond), 53001, clientStart+1, ACK, nil))
	ft.HandlePacket(tcpC2SSeq(t0.Add(60*time.Millisecond), 53001, clientStart+1, ACK, ch))
	ft.HandlePacket(tcpS2CSeqPort(t0.Add(90*time.Millisecond), 53001, 1001, ACK, serverHello()))
	upSeq := clientStart + 1 + uint32(len(ch))
	upChunk := make([]byte, 8*1024)
	for i := 1; i <= 25; i++ {
		ts := t0.Add(90*time.Millisecond + time.Duration(i*100)*time.Millisecond)
		ft.HandlePacket(tcpC2SSeq(ts, 53001, upSeq, ACK, upChunk))
		upSeq += uint32(len(upChunk))
	}
	ft.HandlePacket(tcpC2SSeq(t0.Add(3*time.Second), 53001, upSeq, FIN|ACK, nil))

	out, _ := ft.Flush(t0.Add(2 * time.Minute))
	if len(out) != 1 {
		t.Fatalf("want 1 bucket, got %d", len(out))
	}
	b := out[0]
	// 1 ClientHello + 25 upload chunks = 26 UpDataPkts, 0 UpRetransPkts.
	if b.UpDataPkts != 26 || b.UpRetransPkts != 0 || b.UpThrottledFlows != 0 {
		t.Fatalf("clean upload stats wrong: %+v", b)
	}
	if b.UpGoodputKBps < 78 || b.UpGoodputKBps > 82 {
		t.Fatalf("UpGoodputKBps = %.2f, want ~80.0", b.UpGoodputKBps)
	}

	// 2) Upload retransmits >= 8% (22 fresh + 3 retrans = 26 total including ClientHello => 11.5%) -> UpThrottledFlows == 1.
	t1 := t0.Add(3 * time.Minute)
	establishFlow(ft, t1, 53002, 2000)
	upSeq2 := uint32(5000)
	smallUp := make([]byte, 1000)
	var dupSeq uint32
	for i := 0; i < 22; i++ {
		if i == 5 {
			dupSeq = upSeq2
		}
		ft.HandlePacket(tcpC2SSeq(t1.Add(150*time.Millisecond+time.Duration(i*25)*time.Millisecond), 53002, upSeq2, ACK, smallUp))
		upSeq2 += uint32(len(smallUp))
	}
	for i := 0; i < 3; i++ {
		ft.HandlePacket(tcpC2SSeq(t1.Add(800*time.Millisecond+time.Duration(i*20)*time.Millisecond), 53002, dupSeq, ACK, smallUp))
	}
	ft.HandlePacket(tcpC2SSeq(t1.Add(2*time.Second), 53002, upSeq2, FIN|ACK, nil))

	out2, _ := ft.Flush(t1.Add(2 * time.Minute))
	if len(out2) != 1 || out2[0].UpRetransPkts != 3 || out2[0].UpThrottledFlows != 1 || out2[0].ThrottledFlows != 0 {
		t.Fatalf("upload retransmit throttling must flag UpThrottledFlows=1 without flagging download: %+v", out2)
	}

	// 3) Upload burst-then-throttle: >= 100 KB/s in [0..3s] (360KB), < 25 KB/s in [3s..13s] (50KB over 10s = 5 KB/s) with 2 up retrans -> UpThrottledFlows == 1.
	t2 := t0.Add(6 * time.Minute)
	establishFlow(ft, t2, 53003, 3000)
	upSeq3 := uint32(10000)
	burstUp := make([]byte, 18*1024)
	for i := 0; i < 20; i++ {
		ts := t2.Add(150*time.Millisecond + time.Duration(i*140)*time.Millisecond)
		ft.HandlePacket(tcpC2SSeq(ts, 53003, upSeq3, ACK, burstUp))
		upSeq3 += uint32(len(burstUp))
	}
	slowUp := make([]byte, 5*1024)
	for i := 0; i < 10; i++ {
		ts := t2.Add(4*time.Second + time.Duration(i)*time.Second)
		ft.HandlePacket(tcpC2SSeq(ts, 53003, upSeq3, ACK, slowUp))
		upSeq3 += uint32(len(slowUp))
	}
	rseq := upSeq3 - uint32(len(slowUp))
	ft.HandlePacket(tcpC2SSeq(t2.Add(13*time.Second+20*time.Millisecond), 53003, rseq, ACK, slowUp))
	ft.HandlePacket(tcpC2SSeq(t2.Add(13*time.Second+40*time.Millisecond), 53003, rseq, ACK, slowUp))
	ft.HandlePacket(tcpC2SSeq(t2.Add(13*time.Second+90*time.Millisecond), 53003, upSeq3, FIN|ACK, nil))

	out3, _ := ft.Flush(t2.Add(2 * time.Minute))
	if len(out3) != 1 || out3[0].UpThrottledFlows != 1 {
		t.Fatalf("upload burst-then-throttle not flagged: %+v", out3)
	}

	// 4) Bidirectional UDP/Hysteria2 upload + download goodput tracking.
	t3 := t0.Add(9 * time.Minute)
	obf := make([]byte, 64)
	cInit, _ := Parse(buildUDPFrame(clientIP, serverIP, 54000, 4433, obf), t3)
	sTime := t3.Add(2 * time.Millisecond)
	sReply, _ := Parse(buildUDPFrame(serverIP, clientIP, 4433, 54000, obf), sTime)
	ft.HandlePacket(cInit)
	ft.HandlePacket(sReply)
	chunk := make([]byte, 10*1024)
	for i := 1; i <= 5; i++ {
		ts := sTime.Add(time.Duration(i*500) * time.Millisecond) // 50KB up + 80KB down over 2.5s
		cu, _ := Parse(buildUDPFrame(clientIP, serverIP, 54000, 4433, chunk), ts)
		sd, _ := Parse(buildUDPFrame(serverIP, clientIP, 4433, 54000, append(chunk, make([]byte, 6*1024)...)), ts)
		ft.HandlePacket(cu)
		ft.HandlePacket(sd)
	}
	out4, _ := ft.Flush(t3.Add(2 * time.Minute))
	if len(out4) != 1 || out4[0].UpGoodputKBps < 18 || out4[0].GoodputKBps < 30 {
		t.Fatalf("UDP symmetric bidirectional upload+download goodput missing: %+v", out4)
	}
}
