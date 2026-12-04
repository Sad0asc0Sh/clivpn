package collector

import (
	"encoding/binary"
	"net"
	"testing"
	"time"
)

// --- synthetic frame builders (test-only) ---

func ethHeader(ethertype uint16) []byte {
	b := make([]byte, 14)
	binary.BigEndian.PutUint16(b[12:14], ethertype)
	return b
}

func ipv4Header(src, dst string, proto byte, payloadLen int) []byte {
	h := make([]byte, 20)
	h[0] = 0x45
	binary.BigEndian.PutUint16(h[2:4], uint16(20+payloadLen))
	h[8] = 64
	h[9] = proto
	copy(h[12:16], net.ParseIP(src).To4())
	copy(h[16:20], net.ParseIP(dst).To4())
	return h
}

func tcpSeg(sport, dport uint16, flags uint8, payload []byte) []byte {
	return tcpSegSeq(sport, dport, 0, flags, payload)
}

func tcpSegSeq(sport, dport uint16, seq uint32, flags uint8, payload []byte) []byte {
	h := make([]byte, 20)
	binary.BigEndian.PutUint16(h[0:2], sport)
	binary.BigEndian.PutUint16(h[2:4], dport)
	binary.BigEndian.PutUint32(h[4:8], seq)
	h[12] = 5 << 4
	h[13] = flags
	binary.BigEndian.PutUint16(h[14:16], 65535)
	return append(h, payload...)
}

func udpDatagram(sport, dport uint16, payload []byte) []byte {
	h := make([]byte, 8)
	binary.BigEndian.PutUint16(h[0:2], sport)
	binary.BigEndian.PutUint16(h[2:4], dport)
	binary.BigEndian.PutUint16(h[4:6], uint16(8+len(payload)))
	return append(h, payload...)
}

func buildTCPFrame(src, dst string, sport, dport uint16, flags uint8, payload []byte) []byte {
	return buildTCPFrameSeq(src, dst, sport, dport, 0, flags, payload)
}

func buildTCPFrameSeq(src, dst string, sport, dport uint16, seq uint32, flags uint8, payload []byte) []byte {
	seg := tcpSegSeq(sport, dport, seq, flags, payload)
	f := ethHeader(0x0800)
	f = append(f, ipv4Header(src, dst, 6, len(seg))...)
	return append(f, seg...)
}

func buildUDPFrame(src, dst string, sport, dport uint16, payload []byte) []byte {
	dg := udpDatagram(sport, dport, payload)
	f := ethHeader(0x0800)
	f = append(f, ipv4Header(src, dst, 17, len(dg))...)
	return append(f, dg...)
}

// clientHello builds a minimal TLS ClientHello record with a given random.
func clientHello(random []byte) []byte {
	body := make([]byte, 0, 64)
	body = append(body, 0x03, 0x03)             // version
	body = append(body, random...)              // 32-byte random
	body = append(body, 0x00)                   // session_id len = 0
	body = append(body, 0x00, 0x02, 0x13, 0x01) // cipher suites
	body = append(body, 0x01, 0x00)             // compression
	body = append(body, 0x00, 0x00)             // extensions len = 0
	hs := append([]byte{1, byte(len(body) >> 16), byte(len(body) >> 8), byte(len(body))}, body...)
	rec := append([]byte{22, 0x03, 0x01, byte(len(hs) >> 8), byte(len(hs))}, hs...)
	return rec
}

func serverHello() []byte {
	body := []byte{0x03, 0x03}
	body = append(body, make([]byte, 32)...)
	body = append(body, 0x00, 0x13, 0x01, 0x00)
	hs := append([]byte{2, byte(len(body) >> 16), byte(len(body) >> 8), byte(len(body))}, body...)
	return append([]byte{22, 0x03, 0x03, byte(len(hs) >> 8), byte(len(hs))}, hs...)
}

func quicInitial() []byte {
	b := []byte{0xC0, 0x00, 0x00, 0x00, 0x01, 0x08} // long header, v1, Initial
	b = append(b, make([]byte, 20)...)
	return b
}

func quicServerResponse() []byte {
	b := []byte{0xE0, 0x00, 0x00, 0x00, 0x01, 0x08} // long header, v1, Handshake
	b = append(b, make([]byte, 20)...)
	return b
}

// --- tests ---

func TestParseTCPMasksIPs(t *testing.T) {
	now := time.Now()
	frame := buildTCPFrame("203.0.113.77", "198.51.100.10", 50000, 443, SYN, nil)
	p, ok := Parse(frame, now)
	if !ok {
		t.Fatal("parse failed")
	}
	if p.Src.String() != "203.0.113.0" || p.Dst.String() != "198.51.100.0" {
		t.Fatalf("IPs not masked: %s -> %s", p.Src, p.Dst)
	}
	if p.SrcPort != 50000 || p.DstPort != 443 || p.Flags != SYN || p.Proto != ProtoTCP {
		t.Fatalf("bad parse: %+v", p)
	}
}

func TestParseIPv6MasksTo48(t *testing.T) {
	// IPv6 frame: eth + 40-byte header + TCP.
	seg := tcpSeg(50000, 443, SYN, nil)
	f := ethHeader(0x86DD)
	h := make([]byte, 40)
	h[0] = 0x60
	h[6] = 6 // next header TCP
	binary.BigEndian.PutUint16(h[4:6], uint16(len(seg)))
	copy(h[8:24], net.ParseIP("2001:db8:abcd:1234::77").To16())
	copy(h[24:40], net.ParseIP("2001:db8:ffff::1").To16())
	f = append(f, h...)
	f = append(f, seg...)
	p, ok := Parse(f, time.Now())
	if !ok {
		t.Fatal("parse failed")
	}
	if p.Src.String() != "2001:db8:abcd::" {
		t.Fatalf("IPv6 not /48-masked: %s", p.Src)
	}
}

func TestParseRejectsNonIP(t *testing.T) {
	f := ethHeader(0x0806) // ARP
	f = append(f, make([]byte, 28)...)
	if _, ok := Parse(f, time.Now()); ok {
		t.Fatal("ARP should be rejected")
	}
	if _, ok := Parse([]byte{1, 2, 3}, time.Now()); ok {
		t.Fatal("runt frame should be rejected")
	}
}

func TestClientHelloFingerprintIncludesRandom(t *testing.T) {
	r1 := make([]byte, 32)
	r2 := make([]byte, 32)
	for i := range r2 {
		r2[i] = byte(i + 1)
	}
	p1, ok := Parse(buildTCPFrame("203.0.113.77", "198.51.100.10", 50000, 443, ACK, clientHello(r1)), time.Now())
	if !ok || p1.ClientHelloFP == "" {
		t.Fatal("no fingerprint for hello 1")
	}
	// Genuine TLS clients always generate distinct 32-byte randoms, so hashes must differ.
	p2, _ := Parse(buildTCPFrame("203.0.113.77", "198.51.100.10", 50000, 443, ACK, clientHello(r2)), time.Now())
	if p2.ClientHelloFP == p1.ClientHelloFP {
		t.Fatal("fingerprint must include the 32-byte Client Random so distinct TLS clients never collide")
	}
	// Exact replay of the captured ClientHello (same 32-byte random & payload) must match.
	pReplay, _ := Parse(buildTCPFrame("203.0.113.77", "198.51.100.10", 50001, 443, ACK, clientHello(r1)), time.Now())
	if pReplay.ClientHelloFP != p1.ClientHelloFP {
		t.Fatal("exact replay of same ClientHello payload must produce identical fingerprint")
	}
	// Different cipher suite => different fingerprint.
	h3 := clientHello(r1)
	h3[len(h3)-3] = 0x02 // change last cipher byte
	p3, _ := Parse(buildTCPFrame("203.0.113.77", "198.51.100.10", 50000, 443, ACK, h3), time.Now())
	if p3.ClientHelloFP == p1.ClientHelloFP {
		t.Fatal("different hello content must produce a different fingerprint")
	}
}

func TestParseQUICAndWireGuard(t *testing.T) {
	p, ok := Parse(buildUDPFrame("203.0.113.77", "198.51.100.10", 50000, 443, quicInitial()), time.Now())
	if !ok || !p.QUICInitial || !p.QUICLongHeader {
		t.Fatalf("QUIC initial not detected: %+v", p)
	}
	wg := make([]byte, 148)
	binary.LittleEndian.PutUint32(wg[0:4], 1)
	p2, ok := Parse(buildUDPFrame("203.0.113.77", "198.51.100.10", 50000, 51820, wg), time.Now())
	if !ok || p2.WGType != 1 {
		t.Fatalf("WireGuard initiation not detected: %+v", p2)
	}
}

func TestParseTCPSeqAndPayloadLenStripsEthPadding(t *testing.T) {
	// Pure TCP ACK (IP totalLen=40) padded with 6 trailing Ethernet zero bytes to 60 bytes.
	frame := buildTCPFrameSeq("198.51.100.10", "203.0.113.77", 443, 50000, 0xABCDEF01, ACK, nil)
	frame = append(frame, make([]byte, 6)...) // Ethernet minimum frame padding
	p, ok := Parse(frame, time.Now())
	if !ok {
		t.Fatal("parse padded ACK failed")
	}
	if p.Seq != 0xABCDEF01 {
		t.Fatalf("Seq = 0x%x, want 0xabcdef01", p.Seq)
	}
	if p.PayloadLen != 0 {
		t.Fatalf("padded ACK PayloadLen = %d, want 0", p.PayloadLen)
	}

	payload := make([]byte, 1200)
	p2, ok := Parse(buildTCPFrameSeq("198.51.100.10", "203.0.113.77", 443, 50000, 42, ACK|PSH, payload), time.Now())
	if !ok || p2.Seq != 42 || p2.PayloadLen != 1200 {
		t.Fatalf("data segment parse wrong: %+v", p2)
	}
}
