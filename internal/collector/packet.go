// Package collector implements the 100% passive observer: packet parsing,
// per-flow state machine, 1-minute route buckets and the active-probing
// detector. It never sends a packet and never stores raw IPs.
package collector

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"net"
	"time"

	"clivpn/internal/geoip"
)

type L4Proto uint8

const (
	ProtoTCP L4Proto = 6
	ProtoUDP L4Proto = 17
)

// TCP flags.
const (
	FIN = 0x01
	SYN = 0x02
	RST = 0x04
	PSH = 0x08
	ACK = 0x10
)

// Packet is the parsed, anonymized view of one frame. Src/Dst are ALREADY
// masked to /24 or /48; the raw addresses are discarded inside Parse.
type Packet struct {
	Time       time.Time
	Src        net.IP // masked
	Dst        net.IP // masked
	SrcPort    uint16
	DstPort    uint16
	Proto      L4Proto
	Flags      uint8  // TCP flags (0 for UDP)
	Seq        uint32 // TCP sequence number (0 for UDP)
	PayloadLen int    // L4 payload length in bytes
	Payload    []byte

	QUICInitial      bool   // UDP: QUIC v1 Initial (long header)
	QUICLongHeader   bool   // UDP: any QUIC v1 long-header packet
	WGType           uint32 // UDP: WireGuard message type (1..4), 0 otherwise
	TLSContentType   uint8  // TCP: TLS record content type (22 handshake, 23 appdata)
	TLSHandshakeType uint8  // TCP: handshake msg type (1 ClientHello, 2 ServerHello)
	ClientHelloFP    string // SHA-256 of ClientHello minus random/session_id
}

// Parse decodes an Ethernet frame. It returns ok=false for anything that is
// not IPv4/IPv6 TCP or UDP. IP masking happens here, before any other code
// can observe the address.
func Parse(frame []byte, now time.Time) (*Packet, bool) {
	if len(frame) < 14 {
		return nil, false
	}
	off := 12
	ethertype := binary.BigEndian.Uint16(frame[off : off+2])
	off += 2
	// One VLAN tag tolerated.
	if ethertype == 0x8100 {
		if len(frame) < off+4 {
			return nil, false
		}
		ethertype = binary.BigEndian.Uint16(frame[off+2 : off+4])
		off += 4
	}

	p := &Packet{Time: now}
	var l4 []byte
	switch ethertype {
	case 0x0800: // IPv4
		if len(frame) < off+20 {
			return nil, false
		}
		ihl := int(frame[off]&0x0f) * 4
		if ihl < 20 || len(frame) < off+ihl {
			return nil, false
		}
		frag := binary.BigEndian.Uint16(frame[off+6 : off+8])
		if frag&0x1fff != 0 { // non-first fragment: no L4 header
			return nil, false
		}
		proto := L4Proto(frame[off+9])
		if proto != ProtoTCP && proto != ProtoUDP {
			return nil, false
		}
		p.Proto = proto
		p.Src = geoip.MaskIP(net.IP(frame[off+12 : off+16]))
		p.Dst = geoip.MaskIP(net.IP(frame[off+16 : off+20]))
		ipFrame := frame[off:]
		totalLen := int(binary.BigEndian.Uint16(ipFrame[2:4]))
		if totalLen >= ihl && totalLen <= len(ipFrame) {
			ipFrame = ipFrame[:totalLen]
		}
		l4 = ipFrame[ihl:]
	case 0x86DD: // IPv6
		if len(frame) < off+40 {
			return nil, false
		}
		ipPayloadLen := int(binary.BigEndian.Uint16(frame[off+4 : off+6]))
		ipEnd := len(frame)
		if ipPayloadLen > 0 && off+40+ipPayloadLen <= len(frame) {
			ipEnd = off + 40 + ipPayloadLen
		}
		next := frame[off+6]
		// Skip a bounded chain of extension headers.
		hdr := off + 40
		for i := 0; i < 8; i++ {
			switch next {
			case 0, 43, 60: // hop-by-hop, routing, destination
				if ipEnd < hdr+2 {
					return nil, false
				}
				nxt := frame[hdr]
				l := int(frame[hdr+1])*8 + 8
				if ipEnd < hdr+l {
					return nil, false
				}
				next = nxt
				hdr += l
			case 44: // fragment
				if ipEnd < hdr+8 {
					return nil, false
				}
				fragOff := binary.BigEndian.Uint16(frame[hdr+2:hdr+4]) & 0xfff8
				if fragOff != 0 {
					return nil, false
				}
				next = frame[hdr]
				hdr += 8
			default:
				goto done
			}
		}
	done:
		if next != uint8(ProtoTCP) && next != uint8(ProtoUDP) {
			return nil, false
		}
		if hdr > ipEnd {
			return nil, false
		}
		p.Proto = L4Proto(next)
		p.Src = geoip.MaskIP(net.IP(frame[off+8 : off+24]))
		p.Dst = geoip.MaskIP(net.IP(frame[off+24 : off+40]))
		l4 = frame[hdr:ipEnd]
	default:
		return nil, false
	}

	switch p.Proto {
	case ProtoTCP:
		if len(l4) < 20 {
			return nil, false
		}
		p.SrcPort = binary.BigEndian.Uint16(l4[0:2])
		p.DstPort = binary.BigEndian.Uint16(l4[2:4])
		p.Seq = binary.BigEndian.Uint32(l4[4:8])
		doff := int(l4[12]>>4) * 4
		if doff < 20 || len(l4) < doff {
			return nil, false
		}
		p.Flags = l4[13]
		p.Payload = l4[doff:]
		p.PayloadLen = len(p.Payload)
		parseTLS(p)
	case ProtoUDP:
		if len(l4) < 8 {
			return nil, false
		}
		p.SrcPort = binary.BigEndian.Uint16(l4[0:2])
		p.DstPort = binary.BigEndian.Uint16(l4[2:4])
		p.Payload = l4[8:]
		p.PayloadLen = len(p.Payload)
		parseUDPHeuristics(p)
	}
	return p, true
}

// parseTLS inspects the first TLS record in the TCP payload. Phase 1 assumes
// the ClientHello/ServerHello fits in one segment (true for typical hellos);
// cross-segment reassembly is deferred to Phase 2.
func parseTLS(p *Packet) {
	pl := p.Payload
	if len(pl) < 6 {
		return
	}
	ct := pl[0]
	if ct != 22 && ct != 23 {
		return
	}
	if pl[1] != 0x03 {
		return
	}
	p.TLSContentType = ct
	if ct == 22 {
		hs := pl[5]
		p.TLSHandshakeType = hs
		if hs == 1 {
			p.ClientHelloFP = clientHelloFingerprint(pl[5:])
		}
	}
}

// clientHelloFingerprint hashes the ClientHello handshake message with the
// 32-byte random and the session_id zeroed, so replays of the same hello
// (same ciphers/extensions/SNI) match while fresh connections differ.
func clientHelloFingerprint(msg []byte) string {
	// msg: type(1) len(3) version(2) random(32) sid_len(1) sid(...)
	if len(msg) < 4+2+32+1 {
		return ""
	}
	body := msg[4:]
	sidLen := int(body[34])
	if len(body) < 35+sidLen {
		return ""
	}
	buf := make([]byte, len(body))
	copy(buf, body)
	for i := 2; i < 34; i++ { // random
		buf[i] = 0
	}
	for i := 35; i < 35+sidLen; i++ { // session id
		buf[i] = 0
	}
	sum := sha256.Sum256(buf)
	return hex.EncodeToString(sum[:])
}

func parseUDPHeuristics(p *Packet) {
	pl := p.Payload
	if len(pl) >= 5 && pl[0]&0x80 != 0 {
		ver := binary.BigEndian.Uint32(pl[1:5])
		if ver == 1 { // QUIC v1
			p.QUICLongHeader = true
			p.QUICInitial = pl[0]&0x30 == 0x00
			return
		}
	}
	if len(pl) >= 4 {
		t := binary.LittleEndian.Uint32(pl[0:4])
		if t >= 1 && t <= 4 {
			p.WGType = t
		}
	}
}