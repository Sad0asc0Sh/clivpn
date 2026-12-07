package collector

import (
	"net"
	"testing"
	"time"
)

func TestVirtualBridgeInterfaceFiltering(t *testing.T) {
	skipCases := []struct {
		iface      string
		loOutgoing bool
		wantSkip   bool
	}{
		{"eth0", false, false},
		{"ens3", false, false},
		{"enp1s0", true, false},
		{"docker0", false, true},
		{"veth3a9b2c", false, true},
		{"br-8f3c1e2d", false, true},
		{"cni0", false, true},
		{"flannel.1", false, true},
		{"virbr0", false, true},
		{"podman0", false, true},
		{"kube-ipvs0", false, true},
		{"cali12345", false, true},
		{"lo", true, true},
		{"lo", false, false},
	}
	for _, tc := range skipCases {
		if got := shouldSkipCaptureInterface(tc.iface, tc.loOutgoing); got != tc.wantSkip {
			t.Fatalf("shouldSkipCaptureInterface(%q, %v) = %v, want %v", tc.iface, tc.loOutgoing, got, tc.wantSkip)
		}
	}
}

func TestRetransmissionOutOfOrderKeepaliveCGNATAndPortReuse(t *testing.T) {
	now := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	metas := []InboundMeta{{NodeID: "master", InboundID: 44, Port: 2053, Protocol: "vless", Transport: "xhttp", Security: "reality"}}
	ft := NewFlowTracker(metas, testResolver, NewProbeDetector("master"))
	cli := net.ParseIP("198.51.100.0").To4()
	srv := net.ParseIP("203.0.113.0").To4()

	handshake := func(cport uint16, at time.Time) {
		ft.HandlePacket(&Packet{Time: at, Src: cli, Dst: srv, SrcPort: cport, DstPort: 2053, Proto: ProtoTCP, Flags: SYN})
		ft.HandlePacket(&Packet{Time: at.Add(10 * time.Millisecond), Src: srv, Dst: cli, SrcPort: 2053, DstPort: cport, Proto: ProtoTCP, Flags: SYN | ACK})
		ft.HandlePacket(&Packet{Time: at.Add(20 * time.Millisecond), Src: cli, Dst: srv, SrcPort: cport, DstPort: 2053, Proto: ProtoTCP, Flags: ACK})
	}

	ft.Flush(now) // anchor 1-minute window

	// 1. Out-of-order fill (2000..3000 before 1000..2000) and 1-byte TCP keepalive must yield 0 false retransmissions.
	handshake(40001, now)
	ft.HandlePacket(&Packet{Time: now.Add(30 * time.Millisecond), Src: srv, Dst: cli, SrcPort: 2053, DstPort: 40001, Proto: ProtoTCP, Flags: ACK, Seq: 2000, PayloadLen: 1000})
	ft.HandlePacket(&Packet{Time: now.Add(32 * time.Millisecond), Src: srv, Dst: cli, SrcPort: 2053, DstPort: 40001, Proto: ProtoTCP, Flags: ACK, Seq: 1000, PayloadLen: 1000})
	ft.HandlePacket(&Packet{Time: now.Add(34 * time.Millisecond), Src: srv, Dst: cli, SrcPort: 2053, DstPort: 40001, Proto: ProtoTCP, Flags: ACK, Seq: 2999, PayloadLen: 1}) // keepalive

	// 2. Same /24 prefix + same client port after CGNAT sequence jump (>4 MiB) must not inflate retransmissions.
	ft.HandlePacket(&Packet{Time: now.Add(40 * time.Millisecond), Src: srv, Dst: cli, SrcPort: 2053, DstPort: 40001, Proto: ProtoTCP, Flags: ACK, Seq: 200000000, PayloadLen: 1200})

	// 3. FIN followed by fresh SYN on the same /24 + port resets sequence tracking cleanly.
	ft.HandlePacket(&Packet{Time: now.Add(50 * time.Millisecond), Src: cli, Dst: srv, SrcPort: 40001, DstPort: 2053, Proto: ProtoTCP, Flags: FIN | ACK, Seq: 100, PayloadLen: 0})
	handshake(40001, now.Add(60*time.Millisecond))
	ft.HandlePacket(&Packet{Time: now.Add(90 * time.Millisecond), Src: srv, Dst: cli, SrcPort: 2053, DstPort: 40001, Proto: ProtoTCP, Flags: ACK, Seq: 5000, PayloadLen: 1000})

	// 4. UDP traffic on identical clientPrefix/ports must stay isolated from TCP flowKeys.
	ft.HandlePacket(&Packet{Time: now.Add(95 * time.Millisecond), Src: cli, Dst: srv, SrcPort: 40001, DstPort: 2053, Proto: ProtoUDP, PayloadLen: 120})
	ft.HandlePacket(&Packet{Time: now.Add(98 * time.Millisecond), Src: srv, Dst: cli, SrcPort: 2053, DstPort: 40001, Proto: ProtoUDP, PayloadLen: 300})

	// 5. Genuine overlapping retransmission + RFC 1982 wrap-around retransmission on another flow ARE counted (exactly 2).
	handshake(40002, now.Add(100*time.Millisecond))
	ft.HandlePacket(&Packet{Time: now.Add(130 * time.Millisecond), Src: srv, Dst: cli, SrcPort: 2053, DstPort: 40002, Proto: ProtoTCP, Flags: ACK, Seq: 0xFFFFFE00, PayloadLen: 600})
	ft.HandlePacket(&Packet{Time: now.Add(135 * time.Millisecond), Src: srv, Dst: cli, SrcPort: 2053, DstPort: 40002, Proto: ProtoTCP, Flags: ACK, Seq: 0xFFFFFF00, PayloadLen: 200}) // genuine overlap retrans #1
	ft.HandlePacket(&Packet{Time: now.Add(140 * time.Millisecond), Src: srv, Dst: cli, SrcPort: 2053, DstPort: 40002, Proto: ProtoTCP, Flags: ACK, Seq: 0x00000058, PayloadLen: 500}) // clean post-wrap advance
	ft.HandlePacket(&Packet{Time: now.Add(145 * time.Millisecond), Src: srv, Dst: cli, SrcPort: 2053, DstPort: 40002, Proto: ProtoTCP, Flags: ACK, Seq: 0x00000058, PayloadLen: 250}) // genuine wrap retrans #2

	snaps, _ := ft.Flush(now.Add(2 * time.Minute))
	if len(snaps) != 1 {
		t.Fatalf("expected 1 route bucket, got %d", len(snaps))
	}
	b := snaps[0]
	if b.Attempts != 4 {
		t.Fatalf("Attempts = %d, want 4 (TCP FIN reuse + isolated UDP flowKey must count cleanly)", b.Attempts)
	}
	if b.RetransPkts != 2 {
		t.Fatalf("RetransPkts = %d, want 2 (out-of-order, keepalive, CGNAT jump, and FIN reuse must yield 0 false retransmissions)", b.RetransPkts)
	}
}
