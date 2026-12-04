package collector

import (
	"encoding/binary"
	"testing"

	"golang.org/x/net/bpf"
)

// ethFrame builds a raw Ethernet frame around the given payload.
func ethFrame(ethertype uint16, payload []byte) []byte {
	f := make([]byte, 14+len(payload))
	binary.BigEndian.PutUint16(f[12:14], ethertype)
	copy(f[14:], payload)
	return f
}

// ipv4Frame builds an IPv4 TCP/UDP frame. ihl is the header length in 32-bit
// words (5 = standard 20 bytes, 6 = 24 bytes with options).
func ipv4Frame(proto byte, ihl int, srcPort, dstPort uint16) []byte {
	hlen := ihl * 4
	p := make([]byte, hlen+4)
	p[0] = byte(0x40 | ihl)
	p[9] = proto
	// src IP 192.0.2.1, dst IP 198.51.100.1 (TEST-NET, never routed)
	copy(p[12:16], []byte{192, 0, 2, 1})
	copy(p[16:20], []byte{198, 51, 100, 1})
	binary.BigEndian.PutUint16(p[hlen:hlen+2], srcPort)
	binary.BigEndian.PutUint16(p[hlen+2:hlen+4], dstPort)
	return ethFrame(0x0800, p)
}

// ipv6Frame builds an IPv6 TCP/UDP frame with a fixed 40-byte header.
func ipv6Frame(nextHeader byte, srcPort, dstPort uint16) []byte {
	p := make([]byte, 44)
	p[0] = 0x60
	p[6] = nextHeader
	p[7] = 64 // hop limit
	binary.BigEndian.PutUint16(p[40:42], srcPort)
	binary.BigEndian.PutUint16(p[42:44], dstPort)
	return ethFrame(0x86DD, p)
}

func runFilter(t *testing.T, ports []uint16, frame []byte) int {
	t.Helper()
	prog, err := buildFilter(ports)
	if err != nil {
		t.Fatalf("buildFilter(%d ports): %v", len(ports), err)
	}
	vm, err := bpf.NewVM(prog)
	if err != nil {
		t.Fatalf("bpf.NewVM: %v", err)
	}
	n, err := vm.Run(frame)
	if err != nil {
		t.Fatalf("vm.Run: %v", err)
	}
	return n
}

func TestBPFFilterIPv4Match(t *testing.T) {
	ports := []uint16{443, 8443}
	cases := []struct {
		name  string
		frame []byte
	}{
		{"tcp dst match", ipv4Frame(6, 5, 51234, 443)},
		{"tcp src match", ipv4Frame(6, 5, 8443, 51234)},
		{"udp dst match", ipv4Frame(17, 5, 51234, 443)},
		{"udp src match", ipv4Frame(17, 5, 8443, 51234)},
		{"tcp dst match second port", ipv4Frame(6, 5, 1, 8443)},
	}
	for _, c := range cases {
		if n := runFilter(t, ports, c.frame); n <= 0 {
			t.Errorf("%s: expected accept (>0), got %d", c.name, n)
		}
	}
}

func TestBPFFilterIPv4Reject(t *testing.T) {
	ports := []uint16{443, 8443}
	cases := []struct {
		name  string
		frame []byte
	}{
		{"tcp non-matching", ipv4Frame(6, 5, 51234, 8080)},
		{"udp non-matching", ipv4Frame(17, 5, 1234, 53)},
		{"icmp protocol", ipv4Frame(1, 5, 443, 443)},
		{"arp frame", ethFrame(0x0806, make([]byte, 28))},
		{"random ethertype", ethFrame(0x1234, make([]byte, 40))},
		{"truncated ipv4", ethFrame(0x0800, []byte{0x45, 0x00})},
	}
	for _, c := range cases {
		if n := runFilter(t, ports, c.frame); n != 0 {
			t.Errorf("%s: expected reject (0), got %d", c.name, n)
		}
	}
}

func TestBPFFilterIPv4VariableIHL(t *testing.T) {
	ports := []uint16{443}
	// IHL=6 (24-byte header with 4 bytes of options): ports live at 24/26,
	// not 20/22. A fixed-offset filter would misread the options bytes.
	if n := runFilter(t, ports, ipv4Frame(6, 6, 51234, 443)); n <= 0 {
		t.Errorf("IHL=6 dst match: expected accept, got %d", n)
	}
	if n := runFilter(t, ports, ipv4Frame(17, 7, 443, 51234)); n <= 0 {
		t.Errorf("IHL=7 src match: expected accept, got %d", n)
	}
	if n := runFilter(t, ports, ipv4Frame(6, 6, 51234, 8080)); n != 0 {
		t.Errorf("IHL=6 non-matching: expected reject, got %d", n)
	}
}

func TestBPFFilterIPv6Match(t *testing.T) {
	ports := []uint16{443, 2087}
	cases := []struct {
		name  string
		frame []byte
	}{
		{"tcp dst match", ipv6Frame(6, 51234, 443)},
		{"tcp src match", ipv6Frame(6, 2087, 51234)},
		{"udp dst match", ipv6Frame(17, 51234, 2087)},
		{"udp src match", ipv6Frame(17, 443, 51234)},
	}
	for _, c := range cases {
		if n := runFilter(t, ports, c.frame); n <= 0 {
			t.Errorf("%s: expected accept (>0), got %d", c.name, n)
		}
	}
}

func TestBPFFilterIPv6Reject(t *testing.T) {
	ports := []uint16{443}
	cases := []struct {
		name  string
		frame []byte
	}{
		{"tcp non-matching", ipv6Frame(6, 51234, 8080)},
		{"udp non-matching", ipv6Frame(17, 1, 2)},
		{"icmpv6 next header", ipv6Frame(58, 443, 443)},
		{"extension header (hop-by-hop)", ipv6Frame(0, 443, 443)},
		{"truncated ipv6", ethFrame(0x86DD, make([]byte, 10))},
	}
	for _, c := range cases {
		if n := runFilter(t, ports, c.frame); n != 0 {
			t.Errorf("%s: expected reject (0), got %d", c.name, n)
		}
	}
}

func TestBPFFilterEmptyPorts(t *testing.T) {
	if n := runFilter(t, nil, ipv4Frame(6, 5, 443, 443)); n != 0 {
		t.Errorf("empty port list must reject everything, got %d", n)
	}
	if n := runFilter(t, nil, ipv6Frame(6, 443, 443)); n != 0 {
		t.Errorf("empty port list must reject IPv6, got %d", n)
	}
}

// TestBPFFilterLargePortList forces multi-hop trampolines (60 ports => the
// IPv6 section is ~370 instructions away, beyond a single 8-bit jump).
func TestBPFFilterLargePortList(t *testing.T) {
	ports := make([]uint16, 60)
	for i := range ports {
		ports[i] = uint16(10000 + i*7) // 10000, 10007, ... 10413
	}
	prog, err := buildFilter(ports)
	if err != nil {
		t.Fatalf("buildFilter(60 ports): %v", err)
	}
	if _, err := bpf.Assemble(prog); err != nil {
		t.Fatalf("assemble 60-port program: %v", err)
	}
	vm, err := bpf.NewVM(prog)
	if err != nil {
		t.Fatalf("NewVM: %v", err)
	}
	check := func(name string, frame []byte, wantAccept bool) {
		t.Helper()
		n, err := vm.Run(frame)
		if err != nil {
			t.Fatalf("%s: vm.Run: %v", name, err)
		}
		if wantAccept && n <= 0 {
			t.Errorf("%s: expected accept, got %d", name, n)
		}
		if !wantAccept && n != 0 {
			t.Errorf("%s: expected reject, got %d", name, n)
		}
	}
	// First, middle and last ports must match on both families and both
	// directions; the trampoline chain must not swallow any of them.
	for _, idx := range []int{0, 29, 59} {
		p := ports[idx]
		check("ipv4 tcp dst", ipv4Frame(6, 5, 40000, p), true)
		check("ipv4 udp src", ipv4Frame(17, 5, p, 40000), true)
		check("ipv6 tcp dst", ipv6Frame(6, 40000, p), true)
		check("ipv6 udp src", ipv6Frame(17, p, 40000), true)
	}
	check("ipv4 non-match", ipv4Frame(6, 5, 40000, 9999), false)
	check("ipv6 non-match", ipv6Frame(6, 40000, 9999), false)
	check("arp", ethFrame(0x0806, make([]byte, 28)), false)
}

// TestBPFFilterMaxPortList stress-tests the trampoline chain near the classic
// BPF program-size limit (300 ports => many trampolines).
func TestBPFFilterMaxPortList(t *testing.T) {
	ports := make([]uint16, 300)
	for i := range ports {
		ports[i] = uint16(1024 + i)
	}
	prog, err := buildFilter(ports)
	if err != nil {
		t.Fatalf("buildFilter(300 ports): %v", err)
	}
	vm, err := bpf.NewVM(prog)
	if err != nil {
		t.Fatalf("NewVM: %v", err)
	}
	for _, idx := range []int{0, 100, 200, 299} {
		p := ports[idx]
		if n, err := vm.Run(ipv4Frame(6, 5, 40000, p)); err != nil || n <= 0 {
			t.Errorf("ipv4 port %d: n=%d err=%v", p, n, err)
		}
		if n, err := vm.Run(ipv6Frame(17, p, 40000)); err != nil || n <= 0 {
			t.Errorf("ipv6 port %d: n=%d err=%v", p, n, err)
		}
	}
	if n, _ := vm.Run(ipv6Frame(6, 1, 2)); n != 0 {
		t.Errorf("non-matching port accepted: %d", n)
	}
	if _, err := buildFilter(make([]uint16, 400)); err == nil {
		t.Error("expected error for oversized port list")
	}
}
