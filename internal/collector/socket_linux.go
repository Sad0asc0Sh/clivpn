//go:build linux

package collector

import (
	"fmt"

	"golang.org/x/net/bpf"
	"golang.org/x/sys/unix"
)

// packetSocket is the pure-Go AF_PACKET raw socket with a classic BPF filter.
// No CGO, no libpcap.
type packetSocket interface {
	Read(buf []byte) (int, error)
	SetPorts(ports []uint16) error
	Close() error
}

type afPacket struct {
	fd int
}

func htons(v uint16) uint16 { return v<<8 | v>>8 }

func openSocket(ports []uint16) (packetSocket, error) {
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW|unix.SOCK_CLOEXEC, int(htons(unix.ETH_P_ALL)))
	if err != nil {
		return nil, fmt.Errorf("AF_PACKET socket (need CAP_NET_RAW): %w", err)
	}
	sa := &unix.SockaddrLinklayer{Protocol: htons(unix.ETH_P_ALL)}
	if err := unix.Bind(fd, sa); err != nil {
		unix.Close(fd)
		return nil, fmt.Errorf("AF_PACKET bind: %w", err)
	}
	_ = unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_RCVBUF, 4<<20)
	s := &afPacket{fd: fd}
	if err := s.SetPorts(ports); err != nil {
		unix.Close(fd)
		return nil, err
	}
	return s, nil
}

func (s *afPacket) Read(buf []byte) (int, error) {
	n, _, err := unix.Recvfrom(s.fd, buf, 0)
	return n, err
}

func (s *afPacket) Close() error { return unix.Close(s.fd) }

// SetPorts (re)attaches a classic BPF filter accepting only IPv4/IPv6 TCP/UDP
// whose source OR destination port is in the assigned inbound set.
// IPv6 assumes no extension headers (Phase 1 limitation).
func (s *afPacket) SetPorts(ports []uint16) error {
	prog, err := buildFilter(ports)
	if err != nil {
		return err
	}
	raw, err := bpf.Assemble(prog)
	if err != nil {
		return fmt.Errorf("bpf assemble: %w", err)
	}
	filters := toSockFilters(raw)
	fprog := unix.SockFprog{
		Len:    uint16(len(filters)),
		Filter: &filters[0],
	}
	// SO_ATTACH_FILTER attaches a classic BPF program (SockFprog).
	// SO_ATTACH_BPF expects an eBPF fd and returns EINVAL for SockFprog.
	if err := unix.SetsockoptSockFprog(s.fd, unix.SOL_SOCKET, unix.SO_ATTACH_FILTER, &fprog); err != nil {
		return fmt.Errorf("attach classic BPF filter: %w", err)
	}
	return nil
}

// toSockFilters converts assembled classic BPF instructions into the kernel's
// sock_filter layout explicitly (no unsafe pointer casting).
func toSockFilters(raw []bpf.RawInstruction) []unix.SockFilter {
	filters := make([]unix.SockFilter, len(raw))
	for i, r := range raw {
		filters[i] = unix.SockFilter{Code: r.Op, Jt: r.Jt, Jf: r.Jf, K: r.K}
	}
	return filters
}

// buildFilter lives in bpf_filter.go (platform-independent, unit-tested on
// every OS with bpf.NewVM).
