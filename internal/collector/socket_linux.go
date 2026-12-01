//go:build linux

package collector

import (
	"fmt"
	"unsafe"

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
	fprog := unix.SockFprog{
		Len:    uint16(len(raw)),
		Filter: (*unix.SockFilter)(unsafe.Pointer(&raw[0])),
	}
	return unix.SetsockoptSockFprog(s.fd, unix.SOL_SOCKET, unix.SO_ATTACH_BPF, &fprog)
}

// buildFilter emits a classic BPF program. Layout (all jumps <= 255):
//
//	 0: ldh [12]                     ; ethertype
//	 1: jeq 0x0800 jt=3 jf=0         ; -> 5 (IPv4 header)
//	 2: jeq 0x86DD jt=0 jf=1         ; -> trampoline (IPv6) / ret 0
//	 3..: unconditional jump chain   ; long jump to IPv6 header
//	 3+t: ret 0
//	 4+t: IPv4 header (ldb [23]; jeq 6/17 -> ports4; ret 0)
//	      ports4: per port { ldh dst; jeq p jt=0 jf=1; ret 65535;
//	                         ldh src; jeq p jt=0 jf=1; ret 65535 } ; ret 0
//	      IPv6 header (ldb [20]; jeq 6/17 -> ports6; ret 0)
//	      ports6: same with IPv6 offsets ; ret 0
func buildFilter(ports []uint16) ([]bpf.Instruction, error) {
	if len(ports) == 0 {
		return []bpf.Instruction{bpf.RetConstant{Val: 0}}, nil
	}
	n := len(ports)
	if 12*n+32 > 4096 {
		return nil, fmt.Errorf("too many inbound ports for classic BPF (%d)", n)
	}

	// Solve trampoline length t (target depends on t).
	t := 1
	for {
		ipv6Header := 9 + t + 6*n
		need := (ipv6Header - 4 + 254) / 255
		if need <= t {
			break
		}
		t = need
	}
	ipv4Header := 4 + t
	ports4 := ipv4Header + 4
	ipv6Header := ports4 + 6*n + 1
	ports6 := ipv6Header + 4

	var ins []bpf.Instruction
	ins = append(ins,
		bpf.LoadAbsolute{Off: 12, Size: 2},
		bpf.JumpIf{Cond: bpf.JumpEqual, Val: 0x0800, SkipTrue: uint8(ipv4Header - 2), SkipFalse: 0},
		bpf.JumpIf{Cond: bpf.JumpEqual, Val: 0x86DD, SkipTrue: 1, SkipFalse: 0},
		bpf.RetConstant{Val: 0},
	)
	// Trampoline chain at index 4.
	for j := 0; j < t; j++ {
		remaining := ipv6Header - (4 + j + 1)
		skip := remaining
		if skip > 255 {
			skip = 255
		}
		ins = append(ins, bpf.Jump{Skip: uint32(skip)})
	}
	ins = append(ins, bpf.RetConstant{Val: 0})

	header := func(nextHeaderOff uint32, portsStart int) {
		base := len(ins)
		ins = append(ins,
			bpf.LoadAbsolute{Off: nextHeaderOff, Size: 1},
			bpf.JumpIf{Cond: bpf.JumpEqual, Val: 6, SkipTrue: uint8(portsStart - (base + 2)), SkipFalse: 0},
			bpf.JumpIf{Cond: bpf.JumpEqual, Val: 17, SkipTrue: uint8(portsStart - (base + 3)), SkipFalse: 0},
			bpf.RetConstant{Val: 0},
		)
	}
	portBlock := func(srcOff, dstOff uint32) {
		for _, p := range ports {
			ins = append(ins,
				bpf.LoadAbsolute{Off: dstOff, Size: 2},
				bpf.JumpIf{Cond: bpf.JumpEqual, Val: uint32(p), SkipTrue: 0, SkipFalse: 1},
				bpf.RetConstant{Val: 65535},
				bpf.LoadAbsolute{Off: srcOff, Size: 2},
				bpf.JumpIf{Cond: bpf.JumpEqual, Val: uint32(p), SkipTrue: 0, SkipFalse: 1},
				bpf.RetConstant{Val: 65535},
			)
		}
		ins = append(ins, bpf.RetConstant{Val: 0})
	}

	header(23, ports4)
	portBlock(34, 36)
	header(20, ports6)
	portBlock(54, 56)

	if len(ins) != ports6+6*n+1 {
		return nil, fmt.Errorf("internal bpf layout error")
	}
	return ins, nil
}