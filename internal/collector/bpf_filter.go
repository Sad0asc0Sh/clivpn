package collector

import (
	"encoding/binary"
	"fmt"

	"golang.org/x/net/bpf"
)

// SelfTest builds the filter for the given ports and executes it against a
// synthetic matching IPv4 TCP frame using bpf.NewVM. It is used by
// `xui-insight doctor` to validate the BPF program on any OS.
func SelfTest(ports []uint16) error {
	prog, err := buildFilter(ports)
	if err != nil {
		return err
	}
	vm, err := bpf.NewVM(prog)
	if err != nil {
		return fmt.Errorf("bpf VM: %w", err)
	}
	if len(ports) == 0 {
		return nil
	}
	// Ethernet + IPv4 (20-byte header) + TCP, dst port = ports[0].
	frame := make([]byte, 14+20+4)
	binary.BigEndian.PutUint16(frame[12:14], 0x0800)
	frame[14] = 0x45
	frame[23] = 6
	binary.BigEndian.PutUint16(frame[36:38], ports[0])
	n, err := vm.Run(frame)
	if err != nil {
		return fmt.Errorf("bpf VM run: %w", err)
	}
	if n <= 0 {
		return fmt.Errorf("bpf self-test: matching port %d was rejected", ports[0])
	}
	return nil
}

// buildFilter emits a classic BPF program accepting only IPv4/IPv6 TCP/UDP
// frames whose source OR destination port is in the assigned inbound set.
//
// Platform-independent (no build tag) so the layout is unit-tested on every
// OS via bpf.NewVM.
//
// Classic BPF jumps are 8-bit (max skip 255). For large port lists the IPv6
// section sits more than 255 instructions past the dispatch, so a chain of
// unconditional "trampoline" jumps bridges the gap. Each trampoline must land
// exactly on the next one, and inserting an instruction must not corrupt any
// fall-through or relative jump in the port blocks.
//
// To make insertion safe, each IPv4 port unit is emitted in a 7-instruction
// form containing one provably DEAD slot (index b+2 below): the preceding
// jeq always jumps (jt/jf both non-zero), so nothing falls through into the
// dead slot and it is never executed by the IPv4 path. Trampolines are
// inserted only into these dead slots. Because insertion shifts indices, all
// jumps are emitted symbolically (label-based) and resolved against the FINAL
// instruction indices, so cross-slot jumps stay correct.
//
// IPv4 port unit (base b):
//
//	b+0: ldh [x+16]            ; dst port (X = IHL*4, variable header)
//	b+1: jeq p jt=1 jf=2       ; match -> b+3 (accept); else -> b+4
//	b+2: DEAD SLOT             ; trampoline insertion point (never executed)
//	b+3: ret 65535             ; accept (dst matched)
//	b+4: ldh [x+14]            ; src port
//	b+5: jeq p jt=0 jf=1       ; match -> b+6 (accept); else -> b+7 (next unit)
//	b+6: ret 65535             ; accept (src matched)
//
// IPv6 uses fixed offsets (40-byte header, no extension headers) and the same
// unit shape with absolute loads; its section needs no trampolines.
//
// Dispatch:
//
//	0: ldh [12]                ; ethertype
//	1: jeq 0x0800 -> ipv4hdr
//	2: jeq 0x86DD -> tramp0
//	3: ret 0                   ; reject ARP / non-IP
//	4: tramp0 (jump chain toward IPv6 header)
//	ipv4hdr: ldxb 4*([14]&0xf); ldb [23]; jeq 6/17 -> ports4; ret 0
//	ports4: units... ; ret 0
//	ipv6hdr: ldb [20]; jeq 6/17 -> ports6; ret 0
//	ports6: units... ; ret 0
func buildFilter(ports []uint16) ([]bpf.Instruction, error) {
	if len(ports) == 0 {
		return []bpf.Instruction{bpf.RetConstant{Val: 0}}, nil
	}
	n := len(ports)
	// 7 instr per IPv4 unit + 6 per IPv6 unit + headers/dispatch/trampolines.
	if 13*n+64 > 4096 {
		return nil, fmt.Errorf("too many inbound ports for classic BPF (%d)", n)
	}

	a := newBPFAssembler()

	// Dispatch.
	a.emit(bpf.LoadAbsolute{Off: 12, Size: 2})
	a.jumpIf(bpf.JumpEqual, 0x0800, "ipv4hdr", "")
	a.jumpIf(bpf.JumpEqual, 0x86DD, "tramp0", "")
	a.emit(bpf.RetConstant{Val: 0})

	// Trampoline 0 lives at index 4; the rest are inserted into dead slots.
	a.label("tramp0")
	a.trampoline()

	// IPv4 header.
	a.label("ipv4hdr")
	a.emit(bpf.LoadMemShift{Off: 14})
	a.emit(bpf.LoadAbsolute{Off: 23, Size: 1})
	a.jumpIf(bpf.JumpEqual, 6, "ports4", "")
	a.jumpIf(bpf.JumpEqual, 17, "ports4", "")
	a.emit(bpf.RetConstant{Val: 0})

	// IPv4 port block (indirect loads honor variable IHL).
	a.label("ports4")
	for i, p := range ports {
		a.emit(bpf.LoadIndirect{Off: 16, Size: 2})
		a.jumpIf(bpf.JumpEqual, uint32(p), fmt.Sprintf("acc4d%d", i), fmt.Sprintf("src4_%d", i))
		a.deadSlot() // trampoline insertion point
		a.label(fmt.Sprintf("acc4d%d", i))
		a.emit(bpf.RetConstant{Val: 65535})
		a.label(fmt.Sprintf("src4_%d", i))
		a.emit(bpf.LoadIndirect{Off: 14, Size: 2})
		a.jumpIf(bpf.JumpEqual, uint32(p), fmt.Sprintf("acc4s%d", i), fmt.Sprintf("next4_%d", i))
		a.label(fmt.Sprintf("acc4s%d", i))
		a.emit(bpf.RetConstant{Val: 65535})
		a.label(fmt.Sprintf("next4_%d", i))
	}
	a.emit(bpf.RetConstant{Val: 0})

	// IPv6 header + port block (fixed offsets, no trampolines needed).
	a.label("ipv6hdr")
	a.emit(bpf.LoadAbsolute{Off: 20, Size: 1})
	a.jumpIf(bpf.JumpEqual, 6, "ports6", "")
	a.jumpIf(bpf.JumpEqual, 17, "ports6", "")
	a.emit(bpf.RetConstant{Val: 0})
	a.label("ports6")
	for i, p := range ports {
		a.emit(bpf.LoadAbsolute{Off: 56, Size: 2})
		a.jumpIf(bpf.JumpEqual, uint32(p), fmt.Sprintf("acc6d%d", i), fmt.Sprintf("src6_%d", i))
		a.emit(bpf.RetConstant{Val: 0}) // placeholder, never reached (jeq always jumps)
		a.label(fmt.Sprintf("acc6d%d", i))
		a.emit(bpf.RetConstant{Val: 65535})
		a.label(fmt.Sprintf("src6_%d", i))
		a.emit(bpf.LoadAbsolute{Off: 54, Size: 2})
		a.jumpIf(bpf.JumpEqual, uint32(p), fmt.Sprintf("acc6s%d", i), fmt.Sprintf("next6_%d", i))
		a.label(fmt.Sprintf("acc6s%d", i))
		a.emit(bpf.RetConstant{Val: 65535})
		a.label(fmt.Sprintf("next6_%d", i))
	}
	a.emit(bpf.RetConstant{Val: 0})

	return a.assemble()
}

// bpfAssembler builds a program with symbolic jumps and dead-slot trampoline
// insertion, resolving all offsets against final indices.
type bpfAssembler struct {
	ins      []bpf.Instruction
	labels   map[string]int
	jumps    []jumpRef // symbolic jumps to resolve
	dead     []int     // indices of dead slots (candidate trampoline points)
	tramps   []int     // indices of trampoline instructions (in order)
}

type jumpRef struct {
	idx    int    // instruction index of the JumpIf
	cond   bpf.JumpTest
	val    uint32
	tLabel string // true target ("" = fall through)
	fLabel string // false target ("" = fall through)
}

func newBPFAssembler() *bpfAssembler {
	return &bpfAssembler{labels: map[string]int{}}
}

func (a *bpfAssembler) label(name string) { a.labels[name] = len(a.ins) }

func (a *bpfAssembler) emit(i bpf.Instruction) { a.ins = append(a.ins, i) }

func (a *bpfAssembler) jumpIf(cond bpf.JumpTest, val uint32, tLabel, fLabel string) {
	a.jumps = append(a.jumps, jumpRef{idx: len(a.ins), cond: cond, val: val, tLabel: tLabel, fLabel: fLabel})
	a.ins = append(a.ins, bpf.JumpIf{Cond: cond, Val: val}) // offsets resolved later
}

func (a *bpfAssembler) deadSlot() {
	a.dead = append(a.dead, len(a.ins))
	a.ins = append(a.ins, bpf.RetConstant{Val: 0}) // dead placeholder
}

func (a *bpfAssembler) trampoline() {
	a.tramps = append(a.tramps, len(a.ins))
	a.ins = append(a.ins, bpf.Jump{Skip: 0}) // resolved later
}

// assemble inserts trampolines into dead slots to bridge the gap to ipv6hdr,
// then resolves every jump against final indices and validates with bpf.Assemble.
func (a *bpfAssembler) assemble() ([]bpf.Instruction, error) {
	ipv6 := a.labels["ipv6hdr"]

	// Insert trampolines at dead slots spaced <= 256 apart (final indices).
	// Dead slots are 7 instructions apart, so the first slot that comes within
	// 6 of the previous trampoline's 256-instruction reach is always <= 255 away.
	inserted := []int{} // final indices of inserted trampolines
	insCount := 0
	prev := a.tramps[0] // index 4
	for _, d := range a.dead {
		finalPos := d + insCount
		if finalPos-prev >= 250 {
			inserted = append(inserted, finalPos)
			insCount++
			prev = finalPos
		}
	}
	// Ensure the last trampoline reaches ipv6hdr (final index ipv6+insCount).
	finalIPv6 := ipv6 + insCount
	if finalIPv6-prev-1 > 255 {
		return nil, fmt.Errorf("internal bpf: trampoline chain cannot reach IPv6 (gap %d)", finalIPv6-prev-1)
	}

	// Build the final instruction slice with inserted trampolines.
	allTramps := append([]int{a.tramps[0]}, inserted...)
	final := make([]bpf.Instruction, 0, len(a.ins)+len(inserted))
	insSet := map[int]bool{}
	for _, p := range inserted {
		insSet[p] = true
	}
	origIdx := 0
	for i := 0; i < len(a.ins)+len(inserted); i++ {
		if insSet[i] {
			final = append(final, bpf.Jump{Skip: 0})
			continue
		}
		final = append(final, a.ins[origIdx])
		origIdx++
	}

	// Map original indices -> final indices (shift by insertions before them).
	origToFinal := make([]int, len(a.ins))
	{
		fi := 0
		for oi := 0; oi < len(a.ins); oi++ {
			for insSet[fi] {
				fi++
			}
			origToFinal[oi] = fi
			fi++
		}
	}

	// Resolve symbolic JumpIf offsets.
	for _, j := range a.jumps {
		src := origToFinal[j.idx]
		var jt, jf uint8
		if j.tLabel != "" {
			t := origToFinal[a.labels[j.tLabel]]
			d := t - src - 1
			if d < 0 || d > 255 {
				return nil, fmt.Errorf("internal bpf: jump true offset %d out of range", d)
			}
			jt = uint8(d)
		}
		if j.fLabel != "" {
			f := origToFinal[a.labels[j.fLabel]]
			d := f - src - 1
			if d < 0 || d > 255 {
				return nil, fmt.Errorf("internal bpf: jump false offset %d out of range", d)
			}
			jf = uint8(d)
		}
		final[src] = bpf.JumpIf{Cond: j.cond, Val: j.val, SkipTrue: jt, SkipFalse: jf}
	}

	// Resolve trampoline chain: each hops to the next; last hops to ipv6hdr.
	trampFinal := make([]int, len(allTramps))
	trampFinal[0] = a.tramps[0] // index 4, no insertions before it
	for i, p := range inserted {
		trampFinal[i+1] = p
	}
	for i, pos := range trampFinal {
		target := finalIPv6
		if i+1 < len(trampFinal) {
			target = trampFinal[i+1]
		}
		skip := target - pos - 1
		if skip < 0 || skip > 255 {
			return nil, fmt.Errorf("internal bpf: trampoline hop %d skip %d out of range", i, skip)
		}
		final[pos] = bpf.Jump{Skip: uint32(skip)}
	}

	if _, err := bpf.Assemble(final); err != nil {
		return nil, fmt.Errorf("bpf assemble: %w", err)
	}
	return final, nil
}