//go:build linux

package collector

import (
	"testing"

	"golang.org/x/net/bpf"
)

func TestToSockFiltersPreservesFields(t *testing.T) {
	raw := []bpf.RawInstruction{
		{Op: 0x28, Jt: 0, Jf: 0, K: 0x0000000c},
		{Op: 0x15, Jt: 3, Jf: 255, K: 0x00000800},
		{Op: 0x06, Jt: 0, Jf: 0, K: 0xffffffff},
		{Op: 0x05, Jt: 128, Jf: 64, K: 0x0000002a},
	}
	got := toSockFilters(raw)
	if len(got) != len(raw) {
		t.Fatalf("len mismatch: got %d want %d", len(got), len(raw))
	}
	for i, r := range raw {
		f := got[i]
		if f.Code != r.Op || f.Jt != r.Jt || f.Jf != r.Jf || f.K != r.K {
			t.Errorf("instruction %d: got {Code:%d Jt:%d Jf:%d K:%d} want {Op:%d Jt:%d Jf:%d K:%d}",
				i, f.Code, f.Jt, f.Jf, f.K, r.Op, r.Jt, r.Jf, r.K)
		}
	}
}

func TestToSockFiltersAssembledProgram(t *testing.T) {
	prog, err := buildFilter([]uint16{443, 8443, 2087})
	if err != nil {
		t.Fatalf("buildFilter: %v", err)
	}
	raw, err := bpf.Assemble(prog)
	if err != nil {
		t.Fatalf("assemble: %v", err)
	}
	got := toSockFilters(raw)
	if len(got) != len(raw) {
		t.Fatalf("len mismatch: got %d want %d", len(got), len(raw))
	}
	for i, r := range raw {
		if got[i].Code != r.Op || got[i].Jt != r.Jt || got[i].Jf != r.Jf || got[i].K != r.K {
			t.Fatalf("instruction %d differs after conversion", i)
		}
	}
}
