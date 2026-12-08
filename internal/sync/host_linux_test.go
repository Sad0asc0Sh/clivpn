//go:build linux

package sync

import (
	"testing"
	"time"
)

func TestLinuxProcParsersAndDeltaSafety(t *testing.T) {
	stat1 := "cpu  1000 0 500 8400 0 0 0 100 0 0\n"
	stat2 := "cpu  1200 0 600 8800 0 0 0 400 0 0\n"
	j1, ok1 := parseProcStatCPU(stat1)
	j2, ok2 := parseProcStatCPU(stat2)
	if !ok1 || !ok2 {
		t.Fatal("failed parsing /proc/stat")
	}
	cpuPct, stealPct, ok := computeCPUDeltas(j1, j2)
	if !ok {
		t.Fatal("computeCPUDeltas returned false")
	}
	// Total delta = 200+100+400+300 = 1000; active = 200+100+300 = 600 (60%); steal = 300 (30%)
	if cpuPct < 59.9 || cpuPct > 60.1 {
		t.Fatalf("expected cpuPct=60, got %.2f", cpuPct)
	}
	if stealPct < 29.9 || stealPct > 30.1 {
		t.Fatalf("expected stealPct=30, got %.2f", stealPct)
	}

	memRaw := "MemTotal:       16000000 kB\nMemAvailable:    4000000 kB\nSwapTotal:       2000000 kB\nSwapFree:        1500000 kB\n"
	memPct, swapPct, okM, okS := parseProcMeminfo(memRaw)
	if !okM || !okS || memPct < 74.9 || memPct > 75.1 || swapPct < 24.9 || swapPct > 25.1 {
		t.Fatalf("unexpected meminfo parse: mem=%.2f(%v) swap=%.2f(%v)", memPct, okM, swapPct, okS)
	}

	used, maxFD, ratio, okF := parseFileNr("1700\t0\t2000\n")
	if !okF || used != 1700 || maxFD != 2000 || ratio < 0.84 || ratio > 0.86 {
		t.Fatalf("unexpected file-nr parse: used=%d max=%d ratio=%.3f ok=%v", used, maxFD, ratio, okF)
	}

	inUse, alloc, tw, udp, okSS := parseSockstat("sockets: used 412\nTCP: inuse 120 orphan 2 tw 35 alloc 150 mem 8\nUDP: inuse 19 mem 1\n")
	if !okSS || inUse != 412 || alloc != 150 || tw != 35 || udp != 19 {
		t.Fatalf("unexpected sockstat parse: %d %d %d %d (%v)", inUse, alloc, tw, udp, okSS)
	}

	netRaw := "Inter-|   Receive\n face |bytes    packets\n    lo: 99999 10 0 0 0 0 0 0 99999 10\n  eth0: 1000000 100 0 0 0 0 0 0 2000000 200\ndocker0: 500 5 0 0 0 0 0 0 500 5\n"
	nc, okN := parseProcNetDev(netRaw, "")
	if !okN || nc.rxBytes != 1000000 || nc.txBytes != 2000000 || len(nc.ifaces) != 1 || nc.ifaces[0] != "eth0" {
		t.Fatalf("unexpected net dev parse: %+v ok=%v", nc, okN)
	}

	// HostSampler first call must leave delta metrics nil (never fabricate 0% CPU or 0 Mbps).
	sampler := NewHostSampler("")
	first := sampler.Sample(time.Now().UTC())
	if first.Source != "linux_procfs" {
		t.Fatalf("expected linux_procfs source, got %q", first.Source)
	}
	if first.CPUPercent != nil || first.NetTotalMbps != nil {
		t.Fatalf("first sample without baseline delta must leave CPU/net nil, got cpu=%v net=%v", first.CPUPercent, first.NetTotalMbps)
	}
	if first.MemoryPercent == nil || first.FDUsageRatio == nil {
		t.Fatalf("expected instant memory & FD metrics on Linux procfs, got mem=%v fd=%v", first.MemoryPercent, first.FDUsageRatio)
	}
}
