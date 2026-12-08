//go:build linux

package sync

import (
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"
)

func (s *HostSampler) sampleOS(now time.Time) HostMetricsSnapshot {
	snap := HostMetricsSnapshot{
		CollectedAt: now,
		Source:      "linux_procfs",
		OS:          runtime.GOOS + "/" + runtime.GOARCH,
		CPUCores:    runtime.NumCPU(),
	}

	var curCPU procCPUJiffies
	var hasCPU bool
	if raw, err := os.ReadFile("/proc/stat"); err == nil {
		curCPU, hasCPU = parseProcStatCPU(string(raw))
	}

	var curNet procNetCounters
	var hasNet bool
	if raw, err := os.ReadFile("/proc/net/dev"); err == nil {
		curNet, hasNet = parseProcNetDev(string(raw), s.iface)
	}

	if raw, err := os.ReadFile("/proc/loadavg"); err == nil {
		if la, ok := parseLoadAvg1m(string(raw)); ok {
			snap.LoadAvg1m = &la
		}
	}

	if raw, err := os.ReadFile("/proc/meminfo"); err == nil {
		memPct, swapPct, okMem, okSwap := parseProcMeminfo(string(raw))
		if okMem {
			snap.MemoryPercent = &memPct
		}
		if okSwap {
			snap.SwapPercent = &swapPct
		}
	}

	if raw, err := os.ReadFile("/proc/sys/fs/file-nr"); err == nil {
		if used, maxFDs, ratio, ok := parseFileNr(string(raw)); ok {
			snap.SystemFDUsed = &used
			snap.SystemFDMax = &maxFDs
			snap.FDUsageRatio = &ratio
		}
	}

	if ents, err := os.ReadDir("/proc/self/fd"); err == nil {
		cnt := len(ents)
		snap.ProcessFDCount = &cnt
	}
	if raw, err := os.ReadFile("/proc/self/limits"); err == nil {
		if lim, ok := parseMaxOpenFilesLimit(string(raw)); ok {
			snap.ProcessFDLimit = &lim
		}
	}

	if raw, err := os.ReadFile("/proc/net/sockstat"); err == nil {
		inUse, tcpAlloc, tcpTW, udpInUse, ok := parseSockstat(string(raw))
		if ok {
			snap.SocketsInUse = &inUse
			snap.TCPAlloc = &tcpAlloc
			snap.TCPTimeWait = &tcpTW
			snap.UDPInUse = &udpInUse
		}
	}

	if hasNet && len(curNet.ifaces) > 0 {
		if speedMbps, ok := readInterfaceSpeedMbps(curNet.ifaces); ok {
			snap.NetLinkSpeedMbps = &speedMbps
		}
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.hasPrev && !s.prevAt.IsZero() && now.After(s.prevAt) {
		dtSec := now.Sub(s.prevAt).Seconds()
		if hasCPU {
			if cpuPct, stealPct, ok := computeCPUDeltas(s.prevCPU, curCPU); ok {
				snap.CPUPercent = &cpuPct
				snap.CPUStealPercent = &stealPct
			}
		}
		if hasNet && dtSec > 0 && curNet.rxBytes >= s.prevNet.rxBytes && curNet.txBytes >= s.prevNet.txBytes {
			rxMbps := float64(curNet.rxBytes-s.prevNet.rxBytes) * 8.0 / dtSec / 1e6
			txMbps := float64(curNet.txBytes-s.prevNet.txBytes) * 8.0 / dtSec / 1e6
			totMbps := rxMbps + txMbps
			snap.NetRxMbps = &rxMbps
			snap.NetTxMbps = &txMbps
			snap.NetTotalMbps = &totMbps
			if snap.NetLinkSpeedMbps != nil && *snap.NetLinkSpeedMbps > 0 {
				util := totMbps / *snap.NetLinkSpeedMbps * 100.0
				if util < 0 {
					util = 0
				}
				if util > 100 {
					util = 100
				}
				snap.NetUtilPercent = &util
			}
		}
	}
	if hasCPU || hasNet {
		s.hasPrev = true
		s.prevAt = now
		if hasCPU {
			s.prevCPU = curCPU
		}
		if hasNet {
			s.prevNet = curNet
		}
	}
	return snap
}

func parseProcStatCPU(raw string) (procCPUJiffies, bool) {
	for _, line := range strings.Split(raw, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 5 || fields[0] != "cpu" {
			continue
		}
		parseU64 := func(idx int) uint64 {
			if idx >= len(fields) {
				return 0
			}
			v, err := strconv.ParseUint(fields[idx], 10, 64)
			if err != nil {
				return 0
			}
			return v
		}
		return procCPUJiffies{
			user:    parseU64(1),
			nice:    parseU64(2),
			system:  parseU64(3),
			idle:    parseU64(4),
			iowait:  parseU64(5),
			irq:     parseU64(6),
			softirq: parseU64(7),
			steal:   parseU64(8),
		}, true
	}
	return procCPUJiffies{}, false
}

func computeCPUDeltas(prev, cur procCPUJiffies) (cpuPct, stealPct float64, ok bool) {
	totPrev, totCur := prev.total(), cur.total()
	if totCur <= totPrev {
		return 0, 0, false
	}
	totDelta := float64(totCur - totPrev)
	actDelta := float64(0)
	if cur.active() >= prev.active() {
		actDelta = float64(cur.active() - prev.active())
	}
	stealDelta := float64(0)
	if cur.steal >= prev.steal {
		stealDelta = float64(cur.steal - prev.steal)
	}
	cpuPct = clampPct(actDelta / totDelta * 100.0)
	stealPct = clampPct(stealDelta / totDelta * 100.0)
	return cpuPct, stealPct, true
}

func parseLoadAvg1m(raw string) (float64, bool) {
	fields := strings.Fields(raw)
	if len(fields) == 0 {
		return 0, false
	}
	v, err := strconv.ParseFloat(fields[0], 64)
	if err != nil || v < 0 {
		return 0, false
	}
	return v, true
}

func parseProcMeminfo(raw string) (memPct, swapPct float64, okMem, okSwap bool) {
	vals := make(map[string]uint64)
	for _, line := range strings.Split(raw, "\n") {
		colon := strings.IndexByte(line, ':')
		if colon <= 0 {
			continue
		}
		key := strings.TrimSpace(line[:colon])
		fields := strings.Fields(line[colon+1:])
		if len(fields) == 0 {
			continue
		}
		if v, err := strconv.ParseUint(fields[0], 10, 64); err == nil {
			vals[key] = v
		}
	}
	if total, ok := vals["MemTotal"]; ok && total > 0 {
		avail, okAvail := vals["MemAvailable"]
		if !okAvail {
			avail = vals["MemFree"] + vals["Buffers"] + vals["Cached"]
			okAvail = vals["MemFree"] > 0 || vals["Buffers"] > 0 || vals["Cached"] > 0
		}
		if okAvail {
			if avail > total {
				avail = total
			}
			memPct = clampPct(float64(total-avail) / float64(total) * 100.0)
			okMem = true
		}
	}
	if swTotal, ok := vals["SwapTotal"]; ok && swTotal > 0 {
		if swFree, okF := vals["SwapFree"]; okF {
			if swFree > swTotal {
				swFree = swTotal
			}
			swapPct = clampPct(float64(swTotal-swFree) / float64(swTotal) * 100.0)
			okSwap = true
		}
	}
	return memPct, swapPct, okMem, okSwap
}

func parseFileNr(raw string) (used, maxFDs int64, ratio float64, ok bool) {
	fields := strings.Fields(raw)
	if len(fields) < 3 {
		return 0, 0, 0, false
	}
	alloc, err1 := strconv.ParseInt(fields[0], 10, 64)
	maxV, err2 := strconv.ParseInt(fields[2], 10, 64)
	if err1 != nil || err2 != nil || maxV <= 0 || alloc < 0 {
		return 0, 0, 0, false
	}
	r := float64(alloc) / float64(maxV)
	if r < 0 {
		r = 0
	}
	if r > 1 {
		r = 1
	}
	return alloc, maxV, r, true
}

func parseMaxOpenFilesLimit(raw string) (int64, bool) {
	for _, line := range strings.Split(raw, "\n") {
		if !strings.HasPrefix(line, "Max open files") {
			continue
		}
		rest := strings.TrimSpace(strings.TrimPrefix(line, "Max open files"))
		fields := strings.Fields(rest)
		if len(fields) == 0 {
			return 0, false
		}
		v, err := strconv.ParseInt(fields[0], 10, 64)
		if err != nil || v <= 0 {
			return 0, false
		}
		return v, true
	}
	return 0, false
}

func parseSockstat(raw string) (inUse, tcpAlloc, tcpTW, udpInUse int, ok bool) {
	for _, line := range strings.Split(raw, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 3 {
			continue
		}
		switch fields[0] {
		case "sockets:":
			for i := 1; i+1 < len(fields); i += 2 {
				if fields[i] == "used" {
					if v, err := strconv.Atoi(fields[i+1]); err == nil {
						inUse = v
						ok = true
					}
				}
			}
		case "TCP:":
			for i := 1; i+1 < len(fields); i += 2 {
				v, err := strconv.Atoi(fields[i+1])
				if err != nil {
					continue
				}
				switch fields[i] {
				case "alloc":
					tcpAlloc = v
					ok = true
				case "tw":
					tcpTW = v
					ok = true
				}
			}
		case "UDP:":
			for i := 1; i+1 < len(fields); i += 2 {
				if fields[i] == "inuse" {
					if v, err := strconv.Atoi(fields[i+1]); err == nil {
						udpInUse = v
						ok = true
					}
				}
			}
		}
	}
	return inUse, tcpAlloc, tcpTW, udpInUse, ok
}

func parseProcNetDev(raw, ifaceFilter string) (procNetCounters, bool) {
	var out procNetCounters
	filter := strings.TrimSpace(ifaceFilter)
	found := false
	for _, line := range strings.Split(raw, "\n") {
		colon := strings.IndexByte(line, ':')
		if colon <= 0 {
			continue
		}
		iface := strings.TrimSpace(line[:colon])
		if iface == "" {
			continue
		}
		if filter != "" {
			if iface != filter {
				continue
			}
		} else if shouldSkipNetDev(iface) {
			continue
		}
		fields := strings.Fields(line[colon+1:])
		if len(fields) < 9 {
			continue
		}
		rx, err1 := strconv.ParseUint(fields[0], 10, 64)
		tx, err2 := strconv.ParseUint(fields[8], 10, 64)
		if err1 != nil || err2 != nil {
			continue
		}
		out.rxBytes += rx
		out.txBytes += tx
		out.ifaces = append(out.ifaces, iface)
		found = true
	}
	return out, found
}

func shouldSkipNetDev(iface string) bool {
	if strings.EqualFold(iface, "lo") {
		return true
	}
	for _, p := range []string{"docker", "br-", "veth", "virbr", "cni", "flannel", "cali", "tun", "tap", "wg"} {
		if strings.HasPrefix(strings.ToLower(iface), p) {
			return true
		}
	}
	return false
}

func readInterfaceSpeedMbps(ifaces []string) (float64, bool) {
	var total float64
	for _, ifc := range ifaces {
		p := filepath.Join("/sys/class/net", ifc, "speed")
		b, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		v, err := strconv.ParseFloat(strings.TrimSpace(string(b)), 64)
		if err != nil || v <= 0 || v > 1000000 {
			return 0, false // unknown speed on at least one active NIC -> do not extrapolate link capacity
		}
		total += v
	}
	if total <= 0 {
		return 0, false
	}
	return total, true
}

func clampPct(v float64) float64 {
	if v < 0 {
		return 0
	}
	if v > 100 {
		return 100
	}
	return v
}
