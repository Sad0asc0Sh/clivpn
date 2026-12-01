package tui

import (
	"time"

	"xui-insight/internal/storage"
)

// Demo fixtures shared by unit tests and the --demo CLI flag.

func DemoInbounds() []storage.Inbound {
	return []storage.Inbound{
		{ID: 1, NodeID: "master", Port: 443, Protocol: "vless", Transport: "tcp", Security: "reality", Tag: "direct-reality", Direct: true},
		{ID: 2, NodeID: "master", Port: 8443, Protocol: "vless", Transport: "ws", Security: "tls", Tag: "direct-ws", Direct: true},
		{ID: 3, NodeID: "node-2", Port: 443, Protocol: "trojan", Transport: "tcp", Security: "tls", Tag: "relay-hop", Direct: false},
	}
}

func DemoCells() []storage.Cell {
	return []storage.Cell{
		{ISP: "MCI", Province: "Tehran", NodeID: "master", InboundID: 1, Protocol: "vless", Transport: "tcp", Attempts: 100, OK: 92, EarlyDrops: 2, P50: 35, P95: 90},
		{ISP: "MCI", Province: "Tehran", NodeID: "master", InboundID: 2, Protocol: "vless", Transport: "ws", Attempts: 100, OK: 71, EarlyDrops: 6, P50: 80, P95: 200},
		{ISP: "Irancell", Province: "Tehran", NodeID: "master", InboundID: 1, Protocol: "vless", Transport: "tcp", Attempts: 100, OK: 55, EarlyDrops: 18, P50: 120, P95: 400},
		{ISP: "Irancell", Province: "Tehran", NodeID: "master", InboundID: 2, Protocol: "vless", Transport: "ws", Attempts: 100, OK: 88, EarlyDrops: 3, P50: 60, P95: 150},
		{ISP: "MCI", Province: "Tehran", NodeID: "node-2", InboundID: 3, Protocol: "trojan", Transport: "tcp", Attempts: 50, OK: 47, EarlyDrops: 1, P50: 45, P95: 110},
	}
}

func DemoProbes() []storage.ProbeSummary {
	return []storage.ProbeSummary{
		{NodeID: "master", InboundID: 1, Replays: 3, Bursts: 0, Score: 60, LastEvent: time.Now()},
		{NodeID: "master", InboundID: 2, Replays: 1, Bursts: 0, Score: 20, LastEvent: time.Now()},
	}
}

func DemoNodes() []storage.Node {
	now := time.Now()
	return []storage.Node{
		{ID: "master", Name: "master", Addr: "local", LastHeartbeat: now, Online: true, PortsObserved: 2, PPS: 14.2, CollectorStatus: "running"},
		{ID: "node-2", Name: "node-2", Addr: "203.0.113.10:443", LastHeartbeat: now.Add(-30 * time.Second), Online: true, PortsObserved: 1, PPS: 6.8, CollectorStatus: "running"},
	}
}