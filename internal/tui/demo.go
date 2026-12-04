package tui

import (
	"time"

	"clivpn/internal/storage"
)

// Demo fixtures shared by unit tests and the --demo CLI flag.

func DemoInbounds() []storage.Inbound {
	return []storage.Inbound{
		{ID: 1, NodeID: "master", Port: 443, Protocol: "vless", Transport: "tcp", Security: "reality", Tag: "direct-reality", Direct: true},
		{ID: 2, NodeID: "master", Port: 8443, Protocol: "vless", Transport: "ws", Security: "tls", Tag: "direct-ws", Direct: true},
		{ID: 44, NodeID: "master", Port: 2053, Protocol: "vless", Transport: "xhttp", Security: "reality", Tag: "direct-xhttp", Direct: true},
		{ID: 3, NodeID: "node-2", Port: 443, Protocol: "trojan", Transport: "tcp", Security: "tls", Tag: "relay-hop", Direct: false},
	}
}

func DemoCells() []storage.Cell {
	return []storage.Cell{
		{ASN: 197207, ISP: "MCI (همراه اول)", Province: "Tehran", NodeID: "master", InboundID: 44, Protocol: "vless", Transport: "xhttp", Security: "reality", Attempts: 100, OK: 100, EarlyDrops: 0, P50: 42, P95: 70, DataPkts: 250, RetransPkts: 1, ActiveFlows: 10, ThrottledFlows: 0, GoodputKBps: 480},
		{ASN: 197207, ISP: "MCI (همراه اول)", Province: "Tehran", NodeID: "master", InboundID: 2, Protocol: "vless", Transport: "ws", Security: "tls", Attempts: 100, OK: 92, EarlyDrops: 2, P50: 75, P95: 130, DataPkts: 140, RetransPkts: 3, ActiveFlows: 6, ThrottledFlows: 0, GoodputKBps: 260},
		{ASN: 44244, ISP: "Irancell (ایرانسل)", Province: "Tehran", NodeID: "master", InboundID: 1, Protocol: "vless", Transport: "tcp", Security: "reality", Attempts: 100, OK: 100, EarlyDrops: 0, P50: 48, P95: 190, DataPkts: 200, RetransPkts: 22, ActiveFlows: 10, ThrottledFlows: 5, GoodputKBps: 24},
		{ASN: 44244, ISP: "Irancell (ایرانسل)", Province: "Tehran", NodeID: "master", InboundID: 2, Protocol: "vless", Transport: "ws", Security: "tls", Attempts: 100, OK: 96, EarlyDrops: 1, P50: 62, P95: 110, DataPkts: 180, RetransPkts: 2, ActiveFlows: 8, ThrottledFlows: 0, GoodputKBps: 310},
		{ASN: 58224, ISP: "TCI (مخابرات)", Province: "", NodeID: "master", InboundID: 44, Protocol: "vless", Transport: "xhttp", Security: "reality", Attempts: 80, OK: 79, EarlyDrops: 0, P50: 50, P95: 85, DataPkts: 120, RetransPkts: 1, ActiveFlows: 5, ThrottledFlows: 0, GoodputKBps: 420},
		{ASN: 197207, ISP: "MCI (همراه اول)", Province: "Tehran", NodeID: "node-2", InboundID: 3, Protocol: "trojan", Transport: "tcp", Security: "tls", Attempts: 50, OK: 47, EarlyDrops: 1, P50: 45, P95: 110, DataPkts: 80, RetransPkts: 1, ActiveFlows: 3, ThrottledFlows: 0, GoodputKBps: 210},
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
		{ID: "master", Name: "master", Addr: "local", LastHeartbeat: now, Online: true, PortsObserved: 3, PPS: 14.2, CollectorStatus: "running", ScannerPacketsFiltered: 1420},
		{ID: "node-2", Name: "node-2", Addr: "203.0.113.10:443", LastHeartbeat: now.Add(-30 * time.Second), Online: true, PortsObserved: 1, PPS: 6.8, CollectorStatus: "running", ScannerPacketsFiltered: 530},
	}
}
