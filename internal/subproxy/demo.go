package subproxy

import (
	"time"

	"xui-insight/internal/storage"
)

// Demo fixtures for `xui-insight subtest --demo` and tests.

func DemoSample() string {
	return "STATUS=Traffic: 12.4GB / 100GB\n" +
		"vless://uuid-1@203.0.113.10:443?type=tcp&security=reality#direct-reality\n" +
		"vless://uuid-2@203.0.113.10:8443?type=ws&security=tls#direct-ws\n" +
		"trojan://pass@203.0.113.20:443#relay-hop\n" +
		"vless://uuid-3@198.51.100.5:2087#unknown-link"
}

func DemoInbounds() []storage.Inbound {
	return []storage.Inbound{
		{ID: 1, NodeID: "master", Port: 443, Protocol: "vless", Transport: "tcp", Security: "reality", Tag: "direct-reality", Direct: true},
		{ID: 2, NodeID: "master", Port: 8443, Protocol: "vless", Transport: "ws", Security: "tls", Tag: "direct-ws", Direct: true},
		{ID: 3, NodeID: "node-2", Port: 443, Protocol: "trojan", Transport: "tcp", Security: "tls", Tag: "relay-hop", Direct: false},
	}
}

func DemoNodes() []storage.Node {
	return []storage.Node{
		{ID: "master", Name: "master", Addr: "203.0.113.10:2053", Online: true},
		{ID: "node-2", Name: "node-2", Addr: "203.0.113.20:2053", Online: true},
	}
}

func DemoRankings() []storage.Ranking {
	now := time.Now()
	return []storage.Ranking{
		{ASN: 197207, Province: "Tehran", NodeID: "master", InboundID: 2, Score: 88, Success: 90, P50: 40, EarlyDrop: 1, UpdatedAt: now, ExpiresAt: now.Add(6 * time.Hour)},
		{ASN: 197207, Province: "Tehran", NodeID: "master", InboundID: 1, Score: 62, Success: 70, P50: 90, EarlyDrop: 5, UpdatedAt: now, ExpiresAt: now.Add(6 * time.Hour)},
	}
}