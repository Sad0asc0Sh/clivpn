package remediate

import (
	"time"

	"xui-insight/internal/storage"
)

// DemoPlans is the fixture for `xui-insight remediate plan --demo`.
func DemoPlans() []Plan {
	return []Plan{
		{Index: 1, NodeID: "master", InboundID: 1, Action: ActionRotatePort,
			Reason: "probe score 60 >= 40; rotate to clean port 2087",
			After:  map[string]any{"port": uint16(2087)}},
		{Index: 2, NodeID: "master", InboundID: 1, Action: ActionRotateReality,
			Reason: "probe score 60 >= 40; swap REALITY target to www.cloudflare.com:443",
			After:  map[string]any{"reality_target": "www.cloudflare.com:443"}},
		{Index: 3, NodeID: "master", InboundID: 1, Action: ActionDisableInbound,
			Reason: "3 ROUTE_DISRUPTED alerts in 2h; healthy Direct alternatives exist",
			After:  map[string]any{"enable": false}},
	}
}

// DemoHistory is the fixture for `xui-insight remediate history --demo`.
func DemoHistory() []storage.RemediationEntry {
	now := time.Now()
	return []storage.RemediationEntry{
		{ID: 2, CreatedAt: now.Add(-30 * time.Minute), NodeID: "master", InboundID: 1,
			Action: ActionRotatePort, Status: "applied", AppliedBy: "operator",
			BeforeJSON: `{"port":443}`, AfterJSON: `{"port":2087}`},
		{ID: 1, CreatedAt: now.Add(-3 * time.Hour), NodeID: "master", InboundID: 1,
			Action: ActionRotateReality, Status: "rolled_back", AppliedBy: "operator",
			BeforeJSON: `{"reality_target":"www.speedtest.net:443"}`, AfterJSON: `{"reality_target":"www.cloudflare.com:443"}`},
	}
}