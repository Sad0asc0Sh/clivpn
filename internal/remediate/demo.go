package remediate

import (
	"time"

	"clivpn/internal/storage"
)

// DemoPlans is the fixture for `clivpn remediate plan --demo`.
func DemoPlans() []Plan {
	return []Plan{
		{Index: 1, NodeID: "master", InboundID: 1, Action: ActionRotatePort,
			Reason: "probe score 60 >= 40; rotate to clean port 2087",
			After:  map[string]any{"port": uint16(2087)}},
		{Index: 2, NodeID: "master", InboundID: 1, Action: ActionRotateReality,
			Reason: "probe score 60 >= 40; swap REALITY target to www.cloudflare.com:443 (review only in v1.4.0)",
			After:  map[string]any{"reality_target": "www.cloudflare.com:443"}},
		{Index: 3, NodeID: "master", InboundID: 1, Action: ActionDisableInbound,
			Reason: "3 ROUTE_DISRUPTED alerts in 2h; healthy Direct alternatives exist",
			After:  map[string]any{"enable": false}},
	}
}

// DemoHistory is the legacy fixture for `clivpn remediate history --demo`.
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

// DemoOperations is the fixture for `clivpn remediate history --demo` in the
// Milestone 1 operation model. No snapshot content is exposed.
func DemoOperations() []storage.Operation {
	now := time.Now()
	return []storage.Operation{
		{
			ID: 2, OperationID: "op-demo-applied", CreatedAt: now.Add(-30 * time.Minute),
			UpdatedAt: now.Add(-29 * time.Minute), NodeID: "master", InboundID: 1,
			Action: ActionRotatePort, Actor: "operator", State: StateApplied,
			BeforeRevision: "demo-rev-before", ObservedRevision: "demo-rev-after",
			SnapshotSchemaVersion: storage.SnapshotSchemaVersion, SnapshotKeyID: "demokey00",
			BeforeSHA256: "demo-sha", VerifiedAt: now.Add(-29 * time.Minute),
		},
		{
			ID: 1, OperationID: "op-demo-rolled-back", CreatedAt: now.Add(-3 * time.Hour),
			UpdatedAt: now.Add(-2 * time.Hour), NodeID: "master", InboundID: 1,
			Action: ActionDisableInbound, Actor: "telegram:1", State: StateRolledBack,
			BeforeRevision: "demo-rev-before", RestoredRevision: "demo-rev-before",
			SnapshotSchemaVersion: storage.SnapshotSchemaVersion, SnapshotKeyID: "demokey00",
			BeforeSHA256: "demo-sha", RollbackVerifiedAt: now.Add(-2 * time.Hour),
		},
		{
			ID: 3, OperationID: "op-demo-unknown", CreatedAt: now.Add(-10 * time.Minute),
			UpdatedAt: now.Add(-9 * time.Minute), NodeID: "master", InboundID: 2,
			Action: ActionRotatePort, Actor: "operator", State: StateOutcomeUnknown,
			SnapshotSchemaVersion: storage.SnapshotSchemaVersion, SnapshotKeyID: "demokey00",
			BeforeSHA256: "demo-sha", ErrorCode: CodeSnapshotUnavailable,
			ErrorDetail: "read-back failed after an ambiguous update timeout",
		},
	}
}
