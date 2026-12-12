package storage

import (
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestInboundDigitalTwinMigrationVersioningAndProtections(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "twin.db")
	seedV130Database(t, dbPath)

	st, err := Open(dbPath)
	if err != nil {
		t.Fatalf("Open upgrade from v130 failed: %v", err)
	}
	defer st.Close()

	if health, err := st.DBHealth(); err != nil || health != "ok" {
		t.Fatalf("DBHealth = (%q, %v), want (\"ok\", nil)", health, err)
	}
	for _, tbl := range []string{"inbound_digital_twins", "inbound_revision_history", "infra_dependency_edges"} {
		cols, err := tableColumns(t, st, tbl)
		if err != nil || len(cols) == 0 {
			t.Fatalf("expected table %s after migration, err=%v cols=%v", tbl, err, cols)
		}
	}

	now := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	// Operator protects master/1 and freezes node-2 endpoint.
	if err := st.UpsertInboundProtection(InboundProtection{
		ID: "prot-master-1", NodeID: "master", InboundID: 1, Reason: "critical edge", Actor: "ops", CreatedAt: now,
	}); err != nil {
		t.Fatalf("UpsertInboundProtection: %v", err)
	}
	if err := st.UpsertServiceEndpoint(ServiceEndpointRecord{
		ServiceID: "svc-freeze-1", DNSZone: "dgkkala.ir", RecordName: "n2.dgkkala.ir",
		RecordType: "A", NodeID: "node-2", InboundID: 1, Frozen: true, Authorized: true,
		OwnershipVerified: true, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("UpsertServiceEndpoint: %v", err)
	}

	tMaster1 := InboundDigitalTwinRecord{
		TwinKey:           InboundTwinKey("panel-main", "master", 1),
		PanelID:           "panel-main",
		NodeID:            "master",
		ServerName:        "Master Node",
		InboundID:         1,
		OriginalRemark:    "Master Speed VLESS",
		DisplayName:       "Master Speed VLESS",
		Enable:            true,
		ListenAddr:        "0.0.0.0",
		ListenerPort:      2053,
		AdvertisedPort:    443,
		Protocol:          "vless",
		Transport:         "ws",
		Security:          "tls",
		PublicHostnames:   []string{"edge.dgkkala.ir"},
		ObjectiveClass:    "speed",
		PresentUpstream:   true,
		ClientCount:       10,
		ActiveClientCount: 5,
		ClientCountKnown:  true,
	}
	tMaster1.ConfigRevision = ComputeInboundConfigRevision(tMaster1)

	// Repeated inbound ID=1 on node-2 MUST remain distinct.
	tNode2_1 := InboundDigitalTwinRecord{
		TwinKey:         InboundTwinKey("panel-main", "node-2", 1),
		PanelID:         "panel-main",
		NodeID:          "node-2",
		ServerName:      "Node 2 DE",
		InboundID:       1,
		OriginalRemark:  "G1 Gaming Route",
		DisplayName:     "G1 Gaming Route",
		Enable:          false,
		ListenAddr:      "0.0.0.0",
		ListenerPort:    8443,
		Protocol:        "vless",
		Transport:       "tcp",
		Security:        "reality",
		RealityTarget:   "www.google.com:443",
		ObjectiveClass:  "gaming",
		PresentUpstream: true,
	}
	tNode2_1.ConfigRevision = ComputeInboundConfigRevision(tNode2_1)

	if _, err := st.ReconcileInboundTwinsSnapshot("panel-main", true, []InboundDigitalTwinRecord{tMaster1, tNode2_1}, now); err != nil {
		t.Fatalf("initial ReconcileInboundTwinsSnapshot: %v", err)
	}

	// Verify live Protected/Frozen enrichment & distinct keys for repeated inbound ID=1 across nodes.
	tw1, ok, err := st.GetInboundDigitalTwin("master", 1)
	if err != nil || !ok || !tw1.Protected || tw1.Frozen || tw1.RevisionNumber != 1 {
		t.Fatalf("unexpected master/1 twin: ok=%v err=%v tw=%+v", ok, err, tw1)
	}
	tw2, ok, err := st.GetInboundDigitalTwin("node-2", 1)
	if err != nil || !ok || !tw2.Frozen || tw2.Enable || tw2.TwinKey == tw1.TwinKey {
		t.Fatalf("unexpected node-2/1 twin: ok=%v err=%v tw=%+v", ok, err, tw2)
	}

	// Volatile counter-only update must NOT bump RevisionNumber.
	tMaster1Counters := tMaster1
	tMaster1Counters.UpBytes = 999999
	tMaster1Counters.ClientCount = 20
	tMaster1Counters.ConfigRevision = ComputeInboundConfigRevision(tMaster1Counters)
	if _, err := st.ReconcileInboundTwinsSnapshot("panel-main", true, []InboundDigitalTwinRecord{tMaster1Counters, tNode2_1}, now.Add(time.Minute)); err != nil {
		t.Fatalf("counter update reconcile: %v", err)
	}
	tw1AfterCounter, _, _ := st.GetInboundDigitalTwin("master", 1)
	if tw1AfterCounter.RevisionNumber != 1 {
		t.Fatalf("volatile counter change must keep RevisionNumber=1, got %d", tw1AfterCounter.RevisionNumber)
	}

	// Rename & port change on master/1 MUST preserve TwinKey and increment RevisionNumber + history.
	tMaster1Renamed := tMaster1Counters
	tMaster1Renamed.OriginalRemark = "Master Speed Renamed"
	tMaster1Renamed.DisplayName = "Master Speed Renamed"
	tMaster1Renamed.ListenerPort = 2083
	tMaster1Renamed.ConfigRevision = ComputeInboundConfigRevision(tMaster1Renamed)
	if _, err := st.ReconcileInboundTwinsSnapshot("panel-main", true, []InboundDigitalTwinRecord{tMaster1Renamed, tNode2_1}, now.Add(2*time.Minute)); err != nil {
		t.Fatalf("rename+port reconcile: %v", err)
	}
	tw1Renamed, _, _ := st.GetInboundDigitalTwin("master", 1)
	if tw1Renamed.TwinKey != tw1.TwinKey || tw1Renamed.RevisionNumber != 2 || tw1Renamed.ListenerPort != 2083 {
		t.Fatalf("rename+port did not preserve TwinKey/bump revision: %+v", tw1Renamed)
	}
	hist, err := st.ListInboundRevisionHistory(tw1.TwinKey, 10)
	if err != nil || len(hist) != 2 {
		t.Fatalf("expected 2 revision history entries, got len=%d err=%v", len(hist), err)
	}

	// Incomplete snapshot must NOT mark node-2/1 missing upstream.
	if _, err := st.ReconcileInboundTwinsSnapshot("panel-main", false, []InboundDigitalTwinRecord{tMaster1Renamed}, now.Add(3*time.Minute)); err != nil {
		t.Fatalf("incomplete reconcile failed: %v", err)
	}
	tw2StillPresent, _, _ := st.GetInboundDigitalTwin("node-2", 1)
	if !tw2StillPresent.PresentUpstream {
		t.Fatalf("incomplete snapshot must not mark missing upstream: %+v", tw2StillPresent)
	}

	// Complete snapshot omitting node-2/1 marks it missing_upstream + stale without deleting history.
	if _, err := st.ReconcileInboundTwinsSnapshot("panel-main", true, []InboundDigitalTwinRecord{tMaster1Renamed}, now.Add(4*time.Minute)); err != nil {
		t.Fatalf("complete missing-upstream reconcile failed: %v", err)
	}
	tw2Missing, ok, _ := st.GetInboundDigitalTwin("node-2", 1)
	if !ok || tw2Missing.PresentUpstream || !tw2Missing.Stale || tw2Missing.RevisionNumber != 2 {
		t.Fatalf("expected node-2/1 retained as stale+missing_upstream, got ok=%v tw=%+v", ok, tw2Missing)
	}

	// Re-appearing upstream restores the same identity without deleting history or
	// losing operator frozen state.
	if _, err := st.ReconcileInboundTwinsSnapshot("panel-main", true, []InboundDigitalTwinRecord{tMaster1Renamed, tNode2_1}, now.Add(4*time.Minute+30*time.Second)); err != nil {
		t.Fatalf("restore reconcile: %v", err)
	}
	tw2Restored, ok, _ := st.GetInboundDigitalTwin("node-2", 1)
	if !ok || !tw2Restored.PresentUpstream || tw2Restored.Stale || !tw2Restored.Frozen || tw2Restored.RevisionNumber != 3 {
		t.Fatalf("expected node-2/1 restored with frozen state and revision 3, got ok=%v tw=%+v", ok, tw2Restored)
	}
	restoredHist, _ := st.ListInboundRevisionHistory(tw2Restored.TwinKey, 10)
	sawRestored := false
	for _, h := range restoredHist {
		if h.ChangeKind == "restored" {
			sawRestored = true
		}
	}
	if !sawRestored {
		t.Fatalf("restore transition not recorded: %+v", restoredHist)
	}

	// Sync error marks remaining active twins stale without deleting them.
	if err := st.MarkPanelTwinsStale("panel-main", now.Add(5*time.Minute)); err != nil {
		t.Fatalf("MarkPanelTwinsStale: %v", err)
	}
	tw1Stale, _, _ := st.GetInboundDigitalTwin("master", 1)
	if !tw1Stale.Stale {
		t.Fatalf("expected master/1 marked stale on panel error")
	}
	if tw1Stale.ClientCount != 20 || !tw1Stale.ClientCountKnown {
		t.Fatalf("client attachment aggregate lost on tombstone: %+v", tw1Stale)
	}
	// A stale twin must never be returned as current: present_upstream can still be
	// 1 from the last known good snapshot.
	active, err := st.ListInboundDigitalTwins(InboundTwinFilter{})
	if err != nil {
		t.Fatal(err)
	}
	for _, tw := range active {
		if tw.Stale {
			t.Fatalf("stale twin returned by current filter: %+v", tw)
		}
	}
	if len(active) != 0 {
		t.Fatalf("expected no current twins after panel-wide stale mark, got %d", len(active))
	}

	// Same inbound ID and same port on different nodes must stay two identities.
	samePortA := InboundDigitalTwinRecord{TwinKey: InboundTwinKey("panel-main", "master", 7), PanelID: "panel-main", NodeID: "master", InboundID: 7, ListenerPort: 443, Protocol: "vless", PresentUpstream: true}
	samePortB := InboundDigitalTwinRecord{TwinKey: InboundTwinKey("panel-main", "node-2", 7), PanelID: "panel-main", NodeID: "node-2", InboundID: 7, ListenerPort: 443, Protocol: "vless", PresentUpstream: true}
	samePortA.ConfigRevision = ComputeInboundConfigRevision(samePortA)
	samePortB.ConfigRevision = ComputeInboundConfigRevision(samePortB)
	if _, err := st.ReconcileInboundTwinsSnapshot("panel-main", true, []InboundDigitalTwinRecord{samePortA, samePortB}, now.Add(6*time.Minute)); err != nil {
		t.Fatal(err)
	}
	if _, err := st.ReconcileInboundTwinsSnapshot("panel-main", true, []InboundDigitalTwinRecord{samePortA, samePortB}, now.Add(7*time.Minute)); err != nil {
		t.Fatal(err)
	}
	allTwins, _ := st.ListInboundDigitalTwins(InboundTwinFilter{IncludeStale: true})
	samePort := 0
	for _, tw := range allTwins {
		if tw.InboundID == 7 && tw.ListenerPort == 443 {
			samePort++
		}
	}
	if samePort != 2 {
		t.Fatalf("same id+port on different nodes was merged: %d", samePort)
	}

	// Ensure schema contains zero secret columns or leakage.
	cols, _ := tableColumns(t, st, "inbound_digital_twins")
	for col := range cols {
		lc := strings.ToLower(col)
		for _, forbidden := range []string{"password", "private_key", "secret", "uuid", "raw_config", "raw_settings"} {
			if strings.Contains(lc, forbidden) {
				t.Fatalf("unexpected sensitive column %q in inbound_digital_twins: %v", col, cols)
			}
		}
	}
}
