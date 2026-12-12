package storage

import (
	"path/filepath"
	"testing"
)

func openScopeStore(t *testing.T) *Store {
	t.Helper()
	st, err := Open(filepath.Join(t.TempDir(), "scope.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st
}

func TestReconcileInboundsIsScopedAndCompletenessAware(t *testing.T) {
	st := openScopeStore(t)
	if err := st.ReconcileInbounds(InboundReconcileScope{SourceKey: "panel:a", Complete: true}, []Inbound{{ID: 1, NodeID: "node-a", Port: 1001}}); err != nil {
		t.Fatal(err)
	}
	if err := st.ReconcileInbounds(InboundReconcileScope{SourceKey: "panel:b", Complete: true}, []Inbound{{ID: 1, NodeID: "node-b", Port: 1002}}); err != nil {
		t.Fatal(err)
	}
	list, _ := st.Inbounds()
	if len(list) != 2 {
		t.Fatalf("independent sources must not delete each other: %+v", list)
	}

	// A partial observation only upserts and never deletes.
	if err := st.ReconcileInbounds(InboundReconcileScope{SourceKey: "panel:a", Complete: false}, []Inbound{{ID: 1, NodeID: "node-a2", Port: 1003}}); err != nil {
		t.Fatal(err)
	}
	list, _ = st.Inbounds()
	if len(list) != 3 {
		t.Fatalf("partial snapshot deleted rows: %+v", list)
	}

	// A complete snapshot reconciles only its own source.
	if err := st.ReconcileInbounds(InboundReconcileScope{SourceKey: "panel:a", Complete: true}, []Inbound{{ID: 1, NodeID: "node-a3", Port: 1004}}); err != nil {
		t.Fatal(err)
	}
	list, _ = st.Inbounds()
	if len(list) != 2 {
		t.Fatalf("expected one row per source, got %+v", list)
	}
	var sawA3, sawB bool
	for _, in := range list {
		switch {
		case in.NodeID == "node-a3" && in.SourceKey == "panel:a":
			sawA3 = true
		case in.NodeID == "node-b" && in.SourceKey == "panel:b":
			sawB = true
		case in.NodeID == "node-a" || in.NodeID == "node-a2":
			t.Fatalf("obsolete row for the reconciled source survived: %+v", in)
		}
	}
	if !sawA3 || !sawB {
		t.Fatalf("unexpected rows: %+v", list)
	}
}

func TestReconcileInboundsSharedPairSurvivesWhileAnotherSourceClaimsIt(t *testing.T) {
	st := openScopeStore(t)
	if err := st.ReconcileInbounds(InboundReconcileScope{SourceKey: "panel:a", Complete: true}, []Inbound{{ID: 1, NodeID: "shared", Port: 1001}}); err != nil {
		t.Fatal(err)
	}
	if err := st.ReconcileInbounds(InboundReconcileScope{SourceKey: "panel:b", Complete: true}, []Inbound{{ID: 1, NodeID: "shared", Port: 1001}}); err != nil {
		t.Fatal(err)
	}
	// Source A drops the shared (id,node): source B still claims it, so the row stays.
	if err := st.ReconcileInbounds(InboundReconcileScope{SourceKey: "panel:a", Complete: true}, nil); err != nil {
		t.Fatal(err)
	}
	list, _ := st.Inbounds()
	if len(list) != 1 || list[0].NodeID != "shared" {
		t.Fatalf("shared row was deleted while another source still claims it: %+v", list)
	}
	// Once the last claim disappears, the row is removed.
	if err := st.ReconcileInbounds(InboundReconcileScope{SourceKey: "panel:b", Complete: true}, nil); err != nil {
		t.Fatal(err)
	}
	if list, _ := st.Inbounds(); len(list) != 0 {
		t.Fatalf("unclaimed row survived: %+v", list)
	}
}

func TestReconcileInboundsLegacyAdoptionIgnoresNodeAgentSources(t *testing.T) {
	st := openScopeStore(t)
	if err := st.UpsertInbounds([]Inbound{{ID: 1, NodeID: "master", Port: 443}}); err != nil {
		t.Fatal(err)
	}
	// A node-agent source is monitoring evidence, not another inbound authority.
	if err := st.ReconcileInbounds(InboundReconcileScope{SourceKey: "node:agent-1", Complete: true}, []Inbound{{ID: 2, NodeID: "agent-1", Port: 8443}}); err != nil {
		t.Fatal(err)
	}
	if err := st.ReconcileInbounds(InboundReconcileScope{SourceKey: "panel:p1", Complete: true, AdoptLegacy: true}, []Inbound{{ID: 1, NodeID: "master", Port: 443}}); err != nil {
		t.Fatal(err)
	}
	list, _ := st.Inbounds()
	byID := map[int]Inbound{}
	for _, in := range list {
		byID[in.ID] = in
	}
	if byID[1].SourceKey != "panel:p1" {
		t.Fatalf("legacy row was not adopted despite only node sources: %+v", byID[1])
	}
	if byID[2].SourceKey != "node:agent-1" || byID[2].Stale {
		t.Fatalf("node source row was disturbed: %+v", byID[2])
	}
}

func TestReconcileInboundsLegacyAdoptionRequiresSingleSource(t *testing.T) {
	st := openScopeStore(t)
	// Legacy row written before source-scoped reconciliation.
	if err := st.UpsertInbounds([]Inbound{{ID: 1, NodeID: "master", Port: 443}}); err != nil {
		t.Fatal(err)
	}
	// Another source exists, so a later source must not adopt or delete the legacy row.
	if err := st.ReconcileInbounds(InboundReconcileScope{SourceKey: "panel:a", Complete: true}, []Inbound{{ID: 1, NodeID: "node-a", Port: 1001}}); err != nil {
		t.Fatal(err)
	}
	if err := st.ReconcileInbounds(InboundReconcileScope{SourceKey: "panel:b", Complete: true, AdoptLegacy: true}, []Inbound{{ID: 1, NodeID: "node-b", Port: 1002}}); err != nil {
		t.Fatal(err)
	}
	list, _ := st.Inbounds()
	if len(list) != 3 {
		t.Fatalf("legacy row was adopted despite another source: %+v", list)
	}

	// On a single-source store, adoption lets the upgrade remove the obsolete legacy row.
	st2 := openScopeStore(t)
	if err := st2.UpsertInbounds([]Inbound{{ID: 1, NodeID: "master", Port: 443}}); err != nil {
		t.Fatal(err)
	}
	if err := st2.ReconcileInbounds(InboundReconcileScope{SourceKey: "panel:a", Complete: true, AdoptLegacy: true}, []Inbound{{ID: 1, NodeID: NodeUnresolved, Port: 443}}); err != nil {
		t.Fatal(err)
	}
	list, _ = st2.Inbounds()
	if len(list) != 1 || list[0].NodeID != NodeUnresolved || list[0].SourceKey != "panel:a" {
		t.Fatalf("legacy row was not adopted and reconciled: %+v", list)
	}
}
