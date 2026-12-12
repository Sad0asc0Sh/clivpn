package storage

import (
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestInboundLifecycleMigrationPreservesLegacyRows(t *testing.T) {
	path := filepath.Join(t.TempDir(), "legacy-lifecycle.db")
	raw, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	for _, stmt := range []string{
		`CREATE TABLE inbounds (
			id INTEGER, node_id TEXT, port INTEGER, protocol TEXT, transport TEXT,
			security TEXT, tag TEXT, direct INTEGER, PRIMARY KEY (id, node_id))`,
		`INSERT INTO inbounds VALUES (13,'master',443,'vless','tcp','reality','old-13',1)`,
		`INSERT INTO inbounds VALUES (27,'master',8443,'vless','ws','tls','old-27',1)`,
		`CREATE TABLE settings (key TEXT PRIMARY KEY, value TEXT)`,
		`INSERT INTO settings VALUES ('init_last_state','configured')`,
	} {
		if _, err := raw.Exec(stmt); err != nil {
			t.Fatalf("%s: %v", stmt, err)
		}
	}
	if err := raw.Close(); err != nil {
		t.Fatal(err)
	}

	st, err := Open(path)
	if err != nil {
		t.Fatalf("migration failed: %v", err)
	}
	defer st.Close()
	if _, err := os.Stat(path + ".pre-lifecycle.bak"); err != nil {
		t.Fatalf("pre-migration backup missing: %v", err)
	}

	inbs, err := st.Inbounds()
	if err != nil || len(inbs) != 2 {
		t.Fatalf("legacy rows not preserved as current: %+v err=%v", inbs, err)
	}
	cols, _ := tableColumns(t, st, "inbounds")
	for _, want := range []string{"source_key", "stale", "stale_since", "last_seen_at"} {
		if !cols[want] {
			t.Fatalf("migration did not add inbounds.%s: %v", want, cols)
		}
	}
	syncCols, _ := tableColumns(t, st, "infra_sync_status")
	if !syncCols["stale_records"] {
		t.Fatalf("migration did not add infra_sync_status.stale_records: %v", syncCols)
	}
	if v, _ := st.Setting("init_last_state"); v != "configured" {
		t.Fatalf("unrelated legacy setting lost: %q", v)
	}
}

func TestInboundCountsSeparateCurrentStaleAndNames(t *testing.T) {
	st := openScopeStore(t)
	// 20 identity records, 14 distinct display names: ids 15..20 repeat 1..6.
	for id := 1; id <= 20; id++ {
		name := fmt.Sprintf("edge-%d", ((id-1)%14)+1)
		if err := st.UpsertInbounds([]Inbound{{ID: id, NodeID: "master", Port: uint16(10000 + id), Protocol: "vless", Tag: name}}); err != nil {
			t.Fatal(err)
		}
	}
	var observed []Inbound
	for id := 1; id <= 15; id++ {
		observed = append(observed, Inbound{ID: id, NodeID: "master", Port: uint16(10000 + id), Protocol: "vless", Tag: fmt.Sprintf("edge-%d", ((id-1)%14)+1)})
	}
	scope := InboundReconcileScope{SourceKey: "panel:p1", Complete: true, AdoptLegacy: true}
	if err := st.ReconcileInbounds(scope, observed); err != nil {
		t.Fatal(err)
	}

	counts, err := st.InboundCounts()
	if err != nil {
		t.Fatal(err)
	}
	if counts.Current != 15 || counts.Stale != 5 || counts.Total != 20 {
		t.Fatalf("identity counts = %+v, want current=15 stale=5 total=20", counts)
	}
	// The only quantity that can equal 14 is a display-name count. Identity
	// counts are 15 current / 20 total / 5 stale, so a UI showing 14 as
	// "inbounds" would be conflating names with identities.
	if counts.UniqueAllNames != 14 || counts.UniqueCurrentNames != 14 {
		t.Fatalf("unique name counts = %+v, want 14 for both all and current", counts)
	}
	if counts.DuplicateCurrentRows != 2 {
		t.Fatalf("duplicate current name rows = %d, want 2", counts.DuplicateCurrentRows)
	}

	all, err := st.InboundsIncludingStale()
	if err != nil {
		t.Fatal(err)
	}
	staleSince := map[int]time.Time{}
	for _, in := range all {
		if in.ID >= 16 {
			if !in.Stale || in.StaleSince.IsZero() {
				t.Fatalf("inbound %d must be a timestamped tombstone: %+v", in.ID, in)
			}
			staleSince[in.ID] = in.StaleSince
		}
	}
	if len(staleSince) != 5 {
		t.Fatalf("expected 5 tombstones, got %d", len(staleSince))
	}

	// Re-running the identical snapshot is idempotent: no duplicate rows and no
	// rewritten tombstone timestamps.
	if err := st.ReconcileInbounds(scope, observed); err != nil {
		t.Fatal(err)
	}
	counts2, _ := st.InboundCounts()
	if counts2 != counts {
		t.Fatalf("second reconcile changed counts: %+v -> %+v", counts, counts2)
	}
	all2, _ := st.InboundsIncludingStale()
	if len(all2) != 20 {
		t.Fatalf("second reconcile duplicated rows: %d", len(all2))
	}
	for _, in := range all2 {
		if ts, ok := staleSince[in.ID]; ok && !ts.Equal(in.StaleSince) {
			t.Fatalf("tombstone %d stale_since changed on idempotent rerun: %s -> %s", in.ID, ts, in.StaleSince)
		}
	}
}

func TestInboundReconcileTombstonesOnlyAfterLastSourceClaim(t *testing.T) {
	st := openScopeStore(t)
	if err := st.ReconcileInbounds(InboundReconcileScope{SourceKey: "panel:a", Complete: true}, []Inbound{{ID: 1, NodeID: "shared", Port: 443}}); err != nil {
		t.Fatal(err)
	}
	if err := st.ReconcileInbounds(InboundReconcileScope{SourceKey: "panel:b", Complete: true}, []Inbound{{ID: 1, NodeID: "shared", Port: 443}}); err != nil {
		t.Fatal(err)
	}
	// Source A no longer observes the shared row; source B still claims it.
	if err := st.ReconcileInbounds(InboundReconcileScope{SourceKey: "panel:a", Complete: true}, nil); err != nil {
		t.Fatal(err)
	}
	if list, _ := st.Inbounds(); len(list) != 1 {
		t.Fatalf("shared row must stay current while source B claims it: %+v", list)
	}
	// Last claim gone: tombstone, not hard delete.
	if err := st.ReconcileInbounds(InboundReconcileScope{SourceKey: "panel:b", Complete: true}, nil); err != nil {
		t.Fatal(err)
	}
	if list, _ := st.Inbounds(); len(list) != 0 {
		t.Fatalf("unclaimed row must not be current: %+v", list)
	}
	all, _ := st.InboundsIncludingStale()
	if len(all) != 1 || !all[0].Stale {
		t.Fatalf("unclaimed row must be preserved as a tombstone: %+v", all)
	}
}

func TestInboundReconcileClassifiesSupersededAttribution(t *testing.T) {
	st := openScopeStore(t)
	if err := st.ReconcileInbounds(InboundReconcileScope{SourceKey: "panel:p", Complete: true}, []Inbound{{ID: 1, NodeID: "master", Port: 443}}); err != nil {
		t.Fatal(err)
	}
	// The same inbound identity is re-observed with unresolved node attribution.
	if err := st.ReconcileInbounds(InboundReconcileScope{SourceKey: "panel:p", Complete: true}, []Inbound{{ID: 1, NodeID: NodeUnresolved, Port: 443}}); err != nil {
		t.Fatal(err)
	}
	counts, err := st.InboundCounts()
	if err != nil {
		t.Fatal(err)
	}
	if counts.Current != 1 || counts.Stale != 1 || counts.Total != 2 {
		t.Fatalf("counts = %+v, want current=1 stale=1 total=2", counts)
	}
	// The retired row is a superseded identity, not a missing inbound.
	if counts.StaleSuperseded != 1 || counts.StaleMissingUpstream != 0 {
		t.Fatalf("tombstone reasons = superseded:%d missing:%d, want 1/0", counts.StaleSuperseded, counts.StaleMissingUpstream)
	}
}

func TestInboundReconcileRetiresOrphanedClaimsAfterRetention(t *testing.T) {
	now := time.Now().UTC()
	st := openScopeStore(t)
	if err := st.ReconcileInbounds(InboundReconcileScope{SourceKey: "panel:old", Complete: true}, []Inbound{{ID: 1, NodeID: "master", Port: 443}}); err != nil {
		t.Fatal(err)
	}
	// Simulate a source key that will never reconcile again (panel URL changed).
	if _, err := st.db.Exec(`UPDATE inbound_claims SET observed_at=? WHERE source_key='panel:old'`, now.Add(-2*time.Hour).Unix()); err != nil {
		t.Fatal(err)
	}
	if err := st.ReconcileInbounds(InboundReconcileScope{SourceKey: "panel:new", Complete: true, StaleAfter: time.Hour}, []Inbound{{ID: 2, NodeID: "master", Port: 8443}}); err != nil {
		t.Fatal(err)
	}
	all, _ := st.InboundsIncludingStale()
	byID := map[int]Inbound{}
	for _, in := range all {
		byID[in.ID] = in
	}
	if !byID[1].Stale {
		t.Fatalf("orphaned claim older than retention must be tombstoned: %+v", byID[1])
	}
	if byID[2].Stale {
		t.Fatalf("freshly observed row must be current: %+v", byID[2])
	}

	// Inside the default 7-day retention the same claim stays current.
	st2 := openScopeStore(t)
	if err := st2.ReconcileInbounds(InboundReconcileScope{SourceKey: "panel:old", Complete: true}, []Inbound{{ID: 1, NodeID: "master", Port: 443}}); err != nil {
		t.Fatal(err)
	}
	if _, err := st2.db.Exec(`UPDATE inbound_claims SET observed_at=? WHERE source_key='panel:old'`, now.Add(-2*time.Hour).Unix()); err != nil {
		t.Fatal(err)
	}
	if err := st2.ReconcileInbounds(InboundReconcileScope{SourceKey: "panel:new", Complete: true}, []Inbound{{ID: 2, NodeID: "master", Port: 8443}}); err != nil {
		t.Fatal(err)
	}
	if list, _ := st2.Inbounds(); len(list) != 2 {
		t.Fatalf("claim inside default retention must stay current: %+v", list)
	}
}
