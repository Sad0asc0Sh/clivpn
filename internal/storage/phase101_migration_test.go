package storage

import (
	"database/sql"
	"path/filepath"
	"testing"
)

// TestV1111LegacyInboundFixtureReconcilesAttribution builds a sanitized pre-Phase-10
// database (legacy inbounds keyed by id,node_id plus settings), opens it through the
// current migration path, and proves that:
//   - migration preserves legacy rows and unrelated data,
//   - changing one inbound's attribution removes only its obsolete row,
//   - genuine duplicate IDs observed together survive,
//   - unobserved inbounds are never deleted.
func TestV1111LegacyInboundFixtureReconcilesAttribution(t *testing.T) {
	path := filepath.Join(t.TempDir(), "v1111-fixture.db")
	raw, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	for _, stmt := range []string{
		`CREATE TABLE inbounds (
			id INTEGER, node_id TEXT, port INTEGER, protocol TEXT, transport TEXT,
			security TEXT, tag TEXT, direct INTEGER, PRIMARY KEY (id, node_id))`,
		`INSERT INTO inbounds VALUES (1,'master',443,'vless','tcp','reality','legacy-one',1)`,
		`INSERT INTO inbounds VALUES (2,'master',8443,'vless','ws','tls','legacy-two',1)`,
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
		t.Fatalf("migration of the legacy fixture failed: %v", err)
	}
	defer st.Close()

	// Migration preserved the legacy inventory and unrelated settings.
	inbs, err := st.Inbounds()
	if err != nil || len(inbs) != 2 {
		t.Fatalf("legacy inbounds not preserved: %+v err=%v", inbs, err)
	}
	if v, err := st.Setting("init_last_state"); err != nil || v != "configured" {
		t.Fatalf("unrelated legacy setting lost: %q err=%v", v, err)
	}

	// One inbound is re-attributed. Only its obsolete row may disappear.
	if err := st.ReconcileInbounds(InboundReconcileScope{SourceKey: "panel:test", Complete: true, AdoptLegacy: true}, []Inbound{{ID: 1, NodeID: NodeUnresolved, Port: 443, Protocol: "vless", Transport: "tcp", Security: "reality", Tag: "legacy-one", Direct: true}}); err != nil {
		t.Fatal(err)
	}
	inbs, _ = st.Inbounds()
	if got := countInboundID(inbs, 1); got != 1 {
		t.Fatalf("expected exactly one row for inbound 1 after re-attribution, got %d: %+v", got, inbs)
	}
	// Inbound 2 is absent from the authoritative snapshot: it is tombstoned for
	// current views but never deleted from history.
	if got := countInboundID(inbs, 2); got != 0 {
		t.Fatalf("unobserved inbound 2 must not remain current, got %d: %+v", got, inbs)
	}
	for _, in := range inbs {
		if in.ID == 1 && in.NodeID != NodeUnresolved {
			t.Fatalf("obsolete attribution row survived as current: %+v", in)
		}
	}
	all, _ := st.InboundsIncludingStale()
	if got := countInboundID(all, 2); got != 1 {
		t.Fatalf("unobserved inbound 2 must be preserved as a tombstone, got %d: %+v", got, all)
	}
	for _, in := range all {
		if in.ID == 2 && !in.Stale {
			t.Fatalf("inbound 2 must be marked stale: %+v", in)
		}
	}

	// Two genuinely different nodes exposing the same inbound ID in one observation.
	if err := st.ReconcileInbounds(InboundReconcileScope{SourceKey: "panel:test", Complete: true}, []Inbound{
		{ID: 5, NodeID: "node-a", Port: 443},
		{ID: 5, NodeID: "node-b", Port: 443},
	}); err != nil {
		t.Fatal(err)
	}
	inbs, _ = st.Inbounds()
	if got := countInboundID(inbs, 5); got != 2 {
		t.Fatalf("genuine duplicate IDs must survive, got %d: %+v", got, inbs)
	}

	// A later partial batch touching another ID must not delete inbound 5.
	if err := st.ReconcileInbounds(InboundReconcileScope{SourceKey: "panel:test", Complete: false}, []Inbound{{ID: 1, NodeID: "node-c", Port: 443}}); err != nil {
		t.Fatal(err)
	}
	inbs, _ = st.Inbounds()
	if got := countInboundID(inbs, 5); got != 2 {
		t.Fatalf("unobserved duplicate rows were deleted by a partial snapshot: %d %+v", got, inbs)
	}

	// A complete snapshot is authoritative for its source, so absent rows are retired.
	if err := st.ReconcileInbounds(InboundReconcileScope{SourceKey: "panel:test", Complete: true}, []Inbound{{ID: 1, NodeID: "node-c", Port: 443}}); err != nil {
		t.Fatal(err)
	}
	inbs, _ = st.Inbounds()
	if got := countInboundID(inbs, 5); got != 0 {
		t.Fatalf("complete snapshot did not retire absent claims: %d %+v", got, inbs)
	}
}

func countInboundID(inbs []Inbound, id int) int {
	n := 0
	for _, in := range inbs {
		if in.ID == id {
			n++
		}
	}
	return n
}
