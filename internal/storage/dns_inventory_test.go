package storage

import (
	"database/sql"
	"path/filepath"
	"testing"
	"time"
)

func TestDNSInventoryMigrationAndAtomicTransactions(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "inv.db")
	seedV130Database(t, dbPath)

	st, err := Open(dbPath)
	if err != nil {
		t.Fatalf("Open upgrade from v130 failed: %v", err)
	}
	defer st.Close()

	if health, err := st.DBHealth(); err != nil || health != "ok" {
		t.Fatalf("DBHealth = (%q, %v), want (\"ok\", nil)", health, err)
	}
	for _, tbl := range []string{"discovered_dns_records", "dns_zone_discovery_status"} {
		cols, err := tableColumns(t, st, tbl)
		if err != nil || len(cols) == 0 {
			t.Fatalf("expected migrated table %s, cols=%v err=%v", tbl, cols, err)
		}
	}

	// Verify incomplete snapshots are always rejected before altering existing data.
	now := time.Date(2026, 12, 8, 10, 0, 0, 0, time.UTC)
	if err := st.SaveZoneDiscoverySnapshot(DNSZoneDiscoveryStatusRecord{
		Provider: "cloudflare",
		Zone:     "dgkkala.ir",
		Status:   DNSZoneDiscoveryPartial,
		Complete: false,
	}, nil); err == nil {
		t.Fatal("expected SaveZoneDiscoverySnapshot to reject Complete=false snapshot")
	}

	// Seed managed record separately to verify discovery never overwrites managed_dns_records.
	if err := st.UpsertManagedDNSRecord(ManagedDNSRecord{
		RecordKey:         "cloudflare|dgkkala.ir|edge.dgkkala.ir|A",
		Provider:          "cloudflare",
		ProviderRecordID:  "cf-1",
		ServiceID:         "svc-1",
		Zone:              "dgkkala.ir",
		Name:              "edge.dgkkala.ir",
		RecordType:        "A",
		Content:           "203.0.113.10",
		TTL:               60,
		OwnerTag:          "clivpn-managed",
		OwnershipVerified: true,
		RevisionHash:      "rev-managed",
		UpdatedAt:         now,
	}); err != nil {
		t.Fatalf("UpsertManagedDNSRecord: %v", err)
	}

	// Commit complete snapshot with 2 records.
	recs := []DiscoveredDNSRecord{
		{
			InventoryKey:     "cloudflare|dgkkala.ir|cf-1",
			Provider:         "cloudflare",
			Zone:             "dgkkala.ir",
			ZoneID:           "z-1",
			ProviderRecordID: "cf-1",
			Name:             "edge.dgkkala.ir",
			RecordType:       "A",
			RecordClass:      "A",
			Content:          "203.0.113.10",
			TTL:              60,
			OwnerTag:         "clivpn-managed",
			Comment:          "clivpn-owner=clivpn-managed",
			RevisionHash:     "rev-1",
			DiscoveredAt:     now,
			LastSeenAt:       now,
			SyncRunID:        "run-1",
			InventoryState:   DNSInventoryUnmatched,
			UpdatedAt:        now,
		},
		{
			InventoryKey:     "cloudflare|dgkkala.ir|cf-2",
			Provider:         "cloudflare",
			Zone:             "dgkkala.ir",
			ZoneID:           "z-1",
			ProviderRecordID: "cf-2",
			Name:             "txt.dgkkala.ir",
			RecordType:       "TXT",
			RecordClass:      "OTHER",
			Content:          "v=spf1 -all",
			TTL:              300,
			RevisionHash:     "rev-2",
			DiscoveredAt:     now,
			LastSeenAt:       now,
			SyncRunID:        "run-1",
			InventoryState:   DNSInventoryUnmatched,
			UpdatedAt:        now,
		},
	}
	err = st.SaveZoneDiscoverySnapshot(DNSZoneDiscoveryStatusRecord{
		Provider:          "cloudflare",
		Zone:              "dgkkala.ir",
		ZoneID:            "z-1",
		Status:            DNSZoneDiscoveryOK,
		Complete:          true,
		ProviderAvailable: true,
		TotalRecords:      2,
		RawRecordsFetched: 2,
		ACount:            1,
		OtherCount:        1,
		TypeCounts:        map[string]int{"A": 1, "TXT": 1},
		UnmatchedCount:    2,
		PagesFetched:      1,
		LastAttemptAt:     now,
		LastSuccessAt:     now,
		UpdatedAt:         now,
	}, recs)
	if err != nil {
		t.Fatalf("SaveZoneDiscoverySnapshot: %v", err)
	}

	// Simulate SQLite write failure via trigger on zone status update to verify atomic rollback.
	raw, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	_, err = raw.Exec(`CREATE TRIGGER deny_zone_status_upd BEFORE UPDATE ON dns_zone_discovery_status BEGIN SELECT RAISE(ABORT, 'disk failure'); END;`)
	if err != nil {
		t.Fatal(err)
	}
	_ = raw.Close()

	// Next snapshot tries to drop cf-2 and add cf-3, but fails at zone status update -> must rollback completely!
	t2 := now.Add(10 * time.Minute)
	recs2 := []DiscoveredDNSRecord{recs[0], {
		InventoryKey:     "cloudflare|dgkkala.ir|cf-3",
		Provider:         "cloudflare",
		Zone:             "dgkkala.ir",
		ZoneID:           "z-1",
		ProviderRecordID: "cf-3",
		Name:             "new.dgkkala.ir",
		RecordType:       "CNAME",
		RecordClass:      "CNAME",
		Content:          "edge.dgkkala.ir",
		TTL:              120,
		RevisionHash:     "rev-3",
		DiscoveredAt:     t2,
		LastSeenAt:       t2,
		SyncRunID:        "run-2",
		InventoryState:   DNSInventoryUnmatched,
		UpdatedAt:        t2,
	}}
	if err := st.SaveZoneDiscoverySnapshot(DNSZoneDiscoveryStatusRecord{
		Provider:          "cloudflare",
		Zone:              "dgkkala.ir",
		ZoneID:            "z-1",
		Status:            DNSZoneDiscoveryOK,
		Complete:          true,
		ProviderAvailable: true,
		TotalRecords:      2,
		LastAttemptAt:     t2,
		LastSuccessAt:     t2,
		UpdatedAt:         t2,
	}, recs2); err == nil {
		t.Fatal("expected SaveZoneDiscoverySnapshot to fail on SQLite trigger")
	}

	// After rollback, cf-3 must NOT exist and cf-2 must NOT be marked missing_upstream.
	gotRecs, err := st.ListDiscoveredDNSRecords(DiscoveredDNSFilter{Zone: "dgkkala.ir", IncludeMissingUpstream: true})
	if err != nil {
		t.Fatalf("ListDiscoveredDNSRecords: %v", err)
	}
	if len(gotRecs) != 2 {
		t.Fatalf("expected rollback to preserve exact 2 original rows, got %d: %+v", len(gotRecs), gotRecs)
	}
	for _, r := range gotRecs {
		if r.ProviderRecordID == "cf-3" || r.MissingUpstream {
			t.Fatalf("torn DB state observed after rollback: %+v", r)
		}
	}

	// Managed record must remain untouched.
	mRec, err := st.GetManagedDNSRecord("cloudflare|dgkkala.ir|edge.dgkkala.ir|A")
	if err != nil || mRec.RevisionHash != "rev-managed" {
		t.Fatalf("managed_dns_records unexpectedly modified: %+v err=%v", mRec, err)
	}

	// Restart persistence: drop trigger, record provider failure, reopen DB, verify preserved snapshot & stale flag.
	raw2, _ := sql.Open("sqlite", dbPath)
	_, _ = raw2.Exec(`DROP TRIGGER deny_zone_status_upd;`)
	_ = raw2.Close()

	t3 := now.Add(20 * time.Minute)
	if err := st.RecordZoneDiscoveryFailure("cloudflare", "dgkkala.ir", "z-1", DNSZoneDiscoveryProviderUnavailable, t3, "rate limited"); err != nil {
		t.Fatalf("RecordZoneDiscoveryFailure: %v", err)
	}
	_ = st.Close()

	reopened, err := Open(dbPath)
	if err != nil {
		t.Fatalf("reopen DB: %v", err)
	}
	defer reopened.Close()

	zs, ok, err := reopened.GetZoneDiscoveryStatus("cloudflare", "dgkkala.ir")
	if err != nil || !ok {
		t.Fatalf("GetZoneDiscoveryStatus after restart: ok=%v err=%v", ok, err)
	}
	if zs.Status != DNSZoneDiscoveryProviderUnavailable || zs.ProviderAvailable || zs.TotalRecords != 2 || !zs.LastSuccessAt.Equal(now) {
		t.Fatalf("unexpected zone status after failure+restart: %+v", zs)
	}
	persistedRecs, err := reopened.ListDiscoveredDNSRecords(DiscoveredDNSFilter{Zone: "dgkkala.ir", IncludeMissingUpstream: true})
	if err != nil || len(persistedRecs) != 2 {
		t.Fatalf("expected 2 preserved records across restart, got %d err=%v", len(persistedRecs), err)
	}
	for _, r := range persistedRecs {
		if !r.Stale || r.MissingUpstream {
			t.Fatalf("expected stale=true, missing_upstream=false after provider failure: %+v", r)
		}
	}
}
