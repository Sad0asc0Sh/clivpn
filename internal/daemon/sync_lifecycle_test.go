package daemon

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"clivpn/internal/config"
	"clivpn/internal/storage"
)

func TestStartupReconciliationRecoversInFlightInfraSyncAndPreservesLKG(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "daemon-p3-reconcile.db")
	st, err := storage.Open(dbPath)
	if err != nil {
		t.Fatalf("storage.Open: %v", err)
	}
	defer st.Close()

	now := time.Date(2026, 12, 8, 20, 0, 0, 0, time.UTC)
	if err := st.FinishInfraSyncSuccess(storage.InfraSyncStatusRecord{
		TargetKey:             "dns:cloudflare",
		TargetType:            storage.InfraSyncTargetDNS,
		ProviderName:          "cloudflare",
		SyncMode:              "polling_fallback",
		Status:                storage.InfraSyncStatusOK,
		RecordsObserved:       42,
		LastKnownGoodRevision: "lkg-rev-42",
		LastKnownGoodSummary:  "zones=2 records=42",
		LastAttemptAt:         now.Add(-5 * time.Minute),
		LastSuccessAt:         now.Add(-5 * time.Minute),
		UpdatedAt:             now.Add(-5 * time.Minute),
	}); err != nil {
		t.Fatal(err)
	}
	// Simulate crash mid-sync leaving in_progress=1.
	if err := st.BeginInfraSyncAttempt("dns:cloudflare", storage.InfraSyncTargetDNS, "cloudflare", "DNS cloudflare", "periodic", now.Add(-1*time.Minute)); err != nil {
		t.Fatal(err)
	}

	cfg := config.Default()
	sum := RunStartupReconciliation(context.Background(), cfg, "", st, nil, nil, "v1.10.0", ReconcileDeps{
		Now: func() time.Time { return now },
	})
	if sum.RecoveredInFlightSync != 1 {
		t.Fatalf("expected RecoveredInFlightSync=1 on startup reconciliation, got %+v", sum)
	}
	got, ok, err := st.GetInfraSyncStatus("dns:cloudflare")
	if err != nil || !ok {
		t.Fatalf("GetInfraSyncStatus failed: ok=%v err=%v", ok, err)
	}
	if got.InProgress || got.Status != storage.InfraSyncStatusInterrupted {
		t.Fatalf("expected interrupted non-inflight status after restart, got %+v", got)
	}
	if got.LastKnownGoodRevision != "lkg-rev-42" || got.LastSuccessAt.IsZero() {
		t.Fatalf("startup reconciliation must preserve LKG snapshot & last_success_at, got %+v", got)
	}
}
