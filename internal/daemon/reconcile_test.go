package daemon

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"clivpn/internal/ai"
	"clivpn/internal/config"
	"clivpn/internal/notify"
	"clivpn/internal/storage"
	xuisync "clivpn/internal/sync"
)

func TestStartupReconciliationIdempotentAndDeduplicatedAlerts(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "rec.db")
	st, err := storage.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	// Seed legacy token, stale node, and running interrupted lab job.
	if err := st.SetSetting("node_tokens", `{"node-eu":"legacy-tok-abc"}`); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	if err := st.RecordNodeAgentHeartbeat(storage.NodeAgentHeartbeat{
		ID: "node-stale", Online: true, AgentVersion: "v1.10.0", HeartbeatAt: now.Add(-15 * time.Minute),
	}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := st.EnqueueLabResearchJobIdempotent(storage.LabResearchJobRecord{
		JobID: "rjob-interrupted", ProfileID: "p1", ProfileRevision: 1, CoreFamily: "xray",
		Status: "running", CreatedAt: now.Add(-time.Hour), UpdatedAt: now.Add(-time.Hour),
	}); err != nil {
		t.Fatal(err)
	}

	// Mock Telegram endpoint to verify alert deduplication across rapid restarts.
	tgCalls := 0
	tgSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tgCalls++
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer tgSrv.Close()

	cfg := config.Default()
	cfg.Storage.DBPath = dbPath
	cfg.N8N.Enabled = true
	cfg.N8N.TemplateDir = filepath.Join(dir, "n8n")
	cfg.Alerts.Telegram.BotToken = "123456:fake-tg-token-0000000000000000"
	cfg.Alerts.Telegram.ChatID = "42"
	cfg.Alerts.Telegram.APIBaseURL = tgSrv.URL
	cfg.Capability.Enabled = true
	cfgPath := filepath.Join(dir, "config.yaml")
	_ = config.Save(cfgPath, cfg)

	wfSyncs := 0
	notifier := notify.New(cfg.Alerts)
	sum1 := RunStartupReconciliation(context.Background(), cfg, cfgPath, st, nil, nil, "v1.10.0", ReconcileDeps{
		WorkflowSync: func(context.Context) error { wfSyncs++; return nil },
		Notifier:     notifier,
		Now:          func() time.Time { return now },
	})
	if sum1.MigratedLegacyTokens != 1 || sum1.RecoveredLabJobs != 1 || sum1.TemplatesInstalled < 4 || !sum1.WorkflowsReconciled || sum1.SweptNodes != 1 || !sum1.AlertSent {
		t.Fatalf("unexpected first reconcile summary: %+v", sum1)
	}

	// Legacy token immediately usable via hashed lookup.
	if cred, err := st.LookupActiveNodeCredentialByHash(xuisync.HashToken("legacy-tok-abc")); err != nil || cred.NodeID != "node-eu" {
		t.Fatalf("legacy token not migrated cleanly: %+v err=%v", cred, err)
	}

	// Interrupted lab job marked cleanly as interrupted.
	jobs, _ := st.ListLabResearchJobs("interrupted", 5)
	if len(jobs) != 1 || jobs[0].JobID != "rjob-interrupted" {
		t.Fatalf("interrupted lab job not recovered: %+v", jobs)
	}

	// Second restart 30s later: zero duplicate alerts, zero duplicate token migrations, zero template overwrites.
	sum2 := RunStartupReconciliation(context.Background(), cfg, cfgPath, st, nil, nil, "v1.10.0", ReconcileDeps{
		WorkflowSync: func(context.Context) error { wfSyncs++; return nil },
		Notifier:     notifier,
		Now:          func() time.Time { return now.Add(30 * time.Second) },
	})
	if sum2.MigratedLegacyTokens != 0 || sum2.TemplatesInstalled != 0 || sum2.AlertSent {
		t.Fatalf("second restart duplicated work or alert: %+v", sum2)
	}
	if tgCalls != 1 {
		t.Fatalf("expected exactly 1 deduplicated operator alert across restarts, got %d", tgCalls)
	}

	evs, _ := st.ListMaintenanceEvents(10)
	if len(evs) != 2 {
		t.Fatalf("expected 2 maintenance_events entries, got %d", len(evs))
	}
}

func TestPerEntryCapabilityTTLAndDailyDigestClockPersistence(t *testing.T) {
	st, err := storage.Open(filepath.Join(t.TempDir(), "capdigest.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	now := time.Now().UTC()

	// Insert an unexpired fake binary inventory alongside missing panel inventory.
	if err := st.UpsertCoreInventory(storage.CoreInventoryRecord{
		InventoryID: "inv-xray", ComponentKind: "core_binary", CoreFamily: "xray", ComponentName: "xray",
		Version: "v1.0.0", Available: true, DiscoveredAt: now, ExpiresAt: now.Add(12 * time.Hour),
	}); err != nil {
		t.Fatal(err)
	}
	cfg := config.Default()
	cfg.Capability.Enabled = true
	// refreshCapabilityInventory discovers panel even though xray entry is unexpired.
	refreshCapabilityInventory(context.Background(), cfg, st, nil, false)
	invs, _ := st.ListCoreInventory()
	if len(invs) < 2 {
		t.Fatalf("expected panel inventory entry to be recorded independently of unexpired xray: %+v", invs)
	}

	// Offline daily digest runs cleanly, persists ai_reports + ai_last_digest_at, and respects 24h cadence across restarts.
	if !isDailyDigestDue(st, now) {
		t.Fatal("expected initial daily digest due")
	}
	adv := ai.New(ai.Config{Enabled: false, DailyDigest: true}, nil)
	RunAIDigest(context.Background(), adv, st, nil)
	if isDailyDigestDue(st, now.Add(2*time.Hour)) {
		t.Fatal("expected daily digest NOT due 2h after previous run (clock must survive restart)")
	}
	if !isDailyDigestDue(st, now.Add(25*time.Hour)) {
		t.Fatal("expected daily digest due after 25h")
	}
	rep, err := st.LatestAIReport("daily_digest")
	if err != nil || rep.Source != "deterministic_fallback" || rep.SummaryFA == "" {
		t.Fatalf("daily digest not persisted cleanly: %+v err=%v", rep, err)
	}
	var sa ai.StructuredAnalysis
	if err := json.Unmarshal([]byte(rep.ReportJSON), &sa); err != nil || sa.SummaryFA == "" {
		t.Fatalf("persisted daily digest ReportJSON invalid: %v %s", err, rep.ReportJSON)
	}
}
