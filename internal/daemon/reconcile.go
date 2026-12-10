package daemon

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"clivpn/internal/automation"
	"clivpn/internal/config"
	"clivpn/internal/lifecycle"
	"clivpn/internal/mcp"
	"clivpn/internal/notify"
	"clivpn/internal/orchestration"
	"clivpn/internal/storage"
	xuisync "clivpn/internal/sync"
)

// ReconcileDeps allows daemon and unit tests to inject workflow sync or notifier hooks.
type ReconcileDeps struct {
	WorkflowSync func(ctx context.Context) error
	Notifier     *notify.Notifier
	Now          func() time.Time
}

// ReconcileSummary captures what routine startup reconciliation verified or healed.
type ReconcileSummary struct {
	MigratedLegacyTokens  int      `json:"migrated_legacy_tokens"`
	RecoveredInFlightSync int64    `json:"recovered_inflight_sync"`
	RecoveredOutbox       int64    `json:"recovered_outbox"`
	RecoveredLabJobs      int64    `json:"recovered_lab_jobs"`
	SyncedMode            bool     `json:"synced_mode"`
	TemplatesInstalled    int      `json:"templates_installed"`
	WorkflowsReconciled   bool     `json:"workflows_reconciled"`
	CapabilitiesRefreshed bool     `json:"capabilities_refreshed"`
	SweptNodes            int      `json:"swept_nodes"`
	ActionRequired        []string `json:"action_required,omitempty"`
	AlertSent             bool     `json:"alert_sent"`
}

const (
	settingReconcileLastAlertKey = "reconcile_last_alert_key"
	settingReconcileLastAlertAt  = "reconcile_last_alert_at"
	reconcileAlertCooldown       = 6 * time.Hour
)

// RunStartupReconciliation executes routine, idempotent, non-destructive
// startup convergence on Panel boot/restart under a single-writer lease.
// It never installs OS dependencies, downloads binaries, recreates healthy
// containers, or rewrites valid config needlessly.
func RunStartupReconciliation(
	ctx context.Context,
	cfg *config.Config,
	cfgPath string,
	store *storage.Store,
	orch *automation.Orchestrator,
	mcpClient *mcp.Client,
	panelVersion string,
	deps ReconcileDeps,
) ReconcileSummary {
	var sum ReconcileSummary
	if cfg == nil || store == nil {
		return sum
	}
	now := time.Now().UTC()
	if deps.Now != nil {
		now = deps.Now().UTC()
	}

	host, _ := os.Hostname()
	holder := fmt.Sprintf("daemon:%s:%d", host, os.Getpid())
	acquired, _, err := store.AcquireCoordinationLease(storage.CoordinationLease{
		Name:        "lifecycle:startup-reconcile",
		Holder:      holder,
		AcquiredAt:  now,
		HeartbeatAt: now,
		ExpiresAt:   now.Add(2 * time.Minute),
	}, now)
	if err == nil && !acquired {
		return sum
	}
	if err == nil {
		defer func() { _ = store.ReleaseCoordinationLease("lifecycle:startup-reconcile", holder) }()
	}

	// 1. Migrate any legacy plaintext node_tokens into hashed node_credentials.
	if n, merr := MigrateLegacyNodeTokens(store); merr == nil {
		sum.MigratedLegacyTokens = n
	}

	// 2. Recover interrupted in-flight infrastructure syncs, outbox dispatches, and lab jobs.
	if n, serr := store.MarkInFlightInfraSyncsInterrupted(now); serr == nil {
		sum.RecoveredInFlightSync = n
	}
	if cfg.N8N.Enabled {
		if n, rerr := store.RecoverStuckOutbox(now, 5*time.Minute); rerr == nil {
			sum.RecoveredOutbox = n
		}
	}
	if n, lerr := store.RecoverInterruptedLabJobs(now); lerr == nil {
		sum.RecoveredLabJobs = n
	}

	// 3. Reconcile automation mode drift (SQLite authoritative) when orchestrator available.
	if orch != nil {
		ms := orch.ModeState()
		if ms.Mismatch || ms.AuthorizationRevoked {
			if _, serr := orch.SyncModeToConfig("daemon-startup-reconcile"); serr == nil {
				sum.SyncedMode = true
			}
		}
	}

	// 4. Non-destructive n8n template & workflow reconciliation (only if enabled and missing/drifted).
	if cfg.N8N.Enabled {
		tplDir := strings.TrimSpace(cfg.N8N.TemplateDir)
		if tplDir == "" && cfgPath != "" {
			tplDir = filepath.Join(filepath.Dir(cfgPath), "n8n")
		}
		if tplDir != "" && !orchestration.HasAllBundledTemplates(tplDir) {
			if tres, ierr := orchestration.InstallBundledTemplates(tplDir, false); ierr == nil {
				sum.TemplatesInstalled = len(tres.Written)
				cfg.N8N.TemplateDir = tplDir
			}
		}
		needsWorkflowSync := false
		if wfs, werr := store.ListN8NInstalledWorkflows(); werr != nil || len(wfs) < 4 {
			needsWorkflowSync = true
		} else {
			for _, wf := range wfs {
				if !wf.Published {
					needsWorkflowSync = true
					break
				}
			}
		}
		if !needsWorkflowSync {
			if sr, serr := store.LatestSetupRun(); serr == nil && sr.State == lifecycle.StateFailed {
				needsWorkflowSync = true
			}
		}
		if needsWorkflowSync {
			if deps.WorkflowSync != nil {
				if deps.WorkflowSync(ctx) == nil {
					sum.WorkflowsReconciled = true
				}
			} else if isN8NHealthzOK(ctx, cfg.N8N.BaseURL) {
				if mgr, merr := orchestration.NewWorkflowManager(cfg.N8N, nil); merr == nil {
					rctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
					rep := orchestration.RunSetup(rctx, cfg.N8N, store, mgr, orchestration.SetupOptions{
						Install:           true,
						Actor:             "daemon-startup-reconcile",
						RegistrationWait:  15 * time.Second,
						ReadyWait:         30 * time.Second,
						SkipCallbackProbe: true,
						WorkflowRetries:   2,
						WorkflowTimeout:   45 * time.Second,
					})
					cancel()
					sum.WorkflowsReconciled = rep.OK
				}
			}
		}
	}

	// 5. Refresh missing or expired capability inventory entries without discarding fresh ones.
	if cfg.Capability.Enabled {
		refreshCapabilityInventory(ctx, cfg, store, mcpClient, false)
		sum.CapabilitiesRefreshed = true
	}

	// 6. Sweep stale/incompatible node agents cleanly on startup.
	if swept, serr := store.SweepStaleNodesWithPolicy(now, cfg.Panel.NodeID, storage.NodeStaleThreshold, xuisync.DefaultMinCompatibleNodeVersion); serr == nil {
		sum.SweptNodes = swept
	}

	// 7. Record truthful maintenance event.
	summaryText := fmt.Sprintf("startup reconcile: migrated=%d inflight_sync=%d outbox=%d lab=%d workflows_reconciled=%v swept=%d",
		sum.MigratedLegacyTokens, sum.RecoveredInFlightSync, sum.RecoveredOutbox, sum.RecoveredLabJobs, sum.WorkflowsReconciled, sum.SweptNodes)
	_ = store.RecordMaintenanceEvent(storage.MaintenanceEventRecord{
		Timestamp: now,
		Kind:      "startup_reconcile",
		Target:    cfg.Mode,
		Status:    "ok",
		Summary:   summaryText,
	})

	// 8. Notify operator ONLY when action is genuinely required, deduplicated across restarts.
	health := lifecycle.EvaluatePlatformHealth(cfg, store, panelVersion, now)
	for _, ch := range health.Components {
		if ch.State == lifecycle.StateDegraded || ch.State == lifecycle.StateFailed {
			sum.ActionRequired = append(sum.ActionRequired, fmt.Sprintf("%s (%s): %s", ch.Name, ch.State, ch.Detail))
		}
	}
	if len(sum.ActionRequired) > 0 && deps.Notifier != nil && deps.Notifier.Configured() {
		rawKey, _ := json.Marshal(sum.ActionRequired)
		kh := sha256.Sum256(rawKey)
		alertKey := hex.EncodeToString(kh[:12])
		prevKey, _ := store.Setting(settingReconcileLastAlertKey)
		prevAtRaw, _ := store.Setting(settingReconcileLastAlertAt)
		var prevAt time.Time
		if prevAtRaw != "" {
			prevAt, _ = time.Parse(time.RFC3339, prevAtRaw)
		}
		if prevKey != alertKey || prevAt.IsZero() || now.Sub(prevAt) >= reconcileAlertCooldown {
			msg := fmt.Sprintf("هشدار وضعیت CLIVPN (%s):\n• %s\nبرای بررسی: clivpn setup --status",
				panelVersion, strings.Join(sum.ActionRequired, "\n• "))
			for _, res := range deps.Notifier.SendText(msg) {
				if res.OK {
					sum.AlertSent = true
					break
				}
			}
			_ = store.SetSetting(settingReconcileLastAlertKey, alertKey)
			_ = store.SetSetting(settingReconcileLastAlertAt, now.Format(time.RFC3339))
		}
	}
	return sum
}

func isN8NHealthzOK(ctx context.Context, baseURL string) bool {
	baseURL = strings.TrimRight(strings.TrimSpace(baseURL), "/")
	if baseURL == "" {
		return false
	}
	hctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(hctx, http.MethodGet, baseURL+"/healthz", nil)
	if err != nil {
		return false
	}
	resp, err := (&http.Client{Timeout: 3 * time.Second}).Do(req)
	if err != nil {
		return false
	}
	resp.Body.Close()
	return resp.StatusCode == http.StatusOK
}
