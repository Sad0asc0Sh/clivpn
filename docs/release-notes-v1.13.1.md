# CLIVPN v1.13.1 — Inbound Lifecycle Integrity: Tombstones, Separated Counts, Honest Sync Status

CLIVPN `v1.13.1` is a targeted bug-fix release for a real inventory-integrity defect: operators could see a misleading inbound count (notably a distinct display-name count such as 14) instead of the number of current x-ui inbound identities, while the subscription showed fewer configs. The subscription output itself is unchanged and correct: x-ui decides links by `enable` and `exclude_from_sub`; CliVPN now reports those reasons explicitly instead of guessing.

No live x-ui configuration is modified by this release. Synchronization remains read-only against the panel. No inbound is enabled, no `exclude_from_sub` flag is changed, and no subscription link is created, removed, or reordered.

## Root cause (what was wrong)

1. **Legacy inbound rows were never retired.** In `internal/storage/storage.go`, `ReconcileInbounds` only deleted claims belonging to the reconciling `source_key` and hard-deleted the row only when no other claim remained. Rows written before source-scoped reconciliation (`source_key=''`) and rows belonging to an older source key (for example after a panel URL change altered `PanelIdentity`) stayed current forever. Those are the stale records previously misread as current inventory.
2. **`Inbounds()` returned every row**, so UI, the subscription matcher, and monitoring consumed tombstones as if they were live inbounds.
3. **“Current” digital-twin queries ignored the stale flag.** `ListInboundDigitalTwins(IncludeStale:false)` filtered only `present_upstream=1`; after a panel failure `MarkPanelTwinsStale` set `stale=1` but left `present_upstream=1`, so last-known-bad twins looked current.
4. **Failed/partial syncs looked like deletions.** Login/list failures marked last-known-good twins stale, implying upstream removal without evidence.
5. **`infra_sync_status` hid drift.** It recorded only `records_observed`; current, stale, and pruned counts were not separated, and the change-event no-op path recorded all rows (including tombstones) as “observed”. A status of `ok` could therefore hide unresolved drift.

## What changed

### Inbound lifecycle in storage (`internal/storage`)

- Additive, idempotent migration adds `stale`, `stale_since`, `stale_reason`, and `last_seen_at` to `inbounds` (with `idx_inbounds_current`), subscription fields to `inbound_digital_twins`, and separated counters to `infra_sync_status`. Existing rows are preserved.
- `ReconcileInbounds` no longer hard-deletes. Rows without fresh evidence become tombstones with a reason: `missing_upstream`, `superseded` (same inbound ID current under another node attribution), `orphaned_claim`, or `legacy_unverified`. `Inbounds()` returns current rows only; `InboundsIncludingStale()` is diagnostics-only.
- Legacy adoption is blocked only by another **panel** source; node-agent sources are monitoring evidence, not configuration authority, and no longer block adoption or tombstoning.
- Claims older than the 7-day retention window (`DefaultInboundClaimRetention`, overridable via `InboundReconcileScope.StaleAfter`) are retired; fresher claims keep rows current. Re-running the same snapshot is idempotent and preserves `stale_since`.
- `PreviewInboundReconcile` runs the real reconciliation inside a rolled-back transaction for dry-run previews.
- `backupBeforeLifecycleMigration` creates `<db>.pre-lifecycle.bak` via `VACUUM INTO` before the first lifecycle migration of an existing database; the backup is never overwritten.

### Subscription eligibility and client evidence

- The x-ui parser now reads `exclude_from_sub` / `excludeFromSub` (top-level or inside `settings`) **only when the panel actually sends it**, accepting bool / 0-1 number / string shapes. Absence stays explicitly unknown (`ExcludeFromSubKnown=false`); it is never guessed as false.
- A twin is `SubEligible` only when `enable=true` and exclusion is known false. Otherwise `SubExclusionReason` is `disabled`, `excluded`, or `eligibility_unknown`.
- Client evidence remains aggregate per-inbound (`client_count` / `active_client_count`); no credential, UUID, or `client_inbounds` detail is persisted. Unique-client counts across inbounds are not claimed.

### Sync status honesty (`internal/automation`, `internal/storage`)

- `infra_sync_status` now persists `records_observed` (upstream snapshot size), `current_records`, `stale_records`, `pruned_records`, and `drift_detected_count`. Panel summaries read `inbounds=<observed> current=<n> stale=<n> total=<n> nodes=<n>`.
- `status=ok` no longer implies “no drift”: stale and drift counters are always visible in CLI/Telegram/API output.
- Login/list failures preserve the last-known-good snapshot (revision, cursor, summary, `last_success_at`) and report `unavailable`/`degraded` in sync status instead of marking twins stale. A partial snapshot (offline panel node) still never retires rows.
- Change-event no-op syncs report current/tombstone identity counts instead of counting tombstones as observed.

### Separated counts in API and UI

Reports and views now separate, instead of mixing:

- raw inventory records (`total`),
- current confirmed inbounds (`current`),
- stale/archived tombstones (`stale`, with reasons),
- distinct display names (`unique_names`, and duplicate-name rows) — display metrics only, never identity,
- subscription-eligible inbounds (`sub_eligible`), excluded (`sub_excluded`), disabled, and `sub_unknown`,
- per-inbound client attachments.

Identity is the stable panel-scoped inbound ID, never `remark`, `tag`, port, or display name. Duplicate names and emoji are safe; the same inbound ID/port on different nodes is never merged.

## Migration, dry-run, and rollback

See `docs/aii/inbound-lifecycle-migration.md`. In short:

```text
# Preview what would be tombstoned (no writes):
clivpn inventory sync --scope panel --dry-run

# Apply:
clivpn inventory sync --scope panel
clivpn inventory status
```

Rollback is restoring `<db-path>.pre-lifecycle.bak` (stop service, replace DB, remove `-wal`/`-shm`, start service), or dropping the additive columns in place. A downgraded binary ignores the new columns.

This release never changes x-ui `enable`, `exclude_from_sub`, ports, protocols, transports, security, stream settings, credentials, or `client_inbounds`.

## Verification

Regression coverage added for: 20-record/15-current/5-stale fixtures with 14 distinct display names and 5 subscription-eligible inbounds; stale rows absent from current UI/counts; idempotent double sync; delete-then-restore preserving revision history, frozen state, and client aggregates; remark/emoji/duplicate-name safety; same ID+port on different nodes; zero panel writes; dry-run producing no inventory/status/twin writes; backup creation; and sync status exposing stale/pruned/drift counters.

Local verification for this release (Windows):

- `go test ./internal/storage ./internal/xui ./internal/tgbot ./cmd/clivpn ./internal/daemon` — PASS
- `go test ./internal/subproxy ./internal/benchmark/evidence` — PASS
- `go build ./...` — PASS
- `go vet` on changed packages — PASS

The full suite (`go test ./...`) retains only pre-existing environment failures unrelated to this change (real Iranian ISP field fixtures, Windows-specific `capability`/`config`/`lab` paths, and file-mode expectations in `remediate`). Linux CI is the authoritative gate.

## Operator summary

After the next successful panel sync, inventory should read unambiguously, for example:

```text
15 current inbounds; 5 subscription-eligible; 7 disabled; 3 excluded; 5 archived/stale records
```

The distinct-name metric (14 in the reported case) remains available only as a display metric and is never presented as the number of usable inbounds.
