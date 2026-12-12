# CLIVPN AII Phase 3 — Live Synchronization & Telegram Intelligence Dashboard

## 1. Objective & Architecture
Phase 3 keeps the authorized infrastructure digital twin (`inbound_digital_twins`), DNS inventory (`discovered_dns_records`), dependency graph (`infra_dependency_edges`), and lightweight service endpoint health continuously synchronized across daemon startup, bounded periodic intervals, and on-demand CLI/Telegram triggers without risking panel/DNS outages or mutating production state.

## 2. Configuration Intervals & Resource Bounds
Implemented in `internal/config/config.go`:
- **3x-ui Inbound & Node Inventory**: `panel.inbound_sync_interval_seconds` (default **60s**, clamped `15s..3600s`), `panel.sync_timeout_seconds` (default **30s**, clamped `5s..120s`), `panel.sync_max_retries` (default **2**, clamped `0..5`).
- **DNS Auto-Discovery**: `dns_manager.discovery_interval_seconds` (default **300s**, clamped `60s..86400s` to protect Cloudflare API rate limits), `dns_manager.prefer_change_events` (default `true`).
- **Lightweight Service Health**: `automation.service_health_interval_seconds` (default **30s**, clamped `10s..3600s`).
- **Concurrency Bound**: `automation.sync_concurrency` (default **2**, clamped `1..4`).

## 3. Synchronization Engine
Implemented in `internal/automation/sync_engine.go` (`SyncCoordinator`), integrated into `internal/automation/runtime.go` and `internal/daemon/{daemon.go,reconcile.go}`:
- **Startup & Restart Reconciliation**: `RunStartupReconciliation` and daemon startup call `MarkInFlightInfraSyncsInterrupted` to clear stale `in_progress` markers without deleting `last_known_good_revision` or `last_success_at`, followed by initial read-only sync passes.
- **Change-Event Processing + Polling Fallback**:
  - Supports upstream change-event feeds (`dnsmanager.ChangeEventProvider` and `xui.Client.CheckChangeEventsContext`) when enabled and a baseline exists; skips unnecessary full scans when zero changes occurred (`sync_mode = "change_events"`).
  - Automatically falls back to bounded full polling (`sync_mode = "polling_fallback"`) when the upstream API (e.g., standard 3x-ui or zone-scoped Cloudflare tokens) lacks event feeds.
- **Reliability Controls**: Single-flight deduplication per scope (`all`, `panel`, `dns`, `health`), bounded worker semaphores, `context.Context` timeouts and shutdown cancellation, exponential backoff with jitter (`addPositiveJitter` / `sleepXUIWithJitter`), and preservation of prior last-known-good snapshots marked `stale` when upstream providers fail.

## 4. Configuration Drift Detection & Safe Attribution
Persisted in `infra_sync_status` and `infra_drift_events` (`internal/storage/infra_sync.go`):
- Detects and records before/after revisions across all 12 infrastructure domains: inbound names (`inbound_renamed`), ports (`inbound_port_changed`), enabled status (`inbound_enable_changed`), protocol/transport metadata (`inbound_protocol_transport_changed`), public hostnames (`inbound_public_hostname_changed`), DNS record additions/removals (`dns_record_added`, `dns_record_removed`), destinations (`dns_destination_changed`), TTL & proxy (`dns_ttl_changed`, `dns_proxy_changed`), ownership (`dns_ownership_changed`), node availability (`node_availability_changed`), certificate status (`certificate_status_changed`), and dependency graph changes (`dependency_added`, `dependency_removed`, `dependency_status_changed`).
- **Actor Attribution Policy**: Records `actor_trustworthy = true` ONLY when corroborated by a recent verified `AutomationOperationRecord` (matching target + revision hash) or `Operation` row; manual external changes leave `actor = ""`, `manual_change_suspected = true`, and `auto_reverted = false` (manual changes never trigger automatic reversal).
- **No hidden drift**: each status row persists `records_observed`, `current_records`, `stale_records`, `pruned_records`, and `drift_detected_count`. A successful sync can still report stale or drift counters; `status=ok` never implies "no drift". Failed/partial panel fetches preserve the previous successful snapshot, revision, cursor, and `last_success_at` instead of marking last-known-good twins stale.

## 5. Upgraded Telegram Intelligence Dashboard & CLI
Implemented in `internal/tgbot/infra_views.go` (linked seamlessly from upgraded `auto:dns`, `auto:inventory`, and `ux:infra` views):
- Displays discovered DNS counts per zone, managed record totals, total/matched/unmatched inbounds, ambiguous associations, stale states, provider/panel connectivity, last successful sync, inbound identities/ports/subdomains/protocol/transport/security, node identity, protection & authorization status, and configuration drift history.
- Authenticated paginated navigation (`infra:*` with <=64-byte callback data tokens and UTF-8/HTML safety): Synchronize now (`infra:sync:now`), Browse zones (`infra:zones:`), Browse records (`infra:records:` / `infra:zr:`), Browse inbounds (`infra:inbounds:`), Inbound details (`infra:d:`), Unmatched resources (`infra:unmatched:`), Ambiguous mappings (`infra:ambiguous:`), Change history (`infra:history:`), and advisory AI diagnostic summary (`infra:ai`).
- CLI additions in `cmd/clivpn/inventory.go`: `clivpn inventory sync [--scope all|panel|dns|health] [--force-full] [--json]` and `clivpn inventory drift [--entity-type ...] [--zone ...] [--json]`.
