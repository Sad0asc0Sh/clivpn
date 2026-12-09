# CLIVPN v1.12.2 — Live Inventory Reconciliation & Telemetry Continuity

CLIVPN `v1.12.2` is a focused Phase 10.2 regression release on top of `v1.12.1`. It corrects confirmed inventory, attribution, telemetry-continuity, and updater-diagnostic defects. No live DNS record, inbound configuration, subscription, firewall rule, or user connection was modified.

## Corrections

### 1. Telemetry Continuity (`internal/daemon`, `internal/collector`)
- Collector metadata coverage is now explicit: `measured_local`, `unresolved_attribution`, `unavailable_locally`, `stale_inventory`.
- Inbounds with unresolved node attribution keep their ports monitored under the independently verified local collector identity and are labeled unresolved; they are no longer silently dropped.
- Measured metadata wins port collisions; coverage changes are logged.
- Node configuration delivery: the local node receives measured and unresolved assignments; remote nodes never receive unresolved ones.

### 2. Scope-Safe Legacy Reconciliation (`internal/storage`, `internal/automation`)
- `inbounds` gains `source_key` and reconciliation is now `ReconcileInbounds(scope, snapshot)`.
- Deletion is limited to the same authoritative source and only for complete snapshots; partial observations, failed sources, and other sources are never deleted.
- Legacy rows are adopted only while a single source exists.
- `UpsertInbounds` is a pure upsert again.

### 3. Authoritative Node Inventory (`internal/xui`, `internal/automation`)
- `NodeAssociation` distinguishes `missing`, explicit `null`, and concrete `value`.
- `null` resolves to the local node only when exactly one node identity can exist; otherwise it stays explicitly unresolved.
- Explicit local/remote node values are distinguished.
- Operator-reviewed `inventory associate --node` can resolve attribution without guessing; identity-preserving reconciliation keeps revision history.

### 4. Endpoint Inventory Completeness (`internal/automation`, `cmd/clivpn`, `internal/tgbot`)
- Diagnostics are classified as `vpn_unbound`, `non_inbound`, `ambiguous`, `stale`, or `unresolved`.
- TXT/MX/NS/SRV records are reported as legitimate non-inbound records, not failed VPN mappings.
- Unknown objectives are counted separately instead of being reported as Speed across the inventory report, AI input, CLI, and Telegram.

### 5. Updater Diagnostics (`internal/updater`)
- GitHub API errors now include GitHub's structured message, remaining rate limit, and reset time.
- Optional `update.token` / `token_env` / `token_file` (env > file > inline) raises the anonymous 60 requests/hour limit.
- Explicit `User-Agent` and GitHub API version headers; tokens are never printed.

## Compatibility
- All migrations are additive (`source_key`, association `node_id`); existing rows, twin revisions, telemetry history, and operator protections are preserved.
- Safety controls, emergency stop, inbound protections, shadow automation mode, and `auto_apply=false` are unchanged.

## Verification
- Full `go test -race ./...` on Linux: PASS.
- Real n8n 3.4.4 integration with `-race`: PASS.
- Real Xray/sing-box isolated lab runtime: PASS.
- Windows host retains only the documented POSIX-semantics test failures; `go build` and `go vet` are clean.
- No Iranian ISP field evidence is enrolled; no production-readiness, maximum-speed, or zero-downtime claim is made.
