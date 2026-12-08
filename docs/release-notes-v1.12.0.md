# CLIVPN v1.12.0 — Live Infrastructure Evidence Integrity

CLIVPN `v1.12.0` delivers AII Phase 10: node-attribution correctness, public-endpoint metadata completeness, explicit objective classification, historical telemetry integrity, capacity history, and honest status reporting. No live infrastructure mutation or autonomous production change is enabled.

## Summary of Changes

### 1. Accurate Node Attribution (`internal/xui`, `internal/automation`, `internal/storage`)
- Reads authoritative panel node metadata (`nodeId`/`node_id`/`node.id`) when the 3x-ui API exposes it.
- Represents unresolved attribution explicitly (`node_id=unresolved`, `node_attribution=unresolved`) instead of assigning `master` to every inbound.
- Preserves historical revisions across node reassignment through a stable, node-independent `identity_key`; reassignment records a `node_reassigned` revision in place.
- Never infers node identity from remarks, flags, tags, or shared ports.

### 2. DNS & Endpoint Inventory Accuracy (`internal/xui`, `internal/automation`, `cmd/clivpn`, `internal/tgbot`)
- Upgrades a metadata-incomplete `/inbounds/list/slim` response with one read-only full-list request; if unavailable, marks the twin `metadata_incomplete` rather than pretending fields are empty.
- Adds `InventoryDiagnostic` explanations and `clivpn inventory diagnose`.
- Adds operator-reviewed explicit associations (`inventory_associations`, `inventory associate|associations|unassociate`). They are inventory evidence only and never grant authorization.
- Keeps listener address/port, public endpoint, certificate identity, transport metadata, DNS identity, ownership, and authorization distinct.

### 3. Explicit Objective Classification (`internal/optimizer`, `internal/automation`, `internal/storage`)
- `ClassifyPurpose` returns explicit `unknown` when no operator override or `G`/`G<n>` marker exists.
- Adds validated `optimizer.objective_overrides` (max 100 entries, `speed|gaming`).
- Storage no longer substitutes `speed` for an empty objective; performance intelligence handles unknown explicitly instead of ranking it as Speed.
- Legacy optimizer preview keeps the historical heuristic for backward compatibility.

### 4. Historical Evidence Integrity (`internal/learning`)
- Passive windows are resource-level (one inbound identity each); aggregation is explicit and separate.
- Configuration revisions are resolved from measurement-time history, never applied backwards from the current inventory.
- Composition changes are reported as `sample_composition_changed`, not configuration drift; mixed/unknown revisions produce uncertainty rather than a false shift.
- Passive telemetry no longer assumes `objective=speed`.
- Deterministic bounded window selection.

### 5. Capacity & Decision Evidence (`internal/storage`, `internal/daemon`, `cmd/clivpn`)
- Adds `node_capacity_samples` management-plane history, recorded by the daemon and pruned after 30 days; missing metrics stay `NULL`.
- Separates decision-evidence freshness, passive telemetry, active benchmark evidence, capacity availability, and database read errors.
- Empty decision history no longer implies missing telemetry.

### 6. Honest Status Reporting (`internal/tgbot`)
- Removes remaining ignored database errors in Milestone-5 views (menu, DNS, n8n, audit) and infrastructure/benchmark views; a failed query is reported instead of rendering a successful zero.
- n8n views report succeeded/failed/running execution counts separately.

## Compatibility & Upgrade Notes
- All migrations are additive (`ALTER TABLE ... ADD COLUMN`, `CREATE TABLE IF NOT EXISTS`); existing rows and legacy remediation records are preserved.
- `identity_key` is backfilled from `panel_id|inbound_id`; existing twin keys remain stable.
- Existing `PurposeTitle` callers keep their historical behavior; only authoritative inventory/telemetry paths use the strict classifier.
- Back up `clivpn.db`, `snapshot.key`, and `config.yaml` together before upgrading.

## Known Limitations
- No Iranian ISP field evidence is enrolled; no claim of maximum speed, zero downtime, or verified DPI improvement is made.
- The 3x-ui API may not expose inbound-to-node association at all; until it does (or per-node credentials/operator mappings are provided) attribution remains explicitly unresolved.
- Live Cloudflare DNS, live 3x-ui/MCP, and production-host validation remain operator tasks; see `docs/aii/live-validation.md`.
