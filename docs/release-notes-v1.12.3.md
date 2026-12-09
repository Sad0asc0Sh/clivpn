# CLIVPN v1.12.3 — Final Reporting & Evidence Integrity

CLIVPN `v1.12.3` is the Phase 10.3 scoped review release on top of `v1.12.2`. It closes the remaining reporting, capacity-diagnostics, attribution-lifecycle, and reconciliation-safety gaps. No production DNS, inbound configuration, subscription, firewall setting, or user connection was modified.

## Corrections

### 1. Learning Coverage (`internal/learning`, `internal/ai`)
- Added deterministic cohort pagination and accounting: total, included, omitted, page, page size, and selection criteria.
- Omitted cohorts are not represented as missing measurements; AI payloads stay bounded.
- Coverage is exposed in the AI decision-memory summary.

### 2. Capacity Collection Diagnostics (`internal/daemon`, `internal/storage`)
- `recordCapacityHistory` now reports performance-report, sample-persistence, and pruning failures instead of discarding them.
- Missing metrics, stale observations, and database failures are distinct diagnostic states.
- Bounded capacity queries keep the newest samples and return them oldest-first.

### 3. Monitoring Evidence Integrity (`internal/collector`, `internal/storage`, `internal/learning`, `internal/ai`)
- Inbound attribution now survives the full lifecycle: collector metadata → route key → storage bucket → `route_metrics_5m.attribution` → aggregated cells and passive windows → learning windows → AI route summaries.
- Conservative merge semantics mean an unresolved observation can never be upgraded to measured ownership.
- The local collector node remains an independently measured fact, separate from inventory attribution.

### 4. Reconciliation Safety (`internal/storage`, `internal/automation`)
- Added `inbound_claims`: a shared `(id, node_id)` row survives while any independent source still claims it.
- Snapshot completeness is derived from the actual panel observation (all panel nodes online), never assumed unconditionally; partial snapshots never retire rows.

### 5. DNS Reporting Consistency (`cmd/clivpn`, `internal/automation`)
- Inventory status now labels discovery, registry reconciliation, graph association, and authorized resources separately.
- `graph_verified` is explicitly not verified service ownership.
- Unknown objectives are counted separately; non-inbound records and unresolved associations remain accurately classified.

## Compatibility
- Additive schema only: `inbound_claims` table and `route_metrics_5m.attribution` column. Existing rows, twin revisions, telemetry history, and operator protections are preserved.
- Safety controls, emergency stop, protections, shadow automation mode, and `auto_apply=false` are unchanged.

## Verification
- Full `go test -race ./...` on Linux: PASS.
- Real n8n 3.4.4 integration with `-race`: PASS.
- Real Xray/sing-box isolated lab runtime: PASS.
- `go build` and `go vet`: PASS. Windows retains only the documented POSIX-semantics test failures.
- No Iranian ISP field evidence is enrolled; no production-readiness, maximum-speed, or zero-downtime claim is made.
