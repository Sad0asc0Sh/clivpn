# CLIVPN v1.12.4 — Evidence Integrity & Migration Regression Corrections

CLIVPN `v1.12.4` is the Phase 10.4.1 focused regression release on top of `v1.12.3`. It corrects confirmed defects in cohort pagination, capacity sample identity, zero-baseline trend semantics, capacity diagnostics, and snapshot completeness. No live infrastructure, DNS record, inbound configuration, subscription, or user connection was modified.

## Corrections

### 1. CLI Cohort Pagination (`cmd/clivpn`, `internal/learning`)
- Added documented `--cohort-page` (0-based) and `--cohort-page-size` (1..32) flags, validated before use and passed into `SummaryOptions`.
- Aggregate series are bounded separately from cohort pagination; coverage reports total/included/omitted for both.

### 2. Capacity Sample Identity (`internal/storage`, `internal/daemon`)
- Deduplication now uses source identity plus the original observation timestamp.
- Independently collected observations with identical values (for example a constant healthy workload) are preserved.
- Repeated retrieval of the same observation is skipped; a missing timestamp stays missing instead of being fabricated.
- Stale observations remain until explicit pruning; unknown-time rows are never treated as fresh.
- Collection reports attempted, persisted, and skipped counts separately.

### 3. Zero-Baseline Trend Semantics (`internal/learning`, `cmd/clivpn`)
- A zero baseline no longer substitutes an arbitrary 100% relative signal.
- Metric-specific absolute significance thresholds drive direction classification; below-threshold changes are inconclusive.
- Undefined relative changes are displayed explicitly in both text and JSON, alongside the absolute change and threshold.

### 4. Capacity Diagnostics (`internal/daemon`)
- Per-node/per-metric series states (`fresh`, `stale`, `insufficient`) are exposed instead of only counted internally.
- Missing vs insufficient vs stale evidence and database failures remain distinct.

### 5. Snapshot Completeness (`internal/automation`, `internal/xui`)
- All consumers derive completeness from the actual panel observation.
- A malformed node-list response is an explicit error, never an empty single-node inventory, so uncertainty is retained and existing twins are preserved.

## Verification
- Full `go test -race ./...` on Linux: PASS.
- Real n8n 3.4.4 integration with `-race`: PASS.
- Real Xray/sing-box isolated lab runtime: PASS.
- `go build` and `go vet`: PASS. Windows retains only the documented POSIX-semantics test failures.
- No Iranian ISP field evidence is enrolled; no production-readiness, maximum-speed, or zero-downtime claim is made.
