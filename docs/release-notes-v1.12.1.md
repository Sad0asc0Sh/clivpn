# CLIVPN v1.12.1 — Evidence Integrity & Migration Regression Corrections

CLIVPN `v1.12.1` is a focused Phase 10.1 regression release on top of `v1.12.0`. It corrects confirmed defects only; no live infrastructure, DNS record, inbound configuration, or user connection was modified.

## Corrections

### 1. Legacy Inbound Attribution Reconciliation (`internal/storage`)
- `inbounds` is keyed by `(id, node_id)`. A node-attribution change previously left the obsolete row behind indefinitely.
- `UpsertInbounds` now reconciles the inbound IDs present in the batch: obsolete attribution rows for those IDs are removed, while inbound IDs not observed in the batch and genuine duplicate IDs observed together for different nodes are preserved.
- Added a sanitized pre-Phase-10 database fixture test proving migration preserves legacy inventory and unrelated settings, removes only the obsolete attribution, keeps genuine duplicates, and never deletes unobserved inbounds.
- Historical twin revisions and operator protections live in separate tables and remain untouched.

### 2. Learning Cohort Isolation (`internal/learning`)
- Analytical series are now grouped by the full cohort key `resource|ISP|objective|workload`, so the same inbound observed through multiple ISPs is never compared as one series.
- Added a regression test with one inbound appearing in both MCI and Irancell cohorts.
- Configuration revisions bound from history are explicitly reported as observed history, not proof of the live configuration at measurement time.

### 3. Capacity Forecast Integrity (`internal/learning`, `internal/storage`, `cmd/clivpn`)
- Capacity samples are separated per node and per metric (host CPU, memory pressure, network utilization, available headroom, observed demand).
- A forecast is generated only from at least three comparable points of one node/metric series.
- Observed demand never invents a maximum capacity, and host resource headroom is explicitly not user connection speed.
- Bounded capacity history queries now keep the newest samples (returned oldest-first) instead of dropping recent evidence.

### 4. Integration Reporting Regression Test (`internal/automation`)
- Added an explicit test that n8n execution outcomes are reported as succeeded/failed/running counts, not only a total.

## Compatibility
- No schema migration is added in this release; it builds on the additive Phase 10 schema.
- Existing behavior, safety controls, operator protections, emergency stop, shadow automation mode, and `auto_apply=false` are unchanged.

## Verification
- Full `go test -race ./...` on Linux: PASS.
- n8n real-container integration (`-race -tags=n8nintegration`): PASS.
- Real Xray/sing-box lab runtime: PASS.
- Windows host retains only the documented POSIX-semantics test failures.
