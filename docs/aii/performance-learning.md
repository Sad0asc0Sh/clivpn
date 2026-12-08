# CLIVPN AII Phase 8 — Continuous Performance Learning & Decision Memory

Phase 8 adds persistent, evidence-based operational learning on top of the Phase 7 AI supervisor and the Phase 4 performance intelligence system. It is strictly read-only with respect to infrastructure and never promotes a production setting by itself.

## Decision Memory

`internal/storage/decision_memory.go` adds the additive `decision_memory` table (idempotent `CREATE TABLE IF NOT EXISTS`; no existing table is rewritten). One row records:

| Field | Content |
| :--- | :--- |
| Resource identity | `resource_kind` + internal stable `resource_key` (node/inbound or service). |
| Configuration revision | Observed/before revision of the twin, endpoint, or remediation operation. |
| Measurement scope | `service_endpoint` or `inbound_listener`. |
| ISP cohort | Canonical comma-separated cohort derived from the incident ISP scope. |
| Performance objective | Effective operator objective (`speed`, `gaming`, `balanced`). |
| Baseline observations | Aggregate JSON: incident category/severity, confirmation count, ICMP-only flag, evidence-ref count, evidence expiry, policy mode. |
| Proposed change | Typed action from the deterministic plan or remediation operation. |
| Validation results | Policy eligibility, rejection reason, risk, target hostname, verification/rollback requirements, lifecycle stage, lab/authorization presence. |
| Actual execution outcome | Automation or remediation state. |
| Post-change observations | DNS read-back, service health, revision match, restored-revision presence. |
| Reliability impact | `verified_healthy`, `rollback_required`, `rolled_back_verified`, `unverified_*`. |
| Rollback outcome | Verified/unverified rollback or rollback-required. |
| Evidence quality | `verified`, `unverified`, `stale`, `missing`. |
| Operator decision | `approved`, `rejected`, `pending`, `system` (no operator identity is stored). |
| Decision timestamp | Stable per episode; creation time is preserved across syncs. |

`learning.SyncDecisionMemory` is an **idempotent projection** of the authoritative `recovery_plans`, `automation_operations`, and `remediation_log` ledgers. Stable `dec-<hash>` IDs mean a database restart or repeated run updates the same rows instead of duplicating history. Secrets, actor names, client identifiers, raw record contents, and subscription URLs are never stored.

Sync runs at daemon startup, every ten minutes, before an explicit AI supervision request, and from `clivpn learning`.

## Learning Engine (`internal/learning`)

All analysis is deterministic and pure:

- **Comparable windows** (`CompareWindows`): converts aggregate windows into `optimizer.Measurement` values and reuses the full `optimizer.Evaluate` hard-gate contract: matching workload, source, ASN, node/inbound, protocol/transport/security and configuration revision; pairing skew; freshness; minimum samples; separate download/upload gains; success-rate floor and regression; direction and P95 latency regression. Missing metrics stay missing (never coerced to zero). A speed gain never overrides a reliability regression.
- **Noise separation**: the coefficient of variation across repeated sub-windows is compared to a documented noise band; repeated disagreement yields `noisy`, not `improved`.
- **Long-term deterioration**: Theil-Sen median slope, pairwise monotonicity, and dispersion over the latest configuration-revision segment. Too few windows or high dispersion yields `inconclusive`.
- **Capacity trends**: `ForecastCapacity` uses a robust local slope, reports a quartile-based day range, caps the confidence horizon, and always documents assumptions (linear local trend, constant capacity/workload, comparable observations, no causal claim).
- **Changing infrastructure**: step changes in revision, success rate, retransmission, throughput, ISP/objective/workload are reported as observed shifts with an explicitly unknown cause.
- **Recurring versus temporary**: a fault is recurring only when occurrences span distinct days or windows; a burst in one window stays temporary noise.
- **Previous recommendations**: `AnalyzeDecisionMemory` classifies every remembered decision into improved-verified, improved-unverified, regressed, ineffective, rolled-back, rejected, pending, or unverified; aggregates per ISP/objective cohort and per action; flags repeatedly rejected recommendations and ineffective actions; and computes rollback frequency.
- **Evidence sufficiency & uncertainty**: every trend carries monotonicity, dispersion, window count, and an uncertainty note; every comparison carries optimizer caveats; every forecast carries assumptions and a range.

No output infers causation from correlation: `CausalityNotEstablished` is attached to comparisons, trends, forecasts, and shifts.

## Optimization Boundaries (`ReviewOptimizationProposal`)

A proposal is blocked when it:

- sacrifices connection reliability for peak speed,
- introduces a synthetic user bandwidth limit,
- is unbounded or exceeds the 120-minute experiment ceiling,
- targets protected configuration/inbounds or changes operator policy,
- lacks evidence references, a configuration revision, or resource identity.

`DeploymentAuthorized` is always `false`. `RequiresOperatorAuthorization` is always `true`, and the only execution path is `remediate.Engine`. Lab evidence is required before promotion; the existing isolated lab remains the place to evaluate supported changes.

## AI Integration

`ai.SupervisionContext.DecisionMemory` receives a compact summary: decision counts, verified/unverified improvements, regressions, ineffective and rejected changes, repeated rejections, rollback frequency, cohorts, action effectiveness, trends, recurring issues, capacity forecasts with assumptions, observed shifts, uncertainty, and missing evidence.

Decision memory also contributes opaque `decision` evidence items carrying only a verified flag and normalized outcome. The Phase 7 validator now:

- requires a remediation recommendation to cite a verified prior outcome when one is available,
- rejects self-modification claims (changing the AI's own policy, permissions, prompt, or safety controls),
- keeps rejecting unknown actions, fabricated IDs, stale evidence, contradictions, and unsupported claims.

The AI still has no field or action capable of changing policy, permissions, prompts, or safety controls.

## Reporting

`clivpn learning <summary|decisions|trends|forecast|sync>` exposes:

- performance trends per ISP cohort,
- previous decision effectiveness and verified improvement history,
- rejected recommendations and repeated rejections,
- rollback frequency and verified rollbacks,
- uncertainty and missing evidence,
- resource capacity forecasts with documented assumptions,
- observed infrastructure shifts.

The same summary is embedded in the AI digest/supervision input, and `ai_reports` continues to archive advisory output.

## Acceptance Coverage

Tests cover noisy measurements, conflicting observations, missing history, misleading peak values, repeated failures, database restarts, outdated configuration revisions, invalid comparisons, and promotion-boundary bypass attempts:

- `internal/learning/learning_test.go`
- `internal/learning/memory_test.go`
- `internal/storage/decision_memory_test.go`
- `internal/ai/supervision_test.go` (decision evidence, self-modification)
- `internal/automation/supervision_test.go` (decision summary in AI input)
- `cmd/clivpn/learning_test.go`

## Files

- `internal/storage/decision_memory.go`
- `internal/learning/learning.go`, `trends.go`, `memory.go`, `summary.go`, `boundaries.go`, `passive.go`
- `internal/ai/supervision.go` (decision summary, decision evidence, new validation rules)
- `internal/automation/ai_supervision_input.go`, `internal/automation/supervision.go`
- `internal/daemon/daemon.go` (periodic idempotent sync)
- `cmd/clivpn/learning.go`, `cmd/clivpn/main.go`
