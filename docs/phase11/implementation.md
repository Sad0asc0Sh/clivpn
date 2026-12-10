# CLIVPN Phase 11 — Continuous Performance Intelligence & Closed-Loop Reliability

Baseline: `v1.12.5` (`70860a628917af643113e882f2918a42c0031678`)

This document describes what Phase 11 actually added on top of the baseline audit in
`baseline-audit.md`. It reuses the existing Collector, SQLite store, Performance
Intelligence, Digital Twin, learning, AI supervision, n8n, benchmark, lab, remediation,
and automation components; it does not introduce a parallel reporting subsystem.

## Lifecycle mapping

| Stage | Implementation | Evidence boundary |
| :--- | :--- | :--- |
| Observe | `automation/ReliabilityInput` gathers persisted probe samples, passive 5m windows, host capacity, and prior detector state. `RunCycle` now feeds persisted probe history into the classifier in addition to the one live probe. | Local observations with unresolved attribution are preserved as local observations; ownership is never invented. |
| Detect | `EvaluateReliability` computes 11 bounded signal kinds, advances a persisted hysteresis state machine, and emits candidates only after persistence thresholds. | One noisy sample can never open an incident; absent telemetry advances neither failure nor recovery. |
| Diagnose | Structured AI supervision (`clivpn.diagnosis.v1`) with deterministic fallback; event-driven auto-supervision is opt-in (`ai.auto_supervise`) and deduplicated by diagnosis identity. | AI is advisory: `CanAuthorizeMutation` is always false. |
| Validate | `VerifyPerformanceImprovement` requires fresh, representative, in-scope evidence, separates lab from field, and enforces bounded test traffic and overload protection. | Lab improvement is never field improvement; unmeasured metrics are compared as absent, never as zero. |
| Plan / Authorize | Existing `BuildRecoveryPlanWithProtection`, `SafetyController`, and the new `ValidateProductionMutation` gate. | Ownership, operator authorization, allowlist, fresh evidence, and an independent verifier are mandatory. |
| Execute | Existing transactional DNS/remediation engines with snapshots, CAS revision checks, locks, and read-back. | No arbitrary AI-generated command can reach execution: only predefined action types pass the gate. |
| Verify / Rollback | DNS engine post-switch health verification plus compensating rollback; `RecordRollbackDecision` updates the same decision record. | A recovered DNS change is recorded as *proposed*, never as a verified performance improvement. |
| Learn | `decision_memory` now records incident/diagnosis identity, authorization reference, improvement state, and whether the outcome was independently verified. | Rejected or ineffective actions are suppressed without new evidence. |

## Evidence semantics (Phase 11.1)

- Unknown objective stays `unknown` through inventory, performance, optimizer, and AI.
- Passive throughput is labeled `observed_passive_demand`; `MaxSpeedClaimed=false`.
- Missing latency/loss/throughput serializes as `missing`/`stale` with a nil value, never `0`.
- TCP retransmission and UDP handshake/early-drop quality are distinct; a UDP-only cohort
  reports TCP retransmission as `unsupported`.
- Early disconnects feed the objective confidence (`passive_degraded_early_disconnects`).
- Incomplete measurements cannot produce a `verified_best` route verdict.
- Relative changes always carry absolute values and metric-specific thresholds.
- Capacity freshness is evaluated per node and per metric.
- Internal dependency-graph reconciliation is `DriftOriginInternalReconcile`, not a
  suspected manual operator change.
- Unresolved Digital Twins are matched to local Collector rows with provenance
  `observed_local_unattributed`; `CanMutateAttribution` remains false.

## New persisted state

- `reliability_detector_state` (SQLite): hysteresis residues per signal, so restarts do not
  reset a pending, firing, or recovering incident.
- `decision_memory` additive columns: `incident_id`, `diagnosis_id`, `authorization_ref`,
  `improvement_state`, `outcome_verified`, `rollback_verified`.
- `reliability_snapshot` setting: bounded JSON projection shared with Telegram/CLI.

## Safety invariants preserved

- Shadow mode remains the default; `auto_apply=false` is still forced by configuration
  validation for remediation and optimizer.
- No autonomous production mutation is enabled: `controlled_auto` still requires the
  existing operator authorization, safety guard, allowlist, ownership, and independent
  health verification.
- AI never executes shell commands or configuration; diagnoses map only to predefined
  action types (`diagnostic_only`, DNS failover/restore, approved alternate host).
- Passive measurements from one ISP never authorize a shared live configuration change.
- No deployment or release is performed by this phase.
