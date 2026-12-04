# Adaptive Inbound Optimizer (AIO) — staged design

Baseline: main b8fe57bd52062c067ac8ee630d318727798518f2 (v1.3.0 commit).
This first increment adds an offline quality comparator only. No daemon integration,
configuration writes, DNS updates, subscription publication, or AI execution.
No claim of real ISP performance improvement is made.

## Implementation status

| Phase | Status | Reference |
|---|---|---|
| Phase 1: offline comparator | IMPLEMENTED in v1.4.0 | `internal/optimizer/`, `docs/aio-milestone-1.md` |
| Phase 2: remediation safety prerequisites | IMPLEMENTED in v1.4.0 | `internal/remediate/`, `docs/remediation-safety.md`, `docs/recovery-runbook.md` |
| Phase 3: measurement and shadow mode | NOT IMPLEMENTED | — |
| Phase 4: isolated validation and rollout | NOT IMPLEMENTED | — |
| Phase 5: orchestration and audit | NOT IMPLEMENTED | — |

Phase 2 below describes prerequisites that v1.4.0 now provides. The remaining
phases are design intent, not implemented behaviour. Autonomous production
optimization remains disabled: `optimizer.auto_apply` is forced `false` at
config load time.

## Design constraints
- Reuse collector, analyzer, geoip, storage, daemon, xui, MCP, ai, subproxy,
  Telegram and tuner modules; separate observation, evaluation and mutation.
- Start with authorized benchmark agents on TCI, Irancell, MCI and Shatel.
  Server-side passive telemetry is not a substitute for client-side active tests.
  Track ASN, province, access type when known, node, transport, protocol,
  core/client version, configuration revision, and paired test window.
- Use controlled endpoints, bounded traffic budgets, opt-in test identities and
  representative upload/download workloads. Never store application payloads or
  expose user credentials in logs or AI input.
- Treat unsupported or unknown protocol fields as unavailable. Discover actual
  core and panel versions and capabilities before implementing typed adapters.
  Path MTU is path-specific, and a tunnel MTU is not a universal inbound setting.
  Follow RFC 8899 where supported; no blanket host-wide tuning by ISP.
- Stable existing profiles are retained. Client auto-selection is not replaced.
  Current subproxy reorders entries; verify each client's behavior independently.

## Phase 1: offline comparator (this change)
Use application goodput in both directions, connection success, P95 latency,
and sample minimums. Return review eligibility, not deployment permission.
Thresholds are illustrative: 30 attempts, 98% success, at most 1 percentage-point
success regression, at most 5% throughput regression in either direction,
at most 15% latency regression, 10% mean relative goodput gain.
Caller must independently validate comparability, provenance, sample distribution
and freshness. These values are not ISP-specific recommendations or SLOs.

## Phase 2: remediation safety prerequisites (implemented in v1.4.0)
Existing remediate.fetchBefore falls back to partial metadata; forbid that for
any mutation. Require a complete, schema-validated, encrypted snapshot and exact
revision hash. Execute must validate tool-level results and read back live state.
Use persistent operation IDs, compare-and-swap, serialized mutations, durable
state transitions and recovery after an ambiguous timeout. Rollback verifies
restored state and service health, and refuses to overwrite newer unrelated
changes. No automatic mode until these prerequisites pass integration tests.

As built in v1.4.0: the partial-metadata fallback is gone and a failed snapshot
results in zero `update_inbound` calls; snapshots are stored under a versioned
AES-256-GCM envelope with an integrity hash and a drift-detection revision;
operations carry a persistent ID, a validated state machine and an append-only
transition ledger; a durable per-inbound lease serializes CLIVPN writers and a
TTL expiry alone never authorizes a new mutation while a prior remote operation
may still be in progress; post-apply read-back verification gates `applied`;
compensation and rollback verify restoration and refuse to overwrite unrelated
changes; and startup reconciliation resolves interrupted operations against the
live state. Two deviations from the text above, both deliberate: rollback
verifies **configuration read-back only** (service health verification is not
claimed in this milestone), and the external 3x-ui API offers no
revision-based conditional write or fencing token, so "compare-and-swap" is
implemented as local revision comparison plus drift detection rather than a true
compare-and-swap. No automatic mode exists.

## Phase 3: measurement and shadow mode
Add controlled benchmark workers and an append-only experiment ledger.
Run paired baseline/candidate measurements with the same workload and access
conditions, randomized order and multiple independent windows. Distinguish
no data from zero goodput. Keep passive and active metrics separate; use
uncertainty and conservative rejection for low coverage or unstable conditions.
Publish report only, no production writes. Add resource and privacy budgets.

## Phase 4: isolated validation and rollout
Test allowed versioned profiles in a dedicated lab with separate test credentials;
validate rendered configuration, restart/reload, client interoperability,
failure handling, and actual end-to-end traffic before staging.
Use explicit opt-in canaries; preserve the known-good configuration.
Promotion is disabled by default and requires an independently verified
policy decision, sufficient matched evidence, capacity headroom and a rollback
rehearsal. Freeze changes during common node/ISP outages and missing telemetry.
Use cooldown, one change per scope, maximum change budget, automatic rollback
on regression, and a global manual freeze control. Never mutate live profiles
merely on AI advice or a single speed test.

## Phase 5: orchestration and audit
n8n self-hosted may coordinate notifications, approvals and scoped DNS failover
for domains the operator owns, with authenticated, idempotent requests,
certificate checks, DNS verification, rollback and persistent job state.
CLIVPN remains the source of truth. DNS caches cannot be instantly invalidated.
AI receives sanitized aggregate evidence and produces an advisory report;
the deterministic policy engine is authoritative and never executes raw AI output.
Report every decision, revision, baseline/candidate result, sample count,
confidence, reason, validation status, actor, and rollback outcome.

## Release gates
Unit and race tests; full Go 1.26 build/test; mock panel/MCP contract tests;
lab failure injection; signed/validated agent results; ISP coverage; shadow-mode
review; canary test; rollback rehearsal; operator sign-off. Never merge or
enable automatic mutation solely on the comparator's review eligibility.


## Adaptive latency addendum
No country-wide fixed RTT or universal 100/190 ms threshold. A US, German,
or any other node has an independent empirical path baseline. Location is
descriptive metadata only; identity is node, inbound, ASN, province, access
type, protocol, transport, and configuration/endpoint revision. Missing or
changed identity starts in learning mode. Use measured P95, not an assumed
country average. The offline latency helper uses a median of certified healthy
five-minute windows with a 14-day lookback, at least six distinct windows,
ten attempts per window and a healthy observation within 24 hours. These are
initial conservative coverage gates, not statistical proof. Reject duplicate
windows, future data, unknown or stale evidence. Keep a pinned healthy baseline
during incidents; never train on suspect or degraded intervals. A/B candidate
comparisons still require contemporaneous matched measurements. Historical
baseline is for degradation diagnosis, not a substitute for matched A/B evidence.
The existing analyzer.HealthScore applies an absolute RTT penalty; replacing that
production ranking behavior and updating every caller (including dashboards)
requires integration tests and migration of revision-tagged telemetry. This
increment does not change the live analyzer, daemon or subscription order.
