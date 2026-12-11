# CLIVPN v1.13.0 — Continuous Performance Intelligence & Closed-Loop Reliability (Phase 11)

CLIVPN `v1.13.0` transforms the existing monitoring-heavy architecture into a continuous, evidence-driven service reliability management system by reusing the Collector, SQLite store, Performance Intelligence, Digital Twin, learning, AI supervision, n8n, benchmark, lab, remediation, and automation components. Baseline audit: `docs/phase11/baseline-audit.md` (`v1.12.5`). Shadow mode and `auto_apply=false` remain enforced; no autonomous production change is enabled and no live infrastructure was modified.

## Highlights

- **Evidence integrity (11.1):** unresolved Digital Twin identities are matched to local Collector rows with provenance `observed_local_unattributed` — local telemetry is preserved without inventing ownership. Unknown objectives stay `unknown`; passive throughput is labeled `observed_passive_demand` (`MaxSpeedClaimed=false`); missing metrics stay `missing`/`stale` with nil values (never zero); TCP retransmission and UDP quality are distinct; early disconnects affect objective confidence; incomplete evidence cannot yield `verified_best`; capacity freshness is per node and per metric; internal graph reconciliation is distinguished from manual operator changes.
- **Continuous reliability engine (11.2):** 11 signal kinds with comparable historical baselines, minimum evidence, persistence thresholds and hysteresis, persisted in `reliability_detector_state` so restarts do not reset pending/firing/recovering states. Fault domains (network path / local host / software / measurement artifact) are separated; no definitive external cause is claimed from passive correlation. Persisted probe samples now act as a second independent source in `RunCycle`.
- **Independent verification (11.3):** explicit lab/field scope, fresh representative evidence, approved endpoints, bounded verifier test traffic (never a limit on production users), and overload protection. Lab evidence is never presented as field improvement.
- **AI supervisor (11.4):** per-episode budget bypass fixed; event-driven auto-supervision is opt-in (`ai.auto_supervise`), deduplicated by diagnosis identity, bounded per episode, with deterministic fallback. AI remains advisory (`CanAuthorizeMutation=false`); only predefined action types can be proposed.
- **Controlled closed loop (11.5):** `ValidateProductionMutation` requires explicit resource ownership, documented operator authorization, allowlisted predefined actions, fresh evidence, and an independent health verifier. Unknown, stale, conflicting, or insufficient evidence blocks production mutation.
- **Decision memory (11.6):** records pre-decision evidence, incident/diagnosis identity, authorization, execution and rollback results. Proposed improvements are separated from independently verified outcomes; rejected or ineffective actions are not repeated without new evidence.
- **Telegram control center (11.7):** Persian `auto:phase11` view covering monitoring, incidents, evidence quality, performance, AI diagnoses, authorized scope, pending plans, lab/field validation, execution/rollback history, decision memory, and emergency stop — with honest BLOCKED/unavailable labeling.
- **Acceptance (11.8):** controlled fixtures for latency regression, host saturation, missing observations, conflicting attribution, remote-agent outage, stale evidence, AI provider failure, failed verification with compensating rollback, and daemon-restart recovery. Full Persian PASS/FAIL/BLOCKED report: `docs/phase11/acceptance-report.md`.

## Verification
- Full `go vet ./...` on Linux: PASS.
- Full `go test ./...` on Linux: PASS.
- Full `go test -race ./...` on Linux: PASS.
- `go build ./...`: PASS.
- Real self-hosted n8n integration and isolated lab runtime were not re-run in the environment used for this release (Docker is not integrated into the Linux test environment there); commands are documented in `docs/phase11/acceptance-report.md`.
- No Iranian ISP field evidence is enrolled; no end-user performance-improvement claim is made. Successful CI or n8n execution is not presented as proven field improvement.
