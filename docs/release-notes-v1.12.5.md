# CLIVPN v1.12.5 — Critical Fleet Heartbeat Hotfix

CLIVPN `v1.12.5` corrects a confirmed production heartbeat defect on the local Panel host. No live infrastructure was modified and no autonomous production change is enabled.

## Root Cause
- `SweepStaleNodes` always preferred `LastAgentHeartbeat` when non-zero, regardless of the node's role.
- `UpsertNode` preserved an existing `last_agent_heartbeat` when a newer local observation did not provide one, so a legacy synthetic Agent timestamp persisted on the local Panel host.
- Fleet and Telegram views repeated the same preference, producing misleading heartbeat ages.

As a result, the Master could be reported `online=false status=stale` with reason `agent heartbeat stale` while its local Collector heartbeat was 30 seconds old and the service was healthy.

## Corrections
- Added one authoritative role-aware policy (`storage.ResolveNodeHeartbeat`) shared by lifecycle evaluation and status reporting:
  - local Panel-host Collector nodes use the genuine local Collector heartbeat,
  - remote enrolled agents use the authenticated Agent heartbeat,
  - roles derive from trusted configuration and enrollment evidence, never a hardcoded node ID,
  - unknown/conflicting roles are explicit,
  - panel discovery is reported but is never treated as Collector/Agent health proof.
- `SweepStaleNodesWithPolicy` performs conditional updates on the evaluated heartbeat, so an older sweep can never overwrite a newer observation. Terminal `action_required`/`rollback`/`upgrading` states are preserved.
- Added an idempotent, transactional migration that clears historical synthetic Agent timestamps only on confirmed local Panel-host nodes (addr=local, not enrolled, no agent version, local heartbeat at least as recent). Remote agent metadata and all other tables are untouched.
- Updated fleet CLI (human and JSON), Telegram fleet/node/infra views, doctor, dashboard, lifecycle health, AI input service/fleet health, orchestrator node health, and readiness truth.
- Missing Agent version metadata is reported as `unknown`; mixed versions are reported without any automatic upgrade.

## Verification
- Full `go test -race ./...` on Linux: PASS.
- Real n8n 3.4.4 integration with `-race`: PASS.
- Real Xray/sing-box isolated lab runtime: PASS.
- `go build` and `go vet`: PASS. Windows retains only the documented POSIX-semantics test failures.
- No Iranian ISP field evidence is enrolled; no production-readiness claim is made.
