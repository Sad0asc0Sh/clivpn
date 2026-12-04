# CLIVPN AIO — Milestone 2 (`v1.5.0`)

**Intelligent ISP Measurement, Benchmark Agents & Evidence Foundation** (Read-Only Shadow Mode)

- Baseline commit (`v1.4.0`): `f26ce0f31ef380a6ef037d58f20448012565fb0b`
- Declared Go toolchain (`go.mod`): `1.26.0`
- Target version: `v1.5.0`
- Development branch: `feat/aio-milestone-2-v1.5.0`

Milestone 2 builds an authenticated, privacy-preserving, read-only active
benchmarking and experiment evidence foundation on top of Milestone 1's safety
boundary. **Autonomous production optimization stays disabled**:
`optimizer.auto_apply = false` is forced at config load time,
`benchmark.enabled = false` and `benchmark.scheduler.enabled = false` by default,
and no benchmark or experiment path can modify 3x-ui inbounds, client
credentials, protocol settings, MTU, kernel sysctls, DNS records, or live
Smart Subscriptions.

---

## 1. Phase 0 — Milestone 1 Safety Regression Fixes

Before extending AIO, three Milestone 1 remediation safety regressions were
reproduced with deterministic regression tests (`internal/remediate/regression_m1_test.go`)
and fixed:

| Defect | Root Cause in v1.4.0 | Fix in v1.5.0 |
|---|---|---|
| Unsafe `ClassifyRemoteState` ownership attribution | Allowed mutable fields changed to unexpected third values were misclassified as `RemotePartial` | Enforced operation-specific `intendedFields`, introduced `RemoteAmbiguous` + `CodeAmbiguousOwnership`, ignored only documented volatile traffic counters (`up`/`down`), quarantined ambiguous/unrelated edits rather than overwriting them |
| Non-reentrant lease re-entry during reconciliation | `Execute` paused/timeout paths called `ReconcileOperation`, attempting non-reentrant reacquisition or dropping/reacquiring leases mid-flight | Introduced `reconcileWithLease` reusing held ownership cleanly; `ReconcileOperation` acquires the inbound lease *before* writing state transitions and verifies ownership (`verifyLease` DB + lost-channel check) immediately before every external MCP write/restore |
| Stale post-lock operation state | Transitions updated SQLite without atomic state CAS and reused pre-lock snapshots | Added atomic CAS `Store.TransitionOperation(op, expectedFromState, tr)` returning `ErrStateConflict`, and re-read authoritative operation state immediately after acquiring the inbound lease |

---

## 2. Architecture & Package Boundaries

```text
internal/benchmark/
  types.go, metrics.go, isp.go, validate.go   Workload types, goodput/reliability/IPDV jitter, geoip ISP rules, server validation
  endpoint/                                    Hardened HTTP/TLS synthetic download/upload/RTT endpoint & allowlist
  agent/                                       Scoped Bearer+HMAC auth, bounded Runner, pinned TLS PanelClient, isolated node bridge
  aggregate/                                   Deterministic statistical cohorts, P99 (>=20), Student-t 95% CI (>=5), 4-ISP coverage
  scheduler/                                   Disabled-by-default concurrency/daily-budget/retry/backpressure scheduler & recovery
  evidence/                                    Panel HTTP API (/api/v1/benchmark/*), AIO optimizer bridge, AST boundary guard, E2E tests
internal/experiment/                           Paired A/B experiment definitions, strict comparability checks, Student-t deltas
internal/optimizer/
  experiment.go                                EvaluateExperiment (distinct revisions allowed ONLY inside authenticated experiments)
  purpose.go                                   PreviewPurposeEvidence (Speed vs Gaming shadow previews; Evalaute unchanged)
internal/storage/benchmark.go                  Idempotent SQLite migrations (9 tables), FK/unique constraints, pruning
internal/ai/advisor.go                         Sanitized benchmark aggregate & ISP coverage advisory fields (redacted, auth=false)
internal/sync/api.go & internal/daemon/        Mounts /api/v1/benchmark/ isolated from node_tokens; recovers/prunes scheduler
internal/tgbot/benchmark_views.go              8 Persian admin views behind isAdmin whitelist (zero mutation callbacks)
cmd/clivpn/benchmark.go                        aio status|evidence|coverage|purpose-preview|benchmark|agent|endpoint|experiment CLI
cmd/clivpn-bench-agent/                        Standalone lightweight Linux/Windows benchmark agent binary
```

### Strict Isolation Guard

`internal/benchmark/evidence/boundary_test.go` parses every `.go` file across
`internal/benchmark/...`, `internal/experiment/...`, and `cmd/clivpn-bench-agent`
at test time and fails if any file imports `internal/remediate`, `internal/mcp`,
`internal/xui`, `internal/subproxy`, or `internal/tuner`.

---

## 3. Target Iranian ISP Coverage (Truthful Status)

Canonical ISP labels are delegated strictly to `internal/geoip/isp_map.go`:

- `TCI (مخابرات)` — display code `MO` (AS58224, AS12880, AS48159, AS25124)
- `Irancell (ایرانسل)` — display code `IR` (AS44244)
- `MCI (همراه اول)` — display code `MCL` (AS197207, AS49666)
- `Shatel (شاتل)` — display code `SH` (AS31549)

**Real-world ISP validation status at release**: Real authorized test agents on
Iranian residential/mobile/fixed lines (`TCI`, `Irancell`, `MCI`, `Shatel`) were
**not** connected or run during this build. Missing operational ISP evidence is
explicitly reported as `INSUFFICIENT_EVIDENCE` by `aggregate.BuildISPCoverage`,
`clivpn aio coverage`, and Telegram views.

---

## 4. Migration & Upgrade from `v1.4.0`

1. Backup `/var/lib/clivpn/clivpn.db` and `/etc/clivpn/config.yaml`.
2. Opening the database in `v1.5.0` automatically runs idempotent `CREATE TABLE IF NOT EXISTS`
   and `CREATE INDEX IF NOT EXISTS` migrations for the 9 benchmark/experiment
   tables (`PRAGMA foreign_keys = ON`) while preserving all existing remediation,
   lock, cell, probe, alert, ranking, and setting records.
3. All new `benchmark.*` config fields default safely to `false` (`enabled: false`,
   `scheduler.enabled: false`, `endpoint.enabled: false`, `optimizer.auto_apply: false`).
   Existing `v1.4.0` config files remain 100% compatible without changes.
