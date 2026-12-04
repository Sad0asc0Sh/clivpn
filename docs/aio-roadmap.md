# Adaptive Inbound Optimizer (AIO) — staged design & implementation status

Baseline of Milestone 1: `main` @ `b8fe57bd52062c067ac8ee630d318727798518f2` (`v1.3.0`).
Baseline of Milestone 2: `main` @ `f26ce0f31ef380a6ef037d58f20448012565fb0b` (`v1.4.0`).

Milestone 2 (`v1.5.0`) implements the read-only shadow measurement foundation:
authorized benchmark agents, controlled HTTP/TLS endpoints, evidence provenance
and validation, statistical aggregation, controlled A/B experiment comparability,
resource-bounded scheduling, historical SQLite storage, CLI/Telegram shadow
reporting, and sanitized advisory AI integration.

No claim of real-world Iranian ISP measurement or autonomous optimization is
made: real authorized agents on TCI, Irancell, MCI, and Shatel were **not**
available during development, and autonomous production mutation remains
disabled (`optimizer.auto_apply = false` forced at config load time).

## Implementation status

| Phase | Status | Reference |
|---|---|---|
| Phase 1: offline comparator | IMPLEMENTED in v1.4.0, extended in v1.5.0 | `internal/optimizer/`, `docs/aio-milestone-1.md` |
| Phase 2: remediation safety prerequisites | IMPLEMENTED in v1.4.0, Phase 0 safety regressions fixed in v1.5.0 | `internal/remediate/`, `docs/remediation-safety.md` |
| Phase 3: measurement & shadow mode (agents, endpoint, evidence, experiments, scheduler) | IMPLEMENTED in v1.5.0 (read-only shadow mode; synthetic/local verified) | `internal/benchmark/`, `internal/experiment/`, `cmd/clivpn-bench-agent/`, `docs/aio-milestone-2.md` |
| Phase 4: isolated validation and canary rollout | NOT IMPLEMENTED (non-goal in v1.5.0) | Future Milestone 3 |
| Phase 5: orchestration and n8n production automation | NOT IMPLEMENTED (non-goal in v1.5.0) | Future Milestone 4 |

Autonomous production optimization remains disabled:
- `optimizer.auto_apply` is forced `false` in `internal/config/config.go` (`Load`).
- `remediation.auto_apply` defaults to `false`.
- `benchmark.enabled` and `benchmark.scheduler.enabled` default to `false`.
- Every `optimizer.Result`, `experiment.EvaluationSummary`, aggregate report, and
  AI input keeps `deployment_approved = false` / `deployment_authorized = false`.

## Design constraints

- Reuse existing `internal/geoip`, `internal/optimizer`, `internal/storage`,
  `internal/sync`, `internal/daemon`, `internal/ai`, and `internal/tgbot`.
- Preserve complete isolation between observation and mutation: `internal/benchmark/...`,
  `internal/experiment/...`, and `cmd/clivpn-bench-agent` never import `remediate`,
  `mcp`, `xui`, `subproxy`, or `tuner` (enforced via AST test `boundary_test.go`).
- Target ISP families: `TCI (مخابرات)`, `Irancell (ایرانسل)`,
  `MCI (همراه اول)`, `Shatel (شاتل)` — always using canonical `internal/geoip`
  labels and operator display codes `MO`, `IR`, `MCL`, `SH`. Missing ISP evidence
  remains `INSUFFICIENT_EVIDENCE` without fabrication.
- Never rewrite live Smart Subscriptions, 3x-ui inbounds, DNS records, MTU, or
  kernel sysctl parameters from benchmark or experiment paths.
- Android-native agent SDK/APK is NOT implemented or claimed in v1.5.0; supported
  agent platforms are Linux CLI, Windows CLI, and the isolated CLIVPN node bridge.

## Release and safety progression

1. **v1.4.0 (Milestone 1)**: Safe remediation boundary, encrypted snapshot
   integrity, per-inbound leases, offline `optimizer.Evaluate` gates, and read-only
   `clivpn aio eval-demo`.
2. **v1.5.0 (Milestone 2, this release)**:
   - Phase 0 regression fixes in `internal/remediate`: conservative
     operation-specific `ClassifyRemoteState`, non-reentrant lease-aware
     `reconcileWithLease`, lease verification prior to every external write, and
     post-lock CAS operation state freshness (`TransitionOperation`).
   - Controlled HTTP/TLS endpoint (`internal/benchmark/endpoint`), lightweight
     cross-platform agent (`internal/benchmark/agent`, `cmd/clivpn-bench-agent`),
     replay/HMAC security, GeoIP provenance, statistical aggregation with Student-t
     CIs (`internal/benchmark/aggregate`), paired A/B experiments (`internal/experiment`,
     `optimizer.EvaluateExperiment`), purpose-aware Speed/Gaming shadow previews
     (`optimizer.PreviewPurposeEvidence`), bounded scheduler (`internal/benchmark/scheduler`),
     durable SQLite storage (`internal/storage/benchmark.go`), 8 Persian Telegram views,
     CLI management commands, and sanitized advisory AI evidence input.
3. **Future Milestone 3 (prerequisite before any live rollout)**:
   - Enroll real authorized benchmark agents inside TCI, Irancell, MCI, and
     Shatel across multiple independent ASNs and provinces.
   - Multi-window production evidence collection in shadow mode and lab
     Xray/sing-box interoperability harness before opt-in canary promotion.
