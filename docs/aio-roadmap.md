# Adaptive Inbound Optimizer (AIO) — Staged Design & Implementation Status

- Baseline of Milestone 1: `main` @ `b8fe57bd52062c067ac8ee630d318727798518f2` (`v1.3.0`).
- Baseline of Milestone 2: `main` @ `f26ce0f31ef380a6ef037d58f20448012565fb0b` (`v1.4.0`).
- Baseline of Milestone 3: `main` @ `7a657f1a7f2b6f555c3c0a1e3e9ce498f779ca70` (`v1.5.0`).
- Baseline of Milestone 4: `main` @ `e34fe1078028038d1e6f74b4394615ca99700abb` (`v1.6.0`).

Milestone 4 (`v1.7.0`) transforms the isolated laboratory foundation into a real-runtime validated research environment: enforced `--network=none` / `--read-only` / `--cap-drop=ALL` container isolation, SHA-256 + ELF64 upstream binary trust verification (`Xray-core v26.11.9` and `sing-box v1.14.7`), strict `lab-renderer/v2` config rendering, supervised process readiness, air-gapped `clivpn lab-probe` end-to-end tunnel traversal, bounded recoverable research scheduling, and full resolution of all 5 Milestone 3 security/attribution/statistical regressions.

Real-world Iranian ISP operational performance has **NOT** been established in `v1.7.0`: authorized agents on `TCI (مخابرات)`, `Irancell (ایرانسل)`, `MCI (همراه اول)`, and `Shatel (شاتل)` are not present in laboratory/CI verification, so all target ISPs explicitly report `LAB_VALIDATED_INSUFFICIENT_FIELD_EVIDENCE` / `INSUFFICIENT_EVIDENCE` and `deployment_authorized = false`.

## Implementation Status

| Phase | Status | Reference |
|---|---|---|
| Phase 1: offline comparator | IMPLEMENTED in v1.4.0, extended in v1.5.0–v1.7.0 | `internal/optimizer/`, `docs/aio-milestone-1.md` |
| Phase 2: remediation safety prerequisites | IMPLEMENTED in v1.4.0, hardened in v1.5.0 | `internal/remediate/`, `docs/remediation-safety.md` |
| Phase 3: measurement & shadow mode + HMAC path corroboration | IMPLEMENTED in v1.5.0, provenance fixes in v1.6.0, server HMAC + independence in v1.7.0 | `internal/benchmark/`, `cmd/clivpn-bench-agent/`, `docs/measurement-provenance.md` |
| Phase 4A: capability registry, immutable profiles & isolated lab | IMPLEMENTED in v1.6.0 (M3 regressions fixed in v1.7.0) | `internal/capability/`, `internal/profile/`, `internal/lab/` |
| Phase 4B: real runtime validation (`Xray v26.11.9`, `sing-box v1.14.7`), enforced container isolation & profile research | IMPLEMENTED & VERIFIED in v1.7.0 (`docker` container runtime gate passed) | `internal/lab/`, `docs/aio-milestone-4.md`, `docs/lab-runtime-validation.md` |
| Phase 5: live Iranian ISP field shadow measurement (`TCI`, `Irancell`, `MCI`, `Shatel`), reviewable non-mutating recommendations | NOT IMPLEMENTED / `INSUFFICIENT_EVIDENCE` in v1.7.0 | Recommended Next Milestone (`v1.8.0+`) |
| Autonomous production mutation / canary / auto-apply / DNS or MTU mutation | FORCIBLY DISABLED (`optimizer.auto_apply = false`) | Explicit non-goal |

Mandatory non-mutation defaults enforced at `config.Load`:
- `optimizer.auto_apply = false`
- `remediation.auto_apply` defaults to `false`
- `benchmark.enabled = false`, `benchmark.scheduler.enabled = false`
- `capability.enabled = false`, `capability.discovery_mode = "read_only"`
- `lab.enabled = false`, `lab.mode = "isolated"`, `lab.allow_production_access = false`, `lab.backend = "auto"` (`"host"` rejected to `"unavailable"`)
- Every `optimizer.Result`, `experiment.EvaluationSummary`, `profile.ValidationReport`, `lab.RunResult`, `lab_knowledge_records` row, `lab_mtu_assessments` row, `FieldReadinessReport`, and AI advisory payload enforces `deployment_approved = false` / `deployment_authorized = false` / `operational_eligible = false`.

## Design Constraints

- Transitive and direct isolation between observation/research domains and production mutation packages (`internal/remediate`, `internal/mcp`, `internal/xui`, `internal/subproxy`, `internal/tuner`) is enforced by `boundary_test.go` and `.github/workflows/verify.yml` `go list -deps` / `go list -f` gates.
- Host without Docker returns `UNAVAILABLE` (`ErrIsolationUnavailable`) with zero silent host fallback.
- `clivpn aio eval-demo --json` deterministic baseline comparator output remains intact.
