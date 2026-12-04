# Adaptive Inbound Optimizer (AIO) — staged design & implementation status

- Baseline of Milestone 1: `main` @ `b8fe57bd52062c067ac8ee630d318727798518f2` (`v1.3.0`).
- Baseline of Milestone 2: `main` @ `f26ce0f31ef380a6ef037d58f20448012565fb0b` (`v1.4.0`).
- Baseline of Milestone 3: `main` @ `7a657f1a7f2b6f555c3c0a1e3e9ce498f779ca70` (`v1.5.0`).

Milestone 3 (`v1.6.0`) implements the Protocol Intelligence, Capability Registry,
Immutable Laboratory Profile, and Isolated Validation Foundation alongside full
Milestone 2 evidence provenance and security regression fixes.

No claim of real-world Iranian ISP operational performance or live Xray/sing-box
execution is made: real authorized agents on TCI, Irancell, MCI, and Shatel
and native `xray`/`sing-box` binaries were **not** present on the build host,
and autonomous production mutation remains forcibly disabled (`optimizer.auto_apply = false`,
`capability.discovery_mode = "read_only"`, `lab.allow_production_access = false`,
`lab.mode = "isolated"`).

## Implementation status

| Phase | Status | Reference |
|---|---|---|
| Phase 1: offline comparator | IMPLEMENTED in v1.4.0, extended in v1.5.0–v1.6.0 | `internal/optimizer/`, `docs/aio-milestone-1.md` |
| Phase 2: remediation safety prerequisites | IMPLEMENTED in v1.4.0, Phase 0 fixes in v1.5.0 | `internal/remediate/`, `docs/remediation-safety.md` |
| Phase 3: measurement & shadow mode + provenance hardening | IMPLEMENTED in v1.5.0, M2 provenance/security regressions fixed in v1.6.0 | `internal/benchmark/`, `cmd/clivpn-bench-agent/`, `docs/measurement-provenance.md` |
| Phase 4A: protocol capability registry, immutable profiles & isolated lab | IMPLEMENTED in v1.6.0 (isolated & disabled by default; synthetic/stub lab verified) | `internal/capability/`, `internal/profile/`, `internal/lab/`, `docs/aio-milestone-3.md` |
| Phase 4B / Phase 5: real-ISP rollout, canary, n8n/auto-apply | NOT IMPLEMENTED (explicitly out of scope in v1.6.0) | Future Milestone 4+ |

Mandatory non-mutation defaults enforced at `config.Load`:
- `optimizer.auto_apply = false`
- `remediation.auto_apply` defaults to `false`
- `benchmark.enabled = false`, `benchmark.scheduler.enabled = false`
- `capability.enabled = false`, `capability.discovery_mode = "read_only"`
- `lab.enabled = false`, `lab.mode = "isolated"`, `lab.allow_production_access = false`
- Every `optimizer.Result`, `experiment.EvaluationSummary`, `profile.ValidationReport`,
  `lab.RunResult`, SQLite `laboratory_runs` row, and AI payload enforces
  `deployment_approved = false` / `deployment_authorized = false` / `operational_eligible = false`.

## Design constraints

- Preserve complete architectural isolation between observation/lab domains and
  production mutation packages: `internal/benchmark/...`, `internal/experiment/...`,
  `internal/capability/...`, `internal/profile/...`, `internal/lab/...`, and
  `cmd/clivpn-bench-agent` have zero direct OR transitive dependencies on
  `internal/remediate`, `internal/mcp`, `internal/xui`, `internal/subproxy`, or
  `internal/tuner` (enforced by `boundary_test.go` and `verify.yml` transitive `go list -deps`).
- Target ISP families (`TCI (مخابرات)`, `Irancell (ایرانسل)`, `MCI (همراه اول)`, `Shatel (شاتل)`)
  never receive laboratory or synthetic evidence in their operational coverage.
- Real ISP enrollment requires external operator provisioning on live Iranian residential/mobile ISPs.
