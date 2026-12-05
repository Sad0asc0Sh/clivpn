# Adaptive Inbound Optimizer & Intelligent Service Reliability — Staged Roadmap

- Baseline of Milestone 1: `main` @ `b8fe57bd52062c067ac8ee630d318727798518f2` (`v1.3.0`).
- Baseline of Milestone 2: `main` @ `f26ce0f31ef380a6ef037d58f20448012565fb0b` (`v1.4.0`).
- Baseline of Milestone 3: `main` @ `7a657f1a7f2b6f555c3c0a1e3e9ce498f779ca70` (`v1.5.0`).
- Baseline of Milestone 4: `main` @ `e34fe1078028038d1e6f74b4394615ca99700abb` (`v1.6.0`).
- Baseline of Milestone 5: `main` @ `37703c349657c222dc24b934e840dc1fe6ded0eb` (`v1.7.0`).
- Baseline of Milestone 6: `main` @ `029685b820c2a069ad9a929776dc70d560bd5adb` (`v1.8.0`).

Milestone 6 (`v1.9.0`) consolidates the existing 18 subsystems under one unified zero-touch autopilot control plane (`automation.NewRuntime`), upgrades and automates `n8n:3.4.4` lifecycle (`clivpn n8n setup`), adds budgeted advisory AI with deterministic Persian fallback, exposes 10 simplified operator settings (`clivpn settings`), adds unified `clivpn init`/`dashboard`/`status`/`doctor`, enforces manual inbound protection and cross-subsystem emergency stop, and radically simplifies the Telegram control panel to 6 primary sections (depth <= 2) + persistent emergency stop.

Live Iranian ISP operational performance (`TCI / مخابرات`, `Irancell / ایرانسل`, `MCI / همراه اول`, `Shatel / شاتل`) remains honestly separated as `INSUFFICIENT_EVIDENCE` whenever authorized agents on those carrier networks are absent; laboratory and mock-provider checks never promote ISP field status.

## Implementation Status

| Phase | Status | Reference |
|---|---|---|
| Phase 1: offline comparator | IMPLEMENTED in v1.4.0, extended in v1.5.0–v1.8.0 | `internal/optimizer/`, `docs/aio-milestone-1.md` |
| Phase 2: remediation safety prerequisites | IMPLEMENTED in v1.4.0, hardened in v1.5.0 | `internal/remediate/`, `docs/remediation-safety.md` |
| Phase 3: measurement & shadow mode + HMAC path corroboration | IMPLEMENTED in v1.5.0–v1.7.0, trust-tier & smoke isolation hardened in v1.8.0 | `internal/benchmark/`, `cmd/clivpn-bench-agent/`, `docs/measurement-provenance.md` |
| Phase 4A: capability registry, immutable profiles & isolated lab | IMPLEMENTED in v1.6.0, TTL expiry & traversal proofs hardened in v1.8.0 | `internal/capability/`, `internal/profile/`, `internal/lab/` |
| Phase 4B: real runtime validation (`Xray v26.11.9`, `sing-box v1.14.7`, digest-pinned `alpine:3.21`) | IMPLEMENTED & VERIFIED in v1.7.0–v1.8.0 | `internal/lab/`, `docs/aio-milestone-4.md`, `docs/lab-runtime-validation.md` |
| Milestone 5: Unified incident detection, deterministic policy, transactional DNS recovery & self-hosted n8n orchestration | IMPLEMENTED in v1.8.0; superseded & hardened in v1.9.0 (`n8n:3.4.4`) | `internal/dnsmanager/`, `internal/orchestration/`, `internal/automation/`, `docs/aio-milestone-5.md` |
| Milestone 6: Unified zero-touch autopilot, zero-touch `n8n:3.4.4`, AI budget/fallback, unified dashboard, `init`/`settings`, & 6-section Telegram UX | IMPLEMENTED & VERIFIED | `internal/dashboard/`, `internal/config/operator.go`, `internal/orchestration/setup.go`, `internal/tgbot/milestone6_views.go`, `docs/aio-milestone-6.md` |
| Live Iranian ISP field agents & real production Cloudflare account mutation | NOT TESTED IN CI (`INSUFFICIENT_EVIDENCE` preserved cleanly) | Requires operator carrier agents & production zone credentials |

## Mandatory Non-Mutation & Safety Invariants Enforced at `config.Load`

- `optimizer.mode = "shadow"`, `optimizer.auto_apply = false`
- `capability.discovery_mode = "read_only"`
- `lab.mode = "isolated"`, `lab.allow_production_access = false`, digest-pinned container base image
- `automation.mode` defaults to `"shadow"` (`controlled_auto` requires explicit `controlled_auto_authorized_by`)
- `automation.allow_subscription_rewrite = false`
- `dns_manager.allow_wildcard_perms = false` (provider is never assumed; defaults to unset)
- `n8n.require_signed_callbacks = true`
- AI `SummarizeIncident` and `Analyze` permanently force `CanAuthorizeMutation = false` / `DeploymentAuthorized = false`

## Design Constraints

- Package isolation between read-only observation/research (`benchmark`, `experiment`, `capability`, `profile`, `lab`, `optimizer`) and mutation subsystems (`remediate`, `mcp`, `xui`, `subproxy`, `tuner`, `dnsmanager`, `orchestration`, `automation`) is enforced by `boundary_test.go` and `.github/workflows/verify.yml`.
- `clivpn aio eval-demo --json` deterministic baseline comparator output remains intact.
