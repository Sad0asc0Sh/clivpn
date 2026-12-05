# CLIVPN AIO Milestone 6 (`v1.9.0`) — Unified Zero-Touch Autopilot & Radical UX Simplification

## Consolidation Before Expansion

Milestone 6 audits all 18 subsystems built in Milestones 1–5 and consolidates coordination, supervision, setup, configuration, and operator UX around one authoritative control plane without introducing any duplicate automation engine or parallel safety gate.

| Area | Reused / Consolidated | Simplified / Deprecated | Details |
|---|---|---|---|
| Control Plane & Assembly | `automation.Orchestrator`, `automation.NewRuntime`, `dnsmanager.Engine`, `SafetyController` | Eliminated duplicate per-CLI/daemon/bot wiring | One shared `automation.NewRuntime` owns `DNS`, `N8N`, `Advisor`, `Orchestrator`, default SQLite pause hooks, and `BuildDashboard`; serialized via single-writer `CoordinationLease` in SQLite. |
| Emergency Stop & Locks | `remediate.PauseState`, `scheduler.IsPaused`, `PauseFlags`, `inbound_protections`, `service_endpoints.frozen` | No parallel kill-switch subsystem | `Orchestrator.EngageEmergencyStop` / `ReleaseEmergencyStop` snapshots and restores prior component pauses (`automation_paused`, `dns_paused`, `n8n_paused`, `remediation_paused`, `benchmark_paused`). Both `remediate` and `automation` fail closed on protected inbounds and emergency stops while keeping monitoring and verified rollback intact. |
| AI Supervisor | `ai.Advisor`, `ai.Sanitize`, `DeterministicFallbackReport`, `automation.BuildAIInput` | Removed duplicate `tgbot.buildAIInput`; routed `cmd/clivpn ai-analyze` through shared runtime ledger | Added sanitized subsystem digests (`ServiceHealth`, `OpenIncidents`, `RecurringFaults`, `Recoveries`, `MissingEvidence`), persistent `ai_request_log` daily/episode budgets, and deterministic offline Persian/English `AnalyzeOrFallback`. |
| Zero-Touch n8n Setup | `orchestration.Client`, `orchestration.ValidateWorkflowTemplates`, `DeployDedicated`, `RunSetup` | Upgraded deprecated pinned `n8n:1.95.3` -> digest-pinned `n8n:3.4.4`; replaced manual Web UI imports | Added `clivpn n8n setup` (`DockerCLIManager` + read-only `APIManager`) for container detection, security review, `webhookId`/checksum verification, idempotent updates without touching foreign workflows, and operator-approved compose deployment (`--deploy --yes`). |
| Operator Settings | `config.OperatorConfig`, `config.Load`, `config.Save` | Advanced/legacy YAML moved behind explicit precedence layer; added `clivpn settings [show\|set]` | Exposes the 10 essential operator settings while preserving unknown/legacy YAML keys, inline comments, and all mandatory safety invariants. |
| Dashboard, CLI & Doctor | `dashboard.Build`, `doctor.Run`, `clivpn init\|dashboard\|status\|settings` | Unified `clivpn status` and `doctor` across autopilot, DNS, n8n, AI, and invariants | Side-by-side graded evidence (`measured`, `stale`, `missing`, `synthetic`, `lab-only`) across all 4 ISPs (`TCI`, `Irancell`, `MCI`, `Shatel`); zero invented health percentage. |
| Telegram UX | `tgbot.Bot`, admin whitelist (`AdminChatIDs` + `AlertChatID`), `milestone5_views`, `benchmark_views` | Replaced cluttered 15-button / 4–5 level primary menu with 6 primary sections + persistent Emergency Stop (depth <= 2) | Primary sections: `داشبورد`, `اتوپایلت هوشمند`, `اینباندها و سرورها`, `کیفیت اپراتورها`, `گزارش عملیات`, `تنظیمات`. Legacy commands and callbacks remain compatibly routed. |

## Architecture Before and After

- **Before (`v1.8.0`)**: Separate setup paths in CLI (`aiAnalyze` bypassing request budgets, `status` showing only nodes, manual multi-step `n8n` Docker/import steps), `tgbot` maintaining its own telemetry query duplicate (`buildAIInput`) and a dense 15-button / 4-to-5 level primary menu, pinned legacy `n8n:1.95.3`, and manual-only synchronization of inbound locks/emergency pauses across subsystems.
- **After (`v1.9.0`)**: Single `automation.NewRuntime` control plane driving deterministic monitoring/diagnosis, lease-serialized planning/execution, read-only advisory AI supervision under daily/episode budgets with deterministic Persian offline fallback, zero-touch `n8n:3.4.4` lifecycle (`clivpn n8n setup`), `clivpn init` / `settings` / `dashboard` / unified `status` / unified `doctor`, and a clean 6-section Persian Telegram console with persistent Emergency Stop.

## n8n `1.95.3` -> `3.4.4` Security Upgrade & Review

- Pinned base image updated in [`deploy/n8n/docker-compose.yml`](../deploy/n8n/docker-compose.yml), [`deploy/n8n/bundle.go`](../deploy/n8n/bundle.go), and [`.github/workflows/automation-integration.yml`](../.github/workflows/automation-integration.yml) to `docker.n8n.io/n8nio/n8n:3.4.4@sha256:239af82b5092901ccf086942e1312a535faf6e329053ba653dad310eba119d19`.
- `internal/config/version.go` (`DefaultN8NMinSupportedVersion = "3.4.4"`) and `orchestration.RunSetup` refuse older instances (such as `1.95.3`) before importing workflows.
- All 4 bundled workflows include explicit node `webhookId`, stable top-level `id`, `"active": false` default posture, `clivpn-v1.9.0` provenance tags, zero forbidden nodes, and HMAC-SHA256 callback signing via `$env.CLIVPN_N8N_SIGNING_SECRET`.
- Container hardening enforces loopback bind (`127.0.0.1:5678`), non-root UID `1000`, `N8N_PUBLIC_API_DISABLED=true`, `N8N_COMMUNITY_PACKAGES_ENABLED=false`, and secrets in `0600` files / `.env` never printed to output.
