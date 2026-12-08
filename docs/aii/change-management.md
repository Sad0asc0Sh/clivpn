# AII Phase 5 — Transactional Change Management & Safe Port Management

## Architecture & Single Safety Boundary

Phase 5 extends CLIVPN's existing remediation subsystem (`internal/remediate`, `internal/storage/remediation.go`, `internal/tui`, `internal/tgbot`, and `cmd/clivpn`) into a dependency-aware, transactional change-management and safe port-management system without introducing a competing mutation path.

## Durable Change Lifecycle & Storage Schema

`internal/remediate/lifecycle.go` tracks explicit change-management stages alongside the CAS-protected M1 state machine (`remediation_log` and `remediation_transitions`):

- **Primary forward lifecycle**:
  - `observed -> proposed -> validated -> lab_tested -> authorized -> executing -> verifying -> committed`
- **Failure, conflict, and recovery stages**:
  - `rejected`, `aborted`, `outcome_unknown`, `conflict_detected`, `rollback_required`, `rolled_back`, `manual_intervention_required`
- **SQLite Extensions (`internal/storage/storage.go`, `internal/storage/remediation.go`)**:
  - Idempotently adds nullable/defaulted columns `lifecycle_stage`, `impact_json`, `port_plan_json`, `authorization_ref`, `lab_run_id`, `service_health_verified_at`, and `service_health_status` to `remediation_log`, and `from_stage`/`to_stage` to `remediation_transitions`.
  - Preserves existing `snapshot_schema_version = NULL` semantics on legacy rows so unversioned historical records remain `RollbackEligible() == false`.
- **Stage Transition APIs**:
  - `Engine.RecordLabVerification` attaches and verifies a passing protocol-compatible `LabRunRecord` before advancing to `lab_tested`.
  - `Engine.AuthorizeOperation` requires non-autonomous human operator identity and unfrozen/unprotected state before advancing to `authorized`.
  - `Engine.RejectPreparedOperation` safely releases held inbound locks and marks `aborted`/`rejected`.

## Dependency-Aware Preflight Validation & Safe Port Resource Model

`internal/remediate/preflight.go` (`Engine.Preflight`) runs before `Prepare` (and protection/freeze/port-conflict guards re-run inside `Execute` immediately before mutation transmission):

- **Resource Separation (`PortResourcePlan`)**:
  - Models `CurrentListenerPort` / `TargetListenerPort`, `CurrentAdvertisedPort` / `TargetAdvertisedPort`, `ListenAddr`, `CertSNI`, and linked `DNSRecords` (`DNSResourceRef`) as separate entities.
  - Every `A`, `AAAA`, and `CNAME` DNS reference carries `ContainsConnectionPort: false` and `RequiresDNSChange: false`; host DNS records are never assumed to carry port numbers.
  - Preserves distinct advertised ports (for external NAT or CDN origin mappings) with compatibility warnings, and marks `ClientConfigAffected` / `SubscriptionSyncNeeded` accurately.
- **Safety, Freeze & Protection Checks**:
  - Enforces `remediation_paused`, `autopilot_emergency_stop`, manual inbound protections (`inbound_protections`), and linked frozen services (`service_endpoints.frozen`).
  - Checks `ExpectedRevision` against live MCP snapshot revisions when connected to prevent stale updates.
- **Listener Conflicts, Proxy Ports & Core Compatibility**:
  - Detects port collisions across live MCP `list_inbounds` (when implemented), active `inbound_digital_twins`, legacy `inbounds`, and optional `Options.PortConflictChecker`.
  - Rejects listener port targets incompatible with linked Cloudflare `Proxied` DNS records.
  - Evaluates core/panel/client compatibility against `capability.Registry` hydrated with `CoreInventory`, `CapabilityDefinition`, and `CapabilityObservation` records.
- **Human-In-The-Loop Approval (`AutoApply = false`)**:
  - `RemediationConfig.AutoApply` remains `false` by default.
  - Disruptive or autonomous mutations require explicit operator approval (`CodeApprovalRequired` / `StageRejected`), and CLI/Telegram views present dependency/client disruption impact before confirmation.

## Independent Post-Change Service Health Verification & Compensating Rollback

`internal/remediate/health_verify.go` and `internal/remediate/apply.go` strictly separate configuration write acceptance from runtime service health:

- Configuration read-back verification (`ScopeConfigurationReadBack`) confirms only that the panel stored intended fields cleanly and preserved secrets/clients.
- When `Options.HealthVerifier` (`ServiceHealthVerifier`, including built-in TCP/TLS `NetServiceHealthVerifier`) or `Options.RequireHealthCheck` is enabled, `Execute` and crash `Reconcile` (`internal/remediate/recover.go`) run independent post-change health verification before transitioning to `StateApplied` / `StageCommitted`.
- If post-change service health fails even after MCP write and config read-back pass, CLIVPN transitions through `StateVerificationFailed` (`StageRollbackRequired`) -> `StateRollingBack`, verifies live remote still owns `expectedAfter` (`ClassifyRemoteState == RemoteIntendedPresent`) so unrelated external admin changes are never overwritten (`StateConflictDetected`), and executes verified compensating rollback back to `before` (`StateRolledBack` / `StageRolledBack`, `ErrorCode: service_health_verification_failed`).

## Operator Exposure

- **CLI (`cmd/clivpn/phase3.go`, `internal/tui/render_phase3.go`)**: Adds `clivpn remediate preflight <#>`, `authorize <id>`, `lab-check <id> <lab-run-id>`, `--verify-health`, `--lab-run`, `--auth-ref`, and stage/health display in `RemediationOperations`, `RemediationStatus`, and `Report.Render()`.
- **Telegram (`internal/tgbot/bot.go`, `internal/tgbot/views.go`)**: Enriches `diff:<token>` with listener-vs-advertised port separation, DNS no-port references, active client impact warnings, and updates `apply`, `history`, and `safety` views with lifecycle stage and honest health status reporting.
