# CLIVPN AII Phase 6 — Self-Hosted n8n Orchestration

CLIVPN uses self-hosted n8n as an asynchronous, evidence-driven orchestration and notification layer **strictly outside the live user VPN traffic path**. CLIVPN retains sole ownership over DNS locks, 3x-ui reads, remediation preflight checks, rollback transactions, and safety gates.

---

## 1. Canonical Workflow Architecture (`deploy/n8n/`)

Rather than proliferating unmanaged workflows, CLIVPN preserves the **four canonical allowlisted workflows** at workflow contract version `2.0.0` (`tags`: `clivpn-v1.9.0`, `clivpn-wf-v2.0.0`) and routes modular AII event types inside them:

| Workflow ID | Webhook Path | Template File | Routed AII Responsibilities |
|---|---|---|---|
| `incident_notification` | `/webhook/clivpn/incident-notification` | `deploy/n8n/incident-notification.json` | Infrastructure discovery, DNS/inbound sync telemetry, config drift, service quality monitoring, performance analysis, incident classification, AI diagnostic requests, server capacity alerts, daily intelligence summary, critical escalation |
| `authorized_dns_recovery` | `/webhook/clivpn/authorized-dns-recovery` | `deploy/n8n/authorized-dns-recovery.json` | Authorized DNS failover coordination (`dns.recovery_authorized`), Phase 5 authorized infrastructure change coordination (`change.authorized`) |
| `recovery_verification` | `/webhook/clivpn/recovery-verification` | `deploy/n8n/recovery-verification.json` | Post-recovery health & DNS readback verification (`dns.recovery_verified`), post-change verification (`change.post_verified`) |
| `recovery_failure_report` | `/webhook/clivpn/recovery-failure-report` | `deploy/n8n/recovery-failure-report.json` | Recovery failure reporting (`dns.recovery_failed`), Phase 5 rollback & manual-intervention reporting (`change.rollback_reported`) |

Inside `incident_notification`, an explicit workflow router branch (`Urgent Health or Escalation Route`) separates urgent health/escalation traffic (`incident.critical_escalated`, `capacity.alert`, `service.quality_monitored`, `incident.classified`) from routine sync/intelligence telemetry (`infra.discovery_report`, `dns.inventory_synced`, `inbound.inventory_synced`, `config.drift_detected`, `performance.analysis_report`, `ai.diagnostic_requested`, `intelligence.daily_summary`).

All templates ship with `"active": false`, contain zero embedded secrets or execute-command nodes (`n8n-nodes-base.executeCommand`, `ssh`, `ftp`), and sign their optional completion callbacks with `$env.CLIVPN_N8N_SIGNING_SECRET`.

---

## 2. Versioned Event Contract (`aii/v1`)

Every event validated via `orchestration.ValidateEventEnvelope` must satisfy:

- `schema_version`: `"aii/v1"` (`ErrUnsupportedSchemaVersion` otherwise)
- `workflow_version`: expected template contract version (default `"2.0.0"`)
- `event_id`: unique non-empty sanitized ID
- `correlation_id`: tracing identifier connecting sync/incident/change episodes
- `operation_id`: required for recovery/change/verification/rollback workflows
- `event_type`: allowlisted route key
- `source`: emitting subsystem (`sync_coordinator`, `orchestrator`, `remediation_engine`, `capacity_monitor`, `analyzer`, `ai_digest`, `operator_request`)
- `timestamp`: non-zero UTC timestamp
- `resource_scope`: `{kind, node_id, inbound_id, service_id, zone, fqdn, panel_id, isp, objective}` where `kind` is one of `cluster | zone | dns_record | service_endpoint | inbound | node | pipeline`
- `severity`: `info | warning | critical`
- `priority`: `1` (urgent) .. `3` (routine); `"critical"` events are promoted to `1`
- `sanitized_payload` & `evidence_refs`: recursively stripped of `bearer`, `token`, `password`, `api_key`, proxy URIs (`vless://`, `vmess://`, etc.), and UUIDs before HTTP transmission or persistence
- `idempotency_key`: mandatory per-event deduplication key

### Full Event Matrix

| `event_type` | Target Workflow | Default Priority | Default Coalesce Key Pattern |
|---|---|---|---|
| `infra.discovery_report` | `incident_notification` | `3` (Routine) | `infra.discovery:<kind>:<target>` |
| `dns.inventory_synced` | `incident_notification` | `3` (Routine) | `dns.sync:<kind>:<target>` |
| `inbound.inventory_synced` | `incident_notification` | `3` (Routine) | `inbound.sync:<kind>:<target>` |
| `config.drift_detected` | `incident_notification` | `2` (Normal) | `config.drift:<kind>:<target>` |
| `service.quality_monitored` | `incident_notification` | `1` (Urgent) | `service.quality:<kind>:<target>` |
| `performance.analysis_report` | `incident_notification` | `3` (Routine) | `perf.analysis:<kind>:<target>` |
| `incident.classified` | `incident_notification` | `2` (Normal) | `incident.classified:<kind>:<target>` |
| `ai.diagnostic_requested` | `incident_notification` | `2` (Normal) | `—` |
| `capacity.alert` | `incident_notification` | `1` (Urgent) | `capacity.alert:<kind>:<target>` |
| `intelligence.daily_summary` | `incident_notification` | `3` (Routine) | `daily.summary:<kind>:<target>` |
| `incident.critical_escalated` | `incident_notification` | `1` (Urgent) | `—` |
| `dns.recovery_authorized` | `authorized_dns_recovery` | `1` (Urgent) | `—` |
| `change.authorized` | `authorized_dns_recovery` | `1` (Urgent) | `—` |
| `dns.recovery_verified` | `recovery_verification` | `2` (Normal) | `—` |
| `change.post_verified` | `recovery_verification` | `2` (Normal) | `—` |
| `dns.recovery_failed` | `recovery_failure_report` | `1` (Urgent) | `—` |
| `change.rollback_reported` | `recovery_failure_report` | `1` (Urgent) | `—` |

---

## 3. Security & Non-Authorization Guarantees

- **Strict Mutual Authentication**: Requests and callbacks carry `X-CLIVPN-Timestamp`, `X-CLIVPN-Nonce`, `X-CLIVPN-Signature` (`sha256=HMAC(secret, ts + "\n" + nonce + "\n" + rawBody)`), `X-CLIVPN-Schema-Version`, and `X-CLIVPN-Workflow-Version`.
- **Replay Protection**: Validated callback nonces are stored persistently in `orchestration_seen_nonces` for `2 * max_clock_skew_seconds + 1m`; replays return `409 Conflict` (`ErrReplayDetected`).
- **Mutation Non-Authorization**: Callback payloads claiming `grant_mutation`, `authorize_mutation`, `authorized`, `bypass_approval`, or `approved_by` (`n8n` / `webhook`) fail with `403 Forbidden` (`ErrUnauthorizedMutationClaim`) and write an `automation_audit_events` entry.
- **SSRF & Redirect Guard**: Non-loopback plain `http://` targets fail closed (`ErrInsecureTransport`); HTTP redirects are blocked (`http.ErrUseLastResponse`).
- **Bounded Callback Execution**: `CallbackHandler` wraps sinks with `callback_timeout_seconds` (default `10s`), returning `504 Gateway Timeout` on stalled sinks without corrupting execution state.

---

## 4. Reliability, Backpressure & Recovery Procedures

### Outbox Queue Behavior
- **Priority Ordering**: `ClaimDueOutbox` orders due entries by `priority ASC, next_attempt_at ASC, created_at ASC`.
- **Coalescing**: Unsent `queued` events sharing `(workflow_name, event_type, coalesce_key)` inside `coalesce_window_seconds` update the existing record payload and increment `coalesced_count`.
- **Bounded Backpressure**: Once active pending count reaches `max_queue_depth` (default `500`), new routine items fail with `ErrQueueBackpressure`, while `priority = 1` urgent alerts evict the oldest unsent routine (`priority >= 3`) record cleanly.
- **Outage Degradation**: When n8n fails its `/healthz` pre-check during outbox polling, `ProcessOutboxOnce` probes at most one urgent (`priority <= 1`) item per cycle and leaves lower-priority events queued instead of exhausting retries across the whole queue.

### Out-of-Order & Version Mismatch Guards
- Callbacks whose `sequence` is older than `last_sequence`, whose `timestamp` precedes `last_event_at`, or that attempt to overwrite terminal `succeeded` / `failed` state fail with `409 Conflict` (`ErrOutOfOrderCallback`).
- Callbacks or installed workflows whose `workflow_version` diverges from `expected_workflow_version` (default `"2.0.0"`) fail with `409 Conflict` (`ErrWorkflowVersionMismatch`) and raise `workflow_version_mismatches` in CLI, health endpoints, and Telegram `auto:n8n`.

### Operator Recovery Commands

```bash
# 1. Inspect queue depth, coalesced counts, dead letters, and version mismatches
clivpn n8n status --json
clivpn n8n outbox

# 2. Validate local workflow templates before deployment
clivpn n8n validate --dir deploy/n8n --json

# 3. Requeue failed dead-letter items after n8n maintenance or container restart
clivpn n8n requeue --all
clivpn n8n requeue --id obx-12345 --flush

# 4. Converge workflow templates if version mismatches are reported
clivpn n8n setup --install
```

Operators can also monitor status, view version mismatch alerts, trigger `Requeue Dead-Letters` (`auto:n8n:requeue`), and run bounded outbox flushes (`auto:n8n:flush`) from the Telegram Admin Automation Center (`auto:n8n`).
