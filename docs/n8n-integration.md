# Self-Hosted n8n Integration (`internal/orchestration` & `deploy/n8n`)

CLIVPN integrates with self-hosted n8n (`docker.n8n.io/n8nio/n8n:3.4.4@sha256:239af82b5092901ccf086942e1312a535faf6e329053ba653dad310eba119d19`) while keeping CLIVPN as the sole decision, policy, DNS lock, and safety engine. The previously pinned `1.95.3` image failed security review and is refused by `MinSupportedVersion = "3.4.4"`.

## Security & Reliability Controls

- **Strict Workflow Allowlist**: Only the 4 canonical workflows can ever be dispatched or accept callbacks:
  1. `incident_notification` (`/webhook/clivpn/incident-notification`)
  2. `authorized_dns_recovery` (`/webhook/clivpn/authorized-dns-recovery`)
  3. `recovery_verification` (`/webhook/clivpn/recovery-verification`)
  4. `recovery_failure_report` (`/webhook/clivpn/recovery-failure-report`)
- **Transport & Redirect Protection**: Plain `http://` is rejected for non-loopback endpoints (`ErrInsecureTransport`); HTTP redirects are blocked (`http.ErrUseLastResponse`) so bearer/HMAC credentials never leak across origins.
- **HMAC-SHA256 Signing & Replay Protection**: Both outbound requests and inbound `/api/v1/n8n/callback` payloads are signed using `sha256=HMAC(secret, timestamp + "\n" + nonce + "\n" + rawBody)` checked in constant time within `max_clock_skew_seconds` (default 300s). Validated nonces are persisted in `orchestration_seen_nonces`; replays fail with `409 Conflict`.
- **Bounded Size & Secret Redaction**: Bodies are bounded (`callback_max_bytes` 256KiB, `max_response_bytes` 64KiB), and proxy URIs (`vless://`, `vmess://`, `trojan://`, etc.), bearer tokens, UUIDs, and API keys are redacted before persistence in `workflow_executions` and `automation_audit_events`.
- **Durable Outbox & Graceful Degradation**: Failed webhook dispatches enqueue cleanly in `automation_outbox` with exponential backoff and `dead_letter` caps. n8n outages never crash or block healthy CLIVPN services.

## Importable Workflow Templates (`deploy/n8n/`)

- [`deploy/n8n/incident-notification.json`](../deploy/n8n/incident-notification.json) (`active: false`)
- [`deploy/n8n/authorized-dns-recovery.json`](../deploy/n8n/authorized-dns-recovery.json) (`active: false`)
- [`deploy/n8n/recovery-verification.json`](../deploy/n8n/recovery-verification.json) (`active: false`)
- [`deploy/n8n/recovery-failure-report.json`](../deploy/n8n/recovery-failure-report.json) (`active: false`)
- [`deploy/n8n/docker-compose.yml`](../deploy/n8n/docker-compose.yml) (digest-pinned n8n `3.4.4`, loopback-only `127.0.0.1:5678`, non-root `node` UID 1000, `N8N_PUBLIC_API_DISABLED=true`, `N8N_COMMUNITY_PACKAGES_ENABLED=false`)
- [`deploy/n8n/.env.example`](../deploy/n8n/.env.example)

## Durable Outbox, Coalescing & Backpressure (Phase 6)

- **Versioned Event Envelope (`aii/v1`)**: All outbound triggers carry `schema_version = "aii/v1"`, `workflow_version` (bundled `"2.0.0"`), `event_id`, `correlation_id`, `event_type`, `source`, `timestamp`, `resource_scope`, `config_revision`, `evidence_refs`, `severity`, `priority`, and `idempotency_key`.
- **Priority, Coalescing & Bounded Backpressure**:
  - Urgent health/escalation/change events (`priority = 1`) dequeue before normal drift/classification (`priority = 2`) and routine telemetry (`priority = 3`).
  - Repetitive queued events sharing `(workflow_name, event_type, coalesce_key)` merge within `coalesce_window_seconds` (default `60s`).
  - Pending outbox growth is bounded by `max_queue_depth` (default `500`), evicting stale routine reports before rejecting new items while protecting urgent service-health alerts.
- **Dead-Letter Replay & Out-of-Order Guard**:
  - Requeue permanently failed dispatches via `clivpn n8n requeue [--id <obx-id> | --all] [--workflow <name>] [--flush]` or Telegram `auto:n8n`.
  - Stale or out-of-order callbacks (`ErrOutOfOrderCallback`) and workflow-version mismatches (`ErrWorkflowVersionMismatch`) return `409 Conflict` without regressing terminal execution state.
  - See [AII n8n Orchestration Architecture & Runbook](./aii/n8n-orchestration.md) for the complete 14-route event matrix and failure recovery procedures.

## Zero-Touch Installation & Validation Commands

```bash
# Guided read-only check (detects container, checks n8n >= 3.4.4, validates workflows & auth)
clivpn n8n setup --json

# Operator-approved dedicated deployment (generates 0600 keys, starts compose, imports & publishes workflows idempotently)
clivpn n8n setup --deploy --yes

# Converge workflow updates idempotently against an existing CLIVPN-managed container
clivpn n8n setup --install

# Validate bundled template schemas, webhookId, active=false posture, forbidden nodes, and secret hygiene
clivpn n8n validate --dir deploy/n8n --json

# Inspect queue backlog, priority/coalesced metrics, and replay dead-letter items safely
clivpn n8n status --json
clivpn n8n outbox
clivpn n8n requeue --all --flush
```

> **Note**: n8n callbacks never grant mutation permission in CLIVPN (`ErrUnauthorizedMutationClaim`); they only report execution status, diagnostics, or external notification confirmations.
