# Self-Hosted n8n Integration (`internal/orchestration` & `deploy/n8n`)

CLIVPN integrates with self-hosted n8n (`docker.n8n.io/n8nio/n8n:1.95.3@sha256:509c9138e88a94bc0a5396f1ce3d3040034206ef74c99b5a72128d95f8101adb`) while keeping CLIVPN as the sole decision, policy, DNS lock, and safety engine.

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
- [`deploy/n8n/docker-compose.yml`](../deploy/n8n/docker-compose.yml) (digest-pinned n8n `1.95.3`, loopback binding, non-root `node` UID 1000, `N8N_BLOCK_ENV_ACCESS_IN_NODE=false`)
- [`deploy/n8n/.env.example`](../deploy/n8n/.env.example)

## Installation & Validation Commands

```bash
# Validate template schemas, active=false posture, forbidden nodes, and secret hygiene
clivpn n8n validate --dir deploy/n8n --json

# Deploy self-hosted n8n container
cd deploy/n8n
cp .env.example .env
# Edit .env and set CLIVPN_N8N_SIGNING_SECRET & CLIVPN_CALLBACK_URL
docker compose up -d

# Import workflows disabled by default, inspect in UI, and activate explicitly
docker compose exec n8n n8n import:workflow --input=/templates/incident-notification.json
docker compose exec n8n n8n import:workflow --input=/templates/authorized-dns-recovery.json
docker compose exec n8n n8n import:workflow --input=/templates/recovery-verification.json
docker compose exec n8n n8n import:workflow --input=/templates/recovery-failure-report.json
```

> **Note**: n8n callbacks never grant mutation permission in CLIVPN; they only report execution status, diagnostics, or external notification confirmations.
