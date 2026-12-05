# CLIVPN AIO Milestone 5 (`v1.8.0`) — Intelligent Service Recovery, DNS Failover & Self-Hosted n8n Orchestration

Milestone 5 upgrades CLIVPN from passive monitoring into an evidence-based, safety-first service reliability platform while preserving all Milestone 1–4 capabilities and strict production safety boundaries.

## Key Capabilities Delivered in `v1.8.0`

1. **Milestone 4 Regression Corrections**:
   - Separated `PathEndpointAuthenticated` from verified inbound traversal (`ComputeInboundTraversalProof` / `VerifyInboundTraversalProof`), introducing 6-tier `MeasurementTrustLevel`.
   - Closed the `InboundID == 0` aggregation bypass and stopped overwriting sustained throughput benchmarks or loaded RTT with smoke tests / unloaded ping RTT.
   - Pinned laboratory Docker base image by immutable SHA-256 digest (`alpine:3.21@sha256:bc21487101ae47172509130ee1092cc273a831968d64b617776d1f69c81e42ab`) with `RepoDigests` enforcement.
   - Bound capability and runtime artifact trust with strict `ExpiresAt` deadlines (`IsExpired` / `UsableInLabAt`, fail closed on zero timestamps) and 14-day `DefaultMaxLabEvidenceAge`.
   - Forced `optimizer.mode = "shadow"` and clamped lab resource ceilings in `config.Load`.
2. **Unified Incident Detection & Correlation (`internal/automation/incidents.go`, `prober.go`)**:
   - Classifies service behavior into all 12 canonical incident categories (`dns_resolution_failure`, `dns_record_inconsistency`, `tls_certificate_failure`, `endpoint_unavailable`, `application_health_failure`, `node_offline`, `resource_exhaustion`, `performance_degradation`, `measurement_infrastructure_failure`, `widespread_network_incident`, `insufficient_evidence`, `unknown_root_cause`).
   - Enforces confirmation windows, minimum independent observation sources, evidence freshness, widespread multi-node/multi-ISP correlation, and strict ICMP-vs-application separation so ping loss alone never triggers DNS mutation.
3. **Deterministic Policy & Persistent Safety Controls (`internal/automation/policy.go`, `safety.go`)**:
   - Modes: `monitor`, `shadow` (default), `approval`, and `controlled_auto` (disabled unless explicitly authorized by an administrator via config and restricted to allowlisted low-risk actions).
   - 11-field `RecoveryPlanRecord` audit structure, cooldowns, oscillation window caps, incident retry budgets, global/DNS/n8n pauses, per-service freeze, and conflict quarantine.
4. **Isolated Transactional DNS Recovery (`internal/dnsmanager/`)**:
   - Provider-independent `Provider` interface with `MockProvider` and optional scoped `CloudflareProvider` (`zone:dns_records:edit` scope only, zero `DELETE` calls).
   - Strict zone allowlist, ownership tag verification, encrypted AES-256-GCM before/after/restored snapshots (`remediate.KeyRing`), per-record lease locking, optimistic concurrency drift detection, independent read-back + separate TLS/HTTP service health verification, crash recovery reconciliation, and verified compensating rollback.
5. **Self-Hosted n8n Orchestration (`internal/orchestration/`, `deploy/n8n/`)**:
   - Strict workflow allowlist (4 canonical workflows), HTTPS-by-default transport, constant-time HMAC-SHA256 request & callback signing, replay protection (`orchestration_seen_nonces`), bounded payload/response caps, recursive secret redaction, durable `automation_outbox` retries, and 4 importable inactive n8n v1.95.3 workflow templates.
6. **CLI, Persian Telegram Panel, Daemon & Subscriptions**:
   - CLI `clivpn automation`, `clivpn incidents`, `clivpn dns`, `clivpn n8n`, and `clivpn version` (`v1.8.0`).
   - Persian Telegram Automation Center (`auto:*` menu with 11 views/actions, strict admin verification, secret redaction).
   - Smart Subscription preservation verified across DNS failover so client URLs, UUID credentials, and `⚡ Speed` / `🎮 Gaming` groups remain intact.

## Documentation Map

- Architecture & state machines: [docs/automation-architecture.md](automation-architecture.md)
- Transactional DNS recovery: [docs/dns-recovery.md](dns-recovery.md)
- Self-hosted n8n integration: [docs/n8n-integration.md](n8n-integration.md)
- Security model & invariants: [docs/automation-security.md](automation-security.md)
- Persian operator runbook: [docs/incident-recovery-runbook.md](incident-recovery-runbook.md)
- Release notes: [docs/release-notes-v1.8.0.md](release-notes-v1.8.0.md)
