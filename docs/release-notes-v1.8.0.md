# Release Notes — CLIVPN AIO v1.8.0 (Milestone 5)

## Summary

`v1.8.0` completes **Milestone 5: Intelligent Service Recovery, DNS Failover & Self-Hosted n8n Orchestration**, transforming CLIVPN from passive monitoring into a safety-governed service reliability platform while resolving confirmed Milestone 4 regressions and preserving all Milestone 1–4 workflows.

## Resolved Milestone 4 Regressions

- **Inbound Traversal vs Endpoint Auth Separation**: Added HMAC-SHA256 `InboundTraversalProof` verification bound to `(job_id, target_port, challenge_nonce)` (`internal/benchmark/evidence/api.go`); uncorroborated endpoint-authenticated jobs now classify strictly as `PathEndpointAuthenticated` (`TrustLevelEndpointAuthenticated`).
- **Trust Tiers & Aggregation Integrity**: Added `MeasurementTrustLevel` across benchmark/optimizer packages and closed the `InboundID == 0` aggregation bypass (`internal/benchmark/aggregate/engine.go`).
- **Smoke vs Sustained Classification & Loaded RTT Isolation**: `internal/lab/probe.go` no longer masks `LoadedRTTMs` with unloaded ping values; `internal/experiment/experiment.go` blocks cross-class/smoke comparisons by default (`AllowSmokeComparison = false`).
- **Digest-Pinned Container Base Image**: Pinned `DefaultPinnedLabImage` (`alpine:3.21@sha256:bc21487101ae47172509130ee1092cc273a831968d64b617776d1f69c81e42ab`) with `RepoDigests` runtime validation in `internal/lab/isolation.go` and `.github/workflows/lab-runtime.yml`.
- **Bounded Artifact & Evidence Expiry**: Enforced fail-closed `ExpiresAt` checks in `internal/capability/` (`core_inventory` & `lab_runtime_artifacts`) and 14-day `DefaultMaxLabEvidenceAge` in `internal/benchmark/readiness.go`.
- **Forced Shadow Mode & Boundary Locks**: `internal/config.Load` permanently locks `optimizer.mode = "shadow"`, `optimizer.auto_apply = false`, `automation.allow_subscription_rewrite = false`, `dns_manager.allow_wildcard_perms = false`, and `n8n.require_signed_callbacks = true`.

## What's New in Milestone 5

- **Unified Incident Detection (`internal/automation/incidents.go`)**: Classifies 12 root-cause categories with confirmation windows, multi-source corroboration, freshness cutoffs, multi-node/ISP correlation, and strict ICMP-vs-app separation.
- **Deterministic Recovery Policy & Safety Controls (`internal/automation/policy.go`, `safety.go`)**: Four modes (`monitor`, `shadow` default, `approval`, `controlled_auto`), 11-field recovery plans, global/DNS/n8n pause switches, per-service freeze, cooldown/oscillation/retry caps, and quarantine handling.
- **Transactional DNS Recovery (`internal/dnsmanager/`)**: Provider-independent interface (`MockProvider` + optional scoped `CloudflareProvider`), strict zone allowlisting, owner tag verification, AES-256-GCM snapshots, durable per-record locks, drift detection, independent read-back + TLS/HTTP service health verification, crash reconciliation, and verified rollback.
- **Self-Hosted n8n Orchestration (`internal/orchestration/`, `deploy/n8n/`)**: Authenticated HMAC-SHA256 webhooks & callbacks, replay nonces, workflow allowlist, durable retry outbox, secret redaction, and 4 importable inactive n8n `1.95.3` templates + `docker-compose.yml`.
- **Advisory AI Supervisor (`internal/ai/supervisor.go`)**: Privacy-scrubbed incident summaries with `CanAuthorizeMutation = false` and automatic deterministic fallback.
- **CLI, Persian Telegram Panel & Daemon**: New `clivpn automation|incidents|dns|n8n` CLI commands, 11-view Persian Telegram Automation Center (`auto:*`), daemon runtime orchestration + SQLite `migrateMilestone5` (safe v1.7.0 -> v1.8.0 upgrade), and `subproxy` failover compatibility verification.

## Upgrade Compatibility & Honest Scope Note

- Upgrading from `v1.7.0` automatically applies additive SQLite migrations (`migrateMilestone5`) preserving all existing nodes, inbounds, benchmark evidence, lab runs, and remediation history.
- Unit tests, `-race` detector checks, SQLite migration tests, HTTP mock provider tests, and live containerized `docker.n8n.io/n8nio/n8n:1.95.3` integration tests verify all Milestone 5 logic; live Iranian ISP agents (`TCI`, `Irancell`, `MCI`, `Shatel`) and live production Cloudflare account credentials are not executed in CI and remain cleanly gated until operator deployment.
