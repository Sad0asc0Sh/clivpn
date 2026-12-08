# CLIVPN AII — Phased Implementation Roadmap & Migration Strategy

- **Baseline Reference**: `HEAD 7acf8c4` (`v1.10.0`), audited in `docs/aii/architecture-audit.md`
- **Core Rule**: Reuse and extend existing packages (`xui`, `dnsmanager`, `storage`, `daemon`, `automation`, `remediate`, `subproxy`, `optimizer`, `benchmark`, `orchestration`, `ai`, `lifecycle`); never build competing parallel subsystems or place AI/`n8n` inside the user data path.
- **Preserved Invariants**: `AllowSubscriptionRewrite=false`, `CanAuthorizeMutation=false`, zero artificial bandwidth throttling, operator locks & emergency-stop supremacy, and strict `Speed` vs `Gaming` objective distinction.

---

## Roadmap Overview

| Phase | Objective & Audit Gaps Resolved | Primary Packages Extended | Dependency / Risk Profile |
| :--- | :--- | :--- | :--- |
| **Phase 1** | **Infrastructure Discovery, Inbound Normalization & DNS Dependency Mapping** (fixes `Endpoints=0`/`Records=0`, inbound metadata loss, missing pagination/stale pruning, unsafe registration defaults) | `internal/xui`, `internal/dnsmanager`, `internal/storage`, `internal/daemon`, `cmd/clivpn` | Additive SQLite schema + explicit `schema_version` table; zero real DNS/panel writes during discovery. |
| **Phase 2** | **Protocol-Aware Health Probes, Unified Locks & Control Plane Consolidation** (fixes hardcoded `443`/`/healthz`, dual setup/locks/logs/legacy token debt) | `internal/automation`, `internal/dnsmanager`, `internal/remediate`, `internal/storage`, `internal/lifecycle`, `internal/sync` | Preserves backward-compatible CLI aliases (`init`/`setup`) & node auth migration grace window. |
| **Phase 3** | **Evidence Fusion & Objective-Aware Subscription Optimization** (connects `benchmark_aggregates` + `optimizer` `Speed`/`Gaming` scoring across `TCI`, `Irancell`, `MCI`, `Shatel` into `subproxy`) | `internal/optimizer`, `internal/analyzer`, `internal/subproxy`, `internal/benchmark/*`, `internal/daemon` | Strictly reordering only; falls back cleanly to passive/passthrough when `INSUFFICIENT_EVIDENCE`. |
| **Phase 4** | **Controlled Coordinated Remediation & Post-Change Verification** (links MCP port rotation, DNS compatibility checks, `subproxy` refresh, and independent pre/post verification) | `internal/remediate`, `internal/automation`, `internal/dnsmanager`, `internal/subproxy`, `internal/mcp` | Enforces unified dependency lock, revision CAS, encrypted snapshot rollback, and manual/approval gates. |
| **Phase 5** | **Structured AII Supervision & Hardened `n8n` Operations** (typed advisory actions, strict secret stripping, callback loop/network hardening across `deploy/n8n` & `orchestration`) | `internal/ai`, `internal/orchestration`, `deploy/n8n`, `internal/automation`, `internal/tgbot` | AI remains strictly advisory (`CanAuthorizeMutation=false`); `n8n` stays off data plane. |
| **Phase 6** | **Security Patching, Staging Verification & Controlled Field Evidence Rollout** (`govulncheck` Go `1.26.11+`, Docker `n8nintegration`/`labruntime`, Debian/Ubuntu install test, `TCI`/`Irancell`/`MCI`/`Shatel` field probes) | `.github/workflows/*`, `go.mod`, `docs/*`, field agent deployment | Requires explicit operator authorization & real infrastructure availability. |

---

## Phase Details

### Phase 1 — Complete Discovery, Inbound Metadata & DNS-to-Inbound Mapping
- **Scope**:
  - Extend `internal/xui`: parse full `streamSettings` (`tlsSettings` SNI/ALPN/cert host, `realitySettings` `dest`/`serverNames`/`shortIds`, `wsSettings` `path`/`Host`, `xhttpSettings`, `grpcSettings` `serviceName`), `listen`, `settings` client count, and stats while remaining read-only.
  - Extend `internal/dnsmanager`: add paginated `ListRecords(ctx, zone)` to `Provider` and `CloudflareProvider` (`page`/`per_page`) strictly restricted to configured `allowed_zones` (`dgkkala.ir`, `dgkkala1.ir`), plus `MockProvider` parity tests.
  - Extend `internal/storage`: add explicit `schema_version` ledger, normalized inbound metadata columns, soft-prune/tombstone stale 3x-ui inbounds in `UpsertInbounds`, and a normalized `endpoint_inbound_bindings` dependency mapping table.
  - Extend `internal/daemon` & `cmd/clivpn`: trigger safe read-only DNS & endpoint discovery inside `SyncOnce`/startup reconciliation; remove unsafe true defaults (`Authorized=true`, `CertCompatible=true`, `OwnershipVerified=true`, empty `OwnerTag == ""` bypass) in `register-endpoint`.
- **Verification**: Mock Cloudflare + mock 3x-ui unit/integration tests validating pagination, empty->populated `service_endpoints` & `managed_dns_records` counts, stale inbound pruning, and fail-closed ownership verification.

### Phase 2 — Protocol-Aware Probing & Control-Plane Consolidation
- **Scope**:
  - Update `internal/automation/prober.go` (`NetServiceProber`) and `internal/dnsmanager/engine.go` (`HTTPServiceHealthChecker`) to probe using discovered `InboundID` port/SNI/transport profiles instead of hardcoded `443` + `/healthz`.
  - Introduce shared resource-dependency locking spanning `inbound_locks`, `dns_record_locks`, and `coordination_leases` so coupled inbound/DNS changes cannot conflict.
  - Deprecate duplicate CLI setup drift (`init_setup.go` delegating cleanly to `lifecycle.Controller`) and add migration auditing + deprecation path for legacy plaintext `settings["node_tokens"]`.
  - Add unified query view/repository helpers unifying `alerts_log`, `maintenance_events`, `automation_audit_events`, and transition ledgers without breaking existing tables.

### Phase 3 — Active + Passive Telemetry Fusion & `Speed`/`Gaming` `subproxy`
- **Scope**:
  - Extend `internal/optimizer` & `internal/benchmark/aggregate` to produce objective-separated (`Speed` vs `Gaming`) and freshness-graded route scores per Iranian ISP (`TCI`, `Irancell`, `MCI`, `Shatel`), explicitly surfacing `missing` vs `stale` vs `INSUFFICIENT_EVIDENCE` vs `measured-zero`.
  - Extend `internal/subproxy` (and optional query/profile group awareness without altering client URLs) so `⚡ Speed` and `🎮 Gaming` groups/links reflect real sustained DL/UL goodput (`Speed`) vs `-P95RTT` + low loss (`Gaming`), preserving `allow_subscription_rewrite=false` and zero synthetic rate limits.
  - Consider extracting `subproxy.Config` dependencies so `internal/config` does not create unwanted transitive coupling into `orchestration`.

### Phase 4 — Evidence-Driven Coordinated Remediation
- **Scope**:
  - Bridge `internal/remediate` (MCP port rotation / disable), `internal/dnsmanager` (compatibility check & failover), and `internal/subproxy` (cache invalidation/ranking refresh) through transactional coordination plans in `internal/automation`.
  - Require pre-change snapshot sealing, revision CAS checks, operator approval/lock checks, and independent post-change probe + benchmark verification before marking recovery succeeded, or automatic rollback on failure.

### Phase 5 — AII Supervision & `n8n` Operational Hardening
- **Scope**:
  - Extend `internal/ai` output structs with typed, deterministic `ProposedAction` recommendations validated by policy gates (`automation`/`remediate`) while keeping `CanAuthorizeMutation=false` and zero credential/UUID leakage.
  - Harden `deploy/n8n` & `internal/orchestration` (automated tests for `deploy/n8n`, bridge-safe callback validation, structured incident correlation) while keeping the 4-workflow allowlist or explicit versioned expansions strictly HMAC-signed.

### Phase 6 — Security Patching, Staging Gate & Field Evidence
- **Scope**:
  - Update Go toolchain requirement/CI image to `go1.26.11+` (eliminating the 32 reachable `govulncheck` stdlib CVEs) and normalize repository LF/CRLF `.gitattributes` policy if needed.
  - Execute full CI gates (`n8nintegration`, `labruntime`, `scripts/test_install.sh` on Ubuntu/Debian) and enroll residential benchmark agents across `TCI`, `Irancell`, `MCI`, and `Shatel` before claiming measured goodput or production SLO readiness.

---

## Migration & Rollback Strategy (Across All Phases)

1. **Database Migrations (`internal/storage`)**:
   - Every schema migration MUST remain additive (`CREATE TABLE IF NOT EXISTS`, `ALTER TABLE ADD COLUMN` guarded by `PRAGMA table_info`) and run inside transactions where SQLite permits, after creating an automatic pre-migration SQLite backup file (`insight.db.bak-<version>-<ts>`).
   - Never drop or destructively rewrite pre-existing v1.10.0 tables (`inbounds`, `service_endpoints`, `managed_dns_records`, `remediation_log`, `isp_rankings`) during Phases 1–4 so rolling back to `v1.10.0` binary remains non-breaking (`NULL`/default columns ignored by older code, legacy rows with `snapshot_schema_version = NULL` kept untouched).
2. **Configuration Compatibility (`internal/config`)**:
   - Unknown YAML keys are preserved; new AII fields must default safely to read-only/conservative values so existing `config.yaml` deployments continue booting cleanly on upgrade or binary rollback.
3. **Production Safety Rollback**:
   - Before any future live DNS (`dgkkala.ir`, `dgkkala1.ir`) or 3x-ui MCP write phase, snapshot envelopes sealed with `remediate.KeyRing` (AES-256-GCM) and revision checks guarantee single-command restore without touching client UUIDs or subscriptions.
