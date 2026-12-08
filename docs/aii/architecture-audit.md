# CLIVPN AII — Phase 0 Architecture Audit

- **Repository**: `Sad0asc0Sh/clivpn` (Go module `clivpn`)
- **Audited HEAD**: `7acf8c4` (`Merge feat/v1.10.0-unified-platform into main`), tag `v1.10.0`
- **Go Baseline**: `go 1.26.0` (`go.mod`), verified on `go1.26.0 linux/amd64` (WSL2 Alpine Linux v3.23)
- **Target DNS Zones in Scope**: `dgkkala.ir`, `dgkkala1.ir`
- **Target Primary ISPs**: `TCI`, `Irancell`, `MCI`, `Shatel`
- **Traffic Objectives Preserved**: `Speed` vs `Gaming` (plus `Balanced`)

> **Separation Principle**: Sections 1 through 3 record **verified current code facts** directly observed in the repository at `7acf8c4`. Section 4 is strictly separated as the **proposed AII target architecture**. No code, database, DNS, or production configuration was mutated during Phase 0.

---

## 1. Capability Classification Summary

Every capability in the audit scope is classified using the five mandatory Phase 0 statuses:

| Capability / Component | Package(s) | Classification | Verified Evidence & Key Gaps |
| :--- | :--- | :--- | :--- |
| Forced configuration safety invariants | `internal/config` | **implemented and verified** | `config.Load` permanently forces `Optimizer.Mode="shadow"`, `Optimizer.AutoApply=false`, `Remediation.AutoApply=false`, `Capability.DiscoveryMode="read_only"`, `Lab.Mode="isolated"`, `Lab.AllowProductionAccess=false`, `Automation.AllowSubscriptionRewrite=false`, `DNSManager.AllowWildcardPerms=false`, `N8N.RequireSignedCallbacks=true`. |
| Emergency stop & operator locks | `internal/remediate`, `internal/automation`, `internal/storage` | **implemented and verified** | Inbound locks (`inbound_locks`), DNS locks (`dns_record_locks`), coordination leases (`coordination_leases`), pause flags (`remediation_paused`, `automation_paused`, `dns_paused`), emergency stop state validated in unit tests. |
| Advisory-only AI supervisor & redaction | `internal/ai` | **implemented and verified** | Zero imports to `remediate`, `mcp`, `dnsmanager`, `orchestration`, `xui`, `subproxy`, `sync`, `tuner`; `CanAuthorizeMutation=false`; `Sanitize` + regex redaction; strict JSON validation; deterministic Persian fallback. |
| Encrypted remediation & DNS snapshots | `internal/remediate`, `internal/dnsmanager` | **implemented and verified** | `KeyRing` AES-256-GCM snapshot sealing; legacy rows with `snapshot_schema_version = NULL` rejected for automated rollback. |
| Subscription identity & header preservation | `internal/subproxy` | **implemented and verified** | Preserves raw/base64/Clash links, `STATUS=`, `Subscription-Userinfo`, `Profile-Update-Interval`, UUIDs, credentials, and `⚡ Speed` / `🎮 Gaming` Clash proxy groups; zero link deletion or URL rewriting. |
| Benchmark trust tiers & anti-poisoning | `internal/benchmark`, `internal/benchmark/agent`, `internal/benchmark/endpoint` | **implemented and verified** | Rejects node tokens inside `NewNodeMeasurementBridge` (`AccessDatacenterVPS` lock), enforces `TrustLevel` separation (`sustained_benchmark` vs `functional_smoke` vs `latency_probe`), synthetic HTTP endpoint rate/budget/auth guards. |
| `n8n` allowlist, HMAC replay & outbox | `internal/orchestration`, `deploy/n8n` | **implemented and verified** | Restricted to 4 canonical workflows (`IsCanonicalWorkflow`), HMAC-SHA256, `orchestration_seen_nonces`, redirect blocker (`http.ErrUseLastResponse`), `RedactString`/`RedactAny`, exponential outbox (`5s`..`5m`, default `MaxRetries=3`, `dead_letter`). *(Container integration is blocked locally due to no Docker.)* |
| DNS zone discovery & endpoint inventory (`Endpoints=0`, `Records=0`) | `internal/dnsmanager`, `internal/daemon`, `cmd/clivpn` | **implemented but incomplete** | Zone authorization validates `allowed_zones`, but `Provider` lacks `ListRecords`, `CloudflareProvider.GetRecord` lacks pagination, and `daemon.SyncOnce` never discovers DNS records or service endpoints; population depends solely on manual `clivpn dns register-endpoint`. |
| 3x-ui inbound metadata collection & pruning | `internal/xui`, `internal/storage`, `internal/sync` | **implemented but incomplete** | `ListInbounds` fetches `/panel/api/inbounds/list/slim` (fallback `/list`), extracts only `network` & `security`, discarding SNI, Reality `dest`/`serverNames`/`shortIds`, WS/XHTTP/gRPC paths, listen, client counts, and stats; `UpsertInbounds` never prunes deleted inbounds. |
| Port remediation & cross-layer coupling | `internal/remediate`, `cmd/clivpn/phase3.go` | **implemented but incomplete** | Supports `ActionRotatePort` and `ActionDisableInbound` via MCP (`ActionRotateReality` is blocked as `CodeSecurityCritical`), requires manual trigger, and is unlinked from DNS updates, `subproxy` refresh, and post-change benchmarks. |
| `Speed` / `Gaming` objective & active evidence routing in `subproxy` | `internal/optimizer`, `internal/subproxy` | **implemented but incomplete** | `optimizer/purpose.go` models `Speed` vs `Gaming` (`G`/`G1`/`G2`, `-P95RTT`, `MaxGamingLoss=0.01`), while `subproxy` still reorders exclusively from passive 6h `isp_rankings` without active `benchmark_aggregates` or objective routing. |
| Setup & control-plane consolidation | `cmd/clivpn`, `internal/lifecycle`, `internal/storage` | **implemented but incomplete** | Coexisting `clivpn init` (`init_setup.go`) and `clivpn setup` (`setup_controller.go`), split lock/transition/event tables, and dual `node_credentials` + legacy `settings["node_tokens"]` auth paths. |
| Service registration & verification safety | `cmd/clivpn/milestone5.go` | **unsafe** | `register-endpoint` defaults `CertCompatible=true`, `OwnershipVerified=true`, `Authorized=true` even without `--verify-live`, and with `--verify-live` treats `rec.OwnerTag == ""` as verified (which later fails `ErrRecordOwnershipMismatch` during execution). |
| Non-443 / raw VPN health probes | `internal/automation/prober.go`, `internal/dnsmanager/engine.go` | **unsafe** | `NetServiceProber` hardcodes port `443` + HTTPS `HEAD /` and `HTTPServiceHealthChecker` defaults port `443` + `GET /healthz` (`200..299`), risking false-down detections on valid non-HTTP/non-443 VPN inbounds if bound directly. |
| Automatic DNS-to-inbound dependency graph & unified lock | `internal/storage`, `internal/automation`, `internal/dnsmanager`, `internal/remediate` | **missing** | No persistent schema mapping managed DNS hostnames (`dgkkala.ir`, `dgkkala1.ir`) to specific `node_id`/`inbound_id`/ports, nor atomic cross-resource locking across inbound and DNS mutations. |
| Automatic stale-inbound archival/deletion in SQLite | `internal/storage/storage.go` | **missing** | `UpsertInbounds` inserts/updates rows in `inbounds` without deleting or tombstone-marking inbounds removed in 3x-ui. |
| Explicit SQLite `schema_version` tracking table | `internal/storage/storage.go` | **missing** | Uses additive idempotent `CREATE TABLE IF NOT EXISTS` and `PRAGMA table_info` checks, with no explicit monotonic schema version ledger (`schema_version` exists only as payload/snapshot columns). |
| Native UDP / QUIC / XHTTP transport active datagram benchmarks | `internal/benchmark/endpoint` | **missing** | Controlled benchmark endpoint exposes HTTP handlers only (`/healthz`, `/rtt`, `/download`, `/upload`) over TCP/HTTP client/proxy paths. |
| Live Cloudflare DNS / 3x-ui MCP / `n8n` Docker / Xray lab gates | `.github/workflows/automation-integration.yml`, `.github/workflows/lab-runtime.yml` | **blocked by unavailable infrastructure** | No Docker daemon (`docker: not found`), no Cloudflare token, no live 3x-ui panel, and WSL2 uses Alpine v3.23 (`scripts/test_install.sh` requires Debian/Ubuntu). |
| Live Iranian ISP field telemetry (`TCI`, `Irancell`, `MCI`, `Shatel`) | `internal/benchmark`, `internal/automation/readiness.go` | **blocked by unavailable infrastructure** | No enrolled residential field agents across target ISPs; runtime correctly reports `INSUFFICIENT_EVIDENCE` rather than fabricating metrics. |

---

## 2. Detailed Findings Across the 14 Required Investigations

### Investigation 1 — Root Cause of `Endpoints=0` and `Records=0`
1. **No automatic discovery loop**: `daemon.SyncOnce` (`internal/daemon/daemon.go:47-82`) queries only `xui.Client.ListInbounds` and `ListNodes`, persisting into `inbounds` and `nodes`. It never invokes `dnsmanager`, never queries Cloudflare zones (`dgkkala.ir`, `dgkkala1.ir`), and never writes `service_endpoints` or `managed_dns_records`.
2. **Setup wizards check zone auth only**: `cmd/clivpn/init_setup.go:459-462` and `cmd/clivpn/setup_controller.go:451-455` invoke `cf.ValidateZoneAuthorization(ctx, z)` (which checks zone lookup permission via `/zones?name=`) and stop without enumerating DNS records or creating endpoint registrations.
3. **Manual-only population**: `service_endpoints` is written only by manual CLI command `clivpn dns register-endpoint` (`cmd/clivpn/milestone5.go:645-727`), and `managed_dns_records` is populated there only if `liveRec != nil || strings.EqualFold(cfg.DNSManager.Provider, "mock")` (`milestone5.go:691`).
4. **Cascading empty reads**: `cmd/clivpn/milestone5.go:538-555` (`clivpn dns status|endpoints|records`), `internal/tgbot/milestone5_views.go:384-396`, `internal/lifecycle/health.go:289`, `internal/doctor/doctor.go:331`, and `internal/automation/runtime.go:224` all read `st.ListServiceEndpoints()` and `st.ListManagedDNSRecords()`, accurately displaying `0` until manual registration occurs.

### Investigation 2 — Inbound Metadata Collection, Normalization, Persistence & Loss
- **Collection & Truncation (`internal/xui/client.go:19-29, 115-193`)**:
  - `ListInbounds` requests `/panel/api/inbounds/list/slim` first (fallback `/list`).
  - `xui.Inbound` retains only `ID`, `Port`, `Protocol`, `Transport`, `Security`, `Tag`, `Remark`, `Enable`, `Direct`.
  - `parseStreamSettings` (`lines 167-193`) unmarshals only `{Network string; Security string}`, silently discarding `tlsSettings` (SNI, ALPN, certificate domain), `realitySettings` (`dest`, `serverNames`, `shortIds`, public key), `wsSettings` (`path`, `headers.Host`), `xhttpSettings`, `grpcSettings` (`serviceName`), `listen`, `settings` (client count, flow), `sniffing`, `expiryTime`, and byte counters.
- **Persistence & Ghost Rows (`internal/storage/storage.go:99-103, 468-488`)**:
  - SQLite `inbounds` schema stores strictly `(id, node_id, port, protocol, transport, security, tag, direct)`.
  - `UpsertInbounds` inserts/updates rows with `ON CONFLICT(id, node_id) DO UPDATE`, **without** deleting or marking inbounds removed upstream in 3x-ui, causing deleted inbounds to linger in SQLite.
- **Downstream Propagation (`internal/sync/api.go:30-36`, `internal/subproxy/reorder.go`)**:
  - Node sync `Assignment` propagates only `InboundID, Port, Protocol, Transport, Security`.
  - Consequently, `automation`, `dnsmanager`, `doctor`, and `subproxy` cannot know which domain/SNI (`dgkkala.ir`, `dgkkala1.ir`) a panel inbound serves from panel telemetry alone.

### Investigation 3 — DNS Record Enumeration and Pagination Support
- `internal/dnsmanager/types.go:81-88`: `Provider` defines `Name`, `ValidateZoneAuthorization`, `GetRecord`, `CreateRecord`, `UpdateRecord`, `RestoreRecord` — **no `ListRecords` method exists**.
- `internal/dnsmanager/cloudflare_provider.go:189-238`: `GetRecord` issues `/zones/%s/dns_records?name=%s&type=%s` with zero `page` / `per_page` pagination parameters and returns an error (`ambiguous multiple dns records (%d)`) if more than one record matches.
- Positive safeguards verified in `CloudflareProvider`: strict `allowedZones` scoping (`dgkkala.ir`, `dgkkala1.ir` when configured), zero `DELETE` API calls, ownership metadata encoded via `clivpn-owner=` in record `comment`, and `mock_provider.go` fault injection for offline tests.

### Investigation 4 — Service Endpoint Registration and Ownership Verification
- `cmd/clivpn/milestone5.go:645-727` (`register-endpoint`):
  - Without `--verify-live`, creates a `ServiceEndpoint` with hardcoded `CertCompatible: true`, `OwnershipVerified: true`, `Authorized: true`, `HealthStatus: "unknown"`.
  - With `--verify-live`, checks live DNS and computes (`line 684`):
    `ep.OwnershipVerified = rec.OwnerTag == "" || rec.OwnerTag == cfg.DNSManager.ManagedRecordOwner`
  - **Conflict**: `dnsmanager/compatibility.go` requires `Authorized && OwnershipVerified` alongside `ApprovedBackups`, `CertCompatible`, `CertValidUntil`, and `sniMatches`; however, `dnsmanager/engine.go:359` strictly enforces `ErrRecordOwnershipMismatch` at mutation time if an existing record does not carry the matching `clivpn-owner=` tag. Treating `rec.OwnerTag == ""` as verified during registration causes false readiness followed by runtime execution failure.

### Investigation 5 — Potentially Unsafe Default Authorization and Certificate Verification Values
1. **`cmd/clivpn/milestone5.go:661-664, 684`** (**unsafe**): Synthetic `Authorized=true`, `CertCompatible=true`, `OwnershipVerified=true` on unverified `register-endpoint`, plus permissive `rec.OwnerTag == ""` fallback under `--verify-live`.
2. **`internal/automation/prober.go:132, 150, 178-186`** (**unsafe**): `NetServiceProber` hardcodes dial port `"443"` and sends TLS + HTTPS `HEAD /`, ignoring actual `ep.InboundID` port/transport.
3. **`internal/dnsmanager/engine.go:818-844`** (**unsafe** if misapplied to non-HTTP inbounds): `HTTPServiceHealthChecker` defaults to port `443` and path `"/healthz"`, expecting HTTP `200..299`, although it safely checks `leaf.NotAfter` via `time.Now().UTC().Before(leaf.NotAfter)` and uses standard system CA verification in `http.Client`.
4. **`internal/sync/client.go:46-47` & `internal/updater/updater.go:210-211`** (**implemented and verified** with caveat): Both set `InsecureSkipVerify: true` **only** inside `if strings.TrimSpace(pinSHA256) != ""` accompanied by `VerifyPeerCertificate` validating the SHA-256 hash of the leaf certificate (`tls.go` pinning). When unpinned, normal system CA/root verification remains active. *(Minor hardening gap: leaf pinning does not additionally verify certificate expiration or SAN match if a pinned self-signed cert expires.)*
5. **Config defaults (`internal/config/config.go`)** (**implemented and verified**): Fail-closed and shadow-locked at `Load()` and verified in `Validate()`. No wildcard DNS permissions (`AllowWildcardPerms=false`) and signed n8n callbacks (`RequireSignedCallbacks=true`) are non-overridable.

### Investigation 6 — Existing Port Management and Remediation Capabilities
- `internal/remediate/patch.go:24-44, 80-110`: Only `ActionRotatePort` (`port`) and `ActionDisableInbound` (`enable=false`) are permitted as executable patches (`allowedMutableFields = {"port": true, "enable": true}`).
- `ActionRotateReality` is permitted only as a plan/preview artifact and rejected at `Mutation.Validate()` with `CodeSecurityCritical`.
- Execution goes exclusively through `internal/mcp` JSON-RPC 2.0 Streamable HTTP (`/panel/api/mcp`) with AES-256-GCM snapshot sealing (`internal/remediate/snapshot.go`, requiring protocol in `vless|vmess|trojan|shadowsocks` with non-empty `clients`), inbound lock (`inbound_locks`), manual CLI/Telegram prepare->apply (`AutoApply` forced `false`), and transition ledger (`remediation_transitions`).
- **Missing linkage**: Port rotation does not notify `subproxy` to refresh upstream cache/rankings, does not check/update DNS dependencies, and does not trigger active post-mutation connectivity benchmarks.

### Investigation 7 — Subscription Generation, Synchronization & Supported Client Behavior
- **Mechanism (`internal/subproxy/proxy.go`, `reorder.go`, `subproxy_test.go`)**:
  - `subproxy` does **not** generate subscriptions and does **not** mint/rewrite client URLs (`automation.allow_subscription_rewrite` is permanently forced `false`).
  - It acts as an HTTP reverse passthrough in front of upstream panel URLs, preserving paths, query strings, `User-Agent`, `Subscription-Userinfo`, `Profile-Update-Interval`, `Content-Disposition`, `Content-Type`, client UUIDs/passwords, `STATUS=` pseudo-nodes, and unknown formats verbatim.
  - Supported payload formats: raw URI lines (`vless://`, `vmess://`, `trojan://`, `ss://`), Base64-encoded URI lists, and Clash YAML (`proxies` + `proxy-groups` member reordering, preserving `⚡ Speed` and `🎮 Gaming` groups and rules).
- **Critical Ranking Limitation**:
  - `subproxy` only queries `storage.Store` `isp_rankings` (written by passive `analyzer` with 6h TTL).
  - Unmatched links keep relative tail order and are never dropped; expired rankings trigger untouched passthrough.
  - It does **not** inspect requested client objective (`Speed` vs `Gaming`), active `benchmark_aggregates`, recent incident/DNS failover state, or port rotation events.

### Investigation 8 — `n8n` Workflow Allowlist, Authentication, Callbacks, Outbox & Retry Policies
- **Allowlist (`internal/orchestration/types.go`, `deploy/n8n/bundle.go`)**: `IsCanonicalWorkflow` strictly permits 4 embedded/validated workflows: `incident_notification`, `authorized_dns_recovery`, `recovery_verification`, `recovery_failure_report`. All bundled JSONs set `"active": false` and `deploy/n8n/docker-compose.yml` pins `n8n:3.4.4`, binds `127.0.0.1:5678`, and sets `N8N_PUBLIC_API_DISABLED=true`.
- **Auth & Anti-Replay (`internal/orchestration/callback.go`, `client.go`, `setup.go`)**:
  - Outbound webhook dispatches and inbound callbacks on `/api/v1/n8n/callback` require HMAC-SHA256 headers (`X-CLIVPN-Timestamp`, `X-CLIVPN-Nonce`, `X-CLIVPN-Signature`), skew window enforcement (`300s` in templates), constant-time verification, SQLite nonce replay tracking (`orchestration_seen_nonces`), and `CheckRedirect` returning `http.ErrUseLastResponse`.
  - Outbound payloads pass through `RedactString` / `RedactAny`.
- **Outbox & Retry (`internal/orchestration/outbox.go`)**:
  - Durable SQLite queue (`automation_outbox`) with default `MaxRetries=3` and exponential backoff `5s * 2^(retry-1)` capped at `5m`, transitioning exhausted items to `dead_letter`.
- **Operational Caveat**: As detected in `internal/orchestration/setup.go:413-416`, bridge-networked `n8n` containers cannot reach a loopback `127.0.0.1` callback URL (`callback-loopback-unreachable`); operator setup must bind `n8n.callback_listen` to host/bridge address or use host networking. Additionally, local live Docker verification (`n8nintegration`) is blocked without Docker.

### Investigation 9 — `Speed` and `Gaming` Objective Classification
- `internal/config/operator.go`: Defines `ObjectiveBalanced`, `ObjectiveSpeed`, `ObjectiveGaming` in `OperatorConfig` with unknown-YAML preservation.
- `internal/optimizer/purpose.go` & `ranking.go`:
  - `Speed` optimizes logarithmic geometric mean of download + upload goodput (`Kbps`).
  - `Gaming` filters/matches remarked gaming tags (`G`, `G1`, `G2` tokens), penalizes `-P95RTT`, and enforces `MaxGamingLoss = 0.01`.
  - Validates ISP short codes `IR`, `MO`, `MCL`, `SH` (`validISPCode`).
- `internal/benchmark/types.go`: Differentiates `JobCombinedSpeed` vs `JobGamingQuality`.
- **Gap**: `optimizer.PreviewPurposeEvidence` evaluates `Speed`/`Gaming` recommendations from benchmark aggregates for diagnostics/UI, while live `subproxy` routing and `daemon` still act only on passive un-typed `isp_rankings`.

### Investigation 10 — Per-ISP Telemetry and Benchmark Evidence
- `internal/geoip/isp_map.go`: Normalizes Iranian ISP ASN numbers and names into canonical families including `TCI`, `Irancell`, `MCI`, `Shatel`.
- `internal/benchmark`:
  - Enforces strict provenance and trust levels (`TrustLevelIndependentlyVerified` down to `TrustLevelUnverified`).
  - Separates sustained throughput benchmarks (`sustained_benchmark`), smoke checks (`functional_smoke`), and latency probes (`latency_probe`).
  - Corroborates endpoint instance headers (`X-CLIVPN-Endpoint-Instance`, `X-CLIVPN-Corroboration-Proof`), validates agent identities, partitions lab/demo/bridge evidence away from residential ISP telemetry (`NodeBridgeConfig` permanently sets `AccessDatacenterVPS`).
- **Missing Production Evidence**: Zero real field evidence exists in SQLite/repo fixtures for `TCI`, `Irancell`, `MCI`, or `Shatel`; `automation/readiness.go` (`BuildFieldReadinessFromStore`) and `benchmark/readiness.go` honestly classify coverage as `INSUFFICIENT_EVIDENCE` (`docs/release-notes-v1.10.0.md`). Protocol coverage in `benchmark/endpoint/server.go` is HTTP-only.

### Investigation 11 — SQLite Schema Migrations and Database Integrity
- `internal/storage/storage.go:192-231`: `storage.Open` configures `PRAGMA foreign_keys = ON` and executes idempotent DDL across `storage.go`, `remediation.go`, `benchmark.go`, `milestone3.go`, `milestone4.go`, `milestone5.go`, `milestone6.go`, and `v110.go` (58 unique SQLite tables across production modules; full table inventory in `dependency-matrix.md`).
- Dynamic schema upgrades use `ensureColumns` inspecting `PRAGMA table_info(<table>)` before running `ALTER TABLE ADD COLUMN`.
- `DBHealth()` executes `PRAGMA integrity_check`. Historical rows before snapshot encryption retain `snapshot_schema_version = NULL` and are excluded from automated rollback (`migration_test.go` verifies backward compatibility).
- **Gaps**: (a) No explicit monotonic schema version ledger (`schema_version` table); (b) `UpsertInbounds` leaves deleted 3x-ui inbounds stale in `inbounds`; (c) zero foreign-key or bridge table linking `service_endpoints` / `managed_dns_records` (`dgkkala.ir`, `dgkkala1.ir`) to `inbounds` or `nodes`.

### Investigation 12 — Duplicate Subsystems and Architectural Conflicts
1. **Dual Setup Orchestration**: `cmd/clivpn/init_setup.go` (13 procedural steps) overlaps `cmd/clivpn/setup_controller.go` (16 stages via `internal/lifecycle.Controller`), both writing `settings["init_last_state"]`.
2. **Split Mutation Lock & State Machines**: `internal/remediate` (`inbound_locks`, `remediation_log`, `remediation_transitions`, `settings["remediation_paused"]`) vs `internal/automation`/`dnsmanager` (`dns_record_locks`, `automation_operations`, `automation_transitions`, `coordination_leases`, `automation_paused`/`dns_paused`), with no shared dependency lock spanning coupled DNS + inbound mutations.
3. **Dual Node Authentication**: Hashed v1.10.0 credentials (`node_credentials`, `node_enrollments`, `node_seen_nonces`) coexist alongside legacy plaintext `settings["node_tokens"]` (`internal/daemon/daemon.go`, `internal/sync/api.go`).
4. **Disconnected Passive vs Purpose/Active Planes**: Passive `analyzer` -> `isp_rankings` -> `subproxy` operates independently from `benchmark` + `optimizer.PreviewPurposeEvidence` (`Speed`/`Gaming`).
5. **Four Independent Event/Audit Streams**: `alerts_log` (passive analyzer), `maintenance_events` (daemon/lifecycle), `automation_audit_events` + `automation_transitions`, and `remediation_transitions`.

### Investigation 13 — Graceful Degradation When AI, DNS Providers, Panels, or `n8n` Are Unavailable
- **Traffic Data Plane Isolation**: User proxy traffic (`Xray`/`3x-ui`) and `subproxy` never depend synchronously on AI, `n8n`, Cloudflare, or panel admin APIs.
- **When AI is disabled/unreachable/returns malformed JSON**: `Advisor.Analyze` records provider state and fails gracefully without panicking or mutating state; `Supervisor` falls back deterministically (`Source: "deterministic_fallback"`) with structured Persian summaries and stripped authority claims.
- **When `n8n` is stopped/unreachable**: `automation` enqueues signed payloads to `automation_outbox` with backoff (`5s`..`5m`, max retries -> `dead_letter`) while deterministic recovery state transitions remain local in SQLite.
- **When `3x-ui` panel or MCP is unreachable**: `daemon.SyncOnce` logs the error and preserves existing SQLite `inbounds`/`nodes` cache and `subproxy` routing; manual remediation refuses execution fail-closed.
- **When DNS provider is unavailable/misconfigured**: `dnsmanager` fails closed on prechecks/authorization without touching live DNS records; existing user traffic on healthy endpoints stays unaffected.

### Investigation 14 — Baseline Build and Test Summary
All 39 packages compile and pass unit + `-race` tests on `go1.26.0 linux/amd64` with `62.7%` statement coverage (`deploy/n8n` and `internal/stats` contain no tests). However, `gofmt -l` flags 192 CRLF-checked-out files under Windows Git (`0` actual formatting diffs once normalized to LF), `govulncheck` reports 32 stdlib vulnerabilities in `go1.26.0` (patched in `go1.26.1`–`go1.26.11`), `scripts/test_install.sh` exits `1` on Alpine WSL, and Docker-dependent (`n8nintegration`, `labruntime`) suites remain unexecuted locally. See `docs/aii/baseline-test-report.md` for full command logs.

---

## 3. Security & Privacy Review (Current Code)

- **Secret Redaction**: `ai.Sanitize`/`redact` and `orchestration.RedactString`/`RedactAny` strip IPs, UUIDs, secrets, and tokens prior to external transmission.
- **Panel & MCP Credentials**: Panel logins and tokens never enter AI prompts or `n8n` webhook payloads; MCP writes are filtered through explicit field allowlists (`port`, `enable`).
- **Residual Risks**:
  1. Legacy plaintext `settings["node_tokens"]` remains supported alongside hashed `node_credentials`.
  2. False-true defaults in manual `register-endpoint` can bypass registration-time validation (caught later at `dnsmanager` execution via `ErrRecordOwnershipMismatch`, unless empty `OwnerTag` assumptions mislead operators).
  3. CRLF checkouts on Windows (`core.autocrlf`) cause local `gofmt -l` CI parity drift unless LF checkout or CI normalization is handled intentionally.

---

## 4. Proposed AII Target Architecture (Strictly Separated from Current Code)

Future AII phases will extend existing packages (never building competing subsystems) along six principles:

1. **Automated Full Discovery & Dependency Graph (Phase 1)**:
   - Extend `internal/xui` to parse full transport/TLS/Reality/SNI/listener metadata from 3x-ui inbounds and prune removed inbounds in `internal/storage`.
   - Add paginated `ListRecords` to `dnsmanager.Provider` / `CloudflareProvider` scoped exclusively to configured `allowed_zones` (`dgkkala.ir`, `dgkkala1.ir`).
   - Derive and persist an explicit `service_endpoints` <-> `managed_dns_records` <-> `(node_id, inbound_id)` dependency graph without fabricated `OwnerTag`, `Authorized`, or `CertCompatible` flags.
2. **Protocol-Aware Health & Multi-Signal Evidence Fusion (Phase 2–3)**:
   - Replace hardcoded `443` / `/healthz` assumptions in `NetServiceProber` and `HTTPServiceHealthChecker` with inbound-aware transport probes.
   - Fuse verified sustained benchmarks (`benchmark_aggregates`), probe freshness, and passive `route_metrics_5m` into objective-aware (`Speed` vs `Gaming`) `subproxy` ordering across `TCI`, `Irancell`, `MCI`, and `Shatel` — strictly preserving `allow_subscription_rewrite=false` and zero artificial throttling.
3. **Coordinated Locking & Evidence-Gated Remediation (Phase 2, 4)**:
   - Unify cross-resource dependency locks (`remediate` inbound locks + `dnsmanager` DNS locks + `coordination_leases`) and connect post-mutation verification + subscription cache invalidation after safe MCP port changes.
4. **Structured AII Supervision & Hardened `n8n` Dispatch (Phase 5)**:
   - Allow `internal/ai` to emit typed, revision-bound advisory action proposals validated deterministically by `automation`/`remediate` policy gates (`CanAuthorizeMutation` stays permanently `false`), with hardened `n8n` delivery over loopback/bridge.
5. **Toolchain & Field Acceptance Gates (Phase 6)**:
   - Upgrade Go toolchain patch level to resolve stdlib `govulncheck` CVEs and verify on Debian/Ubuntu staging + real residential ISP field agents before production rollout.
