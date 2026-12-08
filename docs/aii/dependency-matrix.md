# CLIVPN AII — Dependency & Boundary Matrix

- **Repository**: `Sad0asc0Sh/clivpn` (`HEAD 7acf8c4`)
- **Verification Method**: Static Go import graph (`go list -f '{{.ImportPath}} | {{range .Imports}}{{.}} {{end}}' ./...`) + direct code inspection of `internal/storage/*.go`, `deploy/n8n/*`, and `.github/workflows/*.yml`.

---

## 1. Internal Go Package Dependency Matrix (`clivpn/*` Imports)

Total Go packages verified in workspace: **39**.

| Package | Direct Internal `clivpn/*` Imports | Boundary / Audit Observations |
| :--- | :--- | :--- |
| `cmd/clivpn` | `ai`, `automation`, `benchmark`, `benchmark/agent`, `benchmark/aggregate`, `benchmark/endpoint`, `benchmark/evidence`, `benchmark/scheduler`, `capability`, `collector`, `config`, `daemon`, `dashboard`, `dnsmanager`, `doctor`, `geoip`, `lab`, `lifecycle`, `mcp`, `notify`, `optimizer`, `orchestration`, `profile`, `remediate`, `storage`, `subproxy`, `sync`, `tui`, `tuner`, `uninstall`, `updater`, `xui` | Monolithic CLI composition root. Hosts duplicate setup workflows (`init_setup.go` vs `setup_controller.go`). |
| `cmd/clivpn-bench-agent` | `benchmark`, `benchmark/agent`, `benchmark/endpoint` | Standalone external benchmark probe agent; zero access to `storage`, `xui`, `mcp`, `remediate`, or `dnsmanager`. |
| `deploy/n8n` | *(none)* | Embeds workflow JSONs and compose manifest (`embed`, `fmt`, `sort` stdlib only). |
| `internal/ai` | `geoip`, `storage` | **Clean isolation verified**: Zero dependencies on `remediate`, `mcp`, `dnsmanager`, `orchestration`, `xui`, `subproxy`, `sync`, `tuner`. Advisory-only (`CanAuthorizeMutation=false`). |
| `internal/analyzer` | `geoip`, `stats`, `storage` | Computes 5m passive route baselines, anomalies, and 6h `isp_rankings`. Isolated from `benchmark` and `optimizer`. |
| `internal/automation` | `ai`, `benchmark`, `benchmark/aggregate`, `benchmark/evidence`, `config`, `dashboard`, `dnsmanager`, `geoip`, `orchestration`, `storage`, `xui` | Unified DNS/incident control plane. Owns `dnsmanager` and `orchestration`, yet has **no link to `remediate` or `subproxy`**. `xui` is imported here but not cross-linked to DNS dependency graph. |
| `internal/benchmark` | `geoip`, `optimizer`, `stats`, `storage` | Enforces trust tiers, measurement classification, and readiness gates (`INSUFFICIENT_EVIDENCE`). |
| `internal/benchmark/agent` | `benchmark`, `benchmark/endpoint`, `sync` | Uses `sync` solely for TLS pinning; `node_bridge.go` rejects panel node tokens. |
| `internal/benchmark/aggregate` | `benchmark`, `geoip`, `optimizer`, `stats`, `storage` | Produces `benchmark_aggregates` per ISP family & purpose (`Speed`/`Gaming`). |
| `internal/benchmark/endpoint` | *(none)* | Pure stdlib synthetic HTTP load/RTT server (`/healthz`, `/rtt`, `/download`, `/upload`). |
| `internal/benchmark/evidence` | `benchmark`, `benchmark/agent`, `benchmark/aggregate`, `benchmark/scheduler`, `experiment`, `geoip`, `optimizer`, `storage` | Orchestrates benchmark panel ingestion & purpose previewing. |
| `internal/benchmark/scheduler` | `benchmark`, `storage` | Leases bounded benchmark jobs cleanly without touching `subproxy` or `dnsmanager`. |
| `internal/capability` | *(none)* | Stdlib-only local binary inspection (`sha256`, ELF/version checks). |
| `internal/collector` | `geoip`, `stats` | Passive `AF_PACKET` BPF collector (`golang.org/x/net/bpf`, `golang.org/x/sys/unix`). Outside control/AI/n8n loops. |
| `internal/config` | `benchmark`, `notify`, `subproxy` | **Coupling note**: Importing `subproxy` causes any consumer of `config` (including `internal/orchestration`) to transitively depend on `clivpn/internal/subproxy`. |
| `internal/daemon` | `ai`, `analyzer`, `automation`, `benchmark/evidence`, `benchmark/scheduler`, `capability`, `collector`, `config`, `dashboard`, `doctor`, `geoip`, `lifecycle`, `mcp`, `notify`, `orchestration`, `remediate`, `storage`, `subproxy`, `sync`, `tgbot`, `updater`, `xui` | Syncs 3x-ui `inbounds` and `nodes` only (`SyncOnce`); does not import `dnsmanager` or `optimizer` directly and does not trigger `remediate`. |
| `internal/dashboard` | `benchmark`, `benchmark/aggregate`, `benchmark/evidence`, `storage` | Read-only telemetry & truth-flag model. |
| `internal/dnsmanager` | `remediate`, `storage` | Imports `remediate` strictly for AES-256-GCM `KeyRing` snapshot encryption; has **no dependency on `xui`, `mcp`, `subproxy`, or `benchmark`**. |
| `internal/doctor` | `automation`, `collector`, `config`, `geoip`, `mcp`, `notify`, `orchestration`, `storage`, `tuner`, `xui` | Pre-flight health diagnostics across local DB, panel, MCP, `n8n`, `automation`, and sysctl. |
| `internal/experiment` | `benchmark`, `optimizer` | Pure domain evaluation for benchmark experiments. |
| `internal/geoip` | *(none)* | External MaxMind reader (`maxminddb-golang`) + Iranian ISP ASN canonicalizer (`TCI`, `Irancell`, `MCI`, `Shatel`). |
| `internal/lab` | `benchmark`, `benchmark/agent`, `benchmark/endpoint`, `capability`, `optimizer`, `profile` | Isolated Docker/netns runtime validation (`lab.mode="isolated"`). Zero imports from `storage`, `xui`, `mcp`, `dnsmanager`, or `remediate`. |
| `internal/lifecycle` | `ai`, `benchmark`, `collector`, `config`, `geoip`, `orchestration`, `storage` | Staged setup state machine and `EvaluateBenchmarkReadiness` / `EvaluatePlatformHealth`. |
| `internal/mcp` | *(none)* | Stdlib JSON-RPC 2.0 Streamable HTTP client (`/panel/api/mcp`) with `Mcp-Session-Id`. |
| `internal/notify` | `analyzer`, `geoip` | Webhook/alert delivery with cooldown handling. |
| `internal/optimizer` | *(none)* | Pure `Speed` vs `Gaming` math, ISP code checks, and ranking formulas; completely unused by `subproxy`. |
| `internal/orchestration` | `deploy/n8n`, `config`, `storage` | **Isolation check**: Direct imports contain zero `dnsmanager`/`remediate`/`mcp`/`xui`, though `config` transitively introduces `subproxy`. |
| `internal/profile` | `capability` | Protocol/profile schema validation against `capability`. |
| `internal/remediate` | `config`, `mcp`, `storage` | Bounded MCP inbound port/enable patcher; completely isolated from `dnsmanager`, `automation`, `subproxy`, and `benchmark`. |
| `internal/stats` | *(none)* | Pure stdlib shared statistics structures (`[no test files]`). |
| `internal/storage` | `stats` | SQLite persistence layer (`modernc.org/sqlite v1.64.0`); single source of truth for all 58 runtime tables. |
| `internal/subproxy` | `geoip`, `storage` | **Narrow coupling gap**: Reads only passive `isp_rankings` and static `nodes`/`inbounds`; disconnected from `benchmark/aggregate`, `optimizer`, `dnsmanager`, and `remediate`. |
| `internal/sync` | `storage` | Node agent HTTP server/client with TLS pinning (`PinVerify`) and `node_credentials` / legacy token auth. |
| `internal/tgbot` | `ai`, `analyzer`, `automation`, `benchmark`, `benchmark/aggregate`, `benchmark/evidence`, `capability`, `config`, `dashboard`, `doctor`, `geoip`, `lifecycle`, `notify`, `optimizer`, `orchestration`, `profile`, `remediate`, `storage`, `subproxy`, `sync`, `tuner` | Telegram operator UI covering views across M1–M6 and v1.10.0. |
| `internal/tui` | `analyzer`, `config`, `doctor`, `geoip`, `remediate`, `storage` | Terminal interactive UI. |
| `internal/tuner` | *(none)* | Linux `sysctl` BBR/fq/buffer checker and rollback manager. |
| `internal/uninstall` | *(none)* | Local systemd/file uninstaller. |
| `internal/updater` | `config` | Binary upgrade with optional leaf `PinSHA256` verification and rollback. |
| `internal/xui` | *(none)* | Pure stdlib REST client for 3x-ui (`/panel/api/inbounds/list/slim`, `/list`, `/nodes`). |

---

## 2. External Infrastructure & Dependency Matrix

| External Dependency | Consumed By | Protocol / Transport | Auth / Security Control | Behavior When Unavailable (Degradation) | Local Test Coverage / Status |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **3x-ui REST API** | `internal/xui`, `internal/daemon`, `internal/doctor` | HTTP/HTTPS cookie session (`/login`, `/panel/api/inbounds/list/slim`, `/nodes`) | Username/password in `config.yaml` (not forwarded to AI/`n8n`) | `SyncOnce` logs error; retains last known `inbounds`/`nodes` in SQLite; `subproxy` continues passthrough. | Mocked via `httptest` (`internal/xui`, `daemon`); live 3x-ui **blocked/untested**. |
| **3x-ui MCP Endpoint** | `internal/mcp`, `internal/remediate`, `internal/doctor` | JSON-RPC 2.0 Streamable HTTP (`/panel/api/mcp`) | Session header `Mcp-Session-Id` + panel auth; write allowlist `{"port", "enable"}` | Read/remediation plans halt fail-closed; active Xray traffic stays untouched. | Mocked via `httptest`; live MCP **blocked/untested**. |
| **Cloudflare DNS API** | `internal/dnsmanager` | HTTPS REST (`api.cloudflare.com/client/v4`) | Scoped API token + `allowed_zones` (`dgkkala.ir`, `dgkkala1.ir`) + `clivpn-owner=` tag + zero `DELETE` | Failover/sync aborts before mutation; pre-existing DNS and user VPN tunnels remain intact. | Mocked via `MockProvider` & `httptest`; live zones **blocked/untested**. |
| **Self-hosted `n8n` (`3.4.4`)** | `internal/orchestration`, `internal/automation`, `deploy/n8n` | Loopback HTTP webhooks & callbacks (`127.0.0.1:5678`, `/api/v1/n8n/callback`) | `N8N_PUBLIC_API_DISABLED=true`, HMAC-SHA256 + timestamp + nonce replay (`orchestration_seen_nonces`), redirect deny, secret redaction | Outbox queues events in SQLite (`automation_outbox`, backoff `5s..5m`, `dead_letter`); local state machine stays healthy. | Unit tests via `httptest` pass; Docker `n8nintegration` **blocked** (`docker: not found`). |
| **OpenAI-compatible AI Endpoint** | `internal/ai`, `internal/automation`, `internal/daemon` | HTTPS POST `/chat/completions` (optional HTTP proxy) | Bearer key + input `Sanitize`/regex redaction + untrusted delimiter framing + budget caps | Falls back to deterministic Persian structured summary (`deterministic_fallback`); `CanAuthorizeMutation` stays `false`. | Mocked via `httptest` (`internal/ai`); live LLM **untested**. |
| **Upstream Subscription Panel** | `internal/subproxy` | HTTP/HTTPS reverse proxy (`/sub/...`) | Preserves upstream path/query/headers without rewriting URLs | Returns upstream HTTP error on request failure; does not synthesize fake links. | Mocked via `httptest` (`subproxy_test.go`). |
| **Controlled Benchmark Endpoints & Field Agents** | `internal/benchmark/*`, `cmd/clivpn-bench-agent` | HTTPS + bearer token hash (`/healthz`, `/rtt`, `/download`, `/upload`) | SHA-256 token hashes, per-client rate limit, daily byte budget, HMAC corroboration headers | Platform enforces `INSUFFICIENT_EVIDENCE` for unmeasured ISPs (`TCI`, `Irancell`, `MCI`, `Shatel`). | Mocked/e2e in `benchmark/evidence`; real Iranian ISP field probes **blocked/untested**. |
| **MaxMind GeoIP MMDB** | `internal/geoip`, `internal/subproxy`, `internal/collector` | Local MMDB file read (`oschwald/maxminddb-golang`) | Local disk read | Falls back to `ASN=0`, `Province="unknown"`; `subproxy` still preserves/reorders unmatched links safely. | Verified via `geoip_test.go`. |
| **Linux Host Kernel / AF_PACKET / Sysctl** | `internal/collector`, `internal/tuner`, `scripts/test_install.sh` | Raw socket (`AF_PACKET`), `sysctl`, `systemd` (`Debian`/`Ubuntu`) | Bounded port BPF filter; root/CAP_NET_RAW only on Linux host | Non-Linux/unprivileged runs skip or fail diagnostics cleanly in `doctor`. | `scripts/test_install.sh` blocked at step 3 on Alpine Linux WSL. |
| **Lab Runtime (`Xray-core v26.11.9`, `sing-box v1.14.7`, Docker)** | `internal/lab`, `.github/workflows/lab-runtime.yml` | Isolated Docker container / loopback proxy | Forced `lab.mode="isolated"`, `allow_production_access=false` | Lab runs cleanly fail without touching production tables or configs. | Unit tests pass; `-tags=labruntime` **blocked** (`docker: not found`). |

---

## 3. SQLite Table Ownership Matrix (`internal/storage/`)

Verified `CREATE TABLE IF NOT EXISTS` statements across production storage modules (**58 unique runtime tables** across 7 schema-defining files, plus additive `ALTER TABLE` helpers in `remediation.go`):

| Storage Source File | Managed SQLite Tables | Purpose & Audit Notes |
| :--- | :--- | :--- |
| `internal/storage/storage.go` | `nodes`, `inbounds`, `route_metrics_5m`, `probe_events`, `settings`, `isp_rankings`, `alerts_log`, `alert_cooldowns`, `remediation_log`, `inbound_locks`, `remediation_transitions` (11 tables) | Core fleet/passive/remediation schema (`inbound_locks` & `remediation_transitions` also have idempotent guard calls in `migrate`). `UpsertInbounds` does not delete stale inbounds; `settings` holds mixed config/auth/pause keys (`node_tokens`, `init_last_state`, `remediation_paused`, `automation_paused`, `dns_paused`). |
| `internal/storage/remediation.go` | *(columns & ledger helpers over `remediation_log`, `inbound_locks`, `remediation_transitions`)* | Handles snapshot-encrypted remediation state transitions, `snapshot_schema_version`, `snapshot_key_id`, `before_revision`/`observed_revision`/`restored_revision`. |
| `internal/storage/benchmark.go` | `benchmark_agents`, `benchmark_endpoints`, `benchmark_jobs`, `benchmark_results`, `benchmark_attempts`, `benchmark_aggregates`, `experiment_definitions`, `experiment_evaluations`, `benchmark_seen_nonces` (9 tables) | M2 active benchmark & experiment schema. `benchmark_aggregates` feeds optimizer previewing (`Speed`/`Gaming`), not yet wired into `subproxy`. |
| `internal/storage/milestone3.go` | `core_inventory`, `capability_definitions`, `capability_observations`, `capability_registry_revisions`, `laboratory_profiles`, `laboratory_profile_revisions`, `laboratory_runs`, `laboratory_validation_results` (8 tables) | M3 read-only capability inventory & isolated lab validation definitions. |
| `internal/storage/milestone4.go` | `lab_runtime_artifacts`, `lab_research_jobs`, `lab_stage_results`, `lab_probe_metrics`, `lab_knowledge_records`, `lab_mtu_assessments`, `lab_resource_usage` (7 tables) | M4 runtime artifact verification & isolated lab research telemetry. |
| `internal/storage/milestone5.go` | `service_endpoints`, `managed_dns_records`, `service_incidents`, `recovery_plans`, `automation_operations`, `automation_transitions`, `dns_snapshots`, `workflow_executions`, `automation_outbox`, `automation_audit_events`, `dns_record_locks`, `orchestration_seen_nonces` (12 tables) | M5 DNS/automation state machine, encrypted DNS snapshots, incident/recovery plans, and signed `n8n` outbox/replay protection. |
| `internal/storage/milestone6.go` | `inbound_protections`, `coordination_leases`, `n8n_installed_workflows`, `ai_request_log` (4 tables) | M6 inbound protection policies, distributed coordination leases, installed `n8n` workflow checksum tracking, and daily AI budget ledger. |
| `internal/storage/v110.go` | `node_enrollments`, `node_credentials`, `node_seen_nonces`, `node_upgrades`, `setup_runs`, `maintenance_events`, `ai_reports` (7 tables) | v1.10.0 hashed node authentication/anti-replay, upgrade history, unified setup run tracking, maintenance history, and AI report archive. |
