# CLIVPN v1.10.0 — Unified Zero-Touch Installation, Fleet Lifecycle & Intelligent Operations

CLIVPN `v1.10.0` consolidates installation, upgrade, Panel ↔ Node fleet lifecycle, startup self-healing, measurement readiness, structured AI supervision, CLI routing, and the Persian-first Telegram control panel around a single coherent operational lifecycle.

## Summary of Changes

### 1. Unified Lifecycle Controller & Hardened Installer (`internal/lifecycle`, `scripts/install.sh`, `systemd/clivpn.service`)
- Added `internal/lifecycle` (`DetectInstallState`, `ApplyPanelSmartDefaults`, `Controller`, `EvaluateBenchmarkReadiness`, `EvaluatePlatformHealth`) shared across `clivpn setup --all|--panel|--node|--repair|--resume|--status`, daemon startup reconciliation, AI supervisor context, and Telegram status views.
- Panel convergence enables safe read-only `Capability` discovery (`read_only`), `Benchmark` readiness evaluation (without fabricating Iranian ISP data), and daily AI digest scheduling (respecting explicit `daily_digest: false`), while keeping `config.Default()` and all 8 forced config invariants unchanged.
- Replaced insecure download/bootstrap patterns in `scripts/install.sh` with Debian/Ubuntu `amd64`/`arm64` preflight checks, staged downloads, mandatory `SHA256SUMS` verification, TLS pinning (`--cacert` derived via `openssl` when needed), `0600` curl config bearer headers, atomic swap with pre-swap smoke test, `0700` backups, and automatic rollback on failure.
- Strengthened `systemd/clivpn.service` with restart rate limits (`StartLimitIntervalSec=300`, `StartLimitBurst=5`), reload signal support (`ExecReload=/bin/kill -HUP $MAINPID`), `PrivateTmp=true`, and `ProtectHome=true`.

### 2. Centralized Fleet Lifecycle & Mutual Security (`internal/sync`, `internal/storage/v110.go`, `cmd/clivpn/fleet.go`)
- Added `POST /api/v1/nodes/enroll` (short-lived, single-use enrollment tokens stored strictly by SHA-256 hash) exchanging for bound per-node credentials (`clivpn_nd_*`) stored as hashes in SQLite `node_credentials`.
- Added HMAC-SHA256 signed node health reports (`POST /api/v1/nodes/health`) with SQLite timestamp/nonce replay protection (`node_seen_nonces`).
- Distinguished Panel 3x-ui discovery (`UpsertPanelDiscoveredNode`) from authenticated Node heartbeats (`RecordNodeAgentHeartbeat`) and tracked canonical lifecycle states (`registered`, `online`, `stale`, `incompatible`, `action_required`, `upgrading`, `rollback`) plus staged software upgrades (`node_upgrades`).
- Validated inner `Bucket.NodeID` and `ProbeEvent.NodeID` on telemetry ingest against the authenticated node credential (`403` on cross-node spoofing).
- Added dual-pin normalized SHA-256 certificate verification (`sha256:` / colon / uppercase tolerant) for seamless TLS cert rotation and reconnect backoff in `daemon.RunNode`.
- Removed legacy plaintext `?token=` query-string authentication on `/api/v1/nodes/*` and authenticated `/dl/*` binary/checksum downloads (`authorizeDownload` allows active unconsumed enrollment tokens strictly on `/dl/*`).

### 3. Startup Self-Maintenance & Resilient Daemon (`internal/daemon/reconcile.go`, `internal/daemon/daemon.go`)
- Added lease-guarded `RunStartupReconciliation` (`lifecycle:startup-reconcile`) for non-destructive Panel convergence: legacy `node_tokens` hash migration (`MigrateLegacyNodeTokens`), stuck n8n outbox / interrupted lab job recovery, YAML/SQLite mode alignment, missing workflow template installation/reconciliation when reachable, per-entry capability TTL refresh, stale-node sweeping, maintenance event audit logging, and 6-hour deduplicated operator notifications when intervention is genuinely required.
- Gated `benchSched.Run` on real `EvaluateBenchmarkReadiness` readiness, added `SIGHUP` config reload handling, graceful HTTP server shutdown timeouts, and persisted 24h AI digest scheduling (`ai_last_digest_at` & `ai_reports`).

### 4. Structured AI Supervisor & Connectivity Validation (`internal/ai`, `internal/automation`)
- Replaced key-presence heuristics with `Advisor.CheckConnectivity(ctx)` performing a real bounded `/chat/completions` (`max_tokens=16`) probe with strict HTTPS checks and secret redaction.
- Added untrusted telemetry boundary framing (`<<<BEGIN_UNTRUSTED_TELEMETRY_JSON>>>`), strict schema decoding (`DisallowUnknownFields()`), redacted fleet/workflow/freshness/maintenance inputs, persistent `ai_reports`, and automatic deterministic Persian fallback whenever AI is disabled, budgeted out, unreachable, or returns invalid output.

### 5. Persian-First Telegram Panel & CLI Usability (`internal/tgbot`, `cmd/clivpn`)
- Preserved the exact 3-row / 4-primary-menu + Emergency Stop main dashboard layout while exposing read-only `ux:setup`, `ux:prereqs`, `ux:health:components`, paginated `ux:fleet`, persisted zero-spend `ux:ai` and `ux:reports:daily`, maintenance-enriched `ux:ops`, and 2-step confirmation `ux:repair` guarded by `actionMu` and Emergency Stop.
- Fixed top-level CLI dispatch order before legacy flag parsing, exposed direct `benchmark`, `capability`, `profile`, `lab`, `agent`, `endpoint`, `experiment`, `fleet`, `join`, and `setup` entrypoints, ensured `--help`/`-h`/`help` exits `0` without requiring config/SQLite, enforced `lab.max_queued_jobs` and `lab.daily_budget_mb` in `lab research enqueue`, rejected unknown research verbs, and normalized empty list outputs (`[]` in JSON, informative text messages).

## Breaking Security Changes

1. **Query-string `?token=` removed**: Panel node/download endpoints no longer accept `?token=` in URLs; pass `Authorization: Bearer ...` headers instead.
2. **CLI `--token` argument rejected by installer**: `scripts/install.sh` refuses `--token` / `--token=...` command-line arguments so secrets never appear in `ps` / shell history; use `--token-file PATH` (0600) or `CLIVPN_ENROLL_TOKEN`.
3. **Mandatory `SHA256SUMS` verification & zero insecure TLS**: Both `scripts/install.sh` and `internal/updater` abort if `SHA256SUMS` is missing or mismatches, and `curl -k` / `--insecure` has been eliminated.
4. **Signed health reports**: `/api/v1/nodes/health` requires `Authorization: Bearer ...` plus valid `X-CLIVPN-Timestamp`, `X-CLIVPN-Nonce`, and `X-CLIVPN-Signature` HMAC-SHA256 headers.
5. **Updater strictness**: `updater.New` returns an explicit error on invalid `ProxyURL` instead of silently ignoring proxy errors, and automatically rolls back upgrades if post-restart health checks fail.

## External Operator Prerequisites (Never Fabricated)

CLIVPN never fabricates or extrapolates real Iranian ISP throughput or latency metrics (`TCI`, `Irancell`, `MCI`, `Shatel`), and never auto-provisions external infrastructure it does not control. To move Benchmark readiness from `insufficient_evidence` to real measurements, the operator must provide:
1. At least one operator-owned benchmark endpoint (`clivpn endpoint add` / `clivpn endpoint serve`).
2. External `clivpn-bench-agent` probes enrolled inside the target Iranian ISP networks (`clivpn agent register` + running `clivpn-bench-agent` on each operator-controlled network).
3. Valid 3x-ui REST/MCP credentials, optional Cloudflare API token & authorized zones, optional OpenAI-compatible AI key/base URL, and optional Docker Engine if deploying dedicated local `n8n`.
