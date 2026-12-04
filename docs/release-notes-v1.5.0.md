# Release Notes — CLIVPN v1.5.0

**AIO Milestone 2 — Intelligent ISP Measurement, Benchmark Agents & Evidence Foundation**

- Target version: `v1.5.0` (baseline: `v1.4.0` @ `f26ce0f31ef380a6ef037d58f20448012565fb0b`)
- Compatibility: Backward-compatible upgrade from `v1.4.0`
- Mode: **Read-only Shadow Mode** (`optimizer.auto_apply = false` forced at load time)

---

## Highlights

### 1. Milestone 1 Safety Regression Fixes (Phase 0)
- Conservative operation-specific `ClassifyRemoteState` in `internal/remediate`:
  prevents third-value administrative changes or unrelated mutable fields from
  being misclassified as safe partial mutations; introduces `RemoteAmbiguous` and
  refuses destructive automatic rollback when ownership is unclear.
- Eliminated non-reentrant lease re-entry deadlocks during verification timeouts
  and paused reconciliation via `reconcileWithLease`.
- Enforced pre-write lease verification (`verifyLease`) before every external
  MCP mutation/rollback and atomic SQLite CAS state transitions (`TransitionOperation`)
  with post-lock authoritative state re-reads.

### 2. Controlled Measurement Domain, Agent & Endpoint
- **Standalone Agent CLI (`cmd/clivpn-bench-agent`)**: Cross-platform Linux
  (`amd64`/`arm64`) and Windows (`amd64`) binary plus isolated CLIVPN node adapter.
- **Controlled Endpoint (`internal/benchmark/endpoint`)**: Allowlisted HTTPS
  (loopback HTTP opt-in only for local tests) responders `/bench/v1/{health,rtt,download,upload}`
  with Bearer SHA-256 auth, in-memory synthetic download slabs, `io.Discard`
  uploads (zero stored user data), `MaxBytesReader`, concurrency semaphore,
  rate limits, daily budgets, and redirect/SSRF blocking.
- **Security & Provenance (`internal/benchmark/agent`, `internal/benchmark/evidence`)**:
  Scoped `clivpn_ba_...` credentials, HMAC-SHA256 request signing over
  method/path/timestamp/nonce/body-hash, DB replay nonce table, clock-skew
  windowing, idempotency/conflict detection, GeoIP classification without saving
  raw IPs, and strict exclusion of synthetic/fixture/foreign-VPS runs from
  Iranian ISP evidence.

### 3. Statistical Evidence, Controlled Experiments & Purpose Preview
- Independent download & upload application goodput (`Mbps`), authoritative
  reliability from sample counts, P50/P95/P99 (`n>=20`) latency, IPDV jitter
  (never `P95 - P50`), and honest `unsupported` reporting for HTTP-unobservable
  packet loss / TCP retransmission.
- Cohort aggregation (`internal/benchmark/aggregate`) tracking independent agents
  and 15-minute observation windows, Tukey/MAD outlier flagging without silent
  dropping, and Student-t 95% confidence intervals when $N \ge 5$.
- Controlled A/B experiment contract (`internal/experiment`,
  `optimizer.EvaluateExperiment`) allowing declared distinct revisions only
  inside validated experiments while keeping ordinary `optimizer.Evaluate`
  revision-mismatch rejection intact.
- Extended Speed/Gaming shadow preview (`optimizer.PreviewPurposeEvidence`)
  without geographic RTT penalty for Speed or mixed-destination bias for Gaming.

### 4. Bounded Scheduler, CLI, Telegram UI & Advisory AI
- Disabled-by-default bounded scheduler (`internal/benchmark/scheduler`) with
  concurrency caps, rolling daily budgets, deduplication, overload backoff,
  restart recovery, persistent pause, and `StopActiveJobs`.
- New CLI commands (`clivpn aio status|evidence|coverage|purpose-preview|benchmark|agent|endpoint|experiment`)
  and 8 Persian Telegram admin views (`🧪 اندازه‌گیری AIO`) strictly behind the
  admin whitelist with zero inbound mutation buttons.
- Advisory-only sanitized AI benchmark summaries (`internal/ai/advisor.go`).

---

## Known Limitations & Non-Goals

- Real Iranian ISP agents (TCI, MTN Irancell, MCI, Shatel) were not connected
  during build verification; live coverage begins as `INSUFFICIENT_EVIDENCE`.
- No Android-native app is included in `v1.5.0`.
- Autonomous inbound optimization, live Smart Subscription rewriting, automatic
  MTU/kernel tuning, DNS automation, and n8n automation are **not** included.
