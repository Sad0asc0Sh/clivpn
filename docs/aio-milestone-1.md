# CLIVPN AIO — Milestone 1 (v1.4.0)

Shadow Evaluation Engine & Transactional Remediation Foundation.

- Baseline: `main` @ `b8fe57bd52062c067ac8ee630d318727798518f2` (v1.3.0)
- Development branch: `feat/aio-milestone-1-v1.4.0`
- Declared toolchain: Go `1.26.0` (`go.mod`); verification gates were run on `go1.26.11`
- Target version: `v1.4.0` (`cmd/clivpn/main.go: version`)

This milestone establishes a testable, recoverable foundation. It does **not**
enable autonomous production optimization. `optimizer.auto_apply` is forced to
`false` at config load time (`internal/config/config.go`), and
`remediation.auto_apply` defaults to `false`.

---

## 1. What was implemented

| Area | Status | Location |
|---|---|---|
| Offline AIO evaluation engine | IMPLEMENTED | `internal/optimizer/` |
| Read-only `clivpn aio eval-demo` | IMPLEMENTED | `cmd/clivpn/aio.go` |
| Strict full-snapshot requirement | IMPLEMENTED | `internal/remediate/snapshot.go` |
| Snapshot integrity + authenticated encryption | IMPLEMENTED | `internal/remediate/protect.go`, `canonical.go` |
| Operation identity and idempotency | IMPLEMENTED | `internal/remediate/apply.go`, `internal/storage/remediation.go` |
| Per-inbound durable locking | IMPLEMENTED | `internal/remediate/lock.go`, `internal/storage/locks.go` |
| Optimistic concurrency / drift detection | IMPLEMENTED | `internal/remediate/apply.go` |
| Typed restricted mutation validation | IMPLEMENTED | `internal/remediate/patch.go` |
| Post-apply read-back verification | IMPLEMENTED | `internal/remediate/verify.go` |
| Automatic compensation and verified rollback | IMPLEMENTED | `internal/remediate/rollback.go` |
| Durable state machine + append-only ledger | IMPLEMENTED | `internal/remediate/state.go`, `internal/storage/remediation.go` |
| Crash recovery and startup reconciliation | IMPLEMENTED | `internal/remediate/recover.go`, `internal/daemon/daemon.go` |
| Persistent kill-switch (pause/resume/status) | IMPLEMENTED | `internal/remediate/remediate.go`, `cmd/clivpn/phase3.go`, `internal/tgbot/` |
| Auditability and reporting | IMPLEMENTED | `internal/remediate/report.go`, `cmd/clivpn/phase3.go` |
| Idempotent backward-compatible migrations | IMPLEMENTED | `internal/storage/storage.go` |
| Autonomous production optimization | NOT IMPLEMENTED (non-goal) | — |

---

## 2. Architecture

### 2.1 Package boundaries

```text
internal/optimizer/   pure, deterministic, side-effect-free evaluation
internal/remediate/   the single centralized mutation safety boundary
internal/storage/     SQLite schema, migrations, operation ledger, leases
internal/mcp/         MCP client (transport only)
internal/tgbot/       Telegram admin surface (calls the boundary, never mutates directly)
cmd/clivpn/           CLI surface (calls the boundary, never mutates directly)
internal/daemon/      startup reconciliation wiring
```

`internal/optimizer` has no access to MCP mutation tools, DNS APIs, production
credentials, kernel operations, shell execution or configuration writes. It
cannot authorize a deployment: its result carries `review_eligible` and
`deployment_approved`, and `deployment_approved` is always `false`.

Every inbound mutation passes through `internal/remediate`. There is no
alternative code path that bypasses snapshot validation, per-inbound locking,
pause checks, read-back verification or audit logging.

### 2.2 Evaluation engine responsibilities

Separated into distinct units:

| Responsibility | File |
|---|---|
| Measurement validation | `measurement.go` |
| Benchmark comparability | `measurement.go` |
| Policy validation | `policy.go` |
| Hard eligibility gates | `gates.go` |
| Weighted ranking | `ranking.go` |
| Decision explanations, confidence, evidence | `result.go` |
| Deterministic demo scenarios | `demo.go` |

### 2.3 Measurement model

Each metric carries an explicit state — `measured`, `missing`, `unsupported`,
`invalid` (plus staleness) — so a missing value is never treated as healthy or
as a measured zero. The model covers download/upload application goodput,
connection success rate, attempt counts, P50/P95 latency, jitter, retransmission
rate, timestamp, observation duration, source, ISP/ASN metadata, node/inbound
identifiers, configuration revision, protocol/transport metadata and benchmark
workload identifier.

### 2.4 Hard gates

Configurable conservative defaults (`internal/config/config.go`):

```yaml
optimizer:
  enabled: false
  mode: shadow
  auto_apply: false          # forced false at load time
  policy:
    min_samples: 30
    min_success_rate: 0.98
    max_success_regression: 0.01
    min_mean_goodput_gain: 0.10
    max_direction_regression: 0.05
    max_p95_rtt_regression: 0.15
    max_measurement_age_hours: 24
    max_pairing_skew_hours: 6
  ranking:
    download: 0.35
    upload: 0.35
    stability: 0.15
    latency: 0.05
    retransmission: 0.05
    jitter: 0.05
```

Derived quantities:

```text
download_gain     = candidate_download / baseline_download - 1
upload_gain       = candidate_upload   / baseline_upload   - 1
mean_goodput_gain = (download_gain + upload_gain) / 2
```

A candidate is review-eligible only when both measurements are valid, required
evidence is present, sample minimums are met, candidate success rate is at least
98%, success regression is at most one percentage point, mean relative goodput
improvement is at least 10%, neither direction regresses by more than 5%, and
P95 RTT does not increase by more than 15%.

NaN, Infinity, invalid denominators, negative measurements, invalid percentages,
stale data and incompatible benchmark contexts are rejected. Division by zero is
never performed; it is reported as `zero_baseline_goodput`.

**30 samples is a minimum gate, not proof of production readiness.**

### 2.5 Weighted ranking

Ranking is a separate, independently configurable model. Each component is
normalized onto a compatible bounded scale with correct directionality (higher
goodput and stability are better; lower latency, retransmission and jitter are
better). Weights are validated as non-negative and summing to the expected total.

Ranking never overrides a hard gate. When a required ranking metric is missing,
the result reports `insufficient_ranking_evidence` and **no** score; weights are
never silently redistributed.

### 2.6 Evaluation result

Structured fields: decision identifier, `review_eligible`, `deployment_approved`
(always `false`), reason codes, failed gates, missing evidence, download/upload/
mean improvement, weighted score (if available), comparability status, sample
counts, policy version and evaluation timestamp.

Gate reason codes (`internal/optimizer/gates.go`):

```text
review_candidate              policy_invalid
invalid_evidence              missing_evidence
stale_evidence                benchmark_incompatible
insufficient_samples          zero_baseline_goodput
success_rate_below_minimum    success_rate_regression
direction_regression          latency_regression
insufficient_mean_gain        insufficient_ranking_evidence
deployment_not_authorized
```

---

## 3. Operation lifecycle

### 3.1 States

```text
prepared  applying  verifying  applied
aborted   conflict_detected   verification_failed
outcome_unknown   reconciling   rolling_back
rolled_back   rollback_failed   manual_intervention_required
```

Transitions are validated against an explicit table
(`internal/remediate/state.go`); an invalid transition can never be persisted and
can never gate an external side effect. Every transition is appended to
`remediation_transitions` before the operation row is updated, so the ledger is
append-only and the state is durable before any side effect that depends on it.

`conflict_detected` and `manual_intervention_required` accept only one
transition, `-> aborted`, and only through the explicit operator action
`clivpn remediate clear-block`. No automatic code path can take it.

### 3.2 Normal lifecycle

```text
prepared -> applying -> verifying -> applied
```

### 3.3 Verified compensation

```text
verifying -> verification_failed -> rolling_back -> rolled_back
```

### 3.4 Ambiguous network failure

```text
applying -> outcome_unknown -> reconciling -> verified terminal outcome
```

### 3.5 Blocking states

`conflict_detected`, `rollback_failed` and `manual_intervention_required` block
further mutations on the affected inbound until an operator reconciles it.

In-flight states (`prepared`, `applying`, `verifying`, `rolling_back`,
`outcome_unknown`, `reconciling`) mean a remote mutation may still be in
progress, so a lease TTL expiry alone never authorizes a new mutation.

---

## 4. Reason codes

Machine-readable and stable.

| Group | Codes |
|---|---|
| Snapshot | `mcp_unavailable`, `mcp_transport_error`, `mcp_tool_error`, `empty_payload`, `malformed_payload`, `ambiguous_payload`, `identity_mismatch`, `missing_required_field`, `nested_decode_failed`, `unsupported_protocol`, `missing_client_records`, `invalid_client_record`, `insufficient_for_restoration`, `snapshot_unavailable` |
| Mutation | `unknown_action`, `unsupported_mutation_field`, `invalid_mutation_value`, `security_critical_field`, `mutation_is_a_no_op`, `protected_field_changed` |
| Verification | `read_back_verification_failed`, `verification_fetch_failed` |
| Lock | `inbound_locked`, `lock_not_held`, `lock_acquire_failed` |
| Operation | `remediation_paused`, `pause_state_unreadable`, `inbound_blocked`, `operation_expired`, `conflict_detected`, `operation_not_prepared`, `idempotent_replay`, `rollback_ineligible`, `never_executed`, `no_remote_change`, `automatic_compensation`, `reconciled` |

---

## 5. Configuration

`remediation` section (`internal/config/config.go`):

```yaml
remediation:
  auto_apply: false                    # must stay false
  reality_targets: [...]               # review-only in v1.4.0
  port_candidates: [443, 8443, 2053, 2083, 2087, 2096]
  mcp_get_tool: get_inbound
  mcp_update_tool: update_inbound
  snapshot_key_path: /var/lib/clivpn/snapshot.key   # derived from db_path if omitted
  lock_lease_seconds: 300
  lock_acquire_timeout_seconds: 10
  prepare_ttl_seconds: 900
```

`snapshot_key_path` defaults to `snapshot.key` next to `storage.db_path`.

---

## 6. CLI

```bash
clivpn aio eval-demo                 # offline, synthetic, read-only
clivpn aio eval-demo --json          # machine-readable

clivpn remediate plan                # dry-run plans
clivpn remediate apply <#> [--yes]   # prepare + confirm + execute + verify
clivpn remediate rollback <id>       # verified rollback
clivpn remediate history [--limit N] # operation ledger
clivpn remediate inspect <id>        # structured audit report
clivpn remediate pause               # persistent kill-switch on
clivpn remediate resume              # kill-switch off (auto_apply stays false)
clivpn remediate status              # read-only safety status
clivpn remediate reconcile           # resolve interrupted/ambiguous operations
clivpn remediate clear-block <id>    # lift a manual-reconciliation block
```

`apply`, `rollback`, `inspect` and `clear-block` accept either a persistent
operation ID or a numeric `remediation_log` ID, so existing operator workflows
keep working.

`clivpn aio eval-demo` uses explicitly labelled `SYNTHETIC-DEMO-DATA`, works
without production credentials, never connects to a live 3x-ui instance and
never modifies DNS, inbounds, subscriptions or kernel settings. It prints
Persian human-readable output and supports `--json`.

---

## 7. Telegram

Admin controls (`internal/tgbot/views.go`):

```text
⏸ توقف تغییرات خودکار      (pause)
▶️ ادامه تغییرات خودکار     (resume)
📋 وضعیت سیستم              (safety status)
🔄 بازگردانی عملیات        (reconcile)
```

Only whitelisted administrators reach these handlers; an unauthorized chat is
strictly ignored and causes zero Bot API calls. The Telegram surface can only
reference a prepared operation — it can never supply an arbitrary after-state.

---

## 8. Tests

Run on Linux with the declared Go 1.26 toolchain.

| Suite | Result |
|---|---|
| `go vet ./...` | pass |
| `go test -count=1 ./...` | pass (all packages) |
| `CGO_ENABLED=1 go test -race -count=1 ./...` | pass |
| `GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go vet ./...` | pass |
| `GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build ./...` | pass |
| `go mod tidy` | no change |
| `govulncheck ./...` (go1.26.11) | No vulnerabilities found |
| `gofmt -l` on Milestone 1 packages | clean |
| `clivpn aio eval-demo` and `--json` | executed |
| `clivpn remediate status/pause/resume/history/reconcile/inspect/plan` | executed |

Coverage (`go test -coverprofile`): total **64.9%**;
`internal/optimizer` **92.4%**; `internal/remediate` **78.7%**;
`internal/storage` **69.9%**; `internal/tgbot` **68.5%**.

Test suites by area:

| Area | File(s) |
|---|---|
| Snapshot validation and protection | `snapshot_test.go`, `protect_test.go` |
| Concurrency and leases | `lock_test.go` |
| Apply verification | `verify_test.go` |
| Rollback and compensation | `rollback_test.go` |
| State machine and ledger | `state_test.go` |
| Typed mutation policy | `patch_test.go` |
| Crash recovery and reconciliation | `recover_test.go` |
| Kill-switch | `killswitch_test.go` |
| Engine integration | `remediate_test.go` |
| AIO evaluation | `evaluate_test.go`, `ranking_test.go`, `measurement_test.go`, `latency_test.go`, `purpose_test.go` |
| Migrations | `internal/storage/migration_test.go` |

No automated test contacts a production 3x-ui server; all panel interaction goes
through mock MCP implementations.

---

## 9. Migration and upgrade

Migrations are idempotent and backward compatible
(`internal/storage/storage.go: migrate`, `migrateRemediation`).

Added to `remediation_log` (all nullable or defaulted, so existing rows and
databases are preserved unchanged):

```text
updated_at  actor  operation_id  before_sha256  after_sha256
before_revision  observed_revision  restored_revision
snapshot_schema_version  snapshot_key_id
verified_at  rollback_verified_at  expires_at
error_code  error_detail  attempt_count
```

Added structures and indexes:

```text
inbound_locks                (PRIMARY KEY (node_id, inbound_id))
remediation_transitions      (+ idx_transitions_operation)
idx_remediation_operation_id UNIQUE, partial: WHERE operation_id IS NOT NULL
idx_remediation_inbound      ON (node_id, inbound_id, status)
```

Upgrade path from v1.3.0:

1. Install the v1.4.0 binary. Schema migration runs automatically on first
   `storage.Open`.
2. Existing settings, rankings, probe events, alerts and remediation history are
   preserved.
3. Historical remediation rows keep `snapshot_schema_version = NULL` and gain no
   integrity hash. `Operation.RollbackEligible()` therefore returns `false` for
   them: a legacy partial snapshot is **never** reinterpreted as a restorable
   full snapshot, and no integrity hash is manufactured for it.
4. A repeated migration run is a no-op. A partial unique index lets any number
   of legacy rows with a `NULL` operation ID coexist.
5. If a migration cannot create its unique index (for example because a
   pre-existing database already contains duplicate operation IDs), `Open`
   fails loudly and no row is dropped or rewritten. Resolve the duplicates and
   reopen.

**Downgrade limitation:** a v1.4.0 database contains columns and tables that
v1.3.0 does not know about. v1.3.0 will open it (SQLite ignores unknown
columns), but the operation ledger, leases and transition history become
invisible to v1.3.0, and any operation left in a non-terminal state would not
be reconciled. Do not downgrade while an operation is unfinished.

---

## 10. Known limitations

1. **No distributed atomicity.** SQLite and the external MCP API cannot
   participate in a single atomic transaction. The implementation provides
   durable operation tracking, compensating actions, reconciliation and
   fail-closed behaviour — not distributed ACID.
2. **The local lease coordinates CLIVPN writers only.** CLI, daemon and Telegram
   are serialized per `(node_id, inbound_id)`. It cannot prevent a concurrent
   change made directly through the 3x-ui panel, because the external API
   exposes no revision-based conditional write and no fencing token. Drift
   detection reduces but does not eliminate this window.
3. **Verification scope.** A successful configuration read-back proves only that
   the configuration was stored as intended. It does not prove service runtime
   health and does not prove end-to-end ISP performance.
4. **Evaluation is not authorization.** `review_eligible` is not
   `deployment_approved`. 30 samples is a minimum gate, not proof of production
   readiness. Sample provenance, independence and workload equivalence must be
   established by the caller.
5. **Mutation scope.** Milestone 1 supports exactly two mutations: `ROTATE_PORT`
   and `DISABLE_DEGRADED_INBOUND`. `ROTATE_REALITY_TARGET` is parsed but
   rejected by validation, because REALITY `dest`/`serverNames` are
   security-critical and protected in this release.
6. **Snapshot key is local.** Losing `snapshot.key` makes every protected
   snapshot unreadable. See `docs/recovery-runbook.md`.

---

## 11. Future extension boundaries

`docs/aio-roadmap.md` describes later phases (measurement and shadow mode,
isolated validation and rollout, orchestration and audit). This milestone
deliberately creates no placeholder packages for them, and no AI or n8n path
receives mutation privileges.

## 12. Related documents

- `docs/aio-roadmap.md` — staged long-term design
- `docs/remediation-safety.md` — safety guarantees, protection and limitations
- `docs/recovery-runbook.md` — operator recovery procedures (Persian guidance)
