# clivpn v1.4.0 — release notes

Milestone 1 of the Adaptive Inbound Optimizer (AIO): a shadow evaluation engine
and a transactional remediation foundation.

**Autonomous production optimization is not enabled in this release.**
`optimizer.auto_apply` is forced to `false` at configuration load time, and
`remediation.auto_apply` defaults to `false`.

---

## Offline AIO evaluation

- New pure, deterministic, side-effect-free evaluation engine in
  `internal/optimizer/`. It has no access to MCP mutation tools, DNS APIs,
  production credentials, kernel operations, shell execution or configuration
  writes.
- Extensible measurement model covering download/upload application goodput,
  connection success rate, attempt counts, P50/P95 latency, jitter,
  retransmission rate, timestamps, observation duration, source, ISP/ASN
  metadata, node/inbound identifiers, configuration revision, protocol/transport
  metadata and benchmark workload identifier.
- Every metric carries an explicit state — `measured`, `missing`,
  `unsupported`, `invalid` — so a missing value is never treated as healthy or
  as a measured zero.
- Hard eligibility gates with configurable conservative defaults: minimum 30
  samples, candidate success rate at least 98%, success regression at most one
  percentage point, mean relative goodput gain at least 10%, per-direction
  regression at most 5%, P95 RTT regression at most 15%.
- NaN, Infinity, invalid denominators, negative measurements, invalid
  percentages, stale data and incompatible benchmark contexts are rejected.
  Division by zero never happens; it is reported as `zero_baseline_goodput`.
- Separately configurable weighted ranking (download 35%, upload 35%, stability
  15%, latency 5%, retransmission 5%, jitter 5%) with a documented deterministic
  normalization per metric. Ranking never overrides a hard gate, and missing
  ranking metrics produce `insufficient_ranking_evidence` instead of an invented
  score or redistributed weights.
- Results distinguish `review_eligible` from `deployment_approved`.
  `deployment_approved` is always `false`.
- New read-only CLI:

  ```bash
  clivpn aio eval-demo
  clivpn aio eval-demo --json
  ```

  Uses explicitly labelled `SYNTHETIC-DEMO-DATA`, needs no production
  credentials, never contacts a live 3x-ui instance and never modifies DNS,
  inbounds, subscriptions or kernel settings. Persian human-readable output plus
  machine-readable JSON.

## Transactional remediation foundation

- **One centralized safety boundary.** Every inbound mutation passes through
  `internal/remediate`. There is no alternative path that bypasses snapshot
  validation, per-inbound locking, pause checks, read-back verification or audit
  logging.
- **Strict full-snapshot requirement.** The unsafe fallback from live MCP state
  to partial local inbound metadata is removed. A snapshot must come from a
  successfully retrieved, validated, authoritative inbound configuration. A
  failed snapshot results in **zero** `update_inbound` calls.
- **Snapshot integrity and protection.** Deterministic canonical JSON
  normalization for integrity hashes and drift-detection revisions. Snapshots
  are stored under a versioned AES-256-GCM envelope with a locally managed key,
  restrictive file permissions, and fail-closed behaviour when the key is
  unavailable. No hardcoded key, and no silent key regeneration that would make
  existing backups unreadable. Integrity is verified before restoration.
- **Operation identity and idempotency.** Every operation has a persistent
  operation ID persisted before any external mutation request. Repeating an
  operation ID never creates a duplicate mutation: a known outcome is returned,
  and an ambiguous outcome triggers reconciliation instead of a blind retry. A
  timeout never proves the remote write failed.
- **Per-inbound concurrency control.** A durable SQLite lease keyed by
  `(node_id, inbound_id)` combined with in-process coordination: atomic
  acquisition, owner-verified renewal and release, heartbeat renewal, bounded and
  cancellable acquisition, and cross-process coordination between CLI, daemon
  and Telegram. No database transaction is held open during an external request,
  and the preparation lease is released before the operator confirmation window.
  A TTL expiry alone never authorizes a new mutation while a prior remote
  operation may still be in progress.
- **Optimistic concurrency and drift detection.** The live inbound is re-fetched,
  revalidated and revision-compared immediately before applying. Drift aborts
  the operation, preserves the current configuration, records
  `conflict_detected` and requires a fresh preparation.
- **Typed, restricted mutation validation.** Only `ROTATE_PORT` (`port`) and
  `DISABLE_DEGRADED_INBOUND` (`enable`) are supported. Inbound identity, client
  records, UUIDs, credentials, authentication settings, protocol identity,
  security-critical settings and unrelated routing/transport configuration are
  protected. Arbitrary map patches from AI, CLI input or future automation are
  rejected, and nested objects are never shallow-merged.
- **Post-apply read-back verification.** Transport-level and tool-level outcomes
  are both validated, the inbound is independently re-fetched and validated, and
  intended changes, protected fields and client identities are verified.
  `applied` is impossible before that verification succeeds. The observed
  revision is recorded.
- **Automatic compensation and safe rollback.** The actual remote state is
  determined before a recovery action is chosen. Automatic restoration happens
  only when the operation provably owns the observed changes. Unrelated
  administrative changes are never overwritten; the operation is marked
  conflicted or requiring manual reconciliation and the inbound is blocked. A
  verified rollback validates snapshot integrity, checks identity, holds the
  lock, detects unsafe intervening changes, restores, re-fetches, confirms
  restoration and records the restored revision and verification time. Rollback
  success is never reported when the read-back verification fails.
- **Durable state machine.** Explicit lifecycle states with a validated
  transition table and an append-only transition ledger; the state is durable
  before any external side effect that depends on it. Invalid transitions can
  never be persisted.
- **Crash recovery and startup reconciliation.** The daemon reconciles every
  unfinished operation against the live remote state before any new mutation can
  be prepared. An unresolved mutation is never replayed because a previous
  process crashed. When a safe state cannot be established, the operation is
  marked for manual intervention, all evidence is preserved, further automatic
  mutations on the inbound are blocked, and monitoring continues.

## Snapshot protection

- Versioned authenticated-encryption envelope (`AES-256-GCM`) with the envelope
  version and key ID bound as additional authenticated data.
- Key file mode `0600` in a `0700` directory, created with `O_EXCL`.
- No plaintext secrets in Telegram messages, AI payloads, terminal diffs or
  application logs.
- Secure key backup and recovery are documented in `docs/recovery-runbook.md`.

## Concurrency handling

- Per-inbound durable lease plus in-process gate; different inbounds and the
  same inbound ID on different nodes operate independently.
- Reconciliation may take over an **expired** lease owned by the operation it is
  resolving, so a crashed operation cannot deadlock its own recovery. A live
  lease, and any lease owned by a different operation, is never taken over.

## Configuration verification

- Dedicated verification component (`internal/remediate/verify.go`) covering
  configuration read-back only.
- Volatile counters are excluded from the revision and from unexpected-difference
  reporting; nothing else is hidden behind a broad field exclusion.
- Server-side normalization must be explicitly documented; unexpected
  differences are surfaced.

## Safe rollback

- Rollback remains available while remediation is paused.
- Rollback refuses to overwrite a newer conflicting configuration.
- Rollback against an already-restored state is a verified no-op with zero
  restore requests.
- Legacy records with incomplete snapshots are never eligible for automatic
  rollback, and no integrity hash is manufactured for them.

## Crash recovery

- Recovery covers interruption during snapshot preparation, the external update
  request, read-back verification, compensation, rollback verification and lock
  renewal.
- Reconciliation is idempotent and continues past an operation it cannot
  resolve.

## Pause / resume controls

- One authoritative persistent pause mechanism on the existing SQLite settings
  infrastructure.
- CLI: `clivpn remediate pause`, `resume`, `status`, `reconcile`,
  `clear-block <id>`.
- Telegram administrator controls: pause, resume, safety status, reconcile.
  Only whitelisted administrators can change pause state; an unauthorized chat is
  strictly ignored with zero Bot API calls.
- Pause blocks new mutations and explicit manual apply. Monitoring, telemetry,
  reporting, read-only previews, reconciliation and protective rollback remain
  available.
- The pause state is checked immediately before every new external mutation. An
  already transmitted request is never blindly interrupted; its outcome is
  resolved by reading the live configuration.
- If the pause state cannot be read reliably, new mutations are denied.
- `resume` never enables autonomous optimization.
- Persian operator messages are provided.

## Auditability and reporting

- Each operation produces a structured report: operation ID, action, node and
  inbound identifiers, actor, timestamps, configuration revisions, snapshot
  validation result, redacted intended diff, lock status, MCP outcome, read-back
  verification status, final state, rollback status, error reason code, and
  recovery or manual-intervention requirements.
- Consistent machine-readable reason codes across snapshot, mutation,
  verification, lock and operation groups.
- Read-only `clivpn remediate history` and `clivpn remediate inspect
  <operation-id>`.
- AI and n8n receive no mutation privileges. Existing AI advisory features remain
  operational without access to raw snapshots or credentials.

## Migration compatibility

- Idempotent, backward-compatible migrations. Existing data, settings,
  remediation history, rankings and telemetry are preserved. Fresh installs and
  upgrades from v1.3.0 are both supported, and repeated migration is a no-op.
- New `remediation_log` columns (all nullable or defaulted): `updated_at`,
  `actor`, `operation_id`, `before_sha256`, `after_sha256`, `before_revision`,
  `observed_revision`, `restored_revision`, `snapshot_schema_version`,
  `snapshot_key_id`, `verified_at`, `rollback_verified_at`, `expires_at`,
  `error_code`, `error_detail`, `attempt_count`.
- New tables `inbound_locks` and `remediation_transitions`, plus a partial
  unique index on `operation_id` and an index on `(node_id, inbound_id, status)`.
- Legacy remediation rows keep `snapshot_schema_version = NULL` and gain no
  integrity hash, so they are never reinterpreted as restorable full snapshots.
- A migration that cannot create its unique index fails loudly and rewrites
  nothing.
- Downgrade limitation: v1.3.0 cannot see the operation ledger, leases or
  transition history and will not reconcile an unfinished operation. Do not
  downgrade while an operation is unfinished.

## Known limitations

1. **No distributed atomicity.** SQLite and the external MCP API cannot
   participate in a single atomic transaction. This release provides durable
   operation tracking, compensating actions, reconciliation and fail-closed
   behaviour — not distributed ACID.
2. **The local lease coordinates CLIVPN writers only.** It cannot prevent a
   concurrent change made directly through the 3x-ui panel, because the external
   API offers no revision-based conditional write and no fencing token. Drift
   detection narrows but does not eliminate this window.
3. **Verification scope is configuration read-back only.** A successful
   read-back does not prove service runtime health and does not prove end-to-end
   ISP performance.
4. **Review eligibility is not deployment authorization.** 30 samples is a
   minimum gate, not proof of production readiness. Sample provenance,
   independence and workload equivalence must be established by the caller.
5. **Mutation scope is limited** to `ROTATE_PORT` and
   `DISABLE_DEGRADED_INBOUND`. `ROTATE_REALITY_TARGET` is parsed but rejected by
   validation in this release.
6. **The local snapshot key is a single point of failure for rollback.** Back it
   up together with the database.
7. **The repository is not gofmt-clean outside the Milestone 1 packages.** 47
   files predate this release and were intentionally not reformatted; the CI
   formatting gate is scoped to `internal/optimizer`, `internal/remediate`,
   `internal/storage` and `cmd/clivpn/aio.go`.

## Verification performed

Linux, Go 1.26 toolchain (`go.mod` declares `go 1.26.0`; gates were run on
`go1.26.11`):

| Gate | Result |
|---|---|
| `go vet ./...` | pass |
| `go test -count=1 ./...` | pass |
| `CGO_ENABLED=1 go test -race -count=1 ./...` | pass |
| `GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go vet ./...` | pass |
| `GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build ./...` | pass |
| `go mod tidy` | no change |
| `govulncheck ./...` | No vulnerabilities found |
| `gofmt -l` on Milestone 1 packages | clean |
| `clivpn aio eval-demo` and `--json` | executed |
| `clivpn remediate status/pause/resume/history/reconcile/inspect/plan` | executed |

Coverage: total 64.9%; `internal/optimizer` 92.4%; `internal/remediate` 78.7%;
`internal/storage` 69.9%; `internal/tgbot` 68.5%.

No production configuration was modified during development, and no automated
test contacts a production 3x-ui server.

## Upgrade instructions

1. Back up the database **and** `snapshot.key`.
2. Stop the daemon.
3. Install the v1.4.0 binary.
4. Start the daemon; the schema migration runs automatically and is idempotent.
5. Verify:

   ```bash
   clivpn remediate status
   clivpn remediate reconcile
   ```

See `docs/recovery-runbook.md` for key and database recovery, and
`docs/remediation-safety.md` for the full safety model.
