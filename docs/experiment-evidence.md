# Controlled Experiments, Historical Evidence & Storage Schema (`v1.5.0`)

---

## 1. Revision Comparability Contract (`internal/optimizer` & `internal/experiment`)

Milestone 1's `optimizer.Evaluate` intentionally **rejects** comparisons where
`baseline.ConfigRevision != candidate.ConfigRevision` with
`config_revision_mismatch` so accidental unversioned drift can never be compared
as a valid optimization.

Milestone 2 **preserves** that exact rule on `optimizer.Evaluate`, and introduces
a separate opt-in contract:

- **`optimizer.ExperimentContract`** & **`optimizer.EvaluateExperiment`**:
  - Permits `BaselineRevision != CandidateRevision` **only when** an
    authenticated `ExperimentContract` explicitly declares `experiment_id`,
    `baseline_arm`, `candidate_arm`, `baseline_revision`, `candidate_revision`,
    `workload_id`, `pair_id`, and `policy_version`.
  - Still rejects undeclared differences: `evidence_source`, `asn`,
    `node_id/inbound_id`, `workload_id`, pairing skew exceeding `MaxPairingSkew`,
    or accidental `protocol/transport/security` shifts (unless
    `AllowProtocolDiff = true` is explicitly set in the experiment definition).
  - Unconditionally sets `DeploymentApproved = false`.

- **`internal/experiment.Evaluate`**:
  - Validates paired `PairedObservation` items matching each `pair_id`: requires
    `active_benchmark` source, matching `agent_id`, matching `access_type`,
    `core_version`, `client_version`, `parallelism`, `endpoint_id`,
    `workload_id`, `workload_version`, and bounded timing skew.
  - Computes paired differences ($\text{candidate} - \text{baseline}$) for
    download goodput, upload goodput, P95 RTT, and success rate.
  - Uses exact two-sided 95% **Student-t** critical values for $N \ge 5$ pairs
    (and disables CI with `insufficient_pairs_for_ci_min_5` when $N < 5$).
  - Passes cohort aggregates through `optimizer.EvaluateExperiment` and persists
    `experiment_evaluations` with `deployment_approved = 0` enforced at both
    application and SQLite SQL levels.

---

## 2. Historical SQLite Schema (`internal/storage/benchmark.go`)

Migrations run idempotently inside `storage.Open` (`PRAGMA foreign_keys = ON`):

| Table | Purpose | Key Constraints & Retention |
|---|---|---|
| `benchmark_agents` | Enrolled/revoked agent identities & GeoIP provenance | PK `agent_id`, unique index on `token_hash` (no plaintext tokens) |
| `benchmark_endpoints` | Allowlisted controlled endpoints & capacity limits | PK `endpoint_id` |
| `benchmark_jobs` | Bounded scheduled/manual jobs & lease state | FK `agent_id`, FK `endpoint_id`, partial unique `dedupe_key` on active states |
| `benchmark_results` | Validated measurement summaries + audit soft-invalidation | FK `job_id`, FK `agent_id`, FK `endpoint_id`; **never** stores full inbound snapshots |
| `benchmark_attempts` | Individual probe/transfer records (`Seq` ordered) | FK `result_id`, FK `job_id` |
| `benchmark_aggregates` | Partitioned statistical summaries & expiration timestamps | PK `aggregate_key` |
| `experiment_definitions` | Authenticated A/B experiment contracts | PK `experiment_id` |
| `experiment_evaluations` | Persisted advisory experiment outcomes | FK `experiment_id`, `deployment_approved` written as `0` |
| `benchmark_seen_nonces` | Persistent replay-prevention nonce window | PK `(agent_id, nonce)`, pruned by `expires_at` |

### Soft Invalidation & Retention Pruning

- **Auditable invalidation**: `Store.InvalidateBenchmarkResult` marks
  `invalidated=1` alongside `invalidated_by`, `invalidated_reason`, and
  `invalidated_at` without erasing historical audit trails.
- **Bounded growth**: `Store.PruneBenchmark(retentionDays, now)` removes expired
  nonces, expired aggregates, and child `benchmark_attempts` -> `benchmark_results`
  -> unreferenced terminal `benchmark_jobs` older than `retention_days` (default 30).
- All pre-existing Milestone 1 tables (`operations`, `operation_transitions`,
  `inbound_locks`, `inbound_snapshots`, `cells`, `rankings`, `alerts`, `settings`)
  remain completely intact.
