# CLIVPN `v1.6.0` Release Notes — AIO Milestone 3

Milestone 3 builds on `v1.5.0` (`7a657f1`) to deliver a version-aware protocol
capability registry, immutable laboratory profile model, isolated seven-stage
laboratory runner, complete Milestone 2 evidence provenance/security fixes,
storage schema migrations, CLI/Telegram surfaces, and strengthened CI verification.

## Highlights

- **Milestone 2 Provenance & Security Hardening**:
  - Strict authoritative binding of job identity, lease tokens, software versions, and path classes during submission validation.
  - Explicit `PathClassification` (`direct_measurement`, `path_unverified`, `controlled_lab_path`, `operator_attested_path`, `independently_corroborated_path`) and `X-CLIVPN-Endpoint-Instance` corroboration.
  - Pre-aggregation exclusion audit trail (`ComputeDetailed`), expanded cohort partitioning (`PartitionKey`), overflow-safe byte accounting (`SafeAddInt64`, `SafeMulInt64`, `SafeMBToBytes`), non-double-counted reservation vs failure budget tracking, scheduler mutex synchronization, and DNS-rebinding-safe dialer in `endpoint`.
  - Eliminated the unintended transitive dependency from `internal/benchmark/...` to `internal/subproxy` via `internal/benchmark/config.go` and Go type aliases in `internal/config`.
- **Protocol Capability Registry (`internal/capability`)**:
  - Explicitly distinguishes upstream specification support, local binary verification (SHA-256 + bounded `version`), read-only panel exposure, client version compatibility, and laboratory validation (`UNKNOWN` and `CONFLICTING_EVIDENCE` fail closed).
  - Typed MTU semantics (`WireGuard`/`TUN` scoped vs `TCP/WS/gRPC/XHTTP` unsupported) and encapsulation overhead estimator.
- **Immutable Lab Profile Registry & Isolated Lab (`internal/profile`, `internal/lab`)**:
  - Digest-addressed immutable revisions (`lab-profile/v1`), parent lineage, `lab-secret://` symbolic refs, raw credential & production path blocking.
  - Disabled-by-default seven-stage isolated runner with strict loopback destination enforcement, concurrency/timeout/log/byte bounds, and mandatory post-run cleanup verification.
- **Storage Upgrades & Safe Config (`internal/storage`, `internal/config`)**:
  - 8 new Milestone 3 SQLite tables (`core_inventory`, `capability_definitions`, `capability_observations`, `capability_registry_revisions`, `laboratory_profiles`, `laboratory_profile_revisions`, `laboratory_runs`, `laboratory_validation_results`) plus `allow_lab_evidence` on `experiment_definitions`.
  - Verified idempotent upgrade paths from both `v1.4.0` and `v1.5.0` databases preserving prior records.
  - Disabled-by-default `capability` and `lab` config sections enforcing `discovery_mode: read_only`, `mode: isolated`, `allow_production_access: false`, and `optimizer.auto_apply: false`.
- **CLI, 8 Persian Telegram Admin Views & Advisory AI**:
  - New `clivpn aio capability|profile|lab` subcommands (preserving `clivpn aio eval-demo --json` compatibility).
  - 8 read-only Persian admin views under `m3:*` in Telegram behind `isAdmin` with zero mutation callbacks.
  - Redacted capability & lab summaries in AI advisor inputs with explicit non-operational/non-deployment caveats.

## Known Limitations

- Real authorized benchmark agents inside Iranian ISPs (TCI, Irancell, MCI, Shatel) were not present during release verification; Iranian ISP coverage remains `INSUFFICIENT_EVIDENCE` until live agents are enrolled (`docs/measurement-provenance.md`).
- Native `xray` and `sing-box` binaries were not installed on the build/CI host; core-check orchestration tests exercised deterministic mock binary stubs and local loopback fixtures (`real_runtime_validated = false` when binaries are unavailable).
- Autonomous production mutation (`auto_apply`) remains disabled across the entire system.
