# CLIVPN AIO Milestone 3 (`v1.6.0`) Architecture

Baseline: `v1.5.0` (`7a657f1a7f2b6f555c3c0a1e3e9ce498f779ca70`).
Milestone 3 establishes trustworthy protocol/version intelligence, immutable
laboratory profile modeling, deterministic validation, isolated lab execution,
and complete Milestone 2 evidence provenance fixes without introducing any
autonomous production configuration mutation.

## Architectural Layers

```text
+-------------------------------------------------------------------+
|  Observation & Capabilities (Read-Only, Isolated)                  |
|  - internal/capability: spec vs binary vs panel vs client vs lab  |
|  - cmd/clivpn panelMetadataAdapter: strictly GET ListInbounds &   |
|    MCP Initialize + ListTools (never calls mutation tools)        |
+---------------------------------+---------------------------------+
                                  |
                                  v
+-------------------------------------------------------------------+
|  Immutable Laboratory Profile Registry                            |
|  - internal/profile: lab-profile/v1, SHA-256 config_digest,       |
|    parent_revision lineage, symbolic lab-secret:// refs           |
+---------------------------------+---------------------------------+
                                  |
                                  v
+-------------------------------------------------------------------+
|  Isolated Laboratory Runner (disabled by default)                 |
|  - internal/lab: 7 ordered stages, loopback-only destination      |
|    enforcement, bounded timeout/concurrency/disk/bytes, cleanup   |
|  - Produces SourceLabValidation + PathControlledLab ONLY          |
+---------------------------------+---------------------------------+
                                  |
                                  v
+-------------------------------------------------------------------+
|  Strict Separation Before Experiment / AI / Storage / UI          |
|  - internal/experiment & optimizer: rejects mixing lab & field    |
|  - internal/storage: 8 M3 tables, OperationalEligible=0 enforced  |
|  - internal/tgbot: 8 read-only Persian views, zero mutation btns  |
+-------------------------------------------------------------------+
```

## Milestone 2 Regression Fixes Included in `v1.6.0`

1. **Authoritative Job Identity Binding**: `benchmark.ValidateSubmission` and `evidence/api.go` reject mismatched `lease_token`, `node_id`, `inbound_id`, `config_revision`, `protocol`, `transport`, `security`, `workload_id/version`, `core_version`, `client_version`, `experiment_id/arm`, `pair_id`, `expected_path_class`, and enforce single-execution idempotency via `CompleteBenchmarkJobWithResult`.
2. **Measurement Path Provenance**: Explicit `PathClassification` (`direct_measurement`, `path_unverified`, `controlled_lab_path`, `operator_attested_path`, `independently_corroborated_path`) + `HeaderEndpointInstance` (`X-CLIVPN-Endpoint-Instance`) corroboration; `path_unverified` and `lab_validation` never elevate to verified inbound operational evidence.
3. **Sample Filtering & Cohort Partitioning**: `aggregate.ComputeDetailed` excludes invalidated, rejected, flagged, missing-timestamp, future-dated, and stale rows BEFORE cohort statistics; `PartitionKey` separates `PathClassification`, `Region`, `AccessType`, `CoreVersion`, `ClientVersion`, and `ExperimentArm`.
4. **Resource Accounting Integrity**: Overflow-safe `int64` arithmetic (`SafeAddInt64`, `SafeMulInt64`, `SafeMBToBytes`), non-double-counted reservation vs consumption in `BenchmarkBudgetBreakdownSince`, pre-read daily budget caps on uploads, and mutex protection across `scheduler.Scheduler`.
5. **Security Hardening**: Endpoint allowlist DNS rebinding guard (`SafeDialContext`) and `Proxy: nil` on agent HTTP client; sanitized `DestinationIdentity` (`endpoint:<id>:<port>`) to prevent raw IP PII storage.
6. **Transitive Isolation Refactor**: `SchedulerConfig`, `EndpointConfig`, and `Config` moved into `internal/benchmark/config.go` with Go type aliases in `internal/config`, eliminating the pre-existing `internal/config -> internal/subproxy` transitive link from all `internal/benchmark/...` packages.

## Explicit Non-Goals in Milestone 3

- Autonomous production configuration search or parameter optimization.
- Per-ISP preset generation for TCI, Irancell, MCI, or Shatel.
- Production inbound, credential, DNS, kernel, firewall, or subscription mutation.
- Canary rollout, automated rollback triggers, or n8n workflow execution.
- Claiming real Iranian ISP field measurements or native Xray/sing-box runtime execution when unavailable.
