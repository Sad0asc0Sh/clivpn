# Measurement Provenance, Path Classifications & Real-ISP Enrollment Checklist

## Authoritative Job Identity

Server-side ingestion (`benchmark.ValidateSubmission` + `evidence/api.go`) binds
submissions to the panel's `benchmark_jobs` record and rejects mismatches across:
`agent_id`, `job_id`, `lease_token`, `endpoint_id`, `node_id`, `inbound_id`,
`config_revision`, `protocol`, `transport`, `security`, `core_version`,
`client_version`, `workload_id`, `workload_version`, `experiment_id`,
`experiment_arm`, `pair_id`, and `expected_path_class`.

`CompleteBenchmarkJobWithResult` atomically verifies state/expiry/lease and
enforces single-execution idempotency (replays with matching `payload_sha256`
return idempotent success; divergent payloads return `409 Conflict`).

## Path Classifications & Trust Assumptions

| Classification | Inbound Operational Eligible? | Trust Assumption |
|---|---|---|
| `direct_measurement` | `false` | Direct agent measurement bypassing VPN inbound; unattributed to any inbound |
| `path_unverified` | `false` | Legacy/unattributed path (default for upgraded `v1.5.0` records); excluded from verified inbound evaluation |
| `controlled_lab_path` | `false` | Isolated local laboratory loopback path; never Iranian ISP field evidence |
| `operator_attested_path` | `true` (active benchmark only) | Operator-attested proxy routing over TLS endpoint; NOT cryptographic proof of intermediate hops |
| `independently_corroborated_path` | `true` (active benchmark only) | Operator-attested path corroborated by `X-CLIVPN-Endpoint-Instance` instance identity; NOT full cryptographic hop proof |

## Pre-Aggregation Exclusion & Experiment Isolation

- `aggregate.ComputeDetailed` excludes `invalidated`, `validation_rejected`,
  `validation_flagged`, `missing_measured_at`, `future_dated`, and stale samples
  before computing medians, P95, IQRs, MAD, and Student-t 95% confidence intervals.
- `experiment.CheckPairComparability` forbids mixing `EvidenceSource` or
  `PathClassification` across baseline/candidate arms, restricts `lab_validation` +
  `controlled_lab_path` exclusively to experiments explicitly marked
  `AllowLabEvidence: true`, and appends `laboratory_evidence_not_iranian_isp_field_evidence`.

## Authorized Real-ISP Iranian Agent Enrollment Checklist (Future Operations)

Before claiming operational Iranian ISP coverage for **TCI (`MO`)**, **MTN Irancell (`IR`)**,
**MCI / Hamrah Aval (`MCL`)**, or **Shatel (`SH`)**:

1. Deploy `clivpn-bench-agent` inside authorized residential/mobile hosts on each target Iranian ISP (minimum 2 independent agents per ISP or 3 distinct time windows).
2. Issue per-agent bearer tokens (`clivpn aio agent register`) stored strictly as SHA-256 hashes; enable GeoIP MMDB so observed ASN/ISP/region match `internal/geoip.NormalizeISP`.
3. Configure an external TLS-pinned controlled benchmark endpoint (`clivpn bench-endpoint`) with `X-CLIVPN-Endpoint-Instance` corroboration.
4. Set explicit `ExpectedPathClass` (`operator_attested_path` or `independently_corroborated_path`) when attributing inbound performance, keeping lab agents and datacenter VPS probes excluded.
5. Verify coverage via `clivpn aio coverage` and Telegram `m3:readiness` until `INSUFFICIENT_EVIDENCE` transitions cleanly to `PARTIAL_COVERAGE` / `VERIFIED_COVERAGE` without synthetic fixtures.
