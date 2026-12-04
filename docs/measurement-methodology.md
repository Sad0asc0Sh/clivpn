# Measurement Methodology & Statistical Semantics (`v1.5.0`)

This document defines the exact metric formulas, units, sample independence
rules, outlier policy, and statistical limitations implemented across
`internal/benchmark/`, `internal/benchmark/aggregate/`, `internal/experiment/`,
and `internal/optimizer/`.

---

## 1. Evidence Source Isolation

Every measurement carries one explicit `evidence_source`:

| Source | Definition | Allowed in Operational ISP Aggregates? |
|---|---|---|
| `active_benchmark` | Controlled end-to-end measurement executed by an enrolled agent against an allowlisted endpoint | Yes (subject to validation, freshness, and independence gates) |
| `passive_telemetry` | Existing `collector` flow/TCP telemetry observed passively on panel/nodes | **No** (retained for `analyzer` HealthScore only) |
| `synthetic_demo` | Built-in demo scenarios (`clivpn aio eval-demo`) | **No** (never promoted) |
| `imported_test_fixture` | Offline test fixtures | **No** (never promoted) |

Cohort partitions (`aggregate.PartitionKey`) never merge different
`evidence_source`, `isp_family`, `asn`, `node_id`, `inbound_id`,
`config_revision`, `protocol`, `transport`, `security`, `workload_id`,
`workload_version`, `endpoint_id`, or `experiment_id` values.

---

## 2. Application Goodput vs. Other Transfer Metrics

- **Unit**: Megabits per second (**Mbps**, decimal $1\text{ Mbps} = 10^6\text{ bits/s}$).
- **Formula**:
  $$\text{Goodput}_{\text{Mbps}} = \frac{\text{TransferredBytes} \times 8}{\text{ElapsedDuration}_{\text{seconds}} \times 10^6}$$
- **Measurement semantics** (`GoodputKind = application_goodput`):
  - Only useful HTTP response/request payload bytes verified over the application
    transfer path are counted (warm-up bytes executed under `warmup_ms > 0` are
    discarded from steady-state goodput).
  - Download goodput (`dl_goodput_mbps`) and upload goodput (`ul_goodput_mbps`) are
    measured, validated, and stored **independently**.
  - For uploads, `ul_transferred_bytes` uses the endpoint server's authoritative
    `received_bytes` confirmation returned after reading straight to `io.Discard`.
  - Application goodput is explicitly distinguished from kernel TCP estimations,
    wire-level interface counters, and passive `collector` goodput.
- **Suspicious short windows**: Sub-100ms transfers are allowed for unit/loopback
  diagnostics but flagged server-side with `suspiciously_short_transfer_window`.

---

## 3. Reliability & Sample Accounting

- **Authoritative calculation** (`benchmark.ComputeReliability`):
  $$\text{SuccessRate} = \frac{\text{Successes}}{\text{Attempts}}, \quad \text{Attempts} = \text{Successes} + \text{Failures}$$
- Detailed failure counters:
  - `attempts`: Total probes/transfers attempted.
  - `successes`: Attempts finishing cleanly with expected payload/HTTP 200.
  - `failures`: Total failed attempts (`timeouts`, `connect_failures`, `interrupted`, HTTP errors).
  - `completed`: Completed clean transfers (`<= successes`).
- **Contradiction detection**: If client-claimed `success_rate` differs from
  `Successes / Attempts` by more than $10^{-3}$, or sub-counts exceed parent counts,
  `ValidateSubmission` rejects the submission (`inconsistent_sample_counts` /
  `contradictory_client_success_rate`).

---

## 4. Latency, Loaded RTT, Jitter, and Unsupported Metrics

| Metric | Unit | Definition | Notes |
|---|---|---|---|
| `connect_ms` | ms | Median TCP/connection handshake dial time from `httptrace` | `MetricMissing` if existing pooled socket reused cleanly |
| `rtt_p50_ms` | ms | 50th percentile application RTT (`/bench/v1/rtt`) | Linear interpolation (`stats.Percentile`) |
| `rtt_p95_ms` | ms | 95th percentile application RTT | Invariant enforced: `p95 >= p50` |
| `rtt_p99_ms` | ms | 99th percentile application RTT | Reported **only when $N \ge 20$** probes; otherwise `MetricMissing` |
| `loaded_rtt_ms` | ms | 95th percentile RTT probed concurrently during sustained DL/UL load | Optional (`measure_loaded_rtt`) |
| `jitter_ms` | ms | **IPDV** (`ipdv_mean_abs_delta_ms`): $\frac{1}{N-1}\sum_{i=1}^{N-1} |\text{RTT}_i - \text{RTT}_{i-1}|$ | Requires $N \ge 2$. Substituting `P95 - P50` is **strictly rejected** (`invalid_jitter_definition_p95_minus_p50`) |
| `packet_loss_rate` | fraction | **Unsupported** in userspace HTTP/TLS agent | Explicitly marked `MetricUnsupported`; never faked from TCP retransmissions |
| `retransmission_rate` | fraction | **Unsupported** in userspace HTTP/TLS agent | Explicitly marked `MetricUnsupported` unless kernel/eBPF source provides it |

---

## 5. Independence, Outliers, Percentiles, and Uncertainty

1. **Sample independence vs. repetition**:
   - Individual bytes, packets, or burst loops inside one minute are NOT independent
     evidence.
   - `benchmark/aggregate` tracks `completed_workloads`, `total_attempts`,
     `independent_agents`, and `independent_windows` (default 15-minute UTC
     observation buckets).
   - The `min_samples = 30` gate is explicitly treated as an **initial screening
     minimum**, not automatic proof of nationwide operator behavior.
   - `VERIFIED_COVERAGE` requires `independent_agents >= 2`, `independent_windows >= 3`,
     `completed_workloads >= 3`, `total_attempts >= 30`, active last-mile source,
     and freshness `<= 24h`.

2. **Outlier handling without silent dropping**:
   - Failed, timed-out, or slow runs are **never silently discarded** from
     counts, medians, or percentiles.
   - Extreme values are flagged explicitly via `outlier_count` using both Tukey
     IQR fences ($Q_1 - 1.5\cdot\text{IQR}$, $Q_3 + 1.5\cdot\text{IQR}$) and
     robust MAD ($|x - \text{median}| > 3.5 \times 1.4826 \times \text{MAD}$).

3. **Confidence intervals**:
   - `aggregate.MetricSummary` and `experiment.PairedMetricStat` compute exact
     two-sided 95% Student-t confidence intervals **only when $N \ge 5$** samples
     or pairs exist.
   - When $N < 5$, `ci_available` is `false` with explicit note
     `insufficient_samples_for_ci_min_5` / `insufficient_pairs_for_ci_min_5`.
   - Heuristic confidence percentages are **never** fabricated.

---

## 6. Purpose-Aware Evaluation (`SPEED` vs. `GAMING`)

Implemented side-effect-free in `internal/optimizer/purpose.go` (`PreviewPurposeEvidence`):

- **Classification**: Inbounds carrying delimited uppercase `G`, `G1`, `G2`, ... in
  the original `tag` remark are classified as `Gaming`; all others are `Speed`.
- **SPEED objective**:
  - Ranks strictly on geometric mean of verified download and upload application
    goodput ($\frac{1}{2}\ln(\text{DL}) + \frac{1}{2}\ln(\text{UL})$) gated by
    reliability and sample minimums.
  - **Never penalizes** a healthy distant server (e.g. US) simply for having
    higher baseline geographic RTT.
- **GAMING objective**:
  - Prioritizes measured P95 RTT, P50 RTT, and IPDV jitter against a **comparable
    `endpoint_id`**.
  - If multiple unrelated destination endpoints are mixed without specifying
    `target_endpoint_id`, Gaming evaluation refuses to compare them (`incomparable_endpoint`).
  - Unsupported packet loss is labeled transparently (`measured_gaming_quality_loss_unsupported`)
    instead of silently defaulting to `0%` loss.
- **No production side effects**: Previews are offline only and never alter 3x-ui
  inbound tags or Smart Subscription responses.
