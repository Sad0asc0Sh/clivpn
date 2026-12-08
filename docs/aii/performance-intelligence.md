# AII Phase 4 — User Experience & Performance Intelligence

## Architecture & Package Reuse

Phase 4 extends existing CLIVPN subsystems without introducing competing collectors, storage pipelines, or artificial bandwidth restrictions:

- **Passive Flow Telemetry (`internal/collector`, `internal/storage`)**:
  - Measures genuine application download/upload goodput (`GoodputKBps`, `UpGoodputKBps`), TCP/UDP handshake outcomes (`Attempts`, `HandshakeOK`, `HandshakeFail`), early disconnects (`EarlyDrops`), downlink and uplink TCP retransmissions (`DataPkts`/`RetransPkts`, `UpDataPkts`/`UpRetransPkts`), RTT percentiles, full handshake completion latency (`HandshakeSamples`), observed established session durations (`SessionDurations`), and peak concurrent established connections (`PeakConcurrentConns`).
  - Legacy `route_metrics_5m` rows preserve `-1` (`PeakConcurrentConns`) and empty JSON slices so missing values are never converted into measured zeros.
- **Host Resource Pressure & Available Capacity (`internal/sync`, `internal/benchmark/pressure.go`)**:
  - Linux nodes report genuine `/proc` and `/sys` telemetry (`CPUPercent`, `CPUStealPercent` via `/proc/stat` deltas, `MemoryPercent` & `SwapPercent` via `/proc/meminfo`, `FDUsageRatio` via `/proc/sys/fs/file-nr`, `SocketsInUse`/`TCPAlloc`/`TCPTimeWait`/`UDPInUse` via `/proc/net/sockstat`, and `/proc/net/dev` throughput rates).
  - Interface utilization (`NetUtilPercent`) is computed ONLY when positive NIC link speed exists in `/sys/class/net/<iface>/speed`; otherwise it is reported explicitly as `unsupported`.
  - Available server capacity (`AvailableCapacity`) is derived strictly from host headroom (`CPU`, `Steal`, `Memory`, `FD`, and measured `NetUtilPercent`), never extrapolated from passive user traffic demand.
- **Service DNS & TLS Health (`internal/automation/prober.go`, `internal/storage/perf_metrics.go`)**:
  - `NetServiceProber` measures real `DNSLatencyMs` (marked valid only when DNS resolution succeeds) and `TLSHandshakeMs` alongside certificate validity and HTTP health, persisted non-destructively to `service_probe_samples`.
- **Unified Performance Correlation Engine (`internal/benchmark/perf`)**:
  - Every `MetricEnvelope` binds `Source`, `Unit`, `SampleCount`, `Scope`, `Timestamp`, `Fresh`/`Freshness`, `EvidenceQuality`, and explicit `State` (`measured`, `missing`, `stale`, `invalid`, `unsupported`), with `Value *float64` kept `nil` whenever unmeasured.
  - Strictly isolates operational `active_benchmark` cohorts (`TCI`/`MO`, `Irancell`/`IR`, `MCI`/`MCL`, `Shatel`/`SH`) from passive `passive_af_packet` telemetry and non-operational lab/synthetic sources.
  - Flags outliers (Tukey IQR / MAD), misleading arithmetic averages (`mean` vs `median` divergence >= 25% or heavy-tail `P95 >= 3 * median`), asymmetric DL/UL throughput (`>= 3x` ratio), and node-wide simultaneous resource overload across all hosted inbounds.
- **Speed vs Gaming Objectives (`internal/optimizer`, `internal/benchmark/perf`)**:
  - **Speed**: Ranks on sustained bidirectional DL/UL goodput (`log(DL)/2 + log(UL)/2`) with hard reliability and disconnect constraints, with zero geographic RTT penalty for healthy distant servers.
  - **Gaming**: Evaluates comparable test endpoints (`EndpointID` consistency), prioritizing `P95`, `P99` (when `n >= 20`), `P50`, IPDV jitter (`ipdv_mean_abs_delta_ms`, never `P95 - P50`), reliability, and supported loss measurements.
- **Scheduler Production Safety Gate (`internal/benchmark/scheduler`)**:
  - `Scheduler` checks `AssessClusterPressure` on `Enqueue`, `DispatchNext`, `Recover`, and `SuspendOverloadedJobs`, automatically cancelling queued and running synthetic jobs on overloaded nodes and returning `204 No Content` on agent poll without impacting live user traffic.
- **Operator & AI Exposure (`internal/tgbot`, `internal/automation/ai_input.go`, `internal/ai`)**:
  - Telegram dashboards expose paginated per-inbound quality views (`perf:list`, `perf:d`, `perf:inb`) and host capacity/pressure views (`perf:nodes`), linked from `ux:quality`, `bench:menu`, and `infra:d:`.
  - Sanitized `ai.Input` carries `ResourcePressure.Nodes` and `InboundQualities` with all secrets, tokens, UUIDs, and raw IPs scrubbed before leaving the panel.
