# Experiment Reproducibility, Path Attribution & Statistical Limits (`v1.7.0`)

## Server-Side Path Attribution Corroboration

Milestone 4 resolves M3 issue 4.4 (`internal/benchmark/config.go`, `metrics.go`, `validate.go`, `endpoint/server.go`, `agent/runner.go`, `storage/benchmark.go`):

1. **No client self-promotion**: `benchmark/agent/runner.go` no longer sets `PathIndependentlyCorroborated` purely from header presence when expected authoritative binding is absent.
2. **Authoritative endpoint binding & HMAC proof**:
   - Controlled endpoints configured with `CorroborationSecret` emit `X-CLIVPN-Corroboration-Proof = HMAC-SHA256(secret, jobID + "|" + leaseToken + "|" + instanceID)` alongside `X-CLIVPN-Endpoint-Instance`.
   - `benchmark_endpoints` persists `authoritative_instance_id` for comparison against agent-reported `endpoint_instance_id`.
3. **Server-side downgrade on mismatch**: Missing, forged, or mismatched corroboration proofs or instance IDs downgrade submitted paths from `PathIndependentlyCorroborated` / `PathDirect` to `PathUnverified` (`PathUnverified` is excluded from inbound operational eligibility).

## Strict Statistical Independence & Autocorrelation Limits (`internal/benchmark/aggregate/engine.go`)

Milestone 4 resolves M3 issue 4.5 with deterministic `IndependenceAssessment`:

- **Multi-agent & multi-window AND requirement**: `DistinctAgents >= 2` **and** `DistinctWindows >= 3` (previously weak single-dimension checks).
- **Agent dominance cap**: Largest contributing agent must represent `<= 0.75` of cohort samples (`dominant_agent_share <= 0.75`).
- **Shared environment detection**: Flags cohorts whose observations collapse onto a shared host/exit/network fingerprint (`SharedEnvironmentDetected`).
- **Temporal burst guard**: Samples clustered inside a single time bucket above `0.75` fail independence.
- **Lag-1 autocorrelation & effective sample size (`n_eff`)**:
  Computes sample lag-1 autocorrelation `r1` across chronologically ordered observations (`|r1| <= 0.50` required). When `r1 > 0`, effective independent sample size becomes:
  `n_eff = n * (1 - r1) / (1 + r1)`
  Cohorts with `EffectiveSampleSize < 5` fail statistical independence even if nominal `n` appears large.

## Experiment Reproducibility & Failed Pair Preservation (`internal/experiment/experiment.go`)

`CheckPairComparability` adds M4 reproducibility controls:
- **Core artifact digest matching**: Rejects pairing runs executed with differing `core_binary_sha256`.
- **Isolation context segregation**: Rejects mixing `"isolated_laboratory_loopback"` (`SyntheticTestBackend` / httptest fixture) with `"container_network_none_loopback_tunnel"` (`DockerIsolationBackend` real container runs) or mixing lab evidence into non-lab experiments (`allow_lab_evidence = false`).
- **Failed pair preservation (`FailedPairsPreserved`)**: Failed baseline or candidate pairs remain explicitly recorded in evaluation outputs (`PairOutcome`, failure counts, non-zero success-rate impact) rather than dropped silently before comparison.

## Performance Measurement Methodology Limitations

- Inside `--network=none` container validation (`clivpn lab-probe`), HTTP traffic traverses a userspace `SOCKS5` client dialer (`golang.org/x/net/proxy`) through `client core -> loopback TLS/transport -> server core -> in-memory endpoint.Server`.
- Userspace SOCKS5 tunneling measures real **application-layer** goodput (exact bytes delivered & acknowledged) and application RTT/loaded-RTT/IPDV jitter, while kernel TCP `PacketLossRate` and `RetransmissionRate` remain explicitly marked `Unsupported("userspace_socks_tunnel_probe")` rather than estimated or zero-filled.
- Local loopback throughput (`1048.58 Mbps`, `<1ms` base RTT) exercises core framing, TLS crypto, multiplexing (`WS` vs `XHTTP` vs `TCP`), and config fidelity, NOT WAN bufferbloat, packet loss, or national ISP shaping.
