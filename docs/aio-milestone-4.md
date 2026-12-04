# CLIVPN AIO Milestone 4 (`v1.7.0`) Architecture & Implementation Guide

Baseline: `v1.6.0` (`e34fe1078028038d1e6f74b4394615ca99700abb`).
Milestone 4 upgrades the laboratory foundation from synthetic validation into a container-isolated, cryptographically attested, real-runtime verification system for authorized proxy cores (`Xray-core v26.11.9`, `sing-box v1.14.7`) while fixing all 5 Milestone 3 regressions.

## Architectural Layers

```text
+------------------------------------------------------------------------+
| 1. Cryptographic Artifact Trust & Capability Registry                   |
|    - internal/capability/runtime_artifacts.go: ApprovedUpstreamCatalog  |
|      ELF64 arch inspect, symlink reject, constant-time SHA-256 verify,  |
|      immutable 0555/0444 pin copy + pre-exec TOCTOU rehash + revocation |
|    - internal/capability/mtu.go: MTUVerdict (MTU_COMPATIBLE / WARNING / |
|      INCOMPATIBLE / UNKNOWN), fail-closed non-TUN controls              |
+------------------------------------+-----------------------------------+
                                     |
                                     v
+------------------------------------------------------------------------+
| 2. Strict Renderer & Hardened Container Isolation Backend               |
|    - internal/lab/renderer.go (lab-renderer/v2): strict config mapping, |
|      ephemeral ECDSA P-256 loopback certs, Xray freedom finalRules      |
|    - internal/lab/isolation.go: DockerIsolationBackend                  |
|      --network=none --read-only --cap-drop=ALL --pids-limit=64          |
|      --memory=128m --cpus=0.5 --user=65534:65534 --no-new-privileges   |
|    - UnavailableIsolationBackend default (no unisolated host fallback)  |
+------------------------------------+-----------------------------------+
                                     |
                                     v
+------------------------------------------------------------------------+
| 3. Air-Gapped Probe Traversal & 12-Stage Supervised Pipeline            |
|    - internal/lab/probe.go + cmd/clivpn/milestone4.go (`lab-probe`):    |
|      --network=container:<coreCID> SOCKS5 -> Client -> Server ->        |
|      in-memory endpoint.Server (/health, /rtt, /download, /upload)      |
|    - internal/lab/pipeline.go: 12 blocked-cascading stages, honest      |
|      ExecutionRealCoreRuntime vs ExecutionSyntheticLocalFixture         |
+------------------------------------+-----------------------------------+
                                     |
                                     v
+------------------------------------------------------------------------+
| 4. Corroborated Provenance, Independence, Research Queue & Readiness    |
|    - internal/benchmark: server HMAC X-CLIVPN-Corroboration-Proof +     |
|      strict IndependenceAssessment (agents>=2, windows>=3, Neff>=5)     |
|    - internal/benchmark/readiness.go: FieldReadinessReport preserving   |
|      LAB_VALIDATED_INSUFFICIENT_FIELD_EVIDENCE for Iranian ISPs         |
|    - internal/storage/milestone4.go: 7 M4 SQLite tables + crash recovery|
+------------------------------------------------------------------------+
```

## Milestone 3 Regressions Resolved in `v1.7.0`

1. **4.1 Laboratory Isolation Enforcement (`internal/lab/isolation.go`, `pipeline.go`, `regression_m3_test.go`)**:
   Removed unsandboxed host execution fallback (`host_chroot` fallback in old `runner.go`). `NewRunner` defaults to `UnavailableIsolationBackend`, which returns `RunIsolationUnavailable` (`ErrIsolationUnavailable`) whenever Docker isolation is absent. `DockerIsolationBackend` enforces `--network=none`, `--read-only`, `--cap-drop=ALL`, `--security-opt=no-new-privileges:true`, `--pids-limit`, `--memory`, `--cpus`, and `--user=65534:65534`.
2. **4.2 Core Startup & Listener Readiness Supervision (`internal/lab/isolation.go`, `probe.go`)**:
   Replaced fire-and-forget process start checks with `ProcessSupervisor` (`EnsureAliveFor`, `WaitTCPReady`, `Stop`) and container state inspection (`inspectRunning`). Immediate exit `0` binaries fail with `ErrPrematureProcessExit` (`failure_category=premature_process_exit`) and never set `RealRuntimeValidated = true`.
3. **4.3 Strict Renderer Completeness (`internal/lab/renderer.go`)**:
   `RenderCoreConfigs` (`lab-renderer/v2`) fails explicitly on unrecognized `ExtraFields`, incomplete Reality fields (refuses silent downgrade to plaintext/TLS), missing Shadowsocks ciphers, missing Hysteria2 `up_mbps`/`down_mbps`, invalid WireGuard MTUs outside `[1280,1500]`, non-zero VMess `alter_id`, or unknown protocols/transports.
4. **4.4 Server-Side Path Corroboration (`internal/benchmark/config.go`, `metrics.go`, `validate.go`, `endpoint/server.go`, `agent/runner.go`, `storage/benchmark.go`)**:
   Removed operator self-promotion in `agent/runner.go`. Controlled endpoints with `CorroborationSecret` emit HMAC-SHA256 `X-CLIVPN-Corroboration-Proof` over `jobID|leaseToken|instanceID`. Ingestion verifies both `AuthoritativeInstanceID` and the HMAC proof when present; missing/forged proofs on direct or inbound paths downgrade `PathClassification` to `PathUnverified`.
5. **4.5 Statistical Independence Guards (`internal/benchmark/aggregate/engine.go`, `aggregate/regression_m3_test.go`)**:
   `IndependenceAssessment` requires BOTH `DistinctAgents >= 2` AND `DistinctWindows >= 3`, dominant agent share `<= 0.75`, `!SharedEnvironmentDetected` (same host/exit/prefix fingerprint), temporal burst share `<= 0.75`, lag-1 autocorrelation `|r1| <= 0.50`, and effective sample size `EffectiveSampleSize >= 5` (`n_eff = n * (1 - r1)/(1 + r1)` when `r1 > 0`).

## Compatibility & Supported vs Unsupported Environments

- **Supported real-runtime laboratory hosts**: Linux (x86_64/amd64) and Windows Docker Desktop with Docker Engine >= 20+ supporting `--network=none`, `--read-only`, `--cap-drop=ALL`, `--security-opt=no-new-privileges:true`, `--pids-limit`, `--memory`, `--cpus`, and Linux `alpine:3.21` image loaded locally.
- **Supported laboratory cores**: Pinned Linux `amd64` ELF64 upstream releases in `ApprovedUpstreamCatalog()`:
  - `Xray-core v26.11.9` (`VLESS/TCP`, `VLESS/WS`, `VLESS/gRPC`, `VLESS/HTTPUpgrade`, `VLESS/XHTTP`, `VMess/WS`, `Trojan/TCP`, `Shadowsocks/TCP` with loopback TLS or `none`)
  - `sing-box v1.14.7` (`VLESS/TCP`, `VLESS/WS`, `VLESS/gRPC`, `Trojan/TCP`, `Trojan/WS`, `Shadowsocks/TCP`, `Hysteria2/QUIC` syntax check)
- **Unsupported in rootless lab containers**:
  - Kernel TUN WireGuard packet forwarding (`RequiresPrivilegedTun=true` fails closed with `tun_privilege_disallowed` inside `--cap-drop=ALL` containers; syntax check still validated cleanly).
  - Uncontainerized host execution (`lab.backend: "host"` is forcibly rewritten to `"unavailable"` on `config.Load`).
  - Reality handshake testing without external/authorized keypairs (fails closed in `lab-renderer/v2`).
  - Live Iranian ISP optimization or autonomous production config changes (`optimizer.auto_apply = false`).
