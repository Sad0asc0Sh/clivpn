# Laboratory Runtime Validation & Process Lifecycle (`v1.7.0`)

`internal/lab/pipeline.go` and `internal/lab/probe.go` execute a strictly ordered **12-stage** validation pipeline. Any blocking or failing upstream stage halts execution and marks every remaining stage `blocked` (`OutcomeBlocked`) or `unavailable` (`OutcomeUnavailable`)—never skipped-as-passed.

## 12-Stage Pipeline (`PipelineStageOrder`)

| Order | Stage Name | Requirement to Pass |
|---|---|---|
| 1 | `artifact_trust` | Constant-time SHA-256 match, non-revoked artifact, no symlink escape, ELF64 `amd64` header check, pre-exec rehash of immutable pin |
| 2 | `isolation_check` | `IsolationBackend.CheckAvailability` verifies Docker daemon + `alpine:3.21` + network/ro/cap-drop enforcement (`SyntheticTestBackend` marks `synthetic_fixture_passed`, never `RealRuntimeValidated`) |
| 3 | `profile_schema` | `profile.ValidateRevision` verifies immutable `lab-profile/v1`, `config_digest`, `lab-secret://` credential hygiene, capability registry state, baseline MTU semantics |
| 4 | `config_render` | `RenderCoreConfigs` (`lab-renderer/v2`) generates deterministic `server.json` + `client.json` + ephemeral ECDSA P-256 loopback cert (`server.crt`/`server.key`) with `0755`/`0644` read-only container permissions |
| 5 | `core_syntax_check` | `--network=none` ephemeral container executes `xray run -test -c /lab/server.json` or `sing-box check -c /lab/server.json` |
| 6 | `process_startup` | Detached `--network=none` container runs `/usr/local/bin/core run -c /lab/server.json`, survives initial stabilization check via `inspectRunning` |
| 7 | `listener_readiness` | `clivpn lab-probe` (`--network=container:<coreCID>`) polls `127.0.0.1:<ServerPort>` until TCP accept, starts client core and waits on `127.0.0.1:<SocksPort>` |
| 8 | `functional_tunnel` | Tunneled `GET /bench/v1/health` over SOCKS5 -> client core -> server core -> in-memory `endpoint.Server` corroborates exact `X-CLIVPN-Endpoint-Instance` |
| 9 | `download_goodput` | Tunneled `GET /bench/v1/download` verifies exact byte count equality and positive application goodput Mbps |
| 10 | `upload_goodput` | Tunneled `POST /bench/v1/upload` verifies endpoint server `received_bytes` acknowledgement equality and upload goodput Mbps |
| 11 | `latency_jitter` | Tunneled RTT probes, concurrent download-loaded RTT probes, IPDV jitter computation, and `MTUProbeObservation` update |
| 12 | `cleanup_accounting` | Force-remove container (`docker rm -f`), inspect absence, remove ephemeral lab directory, verify absence, and run `VerifyZeroOrphanContainers` |

## Authoritative `RealRuntimeValidated` Invariant

`RunResult.RealRuntimeValidated` becomes `true` **only** when every condition below holds simultaneously:

```go
!backend.IsSynthetic() && trustedArtifact && isolationOK && syntaxPassed && startOK && readinessOK && tunnelOK && res.CleanupVerified
```

Otherwise:
- `SyntheticTestBackend` produces `ExecutionKind = "synthetic_local_fixture"` (`Status = "SYNTHETIC_PASSED"`), never `RealRuntimeValidated = true`.
- Missing Docker or missing binary produces `ExecutionKind = "runtime_unavailable"` (`Status = "UNAVAILABLE"` or `"ISOLATION_UNAVAILABLE"`).

## Observed Real Runtime Behavior (`Xray-core v26.11.9` & `sing-box v1.14.7`)

During real container acceptance execution on `Xray-core v26.11.9`, Xray's `freedom` outbound `finalrule` blocked `127.0.0.1` destinations by default (`proxy/freedom: target blocked by a finalrule: tcp:127.0.0.1:...`, blackholing connections). `lab-renderer/v2` explicitly renders loopback-scoped `finalRules` (`allow` `127.0.0.1/32` & `::1/128`, `block` `tcp,udp`) inside air-gapped `--network=none` server configs so loopback tunnel probes succeed while external egress stays doubly blocked by kernel netns (`--network=none`) and routing/finalRules.

Measured local Docker container acceptance results (`TestRealRuntimeAcceptanceXrayAndSingBoxEnforcedDockerIsolation`, Docker `29.9.3`, `cgroup v2`, `alpine:3.21`):

- `xray v26.11.9` (`VLESS/WS+TLS`): `dl=1048.58 Mbps`, `ul=524.29 Mbps`, `rtt_p50=0.41 ms`, `rtt_p95=0.84 ms`, `loaded=0.84 ms`, `jitter=0.13 ms`, `cpu=0.03%`, `mem=6.871 MiB / 128 MiB`
- `xray v26.11.9` (`VLESS/XHTTP+TLS`): `dl=32.77 Mbps`, `ul=8.74 Mbps`, `rtt_p50=30.58 ms`, `rtt_p95=31.13 ms`, `loaded=4.17 ms`, `jitter=0.68 ms`, `cpu=0.02%`, `mem=7.5 MiB / 128 MiB`
- `sing-box v1.14.7` (`VLESS/WS+TLS`): `dl=65.54 Mbps`, `ul=174.76 Mbps`, `rtt_p50=0.47 ms`, `rtt_p95=0.71 ms`, `loaded=0.71 ms`, `jitter=0.09 ms`, `cpu=0.00%`, `mem=9.012 MiB / 128 MiB`
- `sing-box v1.14.7` (`Trojan/TCP+TLS`): `dl=1048.58 Mbps`, `ul=23.83 Mbps`, `rtt_p50=0.46 ms`, `rtt_p95=1.34 ms`, `loaded=1.34 ms`, `jitter=0.26 ms`, `cpu=0.00%`, `mem=8.879 MiB / 128 MiB`

These numbers reflect high-speed kernel loopback container I/O verifying functional tunnel traversal—they do **not** represent WAN or Iranian ISP throughput.
