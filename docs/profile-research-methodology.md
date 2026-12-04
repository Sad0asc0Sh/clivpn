# Profile Research Methodology, Strict Rendering & Resource Bounds (`v1.7.0`)

## Strict Deterministic Renderer (`lab-renderer/v2`)

`internal/lab/renderer.go` (`RenderCoreConfigs`) translates an immutable `profile.ProfileRevision` (`lab-profile/v1`) into both `server.json` and `client.json` alongside ephemeral loopback ECDSA P-256 TLS credentials (`server.crt`/`server.key`, `127.0.0.1` + `::1` + SNI SANs, 2-hour validity) without silently dropping fields or downgrading security.

Completeness and fail-closed validation rules:
- **No unmapped fields**: Non-empty `spec.ExtraFields` causes an explicit render failure.
- **No silent security downgrade**: `spec.Security = "reality"` rejects immediately in `lab-profile/v1` because Reality keypair/short-id/dest fields are absent; only `"tls"` and `"none"` are rendered cleanly, while `Trojan` and `Hysteria2` require `"tls"`.
- **Protocol/transport invariants**:
  - `Shadowsocks` requires explicit `spec.Cipher`.
  - `Hysteria2` requires `sing-box` + `QUIC` + `"tls"` + positive `up_mbps` and `down_mbps`.
  - `WireGuard` requires `wireguard_mtu` inside `[1280,1500]` and marks `RequiresPrivilegedTun = true` (rejected before container start under `--cap-drop=ALL`).
  - `VMess` enforces `alter_id == 0` on `xray-core`.
  - `XHTTP` and `gRPC` require non-empty `xhttp_path` / `grpc_service_name`; `xtls-rprx-vision` `flow` is allowed only on `VLESS/TCP/TLS`.
- **Loopback containment & `finalRules`**: `Xray-core v26.11.9` configures explicit `finalRules` allowing only `127.0.0.1/32` and `::1/128` on `direct-loopback` and blocking all other `tcp,udp`, paired with kernel `--network=none`.

## Bounded Research Queue & Recovery (`internal/lab/jobs.go`, `knowledge.go`, `internal/storage/milestone4.go`)

`JobManager` orchestrates research jobs across strict states (`queued`, `running`, `completed`, `failed`, `blocked`, `paused`, `interrupted`, `canceled`):
- **Default bounds**: `MaxQueuedJobs = 32` (`<= 64`), `DailyBudgetBytes = 512 MiB` (`<= 2048 MiB`), container `cpu_limit = 0.5`, `memory_limit_mb = 128` (`<= 512`), `pids_limit = 64` (`<= 256`).
- **Pre-reserve budget discipline**: Jobs reserve `EstimatedBytes` (bounded above by daily budget), track `ActualBytes`, and refund unused excess when `Completed`/`Failed` so aborted runs neither double-charge nor exceed daily budgets.
- **Idempotency & Pause/Resume**: Duplicate enqueue requests coalesce on `dedupe_key`; operators can pause/resume via `clivpn aio lab pause` / `resume`.
- **Crash recovery & cleanup**: Daemon startup calls `Store.RecoverInterruptedLabJobs` to transition abandoned `running` jobs to `interrupted` without replaying them (`clivpn aio lab recover` reconciles manually) and prunes transient stage/probe/resource rows older than retention (`PruneMilestone4`) while preserving `lab_knowledge_records`, verified artifacts, and immutable profile revisions.

## MTU Compatibility Semantics (`internal/capability/mtu.go`)

`AssessMTUCompatibility` evaluates layer-appropriate verdicts (`MTUVerdict`):
- `MTU_COMPATIBLE`: Validated inside scope (`WireGuard` UDP tunnel or QUIC datagram transport within safe encapsulation envelope; or observed tunnel frame probe without jumbo MTU assumption).
- `MTU_WARNING`: Borderline WireGuard MTU (`1280` min-floor or `> 1420` PPPoE/IPv6 overhead risk) or transport without direct path MTU visibility.
- `MTU_INCOMPATIBLE`: Out-of-bounds WireGuard MTU (`< 1280` or `> 1500`) or invalid `sing-box`/`xray-core` host-interface MTU mutation request.
- `MTU_UNKNOWN`: Unprobed transport without frame observation (`TCP`/`WS`/`gRPC`/`XHTTP` proxy protocols do **not** expose a per-inbound L3 MTU knob).

`production_mutation_allowed = false` is hardcoded on every `MTUControl`, `MTUAssessment`, and `lab_mtu_assessments` row—CLIVPN never alters NIC interface MTU, MSS clamping, or host kernel sysctls.

## Projective Knowledge Ledger (`ProjectKnowledge`)

Each completed run writes a `KnowledgeEntry` (`lab_knowledge_records`) with:
- Exact provenance: `ProfileID`, `ProfileRevision`, `CoreFamily`, `CoreVersion`, `ArtifactSHA256`, `RendererVersion`, `ExecutionKind`, `RealRuntimeValidated`.
- Metrics & limits: `DownloadGoodputMbps`, `UploadGoodputMbps`, `RTTP50Ms`, `RTTP95Ms`, `LoadedRTTMs`, `JitterMs`, `MTUAssessment`, `OperationalEligible = false`, `DeploymentApproved = false`.
