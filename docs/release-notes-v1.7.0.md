# CLIVPN `v1.7.0` Release Notes — AIO Milestone 4

Milestone 4 (`v1.7.0`, baseline `v1.6.0` @ `e34fe1078028038d1e6f74b4394615ca99700abb`) delivers enforced container isolation, cryptographic core binary verification, strict deterministic config rendering, genuine `Xray-core v26.11.9` & `sing-box v1.14.7` containerized runtime validation, complete resolution of all 5 Milestone 3 regressions, recoverable research queues, and explicit Lab-vs-Field readiness separation.

## Key Changes

- **Milestone 3 Regression Fixes**:
  - **Enforced Isolation**: Eliminated host execution fallback (`UnavailableIsolationBackend` fails closed; `lab.backend: "host"` rewrites to `"unavailable"`; `DockerIsolationBackend` enforces `--network=none --read-only --cap-drop=ALL --security-opt=no-new-privileges:true --pids-limit=64 --memory=128m --cpus=0.5 --user=65534:65534`).
  - **Process Supervision**: `ProcessSupervisor` (`EnsureAliveFor`, `WaitTCPReady`, `Stop`) and container state checks reject exit-0 premature exits with `ErrPrematureProcessExit`.
  - **Strict Renderer (`lab-renderer/v2`)**: Rejects unrecognized `extra_fields`, unbacked `reality` requests, missing SS ciphers, invalid WG MTUs, missing Hy2 bandwidths, and includes Xray `v26.11.9` loopback `finalRules` for container-local tests.
  - **Server-Side Path Corroboration**: HMAC-SHA256 `X-CLIVPN-Corroboration-Proof` bound to `jobID|leaseToken|instanceID` and `authoritative_instance_id` DB binding; missing/forged proofs downgrade to `path_unverified`.
  - **Statistical Independence (`aggregate/engine.go`)**: Requires `DistinctAgents >= 2` **and** `DistinctWindows >= 3`, dominant/burst share `<= 0.75`, `!SharedEnvironmentDetected`, `|r1| <= 0.50`, and `EffectiveSampleSize >= 5`.
- **Trusted Core Artifacts & MTU Compatibility (`internal/capability`)**:
  - `ApprovedUpstreamCatalog` (`Xray-core v26.11.9`, `sing-box v1.14.7`), `VerifyRuntimeArtifact` (`debug/elf` ELF64 + symlink reject + constant-time SHA-256), `PinArtifactCopy`, TOCTOU rehash, `RevokeRuntimeArtifact`, `AssessMTUCompatibility` (`MTUVerdict`).
- **Air-Gapped 12-Stage Pipeline & `clivpn lab-probe` (`internal/lab`, `cmd/clivpn`)**:
  - End-to-end traversal (`--network=container:<coreCID>` SOCKS5 -> client core -> server core -> in-memory `endpoint.Server`), resource snapshots, `JobManager` (`Pause`/`Resume`/`Recover`), `ProjectKnowledge`, zero-orphan container verification.
  - Dedicated CI workflow `.github/workflows/lab-runtime.yml` verifying genuine Xray `v26.11.9` & sing-box `v1.14.7` container tunnels on every push/PR.
- **Experiment Reproducibility, Field Readiness & Storage v1.7.0**:
  - `experiment` artifact SHA-256 & isolation context matching + failed pair preservation (`FailedPairsPreserved`).
  - `benchmark.BuildFieldReadinessReport` keeping `TCI`, `Irancell`, `MCI`, `Shatel` strictly at `LAB_VALIDATED_INSUFFICIENT_FIELD_EVIDENCE` when live field probes are absent.
  - 7 new SQLite tables (`lab_runtime_artifacts`, `lab_research_jobs`, `lab_stage_results`, `lab_probe_metrics`, `lab_knowledge_records`, `lab_mtu_assessments`, `lab_resource_usage`) + `RecoverInterruptedLabJobs` + `PruneMilestone4` + verified `v1.6.0 -> v1.7.0` migrations.
  - New CLI subcommands (`lab-probe`, `aio lab doctor|runtimes|inspect|pause|resume|recover|research`, `capability mtu --profile`, `coverage --readiness`) and 5 read-only Persian `m4:*` Telegram views.

## Upgrade, Backup & Recovery Runbook

1. **Mandatory Pre-Upgrade Backup (Database & Snapshot Encryption Key)**:
   ```bash
   clivpn remediate status   # inspect snapshot key id, snapshot key path, active locks
   sqlite3 /var/lib/clivpn/clivpn.db ".backup '/var/backups/clivpn-pre-v1.7.0.db'"
   cp /etc/clivpn/snapshot.key /var/backups/clivpn-snapshot.key.bak
   chmod 0600 /var/backups/clivpn-snapshot.key.bak
   ```
   Never discard the snapshot key before unfinished remediation operations reconcile; without it encrypted M1 before/after rollback envelopes remain permanently non-rollback-eligible.
2. **Upgrade Binary & Verify Config Invariants**:
   Install `clivpn` `v1.7.0`, verify `clivpn aio eval-demo --json` succeeds, and run `clivpn aio lab doctor` to verify container isolation posture.
3. **Crash Recovery & Orphan Container Cleanup**:
   On startup the daemon executes `RecoverInterruptedLabJobs` and reconciles `remediate`. Operators can inspect and clean manually via:
   ```bash
   clivpn aio lab recover
   docker ps -a --filter label=clivpn.lab.run
   ```

## Known Limitations

- Real live ISP field evidence for `TCI`, `Irancell`, `MCI`, and `Shatel` remains `INSUFFICIENT_EVIDENCE`.
- Kernel WireGuard TUN forwarding is blocked inside `--cap-drop=ALL` containers (`tun_privilege_disallowed`).
- Autonomous production mutation (`optimizer.auto_apply = false`, `lab.allow_production_access = false`) remains permanently disabled.
