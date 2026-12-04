# Laboratory Isolation Backend & Security Guarantees (`v1.7.0`)

`internal/lab/isolation.go`, `internal/lab/sandbox.go`, and `internal/config/config.go` enforce strict OS-level container containment and eliminate silent fallback to unsandboxed host execution.

## Isolation Backends

| Backend | Purpose | `IsSynthetic()` | Allows `RealRuntimeValidated` | Behavior When Docker Absent |
|---|---|---|---|---|
| `UnavailableIsolationBackend` | Fail-closed default on `NewRunner` and on `lab.backend: "host"` | `false` | `false` | Returns `ErrIsolationUnavailable` |
| `DockerIsolationBackend` | Enforced real-runtime container backend | `false` | `true` (only when all 12 stages pass) | `CheckAvailability` fails with `ErrIsolationUnavailable` |
| `SyntheticTestBackend` | Go unit/component harness only | `true` | `false` (strictly forbidden) | Used only when injected explicitly in tests |

Config boundary enforcement (`internal/config/config.go`):
- `lab.mode` is forced to `"isolated"`.
- `lab.allow_production_access` is forced to `false`.
- `lab.backend: "host"` is rewritten to `"unavailable"` rather than executing on the host.
- Bounds enforced: `cpu_limit` (default `"0.5"`), `memory_limit_mb` (capped `<= 512`, default `128`), `pids_limit` (capped `<= 256`, default `64`), `max_queued_jobs` (`<= 64`, default `32`), `daily_budget_mb` (`<= 2048`, default `512`).

## Actually Enforced Container Flags (`DockerIsolationBackend.baseContainerFlags`)

Every syntax-check, core server, and probe container launches with:
- `--network=none` for core server/syntax containers; `--network=container:<coreCID>` for the probe sidecar (sharing only `lo` inside the air-gapped network namespace—zero external NICs or Docker bridge).
- `--read-only` root filesystem.
- `--cap-drop=ALL` (zero Linux capabilities; also why WireGuard kernel TUN fails closed with `tun_privilege_disallowed`).
- `--security-opt=no-new-privileges:true`.
- `--user=65534:65534` (unprivileged `nobody` UID/GID).
- `--pids-limit=<N>` (default `64`).
- `--memory=<N>m` and `--memory-swap=<N>m` (default `128m`, swap disabled).
- `--cpus=<limit>` (default `0.5`).
- `--tmpfs /tmp:rw,noexec,nosuid,size=16m` (`noexec`, `nosuid`, 16 MiB bounded).
- Read-only bind mounts only: `<binary>:/usr/local/bin/core:ro`, `<probe>:/usr/local/bin/clivpn:ro`, `<runDir>:/lab:ro`.
- `--label clivpn.lab.run=<runID>` for deterministic leak detection (`VerifyZeroOrphanContainers`).

## Path & Secret Hygiene

- `ValidatePathSafe` and `ValidatePathSafeStrict` block path traversal, null bytes, symlinks escaping root (`EvalSymlinks`), and production directories (`/etc/x-ui`, `/usr/local/x-ui`, `/etc/clivpn`, `/var/lib/clivpn`, configured `xui.db_path`, `storage.db_path`).
- Ephemeral TLS certificates and credentials are generated solely for `127.0.0.1` / `::1` / `localhost` inside temporary `clivpn-lab-*` directories removed in `defer` and checked with `os.Stat` + `VerifyZeroOrphanContainers`.
- Redacted log buffers (`limitedLogBuffer`, max 64 KiB / 300 lines) scrub lines containing bearer tokens, passwords, or private keys.

## Remaining Isolation Limitations

- Requires a host capable of running Linux Docker containers (`ubuntu-latest` or Docker Desktop with Linux engine). Rootless/restricted hosts without Docker cannot verify real runtime (`RunIsolationUnavailable`).
- Container bind mounts run on the host kernel namespace isolation boundary; while `--network=none`, `--read-only`, `--cap-drop=ALL`, and `--user=65534:65534` block privilege escalation and network escape, host kernel cgroups and Docker daemon security remain trusted TCB components.
- `clivpn lab-probe` uses container-mounted `/usr/local/bin/core:ro` inside a `--tmpfs /tmp:noexec` environment; neither container may execute binaries written to `/tmp`.
