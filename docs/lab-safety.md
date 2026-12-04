# Isolated Laboratory Validation Foundation (`internal/lab`)

## Mandatory Sandbox Policy (`SandboxPolicy`)

- `lab.enabled` defaults to `false` (attempts fail closed with `ErrLabDisabled`).
- `lab.mode` is forcibly set to `"isolated"` at `config.Load` and `NewRunner`.
- `lab.allow_production_access` is forcibly set to `false`.
- `lab.work_dir` rejects any production directory overlap (`/etc/clivpn`, `/var/lib/clivpn`, `/etc/x-ui`, `/usr/local/x-ui`, or the production SQLite directory).
- Loopback-only destination enforcement (`ValidateDestinationSafe` + `LoopbackOnlyDialContext`): rejects all public IPs, RFC1918 LAN addresses, arbitrary hostnames, and embedded URL credentials.

## Seven Ordered Validation Stages

1. `schema_validation`: runs `profile.ValidateRevision` and verifies `config_digest`.
2. `binary_identity_validation`: runs `capability.DiscoverBinary` (SHA-256 + `version`) or reports `unavailable` honestly when no binary is installed.
3. `core_config_validation`: writes an ephemeral synthetic config with zero-value placeholder `00000000-0000-0000-0000-000000000000` (no production secrets) inside a `0700` temp dir and runs closed predefined `xray run -test -c <path>` or `sing-box check -c <path>` under empty `Env` and `WaitDelay = 100ms`.
4. `isolated_startup`: optionally executes bounded core startup check under timeout and log caps.
5. `local_runtime_health`: verifies clean bounded process termination and output bounds.
6. `controlled_test_fixture`: optionally exercises a local loopback `endpoint.Server`, verifying `X-CLIVPN-Endpoint-Instance`, computing IPDV jitter and goodput, and generating `SourceLabValidation` + `PathControlledLab`.
7. `cleanup_verification`: removes the temporary lab directory and verifies `os.Stat` returns `ErrNotExist`. If cleanup fails, the overall run fails closed (`ErrCleanupFailed`).

## Honest Execution Classification

- `real_core_runtime`: executed against an actual verified core binary on disk.
- `synthetic_local_fixture`: exercised a controlled local loopback `endpoint.Server` fixture (`synthetic_fixture_passed`).
- `runtime_unavailable`: core binary missing on host (`real_runtime_validated = false`, status `UNAVAILABLE`).

Every `laboratory_runs` database insert forces `operational_eligible = 0` and `deployment_approved = 0`.
