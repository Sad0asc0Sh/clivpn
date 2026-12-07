# Release Notes — CLIVPN v1.9.3

**Baseline:** `v1.9.2` (`cfdab10e83fb919205b2aa5b03824261e5667aa4`)
**Theme:** Reliable n8n Setup, Live Progress, Admin Mode Preservation & Loopback Owner Bootstrap

## What Was Fixed

1. **Live n8n Setup & Deployment Progress**
   - Added real-time redacted command output streaming (`StreamingCommandRunner`) and `ProgressFunc` stage updates across `clivpn init` and `clivpn n8n setup` in interactive/text mode (strictly suppressed in `--json` mode).
   - Surfaces Docker image pull, container startup readiness checks with elapsed timers, template installation, owner initialization, callback probe, and per-workflow retry progress.

2. **Independent Per-Stage Timeouts**
   - Replaced the single shared 3-minute context across `clivpn init` and `clivpn n8n setup` with independent bounded deadlines per stage: Docker image pull/start (`10m`), n8n readiness (`180s`), each workflow reconciliation attempt (`2m`), webhook registration (`90s`), owner account bootstrap (`30s`), `systemctl` restart/start (`30s`), and callback reachability polling (`20s`).

3. **Automatic Workflow Import/Publish Retries**
   - Added deterministic automatic retries (default 3 attempts with bounded backoff) in `orchestration.RunSetup` for transient workflow import/publish/webhook-registration errors, while never retrying foreign conflicts or unapproved drift. Exhausted retries record `n8n_workflow_failed` audit events and attempt counts (`Attempts`).
   - Expanded `DockerCLIManager` transient error handling for SQLite locking (`SQLITE_BUSY`, `SQLITE_LOCKED`, `EBUSY`) and startup reset errors.

4. **Reliable Workflow Template Installation & Validation**
   - Added `clivpn n8n install-templates` (writing all 4 bundled workflow JSONs plus `.env.example` into `/etc/clivpn/n8n` cleanly while preserving customized files unless `--overwrite`).
   - Updated `scripts/install.sh` (`--panel`), `DeployDedicated`, `clivpn n8n setup`, and `clivpn init` to install and verify templates automatically.
   - `clivpn n8n validate` without `--dir` falls back to `/etc/clivpn/n8n` or the embedded release bundle cleanly outside the repository root.

5. **Post-Service-Start Callback Reachability Verification**
   - When `clivpn init` or `clivpn n8n setup` is about to start/restart the `clivpn` daemon, the live container-to-daemon `/healthz` network probe is deferred (`SkipCallbackProbe`), systemd `clivpn` is restarted/started, and `VerifyCallbackReachability` polls `/healthz` from inside the `n8n` container afterward.

6. **Preservation of Operator-Selected Automation Mode**
   - `clivpn init` tracks explicit `--mode` or interactive mode selection and persists it atomically across YAML and SQLite via `Orchestrator.SetMode` with rollback on failure instead of overwriting with old DB state.
   - `clivpn n8n setup --deploy/--install` leaves existing `automation.mode` / `operator.automation_mode` untouched.

7. **Truthful Success & Failure Reporting**
   - `DeployDedicated` now returns non-nil errors and `Ready=false` / `OK()=false` on compose or readiness timeouts without flipping `n8n.enabled: true`.
   - `clivpn init` and mutating `clivpn n8n setup` commands exit non-zero whenever required steps or workflows fail while keeping `--json` valid and `init_last_state.completed=false` for `--resume`.

8. **Secure Loopback-Only Initial n8n Owner Account Bootstrap**
   - Added `orchestration.EnsureOwnerAccount` (`clivpn n8n setup --setup-owner`, auto-invoked during loopback `--deploy` / `clivpn init --deploy-n8n` unless `--skip-owner-setup`).
   - Strictly refuses non-loopback HTTP hosts so the editor never needs public exposure; generates a strong 24-character random password via `crypto/rand`, calls `/rest/owner/setup` locally, verifies `SettingsProtected`, writes credentials atomically with mode `0600` under `secrets/owner_credentials`, and never prints or logs passwords.

## Upgrade from v1.9.2

1. Replace `/usr/local/bin/clivpn` with `clivpn-linux-amd64` / `clivpn-linux-arm64` from the `v1.9.3` release after verifying `SHA256SUMS`.
2. Install/refresh bundled templates into `/etc/clivpn/n8n`:
   `clivpn n8n install-templates`
3. Re-run `clivpn init --resume` (or `clivpn n8n setup --setup-owner` if upgrading an uninitialized local n8n container).
