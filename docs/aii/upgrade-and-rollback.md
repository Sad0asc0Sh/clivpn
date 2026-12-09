# CLIVPN AII — Upgrade, Migration Compatibility, Rollback and Recovery

- **Applies to**: `v1.10.0` baseline (`7acf8c4`), checkpoint `HEAD 7a40cb7` (AII through Phase 7), and the uncommitted Phase 8–9 changes
- **Platform**: Debian/Ubuntu with systemd (production); the repository's automated checks were executed on Windows 11 for this report with Linux cross-compilation.

---

## 1. Upgrade Procedure

### 1.1 Pre-upgrade checklist

- [ ] `clivpn doctor` is clean (or every warning is understood).
- [ ] `clivpn status --json` shows no in-flight recovery operation.
- [ ] `clivpn automation status` shows the intended mode; engage the emergency stop if you need a quiet window.
- [ ] Fresh backup of the database, `snapshot.key`, and `config.yaml`.
- [ ] Enough free disk space for the new binary, a full DB copy, and WAL growth.
- [ ] The new binary's SHA-256 is verified against the published digest (never upgrade from an unverified mirror).
- [ ] You have a maintenance window: the service restarts once.

### 1.2 Backup

```bash
sudo systemctl stop clivpn
sudo install -d -m 700 /var/lib/clivpn/backups
sudo cp -a /var/lib/clivpn/clivpn.db        /var/lib/clivpn/backups/clivpn-$(date +%F-%H%M).db
sudo cp -a /var/lib/clivpn/snapshot.key     /var/lib/clivpn/backups/snapshot-$(date +%F-%H%M).key
sudo cp -a /etc/clivpn/config.yaml          /var/lib/clivpn/backups/config-$(date +%F-%H%M).yaml
sudo chmod 600 /var/lib/clivpn/backups/*
```

If `sqlite3` is installed, an online backup is also acceptable:
`sqlite3 /var/lib/clivpn/clivpn.db ".backup '/var/lib/clivpn/backups/clivpn-online.db'"`.

### 1.3 Upgrade

```bash
sudo clivpn update --check          # confirm the target release
sudo clivpn update                 # verified download + install
sudo systemctl restart clivpn
clivpn doctor
clivpn status --json
```

If the updater reports `HTTP 403` from the GitHub API, the host has exhausted the anonymous
rate limit (60 requests/hour per IP, shared on cloud hosts) or egress is filtered. Check
`curl -s https://api.github.com/rate_limit`, then configure `update.token_env: GITHUB_TOKEN`
(or `update.token_file`) and retry. The error now includes GitHub's message, the remaining
limit, and the reset time; it never includes the token.

If installing a manually verified binary:

```bash
sudo install -m 0755 clivpn /usr/local/bin/clivpn
sudo systemctl restart clivpn
```

### 1.4 Post-upgrade verification

```bash
clivpn doctor
clivpn status --json
clivpn inventory status
clivpn dns status
clivpn automation status
clivpn learning summary --since-hours 24
journalctl -u clivpn -n 100 --no-pager
```

Expected: schema migration completes on open, one coordinator holds the lease, no `in_progress` sync/operation remains, and the dashboard matches the pre-upgrade inventory.

---

## 2. Migration Compatibility Report

| Item | Change | Compatibility |
| :--- | :--- | :--- |
| Core schema | Existing tables untouched | Older binary ignores new tables |
| AII Phase 1–4 tables | `discovered_dns_records`, `dns_zone_discovery_status`, `inbound_digital_twins`, `infra_dependency_edges`, `infra_sync_status`, `infra_drift_events`, `perf_*`/probe samples | Additive `CREATE TABLE IF NOT EXISTS` |
| Phase 5 columns | `remediation_log` lifecycle/impact/port/auth/lab/health columns | Nullable/defaulted `ALTER TABLE`; legacy rows keep `snapshot_schema_version = NULL` and are never rollback-eligible |
| Phase 6 tables | orchestration events, outbox, nonces, workflow state | Additive |
| Phase 7 | No new table; AI supervision persists into existing `ai_reports` | Binary-compatible |
| Phase 8 | `decision_memory` | Additive table + indexes |
| Phase 9 | Database file mode hardened to `0600`; no schema change | Permission-only |
| Destructive migrations | None | No table or column is dropped or rewritten |

**Rollback-to-old-binary compatibility**: the previous binary only reads the tables it knows. New tables and defaulted columns are ignored. Legacy remediation rows without an operation ID remain grouped under the old compatibility rule. The automatic pre-migration backup policy (`insight.db.bak-<version>-<ts>`) is preserved by the storage layer.

**Caveat**: rolling back the binary does **not** roll back data written by the new binary. New `decision_memory`/AII rows remain in the database but are ignored by the old code. If you need a strict data rollback, restore the pre-upgrade backup instead.

---

## 3. Rollback Procedure

### 3.1 Fast binary rollback (recommended when the DB is healthy)

```bash
sudo systemctl stop clivpn
sudo install -m 0755 /path/to/previous/clivpn /usr/local/bin/clivpn
sudo systemctl start clivpn
clivpn doctor
clivpn status --json
```

Keep the previous binary until the new release has run through at least one full benchmark/automation cycle.

### 3.2 Full restore (DB or migration problem)

```bash
sudo systemctl stop clivpn
sudo cp -a /var/lib/clivpn/clivpn.db /var/lib/clivpn/clivpn.db.failed-$(date +%s)
sudo rm -f /var/lib/clivpn/clivpn.db-wal /var/lib/clivpn/clivpn.db-shm
sudo cp -a /var/lib/clivpn/backups/<backup>.db   /var/lib/clivpn/clivpn.db
sudo cp -a /var/lib/clivpn/backups/<snapshot>.key /var/lib/clivpn/snapshot.key
sudo chown clivpn:clivpn /var/lib/clivpn/clivpn.db /var/lib/clivpn/snapshot.key
sudo chmod 600 /var/lib/clivpn/clivpn.db /var/lib/clivpn/snapshot.key
sudo systemctl start clivpn
clivpn doctor
```

Never delete the failed database copy: it is the only evidence for a post-mortem.

### 3.3 Rollback of a DNS change

```bash
clivpn automation rollback <OPERATION_ID>
```

Operator rollback stays available even while automation is paused or the emergency stop is engaged. It is verified against the encrypted before-snapshot and read back from the provider.

### 3.4 Rollback of a panel change

```bash
clivpn remediate rollback <REFERENCE>
```

The engine refuses if the remote state no longer matches what it wrote (conflict detection), so an unrelated administrator change is never overwritten.

---

## 4. Recovery Runbook

### 4.1 Suspected unsafe automation

1. Engage the emergency stop: `clivpn automation emergency-stop` (see `--help` for the release/ack form).
2. Confirm: `clivpn automation status`, `clivpn incidents list`.
3. Inspect the last operations: `clivpn remediate status`, `clivpn automation status --json`.
4. Roll back the affected operation(s) with the commands in §3.
5. Verify DNS (`clivpn dns verify`) and service health (`clivpn doctor`).
6. Release the emergency stop only after the operator explicitly acknowledges the reason.

### 4.2 Process crash during an operation

On restart the engine reconciles every unfinished operation:

- never applied → abort cleanly,
- applied → verify and commit,
- ambiguous → quarantine for the operator,
- partial multi-field mutation → compensate to the verified before-state,
- external conflicting change → do not overwrite; require manual intervention.

Operators should run `clivpn remediate reconcile` and inspect `clivpn remediate history` after a crash.

### 4.3 Corrupted SQLite / failed migration

1. Stop the service.
2. Preserve `clivpn.db`, `-wal`, `-shm` and any `*.bak-*` files.
3. Restore the latest verified backup + matching `snapshot.key`.
4. Start the service and run `clivpn doctor`.
5. Re-run discovery (`clivpn inventory sync`, `clivpn dns discover`) because inventory can be rebuilt from live sources.

### 4.4 n8n outage / outbox backlog

- `clivpn n8n status`, `clivpn n8n outbox`
- Fix the n8n instance or callback URL.
- Requeue/flush through the documented `n8n` subcommands.
- Dead-letter entries need explicit operator review; they are never auto-replayed blindly.

### 4.5 AI outage

No recovery is needed: `internal/ai` returns `deterministic_fallback` with a reason (`ai_disabled`, `provider_unavailable`, `budget_exhausted`, …). Discovery, telemetry, classification, and policy continue. Check `ai.enabled`, `api_base_url`, key resolution, and `max_requests_per_day`.

### 4.6 Emergency stop stuck

The release requires an explicit acknowledgment. If a component pause cannot be resumed, the stop record is kept intentionally so the operator can retry; check `clivpn automation status` for the failing component and `journalctl -u clivpn`.

---

## 5. Known Limits of This Rollback Documentation

- Tested on this host: database reopen/idempotent migration, decision-memory restart, operation crash reconciliation, and rollback unit suites (all green).
- Not tested here: a real Debian/Ubuntu systemd upgrade, real Cloudflare/MCP rollback, n8n container rollback. Those remain BLOCKED until field validation.
- No release was published or deployed as part of Phase 9.
