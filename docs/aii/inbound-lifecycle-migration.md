# Inbound Lifecycle Migration & Rollback

## What changes

The migration is additive and idempotent:

- `inbounds`: `stale`, `stale_since`, `stale_reason`, `last_seen_at` (plus `idx_inbounds_current`).
- `inbound_digital_twins`: `exclude_from_sub`, `exclude_from_sub_known`, `sub_eligible`, `sub_exclusion_reason`.
- `infra_sync_status`: `current_records`, `stale_records`, `pruned_records`.

Existing rows are preserved in place. No row is hard-deleted: rows absent from an authoritative
snapshot become tombstones (`stale=1`) and stay queryable through
`InboundsIncludingStale()` / `ListInboundDigitalTwins(IncludeStale: true)`.

## Backup

On the first open of a pre-lifecycle database, `Open` creates one consistent snapshot:

```
<db-path>.pre-lifecycle.bak
```

It is created with `VACUUM INTO` before the additive migration and is never overwritten.
Fresh databases already contain the columns and get no backup file.

## Dry-run (no writes)

```
clivpn inventory sync --scope panel --dry-run
clivpn inventory sync --scope panel --dry-run --json
```

The dry-run executes the real reconciliation inside a transaction and rolls it back. It prints:

- current / stale / total identities,
- preserved current rows,
- tombstone reasons (`missing_upstream`, `superseded`, `orphaned_claim`, `legacy_unverified`),
- each row that would be tombstoned (bounded list),
- how many digital twins would become stale.

It never writes inventory, claims, twins, sync status, or the dependency graph.

## Apply

```
clivpn inventory sync --scope panel
clivpn inventory status
```

Repeated runs are idempotent: `stale_since` is preserved, no duplicate row is created, and a
restored inbound returns to current without losing its revision history or client aggregate.

## Rollback

Preferred (restores the exact pre-migration database):

```
systemctl stop clivpn
cp -p /var/lib/clivpn/clivpn.db.pre-lifecycle.bak /var/lib/clivpn/clivpn.db
rm -f /var/lib/clivpn/clivpn.db-wal /var/lib/clivpn/clivpn.db-shm
systemctl start clivpn
```

A downgraded binary ignores the additive columns, so restoring the backup is optional when only
the binary is rolled back. To remove the columns in place (SQLite 3.35+), after stopping the
service:

```sql
DROP INDEX IF EXISTS idx_inbounds_current;
ALTER TABLE inbounds DROP COLUMN stale;
ALTER TABLE inbounds DROP COLUMN stale_since;
ALTER TABLE inbounds DROP COLUMN stale_reason;
ALTER TABLE inbounds DROP COLUMN last_seen_at;
ALTER TABLE inbound_digital_twins DROP COLUMN exclude_from_sub;
ALTER TABLE inbound_digital_twins DROP COLUMN exclude_from_sub_known;
ALTER TABLE inbound_digital_twins DROP COLUMN sub_eligible;
ALTER TABLE inbound_digital_twins DROP COLUMN sub_exclusion_reason;
ALTER TABLE infra_sync_status DROP COLUMN current_records;
ALTER TABLE infra_sync_status DROP COLUMN stale_records;
ALTER TABLE infra_sync_status DROP COLUMN pruned_records;
```

## What the migration never touches

- x-ui `enable`, `exclude_from_sub`, port/protocol/transport/security/stream settings.
- x-ui client credentials or `client_inbounds` attachments.
- CliVPN traffic/metrics tables, inbound revision history, operator associations,
  protections, or service endpoints.
