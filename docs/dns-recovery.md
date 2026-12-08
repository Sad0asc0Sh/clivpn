# Transactional DNS Recovery (`internal/dnsmanager`)

`internal/dnsmanager` isolates all DNS mutations behind strict zone allowlisting, ownership verification, AES-256-GCM snapshot encryption, durable lease locks, conflict detection, and two-stage post-write verification.

## Provider Architecture

- **Provider-independent interface (`Provider`)**: `Name()`, `ValidateZoneAuthorization()`, `GetRecord()`, `ListRecords()`, `CreateRecord()`, `UpdateRecord()`, `RestoreRecord()` (plus optional `InventoryProvider.ListZoneRecords()` returning completeness and page metadata).
- **Mock Provider (`MockProvider`)**: Deterministic in-memory provider supporting multi-record zones, simulated timeouts, read-back mismatch, list/partial list failures, and restore failures for testing without touching live zones.
- **Optional Cloudflare Provider (`CloudflareProvider`)**: Scoped Cloudflare API v4 client (no assumptions that Cloudflare is active unless explicitly configured with `dns_manager.provider: cloudflare`). Uses comment metadata (`clivpn-owner=<ownerTag>`) to verify record ownership, rejects wildcard or out-of-scope zones/records, omits `DELETE` endpoints entirely, enumerates complete zone pages with bounded retries and `Retry-After` handling, deduplicates by stable record ID, and honors configurable loopback mock URLs only when `allow_insecure_loopback: true`.
- **Read-Only Discovery vs Managed Registry**: `clivpn dns discover` and `clivpn dns inventory` persist upstream records in `discovered_dns_records` (`dns_zone_discovery_status` per zone), strictly separated from `managed_dns_records` and `service_endpoints` so discovery never auto-authorizes endpoints or mutates upstream DNS comments, values, TTLs, proxy settings, or ownership metadata. `clivpn dns status` distinguishes managed records, discovered records, unexecuted discovery, provider unavailability, and genuine verified zero zones.

## Transactional Recovery State Machine

```
detected ──▶ diagnosed ──▶ planned ──▶ validated ──▶ authorized ──▶ executing ──▶ verifying ──▶ recovered
                                                                         │             │
                                                                         ▼             ▼
                                                                  outcome_unknown  rollback_required
                                                                         │             │
                                                   ┌─────────────────────┴─┐           ▼
                                                   ▼                       ▼      rolled_back
                                                aborted             conflict_detected ───▶ (quarantined)
                                                                                           manual_intervention_required
```

## Mandatory Verification Before Declaring Recovery

1. **Pre-write Ownership & Drift Check**: Live record revision hash and ownership tag must match the managed registry. Unrecognized external modifications trigger `conflict_detected` and freeze/quarantine the service immediately.
2. **Encrypted Before-State Snapshot**: Before modifying any record, the exact live record is canonicalized, hashed (`sha256`), and encrypted with `remediate.KeyRing` (`AES-256-GCM`) into SQLite (`dns_snapshots`).
3. **Per-Record Lease Lock**: Acquired atomically in `dns_record_locks`; unexpired locks held by another active operation cannot be stolen.
4. **Independent Read-Back + Separate Service Health Verification**: A 200 OK from the DNS provider API never proves recovery. `dnsmanager` independently queries provider read-back, checks authoritative DNS resolution (`NetAuthoritativeVerifier`), and runs a separate SNI-matched TLS/HTTP probe (`HTTPServiceHealthChecker`) against the destination.
5. **Compensating Rollback**: If read-back or service health fails, the engine restores the decrypted `before` snapshot and verifies restoration via read-back. Manual rollback (`RollbackOperation`) remains available even while global or DNS automation is paused.
6. **Crash Reconciliation**: On startup, `Reconcile()` aborts interrupted pre-write operations and safely resolves `executing` / `verifying` / `outcome_unknown` / `rollback_required` operations against live remote DNS state without blindly replaying writes.
