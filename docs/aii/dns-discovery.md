# CLIVPN AII Phase 1 — Read-Only DNS Auto-Discovery & Inventory

## 1. Purpose
Phase 1 eliminates misleading `Endpoints=0` / `Records=0` reporting by separating **read-only provider DNS discovery inventory** (`discovered_dns_records`, `dns_zone_discovery_status`) from **authorized managed records** (`managed_dns_records`, `service_endpoints`). Target zones in scope: `dgkkala.ir`, `dgkkala1.ir` (governed by `dns_manager.allowed_zones`).

## 2. Read-Only Enumeration & Safety Guarantees
- **Cloudflare (`CloudflareProvider.ListZoneRecords` / `ListRecords`)**:
  - Enumerates every page (`GET /zones/{zone_id}/dns_records?page=N&per_page=M`) inside configured `allowed_zones` only.
  - Rejects unauthorized zones and out-of-scope response records (`zone_name`, `zone_id`, or FQDN suffix mismatch) with `ErrZoneUnauthorized`.
  - Respects `HTTP 429` (`Retry-After` seconds or HTTP-date bounded by `MaxRetryAfter`), bounded timeouts, and exponential backoff on transient `5xx`/network errors while failing fast on `401`/`403` (`ErrProviderAuthFailed`) and partial/incomplete pagination (`ErrPartialDiscovery`).
  - Deduplicates records by stable `ProviderRecordID` without collapsing multiple records that share the same hostname/type.
  - Classifies `A`, `AAAA`, and `CNAME` (`ClassifyRecordType`) alongside `OTHER` while maintaining full visibility of all DNS record types.
  - Never calls `POST`, `PUT`, `PATCH`, or `DELETE`, and never mutates comments, TTLs, values, proxy posture, or ownership tags.

## 3. Inventory Reconciliation States
Each discovered record in `discovered_dns_records` is reconciled read-only against `service_endpoints`:
- `matched`: Exactly one upstream `(zone, fqdn, type)` record matches one registered `ServiceEndpointRecord`.
- `unmatched`: No matching `ServiceEndpointRecord` exists (never auto-authorized).
- `ambiguous`: Multiple upstream records share the same `(zone, fqdn, type)` OR multiple endpoints match the same tuple.
- `missing_upstream`: Previously synced record absent in a subsequent **complete** zone discovery pass.
- Orthogonal flags persisted explicitly:
  - `ownership_verified`: `true` ONLY when explicit `clivpn-owner=<managed_record_owner>` is present (`comment` without prefix or empty `OwnerTag` is never treated as verified).
  - `authorized`: `true` ONLY when matched to an already operator-authorized endpoint whose ownership is also verified (`discovery` never grants authorization).
  - `stale`: `true` when zone sync subsequently fails (`provider_unavailable` / `partial`) while preserving the prior snapshot.

## 4. Transactional Persistence & Rollback Strategy
- Implemented via additive `migrateDNSInventory(db)` in `internal/storage/dns_inventory.go` (creating `discovered_dns_records` and `dns_zone_discovery_status`).
- `SaveZoneDiscoverySnapshot` commits atomically in one SQLite transaction and refuses incomplete (`Complete == false`) snapshots.
- `RecordZoneDiscoveryFailure` preserves prior records, counts, and `last_success_at` while recording failure reason and marking rows stale.
- **Rollback**: Existing v1.10.0 tables (`service_endpoints`, `managed_dns_records`, `remediation_log`) remain untouched; downgrading to v1.10.0 ignores the two additive tables non-destructively.

## 5. CLI Usage
- `clivpn dns discover [--zone Z] [--timeout 60s] [--json]`
- `clivpn dns inventory [--zone Z] [--type T] [--class A|AAAA|CNAME|OTHER] [--state S] [--include-missing=true|false] [--json]`
- `clivpn dns status [--json]` — explicitly distinguishes:
  - `managed_records` vs `discovered_records`
  - `discovery_state`: `not_yet_executed`, `provider_unavailable`, `verified_zero`, or `synchronized`

## 6. Configuration Example (`config.yaml`)
```yaml
dns_manager:
  enabled: true
  provider: cloudflare
  api_token_env: CLIVPN_CF_API_TOKEN
  managed_record_owner: clivpn-managed
  verify_timeout_seconds: 15
  allow_wildcard_perms: false
  allowed_zones:
    - dgkkala.ir
    - dgkkala1.ir
```
