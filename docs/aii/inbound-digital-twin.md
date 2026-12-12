# CLIVPN AII Phase 2 — Inbound Digital Twin & Infrastructure Dependency Graph

## 1. Purpose
Phase 2 unifies read-only **3x-ui inbound & multi-node normalization** with Phase 1 **read-only DNS discovery** through a versioned SQLite **Inbound Digital Twin** and an explicit, evidence-backed **Infrastructure Dependency Graph** (`Zone -> DNS Record -> Public Endpoint -> Inbound -> Listener -> Node`).

## 2. Read-Only 3x-ui Normalization & Field Separation
Implemented in `internal/xui/client.go` (`Inbound`, `PanelIdentity`, `parseStreamMetadata`, `parseSettingsMetadata`):
- **Backward-compatible JSON decoding**: Handles both nested JSON objects and stringified JSON blobs for `settings`, `streamSettings`, `sniffing`, and top-level/nested array-form `externalProxy` entries without failing healthy sibling inbounds if one inbound has malformed JSON (`MetadataIncomplete` + `ParseWarnings`).
- **Distinguished non-interchangeable metadata**:
  - `PublicHostnames` & `ExternalEndpoints`: Extracted strictly from explicit `externalProxy` declarations (`dest` + optional advertised `port`), separate from `ListenerPort` (`port`).
  - `CertSNI`, `CertNames`, `CertALPN`, `HasCertFile`: Certificate / TLS handshake metadata (`tlsSettings.serverName`, `tlsSettings.settings.serverName`, `tlsSettings.certificates[].serverName`, `tlsSettings.alpn`, and `certificateFile`/`certificate` presence—never storing private key bytes).
  - `RealityTarget`, `RealityServerNames`: Reality decoy destination (`target`/`dest`) and `serverNames`—kept strictly separate from `PublicHostnames` and never storing private/shortId secrets.
  - `TransportHost`, `TransportPath`, `TransportMode`, `ServiceName`: Transport-level headers/paths (`wsSettings`, `httpupgradeSettings`, `xhttpSettings`/`splithttpSettings`, `grpcSettings`).
- **Aggregate-only counters & credential redaction**: Extracts only `ClientCount`, `ActiveClientCount`, `ClientCountKnown`, `UpBytes`, `DownBytes`, `TotalBytesLimit`, `ExpiryTimeUnix`, and `TrafficCountersKnown`. Client UUIDs, passwords, Reality private keys, subscription tokens, and raw `settings`/`streamSettings` blobs are never persisted in `inbound_digital_twins`.
- **Subscription eligibility is evidence, not a guess**: `exclude_from_sub`/`excludeFromSub` is read only when the panel actually sends it (top-level or inside `settings`). A twin is `SubEligible` only when `enable=true` and the flag is known false; otherwise `SubExclusionReason` is `disabled`, `excluded`, or `eligibility_unknown`. `ClientCount` is a per-inbound attachment aggregate, never a unique-client claim.

## 3. Versioned SQLite Digital Twin & Rollback Strategy
Implemented via additive `migrateInfraInventory(db)` in `internal/storage/infra_inventory.go`:
- **`inbound_digital_twins`**: Stores normalized inbound twins keyed by `TwinKey` (`<panel_id>|<node_id>|<inbound_id>`, surviving remark and port changes). Live-enriched with operator `Protected` (`inbound_protections`) and `Frozen` (`service_endpoints`) states on read.
- **`inbound_revision_history`**: Appends immutable transition rows (`initial`, `config_changed`, `missing_upstream`, `restored`) whenever structural `ConfigRevision` changes (excluding volatile traffic counters), recording `ChangedFields`, `PreviousSummaryJSON`, and `CurrentSummaryJSON`.
- **Stale vs Deletion semantics**:
  - `ReconcileInboundTwinsSnapshot` marks missing inbounds `present_upstream = 0`, `stale = 1` ONLY on complete panel snapshots and preserves historical twin and revision rows.
  - A failed panel fetch/login does not mark twins stale: the last-known-good snapshot stays current and the failure is recorded in `infra_sync_status` (`unavailable`, preserved `last_success_at`/cursor/summary). `MarkPanelTwinsStale` remains available for explicit operator/diagnostic use. Current queries filter both `present_upstream = 1` and `stale = 0`.
  - Legacy `inbounds` rows are source-scoped and tombstoned (`stale = 1`, `stale_since`, `stale_reason`) instead of hard-deleted. `Inbounds()` returns only current rows; `InboundsIncludingStale()` is diagnostic-only. A complete snapshot retires this source's claims and adopted legacy rows, and claims older than the 7-day retention window are retired too (`InboundReconcileScope.StaleAfter` overrides it).
  - `stale_reason` separates `missing_upstream`, `superseded` (the inbound ID is still current under another node attribution), `orphaned_claim`, and `legacy_unverified`. Counts report current identities, tombstones, total records, and distinct display names separately: a display name is never an inbound identity.
- **Objective classification**: Assigns `ObjectiveClass` (`speed` vs `gaming`) via `optimizer.PurposeFromTitle`.
- **Rollback**: Existing `inbounds`, `nodes`, `service_endpoints`, and `inbound_protections` tables remain untouched and continue synchronizing normally; downgrading safely ignores the three additive inventory tables (`inbound_digital_twins`, `inbound_revision_history`, `infra_dependency_edges`).

## 4. Infrastructure Dependency Graph & Ambiguity Rules
Implemented in `internal/automation/inventory.go` (`SyncXUIInventory`, `SyncMultiNodeXUIInventory`, `RebuildDependencyGraph`):
- Graph chain: `Zone -> DNS Record -> Public Endpoint -> Inbound -> Listener -> Node`.
- Supports multiple domains/endpoints per inbound, multiple inbounds per domain, multiple DNS records sharing a hostname, separate IPv4 (`A`) and IPv6 (`AAAA`) edges, `CNAME` chains (`dns_to_cname_target`), shared-server hosts (`shared_server_host`), and distinct `AdvertisedPort` vs `ListenerPort`.
- **No heuristic guessing**: Never binds a unique inbound solely from a shared server IP, similar remark, or TLS certificate SNI alone; unresolved shared-IP or multi-candidate bindings are emitted explicitly as `unmatched_dns`, `unmatched_inbound`, or `ambiguous_association`.
- Every `InfraDependencyEdgeRecord` persists `EvidenceSource`, `MatchReason`, `Confidence`, `VerificationStatus`, `LastObservedRevision`, and `LastVerifiedAt`.

## 5. Sanitized AI & Telegram Visibility
- `internal/automation/ai_input.go` (`enrichAIWithInfraInventory`) + `internal/ai/advisor.go` (`InfrastructureInventorySummary`, `SanitizedInboundSummary`, `SanitizedDependencyEdgeSummary`, `Sanitize`): exposes aggregate inventory counts, objective splits, protected/frozen flags, public hostnames, and redacted graph edges while scrubbing credentials, UUIDs, keys, IPs, and subscription URLs.
- `internal/tgbot/milestone5_views.go` (`autoInventoryView` via `auto:inventory`): renders read-only sanitized inventory summaries with `sanitizeTGText` + HTML escaping.

## 6. CLI Usage
- `clivpn inventory status [--config PATH] [--json]`
- `clivpn inventory inbounds [--node NODE] [--panel PANEL] [--objective speed|gaming] [--include-stale=true|false] [--config PATH] [--json]`
- `clivpn inventory inbound --node NODE --id ID [--panel PANEL] [--history 10] [--config PATH] [--json]`
- `clivpn inventory graph [--zone ZONE] [--node NODE] [--inbound ID] [--state STATUS] [--ambiguous] [--config PATH] [--json]`
- `clivpn inventory unmatched [--zone ZONE] [--node NODE] [--config PATH] [--json]`
