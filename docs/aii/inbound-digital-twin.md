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

## 3. Versioned SQLite Digital Twin & Rollback Strategy
Implemented via additive `migrateInfraInventory(db)` in `internal/storage/infra_inventory.go`:
- **`inbound_digital_twins`**: Stores normalized inbound twins keyed by `TwinKey` (`<panel_id>|<node_id>|<inbound_id>`, surviving remark and port changes). Live-enriched with operator `Protected` (`inbound_protections`) and `Frozen` (`service_endpoints`) states on read.
- **`inbound_revision_history`**: Appends immutable transition rows (`initial`, `config_changed`, `missing_upstream`, `restored`) whenever structural `ConfigRevision` changes (excluding volatile traffic counters), recording `ChangedFields`, `PreviousSummaryJSON`, and `CurrentSummaryJSON`.
- **Stale vs Deletion semantics**:
  - `ReconcileInboundTwinsSnapshot` marks missing inbounds `present_upstream = 0`, `stale = 1` ONLY on complete panel snapshots and preserves historical twin and revision rows.
  - `MarkPanelTwinsStale` preserves prior successful twins when panel sync fails or times out.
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
