# CLIVPN AII Phase 10 — Live Infrastructure Validation & Evidence Integrity

- **Baseline**: `v1.11.1`, commit `8af6284301f6a66714d78aae2ab4b345f88402d`
- **Date**: 2026-12-08
- **Mode during validation**: `shadow`; production `auto_apply` remains disabled.
- **Scope**: read-only discovery, inventory, classification, learning, diagnostics, and status reporting. No DNS record, inbound setting, firewall rule, subscription, or operator policy was modified.

## 1. Method

The operator-reported production observations below are treated as **claims supplied by the operator**, not as hardcoded expected values. The code was inspected at the stated baseline, the defects were reproduced with sanitized fixtures, corrections were implemented, and regression tests were added. No production IP address, token, client credential, subscription URL, or raw customer configuration is embedded in source or fixtures.

## 2. Operator-Provided Observations

| Area | Observation |
| :--- | :--- |
| Host | Linux production host |
| Doctor | 16 PASS, 5 WARN, 0 FAIL |
| Cloudflare discovery | Complete: `dgkkala.ir` = 14 records, `dgkkala1.ir` = 6 records, all 20 are `A` |
| Matching | 0 matched records, 0 managed endpoints, 20 ownership-unverified records |
| 3x-ui REST | 10 inbounds |
| MCP | 44 tools |
| Fleet | 2 registered and online nodes |
| Twins | Every twin assigned `node_id=master`; public hostnames and advertised ports absent; every inbound classified `speed` |
| n8n | 3.4.4 reachable, 4 canonical workflows, 7 recorded executions, outbox queued=0, dead_letter=0 |
| Telemetry | Passive data exists for Irancell and MCI |
| Field evidence | No verified field-agent evidence |
| Lab | Isolated lab disabled |
| Automation | Mode `shadow` |
| Learning | Decision memory empty; capacity history unavailable; repeated mixed-to-revision and revision-to-mixed shift reports |

## 3. Confirmed Defects and Resolutions

### Workstream 1 — Node identity

- **Confirmed defect**: `syncPanelDirect` assigned the configured default node (`master`) to every inbound.
- **Correction**:
  - `internal/xui` now reads authoritative panel node association when the API exposes it (`nodeId`, `node_id`, or `node.id`) into `Inbound.PanelNodeID`.
  - `resolveInboundNode` uses panel metadata first; with no metadata and no remote nodes it may use the single-node default; with any remote node it records the explicit sentinel `unresolved`.
  - Twins persist `node_attribution` (`resolved`/`unresolved`) and `node_attribution_source`.
  - A new node-independent `identity_key` (`panelID|inboundID`) preserves historical revisions when attribution changes. Reassignment updates the existing twin in place and records a `node_reassigned` revision instead of creating a new twin.
- **Tests**: `TestNodeAttributionMultiNodeUnresolvedReassignmentAndRestart` (multi-node, duplicate port on different nodes, missing metadata, reassignment, restart persistence), `TestPanelNodeAssociationMetadataParsed`.

### Workstream 2 — DNS and endpoint inventory accuracy

- **Confirmed defect**: the `/panel/api/inbounds/list/slim` response could omit stream/external-proxy metadata while being treated as complete, so public hostnames and advertised ports were silently absent.
- **Correction**:
  - When the slim response has incomplete metadata, the client performs one read-only full-list request and uses it if available.
  - If the full list is unavailable, the observation is kept but explicitly marked `metadata_incomplete` with a parse warning instead of pretending the fields are empty.
  - Inventory diagnostics now explain each unmatched, ambiguous, stale, metadata-incomplete, unresolved-node, or externally-unbound resource.
  - Operator-reviewed associations (`inventory_associations`) can explicitly map a discovered DNS record to a twin/service. They are graph evidence (`operator_attested`) only and never grant authorization.
- **Tests**: `TestSlimMetadataGapUpgradesToFullList`, `TestOperatorReviewedAssociationIsInventoryEvidenceOnly`, existing ambiguity/shared-IP tests.

### Workstream 3 — Objective classification

- **Confirmed defect**: `PurposeFromTitle` returned `Speed` for every unrecognized name.
- **Correction**:
  - `ClassifyPurpose` is the authoritative classifier: operator override (exact, then deterministic case-insensitive), then the `G`/`G<n>` marker, otherwise explicit `unknown`.
  - `optimizer.objective_overrides` is validated (max 100 entries, key 1–128 chars, value `speed|gaming`).
  - Digital twins, storage insert paths, performance intelligence, and AI inputs use the explicit classification; storage no longer substitutes `speed` for an empty objective.
  - The legacy optimizer preview retains `PurposeFromTitle` for backward compatibility only.
- **Tests**: `TestClassifyPurposeOverridesAmbiguityAndUnknown`, `TestObjectiveOverridesAreValidated`, existing marker tests.

### Workstream 4 — Historical evidence integrity

- **Confirmed defects and corrections**:
  1. **Multiple inbound identities combined** → resource-level windows are now one per `(window, ISP, node, inbound)`; explicit `AggregateWindows` produces the aggregate view separately.
  2. **Current revision applied retrospectively** → `NewRevisionResolver` resolves the revision from `inbound_revision_history` valid at measurement time; no current revision is ever back-applied.
  3. **Composition changes reported as revision changes** → `InboundCount` changes produce `sample_composition_changed`, never `config_revision_changed`; mixed/unknown revisions produce uncertainty, not drift.
  4. **Objective forced to speed** → measurement-time objective is left empty/unknown with `ObjectiveSource=unknown`.
  - Bounded selection is deterministic: windows are sorted, the newest 500 kept, then returned ascending.
- **Tests**: `TestPassiveWindowsKeepInboundIdentitiesSeparate`, `TestRevisionResolverUsesOnlyMeasurementTimeHistory`, `TestCompositionChangeIsNotConfigurationDrift`, existing trend tests.

### Workstream 5 — Decision memory and capacity reporting

- **Confirmed gaps**: decision-evidence freshness was conflated with telemetry freshness; capacity summaries depended on a manually supplied value.
- **Correction**:
  - Evidence sources are now distinct: decision evidence, passive telemetry, active benchmark, capacity availability, and database read errors are reported separately (`CapacityAvailable`, `CapacityLimitUnknown`, `CapacityHistoryMissing`, `CapacityUnreadable`).
  - Empty decision history no longer implies missing telemetry (regression-tested).
  - Added `node_capacity_samples`, populated from measured management-plane host capacity by the daemon and pruned to 30 days. Missing metrics stay `NULL`, never zero.
- **Tests**: `TestSummaryKeepsEvidenceSourcesDistinct`, `TestCapacityHistoryPreservesMissingVersusMeasuredZero`.

### Workstream 6 — Honest status reporting

- **Confirmed defect**: remaining ignored database errors in `internal/tgbot/milestone5View` (menu, DNS, n8n, audit) and several infrastructure views could render a successful zero after a failed query.
- **Correction**: those reads now return the error to the operator instead of rendering a zero; AI input distinguishes `decision_memory_unreadable`/`measurement_windows_unreadable` from empty history.

### Workstream 7 — Integration

- n8n execution views now report succeeded/failed/running counts rather than only a total, in both the AI workflow-health input and the Telegram n8n view.
- HMAC authentication, replay protection, event contracts, durable outbox behavior, protections, authorization, emergency stop, shadow mode, and `auto_apply=false` were not changed.
- The n8n authorized-recovery redaction defect found during the Phase 9 verification was already corrected in `v1.11.1`.

## 4. Unresolved Upstream API Limitations

1. **Node association may not be exposed by 3x-ui.** CLIVPN supports `nodeId`/`node_id`/`node.id` when present. If the panel does not expose it, attribution is explicitly `unresolved`; resolving it further needs per-node panel credentials or a new upstream API field.
2. **Slim inbound responses may omit stream metadata.** The full endpoint is used when available; otherwise completeness is reported as unknown, not as an empty public endpoint.
3. **Public endpoint metadata only exists if externalProxy is configured.** Listener address/port, certificate identity, transport metadata, DNS identity, ownership, and authorization remain separate fields.
4. **Certificate names and shared IPs are never used to infer a unique endpoint.** They remain ambiguity candidates.
5. **No measurement-time objective history exists.** Historical objectives are reported unknown rather than reconstructed from current titles.
6. **Capacity telemetry depends on host procfs availability.** Unsupported metrics are stored as missing.

## 5. Read-Only Production Validation Checklist

Run only read-only commands; do not approve or execute any plan while validating.

```bash
clivpn doctor
clivpn inventory status --json
clivpn inventory diagnose --json
clivpn inventory inbounds --json
clivpn inventory graph --json
clivpn dns status --json
clivpn dns inventory --json
clivpn incidents list --json
clivpn learning summary --json
clivpn n8n status --json
clivpn automation status --json
```

Then verify, against the operator's own expected inventory (not values baked into the code):

- [ ] `doctor` has zero FAIL and every WARN is understood.
- [ ] Each authorized zone reports its expected record count and a discovery status.
- [ ] Every inbound has either a resolved node attribution or an explicit `unresolved` marker.
- [ ] `metadata_incomplete` is true when public endpoint/stream metadata is genuinely unavailable.
- [ ] `inventory diagnose` reasons explain every unmatched/ambiguous record and inbound.
- [ ] No DNS record or inbound was modified by the validation.
- [ ] Objective classes are `speed`, `gaming`, or explicit `unknown`; none was silently assumed.
- [ ] `learning summary` reports decision-memory, telemetry, benchmark, and capacity evidence separately.
- [ ] Repeated `mixed`/revision shift reports are absent unless backed by a real composition or revision change.
- [ ] n8n execution counts show succeeded/failed/running separately.
- [ ] Emergency stop and inbound protections are still visible and effective.

## 6. Phase 10.2 Regression Corrections

| Area | Confirmed issue | Correction |
| :--- | :--- | :--- |
| Telemetry continuity | `metasFor` filtered by exact node ID, so unresolved attribution would silently drop collector metadata for previously monitored ports | Coverage is modeled as `measured_local`, `unresolved_attribution`, `unavailable_locally`, `stale_inventory`; unresolved ports stay monitored under the local collector identity and are labeled, measured metadata wins port collisions, and every coverage change is logged |
| Collector identity vs inventory | Collector observations and inventory ownership were conflated | `InboundMeta.NodeID` is the independently verified local collector node; inventory attribution is a separate labeled state |
| Node configuration delivery | Unresolved inbounds could be withheld from the local node, or sent to a remote node by fallback | Local node receives measured + unresolved assignments; remote nodes never receive unresolved rows; the legacy fallback is preserved for resolved rows |
| Legacy inbound reconciliation | Unscoped deletion could remove another source's valid rows when independent snapshots arrived separately | `inbounds.source_key` + `ReconcileInbounds(scope, snapshot)`; deletion only for the same source and only when the snapshot is complete; partial observations never delete; legacy adoption only while a single source exists |
| Node association semantics | Missing, explicit null, and explicit node values were indistinguishable | `xui.NodeAssociation` (`missing`/`null`/`value`); null resolves to local only when exactly one node identity can exist; otherwise it stays explicitly unresolved |
| Operator node attribution | No reviewed path to resolve an unresolved twin | `inventory associate --node NODE` stores an operator-reviewed node attribution applied before identity-preserving reconciliation |
| Objective summary | Unknown objectives were counted as Speed | Separate `unknown_objective_inbounds` in the inventory report, AI summary, CLI, and Telegram |
| DNS diagnostics | Unmatched records lacked a neutral classification | Diagnostics classify `vpn_unbound`, `non_inbound`, `ambiguous`, `stale`, `unresolved`; TXT/MX/NS/SRV are explicitly non-inbound rather than failed VPN mappings |

Upstream limitations: 3x-ui may not expose inbound-to-node association at all, and the semantics of an explicit `null` node association are not documented in this environment. Both cases remain explicitly unresolved instead of guessed.

Verification for this phase: Windows suite shows only the known POSIX-only failures; full `go test -race ./...` on Linux passed; the real n8n integration gate (`-race`) passed; the real Xray/sing-box lab runtime passed.

## 7. Safety Statement

- No deployment, live mutation, autonomous production change, or release publication was performed in this phase.
- Automation stays in `shadow`; production `auto_apply` stays disabled.
- AI and learning outputs remain advisory; the deterministic policy engine and the verified remediation engine remain the only authorization and execution paths.
