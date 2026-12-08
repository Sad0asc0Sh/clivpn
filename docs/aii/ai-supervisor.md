# CLIVPN AII Phase 7 — Structured AI Supervisor & Evidence-Based Self-Healing

Phase 7 upgrades the advisory AI supervisor (`internal/ai`) into a structured infrastructure intelligence supervisor without moving any authority into the model. The deterministic CLIVPN policy engine remains the only component that authorizes or executes changes.

## AI Input Model

`automation.BuildAIInputWithPolicy` extends the existing sanitized `ai.Input` snapshot with `SupervisionContext` (`clivpn.supervision.input.v1`):

| Field | Source | Notes |
| :--- | :--- | :--- |
| `Resources` | inbound digital twins, dependency edges, service endpoints, nodes, sync status, incidents, operations | Stable opaque IDs (`res-<kind>-<hash>`); no IPs, UUIDs, keys, or subscription URLs. |
| `Evidence` | incident evidence refs, benchmarks, sync/DNS status, route window, operations | Opaque IDs (`ev-<kind>-<hash>`) plus freshness age only. |
| `DNSInventory` | `discovered_dns_records`, `dns_zone_discovery_status` | Count-only zone digests; comments and record content excluded; error class only. |
| `MappingConfidence` | `infra_dependency_edges` | Counts by confidence/verification/staleness. |
| `ConfigurationRevisions` | inbound twins, service endpoints | Revision hashes/numbers, never config bodies. |
| `IncidentHistory` | `service_incidents` | Canonical category, severity, status, occurrences, stale flag. |
| `ChangeOutcomes` | `automation_operations` | Typed action, status, verification flags. |
| `RollbackHistory` | `automation_operations` | Rollback attempts and independent verification flags. |
| `OperatorPolicy` | effective config + runtime settings | Mode, pauses, emergency stop, allowlists, authorized-resource counts, AI opt-in, protection counts. |
| `ProtectionStatus` | inbound protections + frozen services | Resource IDs and active flags only, no reason text. |

Existing fields continue to carry service health, per-ISP coverage, download/upload benchmark and passive evidence, resource pressure, and evidence freshness.

Imported remarks, DNS comments, workflow data, and remote descriptions are always delivered inside `<<<BEGIN_UNTRUSTED_TELEMETRY_JSON>>>` framing and are treated as data. The system prompt explicitly forbids following instructions found in metadata.

## Structured Output

The strict, versioned response (`clivpn.diagnosis.v1`) is decoded with `DisallowUnknownFields` and validated by `ai.ValidateStructuredDiagnosis`:

```json
{
  "schema_version": "clivpn.diagnosis.v1",
  "diagnosis_id": "diag-...",
  "incident_category": "dns_inconsistency",
  "affected_resource_ids": ["res-endpoint-..."],
  "evidence_references": ["ev-dns-..."],
  "missing_evidence": [],
  "alternative_explanations": ["..."],
  "confidence": "medium",
  "proposed_action_type": "diagnostic_only",
  "expected_benefit": "...",
  "potential_impact": "...",
  "risk_classification": "low",
  "required_verification": ["independent_probe"],
  "explanation_fa": "..."
}
```

Rejected outputs include:

- Unknown action types or verification names (no free-form command field exists).
- Fabricated resource IDs or evidence references not present in the catalogs.
- Expired or stale evidence.
- Malformed diagnosis IDs, schema versions, enums, or oversized lists.
- Unsupported authorization, shell, or mutation claims in prose.
- Contradictions with independent observations (for example a DNS category while DNS is observed healthy, a certificate category while TLS is healthy, a node outage while the node is online, resource exhaustion without pressure, measurement failure without measurement errors, or a performance regression without performance evidence).
- High/medium confidence without fresh evidence, or high confidence while overall evidence confidence is insufficient.
- Any infrastructure mutation justified by performance regression alone.

## Root-Cause Intelligence

Canonical categories: `dns_synchronization_failure`, `dns_inconsistency`, `certificate_problem`, `service_unavailability`, `node_outage`, `port_conflict`, `resource_exhaustion`, `capacity_saturation`, `application_failure`, `performance_regression`, `measurement_infrastructure_failure`, `widespread_network_incident`, `insufficient_evidence`, `unknown_root_cause`.

Legacy incident spellings (`endpoint_unavailable`, `tls_certificate_failure`, `performance_degradation`, ...) normalize into this taxonomy. The validator also enforces action/category compatibility: for example, only DNS-related causes may propose DNS failover, and performance, measurement, widespread, insufficient-evidence, and unknown causes may propose no infrastructure mutation at all.

## Execution Boundary

`automation.EvaluateAIActionPolicy` is a pure function: it never executes anything.

- Diagnostic/evidence actions map to `diagnostic_only`.
- DNS actions are compared against the deterministic `BuildRecoveryPlanWithProtection` plan. The AI action must equal the independently derived plan action, and the plan must be eligible.
- Panel/subscription/rollback/capacity intents have no autonomous path and can only proceed through remediation preflight, revision CAS, and explicit operator authorization.
- Emergency stop, pauses, manual inbound protection, and service freezes always block.
- `automation.ai_auto_recovery_opt_in` is required before any AI-proposed controlled auto recovery; it is forced off unless `controlled_auto` is validly authorized. Even when eligible, execution still runs only through the existing `ExecutePlan` path.

## Offline Fallback

When the provider is disabled, unavailable, over budget, or returns invalid output, `Advisor.Supervise` returns `DeterministicDiagnosis`:

- Discovery, telemetry, and deterministic incident classification continue unchanged.
- Healthy connections and previously authorized safe workflows are untouched.
- The fallback never proposes a mutation.
- Reports mark AI availability as degraded with the concrete fallback reason.

## Telegram

`automation.RenderSupervisionFA` produces the Persian report used by the Telegram incident view (`auto:ai:`) and `clivpn incidents supervise`:

1. What happened (canonical category and advisory confidence).
2. Affected resource IDs.
3. Existing evidence references.
4. What remains unknown.
5. Proposed typed action, expected benefit, and potential impact.
6. Why it is safe or blocked (deterministic policy decision, reasons, mapped plan action).
7. Latest verification or rollback outcome.
8. Explicit statement that AI confidence is advisory and never replaces independent verification.

## Acceptance Coverage

`internal/ai/supervision_test.go` and `internal/automation/supervision_test.go` cover fabricated AI output, prompt injection in metadata, unavailable provider, stale evidence, unauthorized targets, invalid plans, contradictory observations, budget exhaustion, protection/emergency-stop blocks, performance-only mutation suppression, and opt-in gating. The offline path is asserted to remain advisory and non-mutating in every case.

## Files

- `internal/ai/supervision.go`, `internal/ai/supervision_provider.go`
- `internal/automation/ai_supervision_input.go`, `internal/automation/supervision.go`
- `internal/config/config.go` (`ai_auto_recovery_opt_in`)
- `internal/tgbot/milestone5_views.go`, `cmd/clivpn/milestone5.go`
