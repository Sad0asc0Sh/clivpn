# CLIVPN v1.11.1 — AII Structured Supervision, Decision Memory & Production Hardening

CLIVPN `v1.11.1` completes the AII program (Phases 7–9): a structured, strictly validated AI supervisor, persistent operational decision memory with a deterministic learning engine, and a full production-hardening/acceptance pass. AI remains strictly advisory; the deterministic policy engine remains the sole authorizer and executor of infrastructure changes.

## Summary of Changes

### 1. Structured AI Supervisor (`internal/ai`, `internal/automation`)
- Added the versioned `clivpn.diagnosis.v1` contract with diagnosis ID, canonical incident category, affected resource IDs, evidence references, missing evidence, alternative explanations, confidence, typed proposed action, expected benefit, potential impact, risk, required verification, and a Persian explanation.
- Added a 14-category root-cause taxonomy and a fixed action/verification vocabulary with no free-form or shell action field.
- Validation rejects unknown actions, fabricated resource/evidence IDs, expired evidence, malformed output, unsupported authorization/shell/self-modification claims, contradictions with observed facts, and any infrastructure mutation justified by performance regression alone.
- Added `Supervise`, which is budgeted, framed against prompt injection, and always degrades to a deterministic non-mutating diagnosis.
- Extended the AI input with sanitized twins, DNS inventory, dependency/mapping confidence, configuration revisions, provider sync, service health, per-ISP coverage, download/upload evidence, resource pressure, incident/change/rollback history, evidence freshness, operator policy, and protection status using stable opaque IDs.
- Added `EvaluateAIActionPolicy`: the AI DNS action must match an independently eligible deterministic plan; panel/subscription/rollback/capacity intents require operator approval; emergency stop, pauses, protections and freezes always block. `automation.ai_auto_recovery_opt_in` is forced off unless `controlled_auto` is validly authorized.

### 2. Decision Memory & Learning Engine (`internal/storage`, `internal/learning`)
- Added the additive `decision_memory` table covering resource identity, configuration revision, measurement scope, ISP cohort, objective, baseline observations, proposed change, validation, execution outcome, post-change observations, reliability impact, rollback outcome, evidence quality, operator decision, and timestamp. No secrets or operator identities are stored.
- Added an idempotent projection of the recovery/remediation ledgers that survives restarts without duplicating history.
- Added deterministic analysis: comparable-window comparison through the existing optimizer gates, noise-band separation, Theil–Sen deterioration trends, capacity forecasting with documented assumptions, recurring-vs-temporary fault separation, previous-recommendation effectiveness, repeated rejections, rollback frequency, infrastructure-shift detection, and explicit uncertainty. Correlation is never reported as causation.
- Added `ReviewOptimizationProposal`, which blocks reliability sacrifice, synthetic bandwidth limits, unbounded experiments, protected/policy changes, and missing evidence; deployment authorization is always false.
- Added `clivpn learning <summary|decisions|trends|forecast|sync>`.

### 3. Production Hardening & Acceptance (`docs/aii`, tests)
- Added cross-subsystem end-to-end acceptance, management-plane load benchmarks (discovery/reconciliation, inventory, AI input, incident classification, decision memory), and a security audit.
- Hardened SQLite database permissions to `0600`.
- Added release-gate results, a 20-scenario acceptance report, a requirements traceability matrix, a Persian operator guide, and upgrade/rollback documentation.

### 4. Independent Review Corrections
- Fixed a shared-configuration data race in incident supervision by copying configuration under the orchestrator lock.
- Removed operator identity-bearing rejection text from decision memory.
- Distinguished unreadable decision memory/measurement history from genuinely empty history in the AI input.
- Added discovery-completion benchmarking and strengthened the end-to-end port-separation assertion.
- Fixed n8n authorized-recovery redaction: the benign `authorized` boolean was masked because the redactor matched the substring `auth`. Sensitive-key matching is now segment-aware, so `authorized` survives while `auth`, `auth_token`, and `authorization_ref` are still redacted (`TestRedactionNeverMasksBenignAuthorizedFlag`, `TestAuthorizedRecoveryEventCarriesPlanMetadata`).

## Compatibility & Upgrade Notes
- All database migrations are additive; existing tables and legacy remediation rows are preserved. Rolling back the binary leaves new tables ignored by older code.
- Back up `clivpn.db`, `snapshot.key`, and `config.yaml` together before upgrading.
- `clivpn incidents supervise <ID>` and `clivpn learning ...` are new; existing commands keep their behavior.

## Known Limitations (Not Claimed as Production-Ready)
- No Iranian ISP field evidence is enrolled yet (`TCI`, `Irancell`, `MCI`, `Shatel`); no claim of maximum speed, zero downtime, or real DPI improvement is made.
- Live Cloudflare DNS, live 3x-ui/MCP, real n8n container integration, and the real Xray/sing-box lab runtime remain to be verified in staging/Linux CI.
- Race detection, the n8n Docker integration, the real Xray/sing-box lab runtime, and the Ubuntu installer acceptance test passed in the local Phase 9 verification environment (Linux containers / Ubuntu 24.04). They must stay green in CI.
- No Iranian ISP field evidence exists yet; real-world speed, DPI, and latency claims remain unsupported.
