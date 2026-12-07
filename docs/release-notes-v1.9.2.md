# Release Notes — CLIVPN v1.9.2

**Baseline:** `v1.9.1` (`11bd5ed73acb2b80fe904f0a6283d8b2c6ac87c2`)
**Milestone Theme:** Product Reset, Unified Smart Autopilot & Operational Usability

## Highlights

### 1. Unified Resumable Onboarding (`clivpn init`)
- Replaced the fragmented 3-field initializer with a coherent 13-step resumable setup workflow persisted via SQLite (`init_last_state`).
- Detects fresh installations vs `v1.9.1` upgrades while preserving existing credentials and custom node labels.
- Safely reconciles YAML vs SQLite automation mode conflicts (never auto-authorizing `controlled_auto`), validates 3x-ui REST API & MCP tools, guides Cloudflare/AI `0600` secret configuration, detects/deploys pinned `n8n:3.4.4`, discovers local core inventory read-only, explicitly lists unprovisionable external Iranian ISP field agent prerequisites (`TCI`, `Irancell`, `MCI`, `Shatel`), and never claims full readiness when warnings or missing prerequisites remain.

### 2. True Passive Retransmission Tracking & Contextual Diagnosis
- Filtered duplicate virtual-bridge (`docker*`, `veth*`, `br-*`, `cni*`, `flannel*`, `virbr*`, `podman*`, `kube-*`, `cali*`), `PACKET_OTHERHOST`, and outgoing `lo` frames on unbound `AF_PACKET` sockets, with optional `collector.interface` binding.
- Added TCP/UDP `flowKey` separation, immediate flow eviction on `SYN` after `FIN` or idle reuse, and a 64-span TCP sequence tracker ignoring out-of-order fills, 1-byte keepalives, and CGNAT >4 MiB collisions.
- Added minimum sample-size guards in `analyzer.ClassifyRoute` and `tgbot.executiveVerdict`, plus contextual `analyzer.DiagnoseRetransmission` explanations so isolated low-sample artifacts (`35.8%`) or virtual-bridge duplication are diagnosed accurately instead of mislabeled as throttling.

### 3. Consolidated Operational Lifecycle, AI Supervisor & Truthful Dashboard
- Synchronized YAML and SQLite automation modes transactionally (`SetAutomationModeTx`, `SyncModeToConfig`) with safe rollback on persistence failures.
- Updated `EvaluateObservations` to populate `service_endpoints.health_status`, supply richer incident history/capabilities/limitations to the AI supervisor, enforce strict JSON validation (`invalid_ai_output` fallback), strip unsupported authorization claims, and map storage ledger failures to `ErrBudgetUnreadable`.
- Exposed separate `TruthFlags` (`MonitoringEnabled`, `MonitoringOperational`, `ServiceHealthKnown`, `EvidenceAvailable`, `AutopilotAuthorized`, `AutopilotActive`) across CLI dashboard, `doctor` (`RunWithStore`), and Telegram.
- Added daemon startup `RecoverStuckOutbox`, `PruneMilestone6`, logged `ProcessOutboxOnce` errors, 24h `RunAIDigest` fallback, startup automation cycle, and read-only capability discovery.

### 4. Simplified 4-Section Persian Telegram UX
- Consolidated main navigation into 4 sections (**اتوپایلت هوشمند**, **کیفیت و سلامت**, **اینباندها و سرورها**, **تنظیمات**) + persistent **توقف اضطراری**, keeping Speed vs Gaming separate, paginating inbound controls, translating internal jargon (`INSUFFICIENT_EVIDENCE`, `RuntimeUnavailable`, `ValidationRejected`, `CapabilityRegistry`) into clear Persian, and warning operators who paste tokens into chat.

### 5. Security & Safety Boundaries Unchanged
- Preserved all v1.9.1 guardrails: `optimizer.mode="shadow"`, `optimizer.auto_apply=false`, `remediation.auto_apply=false`, `capability.discovery_mode="read_only"`, `lab.mode="isolated"`, `lab.allow_production_access=false`, `automation.allow_subscription_rewrite=false`, `dns_manager.allow_wildcard_perms=false`, `n8n.require_signed_callbacks=true`.
- Live `clivpn` traffic tests never simulate or fabricate Iranian ISP field measurements without active enrolled external agents.
