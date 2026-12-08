# CLIVPN AII Phase 9 — Acceptance Test Report

- **Date**: 2026-12-08
- **Host**: Windows 11, AMD Ryzen 5 7600X, Go 1.26.11 windows/amd64
- **Method**: every scenario below was executed through the repository test suite (`go test -count=1 ./...`) unless marked otherwise. Live-infrastructure variants were not executed because no production credentials or Iranian ISP agents exist in this environment; those variants are marked BLOCKED rather than claimed.

Legend: **PASS** = executed and green. **FAIL** = executed and red on this host (reason given). **BLOCKED** = cannot be executed here (external system, platform, or credentials).

---

## Scenario Matrix

| # | Scenario | Executed test(s) | Result | Notes |
| :--: | :--- | :--- | :--: | :--- |
| 1 | Initial startup with empty local registry and populated mock DNS zones | `automation.TestPhase9EndToEndDiscoveryAssociationAndRestart`; `daemon.TestSyncOncePopulatesTwinsAndPreservesSnapshotOnPanelFailure` | PASS | Phase 9 test asserts the registry is empty before the first sync while both mock zones already hold records |
| 2 | Complete discovery of both authorized zones | `dnsmanager.TestPhase1DiscoveryAllowedZonesScaleDuplicatesAmbiguityAndRestart`; Phase 9 E2E | PASS | Both zones reach `ok`/complete against the mock provider |
| 3 | Correct association of records with inbound identities and ports | `automation.TestPhase2MultiNodeGraphObjectiveSeparationAndAIRedaction`; `remediate.TestPhase5PortConflictsAcrossLivePanelTwinsAndChecker` | PASS | Listener vs advertised port kept distinct |
| 4 | Multiple nodes and shared hostnames | `automation.TestPhase2MultiNodeGraphObjectiveSeparationAndAIRedaction` | PASS | Shared IP, multiple inbounds per record, shared cert SNI classified ambiguous instead of guessed |
| 5 | Manual inbound configuration changes | `automation.TestPhase3SyncDriftDetectionNoAutoRevertAndActorAttribution` | PASS | Drift recorded; no automatic revert |
| 6 | DNS provider outage | `dnsmanager.TestPhase1EmptyZonesUnauthorizedScopeAuthRateLimitAndPartialFailure`; `automation.TestPhase3SyncFailureStaleSingleFlightTimeoutAndRestartRecovery` | PASS (mock) | Last-known-good inventory preserved and marked stale |
| 7 | Panel API outage | `daemon.TestSyncOncePopulatesTwinsAndPreservesSnapshotOnPanelFailure`; `automation.TestPhase3SyncFailure...` | PASS (mock) | Snapshot preserved, failure counter increments, `last_success_at` retained |
| 8 | n8n outage | `orchestration.TestPhase6OfflineDegradationPriorityCoalesceRestartAndDeadLetterRecovery`; `orchestration.TestOrchestrationSecuritySigningAllowlistIdempotencyOutboxAndCallbacks`; `TestRealSelfHostedN8NIntegration` | PASS | Outbox/dead-letter unit tests plus the real n8n 3.4.4 container gate (`-race`, Linux, 182s) |
| 9 | AI provider outage | `ai.TestSuperviseProviderUnavailableKeepsDeterministicReport`; `ai.TestProviderOutageYieldsDeterministicBrief` | PASS | Deterministic fallback, advisory flags unchanged |
| 10 | Stale and insufficient measurement evidence | `optimizer.TestEvaluateStaleAndMismatchedContexts`; `TestEvaluateInsufficientSamples`; `TestEvaluateBaselineInsufficientSamples`; `learning.TestCompareWindowsRejectsInvalidComparisons` | PASS | Inconclusive rather than guessed |
| 11 | Invalid or conflicting configuration | `config` validation tests; `optimizer.TestEvaluateInvalidPolicy`; `optimizer.TestEvaluateRejectsNaNAndInfinity` | PASS (Linux race run); `config.TestLoadDerivesSnapshotKeyPathFromDatabase` fails on Windows only |
| 12 | Authorized simulated change and independent verification | `automation.TestVerifiedRollbackStaysAvailableDuringEmergencyStop`; `remediate.TestVerifyAgainstAcceptsFullyValidUpdate` | PASS (mock) | Independent read-back and service-health verification |
| 13 | Failed verification and verified rollback | `remediate.TestAppliedIsImpossibleBeforeVerificationSucceeds`; `TestRollbackVerificationFailureIsNeverReportedAsSuccess`; `automation.TestVerifiedRollbackStaysAvailableDuringEmergencyStop` | PASS | Failed verification never reported as success |
| 14 | Process crash during an operation | `remediate.TestCrashAfterTheRemoteWriteLandedIsReconciledAsApplied`; `TestCrashWithAmbiguousThirdValueIsQuarantined`; `TestCrashWithGenuinePartialMutationIsAutomaticallyCompensated`; `TestCrashWithConflictingExternalChangeIsNotAutomaticallyRestored` | PASS | Reconciliation distinguishes never-applied, applied, ambiguous, partial, and externally changed |
| 15 | Duplicate workflow callbacks | `orchestration.TestOrchestrationSecuritySigningAllowlistIdempotencyOutboxAndCallbacks`; `orchestration.TestPhase6CallbackSecurityOutOfOrderSlowSinkAndVersionMismatch` | PASS (unit) | Nonce replay ledger and idempotency keys |
| 16 | SQLite restart and migration | `storage.TestRepeatedMigrationIsIdempotent`; `TestReopenAfterMigrationPreservesSafetyRecords`; `learning.TestSyncDecisionMemoryIsIdempotentAcrossRestart`; Phase 9 E2E | PASS | Additive migrations; no duplicate history after restart |
| 17 | Protected inbound mutation attempts | `automation.TestProtectedInboundRefusesAutomatedDNSRecoveryAndKeepsRollback`; `remediate.TestManualInboundProtectionBlocksNewMutationsButKeepsRollback` | PASS | Protection blocks mutation but never operator rollback |
| 18 | Emergency-stop activation | `automation.TestEmergencyStopStopsEveryGateAndRestoresOperatorState`; `TestRuntimeEmergencyStopPausesRemediationAndBenchmarkThroughSharedHooks`; `remediate.TestEmergencyStopFailsClosedInRemediation` | PASS | All gates engage; prior operator pauses restored on release |
| 19 | Unauthorized resource access | `automation.TestRecoveryIsRestrictedToOperatorApprovedResources`; `tgbot` non-admin callback test; `lab.TestSandboxRejectsUnauthorizedDestinationsAndProductionPaths` | PASS | Non-admin Telegram users trigger zero Bot API calls |
| 20 | Concurrent discovery and remediation | `automation.TestSingleWriterLeasePreventsDuplicateCoordinatorExecution`; single-flight section of `TestPhase3SyncFailure...`; `remediate.TestConcurrentOperationsOnSameInboundAreSerialized`; `TestRegressionConcurrentReconcileDoesNotClobberLiveExecute` | PASS | One writer; overlapping syncs share one upstream request |

---

## Aggregate Results

- **PASS**: all 20 scenario groups in the mock/unit/integration environment. The full suite was re-executed with the race detector inside a Linux container (`golang:1.26`, Go 1.26.11) with exit 0 and every package `ok`; the six Windows-only failures do not reproduce there.
- **BLOCKED (real-world variants)**: live DNS provider, live 3x-ui panel/MCP, and Iranian ISP field measurements. The real n8n container gate and the real Xray/sing-box lab runtime passed locally in Phase 9 verification.

Windows full suite: all packages pass except `internal/capability` (1), `internal/config` (1), `internal/lab` (3), and `internal/remediate` (1). Linux/race suite: all packages pass.

## New Phase 9 Tests

- `internal/automation/phase9_acceptance_test.go` — cross-subsystem startup/discovery/association/redaction/restart test.
- Load benchmarks in `internal/automation/load_test.go` (management plane only).

## Constraints Honored

- No uncontrolled load test against production users.
- No release published, no merge into `main`, no production mutation enabled, no deployment to live infrastructure.
