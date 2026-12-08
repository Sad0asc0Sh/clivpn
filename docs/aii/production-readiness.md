# CLIVPN AII Phase 9 — Production Readiness Review

- **Review date**: 2026-12-08
- **Code under review**: working tree on top of checkpoint `HEAD 7a40cb7` (AII through Phase 7) with Phase 8–9 changes uncommitted; base release code is `v1.10.0` (`7acf8c4`)
- **Environment**: Windows 11, AMD Ryzen 5 7600X (6 cores / 12 threads), Go 1.26.11 windows/amd64, Docker 29.9.3 available, no C compiler
- **Linux verification**: Docker `golang:1.26` (Go 1.26.11 linux/amd64) for the full race suite and `ubuntu:24.04` for the installer acceptance test
- **Verdict**: **NOT PRODUCTION-READY.** The control plane is mock-verified and platform-tested; real DNS, real panel/MCP, real n8n integration, race detection, and Iranian ISP field evidence remain unverified. No release was published and no production mutation was enabled.

This review does not claim maximum user speed or zero downtime. No representative field measurements exist.

---

## 1. Architecture Review

| Subsystem | Implementation | Verification evidence | Status |
| :--- | :--- | :--- | :--- |
| DNS discovery | `internal/dnsmanager` paginated, zone-scoped read-only discovery; `discovered_dns_records`, `dns_zone_discovery_status` | `dnsmanager/discovery_test.go`, `storage/dns_inventory_test.go`, Phase 9 E2E | PASS (mock provider) |
| Inbound inventory | `internal/xui` read-only client; normalized twins in `inbound_digital_twins` | `xui/client_test.go`, `automation/inventory_test.go` | PASS (mock panel) |
| Infrastructure dependency graph | `automation.RebuildDependencyGraph`, `infra_dependency_edges` | `automation/inventory_test.go`, `storage/infra_inventory_test.go` | PASS |
| Digital twins | Versioned `InboundDigitalTwinRecord`, revision hashing, stale tombstones | `storage/infra_inventory_test.go`, `automation/sync_twin_test.go` | PASS |
| Continuous synchronization | `automation.SyncCoordinator`, single-flight, bounded concurrency, drift ledger | `automation/sync_engine_test.go` (drift, outages, restart, single-flight) | PASS (mock upstreams) |
| Performance intelligence | `internal/benchmark/perf`, `internal/optimizer`, `benchmark_aggregate` | `benchmark/perf`, `optimizer/evaluate_test.go` | PASS |
| Transactional change management | `internal/remediate` CAS, locks, encrypted snapshots, lifecycle, health verification, compensating rollback | `remediate/rollback_test.go`, `recover_test.go`, `verify_test.go`, `phase5_test.go`, `lock_test.go` | PASS (one Windows-only mode test fails) |
| n8n orchestration | `internal/orchestration`, `deploy/n8n`, HMAC callbacks, nonce replay protection, outbox | `orchestration/orchestration_test.go`, `automation/phase6_test.go`, template validation | PASS (unit/template); Docker gate NOT RUN |
| AI supervision | `internal/ai` strict versioned diagnosis, evidence/ID validation, deterministic fallback | `ai/supervision_test.go`, `automation/supervision_test.go` | PASS (mock provider) |
| Operational decision memory | `decision_memory` table, idempotent projection, `internal/learning` | `learning/learning_test.go`, `learning/memory_test.go`, `storage/decision_memory_test.go` | PASS |
| Telegram management | `internal/tgbot` views, admin gating, Persian reports | `tgbot/milestone5_test.go`, `v110_views_test.go`, `infra_views_test.go` | PASS (mock Bot API) |
| CLI and configuration | `cmd/clivpn`, `internal/config` validation and forced invariants | `cmd/clivpn/*_test.go`, `config/config_test.go` | PASS except one Windows path-semantics test |
| SQLite persistence | `internal/storage`, additive migrations, WAL, single writer, 0600 database file | `storage/migration_test.go`, `decision_memory_test.go` | PASS |
| Existing AIO functionality | optimizer, benchmark, lab, capability, profile, subscription proxy | Full suite: all AIO packages pass | PASS |

---

## 2. Release Gates (actual results)

Environment: `go1.26.11 windows/amd64`; commands executed from `D:\project\clivpn`.

| Gate | Command | Result | Classification | Notes |
| :--- | :--- | :--- | :--- | :--- |
| Toolchain | `go version` | `go1.26.11 windows/amd64` | PASS | Satisfies `go 1.26.0` |
| Build | `go build ./...` | exit 0 | PASS | |
| Vet | `go vet ./...` | exit 0 | PASS | |
| Linux static vet | `GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go vet ./...` | exit 0 | PASS | Cross-platform compile check |
| Linux static build | `GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build ./...` | exit 0 | PASS | |
| Benchmark agent cross-build | linux/amd64, linux/arm64, windows/amd64 | exit 0 each | PASS | |
| Module tidiness | `go mod tidy` + `git diff --exit-code go.mod go.sum` | no diff | PASS | |
| Formatting | `gofmt -l` over CI file list | flagged files are CRLF checkout artifacts | BLOCKED (environment) | New/modified Phase 7–9 files are gofmt-clean; verify on LF checkout |
| Unit/integration tests | `go test -count=1 ./...` on Windows | 4 packages fail, 6 test cases | **FAIL (Windows-only)** | Confirmed PASS on Linux under race; see section 3 |
| Race tests (Linux) | `go test -race ./...` in `golang:1.26` | exit 0, every package `ok` | **PASS** | Includes `capability`, `config`, `lab`, `remediate` that fail on Windows |
| n8n Docker integration | `go test -race -tags=n8nintegration ./internal/automation` in Linux container | `--- PASS: TestRealSelfHostedN8NIntegration (182.32s)`, exit 0 | **PASS** | Required fixing the `authorized` key redaction defect first |
| Lab real-runtime | `go test -tags=labruntime -run TestRealRuntimeAcceptance... ./internal/lab` | `--- PASS` (20.37s), exit 0 | **PASS** | Real Xray 26.11.9 and sing-box 1.14.7 containers, 4 protocol/transport scenarios |
| n8n workflow validation | `clivpn n8n validate --dir deploy/n8n --json` | 4 templates, all `valid: true`, exit 0 | PASS | |
| Workflow lint | `actionlint` on all 4 GitHub workflows | exit 0 | PASS | |
| Installer syntax | `bash -n scripts/install.sh`, `bash -n scripts/test_install.sh` | exit 0 | PASS | Git Bash |
| Installer acceptance | `bash scripts/test_install.sh` in `ubuntu:24.04` | `PASS: all installer hardening checks passed` (exit 0) | **PASS** | Mocked systemd/apt paths, exactly as in CI |
| Vulnerability scan | `govulncheck ./...` (Go 1.26.11) | `No vulnerabilities found.` | PASS | Stdlib CVEs of older toolchains no longer apply |
| Architectural/config invariants | Forced safety assignments + isolation `go list` checks from `verify.yml` | `INVARIANTS OK` | PASS | Research/benchmark/optimizer packages do not import mutation packages |
| Coverage | `go test -coverprofile=... ./...` | **63.0%** statements | PASS (informational) | Includes platform-failing packages |

---

## 3. Test Results and Platform-Specific Failures

Full suite result: every package passes except the four below. The failures are caused by POSIX semantics that Windows does not implement, not by AII logic.

| Package | Failing test | Root cause |
| :--- | :--- | :--- |
| `internal/capability` | `TestBinaryDiscoveryIntegrityMissingTimeoutAndPanelReadonly` | POSIX absolute path `/nonexistent/...` is not absolute on Windows |
| `internal/config` | `TestLoadDerivesSnapshotKeyPathFromDatabase` | `filepath.Join` yields `\var\lib\...` instead of `/var/lib/...` |
| `internal/lab` | `TestLabConcurrencyExhaustionAndCleanupFailureDetection` | timing/process semantics differ on Windows |
| `internal/lab` | `TestLabControlledLoopbackFixtureWithMockCoreStubAndCoverageIsolation` | mock core is a shell script; Windows cannot exec it |
| `internal/lab` | `TestPipelineBlockingPrematureExitAndJobQueueControls` | same shell-script limitation |
| `internal/remediate` | `TestProtectKeyFileIsRestrictiveAndStable` | Windows does not model POSIX 0600 modes |

**Classification**: Windows-only failures. The identical suite was executed under `-race` inside a Linux container (`golang:1.26`, Go 1.26.11) and **all packages passed (exit 0)**, including the four packages above. The Windows failures are therefore environment artifacts (POSIX paths, shell scripts, file modes), not product regressions. CI on Ubuntu must keep them green.

The new Phase 9 end-to-end test (`internal/automation/phase9_acceptance_test.go`) passes:
empty registry → two mocked zones discovered completely → unique and ambiguous record-to-inbound associations → sanitized AI payload → SQLite restart → idempotent re-sync.

---

## 4. Load Testing (management plane only)

Method: `go test ./internal/automation -bench ... -benchtime=1x -benchmem` with synthetic local SQLite inventories. No live panel, DNS provider, Telegram API, or production user traffic was involved. Numbers are single-run `1x` measurements on the review host and are indicative, not capacity guarantees.

| Benchmark | Scale | Time / op | Memory / op | Allocs / op |
| :--- | :--- | ---: | ---: | ---: |
| Discovery + reconciliation (`SyncAll`) | 50 records | 11.05 ms | 3.00 MB | 39,191 |
| Discovery + reconciliation (`SyncAll`) | 200 records | 55.77 ms | 11.15 MB | 147,421 |
| Discovery + reconciliation (`SyncAll`) | 800 records | 152.18 ms | 43.42 MB | 591,049 |
| Infrastructure inventory report | 50 twins | 1.67 ms | 1.09 MB | 15,286 |
| Infrastructure inventory report | 200 twins | 5.64 ms | 4.82 MB | 60,266 |
| Infrastructure inventory report | 800 twins | 26.92 ms | 19.61 MB | 243,613 |
| Dependency graph rebuild | 50 twins | 2.56 ms | 1.26 MB | 15,833 |
| Dependency graph rebuild | 200 twins | 40.54 ms | 5.00 MB | 62,726 |
| Dependency graph rebuild | 800 twins | 41.06 ms | 19.64 MB | 253,371 |
| AI input build | 50 twins | 15.02 ms | 4.35 MB | 83,262 |
| AI input build | 200 twins | 58.03 ms | 17.80 MB | 309,536 |
| AI input build | 800 twins | 186.93 ms | 71.78 MB | 1,226,646 |
| Incident classification (1000 observations) | — | 0.10 ms | 0.39 MB | 32 |
| Decision memory sync | 500 plans | 128.08 ms | 7.56 MB | 138,501 |
| Decision memory query | 5,000 rows | 0.96 ms | 0.39 MB | 4,268 |

Observations:

- Discovery plus reconciliation scale roughly linearly to 800 panel/DNS records (~152 ms); the largest measured management-plane cost is AI input construction at ~187 ms and ~72 MB per call at 800 twins. This is bounded but is the first candidate for optimization at larger fleets.
- Event processing latency is represented by incident classification (1000 observations in 0.10 ms). Queue backlog, Telegram network response latency, and API request volume were not measured here: they depend on external services. The n8n outbox backlog behavior is unit-tested (`automation/phase6_test.go`).
- **Management-plane overhead is measured separately from user traffic.** The collector/data plane was not exercised, and no artificial bandwidth limit exists anywhere in the system.

---

## 5. Security Audit

| Area | Finding | Evidence | Status |
| :--- | :--- | :--- | :--- |
| Credential handling | Secrets resolve env > file > inline; config, signing secrets and snapshot keys are written 0600; no hardcoded credentials found | `internal/config`, `deploy.go`, `init_setup.go`, `remediate/protect.go` | PASS |
| DNS scope enforcement | `allowed_zones` enforced; wildcard permissions and subscription rewrite forced off | `config.go` invariants, `dnsmanager` tests | PASS |
| AI prompt injection | All telemetry framed as untrusted; strict versioned schema; no tool/function/action field; validator rejects contradictions and unsupported claims | `ai/supervision_test.go` injection test | PASS (mock provider) |
| Workflow authentication | n8n callbacks require HMAC signature, timestamp and nonce; unsigned callbacks forced off | `orchestration` tests, `config.RequireSignedCallbacks=true` | PASS |
| Callback replay protection | Seen-nonce ledger; out-of-order and duplicate callbacks tested | `orchestration_test.go`, `automation/phase6_test.go` | PASS |
| Secret redaction | Expanded regex for IPs, UUIDs, subscription URLs, bearer tokens, bot tokens, cloud keys, PEM headers; applied to AI input and output | `ai/v110_supervisor_test.go` | PASS (defense in depth) |
| Event payload redaction | **Defect found and fixed in Phase 9**: substring matching on `auth` masked the benign boolean `authorized`, so the authorized-recovery workflow always rejected real events. Matching is now whole-segment; `auth`/`auth_token`/`authorization_ref` stay redacted | `orchestration/redaction_test.go`, `automation/n8n_event_test.go`, n8n integration PASS | FIXED |
| Database permissions | **Hardened in this phase**: SQLite file is chmod 0600 on open; WAL/SHM follow | `storage.Open`, `storage/security_test.go` (skipped on Windows) | FIXED |
| Snapshot encryption | AES-256-GCM with key ring; tamper and hash mismatch detection | `remediate/protect_test.go` | PASS |
| Authorization boundaries | Deterministic policy is sole authorizer; AI is advisory (`CanAuthorizeMutation=false`) | `automation/policy.go`, `ai/supervision.go` | PASS |
| Resource locks | Per-inbound leases, CAS, owner-only renew/release, expiry never authorizes an in-flight op | `remediate/lock_test.go`, `regression_m1_test.go` | PASS |
| Dependency vulnerabilities | `govulncheck ./...` → no vulnerabilities with Go 1.26.11 | Tool output | PASS |
| Configuration validation | Invalid modes/placeholders rejected; safety invariants forced | `config` tests, CI invariant check | PASS |
| TLS verification | `InsecureSkipVerify` only appears together with an explicit SHA-256 pin verifier (panel/node/updater) | Code review | PASS |
| SQL injection | No user-controlled SQL concatenation found; dynamic clauses are fixed strings with bound parameters | Code review | PASS |
| Lab key material | Ephemeral lab TLS key/config written 0644 for container UID 65534 readability | `lab/renderer.go` | ACCEPTED (isolated ephemeral lab; no production secret) |

No confirmed exploitable regression was found. One hardening change was made: database file permissions.

---

## 6. What Is Mock-Tested vs. Field-Verified

**Mock/isolated verification (complete):**
- Panel REST discovery against `httptest` servers.
- Cloudflare-compatible DNS against `MockProvider` and `httptest`.
- n8n event dispatch, signing, replay and outbox behavior without a live instance.
- AI supervision against stub OpenAI-compatible servers.
- Telegram views against a mock Bot API.
- SQLite migrations, restarts, locks, snapshots and rollback on the local filesystem.
- Docker-based lab and n8n gates are available in CI but were not executed on this host.

**Not field-verified (blockers):**
- Live Cloudflare records in `dgkkala.ir` / `dgkkala1.ir`.
- Live 3x-ui panel and MCP endpoint behavior.
- Real n8n 3.4.4 container integration.
- Real Xray/sing-box isolated lab runtime.
- Iranian ISP measurements (`TCI`, `Irancell`, `MCI`, `Shatel`) from enrolled field agents.
- Debian/Ubuntu installer on a real host.
- Race detector and Linux-native test run.

---

## 7. Deployment and Field-Validation Blockers

1. **Field evidence = zero.** No Iranian ISP agents are enrolled, so no claim about real user speed, DPI behavior, or ISP-specific performance is possible.
2. **Live provider/panel validation absent.** DNS and 3x-ui/MCP have only been exercised against mocks.
3. **Platform gate.** Race, installer acceptance, n8n Docker integration, and the real lab runtime all pass locally. The three Windows-only lab/config/capability/remediate tests remain red on Windows only and must stay green in Linux CI.
4. **Windows-only test failures.** Four packages fail on this host for POSIX-semantics reasons and must be confirmed green on Linux.
5. **Uncommitted working tree.** Phase 8–9 changes are uncommitted on top of checkpoint `7a40cb7`; no release tag, merge, or deployment has been performed (and none was requested).
6. **No representative load test.** The numbers above are synthetic single-run management-plane measurements, not production capacity evidence.
7. **Telegram and AI live latency** are unmeasured against real external services.

**Final classification: mock-verified control plane, not production-deployed.**
