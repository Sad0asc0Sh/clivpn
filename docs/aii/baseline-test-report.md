# CLIVPN AII — Phase 0 Baseline Build & Test Report

- **Repository**: `Sad0asc0Sh/clivpn` (`HEAD 7acf8c4`, tag `v1.10.0`)
- **Module Go Requirement (`go.mod`)**: `go 1.26.0`
- **Local Verification Environment**:
  - **Host OS**: Windows (`d:\project\clivpn`)
  - **Go Execution Environment**: WSL2 `clivpn-linux` (`Alpine Linux v3.23`, `ID=alpine`, `VERSION_ID=3.23.2`)
  - **Compiler & Toolchain**: `/opt/go/bin/go` (`go version go1.26.0 linux/amd64`), `/usr/bin/gcc` (CGO available for `-race`), `/root/go/bin/govulncheck`
  - **Unavailable Local Services**: `docker` (`not found`), live Cloudflare API / zones (`dgkkala.ir`, `dgkkala1.ir`), live `3x-ui` panel/MCP, live Iranian residential benchmark agents (`TCI`, `Irancell`, `MCI`, `Shatel`), Debian/Ubuntu host for `scripts/test_install.sh`.

---

## 1. Executed Baseline Commands & Exact Outcomes

| Check | Exact Command (WSL `clivpn-linux` at `/mnt/d/project/clivpn`) | Result | Exit Code | Notes |
| :--- | :--- | :--- | :--- | :--- |
| Go version | `go version` | `go version go1.26.0 linux/amd64` | `0` | Matches `go.mod` (`1.26.0`). |
| Formatting (raw on Windows checkout) | `gofmt -l .` | Flags `192` files | `0` | Caused by Windows CRLF checkout (`.gitattributes` specifies `eol=lf` only for `*.sh` and `*.service`). |
| Formatting (normalized LF diff) | `diff -u <(tr -d '\r' < "$f") <(tr -d '\r' < "$f" \| gofmt)` | `non_crlf_gofmt_diffs=0` | `0` | Zero non-CRLF formatting issues across all Go sources. |
| Static vet | `go vet ./...` | All `39` packages clean | `0` | No warnings or errors. |
| Unit & integration suite (no cache) | `go test -count=1 ./...` | `37` packages `ok`, `2` `[no test files]` | `0` | Packages without tests: `clivpn/deploy/n8n`, `clivpn/internal/stats`. |
| Race detector suite (CGO) | `CGO_ENABLED=1 go test -race -count=1 ./...` | `37` packages `ok`, `2` `[no test files]` | `0` | Clean under `-race` with `/usr/bin/gcc`; longest package: `internal/remediate` (`106.756s`), `internal/storage` (`47.580s`), `internal/orchestration` (`46.981s`), `cmd/clivpn` (`56.638s`). |
| Coverage profile | `go test -coverprofile=/tmp/clivpn-coverage.out ./...` + `go tool cover -func` | `total: (statements) 62.7%` | `0` | Measured across all packages cleanly to `/tmp` without mutating repo. |
| Binary build (`clivpn` amd64/arm64) | `GOOS=linux GOARCH={amd64,arm64} CGO_ENABLED=0 go build ./cmd/clivpn` | Built both targets | `0` | Static Linux builds succeed cleanly. |
| Binary build (`clivpn-bench-agent` x3) | `GOOS={linux/amd64,linux/arm64,windows/amd64} CGO_ENABLED=0 go build ./cmd/clivpn-bench-agent` | Built all 3 targets | `0` | Static cross-builds match `release.yml` targets. |
| `n8n` template validator | `go run ./cmd/clivpn n8n validate --dir deploy/n8n --json` | `valid: true` (`4/4` templates valid, `active: false`, `5` nodes each) | `0` | Verified: `incident-notification.json`, `authorized-dns-recovery.json`, `recovery-verification.json`, `recovery-failure-report.json`. |
| Architecture isolation graph | `go list -deps ./internal/ai` + `go list -f` across core packages | `ai`: **CLEAN**; `orchestration`: transitive `subproxy` via `config` | `0` | Confirmed `internal/ai` does not depend on `remediate`, `mcp`, `dnsmanager`, `orchestration`, `xui`, `subproxy`, `sync`, or `tuner`. Confirmed `internal/config` imports `subproxy`, pulling it transitively into `orchestration`. |
| Vulnerability scan | `govulncheck ./...` | **FAIL (CVEs found)**: `32` reachable stdlib vulns (`go1.26` -> fixed in `1.26.1`–`1.26.11`), plus `7` imported / `9` required uncalled | `3` | All reachable findings are stdlib vulnerabilities in `go1.26.0` (`GO-2026-4599` through `GO-2026-6859` across `net/http`, `crypto/x509`, `crypto/tls`, `net/url`, `archive/tar`). |
| Installer test script | `bash scripts/test_install.sh` | Passed steps 1–2; failed step 3 | `1` | Exited on Alpine WSL: `[clivpn-install] ERROR: Unsupported Linux distribution (alpine); supported: Debian and Ubuntu.` |

---

## 2. Package-by-Package `go test` Baseline Timing Summary (`-count=1` and `-race`)

| Package | `go test -count=1` | `go test -race -count=1` | Status |
| :--- | :--- | :--- | :--- |
| `clivpn/cmd/clivpn` | `10.443s` | `56.638s` | PASS |
| `clivpn/cmd/clivpn-bench-agent` | `0.029s` | `1.055s` | PASS |
| `clivpn/deploy/n8n` | `[no test files]` | `[no test files]` | SKIPPED (no tests) |
| `clivpn/internal/ai` | `0.174s` | `2.918s` | PASS |
| `clivpn/internal/analyzer` | `0.013s` | `1.022s` | PASS |
| `clivpn/internal/automation` | `5.409s` | `31.903s` | PASS |
| `clivpn/internal/benchmark` | `0.008s` | `1.037s` | PASS |
| `clivpn/internal/benchmark/agent` | `0.027s` | `1.095s` | PASS |
| `clivpn/internal/benchmark/aggregate` | `0.007s` | `1.054s` | PASS |
| `clivpn/internal/benchmark/endpoint` | `0.048s` | `1.089s` | PASS |
| `clivpn/internal/benchmark/evidence` | `2.789s` | `11.378s` | PASS |
| `clivpn/internal/benchmark/scheduler` | `1.450s` | `9.850s` | PASS |
| `clivpn/internal/capability` | `0.372s` | `1.436s` | PASS |
| `clivpn/internal/collector` | `0.015s` | `1.085s` | PASS |
| `clivpn/internal/config` | `0.083s` | `1.379s` | PASS |
| `clivpn/internal/daemon` | `1.042s` | `5.710s` | PASS |
| `clivpn/internal/dashboard` | `1.353s` | `7.297s` | PASS |
| `clivpn/internal/dnsmanager` | `3.050s` | `16.384s` | PASS |
| `clivpn/internal/doctor` | `0.685s` | `3.774s` | PASS |
| `clivpn/internal/experiment` | `0.005s` | `1.021s` | PASS |
| `clivpn/internal/geoip` | `0.003s` | `1.013s` | PASS |
| `clivpn/internal/lab` | `6.590s` | `7.728s` | PASS |
| `clivpn/internal/lifecycle` | `0.606s` | `4.304s` | PASS |
| `clivpn/internal/mcp` | `0.011s` | `1.028s` | PASS |
| `clivpn/internal/notify` | `0.597s` | `5.210s` | PASS |
| `clivpn/internal/optimizer` | `0.027s` | `1.061s` | PASS |
| `clivpn/internal/orchestration` | `25.539s` | `46.981s` | PASS |
| `clivpn/internal/profile` | `0.008s` | `1.023s` | PASS |
| `clivpn/internal/remediate` | `22.582s` | `106.756s` | PASS |
| `clivpn/internal/stats` | `[no test files]` | `[no test files]` | SKIPPED (no tests) |
| `clivpn/internal/storage` | `9.486s` | `47.580s` | PASS |
| `clivpn/internal/subproxy` | `1.541s` | `7.796s` | PASS |
| `clivpn/internal/sync` | `1.192s` | `6.304s` | PASS |
| `clivpn/internal/tgbot` | `4.302s` | `27.512s` | PASS |
| `clivpn/internal/tui` | `0.004s` | `1.060s` | PASS |
| `clivpn/internal/tuner` | `0.003s` | `1.021s` | PASS |
| `clivpn/internal/uninstall` | `0.019s` | `1.038s` | PASS |
| `clivpn/internal/updater` | `0.345s` | `1.138s` | PASS |
| `clivpn/internal/xui` | `0.024s` | `1.044s` | PASS |

---

## 3. Unverified / Blocked Checks & Required Actions

| Target / Suite | Blocker | Impact on Phase 0 | Required Remediation Before Prod Claim |
| :--- | :--- | :--- | :--- |
| `go test -tags=n8nintegration ./internal/automation` | `docker: not found` in local Alpine WSL | Integration with real `n8n:3.4.4` container unverified locally | Run in CI/staging host with Docker Engine & loopback/host networking. |
| `go test -tags=labruntime ./internal/lab` | `docker: not found` + requires pinned `alpine:3.21`, `xray`, `sing-box` | Real core runtime validation unverified locally | Run `lab-runtime.yml` on Linux CI/staging with Docker. |
| `bash scripts/test_install.sh` (full run) | WSL uses `alpine`, script targets `Debian` & `Ubuntu` | Install/upgrade rollback test stopped at step 3 | Run on Debian/Ubuntu CI runner (`verify.yml`). |
| Live Cloudflare DNS API (`dgkkala.ir`, `dgkkala1.ir`) | No API credentials/network mutations allowed | Live record inventory & ownership tags unverified | Keep mocked in dev; read-only dry-run in Phase 1 staging. |
| Live Iranian ISP active telemetry (`TCI`, `Irancell`, `MCI`, `Shatel`) | Zero field agents enrolled | `INSUFFICIENT_EVIDENCE` remains enforced | Deploy isolated field agents post Phase 3/6 approval. |
| Go toolchain stdlib vulnerabilities | Go `1.26.0` in WSL/go.mod triggers 32 `govulncheck` alerts | Security gate fails until toolchain patched | Upgrade Go toolchain/CI target to `go1.26.11+`. |
