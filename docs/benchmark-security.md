# Benchmark Security, Provenance, and Privacy (`v1.5.0`)

Milestone 2 treats benchmark agents and measurements as **attributable, not
automatically truthful**, and isolates every benchmark surface from production
panel mutations and user traffic.

---

## 1. Credential Isolation & Authentication

1. **Separate scoped credentials**:
   - Benchmark agents never use 3x-ui panel credentials, `node_tokens`, or user UUIDs.
   - `agent.GenerateToken()` creates random 256-bit `clivpn_ba_...` credentials and
     a `token_key_id`.
   - SQLite `benchmark_agents` stores **only** the lowercase SHA-256 hex digest
     (`token_hash`) with a unique index. Plaintext tokens are displayed once at
     registration or rotation and cannot be recovered from storage.
   - `agent.NodeMeasurementBridge` explicitly refuses configuration if
     `BenchmarkToken == NodeTokenCheck`.

2. **Transport security**:
   - Panel/agent communication requires TLS 1.2+ with either a valid CA trust
     chain or explicit SHA-256 leaf certificate pinning (`sync.PinVerify`).
   - Endpoint URLs require `https://` (`http://` is permitted only on explicit
     loopback `127.0.0.1` / `::1` / `localhost` during local development/tests).

3. **Signed requests & replay prevention**:
   - Every `/api/v1/benchmark/*` POST carries:
     - `Authorization: Bearer <token>`
     - `X-CLIVPN-Agent-ID`
     - `X-CLIVPN-Timestamp` (UTC RFC3339Nano)
     - `X-CLIVPN-Nonce` (random >= 16 hex chars)
     - `X-CLIVPN-Signature = HMAC-SHA256(key = token_hash, msg = METHOD\nPATH\nTS\nNONCE\nSHA256(BODY))`
   - Panel verification (`agent.VerifyRequest`) checks constant-time SHA-256 hash
     equality, active/unrevoked status, clock skew within `max_clock_skew_seconds`
     (default 120s), and HMAC equality.
   - Fresh nonces are atomically inserted into `benchmark_seen_nonces` with
     `INSERT OR IGNORE` and expiration; duplicates within the skew window return
     `409 Conflict`.

4. **Revocation & rotation**:
   - `clivpn aio agent rotate <id>` replaces `token_hash` and `token_key_id`.
   - `clivpn aio agent revoke <id>` marks `enrollment_status = 'revoked'` and sets
     `revoked_at`, immediately blocking API polling and submission.

---

## 2. Controlled Endpoint Hardening (`internal/benchmark/endpoint`)

Benchmark endpoints are narrow synthetic test responders — **not** open proxies,
URL fetchers, or file upload stores:

- **Allowlist-only resolution**: `endpoint.Allowlist.Resolve` permits only registered
  `endpoint_id`s and exact paths (`/bench/v1/health`, `/bench/v1/rtt`,
  `/bench/v1/download`, `/bench/v1/upload`).
- **SSRF & metadata blocking**: `ValidateBaseURL` rejects userinfo, non-root
  base paths, query strings, cloud metadata IPs (`169.254.169.254`, `fd00:ec2::254`),
  link-local/unspecified addresses, and remote plain HTTP.
- **No redirects**: `endpoint.NoRedirectClient` aborts any HTTP redirect with
  `ErrRedirectForbidden`.
- **Zero uploaded content storage**: `POST /bench/v1/upload` wraps the body with
  `http.MaxBytesReader` (`413` on overflow) and streams directly to `io.Discard`.
- **No filesystem access on download**: `GET /bench/v1/download?bytes=N` streams an
  in-memory deterministic synthetic buffer capped by `max_download_bytes`.
- **Resource protection**: Bounded concurrency semaphore (`503`), per-token
  sliding-window rate limiter (`429`), rolling UTC daily byte budget (`429`),
  request timeouts, and context cancellation refunds.

---

## 3. Server-Side Validation & Anomaly Detection (`benchmark.ValidateSubmission`)

Authenticated requests can still carry buggy, tampered, or non-representative
client data. Server validation checks:

- **Schema & binding**: Exact `schema_version = 1`, matching `job_id`, `agent_id`,
  `endpoint_id`, `workload_id`, non-empty `workload_version`, non-revoked enrollment.
- **No source promotion**: Server enforces `AuthoritativeSource = active_benchmark`
  and rejects spoofed `evidence_source` mismatches.
- **Clock skew & window sanity**: `WindowEnd >= WindowStart`, timestamps bounded by
  `MaxClockSkew`.
- **Authoritative math recomputation**: Client `success_rate`, `dl_goodput_mbps`,
  and `ul_goodput_mbps` are recomputed from authoritative byte/attempt counts;
  divergences > 0.001 (reliability) or > 5% (goodput) are rejected (`422`).
- **Metric invariants**: NaN/Inf/negative metrics rejected; `p95 < p50` or
  `p99 < p95` rejected; `p95_minus_p50` jitter definition explicitly rejected.
- **Idempotency vs conflict**: Repeated exact `result_id` + `payload_sha256`
  returns `200 OK` (`idempotent_replay`); same `result_id` with altered payload
  returns `409 Conflict`.

---

## 4. Provenance vs. Declared Scope & Privacy Controls

- **Zero raw PII in database**: Incoming request `RemoteAddr` is classified in
  memory through `internal/geoip` (`Resolve` masks IPs before lookup) into
  coarse `(observed_isp, observed_asn, observed_country, observed_region)`. Raw
  agent IPs are **never stored** in SQLite.
- **Literal scrubbing**: Text metadata (`region`, `core_version`, `client_version`,
  `workload_id`, `cancel_reason`) and AI inputs are scrubbed for accidental IPv4,
  IPv6, UUID, Bearer tokens, PEM headers, or API keys.
- **Declared vs. observed separation**: An agent expecting `Irancell` whose
  observed GeoIP resolves to a different ISP, a foreign country, or
  `datacenter_vps` is flagged (`isp_identity_mismatch` / `foreign_vps_not_last_mile`)
  and excluded from verified Iranian last-mile operational aggregates.

---

## 5. Known Security Limitations in `v1.5.0`

1. Panel benchmark handler verifies application-layer Bearer + HMAC-SHA256 over
   TLS rather than requiring per-agent mTLS client certificates.
2. Application-level HTTP transfers cannot authenticate that an external agent
   truly routed over a specific VPN tunnel without an independently controlled
   VPN routing environment on that operator host.
3. Without populated GeoLite2 MMDB files locally, `observed_isp` remains
   `unknown`, limiting automatic ISP verification in offline setups.
