# Remediation safety model

How `internal/remediate` guarantees that an inbound mutation is validated,
serialized, verified and recoverable — and where those guarantees stop.

Every inbound mutation passes through one centralized safety boundary in
`internal/remediate`. There is no alternative code path that bypasses snapshot
validation, per-inbound locking, pause checks, read-back verification or audit
logging.

---

## 1. Safety rules

| # | Rule |
|---|---|
| 1 | A mutation may only be prepared from an authoritative, fully validated inbound snapshot retrieved from the live MCP API. There is no fallback to partial local metadata; a failed snapshot results in **zero** `update_inbound` calls. |
| 2 | The snapshot is stored under a versioned authenticated-encryption envelope with an integrity hash and a drift-detection revision. |
| 3 | Every operation has a persistent operation ID, a durable state machine and an append-only transition ledger. |
| 4 | A per-inbound lease serializes CLIVPN writers. |
| 5 | Immediately before an external write the live state is re-fetched and its revision compared with the prepared revision; drift aborts the operation. |
| 6 | After an external write the live state is independently re-fetched and verified. `applied` is impossible before that verification succeeds. |
| 7 | Ambiguous outcomes are never resolved by assumption: they are reconciled or explicitly quarantined for manual intervention. |

---

## 2. Strict full-snapshot requirement

`snapshot.go` aborts, with zero update calls, when:

- MCP is unavailable, or returns a transport error;
- the JSON-RPC response contains an error;
- the MCP tool reports `isError` (or equivalent) despite HTTP success;
- the payload is empty, malformed, or cannot be unambiguously decoded;
- the payload carries more than one recognized envelope key (`obj`, `inbound`,
  `data`, `result`) — that is ambiguous and rejected;
- the inbound identity does not match the requested node and inbound;
- a required field is missing: `id`, `port`, `protocol`, `enable`, `settings`,
  `streamSettings`;
- nested settings cannot be decoded (both object and stringified-JSON forms are
  supported);
- the protocol is not eligible (`vless`, `vmess`, `trojan`, `shadowsocks`);
- client records are missing, empty, or lack the protocol's credential field.

Unknown configuration fields are preserved, so an update never drops
configuration this release does not understand. If MCP cannot provide a complete
restorable snapshot for an inbound type, that inbound is ineligible for mutation.

---

## 3. Snapshot integrity and protection

### 3.1 What is persisted

```text
operation_id  before_json  before_sha256  before_revision
after_json    after_sha256  snapshot_schema_version  snapshot_key_id
verified_at   rollback_verified_at  observed_revision  restored_revision
```

### 3.2 Canonical normalization

Integrity hashes are computed over deterministic canonical JSON
(`canonical.go`), never over arbitrary map formatting or unstable API
serialization. Two hashes are kept:

- **Hash** — canonical full configuration (integrity).
- **Revision** — canonical form without volatile counters (drift detection).

### 3.3 Protection

Snapshots may contain UUIDs, passwords, private keys and other credentials, so
`before_json` / `after_json` hold a versioned **AES-256-GCM** envelope
(`protect.go`):

```json
{"v":1,"alg":"AES-256-GCM","key_id":"…","nonce":"…","ct":"…"}
```

- The nonce and the envelope version plus key ID are bound as AAD, so a
  ciphertext cannot be replayed under a different version or key.
- The key is a local 32-byte key stored hex-encoded at `snapshot_key_path` with
  mode `0600` in a `0700` directory. It is created with `O_EXCL`, so an existing
  key is never overwritten.
- **Fail closed.** A missing key is a hard error. If protected snapshots already
  exist and the key is missing or has a different key ID, loading fails instead
  of silently generating a replacement — that would make every existing backup
  unreadable.
- There is no hardcoded key.
- Restoration verifies the stored hash and revision before the snapshot may be
  used. Tampering fails authenticated decryption.

### 3.4 Secret handling

- Terminal diffs redact `settings`, `streamSettings`, `sniffing`, `allocate`,
  `password`, `privateKey`, `publicKey`, `clients` and `credentials`, and print
  `[redacted-structure]` for any other object or array.
- Telegram messages never receive plaintext secrets or full inbound
  configurations.
- AI payloads never receive raw snapshots or credentials.
- `internal/ai` receives anonymized aggregate rows only.

### 3.5 Key backup and recovery

Back up `snapshot_key_path` together with the database. Restoring the database
without the matching key makes every protected snapshot unreadable, and
`RollbackEligible()` will then fail closed rather than guess. See
`docs/recovery-runbook.md`.

---

## 4. Typed, restricted mutation validation

`patch.go` accepts only an explicit supported-field policy. Milestone 1 allows
exactly two mutations:

| Action | Mutable field |
|---|---|
| `ROTATE_PORT` | `port` |
| `DISABLE_DEGRADED_INBOUND` | `enable` |

`allowedMutableFields` is `{"port", "enable"}`. Everything else is protected:

```text
id  protocol  settings  streamSettings  sniffing  allocate
tag  remark  node_id  nodeId
```

Client records, UUIDs, credentials, authentication settings, protocol identity
and security-critical settings are therefore untouchable. `ROTATE_REALITY_TARGET`
is parsed but rejected by validation, because REALITY `dest`/`serverNames` are
security-critical in this release.

Arbitrary map patches from AI, CLI input or future automation are rejected.
Nested objects are never shallow-merged. An unknown or unsupported mutation field
is rejected, and a no-op mutation is rejected.

---

## 5. Concurrency

### 5.1 Lease

`internal/storage/locks.go` + `internal/remediate/lock.go` implement a durable
lease keyed by `(node_id, inbound_id)`:

```text
node_id  inbound_id  owner_id  operation_id  lease_token
acquired_at  expires_at  heartbeat_at
```

- **Atomic acquisition.** A single `INSERT … ON CONFLICT DO UPDATE` succeeds only
  when no lease exists, or when the existing lease has expired **and** its owning
  operation is no longer in flight.
- **A TTL expiry alone never authorizes a new mutation** while a prior remote
  operation may still be in progress.
- **Owner-verified renewal and release.** Only the current lease-token owner can
  renew or release, so a stale owner can never free another writer's lease.
- **Heartbeat.** A background goroutine renews at `lease_duration / 3`. A failed
  renewal closes `lease.Lost()`, and the caller must abort.
- **Bounded and cancellable.** Acquisition is bounded by
  `lock_acquire_timeout_seconds` (wall clock, not the injected business clock)
  and honours context cancellation. An already-cancelled context never acquires.
- **In-process coordination** is combined with the durable lease, so goroutines
  in one daemon are serialized before touching the database.
- **No database transaction is held open** during an external request; the lease
  is a committed row renewed by the heartbeat.
- **Independent inbounds** and the same inbound ID on different nodes operate
  independently.

### 5.2 Interactive workflow

1. Prepare the proposed operation (captures and validates the snapshot).
2. Persist the snapshot, revision and operation record.
3. **Release the preparation lease** before the operator confirmation window, so
   a short lease is never held indefinitely while awaiting a human.
4. Re-acquire the execution lease after confirmation.
5. Re-fetch and revalidate the live state before execution.

### 5.3 Reconciliation takeover

`ReconcileOperation` may take over an **expired** lease whose owning operation is
the operation being resolved. Reconciliation is not a new mutation: it resolves
exactly the operation that owns the orphaned lease, so without this a crashed
operation would deadlock recovery on its own lease. A lease that has not expired
is still respected, and a lease owned by a different operation is never taken
over.

### 5.4 External API limitation

> The local lease coordinates **CLIVPN writers only** — CLI, daemon and Telegram.
> It **cannot** prevent a concurrent change made directly through the 3x-ui
> panel, because the external API offers no revision-based conditional write and
> no fencing token.

Drift detection (section 6) narrows this window but does not eliminate it.

---

## 6. Optimistic concurrency and drift detection

Immediately before applying a mutation, `Execute`:

1. re-fetches the live inbound and validates its identity and completeness;
2. computes its normalized revision hash and compares it with the prepared
   revision;
3. verifies the operation has not expired (`prepare_ttl_seconds`);
4. verifies lock ownership (`locks.Verify`) and that the lease was not lost;
5. checks the pause state;
6. re-applies the typed mutation to the live state and re-validates it.

If the live configuration differs from the prepared revision, the operation is
aborted, the current configuration is preserved, `conflict_detected` is recorded
and a fresh preparation is required. An older approval never overwrites changes
made by another administrator.

---

## 7. Post-apply read-back verification

`verify.go` — `VerifyApplied`:

1. the durable state is recorded before verification;
2. both transport-level and tool-level outcomes are validated (an HTTP success
   with an MCP tool-level error is a failure);
3. the inbound is independently re-fetched, decoded and validated;
4. every intended changed field is verified;
5. every protected field is verified as preserved;
6. client identities and credentials are verified (count, identity set, and the
   protocol credential per client);
7. the observed revision hash is recorded;
8. `applied` is reached only after verification succeeds.

Volatile counters (`up`, `down`) are excluded from the revision and from
unexpected-difference reporting; nothing else is hidden behind a broad field
exclusion.

### Verification scopes

| Scope | Claimed in v1.4.0 |
|---|---|
| `configuration_read_back` | yes |
| `service_runtime_health` | **no** |
| `end_to_end_isp_performance` | **no** |

A successful configuration read-back proves only that the configuration was
stored as intended.

---

## 8. Automatic compensation and safe rollback

When verification fails, the actual remote state is determined **before** a
recovery action is chosen. `ClassifyRemoteState` returns one of:

| Classification | Action |
|---|---|
| `original_present` | nothing was changed remotely; abort, nothing to restore |
| `intended_present` | intended state is live; re-verify, then `applied` |
| `partial_mutation` | this operation owns every observed change → automatic compensation |
| `conflicting_external_change` | changes this operation does not own → `conflict_detected`, **no** automatic restore |
| `undetermined` | remote state cannot be established → quarantine |

Automatic restoration happens only when it is safe to conclude the operation
owns the relevant changes. If the configuration contains unexpected
administrative changes, they are never overwritten; the operation is marked as
conflicted or requiring manual reconciliation and further automatic mutations on
that inbound are blocked.

A verified rollback:

- validates snapshot integrity (`RollbackEligible`, hash, revision);
- checks inbound identity;
- acquires or retains the required lock;
- detects unsafe intervening changes;
- restores the full verified before-configuration;
- independently re-fetches the inbound;
- confirms restoration by revision;
- records the restored revision and the rollback verification time.

**Rollback success is never reported when the read-back verification fails.** An
unknown remote state stays explicitly unknown until reconciled.

---

## 9. Kill-switch

One authoritative persistent pause mechanism, using the existing SQLite settings
infrastructure:

```text
remediation_paused       "true" | "false"
remediation_paused_by    actor
remediation_paused_at    unix seconds
```

| Requirement | Behaviour |
|---|---|
| Authorized only | CLI operator, or a whitelisted Telegram administrator. An unauthorized chat is strictly ignored with zero Bot API calls. |
| Persists across restarts | Stored in SQLite, read by every engine instance. |
| Blocks automated mutations | `Execute` refuses a new mutation. |
| Blocks explicit manual apply | `Execute` refuses; the operation stays `prepared` and no state-machine progress is made. |
| Safe manual rollback available | `Rollback` is not gated by the pause state. |
| Monitoring, telemetry, reporting | Unaffected. |
| Read-only previews | `Plan`, `Preview` and `Status` remain available. |
| Reconciliation and protective rollback | Remain available. |
| Checked immediately before every new external mutation | Yes — after the durable `applying` state is persisted and immediately before the request is transmitted, so the window between the operator's confirmation and the request is as small as possible. |
| An already transmitted request is not blindly interrupted | Yes — a request in flight is never cancelled; the outcome is resolved by reading the live configuration. |
| Operations already in progress are safely reconciled | Yes — the pause recheck transitions to `outcome_unknown` and reconciles. |
| Unreadable pause state denies new mutations | Yes — any read or parse failure fails closed. |
| `resume` never enables autonomous optimization | `optimizer.auto_apply` is forced `false` at config load; `remediation.auto_apply` defaults to `false`. |

---

## 10. Auditability

Each operation produces a structured report (`report.go`) containing: operation
ID, requested action, node and inbound identifiers, actor, timestamps,
configuration revisions, snapshot validation result, redacted intended diff, lock
status, MCP outcome, read-back verification status, final operation state,
rollback status, error reason code, and recovery or manual-intervention
requirements.

`clivpn remediate history` and `clivpn remediate inspect <operation-id>` are
read-only. No secrets or full inbound configurations are logged. AI and n8n
receive no mutation privileges in this milestone.

---

## 11. Where the guarantees stop

1. **No distributed atomicity.** SQLite and the external MCP API cannot
   participate in one atomic transaction. This is durable tracking plus
   compensation plus reconciliation — not distributed ACID.
2. **The lease does not fence the 3x-ui panel.** A change made directly in the
   panel between the drift check and the write is not prevented. It is detected
   by the post-apply verification and then classified, never silently accepted.
3. **Read-back is not health.** Configuration read-back does not prove service
   runtime health or real-world VPN quality.
4. **A reconciler cannot invent state.** If the remote state cannot be
   established, the operation is quarantined for manual intervention and the
   inbound is blocked. That is the safe outcome, not a failure to recover.
5. **A local snapshot key is a single point of failure for rollback.** Back it up
   with the database.
