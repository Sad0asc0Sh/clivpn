# Recovery runbook — CLIVPN remediation

Operator procedures for interrupted operations, quarantined inbounds, key or
database failures, and upgrades.

Read `docs/remediation-safety.md` first for what the guarantees are and where
they stop.

---

## 1. What startup reconciliation does

`internal/daemon/daemon.go` runs `remediate.Reconcile` before anything else can
prepare a new mutation. It inspects every unfinished operation and resolves it
against the **live remote state**. It never replays an unresolved mutation.

| Unfinished state | Interruption | Resolution |
|---|---|---|
| `prepared` | during snapshot preparation | never transmitted a request. An expired preparation is closed as `aborted` / `never_executed`. An unexpired one is left untouched. |
| `applying` | during the external update request | re-fetch live state, then classify |
| `verifying` | during read-back verification | re-fetch live state, then classify |
| `rolling_back` | during compensation | re-fetch live state, then classify |
| `outcome_unknown` | after an ambiguous transport failure | re-fetch live state, then classify |
| `reconciling` | during a previous reconciliation | re-fetch live state, then classify |

Classification outcomes:

| Live state | Result |
|---|---|
| matches the verified before-state | `aborted` / `no_remote_change` — nothing to restore |
| fully matches the intended after-state and verifies | `applied` + verification time and observed revision recorded |
| differs only in fields this operation owns | automatic compensation → `rolled_back`, verified |
| contains changes this operation does not own | `conflict_detected`, **no** automatic restore |
| cannot be established | `manual_intervention_required`, all evidence preserved, inbound blocked |

One operation that cannot be resolved never stops the pass; the others are still
reconciled. Stale leases are released afterwards — but a live lease, including a
preparation lease that has no operation row, is never released.

---

## 2. First response

```bash
clivpn remediate status          # pause state, locks, unfinished and blocking ops
clivpn remediate history         # operation ledger, newest first
clivpn remediate inspect <id>    # structured audit report for one operation
clivpn remediate reconcile       # resolve interrupted/ambiguous operations
```

`status` shows:

```text
mutations paused:   no | yes (by <actor>)
auto_apply:         false (must stay false in v1.4.0)
active locks:       N
unfinished ops:     N
blocking ops:       N
snapshot key id:    <id>
snapshot key path:  <path>
snapshot schema:    v1
eligible protocols: shadowsocks, trojan, vless, vmess
```

If `unfinished ops` is non-zero, run `clivpn remediate reconcile` and re-check
`status`.

---

## 3. راهنمای اپراتور (Persian operator guidance)

### ۳.۱ توقف اضطراری (Emergency kill-switch)

اگر هر رفتار غیرمنتظره‌ای دیدید، **اول تغییرات را متوقف کنید**:

```bash
clivpn remediate pause
```

یا از پنل تلگرام: **⏸ توقف تغییرات خودکار**.

پس از توقف:

- هیچ تغییر جدیدی روی inboundها اعمال نمی‌شود.
- پایش، تله‌متری، گزارش‌دهی و پیش‌نمایش فقط-خواندنی همچنان فعال‌اند.
- **Rollback ایمن همچنان در دسترس است.**
- بازگردانی عملیات (reconcile) همچنان در دسترس است.
- وضعیت توقف پس از راه‌اندازی مجدد سرویس حفظ می‌شود.

برای ادامه:

```bash
clivpn remediate resume
```

`resume` هرگز بهینه‌سازی خودکار را فعال نمی‌کند؛ `auto_apply` همچنان `false` می‌ماند.

### ۳.۲ اگر عملیاتی در وضعیت نامشخص ماند

۱. `clivpn remediate status` را اجرا کنید و تعداد `unfinished ops` و `blocking ops` را ببینید.
۲. `clivpn remediate reconcile` را اجرا کنید.
۳. اگر عملیاتی به `manual_intervention_required` رسید، یعنی وضعیت واقعی سرور قابل تشخیص نبوده است. **هیچ تغییری به‌صورت خودکار اعمال نمی‌شود.** شواهد حفظ شده‌اند و آن inbound تا بررسی دستی مسدود می‌ماند.
۴. با `clivpn remediate inspect <id>` گزارش کامل را ببینید.
۵. وضعیت واقعی inbound را در پنل 3x-ui بررسی کنید و در صورت نیاز به‌صورت دستی اصلاح کنید.
۶. پس از اطمینان، مسدودیت را بردارید:

```bash
clivpn remediate clear-block <id>
```

> هشدار: `clear-block` یک اقدام صریح اپراتور است. هیچ مسیر خودکاری آن را اجرا نمی‌کند. فقط زمانی استفاده کنید که وضعیت inbound را شخصاً بررسی کرده‌اید.

### ۳.۳ اگر تداخل با تغییرات مدیر دیگر تشخیص داده شد

وضعیت `conflict_detected` یعنی پیکربندی زنده شامل تغییراتی است که این عملیات مالک آن‌ها نیست. clivpn **هرگز** تغییرات مدیر دیگر را بازنویسی نمی‌کند. پیکربندی فعلی حفظ می‌شود و inbound تا بررسی دستی مسدود می‌ماند.

### ۳.۴ پیام‌های کلیدی

| پیام | معنی |
|---|---|
| `remediation_paused` | تغییرات متوقف است؛ `clivpn remediate resume` |
| `pause_state_unreadable` | وضعیت توقف قابل خواندن نبود؛ تغییرات رد شد (fail-closed) |
| `inbound_blocked` | عملیات حل‌نشده روی این inbound وجود دارد؛ ابتدا `reconcile` |
| `snapshot_unavailable` | snapshot معتبر دریافت نشد؛ **هیچ** درخواست `update_inbound` ارسال نشد |
| `conflict_detected` | تغییر خارجی تشخیص داده شد؛ بازنویسی خودکار انجام نمی‌شود |
| `read_back_verification_failed` | تأیید خواندن مجدد ناموفق بود؛ `applied` گزارش نمی‌شود |
| `rollback_ineligible` | snapshot ذخیره‌شده برای بازگردانی معتبر نیست (رکورد legacy یا کلید نامطابق) |
| `no_remote_change` | پیکربندی زنده تغییر نکرده است؛ چیزی برای بازگردانی وجود ندارد |

### ۳.۵ محدودیت‌هایی که باید بدانید

- قفل محلی فقط نویسندگان CLIVPN (CLI، daemon، تلگرام) را هماهنگ می‌کند. **تغییر مستقیم از پنل 3x-ui را متوقف نمی‌کند.**
- تأیید خواندن مجدد پیکربندی، سلامت سرویس یا کیفیت واقعی VPN را اثبات نمی‌کند.
- اگر کلید `snapshot.key` گم شود، snapshotهای محافظت‌شده غیرقابل خواندن می‌شوند و rollback به‌صورت fail-closed رد می‌شود.

---

## 4. Recovering an interrupted operation by hand

Reconciliation is automatic on daemon startup and on demand. If you must
intervene:

1. `clivpn remediate pause` — stop all new mutations.
2. `clivpn remediate inspect <operation-id>` — read the redacted intended diff,
   the before/after revisions, the lock status and the error reason.
3. Compare the live inbound in the 3x-ui panel with the reported
   `before_revision` / `observed_revision`.
4. Choose one:
   - live state is correct → `clivpn remediate clear-block <id>` if blocked;
   - live state is wrong and you want clivpn to restore → `clivpn remediate rollback <id>`
     (only possible from `applied` or `verification_failed`, and only with a
     restorable snapshot);
   - live state is wrong and clivpn cannot restore safely → fix it in the panel,
     then `clear-block`.
5. `clivpn remediate resume` when you are satisfied.

`clivpn remediate rollback <id>` refuses to overwrite unrelated administrative
changes and never reports success when the read-back verification fails.

---

## 5. Snapshot key failures

The snapshot protection key lives at `remediation.snapshot_key_path` (default:
`snapshot.key` next to `storage.db_path`), mode `0600`.

### 5.1 Backup

Back up the key **together with the database**. A database without its key has
unreadable protected snapshots.

```bash
install -m 600 /var/lib/clivpn/snapshot.key /secure-backup/snapshot.key
```

### 5.2 Key missing, protected snapshots exist

Loading fails closed with `snapshot protection key unavailable` and names the
key IDs the stored snapshots reference. **Do not generate a new key** — that
would make every existing backup unreadable and would silently disable rollback.

```bash
# Restore the original key, then verify:
clivpn remediate status        # snapshot key id must match the backup
clivpn remediate inspect <id>  # must no longer report rollback_ineligible
```

### 5.3 Key present but ID mismatch

The loaded key's ID differs from the ID recorded in the stored envelopes. The
error names both. Restore the original key; do not replace it.

### 5.4 Tampered or truncated envelope

Authenticated decryption fails with `snapshot integrity check failed`. That
operation is not rollback-eligible. Restore the database from backup, or resolve
the inbound manually and `clear-block`.

### 5.5 Key lost permanently

Rollback of operations whose snapshots used that key is no longer possible.
Affected operations must be resolved manually in the 3x-ui panel. No plaintext
snapshot is ever written, so there is no fallback copy by design.

---

## 6. Database failures

### 6.1 Integrity

```bash
sqlite3 /var/lib/clivpn/insight.db "PRAGMA integrity_check;"
```

`clivpn doctor` also reports database health.

### 6.2 Busy / locked

The store opens with `journal_mode=WAL`, `busy_timeout=5000` and
`synchronous=NORMAL`, and serializes writers with `MaxOpenConns(1)`. If a lease
row appears stuck, do **not** delete it by hand while an operation is in flight:
`clivpn remediate reconcile` releases leases that can no longer be used, and
keeps leases whose operation is still in flight or whose lease is still live.

### 6.3 Restore from backup

Restore the database **and** `snapshot.key` from the same backup point. After a
restore:

```bash
clivpn remediate status
clivpn remediate reconcile
```

Reconcile resolves any operation that was unfinished at backup time against the
current live state.

---

## 7. Upgrade and migration

### 7.1 Upgrade from v1.3.0 to v1.4.0

1. Back up the database **and** `snapshot.key`.
2. Stop the daemon.
3. Install the v1.4.0 binary.
4. Start the daemon. The schema migration runs automatically on the first
   `storage.Open` and is idempotent.

What is preserved: existing settings, rankings, probe events, alerts, telemetry
and remediation history.

Historical remediation rows keep `snapshot_schema_version = NULL` and gain **no**
integrity hash, so they are never reinterpreted as restorable full snapshots.
`clivpn remediate rollback` on a legacy row fails with `rollback_ineligible` and
sends zero update calls. This is intended: an incomplete historical snapshot is
never presented as fully restorable.

### 7.2 If the migration fails

`storage.Open` returns an error naming the failing step and no row is dropped or
rewritten. The most likely cause is a pre-existing database that already contains
duplicate non-NULL `operation_id` values, which prevents the unique index from
being created. Resolve the duplicates and reopen.

### 7.3 Downgrade limitation

A v1.4.0 database contains columns and tables v1.3.0 does not know about. v1.3.0
opens it but cannot see the operation ledger, leases or transition history, and
will not reconcile an unfinished operation. **Do not downgrade while an
operation is unfinished.** If you must downgrade, first run
`clivpn remediate reconcile` and confirm `unfinished ops: 0` and
`blocking ops: 0`.

---

## 8. Verification and test instructions

All verification runs on Linux with the declared Go 1.26 toolchain. No automated
test contacts a production 3x-ui server; panel interaction goes through mock MCP
implementations.

```bash
go version
go mod tidy
go vet ./...
go test -count=1 ./...
CGO_ENABLED=1 go test -race -count=1 ./...
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go vet ./...
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build ./...
go test -coverprofile=coverage.out ./...
go tool cover -func=coverage.out
govulncheck ./...
```

Read-only CLI demo (no production credentials required):

```bash
clivpn aio eval-demo
clivpn aio eval-demo --json
```

CI enforces these gates in `.github/workflows/verify.yml` on every push to
`main` and `feat/**` and on every pull request. `.github/workflows/release.yml`
runs vet, the race suite and the static builds on a `v*` tag push.
