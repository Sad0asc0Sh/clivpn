# CLIVPN Benchmark Agent & Endpoint Setup Guide (`v1.5.0`)

The benchmark agent (`cmd/clivpn-bench-agent` / `internal/benchmark/agent`)
executes predefined, resource-bounded measurements against allowlisted
operator-owned HTTP/TLS endpoints.

> **Important Honesty Notice**: No real agents were deployed onto TCI, MTN Irancell,
> MCI, or Shatel during the v1.5.0 build. Follow the enrollment steps below when
> provisioning real authorized operator-controlled vantage points.

---

## 1. Supported Deployment Modes

| Mode | Status in `v1.5.0` | Notes |
|---|---|---|
| **Linux CLI** (`clivpn-bench-agent`) | IMPLEMENTED & cross-build verified (`linux/amd64`, `linux/arm64`) | Lightweight static binary, zero panel/3x-ui deps |
| **Windows CLI** (`clivpn-bench-agent.exe`) | IMPLEMENTED & cross-build verified (`windows/amd64`) | Pure stdlib networking; no Linux-only syscalls |
| **Existing CLIVPN Node Bridge** (`agent.NewNodeMeasurementBridge`) | IMPLEMENTED (unit tested) | Uses separate scoped credentials (`BenchmarkToken != NodeToken`) and tags `AccessDatacenterVPS` so foreign VPS measurements never count as Iranian last-mile ISP evidence |
| **Local Development & Synthetic Self-Test** | IMPLEMENTED & E2E TLS tested | `clivpn-bench-agent self-test` + `aio endpoint serve --allow-loopback-http` |
| **Android-native APK/SDK** | **NOT IMPLEMENTED** | Not claimed in v1.5.0; operators can enroll Linux/Windows hosts on mobile hotspot / LTE / 5G CPEs instead |

---

## 2. Controlled Endpoint Setup (`aio endpoint serve`)

Run a dedicated endpoint host (never expose open proxies or arbitrary filesystem access):

```bash
# 1. Generate an endpoint bearer secret and compute its SHA-256 hex digest:
EP_SECRET="replace-with-random-secret"
EP_HASH=$(printf '%s' "$EP_SECRET" | sha256sum | awk '{print $1}')

# 2. Start the controlled TLS endpoint on the server/test host:
clivpn aio endpoint serve \
  --id ep-de-1 \
  --listen :9443 \
  --token-hash "$EP_HASH" \
  --tls-cert /etc/clivpn/endpoint.crt \
  --tls-key /etc/clivpn/endpoint.key \
  --max-concurrency 4 \
  --max-dl-mb 64 \
  --max-ul-mb 64 \
  --daily-budget-mb 4096 \
  --rate-limit 120
```

Register the endpoint on the CLIVPN panel:

```bash
clivpn aio endpoint add \
  --id ep-de-1 \
  --url https://bench.example.com:9443 \
  --purpose both \
  --region DE \
  --max-concurrency 4 \
  --max-dl-mb 64 \
  --max-ul-mb 64 \
  --daily-budget-mb 4096
```

---

## 3. Enrolling Authorized Agents for Iranian ISPs

Repeat separately on authorized operator devices connected to each target
network (**TCI / مخابرات**, **MTN Irancell / ایرانسل**, **MCI / همراه اول**,
**Shatel / شاتل**). Use at least **2 independent agents** per ISP across
distinct observation windows before treating evidence as `VERIFIED_COVERAGE`:

1. **TCI / Mokhaberat (`MO`, AS58224 / AS12880 / AS48159 / AS25124)**:
   ```bash
   clivpn aio agent register \
     --name "tci-tehran-1" \
     --expected-isp MO \
     --expected-asn 58224 \
     --region "Tehran" \
     --access-type fixed_broadband
   ```
2. **MTN Irancell (`IR`, AS44244)**:
   ```bash
   clivpn aio agent register \
     --name "irancell-tehran-1" \
     --expected-isp IR \
     --expected-asn 44244 \
     --region "Tehran" \
     --access-type mobile
   ```
3. **MCI / Hamrah Aval (`MCL`, AS197207 / AS49666)**:
   ```bash
   clivpn aio agent register \
     --name "mci-tehran-1" \
     --expected-isp MCL \
     --expected-asn 197207 \
     --region "Tehran" \
     --access-type mobile
   ```
4. **Shatel (`SH`, AS31549)**:
   ```bash
   clivpn aio agent register \
     --name "shatel-tehran-1" \
     --expected-isp SH \
     --expected-asn 31549 \
     --region "Tehran" \
     --access-type dsl
   ```

Each command prints a scoped token (`clivpn_ba_...`) **once** while storing only
its SHA-256 hash in SQLite.

Save the token on the client device (`chmod 0600 /etc/clivpn/agent.token`), then
enable `benchmark.enabled: true` and `benchmark.scheduler.enabled: true` on the
panel and run on the client device (Windows or Linux):

```bash
clivpn-bench-agent run \
  --panel-url https://PANEL_HOST:8443 \
  --pin-sha256 PANEL_TLS_SHA256_PIN \
  --agent-id ag_... \
  --token-file /etc/clivpn/agent.token \
  --endpoint-id ep-de-1 \
  --endpoint-url https://bench.example.com:9443 \
  --endpoint-token "$EP_SECRET" \
  --region Tehran \
  --access-type mobile \
  --poll-interval 60s
```

Quick manual job dispatch & inspection:

```bash
clivpn aio benchmark run --agent ag_... --endpoint ep-de-1 --kind combined_speed --download-mb 8 --upload-mb 4 --probes 15
clivpn aio benchmark history
clivpn aio coverage
```

---

## 4. راهنمای کوتاه اپراتور فارسی

- آزمایشگر روی سرور خارجی (VPS) جایگزین کاربر واقعی در ایران نیست؛ نتایج سرورهای
  خارجی به‌طور خودکار با برچسب `datacenter_vps` / `foreign_vps_not_last_mile`
  جدا می‌شوند و وارد پوشش اپراتورهای ایرانی نمی‌شوند.
- توکن هر آزمایشگر (`clivpn_ba_...`) فقط یک بار هنگام ثبت یا Rotate نمایش داده
  می‌شود و در دیتابیس پنل فقط هش SHA-256 آن ذخیره می‌گردد.
- در صورت بروز ترافیک اضافی یا نیاز به توقف اضطراری، از دستور
  `clivpn aio benchmark stop-active` یا دکمه تلگرامی **«🛑 توقف آزمایش‌های فعال»**
  استفاده کنید.
