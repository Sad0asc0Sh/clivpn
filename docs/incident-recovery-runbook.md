# راهنمای عملیاتی راه‌اندازی و بازیابی حوادث CLIVPN AIO (`v1.8.0`)

این راهنما مراحل عملی راه‌اندازی، ایمن‌سازی، اتصال n8n خودمیزبان، تنظیم مدیریت DNS مجاز، کار با ربات تلگرام فارسی و بازیابی اضطراری در نسخه **v1.8.0** را شرح می‌دهد.

---

## ۱. پیش‌نیازها و اصول ایمنی پایه

- **حالت پیش‌فرض اتوماسیون `shadow` است:** در این حالت حوادث و طرح‌های بازیابی ثبت می‌شوند اما هیچ تغییر خودکاری روی DNS انجام نمی‌شود.
- **بازنویسی خودکار سابسکریپشن همیشه غیرفعال است** (`allow_subscription_rewrite: false`)؛ لینک اشتراک و اعتبارنامه کاربران و دسته‌های `⚡ Speed` / `🎮 Gaming` حفظ می‌شوند.
- **اتصال DNS محدود به زون‌های مجاز (`allowed_zones`) است** و بدون تایید مالکیت رکورد هیچ تغییری اعمال نمی‌شود.
- **هوش مصنوعی صرفاً مشورتی است** و هرگز مجوز تغییر زیرساخت صادر نمی‌کند.

---

## ۲. راه‌اندازی n8n خودمیزبان (Self-Hosted)

قالب‌های آماده در مسیر `deploy/n8n/` قرار دارند و به صورت پیش‌فرض **غیرفعال (`"active": false`)** هستند.

### گام ۱: تولید کلید امضای امن
روی سرور کنترل یک کلید تصادفی ۳۲ بایتی بسازید:
```bash
openssl rand -hex 32
```

### گام ۲: تنظیم `.env` و اجرای Docker Compose
```bash
cd deploy/n8n
cp .env.example .env
# در فایل .env مقادیر زیر را تکمیل کنید:
# N8N_HOST=n8n.yourdomain.com
# WEBHOOK_URL=https://n8n.yourdomain.com/
# CLIVPN_N8N_SIGNING_SECRET=<کلید-۳۲-بایتی-گام-۱>
# CLIVPN_CALLBACK_URL=https://panel.yourdomain.com:8091/api/v1/n8n/callback
docker compose up -d
```

### گام ۳: اعتبارسنجی و ایمپورت گردش‌کارها
```bash
# بررسی سلامت امنیتی فایل‌های JSON پیش از ایمپورت
clivpn n8n validate --dir deploy/n8n --json

# ایمپورت ۴ گردش‌کار در n8n
docker compose exec n8n n8n import:workflow --input=/templates/incident-notification.json
docker compose exec n8n n8n import:workflow --input=/templates/authorized-dns-recovery.json
docker compose exec n8n n8n import:workflow --input=/templates/recovery-verification.json
docker compose exec n8n n8n import:workflow --input=/templates/recovery-failure-report.json
```
پس از ایمپورت، از پنل وب n8n هر ۴ گردش‌کار را بازبینی کرده و در صورت آمادگی فعال (Active) کنید. وضعیت ارتباط را با دستور زیر بررسی کنید:
```bash
clivpn n8n status --json
```

---

## ۳. پیکربندی DNS مجاز و ثبت سرویس‌ها

### تنظیم نمونه در `config.yaml` (مسیر تدریجی از `shadow` به `approval`)

```yaml
automation:
  enabled: true
  mode: shadow   # مراحل توصیه‌شده: shadow -> approval -> controlled_auto
  # controlled_auto_authorized_by: "admin-username" # فقط در صورت نیاز صریح به حالت خودکار محدود
  confirm_windows: 2
  min_independent_observations: 2
  max_evidence_age_seconds: 300
  cooldown_seconds: 600
  oscillation_window_seconds: 3600
  max_actions_per_window: 2
  max_retries_per_incident: 2
  max_concurrent_operations: 1

dns_manager:
  enabled: true
  provider: cloudflare   # یا "mock" برای تست آزمایشگاهی
  allowed_zones:
    - "example.com"
  managed_record_owner: "clivpn-managed"
  api_token_env: "CLIVPN_CF_TOKEN"   # فقط مجوز محدود Zone:DNS:Edit (بدون Wildcard)
  default_ttl: 60

n8n:
  enabled: true
  base_url: "https://n8n.yourdomain.com"
  signing_secret_env: "CLIVPN_N8N_SIGNING_SECRET"
  callback_listen: "0.0.0.0:8091"
  callback_tls_cert: "/etc/clivpn/n8n-cb.crt"
  callback_tls_key: "/etc/clivpn/n8n-cb.key"
```

### ثبت سرویس در رجیستری
برای هر سرویس مجاز، دامنه عمومی ثابت، زون و IP بک‌آپ تاییدشده را ثبت و مالکیت را بررسی کنید:
```bash
clivpn dns register-endpoint \
  --id svc-de-edge \
  --zone example.com \
  --name edge.example.com \
  --dest 203.0.113.10 \
  --backups 203.0.113.20 \
  --sni "*.example.com" \
  --json

clivpn dns verify --json
```
> **توجه:** در Cloudflare یا ارائه‌دهنده DNS، کامنت/تگ رکورد را برابر `clivpn-owner=clivpn-managed` قرار دهید تا موتور ضدتعارض، مالکیت آن را تایید کند و به رکوردهای دیگر دست نزند.

---

## ۴. کار با دستورات CLI و مرکز اتوماسیون تلگرام

### دستورات کلیدی CLI
```bash
clivpn automation status --json          # وضعیت کلی اتوماسیون و قفل‌ها
clivpn incidents list --status open      # فهرست حوادث باز
clivpn incidents report <incident-id>    # گزارش تشخیصی AI (فقط مشورتی)
clivpn automation approve <plan-id> --execute --actor admin1
clivpn automation pause --scope dns      # توقف فوری تغییرات DNS (پایش و بازگشت دستی فعال می‌مانند)
clivpn automation resume --scope dns
clivpn automation freeze --service svc-de-edge --reason "بررسی دستی"
clivpn automation rollback <op-id> --actor admin1
clivpn automation reconcile              # همگام‌سازی وضعیت عملیات ناتمام پس از کرش
```

### مرکز اتوماسیون در ربات تلگرام (فقط ادمین‌های مجاز)
از منوی اصلی ربات دکمه **«🤖 اتوماسیون و بازیابی»** (یا دستور `/automation`) را بزنید تا به بخش‌های زیر دسترسی داشته باشید:
1. حوادث باز و دسته‌بندی ۱۲گانه + گزارش AI فقط مشورتی
2. صف طرح‌های بازیابی و دکمه‌های **«✅ تایید و اجرا»** / **«❌ رد طرح»**
3. وضعیت سرویس‌ها، رکوردهای DNS و فریز/رفع فریز فوری
4. وضعیت اتصال n8n و صف ارسال (Outbox)
5. تغییر حالت (`monitor` / `shadow` / `approval` / `controlled_auto`)
6. توقف/ادامه فوری سراسری، DNS یا n8n + **بازگشت دستی رکورد DNS** و گزارش‌های ممیزی

---

## ۵. رویه‌های واکنش در زمان خطا و قرنطینه

1. **خطای فقط ICMP (Ping قطع ولی TLS و اپ سالم است):** سامانه به صورت خودکار پرچم `icmp_only=true` می‌گذارد و هیچ تغییر DNS انجام نمی‌دهد. نیازی به Failover نیست.
2. **اختلال گسترده شبکه (`widespread_network_incident`):** زمانی که چند نود یا چند اپراتور هم‌زمان مختل شوند، تغییر DNS یک سرویس متوقف می‌شود و گزارش تشخیصی ثبت می‌گردد.
3. **تشخیص تغییر خارجی (`conflict_detected`) یا شکست Rollback:** سرویس به صورت خودکار **فریز و قرنطینه** می‌شود تا تغییرات ادمین دیگر بازنویسی نشود:
   - وضعیت را با `clivpn dns verify` و پنل DNS بررسی کنید.
   - پس از اصلاح رکورد، سرویس را با `clivpn automation unfreeze --service <id>` آزاد کنید.
4. **از دسترس خارج شدن n8n:** گردش‌کارها در صف ماندگار `automation_outbox` ذخیره می‌شوند و سرویس‌های سالم VPN و همچنین Rollback دستی بدون اختلال به کار خود ادامه می‌دهند.
