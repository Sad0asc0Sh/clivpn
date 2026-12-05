# راهنمای عملیاتی راه‌اندازی و بازیابی حوادث CLIVPN AIO (`v1.9.0`)

این راهنما مراحل عملی راه‌اندازی، ایمن‌سازی، راه‌اندازی خودکار n8n نسخه ۳.۴.۴، مدیریت تنظیمات ساده، کنترل‌پلین اتوپایلت، کار با منوی ۶بخشی ربات تلگرام فارسی و بازیابی اضطراری در نسخه **v1.9.0** را شرح می‌دهد.

---

## ۱. پیش‌نیازها و اصول ایمنی پایه

- **حالت پیش‌فرض اتوماسیون `shadow` است:** در این حالت حوادث و طرح‌های بازیابی ثبت می‌شوند اما هیچ تغییر خودکاری روی DNS انجام نمی‌شود.
- **بازنویسی خودکار سابسکریپشن همیشه غیرفعال است** (`allow_subscription_rewrite: false`)؛ لینک اشتراک و اعتبارنامه کاربران و دسته‌های `⚡ Speed` / `🎮 Gaming` حفظ می‌شوند.
- **اتصال DNS محدود به زون‌های مجاز (`allowed_zones`) است** و بدون تایید مالکیت رکورد هیچ تغییری اعمال نمی‌شود.
- **هوش مصنوعی صرفاً مشورتی است** و هرگز مجوز تغییر زیرساخت صادر نمی‌کند.

---

## ۲. راه‌اندازی بدون دخالت دستی (Zero-Touch) با `init` و `n8n setup`

برای شروع سریع و بررسی وابستگی‌ها، راه‌اندازی n8n نسخه **3.4.4** و نمایش اقدامات ضروری:
```bash
# راه‌اندازی هدایت‌شده و بررسی یکپارچه سلامت سیستم
clivpn init

# بررسی خودکار نسخه (حداقل 3.4.4)، امضا و گردش‌کارها
clivpn n8n setup --json

# نصب/اجرای کانتینر اختصاصی ایمن‌شده با تایید صریح اپراتور
clivpn n8n setup --deploy --yes

# مشاهده و ویرایش ۱۰ تنظیم مهم اپراتور بدون حذف تنظیمات پیشرفته
clivpn settings show
clivpn settings set --mode approval --objective gaming

# داشبورد و وضعیت یکپارچه
clivpn dashboard
clivpn doctor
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

### منوی ۶بخشی ساده‌شده در ربات تلگرام (فقط ادمین‌های مجاز)
منوی اصلی ربات تلگرام به **۶ بخش اصلی** به همراه دکمه دائمی **«🛑 توقف اضطراری»** ساده‌سازی شده است (حداکثر عمق ناوبری ۲ سطح):
1. **📊 داشبورد:** وضعیت یکپارچه سلامت، اتوپایلت، سرورها، کیفیت دانلود/آپلود، شواهد ۴ اپراتور، AI، n8n و موارد نیازمند توجه.
2. **🤖 اتوپایلت هوشمند:** حوادث باز، صف تایید طرح‌ها، وضعیت سرویس‌ها و DNS، گزارش AI و تغییر حالت.
3. **🖥️ اینباندها و سرورها:** وضعیت آنلاین نودها، اینباندها و قفل/محافظت دستی اینباند (`🔒 محافظت`).
4. **📡 کیفیت اپراتورها:** پوشش ۴ اپراتور (`MCI`, `Irancell`, `TCI`, `Shatel`)، ماتریس سرعت/آپلود، گیمینگ و آزمایشگاه ایزوله.
5. **📜 گزارش عملیات:** هشدارها، تاریخچه بازیابی، عملیات رمدیاسیون و بازگشت دستی (Rollback).
6. **⚙️ تنظیمات:** هدف عملکرد (`متعادل` / `سرعت` / `گیمینگ`)، حالت اتوپایلت، خلاصه n8n/AI و دسترسی متنی به ابزارهای فنی پیشرفته (`doctor`, `kernel`, آزمایشگاه).

دستورات سازگار قبلی (`/automation`, `/incidents`, `/dns`, `/n8n`, `/matrix`, `/speed`, `/plan`, `/ai`, `/doctor`, `/pause`, `/resume`, `/emergency`) همچنان فعال هستند.

---

## ۵. رویه‌های واکنش در زمان خطا و قرنطینه

1. **خطای فقط ICMP (Ping قطع ولی TLS و اپ سالم است):** سامانه به صورت خودکار پرچم `icmp_only=true` می‌گذارد و هیچ تغییر DNS انجام نمی‌دهد. نیازی به Failover نیست.
2. **اختلال گسترده شبکه (`widespread_network_incident`):** زمانی که چند نود یا چند اپراتور هم‌زمان مختل شوند، تغییر DNS یک سرویس متوقف می‌شود و گزارش تشخیصی ثبت می‌گردد.
3. **تشخیص تغییر خارجی (`conflict_detected`) یا شکست Rollback:** سرویس به صورت خودکار **فریز و قرنطینه** می‌شود تا تغییرات ادمین دیگر بازنویسی نشود:
   - وضعیت را با `clivpn dns verify` و پنل DNS بررسی کنید.
   - پس از اصلاح رکورد، سرویس را با `clivpn automation unfreeze --service <id>` آزاد کنید.
4. **از دسترس خارج شدن n8n:** گردش‌کارها در صف ماندگار `automation_outbox` ذخیره می‌شوند و سرویس‌های سالم VPN و همچنین Rollback دستی بدون اختلال به کار خود ادامه می‌دهند.
