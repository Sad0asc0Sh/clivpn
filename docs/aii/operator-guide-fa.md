# راهنمای مدیر فارسی CLIVPN AII

> نسخه سند: Phase 9 (2026-12-08)
> این راهنما برای مدیر سیستم فارسی‌زبان نوشته شده است. همه دستورها در محیط لینوکس (Debian/Ubuntu) با سرویس `clivpn` اجرا می‌شوند.

---

## ۱. مقدمه و محدوده

CLIVPN یک صفحه کنترل خودکار برای مدیریت پنل 3x-ui، رکوردهای DNS، سلامت سرویس‌ها، اندازه‌گیری کارایی و تغییرات زیرساختی است.

اصل جدایی مسئولیت‌ها:

- **موتور سیاست قطعی (Deterministic Policy Engine)** تنها مرجعی است که اجازه و امکان اجرای تغییر را تعیین می‌کند.
- **هوش مصنوعی (AI)** فقط مشورتی است: می‌تواند تشخیص بدهد، شواهد ناقص را یادآوری کند و یک اقدام *گونه‌دار* پیشنهاد دهد؛ اما هرگز مجوز تغییر صادر یا اجرا نمی‌کند.
- **رقابت‌های تغییر (Remediation)** فقط از طریق `internal/remediate` با قفل منابع، نسخه‌بندی (CAS)، اسنپ‌شات رمزنگاری‌شده و راستی‌آزمایی مستقل انجام می‌شوند.
- **n8n** فقط برای هماهنگی و گزارش‌گیری خارج از مسیر داده کاربران است.

سه اصل که هرگز نباید نقض شوند:

1. هیچ محدودیت پهنای باند ساختگی برای کاربران اضافه نمی‌شود.
2. هیچ تغییر پیکربندی محافظت‌شده یا سیاست اپراتور به‌صورت خودکار بازنویسی نمی‌شود.
3. هیچ ادعای سرعت حداکثری یا بدون قطعی بدون اندازه‌گیری میدانی معتبر مطرح نمی‌شود.

---

## ۲. مفاهیم کلیدی

| مفهوم | معنی |
| :--- | :--- |
| **Digital Twin** | نمای نرمال‌شده و نسخه‌دار از هر inbound پنل که بدون ذخیره رازها در SQLite نگه داشته می‌شود. |
| **Dependency Graph** | گراف `Zone → DNS Record → Public Endpoint → Inbound → Listener → Node` که روابط را فقط بر اساس شواهد مستند می‌سازد. |
| **Service Endpoint** | سرویس مدیریت‌شده با دامنه، رکورد DNS، مقصد فعلی و مقصدهای پشتیبان *تاییدشده*. |
| **Recovery Plan** | طرح قطعی بازیابی با وضعیت، ریسک، دامنه مجاز و الزامات راستی‌آزمایی. |
| **Decision Memory** | حافظه تصمیم‌های عملیاتی: چه پیشنهادی، با چه شواهدی، چه نتیجه‌ای و آیا برگشت خورد. |
| **AI Supervision** | تشخیص ساختاریافته‌ی مشورتی با اعتبارسنجی سخت‌گیرانه که هرگز مجوز تغییر نیست. |
| **Emergency Stop** | توقف اضطراری سراسری که همه تغییرها را متوقف می‌کند؛ بازگشت دستی همیشه در دسترس می‌ماند. |
| **Protection / Freeze** | قفل دستی اپراتور روی یک inbound یا سرویس که هر تغییر خودکار را مسدود می‌کند. |

---

## ۳. پیش‌نیازها

- لینوکس Debian/Ubuntu با systemd
- دسترسی root برای نصب سرویس
- پنل 3x-ui در دسترس (برای حالت panel)
- توکن محدودشده Cloudflare برای منطقه‌های مجاز (در صورت فعال بودن DNS)
- داکر برای اجرای n8n خودمیزبان یا آزمایشگاه ایزوله (اختیاری)
- دامنه‌های مجاز DNS در `dns_manager.allowed_zones` (مثلاً `dgkkala.ir` و `dgkkala1.ir`)
- کلید API مدل سازگار با OpenAI (اختیاری؛ در نبود آن گزارش‌های قطعی آفلاین کار می‌کنند)

---

## ۴. نصب و راه‌اندازی اولیه

### ۴.۱ نصب

```bash
sudo ./scripts/install.sh
# یا در حالت یکپارچه:
sudo clivpn setup --all --non-interactive --json
sudo clivpn init --non-interactive
```

مسیرهای پیش‌فرض:

- پیکربندی: `/etc/clivpn/config.yaml`
- پایگاه داده: `/var/lib/clivpn/clivpn.db`
- سرویس: `clivpn.service`

### ۴.۲ چک‌لیست راه‌اندازی

قبل از اولین اجرا:

- [ ] فایل پیکربندی با دسترسی `0600` و مالک سرویس است.
- [ ] `storage.db_path` روی دیسک پایدار قرار دارد.
- [ ] پنل 3x-ui و توکن آن درست است (`panel.xui_url`, `panel.api_token`).
- [ ] `dns_manager.enabled` و `allowed_zones` دقیقاً همان منطقه‌های مجاز است.
- [ ] توکن DNS فقط مجوز Read/Edit همان منطقه‌ها را دارد (نه All zones).
- [ ] `ai.enabled` در صورت نیاز، با `api_base_url` امن (`https://`).
- [ ] `n8n.enabled` در صورت نیاز، با `signing_secret` و `auth_bearer_token` از env/file.
- [ ] پشتیبان اولیه از دیتابیس و `snapshot.key` گرفته شده است.

بعد از راه‌اندازی:

```bash
clivpn doctor
clivpn status --json
clivpn dashboard
clivpn inventory status
clivpn dns status
clivpn automation status
```

انتظار: `doctor` هیچ خطای بحرانی نداشته باشد؛ گواهی TLS معتبر باشد؛ منطقه‌های DNS کشف شده باشند؛ هیچ تغییر خودکاری بدون تایید اپراتور در حالت `shadow` رخ ندهد.

---

## ۵. مرجع پیکربندی

مسیر: `/etc/clivpn/config.yaml` (یا `--config`). کلیدهای ناشناخته حفظ می‌شوند و پیش‌فرض‌ها محافظه‌کارانه‌اند.

| بخش | کلیدهای مهم | توضیح |
| :--- | :--- | :--- |
| `panel` | `xui_url`, `api_token`, `node_id`, `inbound_sync_interval_seconds`, `sync_timeout_seconds`, `sync_max_retries` | اتصال فقط‌خواندنی به 3x-ui |
| `storage` | `db_path`, `retention_days` | پایگاه SQLite و مدت نگهداری |
| `ai` | `enabled`, `api_base_url`, `api_key`/`api_key_env`/`api_key_file`, `model`, `language`, `daily_digest`, `max_requests_per_day`, `max_incident_reports_per_episode` | مشاور AI و بودجه درخواست |
| `automation` | `enabled`, `mode` (`monitor`/`shadow`/`approval`/`controlled_auto`), `controlled_auto_authorized_by`, `ai_auto_recovery_opt_in`, `confirm_windows`, `min_independent_observations`, `max_evidence_age_seconds`, `allowlisted_actions`, `authorized_servers`, `authorized_services` | موتور سیاست و بازیابی |
| `dns_manager` | `enabled`, `provider`, `allowed_zones`, `managed_record_owner`, `api_token*`, `verify_timeout_seconds` | محدوده DNS و مالکیت رکورد |
| `n8n` | `enabled`, `base_url`, `signing_secret*`, `auth_bearer_token*`, `allowed_workflows`, `callback_listen`, `callback_external_url`, `management` | هماهنگی n8n؛ تماس‌های برگشتی امضاشده الزامی است |
| `remediation` | `auto_apply` (باید `false` بماند), `reality_targets`, `port_candidates`, `snapshot_key_path`, `lock_lease_seconds` | تغییرهای پنل با تایید انسان |
| `optimizer` | `enabled`, `mode`, `auto_apply` (باید `false`), `policy`, `ranking`, `objective_overrides` | ارزیابی آفلاین Speed/Gaming؛ `objective_overrides` نگاشت صریح نام inbound به `speed` یا `gaming` است (حداکثر ۱۰۰ مورد) |
| `benchmark` | `scheduler`, `endpoint`, `agents` | اندازه‌گیری فعال و عامل‌های میدانی |
| `capability` | `enabled`, `discovery_mode` (همیشه `read_only`) | کشف خواندنی قابلیت‌ها |
| `lab` | `enabled`, `mode` (همیشه `isolated`), `allow_production_access` (همیشه `false`) | آزمایشگاه ایزوله |
| `telegram_bot` / `alerts.telegram` | `enabled`, `admin_chat_ids`, `language` | رابط مدیریت تلگرام |
| `sub_proxy` | `listen_addr` | پروکسی اشتراک؛ بازنویسی لینک ممنوع |
| `update` | `repo`, `proxy_url`, `auto_check`, `token_env`/`token_file`/`token` | به‌روزرسانی خودکار؛ توکن GitHub را برای عبور از محدودیت نرخ از env یا فایل بدهید |

نکته امنیتی: کلیدها را در فایل با دسترسی `0600` یا در متغیر محیطی نگه دارید. `api_key` درون فایل پیکربندی کم‌ترین اولویت را دارد.

---

## ۶. مدیریت روزمره

### ۶.۱ CLI

```bash
clivpn status --json          # وضعیت یکپارچه
clivpn dashboard              # داشبورد
clivpn doctor                 # تشخیص پیش از پرواز
clivpn incidents list         # حوادث
clivpn incidents show <ID>    # جزئیات حادثه
clivpn incidents report <ID>  # گزارش مشورتی AI
clivpn incidents supervise <ID>  # تشخیص ساختاریافته + ارزیابی سیاست
clivpn inventory status|sync|drift|inbounds|graph|unmatched|diagnose|associate|associations|unassociate
clivpn dns discover|inventory|status|endpoints|records|verify
clivpn automation status|mode|pause|resume|emergency-stop|protect-inbound|freeze|approve|reject|rollback
clivpn remediate plan|apply|rollback|history|status|reconcile
clivpn learning summary|decisions|trends|forecast|sync
clivpn n8n setup|status|validate|workflows|outbox
clivpn fleet status|list|enroll-token|revoke|upgrade|rollback
```

### ۶.۲ تلگرام

ربات فقط برای `admin_chat_ids` پاسخ می‌دهد. بخش‌ها شامل وضعیت سامانه، اتوماسیون/DNS، حوادث، طرح‌های بازیابی، حافظه تصمیم و گزارش‌های AI است. گزارش‌های AI به فارسی و صراحتاً «فقط مشورتی» نمایش داده می‌شوند.

---

## ۷. نصب و راه‌اندازی n8n

```bash
clivpn n8n validate --dir deploy/n8n --json   # اعتبارسنجی قالب‌ها
clivpn n8n setup --deploy --yes               # استقرار داکری (در صورت پشتیبانی)
clivpn n8n status
clivpn n8n workflows
clivpn n8n outbox
```

قواعد:

- فقط چهار workflow مجاز نصب می‌شوند و هر گسترش باید نسخه‌دار و امضاشده باشد.
- آدرس callback باید HTTPS یا loopback امن باشد.
- `signing_secret` و `auth_bearer_token` را از env یا فایل بخوانید.
- در قطعی n8n، رویدادها در outbox صف می‌شوند و سرویس اصلی مختل نمی‌شود.

---

## ۸. پایش

شاخص‌های کلیدی:

```bash
clivpn status --json
clivpn doctor
clivpn dashboard
clivpn learning summary
clivpn n8n outbox
systemctl status clivpn
journalctl -u clivpn -n 100 --no-pager
```

هشدارها را جدی بگیرید اگر:

- heartbeat نود کهنه است،
- TLS منقضی یا ناسازگار است،
- `dns` وضعیت sync شکست پیاپی دارد،
- outbox در حال انباشت یا dead-letter است،
- طرح‌های بازیابی در انتظار تایید زیاد شده‌اند،
- `evidence_freshness` برابر `insufficient_evidence` است،
- بودجه AI تمام شده (گزارش‌های قطعی جایگزین می‌شوند).

---

## ۹. پشتیبان‌گیری

پشتیبان باید **دیتابیس + کلید اسنپ‌شات + پیکربندی** را با هم داشته باشد؛ بدون `snapshot.key`، اسنپ‌شات‌های رمزنگاری‌شده قابل بازیابی نیستند.

```bash
sudo systemctl stop clivpn
sudo mkdir -p /var/lib/clivpn/backups
sudo cp -a /var/lib/clivpn/clivpn.db /var/lib/clivpn/backups/clivpn-$(date +%F-%H%M).db
sudo cp -a /var/lib/clivpn/snapshot.key /var/lib/clivpn/backups/snapshot-$(date +%F-%H%M).key
sudo cp -a /etc/clivpn/config.yaml /var/lib/clivpn/backups/config-$(date +%F-%H%M).yaml
sudo chmod 600 /var/lib/clivpn/backups/*
sudo systemctl start clivpn
```

در صورت نصب `sqlite3` می‌توانید بدون توقف سرویس نسخه سازگار بگیرید:

```bash
sqlite3 /var/lib/clivpn/clivpn.db ".backup '/var/lib/clivpn/backups/clivpn-online.db'"
```

قواعد: پشتیبان‌ها را رمزگذاری یا حداقل `0600` نگه دارید؛ آن‌ها حاوی توکن‌ها و رویدادهای ممیزی هستند. دوره نگهداری را تعریف کنید و بازیابی را روی محیط آزمایشی تمرین کنید.

---

## ۱۰. به‌روزرسانی

```bash
clivpn update --check      # فقط بررسی نسخه جدید
clivpn update              # دریافت و نصب باینری جدید
sudo systemctl restart clivpn
clivpn doctor
clivpn status --json
```

قبل از به‌روزرسانی: پشتیبان دیتابیس و کلید بگیرید. مهاجرت‌های SQLite افزایشی (additive) هستند و ستون‌ها/جدول‌های قبلی حذف نمی‌شوند. پس از ارتقا، `doctor` و یک چرخه پایش را بررسی کنید.

---

## ۱۱. عیب‌یابی

| نشانه | تشخیص احتمال | اقدام |
| :--- | :--- | :--- |
| پنل در دسترس نیست | آدرس/توکن اشتباه، قطعی شبکه | `clivpn doctor`، `clivpn sync`؛ آخرین snapshot حفظ می‌شود |
| رکوردهای DNS صفر | توکن یا منطقه مجاز نادرست | `clivpn dns discover --json` و بررسی `allowed_zones` |
| وضعیت DNS کهنه | قطعی موقت ارائه‌دهنده | صبر و تلاش مجدد؛ تغییر حدسی نکنید |
| outbox پر شده | n8n خاموش یا callback نامعتبر | `clivpn n8n status`، `clivpn n8n outbox`، بررسی امضا |
| AI پاسخ نمی‌دهد | بودجه تمام، کلید نامعتبر، قطعی | گزارش قطعی جایگزین می‌شود؛ `ai.enabled` و بودجه را بررسی کنید |
| دیتابیس قفل است | دو نمونه هم‌زمان روی یک DB | فقط یک نویسنده مجاز؛ نمونه دیگر را متوقف کنید |
| مهاجرت شکست خورد | نسخه ناسازگار یا دیسک پر | پشتیبان را بازیابی کنید و `doctor` را اجرا کنید |
| Emergency stop آزاد نمی‌شود | نیاز به تایید صریح | دستور release با acknowledgment را ببینید (`--help`) |
| گواهی TLS منقضی شده | تمدید نشده | گواهی را تمدید و سرویس را ری‌استارت کنید |
| ربات تلگرام پاسخ نمی‌دهد | توکن/chat id/فعال بودن | `telegram_bot.enabled` و `admin_chat_ids` را بررسی کنید |
| `clivpn update`: HTTP 403 از GitHub API | محدودیت نرخ GitHub (۶۰ درخواست/ساعت برای IP مشترک) یا فیلتر خروجی | با `curl -s https://api.github.com/rate_limit` مقدار remaining را ببینید؛ `update.token_env: GITHUB_TOKEN` را تنظیم کنید یا تا زمان reset صبر کنید |

---

## ۱۲. کتابچه بازیابی (Recovery Runbook)

1. **آرام‌سازی:** در صورت شک، `automation emergency-stop` را فعال کنید. پایش و گزارش‌گیری ادامه می‌یابد.
2. **ارزیابی:** `clivpn automation status`، `clivpn incidents list`، `clivpn remediate status`، `clivpn n8n outbox`.
3. **بازگشت تغییر اخیر:** `clivpn automation rollback <OPERATION_ID>` (بازگشت دستی حتی در حالت توقف هم مجاز است).
4. **بازیابی تغییر پنل:** `clivpn remediate rollback <REF>`؛ فقط پس از تایید وضعیت remote.
5. **آزمون سلامت:** `clivpn doctor`، `clivpn dns verify`، `clivpn status --json`.
6. **حذف توقف اضطراری:** فقط پس از تایید، با acknowledgement صریح.
7. **گزارش:** خروجی `clivpn incidents supervise <ID>` و `clivpn learning summary` را برای تحلیل بعدی نگه دارید.

اگر دیتابیس خراب است: سرویس را متوقف کنید، فایل‌های `-wal` و `-shm` را کنار بگذارید، از پشتیبان بازیابی کنید، کلید اسنپ‌شات را در جای اصلی قرار دهید و سرویس را بالا بیاورید.

---

## ۱۳. امنیت

- توکن‌ها و کلیدها: `0600`، مالک سرویس، بدون commit.
- دیتابیس: در این نسخه دسترسی فایل در زمان باز شدن به `0600` محدود می‌شود؛ پوشه والد را هم محدود کنید.
- محدوده DNS: `allowed_zones` را هرگز به `*` گسترش ندهید؛ `allow_wildcard_perms` همیشه false است.
- AI: فقط داده تجمیعی و ناشناس می‌فرستد؛ خروجی هرگز مجوز تغییر نیست.
- callbackهای n8n: امضای HMAC + timestamp + nonce؛ callback بدون امضا پذیرفته نمی‌شود.
- inbound محافظت‌شده: تا برداشتن دستی protection، هیچ تغییر خودکاری انجام نمی‌شود.
- اسنپ‌شات DNS: AES-256-GCM؛ کلید را جدا از دیتابیس و با پشتیبان نگه دارید.
- در چاپ/ارسال لاگ‌ها، IP خام، UUID مشتری، لینک اشتراک و توکن را حذف کنید.

---

## ۱۴. محدودیت‌های صادقانه

- این نسخه با mock و آزمون‌های واحد/یکپارچه تایید شده است؛ در این محیط هیچ شاهد میدانی از ISPهای ایران (TCI، Irancell، MCI، Shatel) وجود ندارد.
- هیچ ادعایی درباره حداکثر سرعت کاربر، بدون قطعی، یا بهبود واقعی DPI بدون اندازه‌گیری میدانی معتبر مطرح نمی‌شود.
- آزمون `-race` کامل روی لینوکس، یکپارچه‌سازی واقعی n8n و آزمایشگاه واقعی Xray/sing-box در این محیط تایید شدند؛ تداوم سبز بودن آن‌ها در CI لینوکس الزامی است.
- آزمون نصب شبیه‌سازی‌شده روی Ubuntu 24.04 تایید شد؛ نصب روی سرور Debian/Ubuntu واقعی با systemd هنوز انجام نشده است.

**نتیجه: صفحه کنترل در محیط شبیه‌سازی تایید شده است؛ آماده برای تولید (production) نیست تا زمانی که شواهد میدانی و CI لینوکس تکمیل شود.**
