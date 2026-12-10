# گزارش پذیرش فاز ۱۱ — هوش کارایی پیوسته و قابلیت‌اطمینان حلقه‌بسته

- **نسخه پایه**: `v1.12.5` (`70860a628917af643113e882f2918a42c0031678`)
- **تاریخ ارزیابی**: ۱۰ دسامبر ۲۰۲۶
- **قاعده شواهد**: نتیجه سبز در CI یا اجرای n8n به‌تنهایی «بهبود کارایی کاربر نهایی» اثبات‌شده نیست. هر ردیف زیر فقط همان چیزی را ادعا می‌کند که اندازه‌گیری یا آزمون مستقل آن را پشتیبانی می‌کند.

## خلاصه وضعیت

| # | زیرسیستم | وضعیت | شاهد |
| :-- | :--- | :--- | :--- |
| ۱ | ممیزی جامع پایه (۱۱.۰) | ✅ PASS | `docs/phase11/baseline-audit.md` — شش‌دسته‌بندی توانایی، مسیر چرخه خرابی، شکاف‌های واقعی |
| ۲ | یکپارچگی شواهد و گزارش (۱۱.۱) | ✅ PASS | `TestPhase11_1_UnifiedEvidenceAndReportingIntegrity` |
| ۳ | موتور پیوسته حادثه قابلیت‌اطمینان (۱۱.۲) | ✅ PASS | `TestPhase11_2_*` (هیسترزیس، بقای restart، شواهد غایب، UDP-only، تفکیک دامنه، ماندگاری SQLite) |
| ۴ | اعتبارسنجی مستقل کارایی (۱۱.۳) | ✅ PASS | `TestPhase11_3_*` (میدان/آزمایشگاه، دامنه نامحدود، میزبان اشباع، شواهد کهنه/ناقص، پسرفت) |
| ۵ | ناظر ساختاریافته AI (۱۱.۴) | ✅ PASS (مشورتی) | `TestPhase11_4_*` (کاهش قطعی در خطای ارائه‌دهنده، dedup، سقف هر اپیزود، opt-in صریح) |
| ۶ | مدیریت حلقه‌بسته کنترل‌شده (۱۱.۵) | ✅ PASS (بدون فعال‌سازی خودکار) | `TestPhase11_5_*` (مالکیت، مجوز، allowlist، شواهد تازه، راستی‌آزما، اقدام دلخواه) |
| ۷ | حافظه تصمیم پیوسته (۱۱.۶) | ✅ PASS | `TestPhase11_6_*` (پیشنهادی در برابر تاییدشده، سرکوب اقدام ردشده) |
| ۸ | مرکز کنترل تلگرام (۱۱.۷) | ✅ PASS (نمایش با Bot API شبیه‌سازی‌شده) | `TestPhase11_7_ControlCenterReportsAvailabilityHonestly` |
| ۹ | پذیرش انتها‌به‌انتها با فیکسچر کنترل‌شده (۱۱.۸) | ✅ PASS | `TestPhase11_8_EndToEndAcceptance` (۱۱ سناریو) |
| ۱۰ | آزمون‌های واحد Linux | ✅ PASS | `go test ./...` |
| ۱۱ | آزمون‌های Race | ✅ PASS | `go test -race ./...` |
| ۱۲ | Vet و Build | ✅ PASS | `go vet ./...` ، `go build ./...` |
| ۱۳ | یکپارچه‌سازی واقعی n8n | ⛔ BLOCKED | Docker در محیط Linux آزمون ادغام نشده است (داکر روی میزبان ویندوز است و زنجیره Go در WSL) |
| ۱۴ | اعتبارسنجی رانتایم ایزوله آزمایشگاه | ⛔ BLOCKED | همان محدودیت Docker؛ نیازمند اجرا در محیط CI لینوکسی با Docker |
| ۱۵ | شواهد میدانی ISPهای ایران | ⛔ BLOCKED | صفر عامل ثبت‌نام‌شده (`TCI`/`Irancell`/`MCI`/`Shatel`) |
| ۱۶ | 3x-ui و Cloudflare زنده | ⛔ BLOCKED | بدون اعتبارنامه/دسترسی زنده در این محیط |
| ۱۷ | Telegram Bot API زنده | ⛔ BLOCKED | توکن زنده برای اعتبارسنجی این محیط تنظیم نشده است |
| ۱۸ | دقت/تاخیر واقعی ارائه‌دهنده AI | ⛔ BLOCKED | ارائه‌دهنده واقعی در این محیط پیکربندی نشده است |

**نتیجه کلی: ۱۲ PASS، صفر FAIL، ۶ BLOCKED با دلیل مستند.** هیچ زیرسیستم BLOCKED به‌عنوان PASS ارائه نشده است.

## آنچه در کد تغییر کرد

### ۱۱.۱ — یکپارچگی شواهد
- تطبیق هویت Digital Twin نامعین با ردیف‌های Collector محلی با provenance `observed_local_unattributed` بدون اختراع مالکیت (`internal/storage/attribution.go`).
- هدف ناشناخته دیگر به `speed` تبدیل نمی‌شود؛ throughput منفعل با برچسب `observed_passive_demand` و `MaxSpeedClaimed=false` ارائه می‌شود.
- متریک غایب در پنجره تازه `missing` است و فقط شواهد کهنه `stale`؛ مقدار صفر واقعی همچنان `measured` می‌ماند (`summarizeDistribution`).
- TCP retransmission از کیفیت UDP جدا شد؛ cohort صرفاً UDP برای retransmission مقدار `unsupported` می‌گیرد.
- اتصال‌های زودهنگام رها‌شده در اعتماد هدف و caveatها اثر می‌گذارند.
- حکم `verified_best` فقط با شواهد کامل ممکن است (`CompareInboundsForObjectiveWithVerdict`).
- تازگی ظرفیت به‌ازای هر گره و هر متریک (`MetricFreshness`).
- همگام‌سازی داخلی گراف دیگر «تغییر دستی مشکوک» علامت نمی‌خورد (`DriftOriginInternalReconcile`).

### ۱۱.۲ — موتور پیوسته
- ۱۱ نوع سیگنال: پسرفت تأخیر، jitter، loss، افت موفقیت، قطع زودهنگام، اشباع منبع، دسترس‌پذیری، DNS، TLS، تلهمتری غایب/کهنه.
- baseline میانه تاریخی از پنجره‌های قابل‌مقایسه، حداقل شواهد، آستانه‌های ماندگاری و هیسترزیس چهارحالته.
- حالت‌ها در جدول `reliability_detector_state` ذخیره می‌شوند و restart آن‌ها را صفر نمی‌کند.
- دامنه خطا: `network_path` | `local_host_pressure` | `software_failure` | `measurement_artifact` | `unknown`؛ هیچ‌کدام علت قطعی اعلام نمی‌شود (`Causality=not_established`).
- چرخه زنده اکنون نمونه‌های probe ذخیره‌شده را به‌عنوان منبع مستقل دوم به classifier می‌دهد؛ تک‌probe قبلی دیگر تنها شاهد نیست.

### ۱۱.۳ تا ۱۱.۶
- `VerifyPerformanceImprovement`: تفکیک آزمایشگاه/میدان، الزام scope صریح، سقف ترافیک آزمون (نه محدودیت ترافیک تولید)، محافظت از بار اضافی، رد شواهد کهنه، مقایسه فقط متریک‌های اندازه‌گیری‌شده.
- `ValidateProductionMutation`: مسدودسازی بدون مالکیت منبع، مجوز اپراتور، allowlist، شواهد تازه، راستی‌آزمای مستقل، و نوع اقدام از پیش تعریف‌شده.
- `Supervise` اکنون بودجه را با کلید اپیزود مصرف می‌کند (قبلاً کلید خالی بود و سقف هر اپیزود دور زده می‌شد).
- `decision_memory`: ستون‌های `incident_id`, `diagnosis_id`, `authorization_ref`, `improvement_state`, `outcome_verified`, `rollback_verified`؛ موفقیت DNS هرگز «بهبود تاییدشده» ثبت نمی‌شود.

### ۱۱.۷
- نمای «مرکز کنترل پیوسته فاز ۱۱» (`auto:phase11`) با یازده بخش: پایش، حوادث فعال، کیفیت/تازگی شواهد، کارایی، تشخیص AI، دامنه مجاز، طرح‌های در انتظار، آزمایشگاه/میدان، تاریخچه اجرا/بازگشت، حافظه تصمیم، توقف اضطراری.
- توابع در دسترس‌نبوده با `BLOCKED`/«خواندن ناموفق»/«موجود نیست» نمایش داده می‌شوند، نه به‌عنوان عملیاتی.

## حفظ قیدهای ایمنی

- حالت پیش‌فرض `shadow` و `auto_apply=false` بدون تغییر باقی ماند.
- هیچ تغییر خودکار روی تولید فعال نشد؛ `controlled_auto` هنوز به مجوز اپراتور، safety guard، allowlist، مالکیت و راستی‌آزمای مستقل نیاز دارد.
- AI فقط مشورتی است (`CanAuthorizeMutation=false`) و هیچ فرمان shell یا پیکربندی دلخواهی اجرا نمی‌کند.
- هیچ استقرار یا انتشار نسخه‌ای انجام نشد.

## دستورهای دقیق اعتبارسنجی اپراتور

```bash
# محیط Linux (WSL) با زنجیره Go
wsl -d clivpn-linux -- bash -lc "cd /mnt/d/project/clivpn && /opt/golatest/bin/go vet ./..."
wsl -d clivpn-linux -- bash -lc "cd /mnt/d/project/clivpn && /opt/golatest/bin/go build ./..."
wsl -d clivpn-linux -- bash -lc "cd /mnt/d/project/clivpn && /opt/golatest/bin/go test ./..."
wsl -d clivpn-linux -- bash -lc "cd /mnt/d/project/clivpn && /opt/golatest/bin/go test -race ./..."

# آزمون‌های فاز ۱۱
wsl -d clivpn-linux -- bash -lc "cd /mnt/d/project/clivpn && /opt/golatest/bin/go test ./internal/automation/ -run 'TestPhase11_' -v"
wsl -d clivpn-linux -- bash -lc "cd /mnt/d/project/clivpn && /opt/golatest/bin/go test ./internal/tgbot/ -run 'TestPhase11_7' -v"

# فقط در محیطی که Docker داخل Linux ادغام شده است:
wsl -d clivpn-linux -- bash -lc "cd /mnt/d/project/clivpn && /opt/golatest/bin/go test -tags=n8nintegration ./internal/automation/ -run TestRealSelfHostedN8NIntegration -v"
wsl -d clivpn-linux -- bash -lc "cd /mnt/d/project/clivpn && /opt/golatest/bin/go test -tags=labruntime ./internal/lab/... -v"

# CLI اپراتور
clivpn automation status
clivpn incidents list
clivpn incidents supervise --incident INC_ID
clivpn learning summary
clivpn ai-analyze
clivpn dns status
clivpn n8n status

# تلگرام: /autopilot → «🛰️ مرکز کنترل پیوسته فاز ۱۱»
# توقف اضطراری: /emergency یا /stop (آزادسازی با تایید صریح)
```

## محدودیت‌های صادقانه

- ادعای بهبود کارایی کاربر نهایی بدون شواهد میدانی تازه و نماینده ممنوع است؛ در این محیط هیچ عامل ISP میدانی وجود ندارد.
- یکپارچه‌سازی واقعی n8n و رانتایم ایزوله آزمایشگاه به Docker لینوکسی نیاز دارند که در این محیط در دسترس نیست؛ در CI لینوکسی باید اجرا و نتیجه ثبت شود.
- خروجی AI مشورتی است و دقت آن با ارائه‌دهنده واقعی باید جداگانه سنجیده شود.
