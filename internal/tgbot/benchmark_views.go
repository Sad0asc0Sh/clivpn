package tgbot

import (
	"context"
	"fmt"
	"html"
	"sort"
	"strings"
	"time"

	"clivpn/internal/benchmark"
	"clivpn/internal/benchmark/aggregate"
	"clivpn/internal/benchmark/evidence"
	"clivpn/internal/optimizer"
	"clivpn/internal/storage"
)

func benchmarkSubmenuKeyboard(language string) *InlineKeyboardMarkup {
	if language == "en" {
		return &InlineKeyboardMarkup{InlineKeyboard: [][]InlineKeyboardButton{
			{button("🤖 Agent status", "bench:agents"), button("📡 ISP coverage", "bench:coverage")},
			{button("⬇️⬆️ Download & Upload", "bench:speed"), button("🎮 Gaming quality", "bench:gaming")},
			{button("🛡️ Data validity", "bench:validity"), button("📜 Test history", "bench:history")},
			{button("📊 Per-Inbound Quality", "perf:list:0"), button("🖥️ Node Capacity", "perf:nodes")},
			{button("📊 Resource usage", "bench:resources"), button("🛑 Stop active tests", "bench:stop_confirm")},
			{button("🧬 Capability Registry & Lab", "m3:menu")},
			{button("🏠 Main menu", "menu")},
		}}
	}
	return &InlineKeyboardMarkup{InlineKeyboard: [][]InlineKeyboardButton{
		{button("🤖 وضعیت آزمایشگرها", "bench:agents"), button("📡 پوشش اندازه‌گیری اپراتورها", "bench:coverage")},
		{button("⬇️⬆️ کیفیت دانلود و آپلود", "bench:speed"), button("🎮 کیفیت Gaming", "bench:gaming")},
		{button("🛡️ اعتبار داده‌ها", "bench:validity"), button("📜 تاریخچه آزمایش‌ها", "bench:history")},
		{button("📊 کیفیت هر اینباند", "perf:list:0"), button("🖥️ ظرفیت و منابع", "perf:nodes")},
		{button("📊 مصرف منابع آزمایش‌ها", "bench:resources"), button("🛑 توقف آزمایش‌های فعال", "bench:stop_confirm")},
		{button("🧬 قابلیت‌ها و آزمایشگاه", "m3:menu")},
		{button("🏠 منوی اصلی", "menu")},
	}}
}

func benchmarkBackKeyboard(language, refresh string) *InlineKeyboardMarkup {
	return &InlineKeyboardMarkup{InlineKeyboard: [][]InlineKeyboardButton{
		{
			button(localized(language, "🧪 منوی اندازه‌گیری", "🧪 Benchmark menu"), "bench:menu"),
			button(localized(language, "♻️ بروزرسانی", "♻️ Refresh"), refresh),
		},
		{button(localized(language, "🏠 منوی اصلی", "🏠 Main menu"), "menu")},
	}}
}

func (b *Bot) handleBenchmarkCallback(ctx context.Context, chatID int64, messageID int, data string) error {
	var (
		text     string
		keyboard *InlineKeyboardMarkup
		err      error
	)
	switch data {
	case "bench:menu":
		text, keyboard, err = b.benchMenuView(ctx)
	case "bench:agents":
		text, keyboard, err = b.benchAgentsView(ctx)
	case "bench:coverage":
		text, keyboard, err = b.benchCoverageView(ctx)
	case "bench:speed":
		text, keyboard, err = b.benchSpeedView(ctx)
	case "bench:gaming":
		text, keyboard, err = b.benchGamingView(ctx)
	case "bench:validity":
		text, keyboard, err = b.benchValidityView(ctx)
	case "bench:history":
		text, keyboard, err = b.benchHistoryView(ctx)
	case "bench:resources":
		text, keyboard, err = b.benchResourcesView(ctx)
	case "bench:stop_confirm":
		text, keyboard, err = b.benchStopConfirmView()
	case "bench:stop_exec":
		text, keyboard, err = b.benchStopExecView(chatID)
	default:
		err = fmt.Errorf("unknown benchmark callback %q", data)
	}
	return b.reply(ctx, chatID, messageID, text, keyboard, err)
}

func (b *Bot) loadCurrentAggregates() ([]aggregate.Aggregate, error) {
	if b.deps.Store == nil {
		return nil, fmt.Errorf("panel store is unavailable")
	}
	now := time.Now().UTC()
	aggs, err := evidence.LoadAggregates(b.deps.Store, storage.BenchmarkAggregateFilter{IncludeExpired: true}, now)
	if err == nil && len(aggs) > 0 {
		return aggs, nil
	}
	return evidence.RefreshAggregates(b.deps.Store, aggregate.DefaultOptions(), now)
}

func (b *Bot) benchMenuView(_ context.Context) (string, *InlineKeyboardMarkup, error) {
	if b.deps.Store == nil {
		return "", nil, fmt.Errorf("panel store is unavailable")
	}
	pausedVal, err := b.deps.Store.Setting("benchmark_paused")
	if err != nil {
		return "", nil, fmt.Errorf("read benchmark pause state: %w", err)
	}
	paused := strings.TrimSpace(pausedVal) == "1"
	agents, err := b.deps.Store.ListBenchmarkAgents()
	if err != nil {
		return "", nil, fmt.Errorf("read benchmark agents: %w", err)
	}
	activeJobs, err := b.deps.Store.ActiveBenchmarkJobs()
	if err != nil {
		return "", nil, fmt.Errorf("read active benchmark jobs: %w", err)
	}
	var sb strings.Builder
	if b.cfg.Language == "en" {
		sb.WriteString("<b>🧪 CLIVPN Active Measurement Foundation (Read-Only)</b>\n\n")
		fmt.Fprintf(&sb, "Benchmark subsystem enabled: <b>%s</b> | Scheduler: <b>%s</b>\n",
			localizeYesNo("en", b.deps.BenchmarkConfig.Enabled), localizeYesNo("en", b.deps.BenchmarkConfig.Scheduler.Enabled))
		fmt.Fprintf(&sb, "Paused: <b>%s</b> | Registered agents: <b>%d</b> | Active jobs: <b>%d</b>\n",
			localizeYesNo("en", paused), len(agents), len(activeJobs))
		sb.WriteString("Production auto-apply: <b>no</b> (read-only evidence only)\n")
	} else {
		sb.WriteString("<b>🧪 سامانه اندازه‌گیری هوشمند (حالت فقط‌خواندنی)</b>\n\n")
		fmt.Fprintf(&sb, "زیرسیستم آزمایش فعال: <b>%s</b> | زمان‌بند خودکار: <b>%s</b>\n",
			localizeYesNo("fa", b.deps.BenchmarkConfig.Enabled), localizeYesNo("fa", b.deps.BenchmarkConfig.Scheduler.Enabled))
		fmt.Fprintf(&sb, "توقف دستی: <b>%s</b> | آزمایشگرهای ثبت‌شده: <b>%d</b> | کارهای فعال: <b>%d</b>\n",
			localizeYesNo("fa", paused), len(agents), len(activeJobs))
		sb.WriteString("تغییر خودکار اینباندهای تولیدی: <b>خیر</b> (صرفاً جمع‌آوری شواهد)\n")
	}
	return sb.String(), benchmarkSubmenuKeyboard(b.cfg.Language), nil
}

// 1. وضعیت آزمایشگرها
func (b *Bot) benchAgentsView(_ context.Context) (string, *InlineKeyboardMarkup, error) {
	if b.deps.Store == nil {
		return "", nil, fmt.Errorf("panel store is unavailable")
	}
	agents, err := b.deps.Store.ListBenchmarkAgents()
	if err != nil {
		return "", nil, err
	}
	var sb strings.Builder
	sb.WriteString("<b>🤖 وضعیت آزمایشگرها</b>\n\n")
	if len(agents) == 0 {
		sb.WriteString("هیچ آزمایشگر میدانی (Benchmark Agent) ثبت نشده است.\n")
		sb.WriteString("وضعیت پوشش اپراتورهای واقعی: " + missingMeasurementFA + "\n")
		return sb.String(), benchmarkBackKeyboard(b.cfg.Language, "bench:agents"), nil
	}
	for _, a := range agents {
		hb := "هرگز"
		if !a.LastHeartbeat.IsZero() {
			hb = a.LastHeartbeat.UTC().Format("2006-01-02 15:04 UTC")
		}
		obsISP := a.ObservedISP
		if obsISP == "" {
			obsISP = "نامشخص"
		}
		fmt.Fprintf(&sb, "• <code>%s</code> (%s) — <b>%s</b>\n",
			html.EscapeString(a.AgentID), html.EscapeString(a.Name), html.EscapeString(a.EnrollmentStatus))
		fmt.Fprintf(&sb, "  ISP موردانتظار: %s | ISP مشاهده‌شده: %s (AS%d)\n",
			html.EscapeString(a.ExpectedISP), html.EscapeString(obsISP), a.ObservedASN)
		fmt.Fprintf(&sb, "  دسترسی: <code>%s</code> (تاییدشده: %s) | منطقه: %s | آخرین تپش: %s\n",
			html.EscapeString(a.AccessType), localizeYesNo(b.cfg.Language, a.AccessTypeVerified), html.EscapeString(a.Region), hb)
		if !a.RevokedAt.IsZero() {
			fmt.Fprintf(&sb, "  ⛔ لغو اعتبار: %s (%s)\n", a.RevokedAt.UTC().Format(time.RFC3339), html.EscapeString(a.RevokedReason))
		}
	}
	return sb.String(), benchmarkBackKeyboard(b.cfg.Language, "bench:agents"), nil
}

// 2. پوشش اندازه‌گیری اپراتورها
func (b *Bot) benchCoverageView(_ context.Context) (string, *InlineKeyboardMarkup, error) {
	now := time.Now().UTC()
	aggs, err := b.loadCurrentAggregates()
	if err != nil {
		return "", nil, err
	}
	covs := aggregate.BuildISPCoverage(aggs, now)
	var sb strings.Builder
	sb.WriteString("<b>📡 پوشش اندازه‌گیری اپراتورها</b>\n\n")
	for _, c := range covs {
		sb.WriteString(html.EscapeString(localizeRawText(b.cfg.Language, evidence.FormatISPReportFA(c))))
		sb.WriteString("\n────────────\n")
	}
	return sb.String(), benchmarkBackKeyboard(b.cfg.Language, "bench:coverage"), nil
}

// 3. کیفیت دانلود و آپلود
func (b *Bot) benchSpeedView(_ context.Context) (string, *InlineKeyboardMarkup, error) {
	now := time.Now().UTC()
	aggs, err := b.loadCurrentAggregates()
	if err != nil {
		return "", nil, err
	}
	inbs, err := b.deps.Store.Inbounds()
	if err != nil {
		return "", nil, fmt.Errorf("read inbounds: %w", err)
	}
	evItems := evidence.BuildPurposeEvidence(aggs, inbs, now)

	var sb strings.Builder
	sb.WriteString("<b>⬇️⬆️ کیفیت دانلود و آپلود (AIO Speed Shadow)</b>\n")
	sb.WriteString("تاکید: صرفاً گودپوت کاربردی تاییدشده (Mbps)؛ جریمه کاذب مسافت جغرافیایی اعمال نمی‌شود و اعمال خودکار غیرفعال است.\n\n")

	var activeAggs []aggregate.Aggregate
	for _, a := range aggs {
		if a.Key.EvidenceSource == benchmark.SourceActiveBenchmark {
			activeAggs = append(activeAggs, a)
		}
	}
	if len(activeAggs) == 0 {
		sb.WriteString(missingMeasurementFA + " (شواهد فعال دانلود/آپلود ثبت نشده است).\n")
		return sb.String(), benchmarkBackKeyboard(b.cfg.Language, "bench:speed"), nil
	}
	for _, a := range activeAggs {
		dlStr := missingMeasurementFA
		if a.DownloadMbps.State == optimizer.MetricMeasured {
			dlStr = fmt.Sprintf("%.2f Mbps (IQR=%.2f, n=%d)", a.DownloadMbps.Median, a.DownloadMbps.IQR, a.DownloadMbps.Count)
		}
		ulStr := missingMeasurementFA
		if a.UploadMbps.State == optimizer.MetricMeasured {
			ulStr = fmt.Sprintf("%.2f Mbps (IQR=%.2f, n=%d)", a.UploadMbps.Median, a.UploadMbps.IQR, a.UploadMbps.Count)
		}
		fmt.Fprintf(&sb, "• <b>%s</b> | <code>%s#%d</code> (%s)\n",
			html.EscapeString(a.Key.ISPFamily), html.EscapeString(a.Key.NodeID), a.Key.InboundID, html.EscapeString(localizeCoverageStatus(b.cfg.Language, string(a.CoverageStatus))))
		fmt.Fprintf(&sb, "  DL میانه: %s\n  UL میانه: %s\n  تلاش=%d | عامل مستقل=%d | پنجره=%d | کیفیت=%s\n",
			dlStr, ulStr, a.TotalAttempts, a.IndependentAgents, a.IndependentWindows, html.EscapeString(localizeCoverageStatus(b.cfg.Language, a.EvidenceQuality)))
	}
	for _, code := range []string{"IR", "MO", "MCL", "SH"} {
		grp := optimizer.PreviewPurposeEvidence(code, evItems, optimizer.DefaultPurposeEvidencePolicy())
		if len(grp.Speed) > 0 && grp.Speed[0].Eligible {
			fmt.Fprintf(&sb, "\n🏆 پیش‌نمایش Speed (%s): <code>%s</code> (امتیاز %.2f)\n",
				code, html.EscapeString(grp.Speed[0].DisplayTitle), grp.Speed[0].Score)
		}
	}
	return sb.String(), benchmarkBackKeyboard(b.cfg.Language, "bench:speed"), nil
}

// 4. کیفیت Gaming
func (b *Bot) benchGamingView(_ context.Context) (string, *InlineKeyboardMarkup, error) {
	aggs, err := b.loadCurrentAggregates()
	if err != nil {
		return "", nil, err
	}
	var sb strings.Builder
	sb.WriteString("<b>🎮 کیفیت Gaming (RTT / P95 / جیتر IPDV)</b>\n")
	sb.WriteString("توضیح: جیتر از تفاوت متوالی IPDV محاسبه می‌شود (هرگز P95-P50 نیست) و مقاصد متفاوت با هم مقایسه نمی‌شوند.\n\n")

	shown := 0
	for _, a := range aggs {
		if a.Key.EvidenceSource != benchmark.SourceActiveBenchmark {
			continue
		}
		shown++
		p50 := missingMeasurementFA
		if a.RTTP50Ms.State == optimizer.MetricMeasured {
			p50 = fmt.Sprintf("%.1f ms", a.RTTP50Ms.Median)
		}
		p95 := missingMeasurementFA
		if a.RTTP95Ms.State == optimizer.MetricMeasured {
			p95 = fmt.Sprintf("%.1f ms", a.RTTP95Ms.Median)
		}
		jit := missingMeasurementFA
		if a.JitterMs.State == optimizer.MetricMeasured {
			jit = fmt.Sprintf("%.2f ms (IPDV)", a.JitterMs.Median)
		}
		loss := localizeCoverageStatus(b.cfg.Language, string(a.PacketLossRate.State))
		if a.PacketLossRate.State == optimizer.MetricMeasured {
			loss = fmt.Sprintf("%.2f%%", a.PacketLossRate.Median*100)
		}
		fmt.Fprintf(&sb, "• <b>%s</b> | مقصد: <code>%s</code> | مسیر: <code>%s#%d</code>\n",
			html.EscapeString(a.Key.ISPFamily), html.EscapeString(a.Key.EndpointID), html.EscapeString(a.Key.NodeID), a.Key.InboundID)
		fmt.Fprintf(&sb, "  P50: %s | P95: %s | جیتر: %s | Packet Loss: <b>%s</b>\n",
			p50, p95, jit, html.EscapeString(loss))
	}
	if shown == 0 {
		sb.WriteString(missingMeasurementFA + " (اندازه‌گیری فعالی برای Gaming ثبت نشده است).\n")
	}
	return sb.String(), benchmarkBackKeyboard(b.cfg.Language, "bench:gaming"), nil
}

// 5. اعتبار داده‌ها
func (b *Bot) benchValidityView(_ context.Context) (string, *InlineKeyboardMarkup, error) {
	if b.deps.Store == nil {
		return "", nil, fmt.Errorf("panel store is unavailable")
	}
	now := time.Now().UTC()
	rows, err := b.deps.Store.QueryBenchmarkResults(storage.BenchmarkResultFilter{IncludeInvalidated: true, Limit: 2000})
	if err != nil {
		return "", nil, err
	}
	var validCnt, flaggedCnt, rejectedCnt, invalidCnt, nonOpCnt, foreignCnt, staleCnt int
	flagCounts := map[string]int{}
	for _, r := range rows {
		if r.Invalidated {
			invalidCnt++
		}
		switch r.ValidationStatus {
		case benchmark.ValidationValid:
			validCnt++
		case benchmark.ValidationFlagged:
			flaggedCnt++
		case benchmark.ValidationRejected:
			rejectedCnt++
		}
		if !benchmark.EvidenceSource(r.EvidenceSource).IsOperationalEligible() {
			nonOpCnt++
		}
		if !r.MeasuredAt.IsZero() && now.Sub(r.MeasuredAt) > 24*time.Hour {
			staleCnt++
		}
		for _, fl := range r.ValidationFlags {
			flagCounts[fl]++
			if strings.HasPrefix(fl, "foreign_vps") {
				foreignCnt++
			}
		}
	}
	var sb strings.Builder
	sb.WriteString("<b>🛡️ اعتبار داده‌ها و سلامت شواهد</b>\n\n")
	fmt.Fprintf(&sb, "کل رکوردهای ثبت‌شده: <b>%d</b>\n", len(rows))
	fmt.Fprintf(&sb, "• معتبر: <b>%d</b>\n", validCnt)
	fmt.Fprintf(&sb, "• نیازمند بررسی: <b>%d</b>\n", flaggedCnt)
	fmt.Fprintf(&sb, "• نامعتبر / ردشده: <b>%d</b>\n", rejectedCnt)
	fmt.Fprintf(&sb, "• ابطال‌شده دستی: <b>%d</b>\n", invalidCnt)
	fmt.Fprintf(&sb, "• غیرعملیاتی (مصنوعی/تست/غیرفعال): <b>%d</b>\n", nonOpCnt)
	fmt.Fprintf(&sb, "• سرور خارجی/VPS: <b>%d</b>\n", foreignCnt)
	fmt.Fprintf(&sb, "• منقضی (&gt;24h): <b>%d</b>\n", staleCnt)
	if len(flagCounts) > 0 {
		sb.WriteString("\n<b>پرچم‌های ثبت‌شده:</b>\n")
		keys := make([]string, 0, len(flagCounts))
		for fl := range flagCounts {
			keys = append(keys, fl)
		}
		sort.Strings(keys)
		for _, fl := range keys {
			fmt.Fprintf(&sb, "• %s: %d\n", html.EscapeString(localizeRawText(b.cfg.Language, fl)), flagCounts[fl])
		}
	}
	return sb.String(), benchmarkBackKeyboard(b.cfg.Language, "bench:validity"), nil
}

// 6. تاریخچه آزمایش‌ها
func (b *Bot) benchHistoryView(_ context.Context) (string, *InlineKeyboardMarkup, error) {
	if b.deps.Store == nil {
		return "", nil, fmt.Errorf("panel store is unavailable")
	}
	jobs, err := b.deps.Store.ListBenchmarkJobs(15)
	if err != nil {
		return "", nil, err
	}
	var sb strings.Builder
	sb.WriteString("<b>📜 تاریخچه آزمایش‌ها (۱۵ مورد اخیر)</b>\n\n")
	if len(jobs) == 0 {
		sb.WriteString("هیچ کار آزمایشی ثبت نشده است.\n")
		return sb.String(), benchmarkBackKeyboard(b.cfg.Language, "bench:history"), nil
	}
	for _, j := range jobs {
		fmt.Fprintf(&sb, "• <code>%s</code> | <b>%s</b> | نوع=%s\n",
			html.EscapeString(j.JobID), html.EscapeString(j.State), html.EscapeString(j.JobKind))
		fmt.Fprintf(&sb, "  عامل: <code>%s</code> | مقصد: <code>%s</code> | حجم: %d/%d بایت\n",
			html.EscapeString(j.AgentID), html.EscapeString(j.EndpointID), j.BytesUsed, j.ByteBudget)
	}
	return sb.String(), benchmarkBackKeyboard(b.cfg.Language, "bench:history"), nil
}

// 7. مصرف منابع آزمایش‌ها
func (b *Bot) benchResourcesView(_ context.Context) (string, *InlineKeyboardMarkup, error) {
	if b.deps.Store == nil {
		return "", nil, fmt.Errorf("panel store is unavailable")
	}
	now := time.Now().UTC()
	used24h, err := b.deps.Store.BenchmarkBytesUsedSince("", "", now.Add(-24*time.Hour))
	if err != nil {
		return "", nil, err
	}
	activeJobs, err := b.deps.Store.ActiveBenchmarkJobs()
	if err != nil {
		return "", nil, fmt.Errorf("read active benchmark jobs: %w", err)
	}
	pausedVal, err := b.deps.Store.Setting("benchmark_paused")
	if err != nil {
		return "", nil, fmt.Errorf("read benchmark pause state: %w", err)
	}
	globalMB := b.deps.BenchmarkConfig.Scheduler.GlobalDailyMB
	if globalMB <= 0 {
		globalMB = 2048
	}
	retDays := b.deps.BenchmarkConfig.RetentionDays
	if retDays <= 0 {
		retDays = 30
	}
	var sb strings.Builder
	sb.WriteString("<b>📊 مصرف منابع آزمایش‌ها</b>\n\n")
	fmt.Fprintf(&sb, "مصرف ۲۴ ساعت اخیر (سراسری): <b>%.2f MB</b> از سقف <b>%d MB</b>\n",
		float64(used24h)/(1024*1024), globalMB)
	fmt.Fprintf(&sb, "کارهای فعال/در صف: <b>%d</b>\n", len(activeJobs))
	fmt.Fprintf(&sb, "سقف همزمانی سراسری/آزمایشگر/مقصد: %d / %d / %d\n",
		b.deps.BenchmarkConfig.Scheduler.MaxConcurrentGlobal,
		b.deps.BenchmarkConfig.Scheduler.MaxConcurrentPerAgent,
		b.deps.BenchmarkConfig.Scheduler.MaxConcurrentPerEndpoint)
	fmt.Fprintf(&sb, "وضعیت توقف (Pause): <b>%s</b> | نگهداری داده: <b>%d روز</b>\n",
		localizeYesNo(b.cfg.Language, strings.TrimSpace(pausedVal) == "1"), retDays)
	return sb.String(), benchmarkBackKeyboard(b.cfg.Language, "bench:resources"), nil
}

// 8. توقف آزمایش‌های فعال
func (b *Bot) benchStopConfirmView() (string, *InlineKeyboardMarkup, error) {
	text := "<b>🛑 توقف آزمایش‌های فعال</b>\n\n" +
		"آیا مطمئن هستید؟ زمان‌بند آزمایش‌ها متوقف (Pause) و تمام کارهای pending/leased/running لغو می‌شوند.\n" +
		"این عملیات هیچ اینباند تولیدی، کاربر یا DNS را تغییر نمی‌دهد."
	kb := &InlineKeyboardMarkup{InlineKeyboard: [][]InlineKeyboardButton{
		{
			button("✅ تایید توقف آزمایش‌ها", "bench:stop_exec"),
			button("↩️ انصراف", "bench:menu"),
		},
	}}
	return text, kb, nil
}

func (b *Bot) benchStopExecView(chatID int64) (string, *InlineKeyboardMarkup, error) {
	if b.deps.Store == nil {
		return "", nil, fmt.Errorf("panel store is unavailable")
	}
	operator := fmt.Sprintf("telegram:%d", chatID)
	reason := "manual emergency stop from Telegram admin panel"
	var stopped int
	var err error
	if b.deps.BenchmarkStop != nil {
		stopped, err = b.deps.BenchmarkStop(operator, reason)
	} else {
		if err = b.deps.Store.SetSetting("benchmark_paused", "1"); err == nil {
			var n int64
			n, err = b.deps.Store.CancelActiveBenchmarkJobs(operator+": "+reason, time.Now().UTC())
			stopped = int(n)
		}
	}
	if err != nil {
		return "", nil, err
	}
	text := fmt.Sprintf("<b>🛑 توقف آزمایش‌های فعال انجام شد</b>\n\n"+
		"زمان‌بند آزمایش‌ها Pause شد و <b>%d</b> کار فعال لغو گردید.\n"+
		"اینباندهای تولیدی بدون تغییر باقی ماندند.", stopped)
	return text, benchmarkBackKeyboard(b.cfg.Language, "bench:menu"), nil
}
