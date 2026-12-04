package optimizer

import "time"

// SyntheticLabel marks every demo fixture so it can never be mistaken for a
// real measurement. The demo CLI prints this label with every scenario.
const SyntheticLabel = "SYNTHETIC-DEMO-DATA"

// DemoScenario is one explicitly synthetic baseline/candidate pair used by the
// read-only `clivpn aio eval-demo` command. No scenario is derived from a real
// panel, node, ISP or benchmark run.
type DemoScenario struct {
	Name      string      `json:"name"`
	TitleFA   string      `json:"title_fa"`
	PurposeFA string      `json:"purpose_fa"`
	Synthetic bool        `json:"synthetic"`
	Baseline  Measurement `json:"baseline"`
	Candidate Measurement `json:"candidate"`
}

// demoBase builds a fully populated synthetic baseline measurement.
func demoBase(now time.Time) Measurement {
	return Measurement{
		NodeID:              "demo-node",
		InboundID:           1,
		ConfigRevision:      "demo-rev-1",
		Protocol:            "vless",
		Transport:           "tcp",
		Security:            "reality",
		Source:              SyntheticLabel,
		WorkloadID:          "demo-workload-v1",
		ASN:                 197207,
		ISP:                 "demo-isp",
		Province:            "demo-province",
		MeasuredAt:          now.Add(-30 * time.Minute),
		ObservationDuration: 5 * time.Minute,
		Attempts:            120,
		Successes:           Measured(119),
		Failures:            Measured(1),
		SuccessRate:         Measured(0.9917),
		DownloadMbps:        Measured(40),
		UploadMbps:          Measured(20),
		P50Millis:           Measured(60),
		P95Millis:           Measured(100),
		JitterMillis:        Measured(8),
		RetransmissionRate:  Measured(0.010),
	}
}

// DemoScenarios returns the deterministic synthetic scenarios rendered by the
// read-only demo command. Every measurement is fabricated for illustration and
// carries no production meaning.
func DemoScenarios(now time.Time) []DemoScenario {
	base := demoBase(now)

	balanced := base
	balanced.DownloadMbps = Measured(48)
	balanced.UploadMbps = Measured(24)
	balanced.P95Millis = Measured(98)
	balanced.JitterMillis = Measured(7)
	balanced.RetransmissionRate = Measured(0.008)

	hiddenUpload := base
	hiddenUpload.DownloadMbps = Measured(80)
	hiddenUpload.UploadMbps = Measured(12)

	tooFew := balanced
	tooFew.Attempts = 12
	tooFew.Successes = Measured(12)
	tooFew.Failures = Measured(0)
	tooFew.SuccessRate = Measured(1)

	missingRanking := balanced
	missingRanking.JitterMillis = Missing("collector_does_not_report_jitter")
	missingRanking.RetransmissionRate = Unsupported("passive_telemetry_unavailable")

	stale := balanced
	stale.MeasuredAt = now.Add(-72 * time.Hour)

	incompatible := balanced
	incompatible.WorkloadID = "demo-workload-v2"

	zeroBaseline := base
	zeroBaseline.DownloadMbps = Measured(0)

	return []DemoScenario{
		{
			Name:      "balanced_improvement",
			TitleFA:   "بهبود متوازن دانلود و آپلود",
			PurposeFA: "هر دو جهت بهبود یافته‌اند و همهٔ گیت‌های سخت عبور می‌کنند.",
			Synthetic: true, Baseline: base, Candidate: balanced,
		},
		{
			Name:      "download_hides_upload_regression",
			TitleFA:   "بهبود دانلود پنهان‌کنندهٔ پسرفت آپلود",
			PurposeFA: "گیت پسرفت جهتی باید کاندیدا را رد کند، حتی اگر میانگین خوب باشد.",
			Synthetic: true, Baseline: base, Candidate: hiddenUpload,
		},
		{
			Name:      "insufficient_samples",
			TitleFA:   "تعداد نمونهٔ ناکافی",
			PurposeFA: "کمتر از حداقل نمونهٔ سیاست؛ رد قطعی.",
			Synthetic: true, Baseline: base, Candidate: tooFew,
		},
		{
			Name:      "missing_ranking_metrics",
			TitleFA:   "نبود متریک‌های رتبه‌بندی (jitter / retransmission)",
			PurposeFA: "گیت‌ها ممکن است عبور کنند اما امتیاز وزنی گزارش نمی‌شود؛ وزن‌ها بازتوزیع نمی‌شوند.",
			Synthetic: true, Baseline: base, Candidate: missingRanking,
		},
		{
			Name:      "stale_measurement",
			TitleFA:   "اندازه‌گیری کهنه",
			PurposeFA: "مشاهدهٔ قدیمی‌تر از سقف سن سیاست؛ رد قطعی.",
			Synthetic: true, Baseline: base, Candidate: stale,
		},
		{
			Name:      "incompatible_workload",
			TitleFA:   "بستر آزمون ناسازگار",
			PurposeFA: "شناسهٔ workload متفاوت است؛ دو اندازه‌گیری قابل مقایسه نیستند.",
			Synthetic: true, Baseline: base, Candidate: incompatible,
		},
		{
			Name:      "zero_baseline_goodput",
			TitleFA:   "مخرج صفر در خط پایه",
			PurposeFA: "دانلود خط پایه صفر اندازه‌گیری شده است؛ تقسیم بر صفر مجاز نیست و گیت رد می‌کند.",
			Synthetic: true, Baseline: zeroBaseline, Candidate: balanced,
		},
	}
}
