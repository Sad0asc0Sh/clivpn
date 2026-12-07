package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"strings"
	"time"

	"clivpn/internal/optimizer"
)

// runAIO implements `clivpn aio <sub> [flags]`.
//
// `eval-demo` preserves the exact Milestone 1 contract: zero config/DB/network
// requirements, read-only, synthetic only.
func runAIO(out io.Writer, rawArgs []string) error {
	const aioUsage = "usage: aio <eval-demo|status|evidence|coverage|purpose-preview|benchmark|agent|endpoint|experiment|capability|profile|lab> [flags]\n"
	if len(rawArgs) == 0 || isHelpArg(rawArgs[0]) {
		_, _ = io.WriteString(out, aioUsage)
		return nil
	}
	var topFlags []string
	subIdx := -1
	for i := 0; i < len(rawArgs); i++ {
		a := rawArgs[i]
		if a == "--config" && i+1 < len(rawArgs) {
			topFlags = append(topFlags, a, rawArgs[i+1])
			i++
			continue
		}
		if strings.HasPrefix(a, "--config=") {
			topFlags = append(topFlags, a)
			continue
		}
		if strings.HasPrefix(a, "-") {
			topFlags = append(topFlags, a)
			continue
		}
		subIdx = i
		break
	}
	if subIdx < 0 {
		if hasHelpFlag(rawArgs) {
			_, _ = io.WriteString(out, aioUsage)
			return nil
		}
		return fmt.Errorf("usage: aio <eval-demo|status|evidence|coverage|purpose-preview|benchmark|agent|endpoint|experiment|capability|profile|lab> [flags]")
	}
	sub := rawArgs[subIdx]
	if isHelpArg(sub) {
		_, _ = io.WriteString(out, aioUsage)
		return nil
	}
	rest := append(topFlags, rawArgs[subIdx+1:]...)

	if sub == "eval-demo" {
		asJSON := false
		for _, a := range rest {
			if a == "--json" {
				asJSON = true
			}
		}
		return aioEvalDemo(out, asJSON)
	}
	return dispatchAIOCommand(out, sub, rest)
}

// aioEvalDemo renders the offline evaluation demo.
func aioEvalDemo(out io.Writer, asJSON bool) error {
	now := time.Now()
	policy := optimizer.DefaultPolicy()
	scenarios := optimizer.DemoScenarios(now)

	type scenarioResult struct {
		Name      string           `json:"name"`
		TitleFA   string           `json:"title_fa"`
		PurposeFA string           `json:"purpose_fa"`
		Synthetic bool             `json:"synthetic"`
		Result    optimizer.Result `json:"result"`
	}
	payload := struct {
		Command       string           `json:"command"`
		Synthetic     bool             `json:"synthetic"`
		Label         string           `json:"label"`
		ReadOnly      bool             `json:"read_only"`
		PolicyVersion string           `json:"policy_version"`
		EvaluatedAt   time.Time        `json:"evaluated_at"`
		Policy        optimizer.Policy `json:"policy"`
		Scenarios     []scenarioResult `json:"scenarios"`
	}{
		Command:       "clivpn aio eval-demo",
		Synthetic:     true,
		Label:         optimizer.SyntheticLabel,
		ReadOnly:      true,
		PolicyVersion: optimizer.PolicyVersion,
		EvaluatedAt:   now,
		Policy:        policy,
	}
	for _, s := range scenarios {
		payload.Scenarios = append(payload.Scenarios, scenarioResult{
			Name:      s.Name,
			TitleFA:   s.TitleFA,
			PurposeFA: s.PurposeFA,
			Synthetic: s.Synthetic,
			Result:    optimizer.Evaluate(s.Baseline, s.Candidate, policy, now),
		})
	}

	if asJSON {
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		return enc.Encode(payload)
	}

	fmt.Fprintf(out, "clivpn aio eval-demo — موتور ارزیابی آفلاین AIO (فقط خواندنی)\n")
	fmt.Fprintf(out, "برچسب داده: %s — هیچ اندازه‌گیری واقعی نیست و هیچ تغییری اعمال نمی‌شود.\n", optimizer.SyntheticLabel)
	fmt.Fprintf(out, "سیاست: %s | min_samples=%d min_success_rate=%.2f min_mean_gain=%.2f\n",
		optimizer.PolicyVersion, policy.MinSamples, policy.MinSuccessRate, policy.MinMeanGoodputGain)
	fmt.Fprintf(out, "وزن‌ها: download=%.2f upload=%.2f stability=%.2f latency=%.2f retransmission=%.2f jitter=%.2f\n\n",
		policy.Weights.Download, policy.Weights.Upload, policy.Weights.Stability,
		policy.Weights.Latency, policy.Weights.Retransmission, policy.Weights.Jitter)

	for i, s := range payload.Scenarios {
		r := s.Result
		fmt.Fprintf(out, "── سناریو %d: %s (%s)\n", i+1, s.TitleFA, s.Name)
		fmt.Fprintf(out, "   هدف: %s\n", s.PurposeFA)
		fmt.Fprintf(out, "   داده: %s\n", optimizer.SyntheticLabel)
		verdict := "رد شد ❌"
		if r.ReviewEligible {
			verdict = "قابل بررسی انسانی ✅"
		}
		fmt.Fprintf(out, "   نتیجه: %s | review_eligible=%v | deployment_approved=%v\n",
			verdict, r.ReviewEligible, r.DeploymentApproved)
		fmt.Fprintf(out, "   کد تصمیم: %s\n", r.DecisionID)
		fmt.Fprintf(out, "   دلایل: %s\n", strings.Join(r.ReasonCodes, ", "))
		if len(r.FailedGates) > 0 {
			fmt.Fprintf(out, "   گیت‌های ردشده: %s\n", strings.Join(r.FailedGates, ", "))
		}
		if len(r.MissingEvidence) > 0 {
			fmt.Fprintf(out, "   شواهد غایب: %s\n", strings.Join(r.MissingEvidence, ", "))
		}
		if len(r.InvalidEvidence) > 0 {
			fmt.Fprintf(out, "   شواهد نامعتبر: %s\n", strings.Join(r.InvalidEvidence, ", "))
		}
		if r.GainsEvaluable {
			fmt.Fprintf(out, "   بهبود: download=%+.2f%% upload=%+.2f%% mean=%+.2f%% p95_rtt=%+.2f%%\n",
				r.DownloadImprovement*100, r.UploadImprovement*100,
				r.MeanGoodputImprovement*100, r.P95LatencyChange*100)
		} else {
			fmt.Fprintln(out, "   بهبود: قابل محاسبه نبود (مخرج نامعتبر یا شواهد ناکافی)")
		}
		fmt.Fprintf(out, "   نمونه‌ها: baseline=%d candidate=%d | قابل‌مقایسه=%v\n",
			r.BaselineSamples, r.CandidateSamples, r.Comparability.Comparable)
		if !r.Comparability.Comparable {
			fmt.Fprintf(out, "   دلایل عدم مقایسه: %s\n", strings.Join(r.Comparability.Reasons, ", "))
		}
		if r.Ranking.Available {
			fmt.Fprintf(out, "   امتیاز وزنی: %.4f\n", r.Ranking.Score)
		} else {
			fmt.Fprintf(out, "   امتیاز وزنی: گزارش نشد (%s؛ کمبود: %s)\n",
				r.Ranking.Reason, strings.Join(r.Ranking.MissingComponents, ", "))
		}
		fmt.Fprintln(out)
	}

	fmt.Fprintln(out, "محدودیت‌های همیشگی:")
	for _, c := range payload.Scenarios[0].Result.Caveats {
		fmt.Fprintf(out, "  - %s\n", c)
	}
	fmt.Fprintln(out, "\nهیچ تغییری روی 3x-ui، DNS، اشتراک‌ها یا تنظیمات کرنل اعمال نشد.")
	return nil
}

// aioFlags is retained for documentation of the accepted flags.
var _ = flag.ErrHelp
