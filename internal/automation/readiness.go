package automation

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"clivpn/internal/ai"
	"clivpn/internal/benchmark"
	"clivpn/internal/benchmark/aggregate"
	"clivpn/internal/benchmark/evidence"
	"clivpn/internal/config"
	"clivpn/internal/orchestration"
	"clivpn/internal/storage"
	"clivpn/internal/xui"
)

const (
	SettingAutomationMode          = "automation_mode"
	SettingAutomationModeDowngrade = "automation_mode_downgrade"
	SettingLastCycleDiagnostic     = "automation_last_cycle_diagnostic"
)

var (
	ErrInvalidMode                = errors.New("invalid automation mode")
	ErrControlledAutoUnauthorized = errors.New("controlled_auto requires non-empty automation.controlled_auto_authorized_by in config")
	ErrAutomationDisabled         = errors.New("automation is disabled in config")
	ErrModePersistenceFailed      = errors.New("failed to persist automation mode")
)

type CheckStatus string

const (
	CheckReady   CheckStatus = "ready"
	CheckBlocked CheckStatus = "blocked"
	CheckWarn    CheckStatus = "warn"
	CheckOff     CheckStatus = "off"
	CheckUnknown CheckStatus = "unknown"
)

// ModeState describes the synchronized automation mode across YAML, operator settings,
// SQLite persisted state, and runtime authorization.
type ModeState struct {
	EffectiveMode        string `json:"effective_mode"`
	ConfigMode           string `json:"config_mode"`
	OperatorConfigMode   string `json:"operator_config_mode,omitempty"`
	PersistedMode        string `json:"persisted_mode,omitempty"`
	Authorized           bool   `json:"authorized"`
	AuthorizedBy         string `json:"authorized_by,omitempty"`
	AuthError            string `json:"auth_error,omitempty"`
	Mismatch             bool   `json:"mismatch,omitempty"`
	AuthorizationRevoked bool   `json:"authorization_revoked,omitempty"`
	DowngradedFrom       string `json:"downgraded_from,omitempty"`
	StoreError           string `json:"store_error,omitempty"`
	ReasonEN             string `json:"reason_en,omitempty"`
	ReasonFA             string `json:"reason_fa,omitempty"`
}

// ReadinessCheck represents one deterministic readiness prerequisite or optional integration check.
type ReadinessCheck struct {
	Key       string      `json:"key"`
	Mandatory bool        `json:"mandatory"`
	Scope     string      `json:"scope"`
	Status    CheckStatus `json:"status"`
	TitleEN   string      `json:"title_en"`
	TitleFA   string      `json:"title_fa"`
	DetailEN  string      `json:"detail_en"`
	DetailFA  string      `json:"detail_fa"`
	ActionEN  string      `json:"action_en,omitempty"`
	ActionFA  string      `json:"action_fa,omitempty"`
}

// ModeEligibility reports whether a given automation mode can currently be activated.
type ModeEligibility struct {
	Mode       string   `json:"mode"`
	Current    bool     `json:"current"`
	Eligible   bool     `json:"eligible"`
	LabelFA    string   `json:"label_fa"`
	LabelEN    string   `json:"label_en"`
	Blockers   []string `json:"blockers,omitempty"`
	BlockersFA []string `json:"blockers_fa,omitempty"`
	BlockersEN []string `json:"blockers_en,omitempty"`
	WarningsFA []string `json:"warnings_fa,omitempty"`
	WarningsEN []string `json:"warnings_en,omitempty"`
}

// CycleDiagnostic stores the sanitized outcome of the most recent RunCycle execution.
type CycleDiagnostic struct {
	At        time.Time `json:"at"`
	Failed    int       `json:"failed"`
	Total     int       `json:"total"`
	ServiceID string    `json:"service_id,omitempty"`
	SummaryEN string    `json:"summary_en,omitempty"`
	SummaryFA string    `json:"summary_fa,omitempty"`
}

// EvidenceSummary separates trusted operational measurements from stale, synthetic,
// lab-only, or unattributed records.
type EvidenceSummary struct {
	FreshTrusted   int       `json:"fresh_trusted"`
	Unattributed   int       `json:"unattributed"`
	Stale          int       `json:"stale"`
	Synthetic      int       `json:"synthetic"`
	LabOnly        int       `json:"lab_only"`
	BestTrustLevel string    `json:"best_trust_level,omitempty"`
	TelemetryFresh bool      `json:"telemetry_fresh"`
	TelemetryAt    time.Time `json:"telemetry_at,omitempty"`
	TelemetryOK    bool      `json:"telemetry_ok"`
	AnyISPVerified bool      `json:"any_isp_verified"`
	SummaryEN      string    `json:"summary_en"`
	SummaryFA      string    `json:"summary_fa"`
}

// ReadinessReport is the single unified autopilot readiness model shared by Telegram, CLI, and dashboard.
type ReadinessReport struct {
	GeneratedAt         time.Time                       `json:"generated_at"`
	OverallState        string                          `json:"overall_state"` // ready | degraded | blocked | stopped | off
	MonitoringReady     bool                            `json:"monitoring_ready"`
	ApprovalReady       bool                            `json:"approval_ready"`
	ControlledAutoReady bool                            `json:"controlled_auto_ready"`
	Mode                ModeState                       `json:"mode"`
	Checks              []ReadinessCheck                `json:"checks"`
	Modes               []ModeEligibility               `json:"modes"`
	MandatoryMissing    []string                        `json:"mandatory_missing,omitempty"`
	MandatoryMissingFA  []string                        `json:"mandatory_missing_fa,omitempty"`
	OptionalDegraded    []string                        `json:"optional_degraded,omitempty"`
	OptionalDegradedFA  []string                        `json:"optional_degraded_fa,omitempty"`
	Evidence            EvidenceSummary                 `json:"evidence"`
	FieldReadiness      *benchmark.FieldReadinessReport `json:"field_readiness,omitempty"`
	LastCycleDiagnostic *CycleDiagnostic                `json:"last_cycle_diagnostic,omitempty"`
	GuidanceFA          string                          `json:"guidance_fa,omitempty"`
	GuidanceEN          string                          `json:"guidance_en,omitempty"`
	ConfigPath          string                          `json:"config_path,omitempty"`
}

// ModeInfo looks up eligibility information for a specific policy mode.
func (r ReadinessReport) ModeInfo(mode string) (ModeEligibility, bool) {
	m := strings.ToLower(strings.TrimSpace(mode))
	for _, info := range r.Modes {
		if info.Mode == m {
			return info, true
		}
	}
	return ModeEligibility{}, false
}

// ReadinessInput collects dependencies evaluated by AssessReadiness.
type ReadinessInput struct {
	Config          *config.Config
	ConfigPath      string
	Store           *storage.Store
	ModeState       ModeState
	Safety          SafetyState
	DNSReady        bool
	DNSProvider     string
	DNSAllowedZones []string
	N8NHealth       *orchestration.OrchestrationHealth
	N8NClient       *orchestration.Client
	Advisor         *ai.Advisor
	XUIChecker      func(context.Context) (bool, string)
	LastCycle       *CycleDiagnostic
	Now             time.Time
}

// BuildFieldReadinessFromStore computes a validated FieldReadinessReport and honest
// EvidenceSummary from stored benchmark aggregates, lab validation runs, and telemetry.
func BuildFieldReadinessFromStore(store *storage.Store, now time.Time) (*benchmark.FieldReadinessReport, EvidenceSummary, error) {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	ev := EvidenceSummary{
		SummaryEN: "no verified operational field measurement stored (INSUFFICIENT_EVIDENCE)",
		SummaryFA: "شاهد اندازه‌گیری واقعی و تاییدشده‌ای از ترافیک کاربران ثبت نشده است (شواهد ناکافی)",
	}
	if store == nil {
		return nil, ev, nil
	}

	if ws, err := store.LatestWindowStart(); err == nil && !ws.IsZero() {
		ev.TelemetryOK = true
		ev.TelemetryAt = ws
		ev.TelemetryFresh = !now.Before(ws) && now.Sub(ws) <= 5*time.Minute
	}

	aggs, err := evidence.LoadAggregates(store, storage.BenchmarkAggregateFilter{IncludeExpired: true}, now)
	if err != nil {
		return nil, ev, err
	}

	bestRank := -1
	for i := range aggs {
		a := &aggs[i]
		switch a.Key.EvidenceSource {
		case benchmark.SourceSyntheticDemo, benchmark.SourceImportedFixture:
			ev.Synthetic++
		case benchmark.SourceLabValidation:
			ev.LabOnly++
		case benchmark.SourceActiveBenchmark:
			if a.Key.PathClassification == benchmark.PathControlledLab {
				ev.LabOnly++
				continue
			}
			tl := a.Key.TrustLevel
			if tl == "" {
				tl = benchmark.DeriveTrustLevel(a.Key.EvidenceSource, a.Key.PathClassification)
			}
			if !a.Fresh || (!a.ExpiresAt.IsZero() && now.After(a.ExpiresAt)) {
				ev.Stale++
				continue
			}
			switch tl {
			case benchmark.TrustLevelIndependentlyVerified, benchmark.TrustLevelDeclared, benchmark.TrustLevelEndpointAuthenticated:
				ev.FreshTrusted++
				if rank := benchmark.TrustLevelRank(tl); rank > bestRank {
					bestRank = rank
					ev.BestTrustLevel = string(tl)
				}
			default:
				ev.Unattributed++
			}
		default:
			ev.Unattributed++
		}
	}

	covs := aggregate.BuildISPCoverage(aggs, now)
	runs, _ := store.ListLabRuns("", 50)
	var labSum benchmark.LabRuntimeEvidenceSummary
	labSum.LabRunCount = len(runs)
	labSum.MaxLabEvidenceAge = benchmark.DefaultMaxLabEvidenceAge
	seenProf := map[string]bool{}
	for _, r := range runs {
		runTS := r.CompletedAt
		if runTS.IsZero() {
			runTS = r.StartedAt
		}
		fresh := !runTS.IsZero() && !now.Before(runTS) && now.Sub(runTS) <= benchmark.DefaultMaxLabEvidenceAge
		if r.RealRuntimeValidated {
			if fresh {
				labSum.RealRuntimePassCount++
				if labSum.LatestLabRunAt.IsZero() || runTS.After(labSum.LatestLabRunAt) {
					labSum.LatestLabRunAt = runTS
				}
				pKey := fmt.Sprintf("%s@r%d", r.ProfileID, r.ProfileRevision)
				if !seenProf[pKey] {
					seenProf[pKey] = true
					labSum.VerifiedProfiles = append(labSum.VerifiedProfiles, pKey)
				}
			} else {
				labSum.StaleLabRunCount++
			}
		} else if r.SyntheticFixturePassed {
			labSum.SyntheticOnlyCount++
		} else if r.Status == "FAILED" {
			labSum.FailedCount++
		}
	}

	snaps := make([]benchmark.ISPFieldSnapshot, 0, len(covs))
	for _, c := range covs {
		snaps = append(snaps, benchmark.ISPFieldSnapshot{
			ISPFamily:          c.ISPFamily,
			DisplayCode:        c.DisplayCode,
			CoverageStatus:     c.CoverageStatus,
			EvidenceQuality:    c.EvidenceQuality,
			VerifiedAgents:     c.VerifiedAgents,
			IndependentWindows: c.IndependentWindows,
			ObservedASNs:       c.ObservedASNs,
			Caveats:            c.Caveats,
		})
	}
	fr := benchmark.BuildFieldReadinessReport(labSum, snaps, now)
	ev.AnyISPVerified = fr.AnyISPFieldVerified
	switch {
	case ev.FreshTrusted > 0:
		ev.SummaryEN = fmt.Sprintf("%d fresh attributed operational benchmark aggregate(s) (best trust=%s)", ev.FreshTrusted, ev.BestTrustLevel)
		ev.SummaryFA = fmt.Sprintf("%d دسته شواهد تازه و منتسب بنچمارک عملیاتی ثبت شده است (سطح اعتماد=%s)", ev.FreshTrusted, ev.BestTrustLevel)
	case ev.Stale > 0:
		ev.SummaryEN = fmt.Sprintf("only stale benchmark evidence (%d expired); INSUFFICIENT_EVIDENCE", ev.Stale)
		ev.SummaryFA = fmt.Sprintf("فقط شواهد منقضی‌شده (%d مورد) موجود است؛ شواهد معتبر ناکافی است", ev.Stale)
	case ev.LabOnly > 0 || ev.Synthetic > 0 || ev.Unattributed > 0:
		ev.SummaryEN = fmt.Sprintf("non-production/unattributed evidence only (unattributed=%d, lab=%d, synthetic=%d); INSUFFICIENT_EVIDENCE", ev.Unattributed, ev.LabOnly, ev.Synthetic)
		ev.SummaryFA = fmt.Sprintf("فقط شواهد آزمایشگاهی/مصنوعی/بی‌انتساب موجود است (بی‌انتساب=%d، آزمایشگاهی=%d، مصنوعی=%d)؛ جایگزین شواهد واقعی نیست", ev.Unattributed, ev.LabOnly, ev.Synthetic)
	case ev.TelemetryFresh:
		ev.SummaryEN = "passive telemetry is fresh, but no attributed user benchmark measurement exists (INSUFFICIENT_EVIDENCE)"
		ev.SummaryFA = "تله‌متری غیرفعال تازه است، اما هیچ اندازه‌گیری منتسب بنچمارک از کیفیت واقعی کاربران وجود ندارد (شواهد ناکافی)"
	}
	return &fr, ev, nil
}

// ResolveModeState resolves effective automation mode while enforcing fail-closed
// authorization and surfacing config vs SQLite mismatches.
func ResolveModeState(cfg *config.Config, yamlMode, opMode string, store *storage.Store) ModeState {
	cfgMode := ModeShadow
	rawAuth := ""
	if cfg != nil {
		if m, err := config.ValidateAutomationMode(cfg.Automation.Mode); err == nil {
			cfgMode = m
		}
		rawAuth = cfg.Automation.ControlledAutoAuthorizedBy
		if strings.TrimSpace(opMode) == "" {
			opMode = cfg.Operator.AutomationMode
		}
	}
	if strings.TrimSpace(yamlMode) == "" {
		yamlMode = cfgMode
	}
	yamlNorm := cfgMode
	if m, err := config.ValidateAutomationMode(yamlMode); err == nil {
		yamlNorm = m
	}

	authBy, authErr := config.ValidateControlledAutoAuthorizer(rawAuth)
	ms := ModeState{
		EffectiveMode:      cfgMode,
		ConfigMode:         yamlNorm,
		OperatorConfigMode: strings.TrimSpace(opMode),
		Authorized:         authErr == nil,
		AuthorizedBy:       authBy,
	}
	if authErr != nil {
		ms.AuthError = authErr.Error()
	}

	var persistedRaw string
	var downgradeRaw string
	if store != nil {
		v, err := store.Setting(SettingAutomationMode)
		if err != nil {
			ms.StoreError = orchestration.RedactString(err.Error())
			if ms.EffectiveMode == ModeControlledAuto {
				ms.EffectiveMode = ModeShadow
			}
			ms.ReasonEN = "failed to read persisted automation mode from SQLite; failing closed to safe mode"
			ms.ReasonFA = "خواندن حالت ذخیره‌شده از پایگاه‌داده ناموفق بود؛ سیستم به حالت امن بازگشت"
			return ms
		}
		persistedRaw = strings.TrimSpace(v)
		if d, derr := store.Setting(SettingAutomationModeDowngrade); derr == nil {
			downgradeRaw = strings.TrimSpace(d)
		}
	}

	if persistedRaw != "" {
		pm, err := config.ValidateAutomationMode(persistedRaw)
		if err != nil {
			ms.PersistedMode = persistedRaw
			ms.EffectiveMode = ModeShadow
			ms.Mismatch = true
			ms.DowngradedFrom = persistedRaw
			ms.ReasonEN = fmt.Sprintf("invalid persisted automation_mode %q; failing closed to shadow", persistedRaw)
			ms.ReasonFA = fmt.Sprintf("حالت نامعتبر %q در SQLite ذخیره شده بود؛ سیستم به‌صورت امن به shadow بازگشت", persistedRaw)
			return ms
		}
		ms.PersistedMode = pm
		if pm == ModeControlledAuto && !ms.Authorized {
			ms.EffectiveMode = ModeApproval
			ms.AuthorizationRevoked = true
			ms.DowngradedFrom = ModeControlledAuto
			ms.Mismatch = true
			ms.ReasonEN = "controlled_auto authorization is missing or revoked; downgraded to approval (fail-closed)"
			ms.ReasonFA = "مجوز controlled_auto حذف یا نامعتبر شده است؛ حالت به‌صورت خودکار و امن به approval تنزل یافت"
			return ms
		}
		ms.EffectiveMode = pm
		if yamlNorm != "" && pm != yamlNorm {
			ms.Mismatch = true
			ms.ReasonEN = fmt.Sprintf("persisted SQLite mode (%s) differs from config (%s)", pm, yamlNorm)
			ms.ReasonFA = fmt.Sprintf("حالت ذخیره‌شده در SQLite (%s) با فایل پیکربندی (%s) متفاوت است", pm, yamlNorm)
		}
	} else if cfgMode == ModeControlledAuto && !ms.Authorized {
		ms.EffectiveMode = ModeApproval
		ms.AuthorizationRevoked = true
		ms.DowngradedFrom = ModeControlledAuto
		ms.Mismatch = true
		ms.ReasonEN = "controlled_auto in config lacks valid controlled_auto_authorized_by; downgraded to approval"
		ms.ReasonFA = "حالت controlled_auto در پیکربندی فاقد مجوز معتبر مدیر است؛ حالت به approval تنزل یافت"
		return ms
	}

	if downgradeRaw != "" && ms.EffectiveMode == ModeApproval && !ms.Authorized {
		ms.AuthorizationRevoked = true
		ms.DowngradedFrom = ModeControlledAuto
		ms.ReasonEN = "controlled_auto authorization was revoked; mode was downgraded to approval (re-adding config requires explicit re-selection)"
		ms.ReasonFA = "مجوز controlled_auto لغو شده بود و حالت به approval تنزل یافته است (حتی پس از تنظیم مجدد در YAML باید صراحتاً دوباره فعال شود)"
	}

	return ms
}

// AssessReadiness evaluates all mandatory and optional subsystems for autopilot readiness.
func AssessReadiness(ctx context.Context, in ReadinessInput) ReadinessReport {
	if ctx == nil {
		ctx = context.Background()
	}
	now := in.Now.UTC()
	if now.IsZero() {
		now = time.Now().UTC()
	}
	cfgPath := strings.TrimSpace(in.ConfigPath)
	if cfgPath == "" {
		cfgPath = config.DefaultConfigPath
	}

	rep := ReadinessReport{
		GeneratedAt:         now,
		Mode:                in.ModeState,
		LastCycleDiagnostic: in.LastCycle,
		ConfigPath:          cfgPath,
	}
	if rep.Mode.EffectiveMode == "" {
		rep.Mode = ResolveModeState(in.Config, "", "", in.Store)
	}

	addCheck := func(c ReadinessCheck) {
		rep.Checks = append(rep.Checks, c)
		if c.Mandatory && (c.Status == CheckBlocked || c.Status == CheckOff || c.Status == CheckUnknown) {
			rep.MandatoryMissing = append(rep.MandatoryMissing, c.Key)
			rep.MandatoryMissingFA = append(rep.MandatoryMissingFA, fmt.Sprintf("%s: %s", c.TitleFA, c.DetailFA))
		}
		if !c.Mandatory && (c.Status == CheckWarn || c.Status == CheckBlocked || c.Status == CheckUnknown) {
			rep.OptionalDegraded = append(rep.OptionalDegraded, c.Key)
			rep.OptionalDegradedFA = append(rep.OptionalDegradedFA, fmt.Sprintf("%s: %s", c.TitleFA, c.DetailFA))
		}
	}

	cfg := in.Config
	// 1. Administrator Authorization (mandatory for controlled_auto)
	authCheck := ReadinessCheck{
		Key:       "admin_authorization",
		Mandatory: true,
		Scope:     "policy",
		TitleEN:   "Administrator Authorization",
		TitleFA:   "مجوز صریح مدیر (controlled_auto)",
	}
	if rep.Mode.Authorized {
		authCheck.Status = CheckReady
		authCheck.DetailEN = fmt.Sprintf("authorized by %q", rep.Mode.AuthorizedBy)
		authCheck.DetailFA = fmt.Sprintf("مجوز توسط %s ثبت شده است", rep.Mode.AuthorizedBy)
	} else {
		authCheck.Status = CheckBlocked
		authCheck.DetailEN = fmt.Sprintf("missing or invalid automation.controlled_auto_authorized_by (%s)", firstNonEmpty(rep.Mode.AuthError, "not set"))
		authCheck.DetailFA = "فیلد automation.controlled_auto_authorized_by در فایل پیکربندی تنظیم نشده یا نامعتبر است"
		if rep.Mode.AuthorizationRevoked {
			authCheck.DetailFA = "مجوز controlled_auto در پیکربندی حذف/نامعتبر شده است؛ حالت به‌صورت امن به approval تنزل یافت"
		}
		authCheck.ActionEN = fmt.Sprintf("Set automation.controlled_auto_authorized_by to a real admin identifier in %s and reload/restart clivpn.", cfgPath)
		authCheck.ActionFA = fmt.Sprintf("در فایل %s مقدار automation.controlled_auto_authorized_by را با شناسه واقعی مدیر تنظیم کرده و سرویس را ریستارت/بارگذاری مجدد کنید. تلگرام به‌صورت خودکار این مجوز را صادر نمی‌کند.", cfgPath)
		rep.GuidanceFA = authCheck.ActionFA
		rep.GuidanceEN = authCheck.ActionEN
	}
	addCheck(authCheck)

	// 2. Configuration Validity & Safety Invariants (mandatory)
	cfgCheck := ReadinessCheck{
		Key:       "config_validity",
		Mandatory: true,
		Scope:     "config",
		TitleEN:   "Configuration & Safety Invariants",
		TitleFA:   "اعتبار پیکربندی و قواعد ایمنی",
	}
	var cfgProblems []string
	if cfg == nil {
		cfgProblems = append(cfgProblems, "configuration not loaded")
	} else {
		if cfg.Remediation.AutoApply {
			cfgProblems = append(cfgProblems, "remediation.auto_apply must be false")
		}
		if cfg.Optimizer.Mode != "" && cfg.Optimizer.Mode != "shadow" {
			cfgProblems = append(cfgProblems, "optimizer.mode must be shadow")
		}
		if cfg.Optimizer.AutoApply {
			cfgProblems = append(cfgProblems, "optimizer.auto_apply must be false")
		}
		if cfg.Lab.Mode != "" && cfg.Lab.Mode != "isolated" {
			cfgProblems = append(cfgProblems, "lab.mode must be isolated")
		}
		if cfg.Lab.AllowProductionAccess {
			cfgProblems = append(cfgProblems, "lab.allow_production_access must be false")
		}
		if cfg.Automation.AllowSubscriptionRewrite {
			cfgProblems = append(cfgProblems, "allow_subscription_rewrite must be false")
		}
		if cfg.DNSManager.AllowWildcardPerms {
			cfgProblems = append(cfgProblems, "dns_manager.allow_wildcard_perms must be false")
		}
		if cfg.N8N.Enabled && !cfg.N8N.RequireSignedCallbacks {
			cfgProblems = append(cfgProblems, "n8n.require_signed_callbacks must be true")
		}
		if _, err := config.ValidateAutomationMode(rep.Mode.EffectiveMode); err != nil {
			cfgProblems = append(cfgProblems, err.Error())
		}
		for _, z := range cfg.DNSManager.AllowedZones {
			if strings.Contains(z, "*") {
				cfgProblems = append(cfgProblems, fmt.Sprintf("wildcard zone %q forbidden", z))
			}
		}
	}
	if rep.Mode.StoreError != "" {
		cfgProblems = append(cfgProblems, "SQLite mode state unreadable: "+rep.Mode.StoreError)
	}
	switch {
	case len(cfgProblems) > 0:
		cfgCheck.Status = CheckBlocked
		cfgCheck.DetailEN = strings.Join(cfgProblems, "; ")
		cfgCheck.DetailFA = "خطا در اعتبارسنجی پیکربندی یا قواعد ایمنی: " + orchestration.RedactString(strings.Join(cfgProblems, "؛ "))
	case rep.Mode.Mismatch:
		cfgCheck.Status = CheckWarn
		cfgCheck.DetailEN = rep.Mode.ReasonEN
		cfgCheck.DetailFA = rep.Mode.ReasonFA
		cfgCheck.ActionFA = "برای یکسان‌سازی، حالت را از دستور clivpn settings set یا همین منوی سیاست ثبت کنید."
	default:
		cfgCheck.Status = CheckReady
		cfgCheck.DetailEN = "safety invariants verified; production inbound auto-mutation disabled"
		cfgCheck.DetailFA = "قواعد ایمنی تایید شده و تغییر خودکار اینباندهای تولید غیرفعال است"
	}
	addCheck(cfgCheck)

	// 3. Automation Availability (mandatory)
	autoAvail := ReadinessCheck{
		Key:       "automation_availability",
		Mandatory: true,
		Scope:     "control_plane",
		TitleEN:   "Automation Availability",
		TitleFA:   "دسترس‌پذیری موتور اتوپایلت",
	}
	switch {
	case in.Store == nil:
		autoAvail.Status = CheckBlocked
		autoAvail.DetailEN = "SQLite state store unavailable"
		autoAvail.DetailFA = "پایگاه‌داده وضعیت (SQLite) در دسترس نیست"
	case cfg == nil || !cfg.Automation.Enabled:
		autoAvail.Status = CheckOff
		autoAvail.DetailEN = "automation.enabled=false in config"
		autoAvail.DetailFA = "اتوپایلت در پیکربندی غیرفعال است (automation.enabled=false)"
		autoAvail.ActionFA = fmt.Sprintf("در فایل %s مقدار automation.enabled: true را تنظیم کنید.", cfgPath)
	case in.Safety.GlobalPaused:
		autoAvail.Status = CheckBlocked
		autoAvail.DetailEN = "global automation pause is active"
		autoAvail.DetailFA = "توقف موقت سراسری اتوپایلت فعال است"
		autoAvail.ActionFA = "در مرکز اتوماسیون دکمه «▶️ ادامه اتوپایلت» را بزنید."
	default:
		autoAvail.Status = CheckReady
		autoAvail.DetailEN = "automation runtime enabled and unpaused"
		autoAvail.DetailFA = "موتور اتوپایلت فعال و آماده ارزیابی است"
	}
	addCheck(autoAvail)

	// 4. Emergency Stop State (mandatory)
	estopCheck := ReadinessCheck{
		Key:       "emergency_stop",
		Mandatory: true,
		Scope:     "safety",
		TitleEN:   "Emergency Stop",
		TitleFA:   "وضعیت توقف اضطراری",
	}
	if in.Safety.EmergencyStop {
		estopCheck.Status = CheckBlocked
		by := firstNonEmpty(in.Safety.EmergencyStopBy, "operator")
		estopCheck.DetailEN = fmt.Sprintf("emergency stop engaged by %s (%s); monitoring & manual rollback remain active", by, firstNonEmpty(orchestration.RedactString(in.Safety.EmergencyStopWhy), "operator stop"))
		estopCheck.DetailFA = fmt.Sprintf("توقف اضطراری توسط %s فعال است (پایش و بازگشت دستی همچنان کار می‌کنند)", by)
		estopCheck.ActionFA = "برای خروج، از دکمه «▶️ خروج از توقف اضطراری» با تایید صریح استفاده کنید."
	} else {
		estopCheck.Status = CheckReady
		estopCheck.DetailEN = "emergency stop disengaged"
		estopCheck.DetailFA = "توقف اضطراری غیرفعال است"
	}
	addCheck(estopCheck)

	// 5. Service Ownership & Authorized Resource Scope + Manual Protection Locks
	allowedZones := in.DNSAllowedZones
	if len(allowedZones) == 0 && cfg != nil {
		allowedZones = cfg.DNSManager.AllowedZones
	}
	var (
		totalEps           int
		verifiedAuthorized int
		inScopeCount       int
		unlockedInScope    int
		withBackupCount    int
		frozenCount        int
		protectedCount     int
		scopeErr           error
	)
	if in.Store != nil {
		if prots, perr := in.Store.ListInboundProtections(); perr == nil {
			protectedCount = len(prots)
		} else {
			protectedCount = in.Safety.ProtectedInbounds
		}
		eps, eerr := in.Store.ListServiceEndpoints()
		if eerr != nil {
			scopeErr = eerr
		} else {
			totalEps = len(eps)
			for _, ep := range eps {
				if ep.Frozen {
					frozenCount++
				}
				if !ep.OwnershipVerified || !ep.Authorized {
					continue
				}
				verifiedAuthorized++
				if cfg != nil && len(cfg.Automation.AuthorizedServers) > 0 && !inList(cfg.Automation.AuthorizedServers, ep.NodeID) {
					continue
				}
				if cfg != nil && len(cfg.Automation.AuthorizedServices) > 0 && !inList(cfg.Automation.AuthorizedServices, ep.ServiceID) {
					continue
				}
				if !zoneInList(ep.DNSZone, allowedZones) {
					continue
				}
				if !ep.CertCompatible || (!ep.CertValidUntil.IsZero() && !now.Before(ep.CertValidUntil)) {
					continue
				}
				inScopeCount++
				prot := false
				if strings.TrimSpace(ep.NodeID) != "" && ep.InboundID > 0 {
					p, perr := in.Store.IsInboundProtected(ep.NodeID, ep.InboundID)
					if perr != nil || p {
						prot = true
					}
				}
				if ep.Frozen || prot {
					continue
				}
				unlockedInScope++
				for _, b := range ep.ApprovedBackups {
					if cand := strings.TrimSpace(b); cand != "" && cand != strings.TrimSpace(ep.CurrentDestination) {
						withBackupCount++
						break
					}
				}
			}
		}
	}

	scopeCheck := ReadinessCheck{
		Key:       "service_scope",
		Mandatory: true,
		Scope:     "resources",
		TitleEN:   "Service Ownership & Authorized Scope",
		TitleFA:   "مالکیت سرویس‌ها و دامنه مجاز منابع",
	}
	switch {
	case in.Store == nil || scopeErr != nil:
		scopeCheck.Status = CheckBlocked
		scopeCheck.DetailEN = "service endpoint registry unreadable"
		scopeCheck.DetailFA = "خواندن رجیستری سرویس‌های مدیریت‌شده ناموفق بود"
	case totalEps == 0:
		scopeCheck.Status = CheckBlocked
		scopeCheck.DetailEN = "no managed service endpoint registered"
		scopeCheck.DetailFA = "هیچ سرویس مدیریت‌شده‌ای ثبت نشده است"
		scopeCheck.ActionFA = "ابتدا با دستور clivpn dns register-endpoint سرویس‌های مجاز را ثبت کنید."
	case verifiedAuthorized == 0:
		scopeCheck.Status = CheckBlocked
		scopeCheck.DetailEN = fmt.Sprintf("%d endpoint(s) registered but none has verified ownership and authorization", totalEps)
		scopeCheck.DetailFA = fmt.Sprintf("%d سرویس ثبت شده، اما مالکیت یا مجوز اتوماسیون هیچ‌کدام تایید نشده است", totalEps)
	case inScopeCount == 0:
		scopeCheck.Status = CheckBlocked
		scopeCheck.DetailEN = fmt.Sprintf("%d authorized endpoint(s), but 0 match allowed_zones / authorized_servers / authorized_services / valid cert", verifiedAuthorized)
		scopeCheck.DetailFA = "هیچ سرویس فعالی در محدوده authorized_servers / authorized_services / allowed_zones و گواهی TLS معتبر قرار ندارد"
	default:
		scopeCheck.Status = CheckReady
		scopeCheck.DetailEN = fmt.Sprintf("%d/%d endpoint(s) verified, authorized, and within scope", inScopeCount, totalEps)
		scopeCheck.DetailFA = fmt.Sprintf("%d از %d سرویس دارای مالکیت تاییدشده و در محدوده مجاز هستند", inScopeCount, totalEps)
	}
	addCheck(scopeCheck)

	// 6. DNS Provider Readiness (mandatory)
	dnsProvider := strings.ToLower(strings.TrimSpace(in.DNSProvider))
	if dnsProvider == "" && cfg != nil {
		dnsProvider = strings.ToLower(strings.TrimSpace(cfg.DNSManager.Provider))
	}
	dnsCheck := ReadinessCheck{
		Key:       "dns_provider",
		Mandatory: true,
		Scope:     "dns",
		TitleEN:   "DNS Provider Readiness",
		TitleFA:   "آمادگی ارائه‌دهنده DNS",
	}
	switch {
	case cfg == nil || !cfg.DNSManager.Enabled:
		dnsCheck.Status = CheckOff
		dnsCheck.DetailEN = "dns_manager.enabled=false"
		dnsCheck.DetailFA = "مدیریت DNS در پیکربندی غیرفعال است (dns_manager.enabled=false)"
	case in.Safety.DNSPaused:
		dnsCheck.Status = CheckBlocked
		dnsCheck.DetailEN = "DNS automation pause is active"
		dnsCheck.DetailFA = "اتوماسیون DNS به‌صورت دستی متوقف شده است"
		dnsCheck.ActionFA = "در مرکز اتوماسیون «▶️ ادامه DNS» را فعال کنید."
	case dnsProvider == "":
		dnsCheck.Status = CheckBlocked
		dnsCheck.DetailEN = "dns_manager.provider is empty"
		dnsCheck.DetailFA = "ارائه‌دهنده DNS (dns_manager.provider) تنظیم نشده است"
	case len(allowedZones) == 0:
		dnsCheck.Status = CheckBlocked
		dnsCheck.DetailEN = "dns_manager.allowed_zones is empty"
		dnsCheck.DetailFA = "هیچ زون مجازی در dns_manager.allowed_zones تعریف نشده است"
	case !in.DNSReady:
		dnsCheck.Status = CheckBlocked
		dnsCheck.DetailEN = fmt.Sprintf("DNS provider %q failed initialization or missing credentials", dnsProvider)
		dnsCheck.DetailFA = fmt.Sprintf("راه‌اندازی ارائه‌دهنده DNS (%s) ناموفق بود یا توکن معتبر در دسترس نیست", dnsProvider)
	default:
		dnsCheck.Status = CheckReady
		if dnsProvider == "mock" {
			dnsCheck.DetailEN = fmt.Sprintf("provider=%s (non-production mock), zones=%v", dnsProvider, allowedZones)
			dnsCheck.DetailFA = fmt.Sprintf("ارائه‌دهنده %s آماده است (حالت آزمایشی/غیرتولیدی) | زون‌ها: %s", dnsProvider, strings.Join(allowedZones, ", "))
		} else {
			dnsCheck.DetailEN = fmt.Sprintf("provider=%s initialized, zones=%v", dnsProvider, allowedZones)
			dnsCheck.DetailFA = fmt.Sprintf("ارائه‌دهنده %s آماده است | زون‌ها: %s", dnsProvider, strings.Join(allowedZones, ", "))
		}
	}
	addCheck(dnsCheck)

	// 7. Recovery & Rollback Readiness (mandatory)
	rbCheck := ReadinessCheck{
		Key:       "recovery_rollback",
		Mandatory: true,
		Scope:     "safety",
		TitleEN:   "Recovery & Rollback Readiness",
		TitleFA:   "آمادگی بازیابی و بازگشت امن (Rollback)",
	}
	var rbProblems []string
	if cfg == nil {
		rbProblems = append(rbProblems, "config unavailable")
	} else {
		snapKey := strings.TrimSpace(cfg.Automation.SnapshotKeyPath)
		if snapKey == "" {
			snapKey = strings.TrimSpace(cfg.Remediation.SnapshotKeyPath)
		}
		if snapKey == "" && strings.TrimSpace(cfg.Storage.DBPath) != "" {
			snapKey = filepath.Join(filepath.Dir(cfg.Storage.DBPath), "dns_snapshot.key")
		}
		if snapKey == "" {
			rbProblems = append(rbProblems, "snapshot_key_path is empty")
		} else if info, serr := os.Stat(snapKey); serr == nil {
			if info.IsDir() {
				rbProblems = append(rbProblems, "snapshot_key_path points to a directory")
			} else if f, oerr := os.Open(snapKey); oerr != nil {
				rbProblems = append(rbProblems, "snapshot key unreadable: "+oerr.Error())
			} else {
				_ = f.Close()
			}
		} else if os.IsNotExist(serr) {
			if in.Store != nil {
				if ids, kerr := in.Store.ListDNSSnapshotKeyIDs(); kerr == nil && len(ids) > 0 {
					rbProblems = append(rbProblems, "existing DNS snapshots require missing snapshot key file")
				}
			}
			if dirInfo, derr := os.Stat(filepath.Dir(snapKey)); derr != nil || !dirInfo.IsDir() {
				rbProblems = append(rbProblems, "snapshot key parent directory missing")
			}
		} else {
			rbProblems = append(rbProblems, "snapshot key stat failed: "+serr.Error())
		}
		if !isActionAllowlisted(cfg.Automation.AllowlistedActions, ActionFailoverDNS) {
			rbProblems = append(rbProblems, ActionFailoverDNS+" is not allowlisted")
		}
		if !isActionAllowlisted(cfg.Automation.AllowlistedActions, ActionRestoreDNS) {
			rbProblems = append(rbProblems, ActionRestoreDNS+" is not allowlisted")
		}
	}
	if in.Store != nil {
		if ops, oerr := in.Store.ListAutomationOperations("", 100); oerr != nil {
			rbProblems = append(rbProblems, "operation ledger unreadable")
		} else {
			blockingOps := 0
			for _, op := range ops {
				if op.Blocking() {
					blockingOps++
				}
			}
			if blockingOps > 0 {
				rbProblems = append(rbProblems, fmt.Sprintf("%d unresolved blocking operation(s) require manual review", blockingOps))
			}
		}
	}
	if unlockedInScope > 0 && withBackupCount == 0 {
		rbProblems = append(rbProblems, "no in-scope unlocked endpoint has a distinct approved backup destination")
	}
	if len(rbProblems) > 0 {
		rbCheck.Status = CheckBlocked
		rbCheck.DetailEN = strings.Join(rbProblems, "; ")
		rbCheck.DetailFA = "پیش‌نیاز بازیابی/بازگشت امن کامل نیست: " + orchestration.RedactString(strings.Join(rbProblems, "؛ "))
	} else {
		rbCheck.Status = CheckReady
		rbCheck.DetailEN = fmt.Sprintf("snapshot rollback path and %d low-risk backup failover target(s) ready", withBackupCount)
		rbCheck.DetailFA = fmt.Sprintf("مسیر اسنپ‌شات و بازگشت امن همراه با %d مقصد پشتیبان مجاز آماده است", withBackupCount)
	}
	addCheck(rbCheck)

	// 8. Manual Protection Locks (mandatory when all eligible endpoints are locked)
	lockCheck := ReadinessCheck{
		Key:     "manual_locks",
		Scope:   "safety",
		TitleEN: "Manual Protection Locks",
		TitleFA: "قفل‌های حفاظتی دستی و سرویس‌های فریز‌شده",
	}
	if frozenCount == 0 {
		frozenCount = len(in.Safety.FrozenServices)
	}
	switch {
	case inScopeCount > 0 && unlockedInScope == 0:
		lockCheck.Mandatory = true
		lockCheck.Status = CheckBlocked
		lockCheck.DetailEN = fmt.Sprintf("all %d in-scope endpoint(s) are frozen or manually protected (frozen=%d, protected_inbounds=%d)", inScopeCount, frozenCount, protectedCount)
		lockCheck.DetailFA = fmt.Sprintf("تمام %d سرویس مجاز تحت قفل حفاظتی یا فریز دستی هستند (فریز=%d، اینباند قفل‌شده=%d)", inScopeCount, frozenCount, protectedCount)
		lockCheck.ActionFA = "برای اجرای خودکار روی سرویس هدف، قفل حفاظتی یا فریز آن را در صورت صلاحدید آزاد کنید."
	case frozenCount > 0 || protectedCount > 0:
		lockCheck.Mandatory = false
		lockCheck.Status = CheckWarn
		lockCheck.DetailEN = fmt.Sprintf("%d frozen service(s), %d manually protected inbound(s) (honored)", frozenCount, protectedCount)
		lockCheck.DetailFA = fmt.Sprintf("%d سرویس فریز شده و %d اینباند قفل‌شده وجود دارد (محافظت اعمال می‌شود)", frozenCount, protectedCount)
	default:
		lockCheck.Mandatory = false
		lockCheck.Status = CheckReady
		lockCheck.DetailEN = "no active freeze or manual inbound lock"
		lockCheck.DetailFA = "هیچ فریز یا قفل دستی فعالی وجود ندارد"
	}
	addCheck(lockCheck)

	// 9. Measurement Freshness & Trust (explicitly honest; not a hidden bypass)
	fr, ev, frErr := BuildFieldReadinessFromStore(in.Store, now)
	rep.FieldReadiness = fr
	rep.Evidence = ev
	evCheck := ReadinessCheck{
		Key:       "measurement_evidence",
		Mandatory: false,
		Scope:     "evidence",
		TitleEN:   "Measurement Freshness & Trust",
		TitleFA:   "تازگی و اعتبار شواهد اندازه‌گیری",
	}
	switch {
	case frErr != nil:
		evCheck.Status = CheckWarn
		evCheck.DetailEN = "benchmark evidence unreadable: " + orchestration.RedactString(frErr.Error())
		evCheck.DetailFA = "خواندن شواهد بنچمارک ناموفق بود؛ تصمیم‌گیری کیفی غیرممکن است"
	case ev.FreshTrusted > 0:
		evCheck.Status = CheckReady
		evCheck.DetailEN = ev.SummaryEN
		evCheck.DetailFA = ev.SummaryFA
	default:
		evCheck.Status = CheckWarn
		evCheck.DetailEN = ev.SummaryEN
		evCheck.DetailFA = ev.SummaryFA
	}
	addCheck(evCheck)

	// 10. n8n Integration (optional — never blocks deterministic monitoring or local recovery)
	n8nCheck := ReadinessCheck{
		Key:       "n8n_integration",
		Mandatory: false,
		Scope:     "optional",
		TitleEN:   "n8n Orchestration (Optional)",
		TitleFA:   "یکپارچه‌سازی n8n (اختیاری)",
	}
	var nh orchestration.OrchestrationHealth
	switch {
	case in.N8NHealth != nil:
		nh = *in.N8NHealth
	case in.N8NClient != nil:
		hctx, cancel := context.WithTimeout(ctx, 3*time.Second)
		nh = in.N8NClient.HealthCheck(hctx)
		cancel()
	case cfg != nil:
		nh.Enabled = cfg.N8N.Enabled
		nh.BaseURL = cfg.N8N.BaseURL
		nh.Paused = in.Safety.N8NPaused
	}
	switch {
	case !nh.Enabled:
		n8nCheck.Status = CheckOff
		n8nCheck.DetailEN = "disabled (deterministic local monitoring and recovery unaffected)"
		n8nCheck.DetailFA = "غیرفعال (پایش قطعی و بازیابی محلی مستقل از n8n فعال می‌ماند)"
	case nh.Paused || in.Safety.N8NPaused:
		n8nCheck.Status = CheckWarn
		n8nCheck.DetailEN = "n8n dispatch paused; local deterministic monitoring/recovery unaffected"
		n8nCheck.DetailFA = "ارسال به n8n متوقف شده است؛ پایش قطعی و بازیابی محلی بدون اختلال ادامه دارد"
	case nh.Error != "" || (!nh.Reachable && !nh.CheckedAt.IsZero()):
		n8nCheck.Status = CheckWarn
		errDetail := firstNonEmpty(orchestration.RedactString(nh.Error), "unreachable")
		n8nCheck.DetailEN = fmt.Sprintf("n8n unavailable (%s); local deterministic automation unaffected", errDetail)
		n8nCheck.DetailFA = fmt.Sprintf("n8n در دسترس نیست (%s)؛ پایش و بازیابی محلی بدون وابستگی به n8n ادامه دارد", errDetail)
	case !nh.Reachable && nh.CheckedAt.IsZero():
		n8nCheck.Status = CheckWarn
		n8nCheck.DetailEN = "n8n connectivity not checked yet"
		n8nCheck.DetailFA = "اتصال n8n هنوز بررسی نشده است (اختیاری)"
	case nh.OutboxDeadLetter > 0:
		n8nCheck.Status = CheckWarn
		n8nCheck.DetailEN = fmt.Sprintf("reachable, %d dead-letter dispatch(es)", nh.OutboxDeadLetter)
		n8nCheck.DetailFA = fmt.Sprintf("متصل، اما %d پیام ناموفق در صف Outbox وجود دارد", nh.OutboxDeadLetter)
	default:
		n8nCheck.Status = CheckReady
		n8nCheck.DetailEN = fmt.Sprintf("reachable (queued=%d)", nh.OutboxQueued)
		n8nCheck.DetailFA = fmt.Sprintf("متصل و آماده (صف=%d)", nh.OutboxQueued)
	}
	addCheck(n8nCheck)

	// 11. 3x-ui Connectivity (optional for DNS automation, required only for inbound sync)
	xuiCheck := ReadinessCheck{
		Key:       "xui_connectivity",
		Mandatory: false,
		Scope:     "optional",
		TitleEN:   "3x-ui Panel Connectivity (Optional)",
		TitleFA:   "اتصال به پنل 3x-ui (اختیاری)",
	}
	if cfg == nil || strings.TrimSpace(cfg.Panel.XUIURL) == "" {
		xuiCheck.Status = CheckOff
		xuiCheck.DetailEN = "panel.xui_url not configured (inbound sync off; inbound auto-mutation disabled)"
		xuiCheck.DetailFA = "آدرس 3x-ui تنظیم نشده است (تغییر خودکار اینباندها همچنان غیرفعال است)"
	} else {
		checker := in.XUIChecker
		if checker == nil {
			panelCfg := cfg.Panel
			checker = func(cctx context.Context) (bool, string) {
				return defaultXUICheck(cctx, panelCfg)
			}
		}
		xctx, cancel := context.WithTimeout(ctx, 3*time.Second)
		ok, errStr := checker(xctx)
		cancel()
		if ok {
			xuiCheck.Status = CheckReady
			xuiCheck.DetailEN = "3x-ui REST API reachable (read-only sync ready; inbound auto-mutation stays disabled)"
			xuiCheck.DetailFA = "اتصال خواندنی به 3x-ui برقرار است (تغییر خودکار اینباندها غیرفعال می‌ماند)"
		} else {
			xuiCheck.Status = CheckWarn
			safeErr := firstNonEmpty(orchestration.RedactString(errStr), "unreachable")
			xuiCheck.DetailEN = fmt.Sprintf("3x-ui unreachable (%s); DNS autopilot unaffected", safeErr)
			xuiCheck.DetailFA = fmt.Sprintf("عدم دسترسی به 3x-ui (%s)؛ پایش و بازیابی DNS بدون اختلال ادامه دارد", safeErr)
		}
	}
	addCheck(xuiCheck)

	// 12. AI Supervisor (strictly optional & advisory; never blocks deterministic monitoring)
	aiCheck := ReadinessCheck{
		Key:       "ai_supervisor",
		Mandatory: false,
		Scope:     "optional",
		TitleEN:   "Advisory AI Supervisor (Optional)",
		TitleFA:   "مشاور هوش مصنوعی (اختیاری و غیرمسدودکننده)",
	}
	switch {
	case cfg == nil || !cfg.AI.Enabled || strings.TrimSpace(cfg.AI.APIBaseURL) == "":
		aiCheck.Status = CheckOff
		aiCheck.DetailEN = "disabled; deterministic offline monitoring & reporting active"
		aiCheck.DetailFA = "غیرفعال؛ پایش قطعی و گزارش‌دهی آفلاین بدون وقفه فعال است"
	case in.Advisor != nil:
		bs := in.Advisor.BudgetStatus()
		lastOK, lastAt := in.Advisor.LastProviderStatus()
		switch {
		case bs.MaxRequestsPerDay > 0 && bs.UsedToday >= bs.MaxRequestsPerDay:
			aiCheck.Status = CheckWarn
			aiCheck.DetailEN = fmt.Sprintf("daily AI budget exhausted (%d/%d); deterministic fallback active", bs.UsedToday, bs.MaxRequestsPerDay)
			aiCheck.DetailFA = fmt.Sprintf("سقف روزانه هوش مصنوعی پر شده (%d/%d)؛ تحلیل آفلاین جایگزین فعال است", bs.UsedToday, bs.MaxRequestsPerDay)
		case !lastAt.IsZero() && !lastOK:
			aiCheck.Status = CheckWarn
			aiCheck.DetailEN = "AI provider unavailable on last check; deterministic fallback active"
			aiCheck.DetailFA = "سرویس هوش مصنوعی در آخرین بررسی در دسترس نبود؛ پایش و تصمیم قطعی بدون وقفه ادامه دارد"
		default:
			aiCheck.Status = CheckReady
			aiCheck.DetailEN = fmt.Sprintf("advisory only (%d/%d today)", bs.UsedToday, bs.MaxRequestsPerDay)
			aiCheck.DetailFA = fmt.Sprintf("آماده به‌صورت صرفاً مشورتی (%d/%d امروز)", bs.UsedToday, bs.MaxRequestsPerDay)
		}
	default:
		aiCheck.Status = CheckReady
		aiCheck.DetailEN = fmt.Sprintf("configured advisory only (limit=%d/day)", cfg.AI.MaxRequestsPerDay)
		aiCheck.DetailFA = fmt.Sprintf("پیکربندی شده صرفاً مشورتی (سقف=%d در روز)", cfg.AI.MaxRequestsPerDay)
	}
	addCheck(aiCheck)

	// Evaluate per-mode eligibility without exposing blocked actions as ready.
	checkByKey := make(map[string]ReadinessCheck, len(rep.Checks))
	for _, c := range rep.Checks {
		checkByKey[c.Key] = c
	}

	rep.MonitoringReady = in.Store != nil && cfg != nil && cfg.Automation.Enabled && checkByKey["config_validity"].Status != CheckBlocked
	rep.ApprovalReady = rep.MonitoringReady &&
		!in.Safety.EmergencyStop &&
		!in.Safety.GlobalPaused &&
		checkByKey["dns_provider"].Status == CheckReady &&
		checkByKey["service_scope"].Status == CheckReady &&
		checkByKey["recovery_rollback"].Status == CheckReady
	rep.ControlledAutoReady = len(rep.MandatoryMissing) == 0

	eff := rep.Mode.EffectiveMode
	buildMode := func(mode, labelFA, labelEN string) ModeEligibility {
		me := ModeEligibility{
			Mode:     mode,
			Current:  eff == mode,
			LabelFA:  labelFA,
			LabelEN:  labelEN,
			Eligible: true,
		}
		seen := map[string]bool{}
		addBlocker := func(key, fa, en string) {
			if seen[key] {
				return
			}
			seen[key] = true
			me.Eligible = false
			me.Blockers = append(me.Blockers, key)
			me.BlockersFA = append(me.BlockersFA, fa)
			me.BlockersEN = append(me.BlockersEN, en)
		}
		if checkByKey["config_validity"].Status == CheckBlocked {
			addBlocker("config_validity", checkByKey["config_validity"].DetailFA, checkByKey["config_validity"].DetailEN)
		}
		if in.Store == nil {
			addBlocker("store_unavailable", "پایگاه‌داده وضعیت (SQLite) در دسترس نیست", "SQLite store unavailable")
		}
		switch mode {
		case ModeMonitor, ModeShadow:
			if cfg == nil || !cfg.Automation.Enabled {
				me.WarningsFA = append(me.WarningsFA, checkByKey["automation_availability"].DetailFA)
				me.WarningsEN = append(me.WarningsEN, checkByKey["automation_availability"].DetailEN)
			}
		case ModeApproval:
			for _, k := range []string{"emergency_stop", "automation_availability", "dns_provider", "service_scope", "recovery_rollback"} {
				if c := checkByKey[k]; c.Status == CheckBlocked || c.Status == CheckOff {
					me.WarningsFA = append(me.WarningsFA, c.DetailFA)
					me.WarningsEN = append(me.WarningsEN, c.DetailEN)
				}
			}
		case ModeControlledAuto:
			for _, c := range rep.Checks {
				if c.Mandatory && (c.Status == CheckBlocked || c.Status == CheckOff || c.Status == CheckUnknown) {
					addBlocker(c.Key, c.DetailFA, c.DetailEN)
				}
			}
			if checkByKey["measurement_evidence"].Status != CheckReady {
				me.WarningsFA = append(me.WarningsFA, checkByKey["measurement_evidence"].DetailFA)
				me.WarningsEN = append(me.WarningsEN, checkByKey["measurement_evidence"].DetailEN)
			}
			if dnsProvider == "mock" {
				me.WarningsFA = append(me.WarningsFA, "ارائه‌دهنده DNS در حالت آزمایشی (mock) است و برای تولید واقعی نیست")
				me.WarningsEN = append(me.WarningsEN, "DNS provider is mock (non-production)")
			}
			if rep.Mode.Mismatch {
				me.WarningsFA = append(me.WarningsFA, rep.Mode.ReasonFA)
				me.WarningsEN = append(me.WarningsEN, rep.Mode.ReasonEN)
			}
		}
		return me
	}

	rep.Modes = []ModeEligibility{
		buildMode(ModeMonitor, "پایش فقط-خواندنی (monitor)", "Read-only monitoring (monitor)"),
		buildMode(ModeShadow, "سایه: تحلیل و طرح بدون تغییر (shadow)", "Shadow: plan & notify without mutation (shadow)"),
		buildMode(ModeApproval, "تایید دستی مدیر پیش از اجرا (approval)", "Operator approval before execution (approval)"),
		buildMode(ModeControlledAuto, "خودکار کنترل‌شده کم‌ریسک (controlled_auto)", "Bounded low-risk auto-execution (controlled_auto)"),
	}

	switch {
	case cfg == nil || !cfg.Automation.Enabled:
		rep.OverallState = "off"
	case in.Safety.EmergencyStop:
		rep.OverallState = "stopped"
	case !rep.ControlledAutoReady:
		rep.OverallState = "blocked"
	case len(rep.OptionalDegraded) > 0 || rep.Mode.Mismatch || (rep.LastCycleDiagnostic != nil && rep.LastCycleDiagnostic.Failed > 0):
		rep.OverallState = "degraded"
	default:
		rep.OverallState = "ready"
	}

	return rep
}

func defaultXUICheck(ctx context.Context, panelCfg config.PanelConfig) (bool, string) {
	c, err := xui.NewClient(panelCfg.XUIURL, panelCfg.APIToken, panelCfg.Username, panelCfg.Password)
	if err != nil {
		return false, err.Error()
	}
	if err := c.CheckConnectivity(ctx); err != nil {
		return false, err.Error()
	}
	return true, ""
}

func encodeCycleDiagnostic(d CycleDiagnostic) (string, error) {
	b, err := json.Marshal(d)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

func decodeCycleDiagnostic(raw string) *CycleDiagnostic {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	var d CycleDiagnostic
	if err := json.Unmarshal([]byte(raw), &d); err != nil {
		return nil
	}
	return &d
}
