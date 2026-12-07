package ai

import (
	"context"
	"errors"
	"fmt"
	"time"

	"clivpn/internal/storage"
)

// ErrBudgetExhausted is returned when the operator-configured AI request budget is spent.
// Callers keep working: every AI-backed feature has a deterministic offline fallback.
var ErrBudgetExhausted = errors.New("ai request budget exhausted")

// ErrBudgetUnreadable is returned when the AI request ledger cannot be read or written.
var ErrBudgetUnreadable = errors.New("ai request budget ledger unreadable")

// RequestLedger persists advisory AI request counts across restarts. *storage.Store satisfies it.
type RequestLedger interface {
	RecordAIRequest(storage.AIRequestRecord) error
	CountAIRequests(kind string, since time.Time) (int, error)
	CountAIRequestsForIncident(kind, incidentKey string, since time.Time) (int, error)
}

// Request kinds counted against the budget.
const (
	RequestKindIncidentReport   = "incident_report"
	RequestKindRouteAnalysis    = "route_analysis"
	RequestKindDailyDigest      = "daily_digest"
	RequestKindConnectivityTest = "connectivity_test"

	defaultMaxRequestsPerDay            = 50
	defaultMaxIncidentReportsPerEpisode = 3
	maxRequestsPerDayCeiling            = 500
	maxIncidentReportsPerEpisodeCeiling = 10
)

var allBudgetKinds = []string{
	RequestKindRouteAnalysis,
	RequestKindIncidentReport,
	RequestKindDailyDigest,
	RequestKindConnectivityTest,
}

// Fallback reasons recorded on a deterministic brief, so dashboards can tell why the
// advisory AI provider was not used for a given report.
const (
	FallbackDisabled         = "ai_disabled"
	FallbackNotRequested     = "ai_not_requested"
	FallbackEpisodeLimit     = "episode_report_limit"
	FallbackBudgetExhausted  = "budget_exhausted"
	FallbackBudgetUnreadable = "budget_unreadable"
	FallbackProviderFailed   = "provider_unavailable"
)

// Budget bounds how often the advisory AI provider may be called. Routine health checks are
// deterministic and never call the provider; only incident briefs and on-demand analyses do,
// and both stay inside this budget.
type Budget struct {
	MaxRequestsPerDay            int `json:"max_requests_per_day"`
	MaxIncidentReportsPerEpisode int `json:"max_incident_reports_per_episode"`
}

func (b Budget) normalized() Budget {
	if b.MaxRequestsPerDay <= 0 {
		b.MaxRequestsPerDay = defaultMaxRequestsPerDay
	}
	if b.MaxRequestsPerDay > maxRequestsPerDayCeiling {
		b.MaxRequestsPerDay = maxRequestsPerDayCeiling
	}
	if b.MaxIncidentReportsPerEpisode <= 0 {
		b.MaxIncidentReportsPerEpisode = defaultMaxIncidentReportsPerEpisode
	}
	if b.MaxIncidentReportsPerEpisode > maxIncidentReportsPerEpisodeCeiling {
		b.MaxIncidentReportsPerEpisode = maxIncidentReportsPerEpisodeCeiling
	}
	return b
}

// BudgetStatus is a read-only utilization snapshot used by dashboards and doctor checks.
type BudgetStatus struct {
	Enabled                      bool `json:"enabled"`
	UsedToday                    int  `json:"used_today"`
	MaxRequestsPerDay            int  `json:"max_requests_per_day"`
	MaxIncidentReportsPerEpisode int  `json:"max_incident_reports_per_episode"`
}

// SetLedger attaches the persistent request ledger. Without one, budgets are tracked in memory
// for the lifetime of the advisor.
func (a *Advisor) SetLedger(ledger RequestLedger) {
	if a == nil {
		return
	}
	a.mu.Lock()
	a.ledger = ledger
	a.mu.Unlock()
}

// BudgetStatus reports today's provider request count against the configured budget.
func (a *Advisor) BudgetStatus() BudgetStatus {
	if a == nil {
		return BudgetStatus{}
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	b := a.budget()
	since := a.startOfDayLocked()
	usedTotal := 0
	for _, k := range allBudgetKinds {
		n, _ := a.requestCountLocked(k, since)
		usedTotal += n
	}
	return BudgetStatus{
		Enabled:                      a.cfg.Enabled && a.cfg.APIBaseURL != "",
		UsedToday:                    usedTotal,
		MaxRequestsPerDay:            b.MaxRequestsPerDay,
		MaxIncidentReportsPerEpisode: b.MaxIncidentReportsPerEpisode,
	}
}

// IncidentReportsUsed reports how many AI briefs the incident episode already received today.
func (a *Advisor) IncidentReportsUsed(incidentID string) (int, error) {
	if a == nil {
		return 0, nil
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.requestCountLocked(RequestKindIncidentReport, a.startOfDayLocked(), incidentID)
}

func (a *Advisor) budget() Budget {
	return Budget{
		MaxRequestsPerDay:            a.cfg.MaxRequestsPerDay,
		MaxIncidentReportsPerEpisode: a.cfg.MaxIncidentReportsPerEpisode,
	}.normalized()
}

func (a *Advisor) now() time.Time {
	if a.clock != nil {
		return a.clock().UTC()
	}
	return time.Now().UTC()
}

func (a *Advisor) startOfDayLocked() time.Time {
	now := a.now()
	return time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, time.UTC)
}

func (a *Advisor) dayKeyLocked() string {
	return a.now().Format("2006-01-02")
}

// requestCountLocked counts budgeted requests of one kind since the instant, optionally
// restricted to one incident episode. Callers hold a.mu.
func (a *Advisor) requestCountLocked(kind string, since time.Time, incidentKey ...string) (int, error) {
	if a.ledger != nil {
		if len(incidentKey) > 0 && incidentKey[0] != "" {
			return a.ledger.CountAIRequestsForIncident(kind, incidentKey[0], since)
		}
		return a.ledger.CountAIRequests(kind, since)
	}
	a.rollInMemoryLocked()
	if len(incidentKey) > 0 && incidentKey[0] != "" {
		return a.memEpisodes[kind+"|"+incidentKey[0]], nil
	}
	return a.memByKind[kind], nil
}

// reserveLocked records one budgeted request before it is sent, so a failing provider can
// never trigger unbounded retries. Callers hold a.mu.
func (a *Advisor) reserveLocked(kind, incidentKey string, at time.Time) error {
	if a.ledger != nil {
		return a.ledger.RecordAIRequest(storage.AIRequestRecord{
			Day: at.Format("2006-01-02"), Kind: kind, IncidentKey: incidentKey, Status: "requested", CreatedAt: at,
		})
	}
	a.rollInMemoryLocked()
	a.memByKind[kind]++
	if incidentKey != "" {
		a.memEpisodes[kind+"|"+incidentKey]++
	}
	return nil
}

// rollInMemoryLocked resets the in-memory counters when the UTC day changes.
func (a *Advisor) rollInMemoryLocked() {
	day := a.dayKeyLocked()
	if a.memDay == day {
		return
	}
	a.memDay = day
	a.memByKind = map[string]int{}
	a.memEpisodes = map[string]int{}
}

// reserve consumes one unit of the daily request budget or returns ErrBudgetExhausted. An
// unreadable or unwritable ledger fails closed: no provider call happens without a budget.
func (a *Advisor) reserve(kind, incidentKey string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	b := a.budget()
	since := a.startOfDayLocked()
	total := 0
	for _, k := range allBudgetKinds {
		n, err := a.requestCountLocked(k, since)
		if err != nil {
			return fmt.Errorf("%w: %w", ErrBudgetUnreadable, err)
		}
		total += n
	}
	if total >= b.MaxRequestsPerDay {
		return fmt.Errorf("%w: %d requests already made today (ai.max_requests_per_day)", ErrBudgetExhausted, total)
	}
	if err := a.reserveLocked(kind, incidentKey, a.now()); err != nil {
		return fmt.Errorf("%w: %w", ErrBudgetUnreadable, err)
	}
	return nil
}

// SummarizeIncidentManual is the operator-requested variant of SummarizeIncident: it bypasses
// the per-episode cadence limit because a person explicitly asked for a fresh brief, but it
// still respects the daily request budget and stays strictly advisory.
func (a *Advisor) SummarizeIncidentManual(ctx context.Context, in IncidentReportInput) AdvisoryIncidentReport {
	return a.summarizeIncident(ctx, in, true)
}
