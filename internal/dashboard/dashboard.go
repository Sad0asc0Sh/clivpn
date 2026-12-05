// Package dashboard builds the single operational picture shared by the CLI, the Telegram
// panel and the unified status command. It states one fact per component and grades every
// piece of evidence; it deliberately never blends them into a health score.
package dashboard

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"time"

	"clivpn/internal/benchmark"
	"clivpn/internal/benchmark/aggregate"
	"clivpn/internal/benchmark/evidence"
	"clivpn/internal/storage"
)

// Component states.
const (
	StateOK       = "ok"
	StateDegraded = "degraded"
	StateDown     = "down"
	StatePaused   = "paused"
	StateStopped  = "stopped"
	StateOff      = "off"
	StateUnknown  = "unknown"
)

// Evidence grades. They are reported side by side and never averaged.
const (
	// GradeMeasured is fresh evidence from real runtime measurements.
	GradeMeasured = "measured"
	// GradeStale is real evidence that outlived its validity window.
	GradeStale = "stale"
	// GradeMissing means nothing was collected.
	GradeMissing = "missing"
	// GradeSynthetic is a demo or fixture value, not a measurement.
	GradeSynthetic = "synthetic"
	// GradeLabOnly comes from the isolated lab and says nothing about production.
	GradeLabOnly = "lab-only"
)

// Component is one line of the operational picture.
type Component struct {
	Name   string `json:"name"`
	State  string `json:"state"`
	Detail string `json:"detail,omitempty"`
}

// Evidence is one graded evidence statement.
type Evidence struct {
	Kind   string `json:"kind"`
	Grade  string `json:"grade"`
	Detail string `json:"detail"`
}

// ISPCoverage is the evidence coverage of one ISP family.
type ISPCoverage struct {
	ISP             string    `json:"isp"`
	Coverage        string    `json:"coverage"`
	Quality         string    `json:"quality"`
	VerifiedAgents  int       `json:"verified_agents"`
	Workloads       int       `json:"completed_workloads"`
	LastMeasuredAt  time.Time `json:"last_measured_at,omitempty"`
	Fresh           bool      `json:"fresh"`
	OperationalHint string    `json:"operational_hint,omitempty"`
}

// Quality separates download from upload and keeps unmeasured values absent.
type Quality struct {
	Objective       string   `json:"objective"`
	DownloadMbps    *float64 `json:"download_mbps,omitempty"`
	UploadMbps      *float64 `json:"upload_mbps,omitempty"`
	RTTP50Ms        *float64 `json:"rtt_p50_ms,omitempty"`
	JitterMs        *float64 `json:"jitter_ms,omitempty"`
	PacketLossRate  *float64 `json:"packet_loss_rate,omitempty"`
	Samples         int      `json:"samples"`
	Grade           string   `json:"grade"`
	Cohort          string   `json:"cohort,omitempty"`
	LimitationsText string   `json:"limitations,omitempty"`
}

// Incident is one open incident.
type Incident struct {
	ID            string    `json:"id"`
	ServiceID     string    `json:"service_id"`
	Category      string    `json:"category"`
	Severity      string    `json:"severity"`
	Summary       string    `json:"summary"`
	Since         time.Time `json:"since"`
	EvidenceStale bool      `json:"evidence_stale"`
}

// Attention is one action the operator has to take or know about.
type Attention struct {
	Severity string `json:"severity"`
	Code     string `json:"code"`
	Detail   string `json:"detail"`
}

// Workflow is the last known state of one bundled n8n workflow.
type Workflow struct {
	Name           string    `json:"name"`
	State          string    `json:"state"`
	Published      bool      `json:"published"`
	Registered     bool      `json:"registered"`
	LastVerifiedAt time.Time `json:"last_verified_at,omitempty"`
}

// RecoveryOutcome summarizes one recent automated or operator recovery action.
type RecoveryOutcome struct {
	OperationID      string    `json:"operation_id"`
	ServiceID        string    `json:"service_id"`
	Action           string    `json:"action"`
	Status           string    `json:"status"`
	RollbackVerified bool      `json:"rollback_verified,omitempty"`
	UpdatedAt        time.Time `json:"updated_at"`
}

// Model is the unified dashboard.
type Model struct {
	GeneratedAt      time.Time         `json:"generated_at"`
	Version          string            `json:"version"`
	Mode             string            `json:"mode"`
	Objective        string            `json:"objective"`
	Service          Component         `json:"service"`
	Autopilot        Component         `json:"autopilot"`
	Servers          Component         `json:"servers"`
	DNS              Component         `json:"dns"`
	N8N              Component         `json:"n8n"`
	AI               Component         `json:"ai"`
	Incidents        []Incident        `json:"incidents"`
	Recovery         Component         `json:"recovery"`
	RecentRecoveries []RecoveryOutcome `json:"recent_recoveries,omitempty"`
	Quality          Quality           `json:"quality"`
	ISPCoverage      []ISPCoverage     `json:"isp_coverage"`
	Evidence         []Evidence        `json:"evidence"`
	Attention        []Attention       `json:"attention"`
	Locks            Component         `json:"locks"`
	// Facts behind the component lines.
	AutopilotFacts AutopilotFacts `json:"autopilot_facts"`
	N8NFacts       N8NFacts       `json:"n8n_facts"`
	AIFacts        AIFacts        `json:"ai_facts"`
	DNSFacts       DNSFacts       `json:"dns_facts"`
}

// AutopilotFacts is the control-plane state in plain data.
type AutopilotFacts struct {
	Loaded            bool
	Enabled           bool
	Mode              string
	GlobalPaused      bool
	DNSPaused         bool
	N8NPaused         bool
	EmergencyStop     bool
	EmergencyStopBy   string
	EmergencyStopWhy  string
	EmergencyStopAt   time.Time
	Coordinator       string
	LastEvaluatedAt   time.Time
	ProbeInterval     time.Duration
	FrozenServices    []string
	ProtectedInbounds int
	ComponentPaused   map[string]bool
	PendingPlans      int
	ActiveOperations  int
}

// N8NFacts is the orchestration state in plain data.
type N8NFacts struct {
	Enabled          bool
	Paused           bool
	Reachable        bool
	Mode             string
	BaseURL          string
	Version          string
	Error            string
	CheckedAt        time.Time
	OutboxQueued     int
	OutboxDeadLetter int
	Workflows        []Workflow
	RecommendedNotes int
}

// AIFacts is the advisory AI state in plain data.
type AIFacts struct {
	Enabled         bool
	Provider        string
	UsedToday       int
	MaxPerDay       int
	LastProviderOK  bool
	LastProviderAt  time.Time
	OfflineFallback bool
}

// DNSFacts is the managed DNS state in plain data.
type DNSFacts struct {
	Enabled     bool
	Provider    string
	Endpoints   int
	Frozen      int
	HealthKnown int
	Healthy     int
}

// Sources supplies everything Build reads. Every field is optional; a missing source is
// reported as unknown or missing evidence, never guessed.
type Sources struct {
	Version   string
	Mode      string
	Objective string
	Now       func() time.Time
	Store     *storage.Store
	// TelemetryAt is the time of the latest real telemetry observation.
	TelemetryAt func() (time.Time, bool)
	Autopilot   AutopilotFacts
	N8N         N8NFacts
	AI          AIFacts
	DNS         DNSFacts
	// Aggregates supplies benchmark evidence; it defaults to the stored aggregates.
	Aggregates func() ([]aggregate.Aggregate, error)
}

// Build assembles the unified dashboard from facts.
func Build(_ context.Context, src Sources) Model {
	now := time.Now().UTC()
	if src.Now != nil {
		now = src.Now().UTC()
	}
	m := Model{
		GeneratedAt: now, Version: src.Version, Mode: src.Mode, Objective: src.Objective,
		AutopilotFacts: src.Autopilot, N8NFacts: src.N8N, AIFacts: src.AI, DNSFacts: src.DNS,
	}
	telemetry := Evidence{Kind: "telemetry", Grade: GradeMissing, Detail: "no telemetry observation recorded"}
	at, ok := resolveTelemetryAt(src)
	switch {
	case ok && now.Sub(at) <= 5*time.Minute:
		telemetry = Evidence{Kind: "telemetry", Grade: GradeMeasured, Detail: "latest observation " + ago(now, at)}
		m.Service = Component{Name: "service", State: StateOK, Detail: "telemetry " + ago(now, at)}
	case ok && now.Sub(at) <= 24*time.Hour:
		telemetry = Evidence{Kind: "telemetry", Grade: GradeStale, Detail: "latest observation " + ago(now, at)}
		m.Service = Component{Name: "service", State: StateDegraded, Detail: "telemetry stale (" + ago(now, at) + ")"}
	case ok:
		telemetry = Evidence{Kind: "telemetry", Grade: GradeStale, Detail: "latest observation " + ago(now, at)}
		m.Service = Component{Name: "service", State: StateDown, Detail: "no telemetry since " + ago(now, at)}
	default:
		m.Service = Component{Name: "service", State: StateUnknown, Detail: "no telemetry observation recorded"}
	}
	m.Evidence = append(m.Evidence, telemetry)

	m.Servers, _ = buildServers(src.Store, now)
	if m.Servers.State == StateDown {
		m.Attention = append(m.Attention, Attention{Severity: "critical", Code: "servers_offline", Detail: m.Servers.Detail})
	}
	m.Autopilot = buildAutopilot(src.Autopilot, now)
	switch {
	case src.Autopilot.EmergencyStop:
		m.Attention = append(m.Attention, Attention{Severity: "critical", Code: "emergency_stop", Detail: "emergency stop engaged"})
	case src.Autopilot.GlobalPaused:
		m.Attention = append(m.Attention, Attention{Severity: "warning", Code: "automation_paused", Detail: "autopilot paused by operator"})
	}
	if src.Autopilot.PendingPlans > 0 {
		m.Attention = append(m.Attention, Attention{Severity: "warning", Code: "pending_approvals", Detail: fmt.Sprintf("%d recovery plan(s) awaiting operator approval", src.Autopilot.PendingPlans)})
	}
	m.DNS = buildDNS(src.DNS)
	m.N8N = buildN8N(src.N8N, now, &m)
	m.AI = buildAI(src.AI, now, &m)
	m.Locks = buildLocks(src.Autopilot)
	if src.Store != nil {
		m.Incidents = buildIncidents(src.Store, now, &m)
		m.Recovery = buildRecovery(src.Store, &m)
	} else {
		m.Recovery = Component{Name: "recovery", State: StateUnknown}
	}
	m.Quality, m.ISPCoverage = buildQuality(src, now, &m)
	return m
}

func resolveTelemetryAt(src Sources) (time.Time, bool) {
	if src.TelemetryAt != nil {
		return src.TelemetryAt()
	}
	if src.Store == nil {
		return time.Time{}, false
	}
	ws, err := src.Store.LatestWindowStart()
	if err != nil || ws.IsZero() {
		return time.Time{}, false
	}
	return ws, true
}

func ago(now, t time.Time) string {
	d := now.Sub(t)
	switch {
	case d < time.Minute:
		return fmt.Sprintf("%ds ago", int(d.Seconds()))
	case d < time.Hour:
		return fmt.Sprintf("%dm ago", int(d.Minutes()))
	case d < 24*time.Hour:
		return fmt.Sprintf("%dh ago", int(d.Hours()))
	default:
		return fmt.Sprintf("%dd ago", int(d.Hours()/24))
	}
}

func buildServers(st *storage.Store, now time.Time) (Component, []storage.Node) {
	if st == nil {
		return Component{Name: "servers", State: StateUnknown, Detail: "state store unavailable"}, nil
	}
	nodes, err := st.Nodes()
	if err != nil {
		return Component{Name: "servers", State: StateUnknown, Detail: "node state unreadable"}, nil
	}
	if len(nodes) == 0 {
		return Component{Name: "servers", State: StateUnknown, Detail: "no servers registered"}, nodes
	}
	online := 0
	for _, n := range nodes {
		if n.Online && now.Sub(n.LastHeartbeat) < 3*time.Minute {
			online++
		}
	}
	state := StateOK
	switch {
	case online == 0:
		state = StateDown
	case online < len(nodes):
		state = StateDegraded
	}
	return Component{Name: "servers", State: state, Detail: fmt.Sprintf("%d of %d online", online, len(nodes))}, nodes
}

func buildAutopilot(f AutopilotFacts, now time.Time) Component {
	c := Component{Name: "autopilot"}
	switch {
	case !f.Enabled:
		c.State, c.Detail = StateOff, "automation disabled"
	case f.EmergencyStop:
		c.State, c.Detail = StateStopped, "emergency stop engaged"
	case !f.Loaded:
		c.State, c.Detail = StateUnknown, "control plane not loaded"
	case f.GlobalPaused:
		c.State, c.Detail = StatePaused, "paused by operator"
	default:
		c.Detail = "mode " + f.Mode
		if f.Coordinator != "" {
			c.Detail += ", coordinator " + f.Coordinator
		}
		if !f.LastEvaluatedAt.IsZero() {
			c.Detail += ", evaluated " + ago(now, f.LastEvaluatedAt)
		}
		c.State = StateOK
		if f.LastEvaluatedAt.IsZero() {
			c.State, c.Detail = StateUnknown, "no evaluation cycle completed yet"
		}
	}
	return c
}

func buildDNS(f DNSFacts) Component {
	switch {
	case !f.Enabled:
		return Component{Name: "dns", State: StateOff, Detail: "DNS manager disabled"}
	case f.HealthKnown > 0 && f.Healthy == 0:
		return Component{Name: "dns", State: StateDown, Detail: fmt.Sprintf("%s: %d of %d endpoints healthy", f.Provider, f.Healthy, f.HealthKnown)}
	case f.HealthKnown > 0 && f.Healthy < f.HealthKnown:
		return Component{Name: "dns", State: StateDegraded, Detail: fmt.Sprintf("%s: %d of %d endpoints healthy", f.Provider, f.Healthy, f.HealthKnown)}
	default:
		return Component{Name: "dns", State: StateOK, Detail: fmt.Sprintf("%s: %d managed endpoint(s)", f.Provider, f.Endpoints)}
	}
}

func buildN8N(f N8NFacts, now time.Time, m *Model) Component {
	c := Component{Name: "n8n"}
	ev := Evidence{Kind: "n8n_workflow_verification", Grade: GradeMissing, Detail: "no workflow has been verified yet"}
	defer func() { m.Evidence = append(m.Evidence, ev) }()
	switch {
	case !f.Enabled:
		c.State, c.Detail = StateOff, "n8n disabled"
		return c
	case f.Error != "":
		c.State, c.Detail = StateDown, f.Error
	case !f.Reachable && f.CheckedAt.IsZero():
		c.State, c.Detail = StateUnknown, "n8n has not been checked"
	case f.Paused:
		c.State, c.Detail = StatePaused, "dispatch paused"
	case !f.Reachable:
		c.State, c.Detail = StateDown, "unreachable"
		m.Attention = append(m.Attention, Attention{Severity: "warning", Code: "n8n_unreachable", Detail: "n8n control endpoint unreachable; deterministic local controls remain active"})
	default:
		c.State, c.Detail = StateOK, "reachable"
		if f.Version != "" {
			c.Detail += ", n8n " + f.Version
		}
		if f.OutboxDeadLetter > 0 {
			c.State = StateDegraded
			c.Detail += fmt.Sprintf(", %d dead-letter dispatch(es)", f.OutboxDeadLetter)
			m.Attention = append(m.Attention, Attention{Severity: "warning", Code: "n8n_dead_letter", Detail: fmt.Sprintf("%d dispatches dead-lettered", f.OutboxDeadLetter)})
		}
	}
	current, verified := 0, 0
	for _, w := range f.Workflows {
		if w.State == "current" {
			current++
		}
		if !w.LastVerifiedAt.IsZero() && now.Sub(w.LastVerifiedAt) <= 24*time.Hour {
			verified++
		}
	}
	switch {
	case len(f.Workflows) == 0:
		m.Attention = append(m.Attention, Attention{Severity: "warning", Code: "n8n_workflows_unknown", Detail: "bundled workflows were never verified on this instance"})
	case verified < len(f.Workflows):
		ev.Grade, ev.Detail = GradeStale, fmt.Sprintf("%d of %d workflows verified in the last 24h", verified, len(f.Workflows))
	default:
		ev.Grade, ev.Detail = GradeMeasured, fmt.Sprintf("%d of %d workflows verified in the last 24h", verified, len(f.Workflows))
	}
	if current < len(f.Workflows) {
		m.Attention = append(m.Attention, Attention{Severity: "warning", Code: "n8n_workflows_not_current", Detail: fmt.Sprintf("%d bundled workflow(s) missing, drifted or unpublished", len(f.Workflows)-current)})
	}
	if f.RecommendedNotes > 0 {
		c.Detail += fmt.Sprintf(", %d hardening note(s)", f.RecommendedNotes)
	}
	return c
}

func buildAI(f AIFacts, now time.Time, m *Model) Component {
	c := Component{Name: "ai"}
	switch {
	case !f.Enabled:
		c.State, c.Detail = StateOff, "advisory AI disabled"
	case f.UsedToday >= f.MaxPerDay && f.MaxPerDay > 0:
		c.State, c.Detail = StateDegraded, fmt.Sprintf("daily request budget used (%d/%d); deterministic briefs until tomorrow", f.UsedToday, f.MaxPerDay)
	case f.Provider != "" && !f.LastProviderAt.IsZero() && now.Sub(f.LastProviderAt) <= 24*time.Hour && !f.LastProviderOK:
		c.State, c.Detail = StateDegraded, "provider failed on the last request; deterministic offline briefs in use"
	default:
		c.State = StateOK
		c.Detail = fmt.Sprintf("advisory only, %d/%d requests today", f.UsedToday, f.MaxPerDay)
	}
	return c
}

func buildLocks(f AutopilotFacts) Component {
	c := Component{Name: "locks"}
	n := len(f.FrozenServices) + f.ProtectedInbounds
	if n == 0 {
		c.State, c.Detail = StateOK, "no manual lock"
		return c
	}
	c.State = StatePaused
	c.Detail = fmt.Sprintf("%d frozen service(s), %d protected inbound(s)", len(f.FrozenServices), f.ProtectedInbounds)
	return c
}

func buildIncidents(st *storage.Store, now time.Time, m *Model) []Incident {
	rows, err := st.ListServiceIncidents("", 100)
	if err != nil {
		return nil
	}
	var out []Incident
	stale := 0
	for _, r := range rows {
		switch r.Status {
		case "resolved", "suppressed", "closed":
			continue
		}
		inc := Incident{
			ID: r.IncidentID, ServiceID: r.ServiceID, Category: r.Category, Severity: r.Severity,
			Summary: r.Summary, Since: r.FirstDetectedAt,
		}
		if !r.EvidenceExpiresAt.IsZero() && now.After(r.EvidenceExpiresAt) {
			inc.EvidenceStale = true
			stale++
		}
		out = append(out, inc)
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Since.After(out[j].Since) })
	if len(out) > 0 {
		critical := 0
		for _, inc := range out {
			if inc.Severity == "critical" {
				critical++
			}
		}
		sev := "warning"
		if critical > 0 {
			sev = "critical"
		}
		m.Attention = append(m.Attention, Attention{Severity: sev, Code: "open_incidents",
			Detail: fmt.Sprintf("%d open incident(s), %d critical", len(out), critical)})
	}
	if stale > 0 {
		m.Evidence = append(m.Evidence, Evidence{Kind: "incident_evidence", Grade: GradeStale, Detail: fmt.Sprintf("%d open incident(s) rely on expired evidence", stale)})
	}
	return out
}

func buildRecovery(st *storage.Store, m *Model) Component {
	ops, err := st.ListAutomationOperations("", 50)
	if err != nil {
		return Component{Name: "recovery", State: StateUnknown, Detail: "operation history unreadable"}
	}
	if len(ops) == 0 {
		return Component{Name: "recovery", State: StateOK, Detail: "no recovery operation has run"}
	}
	counts := map[string]int{}
	order := []string{}
	for _, op := range ops {
		if _, seen := counts[op.Status]; !seen {
			order = append(order, op.Status)
		}
		counts[op.Status]++
	}
	var parts []string
	for _, s := range order {
		parts = append(parts, fmt.Sprintf("%d %s", counts[s], s))
	}
	state := StateOK
	last := ops[0]
	if last.Status == "failed" || last.Status == "rolled_back" {
		state = StateDegraded
	}
	limit := 5
	if len(ops) < limit {
		limit = len(ops)
	}
	for i := 0; i < limit; i++ {
		op := ops[i]
		m.RecentRecoveries = append(m.RecentRecoveries, RecoveryOutcome{
			OperationID:      op.OperationID,
			ServiceID:        op.ServiceID,
			Action:           op.Action,
			Status:           op.Status,
			RollbackVerified: op.RollbackVerified,
			UpdatedAt:        op.UpdatedAt,
		})
	}
	return Component{Name: "recovery", State: state, Detail: "recent: " + strings.Join(parts, ", ")}
}

func buildQuality(src Sources, now time.Time, m *Model) (Quality, []ISPCoverage) {
	aggs, err := loadAggregates(src, now)
	q := Quality{Objective: src.Objective, Grade: GradeMissing}
	ev := Evidence{Kind: "benchmark", Grade: GradeMissing, Detail: "no benchmark evidence stored"}
	if err != nil {
		ev.Detail = "benchmark evidence unreadable"
	}
	fresh, stale, synthetic, lab := 0, 0, 0, 0
	var best *aggregate.Aggregate
	for i := range aggs {
		a := &aggs[i]
		switch gradeOf(a, now) {
		case GradeMeasured:
			fresh++
			if best == nil || a.LastMeasuredAt.After(best.LastMeasuredAt) {
				best = a
			}
		case GradeStale:
			stale++
		case GradeSynthetic:
			synthetic++
		case GradeLabOnly:
			lab++
		}
	}
	// The grades are counted side by side; none of them stands in for another.
	breakdown := fmt.Sprintf("fresh real-runtime %d, stale %d, synthetic %d, lab-only %d", fresh, stale, synthetic, lab)
	switch {
	case fresh > 0:
		ev.Grade, ev.Detail = GradeMeasured, breakdown
	case stale > 0:
		ev.Grade, ev.Detail = GradeStale, breakdown
	case lab > 0 && synthetic == 0:
		ev.Grade, ev.Detail = GradeLabOnly, breakdown
	case synthetic > 0:
		ev.Grade, ev.Detail = GradeSynthetic, breakdown
	}
	m.Evidence = append(m.Evidence, ev)
	if synthetic > 0 && lab > 0 {
		m.Evidence = append(m.Evidence, Evidence{
			Kind:   "benchmark_lab",
			Grade:  GradeLabOnly,
			Detail: fmt.Sprintf("%d isolated lab-only aggregate(s) stored separately from production", lab),
		})
	}
	switch {
	case best != nil:
		q.Grade = GradeMeasured
		q.Cohort = cohortLabel(best.Key)
		q.Samples = best.IndependentWindows
		q.DownloadMbps, q.UploadMbps = medianOf(best.DownloadMbps), medianOf(best.UploadMbps)
		q.RTTP50Ms, q.JitterMs, q.PacketLossRate = medianOf(best.RTTP50Ms), medianOf(best.JitterMs), medianOf(best.PacketLossRate)
		q.LimitationsText = strings.Join(best.Caveats, "; ")
	case stale > 0:
		q.Grade = GradeStale
	case lab > 0 && synthetic == 0:
		q.Grade = GradeLabOnly
	case synthetic > 0:
		q.Grade = GradeSynthetic
	}
	coverage := aggregate.BuildISPCoverage(aggs, now)
	out := make([]ISPCoverage, 0, len(coverage))
	for _, c := range coverage {
		out = append(out, ISPCoverage{
			ISP: c.ISPFamily, Coverage: string(c.CoverageStatus), Quality: c.EvidenceQuality,
			VerifiedAgents: c.VerifiedAgents, Workloads: c.CompletedWorkloads, LastMeasuredAt: c.LastMeasuredAt,
			Fresh: !c.LastMeasuredAt.IsZero() && now.Sub(c.LastMeasuredAt) <= 7*24*time.Hour,
		})
	}
	return q, out
}

func loadAggregates(src Sources, now time.Time) ([]aggregate.Aggregate, error) {
	if src.Aggregates != nil {
		return src.Aggregates()
	}
	if src.Store == nil {
		return nil, nil
	}
	// Expired aggregates are loaded on purpose so stale evidence can be told apart from none.
	return evidence.LoadAggregates(src.Store, storage.BenchmarkAggregateFilter{IncludeExpired: true}, now)
}

// gradeOf grades one aggregate by its source and freshness.
func gradeOf(a *aggregate.Aggregate, now time.Time) string {
	switch a.Key.EvidenceSource {
	case benchmark.SourceSyntheticDemo:
		return GradeSynthetic
	case benchmark.SourceLabValidation:
		return GradeLabOnly
	}
	if !a.Fresh || (!a.ExpiresAt.IsZero() && now.After(a.ExpiresAt)) {
		return GradeStale
	}
	return GradeMeasured
}

func medianOf(s aggregate.MetricSummary) *float64 {
	if s.State != "measured" {
		return nil
	}
	v := s.Median
	return &v
}

func cohortLabel(k aggregate.PartitionKey) string {
	var parts []string
	for _, p := range []string{k.ISPFamily, k.AccessType, k.NodeID} {
		if p != "" {
			parts = append(parts, p)
		}
	}
	return strings.Join(parts, "/")
}

// HasAttention reports whether anything needs the operator.
func (m Model) HasAttention() bool { return len(m.Attention) > 0 }
