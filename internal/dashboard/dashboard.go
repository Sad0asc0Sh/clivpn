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
	StateBlocked  = "blocked"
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
	// GradeUnattributed means data lacks verified operational attribution.
	GradeUnattributed = "unattributed"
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
	RTTP95Ms        *float64 `json:"rtt_p95_ms,omitempty"`
	LoadedLatencyMs *float64 `json:"loaded_latency_ms,omitempty"`
	SuccessRate     *float64 `json:"success_rate,omitempty"`
	JitterMs        *float64 `json:"jitter_ms,omitempty"`
	PacketLossRate  *float64 `json:"packet_loss_rate,omitempty"`
	Samples         int      `json:"samples"`
	Grade           string   `json:"grade"`
	TrustLevel      string   `json:"trust_level,omitempty"`
	Cohort          string   `json:"cohort,omitempty"`
	LimitationsText string   `json:"limitations,omitempty"`
}

// TruthFlags keeps distinct Section 7 operational realities explicitly separated
// so monitoring liveness is never conflated with service connectivity, integrations,
// autopilot authorization, or active measurement evidence.
type TruthFlags struct {
	MonitoringEnabled     bool   `json:"monitoring_enabled"`
	MonitoringOperational bool   `json:"monitoring_operational"`
	ServiceHealthKnown    bool   `json:"service_health_known"`
	IntegrationsConnected int    `json:"integrations_connected"`
	IntegrationsTotal     int    `json:"integrations_total"`
	MCPStatus             string `json:"mcp_status,omitempty"`
	AutopilotAuthorized   bool   `json:"autopilot_authorized"`
	AutopilotActive       bool   `json:"autopilot_active"`
	EvidenceAvailable     bool   `json:"evidence_available"`
	BenchmarkAgents       int    `json:"benchmark_agents"`
	CoreInventoryCount    int    `json:"core_inventory_count"`
	LabProfiles           int    `json:"lab_profiles"`
	LabRuns               int    `json:"lab_runs"`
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
	ICMPOnly      bool      `json:"icmp_only,omitempty"`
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
	GeneratedAt          time.Time         `json:"generated_at"`
	Version              string            `json:"version"`
	Mode                 string            `json:"mode"`
	Objective            string            `json:"objective"`
	Service              Component         `json:"service"`
	Monitoring           Component         `json:"monitoring"`
	AppHealth            Component         `json:"app_health"`
	MeasurementFreshness Component         `json:"measurement_freshness"`
	MeasurementTrust     Component         `json:"measurement_trust"`
	AutomationReadiness  Component         `json:"automation_readiness"`
	Autopilot            Component         `json:"autopilot"`
	Servers              Component         `json:"servers"`
	DNS                  Component         `json:"dns"`
	N8N                  Component         `json:"n8n"`
	AI                   Component         `json:"ai"`
	Incidents            []Incident        `json:"incidents"`
	Recovery             Component         `json:"recovery"`
	RecentRecoveries     []RecoveryOutcome `json:"recent_recoveries,omitempty"`
	Quality              Quality           `json:"quality"`
	ISPCoverage          []ISPCoverage     `json:"isp_coverage"`
	Evidence             []Evidence        `json:"evidence"`
	Attention            []Attention       `json:"attention"`
	Locks                Component         `json:"locks"`
	Truth                TruthFlags        `json:"truth"`
	// Facts behind the component lines.
	AutopilotFacts AutopilotFacts `json:"autopilot_facts"`
	ReadinessFacts ReadinessFacts `json:"readiness_facts"`
	N8NFacts       N8NFacts       `json:"n8n_facts"`
	AIFacts        AIFacts        `json:"ai_facts"`
	DNSFacts       DNSFacts       `json:"dns_facts"`
}

// AutopilotFacts is the control-plane state in plain data.
type AutopilotFacts struct {
	Loaded               bool
	Enabled              bool
	Mode                 string
	ConfigMode           string
	PersistedMode        string
	ModeMismatch         bool
	AuthorizationRevoked bool
	LastCycleFailed      int
	LastCycleError       string
	GlobalPaused         bool
	DNSPaused            bool
	N8NPaused            bool
	EmergencyStop        bool
	EmergencyStopBy      string
	EmergencyStopWhy     string
	EmergencyStopAt      time.Time
	Coordinator          string
	LastEvaluatedAt      time.Time
	ProbeInterval        time.Duration
	FrozenServices       []string
	ProtectedInbounds    int
	ComponentPaused      map[string]bool
	PendingPlans         int
	ActiveOperations     int
}

// ReadinessFacts conveys unified autopilot readiness in plain data without importing automation.
type ReadinessFacts struct {
	Evaluated           bool   `json:"evaluated"`
	OverallState        string `json:"overall_state,omitempty"`
	MonitoringReady     bool   `json:"monitoring_ready"`
	ApprovalReady       bool   `json:"approval_ready"`
	ControlledAutoReady bool   `json:"controlled_auto_ready"`
	Authorized          bool   `json:"authorized"`
	MandatoryMissing    int    `json:"mandatory_missing"`
	OptionalDegraded    int    `json:"optional_degraded"`
	Summary             string `json:"summary,omitempty"`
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

// DNSFacts is the managed and discovered DNS state in plain data.
type DNSFacts struct {
	Enabled           bool
	Provider          string
	Endpoints         int
	Frozen            int
	HealthKnown       int
	Healthy           int
	ManagedRecords    int
	DiscoveredRecords int
	DiscoveryState    string
	ProviderAvailable bool
}

// Sources supplies everything Build reads. Every field is optional; a missing source is
// reported as unknown or missing evidence, never guessed.
type Sources struct {
	Version   string
	Mode      string
	Objective string
	Now       func() time.Time
	Store     *storage.Store
	// LocalNodeID is the configured identity of the panel host, used to resolve
	// role-aware heartbeat sources consistently.
	LocalNodeID string
	// TelemetryAt is the time of the latest real telemetry observation.
	TelemetryAt func() (time.Time, bool)
	Autopilot   AutopilotFacts
	Readiness   ReadinessFacts
	N8N         N8NFacts
	AI          AIFacts
	DNS         DNSFacts
	Truth       TruthFlags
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
		AutopilotFacts: src.Autopilot, ReadinessFacts: src.Readiness, N8NFacts: src.N8N, AIFacts: src.AI, DNSFacts: src.DNS,
	}
	if src.Store != nil {
		m.Incidents = buildIncidents(src.Store, now, &m)
		m.Recovery = buildRecovery(src.Store, &m)
	} else {
		m.Recovery = Component{Name: "recovery", State: StateUnknown}
	}

	infraIncidents := 0
	for _, inc := range m.Incidents {
		if inc.Category == "measurement_infrastructure_failure" {
			infraIncidents++
		}
	}

	telemetry := Evidence{Kind: "telemetry", Grade: GradeMissing, Detail: "no telemetry observation recorded"}
	at, ok := resolveTelemetryAt(src)
	switch {
	case ok && now.Sub(at) <= 5*time.Minute:
		telemetry = Evidence{Kind: "telemetry", Grade: GradeMeasured, Detail: "latest observation " + ago(now, at)}
		m.Monitoring = Component{Name: "monitoring", State: StateOK, Detail: "telemetry " + ago(now, at)}
	case ok && now.Sub(at) <= 24*time.Hour:
		telemetry = Evidence{Kind: "telemetry", Grade: GradeStale, Detail: "latest observation " + ago(now, at)}
		m.Monitoring = Component{Name: "monitoring", State: StateDegraded, Detail: "telemetry stale (" + ago(now, at) + ")"}
	case ok:
		telemetry = Evidence{Kind: "telemetry", Grade: GradeStale, Detail: "latest observation " + ago(now, at)}
		m.Monitoring = Component{Name: "monitoring", State: StateDown, Detail: "no telemetry since " + ago(now, at)}
	default:
		m.Monitoring = Component{Name: "monitoring", State: StateUnknown, Detail: "no telemetry observation recorded"}
	}
	if infraIncidents > 0 || src.Autopilot.LastCycleFailed > 0 {
		m.Monitoring.State = StateDegraded
		var reasons []string
		if infraIncidents > 0 {
			reasons = append(reasons, fmt.Sprintf("%d measurement infra failure(s)", infraIncidents))
		}
		if src.Autopilot.LastCycleFailed > 0 {
			reasons = append(reasons, fmt.Sprintf("%d cycle evaluation error(s)", src.Autopilot.LastCycleFailed))
			m.Attention = append(m.Attention, Attention{
				Severity: "warning",
				Code:     "cycle_eval_error",
				Detail:   src.Autopilot.LastCycleError,
			})
		}
		m.Monitoring.Detail = strings.Join(reasons, "; ")
	}
	m.Evidence = append(m.Evidence, telemetry)

	m.Servers, _ = buildServers(src.Store, src.LocalNodeID, now)
	if m.Servers.State == StateDown {
		m.Attention = append(m.Attention, Attention{Severity: "critical", Code: "servers_offline", Detail: m.Servers.Detail})
	}
	m.AppHealth = buildAppHealth(src.DNS, m.Incidents, ok)
	m.Service = Component{Name: "service", State: m.AppHealth.State, Detail: m.AppHealth.Detail}

	m.Autopilot = buildAutopilot(src.Autopilot, now)
	switch {
	case src.Autopilot.EmergencyStop:
		m.Attention = append(m.Attention, Attention{Severity: "critical", Code: "emergency_stop", Detail: "emergency stop engaged"})
	case src.Autopilot.GlobalPaused:
		m.Attention = append(m.Attention, Attention{Severity: "warning", Code: "automation_paused", Detail: "autopilot paused by operator"})
	}
	if src.Autopilot.AuthorizationRevoked {
		m.Attention = append(m.Attention, Attention{Severity: "warning", Code: "authorization_revoked", Detail: "controlled_auto authorization missing or revoked; downgraded to approval"})
	} else if src.Autopilot.ModeMismatch {
		m.Attention = append(m.Attention, Attention{Severity: "warning", Code: "mode_mismatch", Detail: fmt.Sprintf("config mode (%s) differs from SQLite mode (%s)", src.Autopilot.ConfigMode, src.Autopilot.PersistedMode)})
	}
	if src.Autopilot.PendingPlans > 0 {
		m.Attention = append(m.Attention, Attention{Severity: "warning", Code: "pending_approvals", Detail: fmt.Sprintf("%d recovery plan(s) awaiting operator approval", src.Autopilot.PendingPlans)})
	}
	m.DNS = buildDNS(src.DNS)
	m.N8N = buildN8N(src.N8N, now, &m)
	m.AI = buildAI(src.AI, now, &m)
	m.Locks = buildLocks(src.Autopilot)
	m.Quality, m.ISPCoverage, m.MeasurementFreshness, m.MeasurementTrust = buildQuality(src, now, &m, ok)
	m.AutomationReadiness = buildAutomationReadiness(src.Readiness, src.Autopilot)
	m.Truth = src.Truth
	m.Truth.MonitoringEnabled = m.Truth.MonitoringEnabled || telemetry.Grade != GradeMissing || src.Autopilot.Loaded
	m.Truth.MonitoringOperational = m.Monitoring.State == StateOK
	m.Truth.ServiceHealthKnown = src.DNS.HealthKnown > 0 || len(m.Incidents) > 0
	m.Truth.AutopilotAuthorized = src.Readiness.Authorized || (src.Autopilot.Mode == "controlled_auto" && !src.Autopilot.AuthorizationRevoked)
	m.Truth.AutopilotActive = src.Autopilot.Enabled && src.Autopilot.Loaded && !src.Autopilot.EmergencyStop && !src.Autopilot.GlobalPaused
	m.Truth.EvidenceAvailable = m.Quality.Grade == GradeMeasured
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

func buildServers(st *storage.Store, localNodeID string, now time.Time) (Component, []storage.Node) {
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
		hb := storage.ResolveNodeHeartbeat(n, localNodeID, now, storage.NodeStaleThreshold)
		if !hb.Stale && (hb.Role == storage.NodeRoleLocalPanel || hb.Role == storage.NodeRoleRemoteAgent) {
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
		if f.LastCycleFailed > 0 {
			c.State = StateDegraded
			if f.LastCycleError != "" {
				c.Detail = f.LastCycleError
			} else {
				c.Detail = fmt.Sprintf("%d cycle evaluation failure(s)", f.LastCycleFailed)
			}
		}
	}
	return c
}

func buildAppHealth(dns DNSFacts, incidents []Incident, telemetryPresent bool) Component {
	criticalApp, warningApp := 0, 0
	for _, inc := range incidents {
		if inc.ICMPOnly || inc.Category == "measurement_infrastructure_failure" || inc.Category == "insufficient_evidence" {
			continue
		}
		if inc.Severity == "critical" {
			criticalApp++
		} else {
			warningApp++
		}
	}
	switch {
	case criticalApp > 0:
		return Component{Name: "app_health", State: StateDown, Detail: fmt.Sprintf("%d critical service/app incident(s)", criticalApp)}
	case dns.HealthKnown > 0 && dns.Healthy == 0:
		return Component{Name: "app_health", State: StateDown, Detail: fmt.Sprintf("0 of %d verified endpoint(s) healthy", dns.HealthKnown)}
	case warningApp > 0:
		return Component{Name: "app_health", State: StateDegraded, Detail: fmt.Sprintf("%d warning service/app incident(s)", warningApp)}
	case dns.HealthKnown > 0 && dns.Healthy < dns.HealthKnown:
		return Component{Name: "app_health", State: StateDegraded, Detail: fmt.Sprintf("%d of %d verified endpoint(s) healthy", dns.Healthy, dns.HealthKnown)}
	case dns.HealthKnown > 0 && dns.Healthy == dns.HealthKnown:
		return Component{Name: "app_health", State: StateOK, Detail: fmt.Sprintf("%d of %d endpoint(s) verified healthy", dns.Healthy, dns.HealthKnown)}
	case telemetryPresent:
		return Component{Name: "app_health", State: StateUnknown, Detail: "no verified application checks; fresh telemetry alone does not confirm user connectivity"}
	default:
		return Component{Name: "app_health", State: StateUnknown, Detail: "no application health checks recorded"}
	}
}

func buildAutomationReadiness(r ReadinessFacts, f AutopilotFacts) Component {
	c := Component{Name: "automation_readiness"}
	if r.Evaluated {
		switch r.OverallState {
		case "off":
			c.State = StateOff
		case "stopped":
			c.State = StateStopped
		case "blocked":
			c.State = StateBlocked
		case "degraded":
			c.State = StateDegraded
		case "ready":
			c.State = StateOK
		default:
			c.State = StateUnknown
		}
		c.Detail = r.Summary
		if c.Detail == "" {
			c.Detail = fmt.Sprintf("monitoring=%v approval=%v controlled_auto=%v", r.MonitoringReady, r.ApprovalReady, r.ControlledAutoReady)
		}
		return c
	}
	switch {
	case !f.Enabled:
		c.State, c.Detail = StateOff, "automation disabled"
	case f.EmergencyStop:
		c.State, c.Detail = StateStopped, "emergency stop engaged"
	case !f.Loaded:
		c.State, c.Detail = StateUnknown, "readiness not evaluated"
	case f.GlobalPaused:
		c.State, c.Detail = StatePaused, "paused by operator"
	case f.AuthorizationRevoked:
		c.State, c.Detail = StateBlocked, "controlled_auto authorization missing or revoked"
	default:
		c.State, c.Detail = StateOK, "mode "+f.Mode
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
		if f.DiscoveryState != "" {
			return Component{Name: "dns", State: StateOK, Detail: fmt.Sprintf("%s: %d managed endpoint(s), %d discovered record(s) (%s)", f.Provider, f.Endpoints, f.DiscoveredRecords, f.DiscoveryState)}
		}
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
			Summary: r.Summary, Since: r.FirstDetectedAt, ICMPOnly: r.ICMPOnly,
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

func buildQuality(src Sources, now time.Time, m *Model, telemetryOK bool) (Quality, []ISPCoverage, Component, Component) {
	aggs, err := loadAggregates(src, now)
	q := Quality{Objective: src.Objective, Grade: GradeMissing}
	ev := Evidence{Kind: "benchmark", Grade: GradeMissing, Detail: "no benchmark evidence stored"}
	if err != nil {
		ev.Detail = "benchmark evidence unreadable"
	}
	fresh, unattributed, stale, synthetic, lab := 0, 0, 0, 0, 0
	var best *aggregate.Aggregate
	var bestTrust benchmark.MeasurementTrustLevel
	bestRank := -1
	for i := range aggs {
		a := &aggs[i]
		grade, tl := gradeOf(a, now)
		switch grade {
		case GradeMeasured:
			fresh++
			rank := benchmark.TrustLevelRank(tl)
			if best == nil || rank > bestRank || (rank == bestRank && a.LastMeasuredAt.After(best.LastMeasuredAt)) {
				best = a
				bestTrust = tl
				bestRank = rank
			}
		case GradeUnattributed:
			unattributed++
		case GradeStale:
			stale++
		case GradeSynthetic:
			synthetic++
		case GradeLabOnly:
			lab++
		}
	}
	// The grades are counted side by side; none of them stands in for another.
	breakdown := fmt.Sprintf("fresh attributed %d, unattributed %d, stale %d, synthetic %d, lab-only %d", fresh, unattributed, stale, synthetic, lab)
	switch {
	case fresh > 0:
		ev.Grade, ev.Detail = GradeMeasured, breakdown
	case stale > 0:
		ev.Grade, ev.Detail = GradeStale, breakdown
	case unattributed > 0:
		ev.Grade, ev.Detail = GradeUnattributed, breakdown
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
		q.TrustLevel = string(bestTrust)
		q.Cohort = cohortLabel(best.Key)
		q.Samples = best.IndependentWindows
		q.DownloadMbps, q.UploadMbps = medianOf(best.DownloadMbps), medianOf(best.UploadMbps)
		q.RTTP50Ms, q.RTTP95Ms, q.JitterMs, q.PacketLossRate = medianOf(best.RTTP50Ms), medianOf(best.RTTP95Ms), medianOf(best.JitterMs), medianOf(best.PacketLossRate)
		if best.AuthoritativeSuccessRate.Usable() {
			sr := best.AuthoritativeSuccessRate.Value
			q.SuccessRate = &sr
		}
		q.LimitationsText = strings.Join(best.Caveats, "; ")
	case stale > 0:
		q.Grade = GradeStale
	case unattributed > 0:
		q.Grade = GradeUnattributed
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

	freshnessComp := Component{Name: "measurement_freshness"}
	switch {
	case fresh > 0:
		freshnessComp.State = StateOK
		freshnessComp.Detail = fmt.Sprintf("%d fresh active benchmark aggregate(s)", fresh)
	case stale > 0:
		freshnessComp.State = StateDegraded
		freshnessComp.Detail = fmt.Sprintf("only stale active benchmark evidence (%d expired)", stale)
	case telemetryOK:
		freshnessComp.State = StateDegraded
		freshnessComp.Detail = "passive telemetry present, but zero fresh active benchmark measurements"
	default:
		freshnessComp.State = StateUnknown
		freshnessComp.Detail = "no measurement evidence recorded"
	}

	trustComp := Component{Name: "measurement_trust"}
	switch {
	case fresh > 0 && bestTrust == benchmark.TrustLevelIndependentlyVerified:
		trustComp.State = StateOK
		trustComp.Detail = fmt.Sprintf("trust=%s (independently corroborated)", bestTrust)
	case fresh > 0:
		trustComp.State = StateDegraded
		trustComp.Detail = fmt.Sprintf("trust=%s (partial attribution; not independently corroborated)", bestTrust)
	case unattributed > 0 || stale > 0:
		trustComp.State = StateDegraded
		trustComp.Detail = fmt.Sprintf("unattributed=%d stale=%d (insufficient verified field evidence)", unattributed, stale)
	case lab > 0 || synthetic > 0:
		trustComp.State = StateUnknown
		trustComp.Detail = fmt.Sprintf("non-production only (lab=%d synthetic=%d; no real ISP evidence)", lab, synthetic)
	default:
		trustComp.State = StateUnknown
		trustComp.Detail = "no verified field measurements stored yet"
	}

	return q, out, freshnessComp, trustComp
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

// gradeOf grades one aggregate strictly by its provenance source, attribution trust, and freshness.
func gradeOf(a *aggregate.Aggregate, now time.Time) (string, benchmark.MeasurementTrustLevel) {
	switch a.Key.EvidenceSource {
	case benchmark.SourceSyntheticDemo, benchmark.SourceImportedFixture:
		return GradeSynthetic, benchmark.TrustLevelUnverified
	case benchmark.SourceLabValidation:
		return GradeLabOnly, benchmark.TrustLevelLaboratory
	case benchmark.SourceActiveBenchmark:
		if a.Key.PathClassification == benchmark.PathControlledLab {
			return GradeLabOnly, benchmark.TrustLevelLaboratory
		}
		tl := a.Key.TrustLevel
		if tl == "" {
			tl = benchmark.DeriveTrustLevel(a.Key.EvidenceSource, a.Key.PathClassification)
		}
		if !a.Fresh || (!a.ExpiresAt.IsZero() && now.After(a.ExpiresAt)) {
			return GradeStale, tl
		}
		switch tl {
		case benchmark.TrustLevelIndependentlyVerified, benchmark.TrustLevelDeclared, benchmark.TrustLevelEndpointAuthenticated:
			return GradeMeasured, tl
		default:
			return GradeUnattributed, tl
		}
	default:
		return GradeUnattributed, benchmark.TrustLevelUnverified
	}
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
