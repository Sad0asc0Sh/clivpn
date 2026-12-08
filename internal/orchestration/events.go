package orchestration

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"

	bundle "clivpn/deploy/n8n"
)

// EventSchemaVersion is the strictly validated version of Phase 6 AII event contracts.
const EventSchemaVersion = "aii/v1"

// BundledWorkflowVersion tracks the reviewed modular template contract version.
const BundledWorkflowVersion = bundle.WorkflowVersion

// Canonical AII Phase 6 event types routed cleanly across the 4 preserved workflows.
const (
	EventInfraDiscoveryReport      = "infra.discovery_report"
	EventDNSInventorySynced        = "dns.inventory_synced"
	EventInboundInventorySynced    = "inbound.inventory_synced"
	EventConfigDriftDetected       = "config.drift_detected"
	EventServiceQualityMonitored   = "service.quality_monitored"
	EventPerformanceAnalysisReport = "performance.analysis_report"
	EventIncidentClassified        = "incident.classified"
	EventAIDiagnosticRequested     = "ai.diagnostic_requested"
	EventServerCapacityAlert       = "capacity.alert"
	EventDailyIntelligenceSummary  = "intelligence.daily_summary"
	EventCriticalIncidentEscalated = "incident.critical_escalated"

	EventDNSRecoveryAuthorized = "dns.recovery_authorized"
	EventChangeAuthorized      = "change.authorized"

	EventRecoveryVerified   = "dns.recovery_verified"
	EventPostChangeVerified = "change.post_verified"

	EventRecoveryFailed   = "dns.recovery_failed"
	EventRollbackReported = "change.rollback_reported"
)

// Priority constants for outbox queue ordering (lower number dispatches first).
const (
	PriorityUrgent  = 1
	PriorityNormal  = 2
	PriorityRoutine = 3
)

type eventRouteSpec struct {
	workflow      string
	priority      int
	needsOpID     bool
	coalesceGroup string
}

var canonicalEventRoutes = map[string]eventRouteSpec{
	EventInfraDiscoveryReport:      {workflow: WorkflowIncidentNotification, priority: PriorityRoutine, coalesceGroup: "infra.discovery"},
	EventDNSInventorySynced:        {workflow: WorkflowIncidentNotification, priority: PriorityRoutine, coalesceGroup: "dns.sync"},
	EventInboundInventorySynced:    {workflow: WorkflowIncidentNotification, priority: PriorityRoutine, coalesceGroup: "inbound.sync"},
	EventConfigDriftDetected:       {workflow: WorkflowIncidentNotification, priority: PriorityNormal, coalesceGroup: "config.drift"},
	EventServiceQualityMonitored:   {workflow: WorkflowIncidentNotification, priority: PriorityUrgent, coalesceGroup: "service.quality"},
	EventPerformanceAnalysisReport: {workflow: WorkflowIncidentNotification, priority: PriorityRoutine, coalesceGroup: "perf.analysis"},
	EventIncidentClassified:        {workflow: WorkflowIncidentNotification, priority: PriorityNormal, coalesceGroup: "incident.classified"},
	EventAIDiagnosticRequested:     {workflow: WorkflowIncidentNotification, priority: PriorityNormal},
	EventServerCapacityAlert:       {workflow: WorkflowIncidentNotification, priority: PriorityUrgent, coalesceGroup: "capacity.alert"},
	EventDailyIntelligenceSummary:  {workflow: WorkflowIncidentNotification, priority: PriorityRoutine, coalesceGroup: "daily.summary"},
	EventCriticalIncidentEscalated: {workflow: WorkflowIncidentNotification, priority: PriorityUrgent},

	EventDNSRecoveryAuthorized: {workflow: WorkflowAuthorizedDNSRecovery, priority: PriorityUrgent, needsOpID: true},
	EventChangeAuthorized:      {workflow: WorkflowAuthorizedDNSRecovery, priority: PriorityUrgent, needsOpID: true},

	EventRecoveryVerified:   {workflow: WorkflowRecoveryVerification, priority: PriorityNormal, needsOpID: true},
	EventPostChangeVerified: {workflow: WorkflowRecoveryVerification, priority: PriorityNormal, needsOpID: true},

	EventRecoveryFailed:   {workflow: WorkflowRecoveryFailureReport, priority: PriorityUrgent, needsOpID: true},
	EventRollbackReported: {workflow: WorkflowRecoveryFailureReport, priority: PriorityUrgent, needsOpID: true},
}

// CanonicalEventTypes returns every supported Phase 6 AII event type sorted deterministically.
func CanonicalEventTypes() []string {
	out := make([]string, 0, len(canonicalEventRoutes))
	for k := range canonicalEventRoutes {
		out = append(out, k)
	}
	for i := 1; i < len(out); i++ {
		for j := i; j > 0 && out[j] < out[j-1]; j-- {
			out[j], out[j-1] = out[j-1], out[j]
		}
	}
	return out
}

// WorkflowForEventType resolves the canonical allowlisted workflow responsible for eventType.
func WorkflowForEventType(eventType string) (string, bool) {
	spec, ok := canonicalEventRoutes[strings.TrimSpace(eventType)]
	if !ok {
		return "", false
	}
	return spec.workflow, true
}

// ResourceScope identifies the infrastructure subject of an orchestration event without exposing credentials.
type ResourceScope struct {
	Kind      string `json:"kind"` // cluster | zone | dns_record | service_endpoint | inbound | node | pipeline
	NodeID    string `json:"node_id,omitempty"`
	InboundID int    `json:"inbound_id,omitempty"`
	ServiceID string `json:"service_id,omitempty"`
	Zone      string `json:"zone,omitempty"`
	FQDN      string `json:"fqdn,omitempty"`
	PanelID   string `json:"panel_id,omitempty"`
	ISP       string `json:"isp,omitempty"`
	Objective string `json:"objective,omitempty"` // speed | gaming | balanced
}

// Validate validates the resource scope shape and sanitizes its string fields.
func (s *ResourceScope) Validate() error {
	if s == nil {
		return fmt.Errorf("%w: resource_scope is required", ErrInvalidEventEnvelope)
	}
	s.Kind = strings.ToLower(strings.TrimSpace(s.Kind))
	switch s.Kind {
	case "cluster", "zone", "dns_record", "service_endpoint", "inbound", "node", "pipeline":
	default:
		return fmt.Errorf("%w: unsupported resource_scope.kind %q", ErrInvalidEventEnvelope, s.Kind)
	}
	s.NodeID = RedactString(strings.TrimSpace(s.NodeID))
	s.ServiceID = RedactString(strings.TrimSpace(s.ServiceID))
	s.Zone = RedactString(strings.TrimSpace(s.Zone))
	s.FQDN = RedactString(strings.TrimSpace(s.FQDN))
	s.PanelID = RedactString(strings.TrimSpace(s.PanelID))
	s.ISP = RedactString(strings.TrimSpace(s.ISP))
	s.Objective = strings.ToLower(strings.TrimSpace(s.Objective))
	if s.InboundID < 0 {
		return fmt.Errorf("%w: negative inbound_id", ErrInvalidEventEnvelope)
	}
	return nil
}

// EventEnvelope is the versioned, strictly validated schema for Phase 6 AII orchestration events.
type EventEnvelope struct {
	SchemaVersion   string         `json:"schema_version"`
	WorkflowVersion string         `json:"workflow_version,omitempty"`
	EventID         string         `json:"event_id"`
	CorrelationID   string         `json:"correlation_id"`
	OperationID     string         `json:"operation_id,omitempty"`
	EventType       string         `json:"event_type"`
	Source          string         `json:"source"`
	Timestamp       time.Time      `json:"timestamp"`
	Scope           ResourceScope  `json:"resource_scope"`
	ConfigRevision  string         `json:"config_revision,omitempty"`
	EvidenceRefs    []string       `json:"evidence_refs,omitempty"`
	Severity        string         `json:"severity"` // info | warning | critical
	Priority        int            `json:"priority"` // 1 (urgent) .. 3 (routine)
	Sequence        int64          `json:"sequence,omitempty"`
	CoalesceKey     string         `json:"coalesce_key,omitempty"`
	Payload         map[string]any `json:"sanitized_payload"`
	IdempotencyKey  string         `json:"idempotency_key"`
}

// ValidateEventEnvelope validates required contract fields, enforces schema versioning,
// routes the event type strictly, and sanitizes all string/payload fields against secret leakage.
func ValidateEventEnvelope(env *EventEnvelope) error {
	if env == nil {
		return fmt.Errorf("%w: nil envelope", ErrInvalidEventEnvelope)
	}
	env.SchemaVersion = strings.TrimSpace(env.SchemaVersion)
	if env.SchemaVersion == "" {
		return fmt.Errorf("%w: schema_version is required", ErrInvalidEventEnvelope)
	}
	if env.SchemaVersion != EventSchemaVersion {
		return fmt.Errorf("%w: got %q, want %q", ErrUnsupportedSchemaVersion, env.SchemaVersion, EventSchemaVersion)
	}
	env.WorkflowVersion = strings.TrimSpace(env.WorkflowVersion)
	if env.WorkflowVersion == "" {
		env.WorkflowVersion = BundledWorkflowVersion
	}
	env.EventID = RedactString(strings.TrimSpace(env.EventID))
	if env.EventID == "" {
		return fmt.Errorf("%w: event_id is required", ErrInvalidEventEnvelope)
	}
	env.CorrelationID = RedactString(strings.TrimSpace(env.CorrelationID))
	if env.CorrelationID == "" {
		return fmt.Errorf("%w: correlation_id is required", ErrInvalidEventEnvelope)
	}
	env.EventType = strings.TrimSpace(env.EventType)
	spec, ok := canonicalEventRoutes[env.EventType]
	if !ok {
		return fmt.Errorf("%w: unknown event_type %q", ErrInvalidEventEnvelope, env.EventType)
	}
	env.Source = RedactString(strings.TrimSpace(env.Source))
	if env.Source == "" {
		return fmt.Errorf("%w: source is required", ErrInvalidEventEnvelope)
	}
	if env.Timestamp.IsZero() {
		return fmt.Errorf("%w: timestamp is required", ErrInvalidEventEnvelope)
	}
	if err := env.Scope.Validate(); err != nil {
		return err
	}
	env.OperationID = RedactString(strings.TrimSpace(env.OperationID))
	if spec.needsOpID && env.OperationID == "" {
		return fmt.Errorf("%w: operation_id is required for event_type %q", ErrInvalidEventEnvelope, env.EventType)
	}
	env.ConfigRevision = RedactString(strings.TrimSpace(env.ConfigRevision))
	env.IdempotencyKey = RedactString(strings.TrimSpace(env.IdempotencyKey))
	if env.IdempotencyKey == "" {
		return fmt.Errorf("%w: idempotency_key is required", ErrInvalidEventEnvelope)
	}
	env.Severity = strings.ToLower(strings.TrimSpace(env.Severity))
	switch env.Severity {
	case "info", "warning", "critical":
	default:
		return fmt.Errorf("%w: severity must be info|warning|critical, got %q", ErrInvalidEventEnvelope, env.Severity)
	}
	if env.Priority <= 0 || env.Priority > PriorityRoutine {
		env.Priority = spec.priority
	}
	if env.Severity == "critical" {
		env.Priority = PriorityUrgent
	}

	if len(env.EvidenceRefs) > 0 {
		cleanRefs := make([]string, 0, len(env.EvidenceRefs))
		for _, r := range env.EvidenceRefs {
			if c := RedactString(strings.TrimSpace(r)); c != "" {
				cleanRefs = append(cleanRefs, c)
			}
		}
		env.EvidenceRefs = cleanRefs
	}
	if env.Payload == nil {
		env.Payload = map[string]any{}
	} else if sanitized, ok := RedactAny(env.Payload).(map[string]any); ok {
		env.Payload = sanitized
	}
	if strings.TrimSpace(env.CoalesceKey) == "" && spec.coalesceGroup != "" {
		target := firstNonEmptyStr(env.Scope.ServiceID, env.Scope.Zone, env.Scope.NodeID, "cluster")
		if env.Scope.InboundID > 0 {
			target = fmt.Sprintf("%s/%d", firstNonEmptyStr(env.Scope.NodeID, "node"), env.Scope.InboundID)
		}
		env.CoalesceKey = fmt.Sprintf("%s:%s:%s", spec.coalesceGroup, env.Scope.Kind, target)
	}
	raw, err := json.Marshal(env)
	if err != nil {
		return fmt.Errorf("%w: encode envelope: %v", ErrInvalidEventEnvelope, err)
	}
	if len(raw) > DefaultMaxBodyBytes {
		return fmt.Errorf("%w: %d bytes > %d", ErrPayloadTooLarge, len(raw), DefaultMaxBodyBytes)
	}
	return nil
}

// BuildEventDispatch strictly validates env and constructs a canonical WorkflowDispatchRequest.
func BuildEventDispatch(env EventEnvelope) (WorkflowDispatchRequest, error) {
	if err := ValidateEventEnvelope(&env); err != nil {
		return WorkflowDispatchRequest{}, err
	}
	wf, ok := WorkflowForEventType(env.EventType)
	if !ok {
		return WorkflowDispatchRequest{}, fmt.Errorf("%w: no workflow for %q", ErrWorkflowNotAllowlisted, env.EventType)
	}
	scopeCopy := env.Scope
	payloadCopy := make(map[string]any, len(env.Payload)+6)
	for k, v := range env.Payload {
		payloadCopy[k] = v
	}
	// Preserve structured metadata inside sanitized payload for n8n sub-workflow Switch/Code nodes.
	payloadCopy["event_type"] = env.EventType
	payloadCopy["schema_version"] = env.SchemaVersion
	payloadCopy["workflow_version"] = env.WorkflowVersion
	payloadCopy["severity"] = env.Severity
	payloadCopy["priority"] = env.Priority
	if env.ConfigRevision != "" {
		payloadCopy["config_revision"] = env.ConfigRevision
	}
	if len(env.EvidenceRefs) > 0 {
		payloadCopy["evidence_refs"] = env.EvidenceRefs
	}

	opID := env.OperationID
	if opID == "" {
		opID = env.EventID
	}
	incidentID, _ := env.Payload["incident_id"].(string)
	planID, _ := env.Payload["plan_id"].(string)

	return WorkflowDispatchRequest{
		SchemaVersion:   env.SchemaVersion,
		WorkflowVersion: env.WorkflowVersion,
		EventID:         env.EventID,
		EventType:       env.EventType,
		Source:          env.Source,
		Timestamp:       env.Timestamp.UTC().Format(time.RFC3339),
		ResourceScope:   &scopeCopy,
		ConfigRevision:  env.ConfigRevision,
		EvidenceRefs:    append([]string(nil), env.EvidenceRefs...),
		Severity:        env.Severity,
		Priority:        env.Priority,
		Sequence:        env.Sequence,
		CoalesceKey:     env.CoalesceKey,
		OperationID:     opID,
		WorkflowName:    wf,
		IdempotencyKey:  env.IdempotencyKey,
		IncidentID:      incidentID,
		PlanID:          planID,
		ServiceID:       env.Scope.ServiceID,
		CorrelationID:   env.CorrelationID,
		Payload:         payloadCopy,
	}, nil
}

func firstNonEmptyStr(vals ...string) string {
	for _, v := range vals {
		if t := strings.TrimSpace(v); t != "" {
			return t
		}
	}
	return ""
}
