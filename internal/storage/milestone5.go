package storage

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

// Milestone 5 service automation & DNS recovery lifecycle states.
const (
	AutoStateDetected              = "detected"
	AutoStateDiagnosed             = "diagnosed"
	AutoStatePlanned               = "planned"
	AutoStateValidated             = "validated"
	AutoStateAuthorized            = "authorized"
	AutoStateExecuting             = "executing"
	AutoStateVerifying             = "verifying"
	AutoStateRecovered             = "recovered"
	AutoStateAborted               = "aborted"
	AutoStateConflictDetected      = "conflict_detected"
	AutoStateOutcomeUnknown        = "outcome_unknown"
	AutoStateRollbackRequired      = "rollback_required"
	AutoStateRolledBack            = "rolled_back"
	AutoStateManualInterventionReq = "manual_intervention_required"
)

// ServiceEndpointRecord persists one managed service endpoint and approved recovery destinations.
type ServiceEndpointRecord struct {
	ServiceID          string    `json:"service_id"`
	DisplayName        string    `json:"display_name,omitempty"`
	NodeID             string    `json:"node_id,omitempty"`
	InboundID          int       `json:"inbound_id,omitempty"`
	DNSZone            string    `json:"dns_zone"`
	RecordID           string    `json:"record_id,omitempty"`
	RecordName         string    `json:"record_name"`
	RecordType         string    `json:"record_type"`
	CurrentDestination string    `json:"current_destination"`
	ApprovedBackups    []string  `json:"approved_backups,omitempty"`
	ApprovedAlternates []string  `json:"approved_alternates,omitempty"`
	CertSNI            string    `json:"cert_sni,omitempty"`
	CertValidUntil     time.Time `json:"cert_valid_until,omitempty"`
	CertCompatible     bool      `json:"cert_compatible"`
	HealthStatus       string    `json:"health_status"`
	ConfigRevision     string    `json:"config_revision"`
	LastVerifiedAt     time.Time `json:"last_verified_at,omitempty"`
	OwnershipVerified  bool      `json:"ownership_verified"`
	Authorized         bool      `json:"authorized"`
	Frozen             bool      `json:"frozen"`
	FrozenBy           string    `json:"frozen_by,omitempty"`
	FrozenReason       string    `json:"frozen_reason,omitempty"`
	FrozenAt           time.Time `json:"frozen_at,omitempty"`
	SubscriptionURL    string    `json:"subscription_url,omitempty"`
	MetadataJSON       string    `json:"metadata_json,omitempty"`
	UpdatedAt          time.Time `json:"updated_at"`
}

// ManagedDNSRecord persists authoritative state and ownership metadata for a managed DNS record.
type ManagedDNSRecord struct {
	RecordKey         string    `json:"record_key"`
	Provider          string    `json:"provider"`
	ProviderRecordID  string    `json:"provider_record_id,omitempty"`
	ServiceID         string    `json:"service_id,omitempty"`
	Zone              string    `json:"zone"`
	Name              string    `json:"name"`
	RecordType        string    `json:"record_type"`
	Content           string    `json:"content"`
	TTL               int       `json:"ttl"`
	Proxied           bool      `json:"proxied"`
	OwnerTag          string    `json:"owner_tag,omitempty"`
	OwnershipVerified bool      `json:"ownership_verified"`
	RevisionHash      string    `json:"revision_hash,omitempty"`
	LastVerifiedAt    time.Time `json:"last_verified_at,omitempty"`
	UpdatedAt         time.Time `json:"updated_at"`
}

// ServiceIncidentRecord persists one unified incident classification and evidence trail.
type ServiceIncidentRecord struct {
	IncidentID        string    `json:"incident_id"`
	ServiceID         string    `json:"service_id"`
	Category          string    `json:"category"`
	Severity          string    `json:"severity"`
	Status            string    `json:"status"`
	Summary           string    `json:"summary"`
	EvidenceRefs      []string  `json:"evidence_refs,omitempty"`
	ISPScope          string    `json:"isp_scope,omitempty"`
	ISPLocalOnly      bool      `json:"isp_local_only"`
	ICMPOnly          bool      `json:"icmp_only"`
	ConfirmationCount int       `json:"confirmation_count"`
	FirstDetectedAt   time.Time `json:"first_detected_at"`
	LastObservedAt    time.Time `json:"last_observed_at"`
	EvidenceExpiresAt time.Time `json:"evidence_expires_at,omitempty"`
	ResolvedAt        time.Time `json:"resolved_at,omitempty"`
	Quarantined       bool      `json:"quarantined"`
	QuarantineReason  string    `json:"quarantine_reason,omitempty"`
	DiagnosticReport  string    `json:"diagnostic_report,omitempty"`
	AISummary         string    `json:"ai_summary,omitempty"`
}

// RecoveryPlanRecord persists a deterministic policy recovery plan and approval state.
type RecoveryPlanRecord struct {
	PlanID            string    `json:"plan_id"`
	IncidentID        string    `json:"incident_id"`
	ServiceID         string    `json:"service_id"`
	RootCause         string    `json:"root_cause"`
	EvidenceRefs      []string  `json:"evidence_refs,omitempty"`
	AuthorizedScope   string    `json:"authorized_scope"`
	ProposedAction    string    `json:"proposed_action"`
	TargetDestination string    `json:"target_destination,omitempty"`
	TargetHostname    string    `json:"target_hostname,omitempty"`
	ExpectedResult    string    `json:"expected_result"`
	RiskLevel         string    `json:"risk_level"`
	VerificationReqs  []string  `json:"verification_reqs,omitempty"`
	RollbackReqs      []string  `json:"rollback_reqs,omitempty"`
	AutomationMode    string    `json:"automation_mode"`
	PolicyEligible    bool      `json:"policy_eligible"`
	RejectionReason   string    `json:"rejection_reason,omitempty"`
	Status            string    `json:"status"`
	ApprovedBy        string    `json:"approved_by,omitempty"`
	ApprovedAt        time.Time `json:"approved_at,omitempty"`
	AIReviewNote      string    `json:"ai_review_note,omitempty"`
	CreatedAt         time.Time `json:"created_at"`
	ExpiresAt         time.Time `json:"expires_at"`
}

// AutomationOperationRecord tracks one durable transactional recovery operation.
type AutomationOperationRecord struct {
	OperationID      string    `json:"operation_id"`
	DedupeKey        string    `json:"dedupe_key,omitempty"`
	IncidentID       string    `json:"incident_id"`
	PlanID           string    `json:"plan_id,omitempty"`
	ServiceID        string    `json:"service_id"`
	RecordKey        string    `json:"record_key,omitempty"`
	Action           string    `json:"action"`
	AutomationMode   string    `json:"automation_mode"`
	Actor            string    `json:"actor,omitempty"`
	Status           string    `json:"status"`
	BeforeRevision   string    `json:"before_revision,omitempty"`
	ExpectedRevision string    `json:"expected_revision,omitempty"`
	ObservedRevision string    `json:"observed_revision,omitempty"`
	RestoredRevision string    `json:"restored_revision,omitempty"`
	BeforeSnapshotID string    `json:"before_snapshot_id,omitempty"`
	AfterSnapshotID  string    `json:"after_snapshot_id,omitempty"`
	DNSReadbackOK    bool      `json:"dns_readback_ok"`
	ServiceHealthOK  bool      `json:"service_health_ok"`
	RollbackVerified bool      `json:"rollback_verified"`
	AttemptCount     int       `json:"attempt_count"`
	ErrorCode        string    `json:"error_code,omitempty"`
	ErrorDetail      string    `json:"error_detail,omitempty"`
	CreatedAt        time.Time `json:"created_at"`
	UpdatedAt        time.Time `json:"updated_at"`
	ExpiresAt        time.Time `json:"expires_at,omitempty"`
	CompletedAt      time.Time `json:"completed_at,omitempty"`
}

// InFlight reports whether the automation operation is actively running or needs startup recovery.
func (o AutomationOperationRecord) InFlight() bool {
	switch o.Status {
	case AutoStateDetected, AutoStateDiagnosed, AutoStatePlanned, AutoStateValidated,
		AutoStateAuthorized, AutoStateExecuting, AutoStateVerifying, AutoStateOutcomeUnknown, AutoStateRollbackRequired:
		return true
	default:
		return false
	}
}

// Blocking reports whether unresolved conflict/manual intervention blocks new mutations on the target.
func (o AutomationOperationRecord) Blocking() bool {
	return o.Status == AutoStateConflictDetected || o.Status == AutoStateManualInterventionReq
}

// AutomationTransitionRecord is an append-only state transition ledger row.
type AutomationTransitionRecord struct {
	ID          int64     `json:"id,omitempty"`
	OperationID string    `json:"operation_id"`
	FromState   string    `json:"from_state"`
	ToState     string    `json:"to_state"`
	At          time.Time `json:"at"`
	Reason      string    `json:"reason,omitempty"`
	Detail      string    `json:"detail,omitempty"`
}

// DNSSnapshotRecord stores an AES-256-GCM encrypted DNS record snapshot with digest metadata.
type DNSSnapshotRecord struct {
	SnapshotID            string    `json:"snapshot_id"`
	OperationID           string    `json:"operation_id"`
	RecordKey             string    `json:"record_key"`
	Phase                 string    `json:"phase"`
	Provider              string    `json:"provider"`
	Zone                  string    `json:"zone"`
	RecordName            string    `json:"record_name"`
	RecordType            string    `json:"record_type"`
	SnapshotSchemaVersion int       `json:"snapshot_schema_version"`
	KeyID                 string    `json:"key_id"`
	EnvelopeJSON          string    `json:"envelope_json"`
	PayloadSHA256         string    `json:"payload_sha256"`
	RevisionHash          string    `json:"revision_hash"`
	CreatedAt             time.Time `json:"created_at"`
}

// WorkflowExecutionRecord persists one idempotent self-hosted n8n workflow execution.
type WorkflowExecutionRecord struct {
	ExecutionID          string    `json:"execution_id"`
	OperationID          string    `json:"operation_id"`
	WorkflowName         string    `json:"workflow_name"`
	IdempotencyKey       string    `json:"idempotency_key"`
	N8NExecutionID       string    `json:"n8n_execution_id,omitempty"`
	Status               string    `json:"status"`
	RequestRedactedJSON  string    `json:"request_redacted_json,omitempty"`
	ResponseRedactedJSON string    `json:"response_redacted_json,omitempty"`
	CallbackReceivedAt   time.Time `json:"callback_received_at,omitempty"`
	ErrorDetail          string    `json:"error_detail,omitempty"`
	AttemptCount         int       `json:"attempt_count"`
	EventID              string    `json:"event_id,omitempty"`
	EventType            string    `json:"event_type,omitempty"`
	SchemaVersion        string    `json:"schema_version,omitempty"`
	WorkflowVersion      string    `json:"workflow_version,omitempty"`
	CorrelationID        string    `json:"correlation_id,omitempty"`
	LastSequence         int64     `json:"last_sequence,omitempty"`
	LastEventAt          time.Time `json:"last_event_at,omitempty"`
	DeadLetteredAt       time.Time `json:"dead_lettered_at,omitempty"`
	CreatedAt            time.Time `json:"created_at"`
	UpdatedAt            time.Time `json:"updated_at"`
}

// AutomationOutboxRecord stores a durable pending/retryable n8n dispatch item.
type AutomationOutboxRecord struct {
	OutboxID        string    `json:"outbox_id"`
	OperationID     string    `json:"operation_id"`
	ExecutionID     string    `json:"execution_id"`
	WorkflowName    string    `json:"workflow_name"`
	IdempotencyKey  string    `json:"idempotency_key"`
	PayloadJSON     string    `json:"payload_json"`
	Status          string    `json:"status"`
	Priority        int       `json:"priority,omitempty"`
	EventID         string    `json:"event_id,omitempty"`
	EventType       string    `json:"event_type,omitempty"`
	CoalesceKey     string    `json:"coalesce_key,omitempty"`
	CoalescedCount  int       `json:"coalesced_count,omitempty"`
	CorrelationID   string    `json:"correlation_id,omitempty"`
	WorkflowVersion string    `json:"workflow_version,omitempty"`
	RetryCount      int       `json:"retry_count"`
	MaxRetries      int       `json:"max_retries"`
	NextAttemptAt   time.Time `json:"next_attempt_at"`
	LastError       string    `json:"last_error,omitempty"`
	CreatedAt       time.Time `json:"created_at"`
	UpdatedAt       time.Time `json:"updated_at"`
}

// AutomationAuditEvent persists a secret-free auditable automation event.
type AutomationAuditEvent struct {
	EventID        string    `json:"event_id"`
	IncidentID     string    `json:"incident_id,omitempty"`
	OperationID    string    `json:"operation_id,omitempty"`
	ServiceID      string    `json:"service_id,omitempty"`
	Actor          string    `json:"actor,omitempty"`
	EventType      string    `json:"event_type"`
	Summary        string    `json:"summary"`
	DetailRedacted string    `json:"detail_redacted,omitempty"`
	CreatedAt      time.Time `json:"created_at"`
}

// DNSRecordLock tracks a durable lease on a single DNS record key.
type DNSRecordLock struct {
	RecordKey   string    `json:"record_key"`
	OwnerID     string    `json:"owner_id"`
	OperationID string    `json:"operation_id"`
	LeaseToken  string    `json:"lease_token"`
	AcquiredAt  time.Time `json:"acquired_at"`
	ExpiresAt   time.Time `json:"expires_at"`
	HeartbeatAt time.Time `json:"heartbeat_at"`
}

func (l DNSRecordLock) Expired(now time.Time) bool {
	return !now.Before(l.ExpiresAt)
}

func migrateMilestone5(db *sql.DB) error {
	if err := ensureColumns(db, "benchmark_results", []colDef{
		{name: "trust_level", ddl: "TEXT NOT NULL DEFAULT 'unverified'"},
		{name: "measurement_class", ddl: "TEXT NOT NULL DEFAULT ''"},
	}); err != nil {
		return err
	}
	if err := ensureColumns(db, "benchmark_aggregates", []colDef{
		{name: "path_classification", ddl: "TEXT NOT NULL DEFAULT 'path_unverified'"},
		{name: "trust_level", ddl: "TEXT NOT NULL DEFAULT 'unverified'"},
	}); err != nil {
		return err
	}

	stmts := []string{
		`CREATE TABLE IF NOT EXISTS service_endpoints (
			service_id TEXT PRIMARY KEY,
			display_name TEXT NOT NULL DEFAULT '',
			node_id TEXT NOT NULL DEFAULT '',
			inbound_id INTEGER NOT NULL DEFAULT 0,
			dns_zone TEXT NOT NULL DEFAULT '',
			record_id TEXT NOT NULL DEFAULT '',
			record_name TEXT NOT NULL DEFAULT '',
			record_type TEXT NOT NULL DEFAULT 'A',
			current_destination TEXT NOT NULL DEFAULT '',
			approved_backups_json TEXT NOT NULL DEFAULT '[]',
			approved_alternates_json TEXT NOT NULL DEFAULT '[]',
			cert_sni TEXT NOT NULL DEFAULT '',
			cert_valid_until INTEGER NOT NULL DEFAULT 0,
			cert_compatible INTEGER NOT NULL DEFAULT 0,
			health_status TEXT NOT NULL DEFAULT 'unknown',
			config_revision TEXT NOT NULL DEFAULT '',
			last_verified_at INTEGER NOT NULL DEFAULT 0,
			ownership_verified INTEGER NOT NULL DEFAULT 0,
			authorized INTEGER NOT NULL DEFAULT 0,
			frozen INTEGER NOT NULL DEFAULT 0,
			frozen_by TEXT NOT NULL DEFAULT '',
			frozen_reason TEXT NOT NULL DEFAULT '',
			frozen_at INTEGER NOT NULL DEFAULT 0,
			subscription_url TEXT NOT NULL DEFAULT '',
			metadata_json TEXT NOT NULL DEFAULT '{}',
			updated_at INTEGER NOT NULL DEFAULT 0
		)`,
		`CREATE INDEX IF NOT EXISTS idx_service_endpoints_zone ON service_endpoints (dns_zone, record_name)`,

		`CREATE TABLE IF NOT EXISTS managed_dns_records (
			record_key TEXT PRIMARY KEY,
			provider TEXT NOT NULL,
			provider_record_id TEXT NOT NULL DEFAULT '',
			service_id TEXT NOT NULL DEFAULT '',
			zone TEXT NOT NULL,
			name TEXT NOT NULL,
			record_type TEXT NOT NULL,
			content TEXT NOT NULL,
			ttl INTEGER NOT NULL DEFAULT 60,
			proxied INTEGER NOT NULL DEFAULT 0,
			owner_tag TEXT NOT NULL DEFAULT '',
			ownership_verified INTEGER NOT NULL DEFAULT 0,
			revision_hash TEXT NOT NULL DEFAULT '',
			last_verified_at INTEGER NOT NULL DEFAULT 0,
			updated_at INTEGER NOT NULL DEFAULT 0
		)`,
		`CREATE INDEX IF NOT EXISTS idx_managed_dns_service ON managed_dns_records (service_id, zone)`,

		`CREATE TABLE IF NOT EXISTS service_incidents (
			incident_id TEXT PRIMARY KEY,
			service_id TEXT NOT NULL,
			category TEXT NOT NULL CHECK(category IN ('dns_resolution_failure','dns_record_inconsistency','tls_certificate_failure','endpoint_unavailable','application_health_failure','node_offline','resource_exhaustion','performance_degradation','measurement_infrastructure_failure','widespread_network_incident','insufficient_evidence','unknown_root_cause')),
			severity TEXT NOT NULL CHECK(severity IN ('info','warning','critical')),
			status TEXT NOT NULL CHECK(status IN ('open','investigating','planned','mitigating','resolved','quarantined','suppressed')),
			summary TEXT NOT NULL DEFAULT '',
			evidence_refs_json TEXT NOT NULL DEFAULT '[]',
			isp_scope TEXT NOT NULL DEFAULT '',
			isp_local_only INTEGER NOT NULL DEFAULT 0,
			icmp_only INTEGER NOT NULL DEFAULT 0,
			confirmation_count INTEGER NOT NULL DEFAULT 0,
			first_detected_at INTEGER NOT NULL,
			last_observed_at INTEGER NOT NULL,
			evidence_expires_at INTEGER NOT NULL DEFAULT 0,
			resolved_at INTEGER NOT NULL DEFAULT 0,
			quarantined INTEGER NOT NULL DEFAULT 0,
			quarantine_reason TEXT NOT NULL DEFAULT '',
			diagnostic_report TEXT NOT NULL DEFAULT '',
			ai_summary TEXT NOT NULL DEFAULT ''
		)`,
		`CREATE INDEX IF NOT EXISTS idx_incidents_service_status ON service_incidents (service_id, status, last_observed_at)`,

		`CREATE TABLE IF NOT EXISTS recovery_plans (
			plan_id TEXT PRIMARY KEY,
			incident_id TEXT NOT NULL,
			service_id TEXT NOT NULL,
			root_cause TEXT NOT NULL,
			evidence_refs_json TEXT NOT NULL DEFAULT '[]',
			authorized_scope TEXT NOT NULL DEFAULT '',
			proposed_action TEXT NOT NULL,
			target_destination TEXT NOT NULL DEFAULT '',
			target_hostname TEXT NOT NULL DEFAULT '',
			expected_result TEXT NOT NULL DEFAULT '',
			risk_level TEXT NOT NULL CHECK(risk_level IN ('low','medium','high','blocked')),
			verification_reqs_json TEXT NOT NULL DEFAULT '[]',
			rollback_reqs_json TEXT NOT NULL DEFAULT '[]',
			automation_mode TEXT NOT NULL CHECK(automation_mode IN ('monitor','shadow','approval','controlled_auto')),
			policy_eligible INTEGER NOT NULL DEFAULT 0,
			rejection_reason TEXT NOT NULL DEFAULT '',
			status TEXT NOT NULL CHECK(status IN ('proposed','awaiting_approval','approved','rejected','expired','executed')),
			approved_by TEXT NOT NULL DEFAULT '',
			approved_at INTEGER NOT NULL DEFAULT 0,
			ai_review_note TEXT NOT NULL DEFAULT '',
			created_at INTEGER NOT NULL,
			expires_at INTEGER NOT NULL
		)`,
		`CREATE INDEX IF NOT EXISTS idx_recovery_plans_status ON recovery_plans (status, created_at)`,

		`CREATE TABLE IF NOT EXISTS automation_operations (
			operation_id TEXT PRIMARY KEY,
			dedupe_key TEXT NOT NULL DEFAULT '',
			incident_id TEXT NOT NULL,
			plan_id TEXT NOT NULL DEFAULT '',
			service_id TEXT NOT NULL,
			record_key TEXT NOT NULL DEFAULT '',
			action TEXT NOT NULL,
			automation_mode TEXT NOT NULL,
			actor TEXT NOT NULL DEFAULT '',
			status TEXT NOT NULL CHECK(status IN ('detected','diagnosed','planned','validated','authorized','executing','verifying','recovered','aborted','conflict_detected','outcome_unknown','rollback_required','rolled_back','manual_intervention_required')),
			before_revision TEXT NOT NULL DEFAULT '',
			expected_revision TEXT NOT NULL DEFAULT '',
			observed_revision TEXT NOT NULL DEFAULT '',
			restored_revision TEXT NOT NULL DEFAULT '',
			before_snapshot_id TEXT NOT NULL DEFAULT '',
			after_snapshot_id TEXT NOT NULL DEFAULT '',
			dns_readback_ok INTEGER NOT NULL DEFAULT 0,
			service_health_ok INTEGER NOT NULL DEFAULT 0,
			rollback_verified INTEGER NOT NULL DEFAULT 0,
			attempt_count INTEGER NOT NULL DEFAULT 0,
			error_code TEXT NOT NULL DEFAULT '',
			error_detail TEXT NOT NULL DEFAULT '',
			created_at INTEGER NOT NULL,
			updated_at INTEGER NOT NULL,
			expires_at INTEGER NOT NULL DEFAULT 0,
			completed_at INTEGER NOT NULL DEFAULT 0
		)`,
		`CREATE UNIQUE INDEX IF NOT EXISTS idx_auto_ops_dedupe ON automation_operations (dedupe_key) WHERE dedupe_key != '' AND status IN ('detected','diagnosed','planned','validated','authorized','executing','verifying','outcome_unknown','rollback_required')`,
		`CREATE INDEX IF NOT EXISTS idx_auto_ops_service_status ON automation_operations (service_id, status, created_at)`,

		`CREATE TABLE IF NOT EXISTS automation_transitions (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			operation_id TEXT NOT NULL,
			from_state TEXT NOT NULL,
			to_state TEXT NOT NULL,
			at INTEGER NOT NULL,
			reason TEXT NOT NULL DEFAULT '',
			detail TEXT NOT NULL DEFAULT ''
		)`,
		`CREATE INDEX IF NOT EXISTS idx_auto_trans_op ON automation_transitions (operation_id, id)`,

		`CREATE TABLE IF NOT EXISTS dns_snapshots (
			snapshot_id TEXT PRIMARY KEY,
			operation_id TEXT NOT NULL,
			record_key TEXT NOT NULL,
			phase TEXT NOT NULL CHECK(phase IN ('before','after','observed','restored')),
			provider TEXT NOT NULL,
			zone TEXT NOT NULL,
			record_name TEXT NOT NULL,
			record_type TEXT NOT NULL,
			snapshot_schema_version INTEGER NOT NULL DEFAULT 1,
			key_id TEXT NOT NULL,
			envelope_json TEXT NOT NULL,
			payload_sha256 TEXT NOT NULL,
			revision_hash TEXT NOT NULL,
			created_at INTEGER NOT NULL
		)`,
		`CREATE INDEX IF NOT EXISTS idx_dns_snapshots_op ON dns_snapshots (operation_id, phase)`,

		`CREATE TABLE IF NOT EXISTS workflow_executions (
			execution_id TEXT PRIMARY KEY,
			operation_id TEXT NOT NULL,
			workflow_name TEXT NOT NULL,
			idempotency_key TEXT NOT NULL,
			n8n_execution_id TEXT NOT NULL DEFAULT '',
			status TEXT NOT NULL CHECK(status IN ('pending','dispatched','running','succeeded','failed','rejected','timed_out')),
			request_redacted_json TEXT NOT NULL DEFAULT '{}',
			response_redacted_json TEXT NOT NULL DEFAULT '{}',
			callback_received_at INTEGER NOT NULL DEFAULT 0,
			error_detail TEXT NOT NULL DEFAULT '',
			attempt_count INTEGER NOT NULL DEFAULT 0,
			created_at INTEGER NOT NULL,
			updated_at INTEGER NOT NULL
		)`,
		`CREATE UNIQUE INDEX IF NOT EXISTS idx_wf_exec_idemp ON workflow_executions (idempotency_key)`,
		`CREATE INDEX IF NOT EXISTS idx_wf_exec_op ON workflow_executions (operation_id, created_at)`,

		`CREATE TABLE IF NOT EXISTS automation_outbox (
			outbox_id TEXT PRIMARY KEY,
			operation_id TEXT NOT NULL,
			execution_id TEXT NOT NULL,
			workflow_name TEXT NOT NULL,
			idempotency_key TEXT NOT NULL,
			payload_json TEXT NOT NULL,
			status TEXT NOT NULL CHECK(status IN ('queued','sending','sent','dead_letter','canceled')),
			retry_count INTEGER NOT NULL DEFAULT 0,
			max_retries INTEGER NOT NULL DEFAULT 3,
			next_attempt_at INTEGER NOT NULL,
			last_error TEXT NOT NULL DEFAULT '',
			created_at INTEGER NOT NULL,
			updated_at INTEGER NOT NULL
		)`,
		`CREATE INDEX IF NOT EXISTS idx_auto_outbox_due ON automation_outbox (status, next_attempt_at)`,
		`CREATE UNIQUE INDEX IF NOT EXISTS idx_auto_outbox_idemp ON automation_outbox (idempotency_key)`,

		`CREATE TABLE IF NOT EXISTS automation_audit_events (
			event_id TEXT PRIMARY KEY,
			incident_id TEXT NOT NULL DEFAULT '',
			operation_id TEXT NOT NULL DEFAULT '',
			service_id TEXT NOT NULL DEFAULT '',
			actor TEXT NOT NULL DEFAULT '',
			event_type TEXT NOT NULL,
			summary TEXT NOT NULL DEFAULT '',
			detail_redacted TEXT NOT NULL DEFAULT '',
			created_at INTEGER NOT NULL
		)`,
		`CREATE INDEX IF NOT EXISTS idx_auto_audit_time ON automation_audit_events (created_at DESC, event_id)`,

		`CREATE TABLE IF NOT EXISTS dns_record_locks (
			record_key TEXT PRIMARY KEY,
			owner_id TEXT NOT NULL,
			operation_id TEXT NOT NULL,
			lease_token TEXT NOT NULL,
			acquired_at INTEGER NOT NULL,
			expires_at INTEGER NOT NULL,
			heartbeat_at INTEGER NOT NULL
		)`,

		`CREATE TABLE IF NOT EXISTS orchestration_seen_nonces (
			source TEXT NOT NULL,
			nonce TEXT NOT NULL,
			seen_at INTEGER NOT NULL,
			expires_at INTEGER NOT NULL,
			PRIMARY KEY (source, nonce)
		)`,
		`CREATE INDEX IF NOT EXISTS idx_orch_nonces_exp ON orchestration_seen_nonces (expires_at)`,
	}

	for _, stmt := range stmts {
		if _, err := db.Exec(stmt); err != nil {
			return fmt.Errorf("milestone5 schema: %w", err)
		}
	}
	return nil
}

// --- Service Endpoints & Managed DNS Records ---

func (s *Store) UpsertServiceEndpoint(ep ServiceEndpointRecord) error {
	if strings.TrimSpace(ep.ServiceID) == "" {
		return errors.New("service_id is required")
	}
	backupsJSON, _ := json.Marshal(ep.ApprovedBackups)
	altsJSON, _ := json.Marshal(ep.ApprovedAlternates)
	meta := strings.TrimSpace(ep.MetadataJSON)
	if meta == "" {
		meta = "{}"
	}
	recType := strings.ToUpper(strings.TrimSpace(ep.RecordType))
	if recType == "" {
		recType = "A"
	}
	_, err := s.db.Exec(`INSERT INTO service_endpoints
		(service_id,display_name,node_id,inbound_id,dns_zone,record_id,record_name,record_type,
		 current_destination,approved_backups_json,approved_alternates_json,cert_sni,cert_valid_until,cert_compatible,
		 health_status,config_revision,last_verified_at,ownership_verified,authorized,frozen,frozen_by,frozen_reason,frozen_at,
		 subscription_url,metadata_json,updated_at)
		VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(service_id) DO UPDATE SET
			display_name=excluded.display_name, node_id=excluded.node_id, inbound_id=excluded.inbound_id,
			dns_zone=excluded.dns_zone, record_id=excluded.record_id, record_name=excluded.record_name,
			record_type=excluded.record_type, current_destination=excluded.current_destination,
			approved_backups_json=excluded.approved_backups_json, approved_alternates_json=excluded.approved_alternates_json,
			cert_sni=excluded.cert_sni, cert_valid_until=excluded.cert_valid_until, cert_compatible=excluded.cert_compatible,
			health_status=excluded.health_status, config_revision=excluded.config_revision,
			last_verified_at=excluded.last_verified_at, ownership_verified=excluded.ownership_verified,
			authorized=excluded.authorized, frozen=excluded.frozen, frozen_by=excluded.frozen_by,
			frozen_reason=excluded.frozen_reason, frozen_at=excluded.frozen_at,
			subscription_url=excluded.subscription_url, metadata_json=excluded.metadata_json, updated_at=excluded.updated_at`,
		ep.ServiceID, ep.DisplayName, ep.NodeID, ep.InboundID, ep.DNSZone, ep.RecordID, ep.RecordName, recType,
		ep.CurrentDestination, string(backupsJSON), string(altsJSON), ep.CertSNI, unixOrZero(ep.CertValidUntil), boolInt(ep.CertCompatible),
		firstNonEmptyStr(ep.HealthStatus, "unknown"), ep.ConfigRevision, unixOrZero(ep.LastVerifiedAt),
		boolInt(ep.OwnershipVerified), boolInt(ep.Authorized), boolInt(ep.Frozen), ep.FrozenBy, ep.FrozenReason, unixOrZero(ep.FrozenAt),
		ep.SubscriptionURL, meta, unixOrZero(ep.UpdatedAt))
	return err
}

func scanServiceEndpoint(scanner interface{ Scan(...any) error }) (ServiceEndpointRecord, error) {
	var ep ServiceEndpointRecord
	var backupsJSON, altsJSON string
	var certValid, lastVer, frozenAt, updatedAt int64
	var certComp, ownVer, auth, frozen int
	if err := scanner.Scan(&ep.ServiceID, &ep.DisplayName, &ep.NodeID, &ep.InboundID, &ep.DNSZone,
		&ep.RecordID, &ep.RecordName, &ep.RecordType, &ep.CurrentDestination, &backupsJSON, &altsJSON,
		&ep.CertSNI, &certValid, &certComp, &ep.HealthStatus, &ep.ConfigRevision, &lastVer,
		&ownVer, &auth, &frozen, &ep.FrozenBy, &ep.FrozenReason, &frozenAt,
		&ep.SubscriptionURL, &ep.MetadataJSON, &updatedAt); err != nil {
		return ServiceEndpointRecord{}, err
	}
	_ = json.Unmarshal([]byte(backupsJSON), &ep.ApprovedBackups)
	_ = json.Unmarshal([]byte(altsJSON), &ep.ApprovedAlternates)
	ep.CertValidUntil = timeFromUnix(certValid)
	ep.CertCompatible = certComp == 1
	ep.LastVerifiedAt = timeFromUnix(lastVer)
	ep.OwnershipVerified = ownVer == 1
	ep.Authorized = auth == 1
	ep.Frozen = frozen == 1
	ep.FrozenAt = timeFromUnix(frozenAt)
	ep.UpdatedAt = timeFromUnix(updatedAt)
	return ep, nil
}

func (s *Store) GetServiceEndpoint(serviceID string) (ServiceEndpointRecord, error) {
	row := s.db.QueryRow(`SELECT service_id,display_name,node_id,inbound_id,dns_zone,record_id,record_name,record_type,
		current_destination,approved_backups_json,approved_alternates_json,cert_sni,cert_valid_until,cert_compatible,
		health_status,config_revision,last_verified_at,ownership_verified,authorized,frozen,frozen_by,frozen_reason,frozen_at,
		subscription_url,metadata_json,updated_at FROM service_endpoints WHERE service_id=?`, serviceID)
	return scanServiceEndpoint(row)
}

// UpdateServiceEndpointHealth updates observed service endpoint health without mutating ownership or configuration.
func (s *Store) UpdateServiceEndpointHealth(serviceID, healthStatus string, verifiedAt time.Time) error {
	if strings.TrimSpace(serviceID) == "" {
		return errors.New("service_id is required")
	}
	ts := unixOrZero(verifiedAt)
	_, err := s.db.Exec(`UPDATE service_endpoints SET health_status=?, last_verified_at=?, updated_at=? WHERE service_id=?`,
		firstNonEmptyStr(healthStatus, "unknown"), ts, ts, strings.TrimSpace(serviceID))
	return err
}

func (s *Store) ListServiceEndpoints() ([]ServiceEndpointRecord, error) {
	rows, err := s.db.Query(`SELECT service_id,display_name,node_id,inbound_id,dns_zone,record_id,record_name,record_type,
		current_destination,approved_backups_json,approved_alternates_json,cert_sni,cert_valid_until,cert_compatible,
		health_status,config_revision,last_verified_at,ownership_verified,authorized,frozen,frozen_by,frozen_reason,frozen_at,
		subscription_url,metadata_json,updated_at FROM service_endpoints ORDER BY service_id ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ServiceEndpointRecord
	for rows.Next() {
		ep, serr := scanServiceEndpoint(rows)
		if serr != nil {
			return nil, serr
		}
		out = append(out, ep)
	}
	return out, rows.Err()
}

func (s *Store) SetServiceFrozen(serviceID string, frozen bool, actor, reason string, at time.Time) (int64, error) {
	var fAt int64
	if frozen {
		fAt = unixOrZero(at)
	} else {
		actor = ""
		reason = ""
	}
	res, err := s.db.Exec(`UPDATE service_endpoints SET frozen=?, frozen_by=?, frozen_reason=?, frozen_at=?, updated_at=? WHERE service_id=?`,
		boolInt(frozen), actor, reason, fAt, unixOrZero(at), serviceID)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

func (s *Store) UpsertManagedDNSRecord(r ManagedDNSRecord) error {
	if strings.TrimSpace(r.RecordKey) == "" || strings.TrimSpace(r.Zone) == "" || strings.TrimSpace(r.Name) == "" {
		return errors.New("record_key, zone, and name are required")
	}
	_, err := s.db.Exec(`INSERT INTO managed_dns_records
		(record_key,provider,provider_record_id,service_id,zone,name,record_type,content,ttl,proxied,
		 owner_tag,ownership_verified,revision_hash,last_verified_at,updated_at)
		VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(record_key) DO UPDATE SET
			provider_record_id=excluded.provider_record_id, service_id=excluded.service_id,
			content=excluded.content, ttl=excluded.ttl, proxied=excluded.proxied,
			owner_tag=excluded.owner_tag, ownership_verified=excluded.ownership_verified,
			revision_hash=excluded.revision_hash, last_verified_at=excluded.last_verified_at, updated_at=excluded.updated_at`,
		r.RecordKey, r.Provider, r.ProviderRecordID, r.ServiceID, r.Zone, r.Name, r.RecordType, r.Content, r.TTL, boolInt(r.Proxied),
		r.OwnerTag, boolInt(r.OwnershipVerified), r.RevisionHash, unixOrZero(r.LastVerifiedAt), unixOrZero(r.UpdatedAt))
	return err
}

func (s *Store) GetManagedDNSRecord(recordKey string) (ManagedDNSRecord, error) {
	var r ManagedDNSRecord
	var proxied, ownVer int
	var lastVer, updAt int64
	err := s.db.QueryRow(`SELECT record_key,provider,provider_record_id,service_id,zone,name,record_type,content,ttl,proxied,
		owner_tag,ownership_verified,revision_hash,last_verified_at,updated_at FROM managed_dns_records WHERE record_key=?`, recordKey).
		Scan(&r.RecordKey, &r.Provider, &r.ProviderRecordID, &r.ServiceID, &r.Zone, &r.Name, &r.RecordType, &r.Content,
			&r.TTL, &proxied, &r.OwnerTag, &ownVer, &r.RevisionHash, &lastVer, &updAt)
	if err != nil {
		return ManagedDNSRecord{}, err
	}
	r.Proxied = proxied == 1
	r.OwnershipVerified = ownVer == 1
	r.LastVerifiedAt = timeFromUnix(lastVer)
	r.UpdatedAt = timeFromUnix(updAt)
	return r, nil
}

func (s *Store) ListManagedDNSRecords() ([]ManagedDNSRecord, error) {
	rows, err := s.db.Query(`SELECT record_key,provider,provider_record_id,service_id,zone,name,record_type,content,ttl,proxied,
		owner_tag,ownership_verified,revision_hash,last_verified_at,updated_at FROM managed_dns_records ORDER BY zone, name, record_type`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ManagedDNSRecord
	for rows.Next() {
		var r ManagedDNSRecord
		var proxied, ownVer int
		var lastVer, updAt int64
		if err := rows.Scan(&r.RecordKey, &r.Provider, &r.ProviderRecordID, &r.ServiceID, &r.Zone, &r.Name, &r.RecordType, &r.Content,
			&r.TTL, &proxied, &r.OwnerTag, &ownVer, &r.RevisionHash, &lastVer, &updAt); err != nil {
			return nil, err
		}
		r.Proxied = proxied == 1
		r.OwnershipVerified = ownVer == 1
		r.LastVerifiedAt = timeFromUnix(lastVer)
		r.UpdatedAt = timeFromUnix(updAt)
		out = append(out, r)
	}
	return out, rows.Err()
}

// --- Incidents & Recovery Plans ---

func (s *Store) UpsertServiceIncident(inc ServiceIncidentRecord) error {
	if strings.TrimSpace(inc.IncidentID) == "" || strings.TrimSpace(inc.ServiceID) == "" {
		return errors.New("incident_id and service_id are required")
	}
	evJSON, _ := json.Marshal(inc.EvidenceRefs)
	_, err := s.db.Exec(`INSERT INTO service_incidents
		(incident_id,service_id,category,severity,status,summary,evidence_refs_json,isp_scope,isp_local_only,icmp_only,
		 confirmation_count,first_detected_at,last_observed_at,evidence_expires_at,resolved_at,quarantined,quarantine_reason,
		 diagnostic_report,ai_summary)
		VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(incident_id) DO UPDATE SET
			category=excluded.category, severity=excluded.severity, status=excluded.status, summary=excluded.summary,
			evidence_refs_json=excluded.evidence_refs_json, isp_scope=excluded.isp_scope, isp_local_only=excluded.isp_local_only,
			icmp_only=excluded.icmp_only, confirmation_count=excluded.confirmation_count,
			last_observed_at=excluded.last_observed_at, evidence_expires_at=excluded.evidence_expires_at,
			resolved_at=excluded.resolved_at, quarantined=excluded.quarantined, quarantine_reason=excluded.quarantine_reason,
			diagnostic_report=excluded.diagnostic_report, ai_summary=excluded.ai_summary`,
		inc.IncidentID, inc.ServiceID, inc.Category, inc.Severity, inc.Status, inc.Summary, string(evJSON),
		inc.ISPScope, boolInt(inc.ISPLocalOnly), boolInt(inc.ICMPOnly), inc.ConfirmationCount,
		unixOrZero(inc.FirstDetectedAt), unixOrZero(inc.LastObservedAt), unixOrZero(inc.EvidenceExpiresAt),
		unixOrZero(inc.ResolvedAt), boolInt(inc.Quarantined), inc.QuarantineReason, inc.DiagnosticReport, inc.AISummary)
	return err
}

func scanServiceIncident(scanner interface{ Scan(...any) error }) (ServiceIncidentRecord, error) {
	var inc ServiceIncidentRecord
	var evJSON string
	var ispLoc, icmpOnly, quar int
	var firstAt, lastAt, expAt, resAt int64
	if err := scanner.Scan(&inc.IncidentID, &inc.ServiceID, &inc.Category, &inc.Severity, &inc.Status, &inc.Summary,
		&evJSON, &inc.ISPScope, &ispLoc, &icmpOnly, &inc.ConfirmationCount, &firstAt, &lastAt, &expAt, &resAt,
		&quar, &inc.QuarantineReason, &inc.DiagnosticReport, &inc.AISummary); err != nil {
		return ServiceIncidentRecord{}, err
	}
	_ = json.Unmarshal([]byte(evJSON), &inc.EvidenceRefs)
	inc.ISPLocalOnly = ispLoc == 1
	inc.ICMPOnly = icmpOnly == 1
	inc.Quarantined = quar == 1
	inc.FirstDetectedAt = timeFromUnix(firstAt)
	inc.LastObservedAt = timeFromUnix(lastAt)
	inc.EvidenceExpiresAt = timeFromUnix(expAt)
	inc.ResolvedAt = timeFromUnix(resAt)
	return inc, nil
}

func (s *Store) GetServiceIncident(incidentID string) (ServiceIncidentRecord, error) {
	row := s.db.QueryRow(`SELECT incident_id,service_id,category,severity,status,summary,evidence_refs_json,isp_scope,
		isp_local_only,icmp_only,confirmation_count,first_detected_at,last_observed_at,evidence_expires_at,resolved_at,
		quarantined,quarantine_reason,diagnostic_report,ai_summary FROM service_incidents WHERE incident_id=?`, incidentID)
	return scanServiceIncident(row)
}

func (s *Store) ListServiceIncidents(statusFilter string, limit int) ([]ServiceIncidentRecord, error) {
	if limit <= 0 {
		limit = 50
	}
	q := `SELECT incident_id,service_id,category,severity,status,summary,evidence_refs_json,isp_scope,
		isp_local_only,icmp_only,confirmation_count,first_detected_at,last_observed_at,evidence_expires_at,resolved_at,
		quarantined,quarantine_reason,diagnostic_report,ai_summary FROM service_incidents`
	var args []any
	if strings.TrimSpace(statusFilter) != "" {
		q += ` WHERE status=?`
		args = append(args, strings.TrimSpace(statusFilter))
	}
	q += ` ORDER BY last_observed_at DESC, incident_id DESC LIMIT ?`
	args = append(args, limit)
	rows, err := s.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ServiceIncidentRecord
	for rows.Next() {
		inc, serr := scanServiceIncident(rows)
		if serr != nil {
			return nil, serr
		}
		out = append(out, inc)
	}
	return out, rows.Err()
}

func (s *Store) UpsertRecoveryPlan(p RecoveryPlanRecord) error {
	if strings.TrimSpace(p.PlanID) == "" || strings.TrimSpace(p.IncidentID) == "" {
		return errors.New("plan_id and incident_id are required")
	}
	evJSON, _ := json.Marshal(p.EvidenceRefs)
	verJSON, _ := json.Marshal(p.VerificationReqs)
	rbJSON, _ := json.Marshal(p.RollbackReqs)
	_, err := s.db.Exec(`INSERT INTO recovery_plans
		(plan_id,incident_id,service_id,root_cause,evidence_refs_json,authorized_scope,proposed_action,
		 target_destination,target_hostname,expected_result,risk_level,verification_reqs_json,rollback_reqs_json,
		 automation_mode,policy_eligible,rejection_reason,status,approved_by,approved_at,ai_review_note,created_at,expires_at)
		VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(plan_id) DO UPDATE SET
			status=excluded.status, approved_by=excluded.approved_by, approved_at=excluded.approved_at,
			ai_review_note=excluded.ai_review_note, rejection_reason=excluded.rejection_reason`,
		p.PlanID, p.IncidentID, p.ServiceID, p.RootCause, string(evJSON), p.AuthorizedScope, p.ProposedAction,
		p.TargetDestination, p.TargetHostname, p.ExpectedResult, p.RiskLevel, string(verJSON), string(rbJSON),
		p.AutomationMode, boolInt(p.PolicyEligible), p.RejectionReason, p.Status, p.ApprovedBy, unixOrZero(p.ApprovedAt),
		p.AIReviewNote, unixOrZero(p.CreatedAt), unixOrZero(p.ExpiresAt))
	return err
}

func scanRecoveryPlan(scanner interface{ Scan(...any) error }) (RecoveryPlanRecord, error) {
	var p RecoveryPlanRecord
	var evJSON, verJSON, rbJSON string
	var polElig int
	var appAt, crAt, expAt int64
	if err := scanner.Scan(&p.PlanID, &p.IncidentID, &p.ServiceID, &p.RootCause, &evJSON, &p.AuthorizedScope, &p.ProposedAction,
		&p.TargetDestination, &p.TargetHostname, &p.ExpectedResult, &p.RiskLevel, &verJSON, &rbJSON,
		&p.AutomationMode, &polElig, &p.RejectionReason, &p.Status, &p.ApprovedBy, &appAt, &p.AIReviewNote, &crAt, &expAt); err != nil {
		return RecoveryPlanRecord{}, err
	}
	_ = json.Unmarshal([]byte(evJSON), &p.EvidenceRefs)
	_ = json.Unmarshal([]byte(verJSON), &p.VerificationReqs)
	_ = json.Unmarshal([]byte(rbJSON), &p.RollbackReqs)
	p.PolicyEligible = polElig == 1
	p.ApprovedAt = timeFromUnix(appAt)
	p.CreatedAt = timeFromUnix(crAt)
	p.ExpiresAt = timeFromUnix(expAt)
	return p, nil
}

func (s *Store) GetRecoveryPlan(planID string) (RecoveryPlanRecord, error) {
	row := s.db.QueryRow(`SELECT plan_id,incident_id,service_id,root_cause,evidence_refs_json,authorized_scope,proposed_action,
		target_destination,target_hostname,expected_result,risk_level,verification_reqs_json,rollback_reqs_json,
		automation_mode,policy_eligible,rejection_reason,status,approved_by,approved_at,ai_review_note,created_at,expires_at
		FROM recovery_plans WHERE plan_id=?`, planID)
	return scanRecoveryPlan(row)
}

func (s *Store) ListRecoveryPlans(statusFilter string, limit int) ([]RecoveryPlanRecord, error) {
	if limit <= 0 {
		limit = 50
	}
	q := `SELECT plan_id,incident_id,service_id,root_cause,evidence_refs_json,authorized_scope,proposed_action,
		target_destination,target_hostname,expected_result,risk_level,verification_reqs_json,rollback_reqs_json,
		automation_mode,policy_eligible,rejection_reason,status,approved_by,approved_at,ai_review_note,created_at,expires_at
		FROM recovery_plans`
	var args []any
	if strings.TrimSpace(statusFilter) != "" {
		q += ` WHERE status=?`
		args = append(args, strings.TrimSpace(statusFilter))
	}
	q += ` ORDER BY created_at DESC, plan_id DESC LIMIT ?`
	args = append(args, limit)
	rows, err := s.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []RecoveryPlanRecord
	for rows.Next() {
		p, serr := scanRecoveryPlan(rows)
		if serr != nil {
			return nil, serr
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// --- Transactional Automation Operations & Append-Only Transitions ---

func (s *Store) InsertAutomationOperation(op AutomationOperationRecord) error {
	if strings.TrimSpace(op.OperationID) == "" || strings.TrimSpace(op.ServiceID) == "" {
		return errors.New("operation_id and service_id are required")
	}
	_, err := s.db.Exec(`INSERT INTO automation_operations
		(operation_id,dedupe_key,incident_id,plan_id,service_id,record_key,action,automation_mode,actor,status,
		 before_revision,expected_revision,observed_revision,restored_revision,before_snapshot_id,after_snapshot_id,
		 dns_readback_ok,service_health_ok,rollback_verified,attempt_count,error_code,error_detail,created_at,updated_at,expires_at,completed_at)
		VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		op.OperationID, op.DedupeKey, op.IncidentID, op.PlanID, op.ServiceID, op.RecordKey, op.Action, op.AutomationMode, op.Actor, op.Status,
		op.BeforeRevision, op.ExpectedRevision, op.ObservedRevision, op.RestoredRevision, op.BeforeSnapshotID, op.AfterSnapshotID,
		boolInt(op.DNSReadbackOK), boolInt(op.ServiceHealthOK), boolInt(op.RollbackVerified), op.AttemptCount,
		op.ErrorCode, op.ErrorDetail, unixOrZero(op.CreatedAt), unixOrZero(op.UpdatedAt), unixOrZero(op.ExpiresAt), unixOrZero(op.CompletedAt))
	if err != nil && isSQLiteConstraintError(err) {
		return fmt.Errorf("%w: %v", ErrConflict, err)
	}
	return err
}

func scanAutomationOperation(scanner interface{ Scan(...any) error }) (AutomationOperationRecord, error) {
	var o AutomationOperationRecord
	var dnsOK, healthOK, rbVer int
	var crAt, updAt, expAt, compAt int64
	if err := scanner.Scan(&o.OperationID, &o.DedupeKey, &o.IncidentID, &o.PlanID, &o.ServiceID, &o.RecordKey,
		&o.Action, &o.AutomationMode, &o.Actor, &o.Status, &o.BeforeRevision, &o.ExpectedRevision, &o.ObservedRevision,
		&o.RestoredRevision, &o.BeforeSnapshotID, &o.AfterSnapshotID, &dnsOK, &healthOK, &rbVer, &o.AttemptCount,
		&o.ErrorCode, &o.ErrorDetail, &crAt, &updAt, &expAt, &compAt); err != nil {
		return AutomationOperationRecord{}, err
	}
	o.DNSReadbackOK = dnsOK == 1
	o.ServiceHealthOK = healthOK == 1
	o.RollbackVerified = rbVer == 1
	o.CreatedAt = timeFromUnix(crAt)
	o.UpdatedAt = timeFromUnix(updAt)
	o.ExpiresAt = timeFromUnix(expAt)
	o.CompletedAt = timeFromUnix(compAt)
	return o, nil
}

const autoOpSelectCols = `operation_id,dedupe_key,incident_id,plan_id,service_id,record_key,action,automation_mode,actor,status,
	before_revision,expected_revision,observed_revision,restored_revision,before_snapshot_id,after_snapshot_id,
	dns_readback_ok,service_health_ok,rollback_verified,attempt_count,error_code,error_detail,created_at,updated_at,expires_at,completed_at`

func (s *Store) GetAutomationOperation(operationID string) (AutomationOperationRecord, error) {
	row := s.db.QueryRow(`SELECT `+autoOpSelectCols+` FROM automation_operations WHERE operation_id=?`, operationID)
	return scanAutomationOperation(row)
}

func (s *Store) ListAutomationOperations(serviceID string, limit int) ([]AutomationOperationRecord, error) {
	if limit <= 0 {
		limit = 50
	}
	q := `SELECT ` + autoOpSelectCols + ` FROM automation_operations`
	var args []any
	if strings.TrimSpace(serviceID) != "" {
		q += ` WHERE service_id=?`
		args = append(args, strings.TrimSpace(serviceID))
	}
	q += ` ORDER BY created_at DESC, operation_id DESC LIMIT ?`
	args = append(args, limit)
	rows, err := s.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AutomationOperationRecord
	for rows.Next() {
		o, serr := scanAutomationOperation(rows)
		if serr != nil {
			return nil, serr
		}
		out = append(out, o)
	}
	return out, rows.Err()
}

func (s *Store) ListUnfinishedAutomationOperations() ([]AutomationOperationRecord, error) {
	rows, err := s.db.Query(`SELECT ` + autoOpSelectCols + ` FROM automation_operations
		WHERE status IN ('detected','diagnosed','planned','validated','authorized','executing','verifying','outcome_unknown','rollback_required')
		ORDER BY created_at ASC, operation_id ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AutomationOperationRecord
	for rows.Next() {
		o, serr := scanAutomationOperation(rows)
		if serr != nil {
			return nil, serr
		}
		out = append(out, o)
	}
	return out, rows.Err()
}

func (s *Store) ListBlockingAutomationOperations(serviceID string) ([]AutomationOperationRecord, error) {
	rows, err := s.db.Query(`SELECT `+autoOpSelectCols+` FROM automation_operations
		WHERE service_id=? AND status IN ('conflict_detected','manual_intervention_required')
		ORDER BY created_at DESC`, serviceID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AutomationOperationRecord
	for rows.Next() {
		o, serr := scanAutomationOperation(rows)
		if serr != nil {
			return nil, serr
		}
		out = append(out, o)
	}
	return out, rows.Err()
}

func (s *Store) CountRecentServiceActions(serviceID string, since time.Time) (int, error) {
	var cnt int
	err := s.db.QueryRow(`SELECT COUNT(*) FROM automation_operations
		WHERE service_id=? AND attempt_count>0 AND created_at>=?`,
		serviceID, unixOrZero(since)).Scan(&cnt)
	return cnt, err
}

func (s *Store) CountActiveAutomationOperations() (int, error) {
	var cnt int
	err := s.db.QueryRow(`SELECT COUNT(*) FROM automation_operations
		WHERE status IN ('executing','verifying','outcome_unknown','rollback_required')`).Scan(&cnt)
	return cnt, err
}

// TransitionAutomationOperation atomically advances an automation operation with CAS on expectedFromState
// and appends an immutable transition ledger entry in the same SQLite transaction.
func (s *Store) TransitionAutomationOperation(op AutomationOperationRecord, expectedFromState string, tr AutomationTransitionRecord) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()

	res, err := tx.Exec(`UPDATE automation_operations SET
		plan_id=?, record_key=?, actor=?, status=?,
		before_revision=?, expected_revision=?, observed_revision=?, restored_revision=?,
		before_snapshot_id=?, after_snapshot_id=?,
		dns_readback_ok=?, service_health_ok=?, rollback_verified=?,
		attempt_count=?, error_code=?, error_detail=?, updated_at=?, completed_at=?
		WHERE operation_id=? AND status=?`,
		op.PlanID, op.RecordKey, op.Actor, op.Status,
		op.BeforeRevision, op.ExpectedRevision, op.ObservedRevision, op.RestoredRevision,
		op.BeforeSnapshotID, op.AfterSnapshotID,
		boolInt(op.DNSReadbackOK), boolInt(op.ServiceHealthOK), boolInt(op.RollbackVerified),
		op.AttemptCount, op.ErrorCode, op.ErrorDetail, unixOrZero(op.UpdatedAt), unixOrZero(op.CompletedAt),
		op.OperationID, expectedFromState)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n != 1 {
		return fmt.Errorf("%w: operation %s expected status %q", ErrStateConflict, op.OperationID, expectedFromState)
	}
	if _, err := tx.Exec(`INSERT INTO automation_transitions (operation_id,from_state,to_state,at,reason,detail)
		VALUES (?,?,?,?,?,?)`,
		tr.OperationID, tr.FromState, tr.ToState, unixOrZero(tr.At), tr.Reason, tr.Detail); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) AppendAutomationTransition(tr AutomationTransitionRecord) error {
	_, err := s.db.Exec(`INSERT INTO automation_transitions (operation_id,from_state,to_state,at,reason,detail)
		VALUES (?,?,?,?,?,?)`,
		tr.OperationID, tr.FromState, tr.ToState, unixOrZero(tr.At), tr.Reason, tr.Detail)
	return err
}

func (s *Store) ListAutomationTransitions(operationID string) ([]AutomationTransitionRecord, error) {
	rows, err := s.db.Query(`SELECT id,operation_id,from_state,to_state,at,reason,detail
		FROM automation_transitions WHERE operation_id=? ORDER BY id ASC`, operationID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AutomationTransitionRecord
	for rows.Next() {
		var tr AutomationTransitionRecord
		var at int64
		if err := rows.Scan(&tr.ID, &tr.OperationID, &tr.FromState, &tr.ToState, &at, &tr.Reason, &tr.Detail); err != nil {
			return nil, err
		}
		tr.At = timeFromUnix(at)
		out = append(out, tr)
	}
	return out, rows.Err()
}

// --- Encrypted DNS Snapshots ---

func (s *Store) SaveDNSSnapshot(sn DNSSnapshotRecord) error {
	if strings.TrimSpace(sn.SnapshotID) == "" || strings.TrimSpace(sn.OperationID) == "" {
		return errors.New("snapshot_id and operation_id are required")
	}
	ver := sn.SnapshotSchemaVersion
	if ver <= 0 {
		ver = SnapshotSchemaVersion
	}
	_, err := s.db.Exec(`INSERT INTO dns_snapshots
		(snapshot_id,operation_id,record_key,phase,provider,zone,record_name,record_type,
		 snapshot_schema_version,key_id,envelope_json,payload_sha256,revision_hash,created_at)
		VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		sn.SnapshotID, sn.OperationID, sn.RecordKey, sn.Phase, sn.Provider, sn.Zone, sn.RecordName, sn.RecordType,
		ver, sn.KeyID, sn.EnvelopeJSON, sn.PayloadSHA256, sn.RevisionHash, unixOrZero(sn.CreatedAt))
	return err
}

func (s *Store) GetDNSSnapshot(snapshotID string) (DNSSnapshotRecord, error) {
	var sn DNSSnapshotRecord
	var crAt int64
	err := s.db.QueryRow(`SELECT snapshot_id,operation_id,record_key,phase,provider,zone,record_name,record_type,
		snapshot_schema_version,key_id,envelope_json,payload_sha256,revision_hash,created_at
		FROM dns_snapshots WHERE snapshot_id=?`, snapshotID).
		Scan(&sn.SnapshotID, &sn.OperationID, &sn.RecordKey, &sn.Phase, &sn.Provider, &sn.Zone, &sn.RecordName, &sn.RecordType,
			&sn.SnapshotSchemaVersion, &sn.KeyID, &sn.EnvelopeJSON, &sn.PayloadSHA256, &sn.RevisionHash, &crAt)
	if err != nil {
		return DNSSnapshotRecord{}, err
	}
	sn.CreatedAt = timeFromUnix(crAt)
	return sn, nil
}

func (s *Store) ListDNSSnapshotKeyIDs() ([]string, error) {
	rows, err := s.db.Query(`SELECT DISTINCT key_id FROM dns_snapshots WHERE key_id != ''`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var k string
		if err := rows.Scan(&k); err != nil {
			return nil, err
		}
		out = append(out, k)
	}
	return out, rows.Err()
}

// --- Durable Per-Record DNS Locks (In-Flight Protected) ---

func (s *Store) AcquireDNSLock(l DNSRecordLock, now time.Time) (bool, error) {
	if strings.TrimSpace(l.RecordKey) == "" || strings.TrimSpace(l.OperationID) == "" || strings.TrimSpace(l.LeaseToken) == "" {
		return false, errors.New("record_key, operation_id, and lease_token are required")
	}
	res, err := s.db.Exec(`INSERT INTO dns_record_locks
		(record_key,owner_id,operation_id,lease_token,acquired_at,expires_at,heartbeat_at)
		VALUES (?,?,?,?,?,?,?)
		ON CONFLICT(record_key) DO UPDATE SET
			owner_id=excluded.owner_id,
			operation_id=excluded.operation_id,
			lease_token=excluded.lease_token,
			acquired_at=excluded.acquired_at,
			expires_at=excluded.expires_at,
			heartbeat_at=excluded.heartbeat_at
		WHERE dns_record_locks.expires_at < ?
		  AND NOT EXISTS (
			SELECT 1 FROM automation_operations a
			WHERE a.operation_id = dns_record_locks.operation_id
			  AND a.status IN ('detected','diagnosed','planned','validated','authorized','executing','verifying','outcome_unknown','rollback_required')
		  )`,
		l.RecordKey, l.OwnerID, l.OperationID, l.LeaseToken,
		unixOrZero(l.AcquiredAt), unixOrZero(l.ExpiresAt), unixOrZero(l.HeartbeatAt),
		unixOrZero(now))
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	return n > 0, nil
}

func (s *Store) TakeOverExpiredDNSLock(l DNSRecordLock, now time.Time) (bool, error) {
	res, err := s.db.Exec(`UPDATE dns_record_locks SET
		owner_id=?, lease_token=?, acquired_at=?, expires_at=?, heartbeat_at=?
		WHERE record_key=? AND operation_id=? AND expires_at < ?`,
		l.OwnerID, l.LeaseToken, unixOrZero(l.AcquiredAt), unixOrZero(l.ExpiresAt), unixOrZero(l.HeartbeatAt),
		l.RecordKey, l.OperationID, unixOrZero(now))
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

func (s *Store) RenewDNSLock(recordKey, leaseToken string, heartbeatAt, expiresAt time.Time) (bool, error) {
	res, err := s.db.Exec(`UPDATE dns_record_locks SET heartbeat_at=?, expires_at=? WHERE record_key=? AND lease_token=?`,
		unixOrZero(heartbeatAt), unixOrZero(expiresAt), recordKey, leaseToken)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

func (s *Store) ReleaseDNSLock(recordKey, leaseToken string) (bool, error) {
	res, err := s.db.Exec(`DELETE FROM dns_record_locks WHERE record_key=? AND lease_token=?`, recordKey, leaseToken)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

func (s *Store) ReleaseDNSLocksByOperation(operationID string) (int64, error) {
	res, err := s.db.Exec(`DELETE FROM dns_record_locks WHERE operation_id=?`, operationID)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

func (s *Store) DNSLockByRecord(recordKey string) (DNSRecordLock, bool, error) {
	var l DNSRecordLock
	var acq, exp, hb int64
	err := s.db.QueryRow(`SELECT record_key,owner_id,operation_id,lease_token,acquired_at,expires_at,heartbeat_at
		FROM dns_record_locks WHERE record_key=?`, recordKey).
		Scan(&l.RecordKey, &l.OwnerID, &l.OperationID, &l.LeaseToken, &acq, &exp, &hb)
	if errors.Is(err, sql.ErrNoRows) {
		return DNSRecordLock{}, false, nil
	}
	if err != nil {
		return DNSRecordLock{}, false, err
	}
	l.AcquiredAt = timeFromUnix(acq)
	l.ExpiresAt = timeFromUnix(exp)
	l.HeartbeatAt = timeFromUnix(hb)
	return l, true, nil
}

func (s *Store) ListDNSLocks() ([]DNSRecordLock, error) {
	rows, err := s.db.Query(`SELECT record_key,owner_id,operation_id,lease_token,acquired_at,expires_at,heartbeat_at
		FROM dns_record_locks ORDER BY acquired_at ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []DNSRecordLock
	for rows.Next() {
		var l DNSRecordLock
		var acq, exp, hb int64
		if err := rows.Scan(&l.RecordKey, &l.OwnerID, &l.OperationID, &l.LeaseToken, &acq, &exp, &hb); err != nil {
			return nil, err
		}
		l.AcquiredAt = timeFromUnix(acq)
		l.ExpiresAt = timeFromUnix(exp)
		l.HeartbeatAt = timeFromUnix(hb)
		out = append(out, l)
	}
	return out, rows.Err()
}

// --- Workflow Executions, Outbox, Nonces & Audit Events ---

func (s *Store) CreateWorkflowExecutionIdempotent(w WorkflowExecutionRecord) (WorkflowExecutionRecord, bool, error) {
	if strings.TrimSpace(w.ExecutionID) == "" || strings.TrimSpace(w.IdempotencyKey) == "" {
		return WorkflowExecutionRecord{}, false, errors.New("execution_id and idempotency_key are required")
	}
	existing, err := s.GetWorkflowExecutionByIdempotencyKey(w.IdempotencyKey)
	if err == nil {
		return existing, true, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return WorkflowExecutionRecord{}, false, err
	}
	reqJ := strings.TrimSpace(w.RequestRedactedJSON)
	if reqJ == "" {
		reqJ = "{}"
	}
	respJ := strings.TrimSpace(w.ResponseRedactedJSON)
	if respJ == "" {
		respJ = "{}"
	}
	if _, err := s.db.Exec(`INSERT INTO workflow_executions
		(execution_id,operation_id,workflow_name,idempotency_key,n8n_execution_id,status,
		 request_redacted_json,response_redacted_json,callback_received_at,error_detail,attempt_count,
		 event_id,event_type,schema_version,workflow_version,correlation_id,last_sequence,last_event_at,dead_lettered_at,
		 created_at,updated_at)
		VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		w.ExecutionID, w.OperationID, w.WorkflowName, w.IdempotencyKey, w.N8NExecutionID, firstNonEmptyStr(w.Status, "pending"),
		reqJ, respJ, unixOrZero(w.CallbackReceivedAt), w.ErrorDetail, w.AttemptCount,
		w.EventID, w.EventType, w.SchemaVersion, w.WorkflowVersion, w.CorrelationID, w.LastSequence,
		unixOrZero(w.LastEventAt), unixOrZero(w.DeadLetteredAt),
		unixOrZero(w.CreatedAt), unixOrZero(w.UpdatedAt)); err != nil {
		if isSQLiteConstraintError(err) {
			if ex2, e2 := s.GetWorkflowExecutionByIdempotencyKey(w.IdempotencyKey); e2 == nil {
				return ex2, true, nil
			}
			return WorkflowExecutionRecord{}, false, fmt.Errorf("%w: %v", ErrConflict, err)
		}
		return WorkflowExecutionRecord{}, false, err
	}
	return w, false, nil
}

const workflowExecCols = `execution_id,operation_id,workflow_name,idempotency_key,n8n_execution_id,status,
		request_redacted_json,response_redacted_json,callback_received_at,error_detail,attempt_count,
		event_id,event_type,schema_version,workflow_version,correlation_id,last_sequence,last_event_at,dead_lettered_at,
		created_at,updated_at`

func scanWorkflowExecution(scanner interface{ Scan(...any) error }) (WorkflowExecutionRecord, error) {
	var w WorkflowExecutionRecord
	var cbAt, lastEvAt, dlAt, crAt, updAt int64
	if err := scanner.Scan(&w.ExecutionID, &w.OperationID, &w.WorkflowName, &w.IdempotencyKey, &w.N8NExecutionID,
		&w.Status, &w.RequestRedactedJSON, &w.ResponseRedactedJSON, &cbAt, &w.ErrorDetail, &w.AttemptCount,
		&w.EventID, &w.EventType, &w.SchemaVersion, &w.WorkflowVersion, &w.CorrelationID, &w.LastSequence, &lastEvAt, &dlAt,
		&crAt, &updAt); err != nil {
		return WorkflowExecutionRecord{}, err
	}
	w.CallbackReceivedAt = timeFromUnix(cbAt)
	w.LastEventAt = timeFromUnix(lastEvAt)
	w.DeadLetteredAt = timeFromUnix(dlAt)
	w.CreatedAt = timeFromUnix(crAt)
	w.UpdatedAt = timeFromUnix(updAt)
	return w, nil
}

func (s *Store) GetWorkflowExecution(executionID string) (WorkflowExecutionRecord, error) {
	row := s.db.QueryRow(`SELECT `+workflowExecCols+` FROM workflow_executions WHERE execution_id=?`, executionID)
	return scanWorkflowExecution(row)
}

func (s *Store) GetWorkflowExecutionByIdempotencyKey(idempKey string) (WorkflowExecutionRecord, error) {
	row := s.db.QueryRow(`SELECT `+workflowExecCols+` FROM workflow_executions WHERE idempotency_key=?`, idempKey)
	return scanWorkflowExecution(row)
}

func (s *Store) UpdateWorkflowExecution(w WorkflowExecutionRecord) error {
	respJ := strings.TrimSpace(w.ResponseRedactedJSON)
	if respJ == "" {
		respJ = "{}"
	}
	_, err := s.db.Exec(`UPDATE workflow_executions SET
		n8n_execution_id=?, status=?, response_redacted_json=?, callback_received_at=?, error_detail=?, attempt_count=?,
		event_id=COALESCE(NULLIF(?,''),event_id), event_type=COALESCE(NULLIF(?,''),event_type),
		schema_version=COALESCE(NULLIF(?,''),schema_version), workflow_version=COALESCE(NULLIF(?,''),workflow_version),
		correlation_id=COALESCE(NULLIF(?,''),correlation_id), last_sequence=?, last_event_at=?, dead_lettered_at=?, updated_at=?
		WHERE execution_id=?`,
		w.N8NExecutionID, w.Status, respJ, unixOrZero(w.CallbackReceivedAt), w.ErrorDetail, w.AttemptCount,
		w.EventID, w.EventType, w.SchemaVersion, w.WorkflowVersion, w.CorrelationID, w.LastSequence,
		unixOrZero(w.LastEventAt), unixOrZero(w.DeadLetteredAt), unixOrZero(w.UpdatedAt), w.ExecutionID)
	return err
}

func (s *Store) ListWorkflowExecutions(limit int) ([]WorkflowExecutionRecord, error) {
	if limit <= 0 {
		limit = 50
	}
	rows, err := s.db.Query(`SELECT `+workflowExecCols+` FROM workflow_executions ORDER BY created_at DESC, execution_id DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []WorkflowExecutionRecord
	for rows.Next() {
		w, serr := scanWorkflowExecution(rows)
		if serr != nil {
			return nil, serr
		}
		out = append(out, w)
	}
	return out, rows.Err()
}

func (s *Store) EnqueueOutbox(item AutomationOutboxRecord) (bool, error) {
	if strings.TrimSpace(item.OutboxID) == "" || strings.TrimSpace(item.IdempotencyKey) == "" {
		return false, errors.New("outbox_id and idempotency_key are required")
	}
	if item.MaxRetries <= 0 {
		item.MaxRetries = 3
	}
	if item.Priority <= 0 {
		item.Priority = 2
	}
	if item.CoalescedCount <= 0 {
		item.CoalescedCount = 1
	}
	_, err := s.db.Exec(`INSERT INTO automation_outbox
		(outbox_id,operation_id,execution_id,workflow_name,idempotency_key,payload_json,status,
		 retry_count,max_retries,next_attempt_at,last_error,created_at,updated_at,
		 priority,event_id,event_type,coalesce_key,coalesced_count,correlation_id,workflow_version)
		VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		item.OutboxID, item.OperationID, item.ExecutionID, item.WorkflowName, item.IdempotencyKey,
		item.PayloadJSON, firstNonEmptyStr(item.Status, "queued"), item.RetryCount, item.MaxRetries,
		unixOrZero(item.NextAttemptAt), item.LastError, unixOrZero(item.CreatedAt), unixOrZero(item.UpdatedAt),
		item.Priority, item.EventID, item.EventType, item.CoalesceKey, item.CoalescedCount,
		item.CorrelationID, item.WorkflowVersion)
	if err != nil && isSQLiteConstraintError(err) {
		return true, nil
	}
	return false, err
}

const outboxCols = `outbox_id,operation_id,execution_id,workflow_name,idempotency_key,payload_json,
		status,retry_count,max_retries,next_attempt_at,last_error,created_at,updated_at,
		priority,event_id,event_type,coalesce_key,coalesced_count,correlation_id,workflow_version`

func scanOutboxRecord(scan func(...any) error) (AutomationOutboxRecord, error) {
	var r AutomationOutboxRecord
	var nextAt, crAt, updAt int64
	if err := scan(&r.OutboxID, &r.OperationID, &r.ExecutionID, &r.WorkflowName, &r.IdempotencyKey, &r.PayloadJSON,
		&r.Status, &r.RetryCount, &r.MaxRetries, &nextAt, &r.LastError, &crAt, &updAt,
		&r.Priority, &r.EventID, &r.EventType, &r.CoalesceKey, &r.CoalescedCount, &r.CorrelationID, &r.WorkflowVersion); err != nil {
		return AutomationOutboxRecord{}, err
	}
	r.NextAttemptAt = timeFromUnix(nextAt)
	r.CreatedAt = timeFromUnix(crAt)
	r.UpdatedAt = timeFromUnix(updAt)
	return r, nil
}

func (s *Store) ClaimDueOutbox(now time.Time, limit int) ([]AutomationOutboxRecord, error) {
	if limit <= 0 {
		limit = 10
	}
	tx, err := s.db.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()

	rows, err := tx.Query(`SELECT `+outboxCols+`
		FROM automation_outbox WHERE status='queued' AND next_attempt_at<=?
		ORDER BY priority ASC, next_attempt_at ASC, created_at ASC LIMIT ?`,
		unixOrZero(now), limit)
	if err != nil {
		return nil, err
	}
	var out []AutomationOutboxRecord
	for rows.Next() {
		r, serr := scanOutboxRecord(rows.Scan)
		if serr != nil {
			rows.Close()
			return nil, serr
		}
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, err
	}
	rows.Close()

	for i := range out {
		if _, err := tx.Exec(`UPDATE automation_outbox SET status='sending', updated_at=? WHERE outbox_id=? AND status='queued'`,
			unixOrZero(now), out[i].OutboxID); err != nil {
			return nil, err
		}
		out[i].Status = "sending"
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return out, nil
}

func (s *Store) UpdateOutboxStatus(outboxID, status string, retryCount int, nextAttemptAt time.Time, lastError string, now time.Time) error {
	_, err := s.db.Exec(`UPDATE automation_outbox SET status=?, retry_count=?, next_attempt_at=?, last_error=?, updated_at=? WHERE outbox_id=?`,
		status, retryCount, unixOrZero(nextAttemptAt), lastError, unixOrZero(now), outboxID)
	return err
}

// RecoverStuckOutbox returns outbox rows left in 'sending' after a crash back to 'queued' once staleAfter has elapsed.
func (s *Store) RecoverStuckOutbox(now time.Time, staleAfter time.Duration) (int64, error) {
	if staleAfter <= 0 {
		staleAfter = 5 * time.Minute
	}
	cutoff := now.Add(-staleAfter).Unix()
	nowUnix := unixOrZero(now)
	res, err := s.db.Exec(`UPDATE automation_outbox SET status='queued', next_attempt_at=?, updated_at=? WHERE status='sending' AND updated_at<=?`,
		nowUnix, nowUnix, cutoff)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

func (s *Store) ListOutbox(limit int) ([]AutomationOutboxRecord, error) {
	if limit <= 0 {
		limit = 50
	}
	rows, err := s.db.Query(`SELECT `+outboxCols+`
		FROM automation_outbox ORDER BY priority ASC, created_at DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AutomationOutboxRecord
	for rows.Next() {
		r, serr := scanOutboxRecord(rows.Scan)
		if serr != nil {
			return nil, serr
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *Store) RecordOrchestrationNonce(source, nonce string, now, expiresAt time.Time) (bool, error) {
	if strings.TrimSpace(source) == "" || strings.TrimSpace(nonce) == "" {
		return false, errors.New("source and nonce are required")
	}
	tx, err := s.db.Begin()
	if err != nil {
		return false, err
	}
	defer tx.Rollback()

	if _, err := tx.Exec(`DELETE FROM orchestration_seen_nonces WHERE expires_at < ?`, unixOrZero(now)); err != nil {
		return false, err
	}
	var existing int
	err = tx.QueryRow(`SELECT 1 FROM orchestration_seen_nonces WHERE source=? AND nonce=?`, source, nonce).Scan(&existing)
	if err == nil {
		return false, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return false, err
	}
	if _, err := tx.Exec(`INSERT INTO orchestration_seen_nonces (source,nonce,seen_at,expires_at) VALUES (?,?,?,?)`,
		source, nonce, unixOrZero(now), unixOrZero(expiresAt)); err != nil {
		if isSQLiteConstraintError(err) {
			return false, nil
		}
		return false, err
	}
	if err := tx.Commit(); err != nil {
		return false, err
	}
	return true, nil
}

func (s *Store) InsertAutomationAuditEvent(ev AutomationAuditEvent) error {
	if strings.TrimSpace(ev.EventID) == "" {
		return errors.New("event_id is required")
	}
	_, err := s.db.Exec(`INSERT INTO automation_audit_events
		(event_id,incident_id,operation_id,service_id,actor,event_type,summary,detail_redacted,created_at)
		VALUES (?,?,?,?,?,?,?,?,?)`,
		ev.EventID, ev.IncidentID, ev.OperationID, ev.ServiceID, ev.Actor, ev.EventType, ev.Summary, ev.DetailRedacted, unixOrZero(ev.CreatedAt))
	return err
}

func (s *Store) ListAutomationAuditEvents(limit int) ([]AutomationAuditEvent, error) {
	if limit <= 0 {
		limit = 50
	}
	rows, err := s.db.Query(`SELECT event_id,incident_id,operation_id,service_id,actor,event_type,summary,detail_redacted,created_at
		FROM automation_audit_events ORDER BY created_at DESC, event_id DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AutomationAuditEvent
	for rows.Next() {
		var ev AutomationAuditEvent
		var crAt int64
		if err := rows.Scan(&ev.EventID, &ev.IncidentID, &ev.OperationID, &ev.ServiceID, &ev.Actor,
			&ev.EventType, &ev.Summary, &ev.DetailRedacted, &crAt); err != nil {
			return nil, err
		}
		ev.CreatedAt = timeFromUnix(crAt)
		out = append(out, ev)
	}
	return out, rows.Err()
}

func firstNonEmptyStr(a, b string) string {
	if strings.TrimSpace(a) != "" {
		return strings.TrimSpace(a)
	}
	return strings.TrimSpace(b)
}

func isSQLiteConstraintError(err error) bool {
	if err == nil {
		return false
	}
	lo := strings.ToLower(err.Error())
	return strings.Contains(lo, "constraint") || strings.Contains(lo, "unique")
}

// PruneMilestone5 removes expired nonces and terminal Milestone 5 orchestration/incident records
// beyond retentionDays while preserving active/blocking operations, service endpoints, and snapshots
// referenced by uncompleted operations.
func (s *Store) PruneMilestone5(retentionDays int, now time.Time) error {
	if retentionDays <= 0 {
		retentionDays = 30
	}
	cutoff := now.AddDate(0, 0, -retentionDays).Unix()
	nowUnix := unixOrZero(now)

	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()

	if _, err := tx.Exec(`DELETE FROM orchestration_seen_nonces WHERE expires_at < ?`, nowUnix); err != nil {
		return err
	}
	if _, err := tx.Exec(`DELETE FROM automation_outbox WHERE status IN ('sent','dead_letter','canceled') AND updated_at < ?`, cutoff); err != nil {
		return err
	}
	if _, err := tx.Exec(`DELETE FROM workflow_executions WHERE status IN ('succeeded','failed','rejected','timed_out') AND updated_at < ?`, cutoff); err != nil {
		return err
	}
	if _, err := tx.Exec(`DELETE FROM recovery_plans WHERE status IN ('rejected','expired','executed') AND created_at < ?`, cutoff); err != nil {
		return err
	}
	if _, err := tx.Exec(`DELETE FROM service_incidents WHERE status IN ('resolved','suppressed') AND last_observed_at < ?`, cutoff); err != nil {
		return err
	}
	if _, err := tx.Exec(`DELETE FROM automation_audit_events WHERE created_at < ?`, cutoff); err != nil {
		return err
	}
	return tx.Commit()
}
