package storage

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

// CoreInventoryRecord persists a discovered read-only local core, panel, or
// client version inventory record.
type CoreInventoryRecord struct {
	InventoryID        string    `json:"inventory_id"`
	ComponentKind      string    `json:"component_kind"`
	CoreFamily         string    `json:"core_family"`
	ComponentName      string    `json:"component_name"`
	Version            string    `json:"version"`
	BinaryPath         string    `json:"binary_path,omitempty"`
	BinarySHA256       string    `json:"binary_sha256,omitempty"`
	DigestVerified     bool      `json:"digest_verified"`
	PanelVersion       string    `json:"panel_version,omitempty"`
	ClientVersion      string    `json:"client_version,omitempty"`
	ExposedProtocols   []string  `json:"exposed_protocols,omitempty"`
	ExposedTransports  []string  `json:"exposed_transports,omitempty"`
	ExposedMCPTools    []string  `json:"exposed_mcp_tools,omitempty"`
	EvidenceSource     string    `json:"evidence_source"`
	VerificationMethod string    `json:"verification_method"`
	Confidence         string    `json:"confidence"`
	Available          bool      `json:"available"`
	UnavailableReason  string    `json:"unavailable_reason,omitempty"`
	DiscoveredAt       time.Time `json:"discovered_at"`
	ExpiresAt          time.Time `json:"expires_at"`
}

// CapabilityDefinitionRecord persists one versioned protocol capability definition.
type CapabilityDefinitionRecord struct {
	CapabilityID       string    `json:"capability_id"`
	SchemaVersion      string    `json:"schema_version"`
	CoreFamily         string    `json:"core_family"`
	MinCoreVersion     string    `json:"min_core_version,omitempty"`
	MaxCoreVersion     string    `json:"max_core_version,omitempty"`
	Protocol           string    `json:"protocol"`
	Transport          string    `json:"transport"`
	SpecState          string    `json:"spec_state"`
	DeprecatedSince    string    `json:"deprecated_since,omitempty"`
	DeprecationNote    string    `json:"deprecation_note,omitempty"`
	ClientMinVersion   string    `json:"client_min_version,omitempty"`
	PayloadJSON        string    `json:"payload_json"`
	EvidenceSource     string    `json:"evidence_source"`
	VerificationMethod string    `json:"verification_method"`
	Confidence         string    `json:"confidence"`
	DiscoveredAt       time.Time `json:"discovered_at"`
	ExpiresAt          time.Time `json:"expires_at"`
	DigestSHA256       string    `json:"digest_sha256"`
}

// CapabilityObservationRecord persists one binary/panel/lab capability observation.
type CapabilityObservationRecord struct {
	ObservationID      string    `json:"observation_id"`
	CapabilityID       string    `json:"capability_id"`
	CoreFamily         string    `json:"core_family"`
	CoreVersion        string    `json:"core_version,omitempty"`
	BinarySHA256       string    `json:"binary_sha256,omitempty"`
	PanelVersion       string    `json:"panel_version,omitempty"`
	ClientVersion      string    `json:"client_version,omitempty"`
	ObservedState      string    `json:"observed_state"`
	EvidenceSource     string    `json:"evidence_source"`
	VerificationMethod string    `json:"verification_method"`
	Confidence         string    `json:"confidence"`
	Detail             string    `json:"detail,omitempty"`
	ObservedAt         time.Time `json:"observed_at"`
	ExpiresAt          time.Time `json:"expires_at"`
}

// CapabilityRegistryRevisionRecord captures an immutable capability snapshot.
type CapabilityRegistryRevisionRecord struct {
	RevisionID       string    `json:"revision_id"`
	SchemaVersion    string    `json:"schema_version"`
	DefinitionCount  int       `json:"definition_count"`
	InventoryCount   int       `json:"inventory_count"`
	ObservationCount int       `json:"observation_count"`
	DigestSHA256     string    `json:"digest_sha256"`
	GeneratedAt      time.Time `json:"generated_at"`
}

// LabProfileRecord persists stable identity and lifecycle status for one lab profile.
type LabProfileRecord struct {
	ProfileID       string    `json:"profile_id"`
	Label           string    `json:"label"`
	CoreFamily      string    `json:"core_family"`
	Protocol        string    `json:"protocol"`
	Transport       string    `json:"transport"`
	CurrentRevision int       `json:"current_revision"`
	Status          string    `json:"status"`
	CreatedBy       string    `json:"created_by,omitempty"`
	CreatedAt       time.Time `json:"created_at"`
	UpdatedAt       time.Time `json:"updated_at"`
	RevokedAt       time.Time `json:"revoked_at,omitempty"`
	RevokedReason   string    `json:"revoked_reason,omitempty"`
}

// LabProfileRevisionRecord persists an immutable, digest-addressed lab revision.
type LabProfileRevisionRecord struct {
	ProfileID      string    `json:"profile_id"`
	Revision       int       `json:"revision"`
	ParentRevision int       `json:"parent_revision,omitempty"`
	Label          string    `json:"label,omitempty"`
	CoreFamily     string    `json:"core_family"`
	CoreVersion    string    `json:"core_version"`
	ClientVersion  string    `json:"client_version,omitempty"`
	Protocol       string    `json:"protocol"`
	Transport      string    `json:"transport"`
	SchemaVersion  string    `json:"schema_version"`
	ConfigDigest   string    `json:"config_digest"`
	LabEnvironment string    `json:"lab_environment"`
	CreatedAt      time.Time `json:"created_at"`
	CreatedSource  string    `json:"created_source"`
	Status         string    `json:"status"`
	PayloadJSON    string    `json:"payload_json"`
	Revoked        bool      `json:"revoked,omitempty"`
	RevokedReason  string    `json:"revoked_reason,omitempty"`
}

// LabRunRecord persists one isolated laboratory run. OperationalEligible and
// DeploymentApproved are always stored as false (0).
type LabRunRecord struct {
	LabRunID               string                     `json:"lab_run_id"`
	ProfileID              string                     `json:"profile_id"`
	ProfileRevision        int                        `json:"profile_revision"`
	ConfigDigest           string                     `json:"config_digest"`
	Status                 string                     `json:"status"`
	ExecutionKind          string                     `json:"execution_kind"`
	IsolationBackend       string                     `json:"isolation_backend,omitempty"`
	RendererVersion        string                     `json:"renderer_version,omitempty"`
	ServerConfigSHA256     string                     `json:"server_config_sha256,omitempty"`
	ClientConfigSHA256     string                     `json:"client_config_sha256,omitempty"`
	CoreFamily             string                     `json:"core_family"`
	CoreVersion            string                     `json:"core_version,omitempty"`
	CoreBinarySHA256       string                     `json:"core_binary_sha256,omitempty"`
	RegistryRevision       string                     `json:"registry_revision,omitempty"`
	RealRuntimeValidated   bool                       `json:"real_runtime_validated"`
	SyntheticFixturePassed bool                       `json:"synthetic_fixture_passed"`
	OperationalEligible    bool                       `json:"operational_eligible"`
	DeploymentApproved     bool                       `json:"deployment_approved"`
	CleanupVerified        bool                       `json:"cleanup_verified"`
	FailureCategory        string                     `json:"failure_category,omitempty"`
	FailureReason          string                     `json:"failure_reason,omitempty"`
	Details                string                     `json:"details,omitempty"`
	StartedAt              time.Time                  `json:"started_at"`
	CompletedAt            time.Time                  `json:"completed_at"`
	PayloadJSON            string                     `json:"payload_json"`
	ProbeJSON              string                     `json:"probe_json,omitempty"`
	Stages                 []LabValidationStageRecord `json:"stages,omitempty"`
}

// LabValidationStageRecord persists one ordered validation stage result inside a lab run.
type LabValidationStageRecord struct {
	ID            int64     `json:"id,omitempty"`
	LabRunID      string    `json:"lab_run_id"`
	Stage         string    `json:"stage"`
	Outcome       string    `json:"outcome"`
	ExecutionKind string    `json:"execution_kind"`
	Details       string    `json:"details,omitempty"`
	Error         string    `json:"error,omitempty"`
	DurationMs    int64     `json:"duration_ms"`
	StartedAt     time.Time `json:"started_at"`
	CompletedAt   time.Time `json:"completed_at"`
}

func migrateMilestone3(db *sql.DB) error {
	if err := ensureColumns(db, "experiment_definitions", []colDef{
		{name: "allow_lab_evidence", ddl: "INTEGER NOT NULL DEFAULT 0"},
	}); err != nil {
		return err
	}

	stmts := []string{
		`CREATE TABLE IF NOT EXISTS core_inventory (
			inventory_id TEXT PRIMARY KEY,
			component_kind TEXT NOT NULL,
			core_family TEXT NOT NULL,
			component_name TEXT NOT NULL,
			version TEXT NOT NULL DEFAULT '',
			binary_path TEXT NOT NULL DEFAULT '',
			binary_sha256 TEXT NOT NULL DEFAULT '',
			digest_verified INTEGER NOT NULL DEFAULT 0,
			panel_version TEXT NOT NULL DEFAULT '',
			client_version TEXT NOT NULL DEFAULT '',
			exposed_protocols_json TEXT NOT NULL DEFAULT '[]',
			exposed_transports_json TEXT NOT NULL DEFAULT '[]',
			exposed_mcp_tools_json TEXT NOT NULL DEFAULT '[]',
			evidence_source TEXT NOT NULL,
			verification_method TEXT NOT NULL DEFAULT '',
			confidence TEXT NOT NULL DEFAULT '',
			available INTEGER NOT NULL DEFAULT 0,
			unavailable_reason TEXT NOT NULL DEFAULT '',
			discovered_at INTEGER NOT NULL,
			expires_at INTEGER NOT NULL
		)`,
		`CREATE INDEX IF NOT EXISTS idx_core_inv_kind_family ON core_inventory (component_kind, core_family)`,

		`CREATE TABLE IF NOT EXISTS capability_definitions (
			capability_id TEXT PRIMARY KEY,
			schema_version TEXT NOT NULL,
			core_family TEXT NOT NULL,
			min_core_version TEXT NOT NULL DEFAULT '',
			max_core_version TEXT NOT NULL DEFAULT '',
			protocol TEXT NOT NULL,
			transport TEXT NOT NULL,
			spec_state TEXT NOT NULL,
			deprecated_since TEXT NOT NULL DEFAULT '',
			deprecation_note TEXT NOT NULL DEFAULT '',
			client_min_version TEXT NOT NULL DEFAULT '',
			payload_json TEXT NOT NULL,
			evidence_source TEXT NOT NULL,
			verification_method TEXT NOT NULL DEFAULT '',
			confidence TEXT NOT NULL DEFAULT '',
			discovered_at INTEGER NOT NULL,
			expires_at INTEGER NOT NULL,
			digest_sha256 TEXT NOT NULL
		)`,
		`CREATE INDEX IF NOT EXISTS idx_cap_def_core_proto ON capability_definitions (core_family, protocol, transport)`,

		`CREATE TABLE IF NOT EXISTS capability_observations (
			observation_id TEXT PRIMARY KEY,
			capability_id TEXT NOT NULL,
			core_family TEXT NOT NULL,
			core_version TEXT NOT NULL DEFAULT '',
			binary_sha256 TEXT NOT NULL DEFAULT '',
			panel_version TEXT NOT NULL DEFAULT '',
			client_version TEXT NOT NULL DEFAULT '',
			observed_state TEXT NOT NULL,
			evidence_source TEXT NOT NULL,
			verification_method TEXT NOT NULL DEFAULT '',
			confidence TEXT NOT NULL DEFAULT '',
			detail TEXT NOT NULL DEFAULT '',
			observed_at INTEGER NOT NULL,
			expires_at INTEGER NOT NULL
		)`,
		`CREATE INDEX IF NOT EXISTS idx_cap_obs_cap_time ON capability_observations (capability_id, observed_at)`,

		`CREATE TABLE IF NOT EXISTS capability_registry_revisions (
			revision_id TEXT PRIMARY KEY,
			schema_version TEXT NOT NULL,
			definition_count INTEGER NOT NULL DEFAULT 0,
			inventory_count INTEGER NOT NULL DEFAULT 0,
			observation_count INTEGER NOT NULL DEFAULT 0,
			digest_sha256 TEXT NOT NULL,
			generated_at INTEGER NOT NULL
		)`,
		`CREATE INDEX IF NOT EXISTS idx_cap_reg_rev_time ON capability_registry_revisions (generated_at)`,

		`CREATE TABLE IF NOT EXISTS laboratory_profiles (
			profile_id TEXT PRIMARY KEY,
			label TEXT NOT NULL DEFAULT '',
			core_family TEXT NOT NULL,
			protocol TEXT NOT NULL,
			transport TEXT NOT NULL,
			current_revision INTEGER NOT NULL DEFAULT 0,
			status TEXT NOT NULL,
			created_by TEXT NOT NULL DEFAULT '',
			created_at INTEGER NOT NULL,
			updated_at INTEGER NOT NULL,
			revoked_at INTEGER NOT NULL DEFAULT 0,
			revoked_reason TEXT NOT NULL DEFAULT ''
		)`,
		`CREATE INDEX IF NOT EXISTS idx_lab_profiles_status ON laboratory_profiles (status, core_family)`,

		`CREATE TABLE IF NOT EXISTS laboratory_profile_revisions (
			profile_id TEXT NOT NULL,
			revision INTEGER NOT NULL,
			parent_revision INTEGER NOT NULL DEFAULT 0,
			label TEXT NOT NULL DEFAULT '',
			core_family TEXT NOT NULL,
			core_version TEXT NOT NULL DEFAULT '',
			client_version TEXT NOT NULL DEFAULT '',
			protocol TEXT NOT NULL,
			transport TEXT NOT NULL,
			schema_version TEXT NOT NULL,
			config_digest TEXT NOT NULL,
			lab_environment TEXT NOT NULL DEFAULT '',
			created_at INTEGER NOT NULL,
			created_source TEXT NOT NULL DEFAULT '',
			status TEXT NOT NULL,
			payload_json TEXT NOT NULL,
			revoked INTEGER NOT NULL DEFAULT 0,
			revoked_reason TEXT NOT NULL DEFAULT '',
			PRIMARY KEY (profile_id, revision)
		)`,
		`CREATE INDEX IF NOT EXISTS idx_lab_rev_status ON laboratory_profile_revisions (profile_id, status)`,

		`CREATE TABLE IF NOT EXISTS laboratory_runs (
			lab_run_id TEXT PRIMARY KEY,
			profile_id TEXT NOT NULL,
			profile_revision INTEGER NOT NULL,
			config_digest TEXT NOT NULL,
			status TEXT NOT NULL,
			execution_kind TEXT NOT NULL,
			core_family TEXT NOT NULL,
			core_version TEXT NOT NULL DEFAULT '',
			core_binary_sha256 TEXT NOT NULL DEFAULT '',
			registry_revision TEXT NOT NULL DEFAULT '',
			real_runtime_validated INTEGER NOT NULL DEFAULT 0,
			synthetic_fixture_passed INTEGER NOT NULL DEFAULT 0,
			operational_eligible INTEGER NOT NULL DEFAULT 0,
			deployment_approved INTEGER NOT NULL DEFAULT 0,
			cleanup_verified INTEGER NOT NULL DEFAULT 0,
			failure_reason TEXT NOT NULL DEFAULT '',
			details TEXT NOT NULL DEFAULT '',
			started_at INTEGER NOT NULL,
			completed_at INTEGER NOT NULL,
			payload_json TEXT NOT NULL DEFAULT '{}'
		)`,
		`CREATE INDEX IF NOT EXISTS idx_lab_runs_prof_time ON laboratory_runs (profile_id, profile_revision, started_at)`,

		`CREATE TABLE IF NOT EXISTS laboratory_validation_results (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			lab_run_id TEXT NOT NULL,
			stage TEXT NOT NULL,
			outcome TEXT NOT NULL,
			execution_kind TEXT NOT NULL,
			details TEXT NOT NULL DEFAULT '',
			error TEXT NOT NULL DEFAULT '',
			duration_ms INTEGER NOT NULL DEFAULT 0,
			started_at INTEGER NOT NULL,
			completed_at INTEGER NOT NULL
		)`,
		`CREATE INDEX IF NOT EXISTS idx_lab_val_run ON laboratory_validation_results (lab_run_id, id)`,
	}

	for _, stmt := range stmts {
		if _, err := db.Exec(stmt); err != nil {
			return fmt.Errorf("milestone3 schema: %w", err)
		}
	}
	return nil
}

// --- Core Inventory & Capabilities ---

func (s *Store) UpsertCoreInventory(rec CoreInventoryRecord) error {
	epJSON, _ := json.Marshal(rec.ExposedProtocols)
	etJSON, _ := json.Marshal(rec.ExposedTransports)
	emJSON, _ := json.Marshal(rec.ExposedMCPTools)
	_, err := s.db.Exec(`INSERT INTO core_inventory
		(inventory_id,component_kind,core_family,component_name,version,binary_path,binary_sha256,
		 digest_verified,panel_version,client_version,exposed_protocols_json,exposed_transports_json,
		 exposed_mcp_tools_json,evidence_source,verification_method,confidence,available,unavailable_reason,
		 discovered_at,expires_at)
		VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(inventory_id) DO UPDATE SET
			component_kind=excluded.component_kind,core_family=excluded.core_family,
			component_name=excluded.component_name,version=excluded.version,binary_path=excluded.binary_path,
			binary_sha256=excluded.binary_sha256,digest_verified=excluded.digest_verified,
			panel_version=excluded.panel_version,client_version=excluded.client_version,
			exposed_protocols_json=excluded.exposed_protocols_json,exposed_transports_json=excluded.exposed_transports_json,
			exposed_mcp_tools_json=excluded.exposed_mcp_tools_json,evidence_source=excluded.evidence_source,
			verification_method=excluded.verification_method,confidence=excluded.confidence,
			available=excluded.available,unavailable_reason=excluded.unavailable_reason,
			discovered_at=excluded.discovered_at,expires_at=excluded.expires_at`,
		rec.InventoryID, rec.ComponentKind, rec.CoreFamily, rec.ComponentName, rec.Version, rec.BinaryPath,
		rec.BinarySHA256, boolInt(rec.DigestVerified), rec.PanelVersion, rec.ClientVersion,
		string(epJSON), string(etJSON), string(emJSON), rec.EvidenceSource, rec.VerificationMethod,
		rec.Confidence, boolInt(rec.Available), rec.UnavailableReason,
		unixOrZero(rec.DiscoveredAt), unixOrZero(rec.ExpiresAt))
	return err
}

func (s *Store) ListCoreInventory() ([]CoreInventoryRecord, error) {
	rows, err := s.db.Query(`SELECT inventory_id,component_kind,core_family,component_name,version,binary_path,
		binary_sha256,digest_verified,panel_version,client_version,exposed_protocols_json,exposed_transports_json,
		exposed_mcp_tools_json,evidence_source,verification_method,confidence,available,unavailable_reason,
		discovered_at,expires_at FROM core_inventory ORDER BY component_kind, core_family, inventory_id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []CoreInventoryRecord
	for rows.Next() {
		var r CoreInventoryRecord
		var dv, av int
		var ep, et, em string
		var disc, exp int64
		if err := rows.Scan(&r.InventoryID, &r.ComponentKind, &r.CoreFamily, &r.ComponentName, &r.Version,
			&r.BinaryPath, &r.BinarySHA256, &dv, &r.PanelVersion, &r.ClientVersion, &ep, &et, &em,
			&r.EvidenceSource, &r.VerificationMethod, &r.Confidence, &av, &r.UnavailableReason,
			&disc, &exp); err != nil {
			return nil, err
		}
		r.DigestVerified = dv == 1
		r.Available = av == 1
		_ = json.Unmarshal([]byte(ep), &r.ExposedProtocols)
		_ = json.Unmarshal([]byte(et), &r.ExposedTransports)
		_ = json.Unmarshal([]byte(em), &r.ExposedMCPTools)
		r.DiscoveredAt = timeFromUnix(disc)
		r.ExpiresAt = timeFromUnix(exp)
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *Store) UpsertCapabilityDefinition(d CapabilityDefinitionRecord) error {
	_, err := s.db.Exec(`INSERT INTO capability_definitions
		(capability_id,schema_version,core_family,min_core_version,max_core_version,protocol,transport,
		 spec_state,deprecated_since,deprecation_note,client_min_version,payload_json,evidence_source,
		 verification_method,confidence,discovered_at,expires_at,digest_sha256)
		VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(capability_id) DO UPDATE SET
			schema_version=excluded.schema_version,core_family=excluded.core_family,
			min_core_version=excluded.min_core_version,max_core_version=excluded.max_core_version,
			protocol=excluded.protocol,transport=excluded.transport,spec_state=excluded.spec_state,
			deprecated_since=excluded.deprecated_since,deprecation_note=excluded.deprecation_note,
			client_min_version=excluded.client_min_version,payload_json=excluded.payload_json,
			evidence_source=excluded.evidence_source,verification_method=excluded.verification_method,
			confidence=excluded.confidence,discovered_at=excluded.discovered_at,
			expires_at=excluded.expires_at,digest_sha256=excluded.digest_sha256`,
		d.CapabilityID, d.SchemaVersion, d.CoreFamily, d.MinCoreVersion, d.MaxCoreVersion, d.Protocol, d.Transport,
		d.SpecState, d.DeprecatedSince, d.DeprecationNote, d.ClientMinVersion, d.PayloadJSON,
		d.EvidenceSource, d.VerificationMethod, d.Confidence, unixOrZero(d.DiscoveredAt), unixOrZero(d.ExpiresAt), d.DigestSHA256)
	return err
}

func (s *Store) ListCapabilityDefinitions() ([]CapabilityDefinitionRecord, error) {
	rows, err := s.db.Query(`SELECT capability_id,schema_version,core_family,min_core_version,max_core_version,
		protocol,transport,spec_state,deprecated_since,deprecation_note,client_min_version,payload_json,
		evidence_source,verification_method,confidence,discovered_at,expires_at,digest_sha256
		FROM capability_definitions ORDER BY core_family, protocol, transport, capability_id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []CapabilityDefinitionRecord
	for rows.Next() {
		var d CapabilityDefinitionRecord
		var disc, exp int64
		if err := rows.Scan(&d.CapabilityID, &d.SchemaVersion, &d.CoreFamily, &d.MinCoreVersion, &d.MaxCoreVersion,
			&d.Protocol, &d.Transport, &d.SpecState, &d.DeprecatedSince, &d.DeprecationNote, &d.ClientMinVersion,
			&d.PayloadJSON, &d.EvidenceSource, &d.VerificationMethod, &d.Confidence, &disc, &exp, &d.DigestSHA256); err != nil {
			return nil, err
		}
		d.DiscoveredAt = timeFromUnix(disc)
		d.ExpiresAt = timeFromUnix(exp)
		out = append(out, d)
	}
	return out, rows.Err()
}

func (s *Store) InsertCapabilityObservation(o CapabilityObservationRecord) error {
	_, err := s.db.Exec(`INSERT INTO capability_observations
		(observation_id,capability_id,core_family,core_version,binary_sha256,panel_version,client_version,
		 observed_state,evidence_source,verification_method,confidence,detail,observed_at,expires_at)
		VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(observation_id) DO NOTHING`,
		o.ObservationID, o.CapabilityID, o.CoreFamily, o.CoreVersion, o.BinarySHA256, o.PanelVersion,
		o.ClientVersion, o.ObservedState, o.EvidenceSource, o.VerificationMethod, o.Confidence, o.Detail,
		unixOrZero(o.ObservedAt), unixOrZero(o.ExpiresAt))
	return err
}

func (s *Store) ListCapabilityObservations(capabilityID string, limit int) ([]CapabilityObservationRecord, error) {
	if limit <= 0 {
		limit = 50
	}
	q := `SELECT observation_id,capability_id,core_family,core_version,binary_sha256,panel_version,client_version,
		observed_state,evidence_source,verification_method,confidence,detail,observed_at,expires_at
		FROM capability_observations`
	var args []any
	if capabilityID != "" {
		q += ` WHERE capability_id=?`
		args = append(args, capabilityID)
	}
	q += ` ORDER BY observed_at DESC, observation_id DESC LIMIT ?`
	args = append(args, limit)
	rows, err := s.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []CapabilityObservationRecord
	for rows.Next() {
		var o CapabilityObservationRecord
		var obsAt, exp int64
		if err := rows.Scan(&o.ObservationID, &o.CapabilityID, &o.CoreFamily, &o.CoreVersion, &o.BinarySHA256,
			&o.PanelVersion, &o.ClientVersion, &o.ObservedState, &o.EvidenceSource, &o.VerificationMethod,
			&o.Confidence, &o.Detail, &obsAt, &exp); err != nil {
			return nil, err
		}
		o.ObservedAt = timeFromUnix(obsAt)
		o.ExpiresAt = timeFromUnix(exp)
		out = append(out, o)
	}
	return out, rows.Err()
}

func (s *Store) SaveCapabilityRegistryRevision(r CapabilityRegistryRevisionRecord) error {
	_, err := s.db.Exec(`INSERT INTO capability_registry_revisions
		(revision_id,schema_version,definition_count,inventory_count,observation_count,digest_sha256,generated_at)
		VALUES (?,?,?,?,?,?,?)
		ON CONFLICT(revision_id) DO NOTHING`,
		r.RevisionID, r.SchemaVersion, r.DefinitionCount, r.InventoryCount, r.ObservationCount, r.DigestSHA256,
		unixOrZero(r.GeneratedAt))
	return err
}

func (s *Store) ListCapabilityRegistryRevisions(limit int) ([]CapabilityRegistryRevisionRecord, error) {
	if limit <= 0 {
		limit = 20
	}
	rows, err := s.db.Query(`SELECT revision_id,schema_version,definition_count,inventory_count,observation_count,
		digest_sha256,generated_at FROM capability_registry_revisions ORDER BY generated_at DESC, revision_id DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []CapabilityRegistryRevisionRecord
	for rows.Next() {
		var r CapabilityRegistryRevisionRecord
		var gen int64
		if err := rows.Scan(&r.RevisionID, &r.SchemaVersion, &r.DefinitionCount, &r.InventoryCount,
			&r.ObservationCount, &r.DigestSHA256, &gen); err != nil {
			return nil, err
		}
		r.GeneratedAt = timeFromUnix(gen)
		out = append(out, r)
	}
	return out, rows.Err()
}

// --- Laboratory Profiles & Immutable Revisions ---

func (s *Store) UpsertLabProfile(p LabProfileRecord) error {
	_, err := s.db.Exec(`INSERT INTO laboratory_profiles
		(profile_id,label,core_family,protocol,transport,current_revision,status,created_by,created_at,updated_at,revoked_at,revoked_reason)
		VALUES (?,?,?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(profile_id) DO UPDATE SET
			label=excluded.label,status=excluded.status,current_revision=MAX(laboratory_profiles.current_revision, excluded.current_revision),
			updated_at=excluded.updated_at,revoked_at=excluded.revoked_at,revoked_reason=excluded.revoked_reason`,
		p.ProfileID, p.Label, p.CoreFamily, p.Protocol, p.Transport, p.CurrentRevision, p.Status, p.CreatedBy,
		unixOrZero(p.CreatedAt), unixOrZero(p.UpdatedAt), unixOrZero(p.RevokedAt), p.RevokedReason)
	return err
}

func (s *Store) GetLabProfile(profileID string) (LabProfileRecord, error) {
	var p LabProfileRecord
	var cAt, uAt, rAt int64
	err := s.db.QueryRow(`SELECT profile_id,label,core_family,protocol,transport,current_revision,status,
		created_by,created_at,updated_at,revoked_at,revoked_reason FROM laboratory_profiles WHERE profile_id=?`, profileID).
		Scan(&p.ProfileID, &p.Label, &p.CoreFamily, &p.Protocol, &p.Transport, &p.CurrentRevision,
			&p.Status, &p.CreatedBy, &cAt, &uAt, &rAt, &p.RevokedReason)
	if err != nil {
		return LabProfileRecord{}, err
	}
	p.CreatedAt = timeFromUnix(cAt)
	p.UpdatedAt = timeFromUnix(uAt)
	p.RevokedAt = timeFromUnix(rAt)
	return p, nil
}

func (s *Store) ListLabProfiles() ([]LabProfileRecord, error) {
	rows, err := s.db.Query(`SELECT profile_id,label,core_family,protocol,transport,current_revision,status,
		created_by,created_at,updated_at,revoked_at,revoked_reason FROM laboratory_profiles ORDER BY updated_at DESC, profile_id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []LabProfileRecord{}
	for rows.Next() {
		var p LabProfileRecord
		var cAt, uAt, rAt int64
		if err := rows.Scan(&p.ProfileID, &p.Label, &p.CoreFamily, &p.Protocol, &p.Transport, &p.CurrentRevision,
			&p.Status, &p.CreatedBy, &cAt, &uAt, &rAt, &p.RevokedReason); err != nil {
			return nil, err
		}
		p.CreatedAt = timeFromUnix(cAt)
		p.UpdatedAt = timeFromUnix(uAt)
		p.RevokedAt = timeFromUnix(rAt)
		out = append(out, p)
	}
	return out, rows.Err()
}

func (s *Store) RevokeLabProfile(profileID, reason string, at time.Time) error {
	if at.IsZero() {
		at = time.Now().UTC()
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	res, err := tx.Exec(`UPDATE laboratory_profiles SET status='REVOKED', revoked_at=?, revoked_reason=?, updated_at=? WHERE profile_id=?`,
		unixOrZero(at), strings.TrimSpace(reason), unixOrZero(at), profileID)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err == nil && n == 0 {
		return sql.ErrNoRows
	}
	if _, err := tx.Exec(`UPDATE laboratory_profile_revisions SET status='REVOKED', revoked=1, revoked_reason=? WHERE profile_id=?`,
		strings.TrimSpace(reason), profileID); err != nil {
		return err
	}
	return tx.Commit()
}

// CreateLabProfileRevision inserts one strictly immutable revision. Re-inserting
// an existing (profile_id, revision) returns ErrConflict and never mutates the
// prior revision's digest or specification payload.
func (s *Store) CreateLabProfileRevision(r LabProfileRevisionRecord) error {
	if strings.TrimSpace(r.ProfileID) == "" || r.Revision <= 0 {
		return fmt.Errorf("%w: invalid profile_id or revision", ErrConflict)
	}
	if r.ParentRevision < 0 || r.ParentRevision >= r.Revision {
		return fmt.Errorf("%w: invalid parent_revision %d for revision %d", ErrConflict, r.ParentRevision, r.Revision)
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()

	var exists int
	if err := tx.QueryRow(`SELECT COUNT(*) FROM laboratory_profile_revisions WHERE profile_id=? AND revision=?`, r.ProfileID, r.Revision).Scan(&exists); err != nil {
		return err
	}
	if exists > 0 {
		return fmt.Errorf("%w: laboratory profile %s revision %d already exists and is immutable", ErrConflict, r.ProfileID, r.Revision)
	}
	if _, err := tx.Exec(`INSERT INTO laboratory_profile_revisions
		(profile_id,revision,parent_revision,label,core_family,core_version,client_version,protocol,transport,
		 schema_version,config_digest,lab_environment,created_at,created_source,status,payload_json,revoked,revoked_reason)
		VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		r.ProfileID, r.Revision, r.ParentRevision, r.Label, r.CoreFamily, r.CoreVersion, r.ClientVersion,
		r.Protocol, r.Transport, r.SchemaVersion, r.ConfigDigest, r.LabEnvironment,
		unixOrZero(r.CreatedAt), r.CreatedSource, r.Status, r.PayloadJSON, boolInt(r.Revoked), r.RevokedReason); err != nil {
		return err
	}
	if _, err := tx.Exec(`INSERT INTO laboratory_profiles
		(profile_id,label,core_family,protocol,transport,current_revision,status,created_by,created_at,updated_at)
		VALUES (?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(profile_id) DO UPDATE SET
			current_revision=MAX(laboratory_profiles.current_revision, excluded.current_revision),
			status=CASE WHEN laboratory_profiles.status='REVOKED' THEN 'REVOKED' ELSE excluded.status END,
			updated_at=excluded.updated_at`,
		r.ProfileID, r.Label, r.CoreFamily, r.Protocol, r.Transport, r.Revision, r.Status,
		r.CreatedSource, unixOrZero(r.CreatedAt), unixOrZero(r.CreatedAt)); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) GetLabProfileRevision(profileID string, revision int) (LabProfileRevisionRecord, error) {
	var r LabProfileRevisionRecord
	var cAt int64
	var rev int
	err := s.db.QueryRow(`SELECT profile_id,revision,parent_revision,label,core_family,core_version,client_version,
		protocol,transport,schema_version,config_digest,lab_environment,created_at,created_source,status,
		payload_json,revoked,revoked_reason
		FROM laboratory_profile_revisions WHERE profile_id=? AND revision=?`, profileID, revision).
		Scan(&r.ProfileID, &r.Revision, &r.ParentRevision, &r.Label, &r.CoreFamily, &r.CoreVersion, &r.ClientVersion,
			&r.Protocol, &r.Transport, &r.SchemaVersion, &r.ConfigDigest, &r.LabEnvironment, &cAt, &r.CreatedSource,
			&r.Status, &r.PayloadJSON, &rev, &r.RevokedReason)
	if err != nil {
		return LabProfileRevisionRecord{}, err
	}
	r.CreatedAt = timeFromUnix(cAt)
	r.Revoked = rev == 1
	return r, nil
}

func (s *Store) ListLabProfileRevisions(profileID string) ([]LabProfileRevisionRecord, error) {
	q := `SELECT profile_id,revision,parent_revision,label,core_family,core_version,client_version,
		protocol,transport,schema_version,config_digest,lab_environment,created_at,created_source,status,
		payload_json,revoked,revoked_reason FROM laboratory_profile_revisions`
	var args []any
	if profileID != "" {
		q += ` WHERE profile_id=?`
		args = append(args, profileID)
	}
	q += ` ORDER BY profile_id, revision DESC`
	rows, err := s.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []LabProfileRevisionRecord
	for rows.Next() {
		var r LabProfileRevisionRecord
		var cAt int64
		var rev int
		if err := rows.Scan(&r.ProfileID, &r.Revision, &r.ParentRevision, &r.Label, &r.CoreFamily, &r.CoreVersion,
			&r.ClientVersion, &r.Protocol, &r.Transport, &r.SchemaVersion, &r.ConfigDigest, &r.LabEnvironment,
			&cAt, &r.CreatedSource, &r.Status, &r.PayloadJSON, &rev, &r.RevokedReason); err != nil {
			return nil, err
		}
		r.CreatedAt = timeFromUnix(cAt)
		r.Revoked = rev == 1
		out = append(out, r)
	}
	return out, rows.Err()
}

// UpdateLabProfileRevisionStatus updates only validation lifecycle state
// (e.g. SCHEMA_VALIDATED or LAB_VALIDATED), keeping config_digest and spec immutable.
func (s *Store) UpdateLabProfileRevisionStatus(profileID string, revision int, status string, at time.Time) error {
	if at.IsZero() {
		at = time.Now().UTC()
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	res, err := tx.Exec(`UPDATE laboratory_profile_revisions SET status=? WHERE profile_id=? AND revision=? AND revoked=0`,
		status, profileID, revision)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err == nil && n == 0 {
		return sql.ErrNoRows
	}
	if _, err := tx.Exec(`UPDATE laboratory_profiles SET status=?, updated_at=? WHERE profile_id=? AND current_revision=? AND status!='REVOKED'`,
		status, unixOrZero(at), profileID, revision); err != nil {
		return err
	}
	return tx.Commit()
}

// --- Laboratory Runs & Stages ---

// SaveLabRun atomically persists a laboratory run and all stage rows while
// forcibly pinning operational_eligible=0 and deployment_approved=0 at storage boundary.
func (s *Store) SaveLabRun(r LabRunRecord) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()

	payload := strings.TrimSpace(r.PayloadJSON)
	if payload == "" {
		payload = "{}"
	}
	probeJSON := strings.TrimSpace(r.ProbeJSON)
	if probeJSON == "" {
		probeJSON = "{}"
	}
	if _, err := tx.Exec(`INSERT INTO laboratory_runs
		(lab_run_id,profile_id,profile_revision,config_digest,status,execution_kind,core_family,core_version,
		 core_binary_sha256,registry_revision,real_runtime_validated,synthetic_fixture_passed,
		 operational_eligible,deployment_approved,cleanup_verified,failure_reason,details,started_at,completed_at,payload_json,
		 isolation_backend,renderer_version,server_config_sha256,client_config_sha256,failure_category,probe_json)
		VALUES (?,?,?,?,?,?,?,?,?,?,?,?,0,0,?,?,?,?,?,?,?,?,?,?,?,?)`,
		r.LabRunID, r.ProfileID, r.ProfileRevision, r.ConfigDigest, r.Status, r.ExecutionKind, r.CoreFamily,
		r.CoreVersion, r.CoreBinarySHA256, r.RegistryRevision, boolInt(r.RealRuntimeValidated),
		boolInt(r.SyntheticFixturePassed), boolInt(r.CleanupVerified), r.FailureReason, r.Details,
		unixOrZero(r.StartedAt), unixOrZero(r.CompletedAt), payload,
		r.IsolationBackend, r.RendererVersion, r.ServerConfigSHA256, r.ClientConfigSHA256, r.FailureCategory, probeJSON); err != nil {
		return err
	}
	for _, st := range r.Stages {
		if _, err := tx.Exec(`INSERT INTO laboratory_validation_results
			(lab_run_id,stage,outcome,execution_kind,details,error,duration_ms,started_at,completed_at)
			VALUES (?,?,?,?,?,?,?,?,?)`,
			r.LabRunID, st.Stage, st.Outcome, st.ExecutionKind, st.Details, st.Error, st.DurationMs,
			unixOrZero(st.StartedAt), unixOrZero(st.CompletedAt)); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (s *Store) GetLabRun(labRunID string) (LabRunRecord, error) {
	var r LabRunRecord
	var realVal, synthVal, opElig, depApp, cln int
	var sAt, cAt int64
	err := s.db.QueryRow(`SELECT lab_run_id,profile_id,profile_revision,config_digest,status,execution_kind,
		core_family,core_version,core_binary_sha256,registry_revision,real_runtime_validated,synthetic_fixture_passed,
		operational_eligible,deployment_approved,cleanup_verified,failure_reason,details,started_at,completed_at,payload_json,
		COALESCE(isolation_backend,''),COALESCE(renderer_version,''),COALESCE(server_config_sha256,''),
		COALESCE(client_config_sha256,''),COALESCE(failure_category,''),COALESCE(probe_json,'')
		FROM laboratory_runs WHERE lab_run_id=?`, labRunID).
		Scan(&r.LabRunID, &r.ProfileID, &r.ProfileRevision, &r.ConfigDigest, &r.Status, &r.ExecutionKind,
			&r.CoreFamily, &r.CoreVersion, &r.CoreBinarySHA256, &r.RegistryRevision, &realVal, &synthVal,
			&opElig, &depApp, &cln, &r.FailureReason, &r.Details, &sAt, &cAt, &r.PayloadJSON,
			&r.IsolationBackend, &r.RendererVersion, &r.ServerConfigSHA256, &r.ClientConfigSHA256, &r.FailureCategory, &r.ProbeJSON)
	if err != nil {
		return LabRunRecord{}, err
	}
	r.RealRuntimeValidated = realVal == 1
	r.SyntheticFixturePassed = synthVal == 1
	r.OperationalEligible = opElig == 1
	r.DeploymentApproved = depApp == 1
	r.CleanupVerified = cln == 1
	r.StartedAt = timeFromUnix(sAt)
	r.CompletedAt = timeFromUnix(cAt)
	stages, err := s.ListLabValidationStages(labRunID)
	if err != nil {
		return LabRunRecord{}, err
	}
	r.Stages = stages
	return r, nil
}

func (s *Store) ListLabRuns(profileID string, limit int) ([]LabRunRecord, error) {
	if limit <= 0 {
		limit = 20
	}
	q := `SELECT lab_run_id,profile_id,profile_revision,config_digest,status,execution_kind,
		core_family,core_version,core_binary_sha256,registry_revision,real_runtime_validated,synthetic_fixture_passed,
		operational_eligible,deployment_approved,cleanup_verified,failure_reason,details,started_at,completed_at,payload_json,
		COALESCE(isolation_backend,''),COALESCE(renderer_version,''),COALESCE(server_config_sha256,''),
		COALESCE(client_config_sha256,''),COALESCE(failure_category,''),COALESCE(probe_json,'')
		FROM laboratory_runs`
	var args []any
	if profileID != "" {
		q += ` WHERE profile_id=?`
		args = append(args, profileID)
	}
	q += ` ORDER BY started_at DESC, lab_run_id DESC LIMIT ?`
	args = append(args, limit)
	rows, err := s.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []LabRunRecord
	for rows.Next() {
		var r LabRunRecord
		var realVal, synthVal, opElig, depApp, cln int
		var sAt, cAt int64
		if err := rows.Scan(&r.LabRunID, &r.ProfileID, &r.ProfileRevision, &r.ConfigDigest, &r.Status, &r.ExecutionKind,
			&r.CoreFamily, &r.CoreVersion, &r.CoreBinarySHA256, &r.RegistryRevision, &realVal, &synthVal,
			&opElig, &depApp, &cln, &r.FailureReason, &r.Details, &sAt, &cAt, &r.PayloadJSON,
			&r.IsolationBackend, &r.RendererVersion, &r.ServerConfigSHA256, &r.ClientConfigSHA256, &r.FailureCategory, &r.ProbeJSON); err != nil {
			return nil, err
		}
		r.RealRuntimeValidated = realVal == 1
		r.SyntheticFixturePassed = synthVal == 1
		r.OperationalEligible = opElig == 1
		r.DeploymentApproved = depApp == 1
		r.CleanupVerified = cln == 1
		r.StartedAt = timeFromUnix(sAt)
		r.CompletedAt = timeFromUnix(cAt)
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	rows.Close()
	for i := range out {
		stages, err := s.ListLabValidationStages(out[i].LabRunID)
		if err != nil {
			return nil, err
		}
		out[i].Stages = stages
	}
	return out, nil
}

func (s *Store) ListLabValidationStages(labRunID string) ([]LabValidationStageRecord, error) {
	rows, err := s.db.Query(`SELECT id,lab_run_id,stage,outcome,execution_kind,details,error,duration_ms,started_at,completed_at
		FROM laboratory_validation_results WHERE lab_run_id=? ORDER BY id ASC`, labRunID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []LabValidationStageRecord
	for rows.Next() {
		var st LabValidationStageRecord
		var sAt, cAt int64
		if err := rows.Scan(&st.ID, &st.LabRunID, &st.Stage, &st.Outcome, &st.ExecutionKind,
			&st.Details, &st.Error, &st.DurationMs, &sAt, &cAt); err != nil {
			return nil, err
		}
		st.StartedAt = timeFromUnix(sAt)
		st.CompletedAt = timeFromUnix(cAt)
		out = append(out, st)
	}
	return out, rows.Err()
}

// PruneMilestone3 removes expired capability observations and old laboratory run
// history beyond retentionDays while keeping immutable profile definitions intact.
func (s *Store) PruneMilestone3(retentionDays int, now time.Time) error {
	if retentionDays <= 0 {
		retentionDays = 14
	}
	cutoff := now.AddDate(0, 0, -retentionDays).Unix()
	nowUnix := now.Unix()
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()

	if _, err := tx.Exec(`DELETE FROM capability_observations WHERE expires_at>0 AND expires_at<?`, nowUnix); err != nil {
		return err
	}
	if _, err := tx.Exec(`DELETE FROM core_inventory WHERE expires_at>0 AND expires_at<?`, nowUnix); err != nil {
		return err
	}
	if _, err := tx.Exec(`DELETE FROM laboratory_validation_results WHERE lab_run_id IN (
		SELECT lab_run_id FROM laboratory_runs WHERE completed_at<?
	)`, cutoff); err != nil {
		return err
	}
	if _, err := tx.Exec(`DELETE FROM laboratory_runs WHERE completed_at<?`, cutoff); err != nil {
		return err
	}
	return tx.Commit()
}
