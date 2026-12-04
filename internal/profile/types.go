// Package profile implements Milestone 3's immutable laboratory configuration
// profile domain and strict deterministic schema/semantic validation.
//
// Profiles represent isolated laboratory test configurations only. They never
// copy production client credentials, never invent per-ISP presets, and carry no
// production deployment-approved status.
package profile

import (
	"time"

	"clivpn/internal/capability"
)

// ProfileSchemaVersion identifies the versioned laboratory profile schema.
const ProfileSchemaVersion = "lab-profile/v1"

// Status describes the lifecycle state of a laboratory profile revision.
// Milestone 3 intentionally defines NO production deployment-approved state.
type Status string

const (
	StatusDraft            Status = "DRAFT"
	StatusSchemaValidated  Status = "SCHEMA_VALIDATED"
	StatusLabValidated     Status = "LAB_VALIDATED"
	StatusValidationFailed Status = "VALIDATION_FAILED"
	StatusIncompatible     Status = "INCOMPATIBLE"
	StatusStale            Status = "STALE"
	StatusRevoked          Status = "REVOKED"
)

// Valid reports whether s is a recognized laboratory profile lifecycle state.
func (s Status) Valid() bool {
	switch s {
	case StatusDraft, StatusSchemaValidated, StatusLabValidated,
		StatusValidationFailed, StatusIncompatible, StatusStale, StatusRevoked:
		return true
	default:
		return false
	}
}

// ProductionDeployable always returns false in Milestone 3 because schema and
// laboratory validation never authorize production deployment.
func (s Status) ProductionDeployable() bool {
	return false
}

// SecretRef references an isolated laboratory test credential by symbolic URI
// (lab-secret://...) rather than embedding raw production secrets.
type SecretRef struct {
	Name string `json:"name"`
	Ref  string `json:"ref"`
}

// ConfigSpec holds typed, version-aware laboratory inbound configuration
// fields. Unknown fields encountered in inventory can be preserved read-only
// while executable lab validation rejects them explicitly.
type ConfigSpec struct {
	Port            int            `json:"port"`
	Security        string         `json:"security"`
	ServerName      string         `json:"server_name,omitempty"`
	CredentialRef   string         `json:"credential_ref"`
	Flow            string         `json:"flow,omitempty"`
	WSPath          string         `json:"ws_path,omitempty"`
	GRPCServiceName string         `json:"grpc_service_name,omitempty"`
	HTTPUpgradePath string         `json:"httpupgrade_path,omitempty"`
	XHTTPPath       string         `json:"xhttp_path,omitempty"`
	XHTTPMode       string         `json:"xhttp_mode,omitempty"`
	AlterID         *int           `json:"alter_id,omitempty"`
	Cipher          string         `json:"cipher,omitempty"`
	WireGuardMTU    *int           `json:"wireguard_mtu,omitempty"`
	UpMbps          *int           `json:"up_mbps,omitempty"`
	DownMbps        *int           `json:"down_mbps,omitempty"`
	ExtraFields     map[string]any `json:"extra_fields,omitempty"`
}

// Profile holds stable profile identity separate from human display labels.
type Profile struct {
	ProfileID       string                     `json:"profile_id"`
	Label           string                     `json:"label"`
	CoreFamily      capability.CoreFamily      `json:"core_family"`
	Protocol        capability.ProtocolFamily  `json:"protocol"`
	Transport       capability.TransportFamily `json:"transport"`
	CurrentRevision int                        `json:"current_revision"`
	Status          Status                     `json:"status"`
	CreatedBy       string                     `json:"created_by,omitempty"`
	CreatedAt       time.Time                  `json:"created_at"`
	UpdatedAt       time.Time                  `json:"updated_at"`
	RevokedAt       time.Time                  `json:"revoked_at,omitempty"`
	RevokedReason   string                     `json:"revoked_reason,omitempty"`
}

// ProfileRevision represents one immutable, digest-addressed revision of a
// laboratory configuration profile.
type ProfileRevision struct {
	ProfileID              string                     `json:"profile_id"`
	Revision               int                        `json:"revision"`
	ParentRevision         int                        `json:"parent_revision,omitempty"`
	Label                  string                     `json:"label,omitempty"`
	CoreFamily             capability.CoreFamily      `json:"core_family"`
	CoreVersion            string                     `json:"core_version"`
	ClientVersion          string                     `json:"client_version,omitempty"`
	Protocol               capability.ProtocolFamily  `json:"protocol"`
	Transport              capability.TransportFamily `json:"transport"`
	SchemaVersion          string                     `json:"schema_version"`
	ConfigDigest           string                     `json:"config_digest"`
	LabEnvironment         string                     `json:"lab_environment"`
	CreatedAt              time.Time                  `json:"created_at"`
	CreatedSource          string                     `json:"created_source"`
	Status                 Status                     `json:"status"`
	CapabilityRequirements []string                   `json:"capability_requirements,omitempty"`
	SecretRefs             []SecretRef                `json:"secret_refs,omitempty"`
	Spec                   ConfigSpec                 `json:"spec"`
	UnknownFieldsPreserved map[string]any             `json:"unknown_fields_preserved,omitempty"`
	Revoked                bool                       `json:"revoked,omitempty"`
	RevokedReason          string                     `json:"revoked_reason,omitempty"`
}

// ValidationIssue is a structured deterministic validation error or warning.
type ValidationIssue struct {
	Code     string `json:"code"`
	Field    string `json:"field,omitempty"`
	Severity string `json:"severity"` // error | warning
	Message  string `json:"message"`
}

// ValidationReport records the complete outcome of deterministic schema and
// semantic validation. Schema validation is explicitly separated from runtime verification.
type ValidationReport struct {
	ProfileID            string                     `json:"profile_id"`
	Revision             int                        `json:"revision"`
	Valid                bool                       `json:"valid"`
	TargetStatus         Status                     `json:"target_status"`
	RuntimeVerified      bool                       `json:"runtime_verified"`
	ProductionDeployable bool                       `json:"production_deployable"`
	DigestVerified       bool                       `json:"digest_verified"`
	CapabilityState      capability.CapabilityState `json:"capability_state"`
	Issues               []ValidationIssue          `json:"issues,omitempty"`
	ReasonCodes          []string                   `json:"reason_codes,omitempty"`
	UnknownFieldsFound   []string                   `json:"unknown_fields_found,omitempty"`
	EvaluatedAt          time.Time                  `json:"evaluated_at"`
}
