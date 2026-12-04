// Package capability implements Milestone 3's version-aware protocol
// capability registry, bounded read-only core/panel discovery, and typed MTU
// capability semantics.
//
// UNKNOWN and CONFLICTING_EVIDENCE always fail closed. Nothing in this package
// imports remediation or production mutation APIs, invents undocumented fields,
// or generates ISP-specific production presets.
package capability

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
	"time"
)

const (
	// CapabilitySchemaVersion identifies the structured schema version of
	// capability definitions and registry revisions.
	CapabilitySchemaVersion = "cap-registry/v1"
)

// CapabilityState represents the explicit availability verdict of a protocol,
// transport, or configuration feature. UNKNOWN never promotes to SUPPORTED.
type CapabilityState string

const (
	StateSupported           CapabilityState = "SUPPORTED"
	StateUnsupported         CapabilityState = "UNSUPPORTED"
	StateUnknown             CapabilityState = "UNKNOWN"
	StateDeprecated          CapabilityState = "DEPRECATED"
	StateConflictingEvidence CapabilityState = "CONFLICTING_EVIDENCE"
	StateRequiresValidation  CapabilityState = "REQUIRES_VALIDATION"
)

// Valid reports whether s is one of the recognized capability states.
func (s CapabilityState) Valid() bool {
	switch s {
	case StateSupported, StateUnsupported, StateUnknown, StateDeprecated, StateConflictingEvidence, StateRequiresValidation:
		return true
	default:
		return false
	}
}

// IsUsable reports whether a capability is definitively supported without
// unresolved conflicts, deprecation, or missing validation. UNKNOWN returns false.
func (s CapabilityState) IsUsable() bool {
	return s == StateSupported
}

// CoreFamily identifies the proxy core implementation family.
type CoreFamily string

const (
	CoreXray    CoreFamily = "xray-core"
	CoreSingBox CoreFamily = "sing-box"
	CoreUnknown CoreFamily = "unknown"
)

// NormalizeCore canonicalizes core family names while keeping unknown inputs
// explicitly categorized as CoreUnknown.
func NormalizeCore(raw string) CoreFamily {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "xray", "xray-core":
		return CoreXray
	case "sing-box", "singbox":
		return CoreSingBox
	default:
		return CoreUnknown
	}
}

// ProtocolFamily lists protocol families represented in CLIVPN.
type ProtocolFamily string

const (
	ProtoVLESS       ProtocolFamily = "VLESS"
	ProtoVMess       ProtocolFamily = "VMess"
	ProtoTrojan      ProtocolFamily = "Trojan"
	ProtoShadowsocks ProtocolFamily = "Shadowsocks"
	ProtoWireGuard   ProtocolFamily = "WireGuard"
	ProtoHysteria2   ProtocolFamily = "Hysteria2"
)

// NormalizeProtocol maps case/alias variants to canonical protocol family names.
func NormalizeProtocol(raw string) ProtocolFamily {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "vless":
		return ProtoVLESS
	case "vmess":
		return ProtoVMess
	case "trojan":
		return ProtoTrojan
	case "shadowsocks", "ss":
		return ProtoShadowsocks
	case "wireguard", "wg":
		return ProtoWireGuard
	case "hysteria2", "hy2":
		return ProtoHysteria2
	default:
		return ProtocolFamily(strings.TrimSpace(raw))
	}
}

// TransportFamily lists transport families represented in CLIVPN.
type TransportFamily string

const (
	TransTCP         TransportFamily = "TCP"
	TransWebSocket   TransportFamily = "WebSocket"
	TransgRPC        TransportFamily = "gRPC"
	TransHTTPUpgrade TransportFamily = "HTTPUpgrade"
	TransXHTTP       TransportFamily = "XHTTP"
	TransQUIC        TransportFamily = "QUIC"
)

// NormalizeTransport maps protocol transport aliases cleanly without inventing
// unsupported transport types.
func NormalizeTransport(raw string) TransportFamily {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "tcp", "raw":
		return TransTCP
	case "ws", "websocket":
		return TransWebSocket
	case "grpc":
		return TransgRPC
	case "httpupgrade":
		return TransHTTPUpgrade
	case "xhttp", "splithttp":
		return TransXHTTP
	case "quic":
		return TransQUIC
	default:
		return TransportFamily(strings.TrimSpace(raw))
	}
}

// EvidenceSource identifies how a capability claim or inventory observation was
// established.
type EvidenceSource string

const (
	SourceLocalBinary    EvidenceSource = "local_binary_inspection"
	SourcePanelAPI       EvidenceSource = "panel_api_readonly"
	SourceUpstreamSchema EvidenceSource = "versioned_upstream_schema"
	SourceLabValidation  EvidenceSource = "laboratory_validation"
	SourceOperatorNote   EvidenceSource = "operator_declared"
)

// FieldType constrains typed protocol/transport configuration field metadata.
type FieldType string

const (
	FieldString    FieldType = "string"
	FieldInt       FieldType = "int"
	FieldFloat     FieldType = "float"
	FieldBool      FieldType = "bool"
	FieldDuration  FieldType = "duration"
	FieldEnum      FieldType = "enum"
	FieldSecretRef FieldType = "secret_ref"
)

// FieldSchema describes one documented configuration field for a specific
// core/protocol/transport combination without inventing arbitrary parameters.
type FieldSchema struct {
	Name                  string    `json:"name"`
	Type                  FieldType `json:"type"`
	Required              bool      `json:"required,omitempty"`
	Unit                  string    `json:"unit,omitempty"`
	HasMin                bool      `json:"has_min,omitempty"`
	Min                   float64   `json:"min,omitempty"`
	HasMax                bool      `json:"has_max,omitempty"`
	Max                   float64   `json:"max,omitempty"`
	AllowedValues         []string  `json:"allowed_values,omitempty"`
	DeprecatedSince       string    `json:"deprecated_since,omitempty"`
	DeprecatedReason      string    `json:"deprecated_reason,omitempty"`
	MutuallyExclusiveWith []string  `json:"mutually_exclusive_with,omitempty"`
	DependsOn             []string  `json:"depends_on,omitempty"`
	SecuritySensitive     bool      `json:"security_sensitive,omitempty"`
	ClientSupportRequired bool      `json:"client_support_required,omitempty"`
	ReloadImpact          string    `json:"reload_impact,omitempty"`
	LabValidationRequired bool      `json:"lab_validation_required,omitempty"`
	Description           string    `json:"description,omitempty"`
}

// CoreInventory captures read-only discovered identity, binary integrity, and
// panel/client metadata for local infrastructure.
type CoreInventory struct {
	InventoryID        string         `json:"inventory_id"`
	ComponentKind      string         `json:"component_kind"` // core_binary | panel | client
	CoreFamily         CoreFamily     `json:"core_family"`
	ComponentName      string         `json:"component_name"`
	Version            string         `json:"version"`
	BinaryPath         string         `json:"binary_path,omitempty"`
	BinarySHA256       string         `json:"binary_sha256,omitempty"`
	DigestVerified     bool           `json:"digest_verified,omitempty"`
	PanelVersion       string         `json:"panel_version,omitempty"`
	ClientVersion      string         `json:"client_version,omitempty"`
	ExposedProtocols   []string       `json:"exposed_protocols,omitempty"`
	ExposedTransports  []string       `json:"exposed_transports,omitempty"`
	ExposedMCPTools    []string       `json:"exposed_mcp_tools,omitempty"`
	EvidenceSource     EvidenceSource `json:"evidence_source"`
	VerificationMethod string         `json:"verification_method"`
	Confidence         string         `json:"confidence"`
	Available          bool           `json:"available"`
	UnavailableReason  string         `json:"unavailable_reason,omitempty"`
	DiscoveredAt       time.Time      `json:"discovered_at"`
	ExpiresAt          time.Time      `json:"expires_at"`
}

// CapabilityDefinition captures versioned upstream and project support metadata
// for one exact (CoreFamily, Protocol, Transport) tuple.
type CapabilityDefinition struct {
	CapabilityID          string          `json:"capability_id"`
	SchemaVersion         string          `json:"schema_version"`
	CoreFamily            CoreFamily      `json:"core_family"`
	MinCoreVersion        string          `json:"min_core_version,omitempty"`
	MaxCoreVersion        string          `json:"max_core_version,omitempty"`
	Protocol              ProtocolFamily  `json:"protocol"`
	Transport             TransportFamily `json:"transport"`
	SpecState             CapabilityState `json:"spec_state"`
	DeprecatedSince       string          `json:"deprecated_since,omitempty"`
	DeprecationNote       string          `json:"deprecation_note,omitempty"`
	RequiredFields        []FieldSchema   `json:"required_fields,omitempty"`
	OptionalFields        []FieldSchema   `json:"optional_fields,omitempty"`
	ClientMinVersion      string          `json:"client_min_version,omitempty"`
	ClientRequirements    []string        `json:"client_requirements,omitempty"`
	ReloadImpact          string          `json:"reload_impact,omitempty"`
	SecuritySensitive     bool            `json:"security_sensitive,omitempty"`
	LabValidationRequired bool            `json:"lab_validation_required"`
	EvidenceSource        EvidenceSource  `json:"evidence_source"`
	VerificationMethod    string          `json:"verification_method"`
	Confidence            string          `json:"confidence"`
	Description           string          `json:"description,omitempty"`
	DiscoveredAt          time.Time       `json:"discovered_at"`
	ExpiresAt             time.Time       `json:"expires_at"`
	DigestSHA256          string          `json:"digest_sha256"`
}

// ComputeDigest calculates a deterministic SHA-256 digest of the capability
// schema definition.
func (d CapabilityDefinition) ComputeDigest() string {
	clone := d
	clone.DigestSHA256 = ""
	raw, err := json.Marshal(clone)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

// CapabilityObservation records one concrete local binary, panel, or lab
// observation concerning a capability at a point in time.
type CapabilityObservation struct {
	ObservationID      string          `json:"observation_id"`
	CapabilityID       string          `json:"capability_id"`
	CoreFamily         CoreFamily      `json:"core_family"`
	CoreVersion        string          `json:"core_version,omitempty"`
	BinarySHA256       string          `json:"binary_sha256,omitempty"`
	PanelVersion       string          `json:"panel_version,omitempty"`
	ClientVersion      string          `json:"client_version,omitempty"`
	ObservedState      CapabilityState `json:"observed_state"`
	EvidenceSource     EvidenceSource  `json:"evidence_source"`
	VerificationMethod string          `json:"verification_method"`
	Confidence         string          `json:"confidence"`
	Detail             string          `json:"detail,omitempty"`
	ObservedAt         time.Time       `json:"observed_at"`
	ExpiresAt          time.Time       `json:"expires_at"`
}

// RegistryRevision captures an immutable digest-identified snapshot of the
// capability registry state.
type RegistryRevision struct {
	RevisionID       string    `json:"revision_id"`
	SchemaVersion    string    `json:"schema_version"`
	DefinitionCount  int       `json:"definition_count"`
	InventoryCount   int       `json:"inventory_count"`
	ObservationCount int       `json:"observation_count"`
	DigestSHA256     string    `json:"digest_sha256"`
	GeneratedAt      time.Time `json:"generated_at"`
}

// EvaluationQuery specifies exact runtime/target parameters to check against
// the registry.
type EvaluationQuery struct {
	CoreFamily    CoreFamily
	CoreVersion   string
	ClientFamily  string
	ClientVersion string
	Protocol      ProtocolFamily
	Transport     TransportFamily
}

// EvaluationResult separates specification availability, installed core/panel
// support, client compatibility, and laboratory verification without blurring them.
type EvaluationResult struct {
	CapabilityID         string                `json:"capability_id"`
	EffectiveState       CapabilityState       `json:"effective_state"`
	SpecState            CapabilityState       `json:"spec_state"`
	LocalCoreSupported   CapabilityState       `json:"local_core_supported"`
	PanelExposed         CapabilityState       `json:"panel_exposed"`
	ClientCompatible     CapabilityState       `json:"client_compatible"`
	LabValidated         bool                  `json:"lab_validated"`
	ReasonCodes          []string              `json:"reason_codes,omitempty"`
	Limitations          []string              `json:"limitations,omitempty"`
	Definition           *CapabilityDefinition `json:"definition,omitempty"`
	MatchingObservations int                   `json:"matching_observations"`
}
