package remediate

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"strings"
)

// Snapshot reason codes. These are stable machine-readable strings used in
// operation records, audit reports and operator messages.
const (
	CodeMCPUnavailable      = "mcp_unavailable"
	CodeMCPTransportError   = "mcp_transport_error"
	CodeMCPToolError        = "mcp_tool_error"
	CodeEmptyPayload        = "empty_payload"
	CodeMalformedPayload    = "malformed_payload"
	CodeAmbiguousPayload    = "ambiguous_payload"
	CodeIdentityMismatch    = "identity_mismatch"
	CodeMissingField        = "missing_required_field"
	CodeNestedDecodeFailed  = "nested_decode_failed"
	CodeUnsupportedProtocol = "unsupported_protocol"
	CodeMissingClients      = "missing_client_records"
	CodeInvalidClient       = "invalid_client_record"
	CodeInsufficient        = "insufficient_for_restoration"
)

// requiredSnapshotFields are the inbound fields that must be present in an
// authoritative snapshot before any mutation may be prepared.
var requiredSnapshotFields = []string{"id", "port", "protocol", "enable", "settings", "streamSettings"}

// wrapperKeys are the single-key envelopes the verified 3x-ui API may use
// around an inbound object. Exactly one may be present; more than one is
// ambiguous and is rejected.
var wrapperKeys = []string{"obj", "inbound", "data", "result"}

// SnapshotError is a fail-closed snapshot rejection with a stable reason code.
type SnapshotError struct {
	Code   string
	Detail string
}

func (e *SnapshotError) Error() string {
	if e.Detail == "" {
		return e.Code
	}
	return e.Code + ": " + e.Detail
}

func snapshotErr(code, format string, args ...any) *SnapshotError {
	return &SnapshotError{Code: code, Detail: fmt.Sprintf(format, args...)}
}

// Snapshot is a validated, authoritative inbound configuration.
//
// Raw preserves every field returned by the API, including fields this
// release does not understand, so an update never drops unknown configuration.
type Snapshot struct {
	Raw map[string]any

	ID       int
	Port     int
	Protocol string
	Enable   bool

	Settings       map[string]any
	StreamSettings map[string]any
	Clients        []map[string]any

	// Hash is the integrity hash of the canonical full configuration.
	Hash string
	// Revision is the drift-detection revision (canonical form without
	// volatile counters).
	Revision string
}

// protocolRule describes the client-record contract of one protocol.
type protocolRule struct {
	// credentialField is the per-client secret that must be present and
	// non-empty for the snapshot to be considered restorable.
	credentialField string
}

var supportedProtocols = map[string]protocolRule{
	"vless":       {credentialField: "id"},
	"vmess":       {credentialField: "id"},
	"trojan":      {credentialField: "password"},
	"shadowsocks": {credentialField: "password"},
}

// SupportedProtocols returns the protocols this release can validate.
func SupportedProtocols() []string {
	out := make([]string, 0, len(supportedProtocols))
	for p := range supportedProtocols {
		out = append(out, p)
	}
	sort.Strings(out)
	return out
}

// FetchSnapshot retrieves and validates the authoritative inbound
// configuration. It never falls back to partial local metadata: any failure
// returns a SnapshotError and the caller must abort without sending an update.
func FetchSnapshot(ctx context.Context, client MCP, cfg SnapshotConfig) (*Snapshot, error) {
	if client == nil {
		return nil, snapshotErr(CodeMCPUnavailable, "no MCP client configured")
	}
	res, err := client.CallTool(ctx, cfg.GetTool, map[string]any{
		"id": cfg.InboundID, "node_id": cfg.NodeID,
	})
	if err != nil {
		if res != nil && res.IsError {
			return nil, snapshotErr(CodeMCPToolError, "%s", err.Error())
		}
		return nil, snapshotErr(CodeMCPTransportError, "%s", err.Error())
	}
	if res == nil {
		return nil, snapshotErr(CodeEmptyPayload, "MCP returned no result object")
	}
	if res.IsError {
		return nil, snapshotErr(CodeMCPToolError, "tool reported failure: %s", truncate(res.Text(), 200))
	}
	payload := strings.TrimSpace(res.Text())
	if payload == "" {
		return nil, snapshotErr(CodeEmptyPayload, "tool returned no text content")
	}
	return ParseSnapshot([]byte(payload), cfg)
}

// SnapshotConfig identifies the inbound a snapshot must describe.
type SnapshotConfig struct {
	GetTool   string
	NodeID    string
	InboundID int
}

// ParseSnapshot validates an inbound payload. It is exported so the exact
// validation used in production can be exercised directly by tests.
func ParseSnapshot(payload []byte, cfg SnapshotConfig) (*Snapshot, error) {
	obj, err := canonicalObject(payload)
	if err != nil {
		return nil, snapshotErr(CodeMalformedPayload, "%v", err)
	}
	if len(obj) == 0 {
		return nil, snapshotErr(CodeEmptyPayload, "payload object is empty")
	}
	unwrapped, err := unwrap(obj)
	if err != nil {
		return nil, err
	}
	return validateInbound(unwrapped, cfg)
}

// unwrap removes a single recognized envelope, rejecting ambiguity.
func unwrap(obj map[string]any) (map[string]any, error) {
	var present []string
	for _, key := range wrapperKeys {
		if _, ok := obj[key]; ok {
			present = append(present, key)
		}
	}
	switch len(present) {
	case 0:
		return obj, nil
	case 1:
		inner, ok := obj[present[0]].(map[string]any)
		if !ok {
			return nil, snapshotErr(CodeMalformedPayload, "envelope field %q is not an object", present[0])
		}
		return inner, nil
	default:
		sort.Strings(present)
		return nil, snapshotErr(CodeAmbiguousPayload, "payload carries multiple envelope fields: %s", strings.Join(present, ","))
	}
}

func validateInbound(obj map[string]any, cfg SnapshotConfig) (*Snapshot, error) {
	for _, field := range requiredSnapshotFields {
		if _, ok := obj[field]; !ok {
			return nil, snapshotErr(CodeMissingField, "field %q is absent", field)
		}
	}

	id, err := intField(obj, "id")
	if err != nil {
		return nil, snapshotErr(CodeMalformedPayload, "field \"id\": %v", err)
	}
	if id != cfg.InboundID {
		return nil, snapshotErr(CodeIdentityMismatch, "payload inbound id %d does not match requested %d", id, cfg.InboundID)
	}
	for _, key := range []string{"node_id", "nodeId"} {
		if v, ok := obj[key]; ok {
			if s, ok := v.(string); ok && strings.TrimSpace(s) != "" && s != cfg.NodeID {
				return nil, snapshotErr(CodeIdentityMismatch, "payload node id %q does not match requested %q", s, cfg.NodeID)
			}
		}
	}

	port, err := intField(obj, "port")
	if err != nil {
		return nil, snapshotErr(CodeMalformedPayload, "field \"port\": %v", err)
	}
	if port < 1 || port > 65535 {
		return nil, snapshotErr(CodeMalformedPayload, "field \"port\" is %d, outside 1..65535", port)
	}

	protocol, ok := obj["protocol"].(string)
	if !ok || strings.TrimSpace(protocol) == "" {
		return nil, snapshotErr(CodeMalformedPayload, "field \"protocol\" is not a non-empty string")
	}
	protocol = strings.ToLower(strings.TrimSpace(protocol))

	enable, ok := obj["enable"].(bool)
	if !ok {
		return nil, snapshotErr(CodeMalformedPayload, "field \"enable\" is not a boolean")
	}

	settings, err := nestedObject(obj, "settings")
	if err != nil {
		return nil, err
	}
	stream, err := nestedObject(obj, "streamSettings")
	if err != nil {
		return nil, err
	}

	rule, supported := supportedProtocols[protocol]
	if !supported {
		return nil, snapshotErr(CodeUnsupportedProtocol,
			"protocol %q is not eligible for mutation in this release (supported: %s)",
			protocol, strings.Join(SupportedProtocols(), ", "))
	}
	clients, err := validateClients(settings, rule, protocol)
	if err != nil {
		return nil, err
	}

	// Marshal after nestedObject normalization so encrypted before-snapshots and live
	// re-parses produce identical integrity and revision digests.
	raw, err := json.Marshal(obj)
	if err != nil {
		return nil, snapshotErr(CodeMalformedPayload, "re-encode: %v", err)
	}

	hash, err := SnapshotHash(raw)
	if err != nil {
		return nil, snapshotErr(CodeInsufficient, "integrity hash: %v", err)
	}
	revision, err := RevisionHash(raw)
	if err != nil {
		return nil, snapshotErr(CodeInsufficient, "revision hash: %v", err)
	}

	return &Snapshot{
		Raw:            obj,
		ID:             id,
		Port:           port,
		Protocol:       protocol,
		Enable:         enable,
		Settings:       settings,
		StreamSettings: stream,
		Clients:        clients,
		Hash:           hash,
		Revision:       revision,
	}, nil
}

// nestedObject decodes a field that the API may return either as a JSON object
// or as a stringified JSON object.
func nestedObject(obj map[string]any, field string) (map[string]any, error) {
	value, ok := obj[field]
	if !ok {
		return nil, snapshotErr(CodeMissingField, "field %q is absent", field)
	}
	switch v := value.(type) {
	case map[string]any:
		return v, nil
	case string:
		trimmed := strings.TrimSpace(v)
		if trimmed == "" {
			return nil, snapshotErr(CodeNestedDecodeFailed, "field %q is an empty string", field)
		}
		decoded, err := canonicalObject([]byte(trimmed))
		if err != nil {
			return nil, snapshotErr(CodeNestedDecodeFailed, "field %q is not decodable JSON: %v", field, err)
		}
		// Normalize the decoded form back into the parent so the payload sent
		// to the update tool keeps the API's own representation.
		obj[field] = decoded
		return decoded, nil
	default:
		return nil, snapshotErr(CodeNestedDecodeFailed, "field %q has type %T, want object or stringified object", field, value)
	}
}

// validateClients enforces the per-protocol client-record contract.
func validateClients(settings map[string]any, rule protocolRule, protocol string) ([]map[string]any, error) {
	value, ok := settings["clients"]
	if !ok {
		return nil, snapshotErr(CodeMissingClients, "%s settings carry no \"clients\" field", protocol)
	}
	list, ok := value.([]any)
	if !ok {
		return nil, snapshotErr(CodeInvalidClient, "%s \"clients\" is %T, want an array", protocol, value)
	}
	if len(list) == 0 {
		return nil, snapshotErr(CodeMissingClients, "%s \"clients\" array is empty; client identity cannot be verified", protocol)
	}
	out := make([]map[string]any, 0, len(list))
	for i, entry := range list {
		client, ok := entry.(map[string]any)
		if !ok {
			return nil, snapshotErr(CodeInvalidClient, "%s client %d is %T, want an object", protocol, i, entry)
		}
		cred, ok := client[rule.credentialField]
		if !ok {
			return nil, snapshotErr(CodeInvalidClient,
				"%s client %d has no %q field", protocol, i, rule.credentialField)
		}
		s, ok := cred.(string)
		if !ok || strings.TrimSpace(s) == "" {
			return nil, snapshotErr(CodeInvalidClient,
				"%s client %d field %q is not a non-empty string", protocol, i, rule.credentialField)
		}
		out = append(out, client)
	}
	return out, nil
}

func intField(obj map[string]any, field string) (int, error) {
	switch v := obj[field].(type) {
	case json.Number:
		i, err := v.Int64()
		if err != nil {
			return 0, fmt.Errorf("not an integer: %s", v.String())
		}
		return int(i), nil
	case float64:
		if v != float64(int64(v)) {
			return 0, fmt.Errorf("not an integer: %v", v)
		}
		return int(v), nil
	case int:
		return v, nil
	case int64:
		return int(v), nil
	case string:
		i, err := strconv.Atoi(strings.TrimSpace(v))
		if err != nil {
			return 0, fmt.Errorf("not an integer: %q", v)
		}
		return i, nil
	default:
		return 0, fmt.Errorf("has type %T, want a number", obj[field])
	}
}

func truncate(s string, max int) string {
	s = strings.TrimSpace(s)
	if len(s) <= max {
		return s
	}
	return s[:max] + "…"
}
