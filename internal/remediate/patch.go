package remediate

import (
	"encoding/json"
	"fmt"
	"sort"
)

// Mutation reason codes.
const (
	CodeUnknownAction     = "unknown_action"
	CodeUnsupportedField  = "unsupported_mutation_field"
	CodeInvalidValue      = "invalid_mutation_value"
	CodeSecurityCritical  = "security_critical_field"
	CodeNoChange          = "mutation_is_a_no_op"
	CodeProtectedMutation = "protected_field_changed"
)

// Mutation is the typed, restricted change proposal.
//
// Milestone 1 supports exactly two mutations: rotating an inbound port and
// disabling a degraded inbound. No other field may be changed, and no
// arbitrary map patch from an AI, CLI input or future automation is accepted.
type Mutation struct {
	Action string
	Port   *int
	Enable *bool
	// RealityTarget is parsed from existing plans but is rejected by Validate:
	// REALITY dest/serverNames are security-critical settings and are protected
	// in Milestone 1.
	RealityTarget *string
}

// protectedFields must never differ between the before and after state of a
// mutation this release is allowed to perform.
var protectedFields = []string{
	"id", "protocol", "settings", "streamSettings", "sniffing", "allocate",
	"tag", "remark", "node_id", "nodeId",
}

// allowedMutableFields is the complete set of top-level fields a Milestone 1
// mutation may change.
var allowedMutableFields = map[string]bool{"port": true, "enable": true}

// MutationFromPlan converts a plan into a typed mutation, rejecting any plan
// field outside the supported policy.
func MutationFromPlan(p Plan) (Mutation, error) {
	m := Mutation{Action: p.Action}
	if len(p.After) == 0 {
		return m, snapshotErr(CodeUnsupportedField, "plan carries no proposed change")
	}
	for field, value := range p.After {
		switch field {
		case "port":
			port, err := toInt(value)
			if err != nil {
				return m, snapshotErr(CodeInvalidValue, "plan field \"port\": %v", err)
			}
			m.Port = &port
		case "enable":
			b, ok := value.(bool)
			if !ok {
				return m, snapshotErr(CodeInvalidValue, "plan field \"enable\" is %T, want bool", value)
			}
			m.Enable = &b
		case "reality_target":
			s, ok := value.(string)
			if !ok {
				return m, snapshotErr(CodeInvalidValue, "plan field \"reality_target\" is %T, want string", value)
			}
			m.RealityTarget = &s
		default:
			return m, snapshotErr(CodeUnsupportedField, "field %q is not in the supported mutation policy", field)
		}
	}
	return m, m.Validate()
}

// Validate enforces the supported-field policy.
func (m Mutation) Validate() error {
	switch m.Action {
	case ActionRotatePort:
		if m.Port == nil {
			return snapshotErr(CodeUnsupportedField, "%s requires a port", ActionRotatePort)
		}
		if m.Enable != nil || m.RealityTarget != nil {
			return snapshotErr(CodeUnsupportedField, "%s must not carry other fields", ActionRotatePort)
		}
	case ActionDisableInbound:
		if m.Enable == nil {
			return snapshotErr(CodeUnsupportedField, "%s requires an enable value", ActionDisableInbound)
		}
		if *m.Enable {
			return snapshotErr(CodeInvalidValue, "enabling an inbound is outside the Milestone 1 mutation scope")
		}
		if m.Port != nil || m.RealityTarget != nil {
			return snapshotErr(CodeUnsupportedField, "%s must not carry other fields", ActionDisableInbound)
		}
	case ActionRotateReality:
		return snapshotErr(CodeSecurityCritical,
			"%s changes REALITY dest/serverNames, which are protected security-critical settings in Milestone 1; "+
				"the plan remains visible for review but cannot be applied", ActionRotateReality)
	default:
		return snapshotErr(CodeUnknownAction, "action %q is not supported", m.Action)
	}
	if m.Port != nil && (*m.Port < 1 || *m.Port > 65535) {
		return snapshotErr(CodeInvalidValue, "port %d is outside 1..65535", *m.Port)
	}
	return nil
}

// Apply produces the full after-state for a validated mutation.
//
// The result is a deep copy of the authoritative snapshot with only the typed
// field replaced, so every unknown field, client record, credential and
// transport setting is preserved byte-for-byte in meaning.
func (m Mutation) Apply(snap *Snapshot) (map[string]any, error) {
	if err := m.Validate(); err != nil {
		return nil, err
	}
	if snap == nil {
		return nil, snapshotErr(CodeInsufficient, "no snapshot to mutate")
	}
	after, err := cloneObject(snap.Raw)
	if err != nil {
		return nil, snapshotErr(CodeInsufficient, "clone snapshot: %v", err)
	}
	switch m.Action {
	case ActionRotatePort:
		if *m.Port == snap.Port {
			return nil, snapshotErr(CodeNoChange, "proposed port %d is already in use by this inbound", *m.Port)
		}
		after["port"] = *m.Port
	case ActionDisableInbound:
		if !snap.Enable {
			return nil, snapshotErr(CodeNoChange, "inbound is already disabled")
		}
		after["enable"] = false
	}
	return after, nil
}

// ChangedFields returns the top-level fields that differ between two states.
func ChangedFields(before, after map[string]any) []string {
	keys := map[string]bool{}
	for k := range before {
		keys[k] = true
	}
	for k := range after {
		keys[k] = true
	}
	var changed []string
	for k := range keys {
		bv, bok := before[k]
		av, aok := after[k]
		if bok != aok {
			changed = append(changed, k)
			continue
		}
		if !equalJSON(bv, av) {
			changed = append(changed, k)
		}
	}
	sort.Strings(changed)
	return changed
}

// AssertOnlyAllowedFieldsChanged verifies that a mutation touched nothing
// outside the supported policy, and that no protected field moved.
func AssertOnlyAllowedFieldsChanged(before, after map[string]any) error {
	changed := ChangedFields(before, after)
	var illegal []string
	for _, field := range changed {
		if allowedMutableFields[field] {
			continue
		}
		illegal = append(illegal, field)
	}
	if len(illegal) > 0 {
		return snapshotErr(CodeProtectedMutation, "unsupported fields changed: %v", illegal)
	}
	return nil
}

// AssertProtectedFieldsPreserved verifies that every protected field is
// unchanged. It is used by read-back verification, where the comparison must
// be independent of what the local mutation intended.
func AssertProtectedFieldsPreserved(before, after map[string]any) error {
	var moved []string
	for _, field := range protectedFields {
		bv, bok := before[field]
		av, aok := after[field]
		if bok != aok || !equalJSON(bv, av) {
			moved = append(moved, field)
		}
	}
	if len(moved) > 0 {
		sort.Strings(moved)
		return snapshotErr(CodeProtectedMutation, "protected fields changed: %v", moved)
	}
	return nil
}

func cloneObject(in map[string]any) (map[string]any, error) {
	raw, err := json.Marshal(in)
	if err != nil {
		return nil, err
	}
	return canonicalObject(raw)
}

func equalJSON(a, b any) bool {
	ab, errA := json.Marshal(a)
	bb, errB := json.Marshal(b)
	if errA != nil || errB != nil {
		return fmt.Sprint(a) == fmt.Sprint(b)
	}
	return string(ab) == string(bb)
}

func toInt(v any) (int, error) {
	switch t := v.(type) {
	case int:
		return t, nil
	case int32:
		return int(t), nil
	case int64:
		return int(t), nil
	case uint16:
		return int(t), nil
	case uint:
		return int(t), nil
	case float64:
		if t != float64(int64(t)) {
			return 0, fmt.Errorf("not an integer: %v", t)
		}
		return int(t), nil
	case json.Number:
		i, err := t.Int64()
		if err != nil {
			return 0, fmt.Errorf("not an integer: %s", t.String())
		}
		return int(i), nil
	default:
		return 0, fmt.Errorf("has type %T, want an integer", v)
	}
}
