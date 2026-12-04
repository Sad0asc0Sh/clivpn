package remediate

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestMutationFromPlanAcceptsSupportedFields(t *testing.T) {
	port := 2087
	m, err := MutationFromPlan(Plan{Action: ActionRotatePort, After: map[string]any{"port": uint16(port)}})
	if err != nil {
		t.Fatalf("port mutation: %v", err)
	}
	if m.Port == nil || *m.Port != port {
		t.Fatalf("mutation = %+v", m)
	}

	m, err = MutationFromPlan(Plan{Action: ActionDisableInbound, After: map[string]any{"enable": false}})
	if err != nil {
		t.Fatalf("disable mutation: %v", err)
	}
	if m.Enable == nil || *m.Enable {
		t.Fatalf("mutation = %+v", m)
	}
}

func TestMutationFromPlanRejectsUnknownFields(t *testing.T) {
	for _, field := range []string{"settings", "streamSettings", "clients", "protocol", "id", "tag", "sniffing"} {
		t.Run(field, func(t *testing.T) {
			_, err := MutationFromPlan(Plan{
				Action: ActionRotatePort,
				After:  map[string]any{"port": 2087, field: "x"},
			})
			if err == nil {
				t.Fatalf("field %q must be rejected", field)
			}
			if !strings.Contains(err.Error(), CodeUnsupportedField) {
				t.Fatalf("error = %v, want %s", err, CodeUnsupportedField)
			}
		})
	}
}

func TestMutationFromPlanRejectsEmptyPlan(t *testing.T) {
	if _, err := MutationFromPlan(Plan{Action: ActionRotatePort}); err == nil {
		t.Fatal("a plan with no proposed change must be rejected")
	}
}

func TestMutationRejectsInvalidValues(t *testing.T) {
	cases := []struct {
		name string
		m    Mutation
	}{
		{"port_zero", Mutation{Action: ActionRotatePort, Port: intPtr(0)}},
		{"port_too_large", Mutation{Action: ActionRotatePort, Port: intPtr(70000)}},
		{"port_missing", Mutation{Action: ActionRotatePort}},
		{"enable_true", Mutation{Action: ActionDisableInbound, Enable: boolPtr(true)}},
		{"enable_missing", Mutation{Action: ActionDisableInbound}},
		{"unknown_action", Mutation{Action: "ROTATE_EVERYTHING"}},
		{"extra_field_on_port", Mutation{Action: ActionRotatePort, Port: intPtr(443), Enable: boolPtr(false)}},
		{"extra_field_on_disable", Mutation{Action: ActionDisableInbound, Enable: boolPtr(false), Port: intPtr(443)}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if err := tc.m.Validate(); err == nil {
				t.Fatal("invalid mutation must be rejected")
			}
		})
	}
}

func TestMutationRejectsRealityRotationAsSecurityCritical(t *testing.T) {
	m := Mutation{Action: ActionRotateReality, RealityTarget: strPtr("www.cloudflare.com:443")}
	err := m.Validate()
	if err == nil {
		t.Fatal("REALITY rotation must be rejected")
	}
	if !strings.Contains(err.Error(), CodeSecurityCritical) {
		t.Fatalf("error = %v, want %s", err, CodeSecurityCritical)
	}
}

func TestMutationApplyPreservesEverythingElse(t *testing.T) {
	snap := mustSnapshot(t, validInbound(1, 443, true))
	m := Mutation{Action: ActionRotatePort, Port: intPtr(2087)}
	after, err := m.Apply(snap)
	if err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if toIntMust(t, after["port"]) != 2087 {
		t.Fatalf("port = %v", after["port"])
	}
	// The original snapshot must be untouched.
	if toIntMust(t, snap.Raw["port"]) != 443 {
		t.Fatal("Apply must not mutate the snapshot")
	}
	if err := AssertOnlyAllowedFieldsChanged(snap.Raw, after); err != nil {
		t.Fatalf("only port may change: %v", err)
	}
	if err := AssertProtectedFieldsPreserved(snap.Raw, after); err != nil {
		t.Fatalf("protected fields must be preserved: %v", err)
	}
	// Credentials must be byte-identical.
	beforeSettings, _ := json.Marshal(snap.Raw["settings"])
	afterSettings, _ := json.Marshal(after["settings"])
	if string(beforeSettings) != string(afterSettings) {
		t.Fatalf("settings changed:\n%s\n%s", beforeSettings, afterSettings)
	}
}

func TestMutationApplyRejectsNoOp(t *testing.T) {
	snap := mustSnapshot(t, validInbound(1, 443, true))
	if _, err := (Mutation{Action: ActionRotatePort, Port: intPtr(443)}).Apply(snap); err == nil {
		t.Fatal("rotating to the current port must be rejected as a no-op")
	}
	disabled := mustSnapshot(t, validInbound(1, 443, false))
	if _, err := (Mutation{Action: ActionDisableInbound, Enable: boolPtr(false)}).Apply(disabled); err == nil {
		t.Fatal("disabling an already disabled inbound must be rejected as a no-op")
	}
}

func TestMutationApplyRejectsNilSnapshot(t *testing.T) {
	if _, err := (Mutation{Action: ActionRotatePort, Port: intPtr(2087)}).Apply(nil); err == nil {
		t.Fatal("a nil snapshot must be rejected")
	}
}

func TestAssertOnlyAllowedFieldsChangedDetectsIllegalChanges(t *testing.T) {
	before := validInbound(1, 443, true)
	after := deepCopyMap(before)
	after["protocol"] = "vmess"
	if err := AssertOnlyAllowedFieldsChanged(before, after); err == nil {
		t.Fatal("a protocol change must be detected")
	}

	after = deepCopyMap(before)
	after["settings"].(map[string]any)["clients"] = []any{map[string]any{"id": "attacker"}}
	if err := AssertProtectedFieldsPreserved(before, after); err == nil {
		t.Fatal("a client record change must be detected")
	}

	after = deepCopyMap(before)
	delete(after, "sniffing")
	if err := AssertProtectedFieldsPreserved(before, after); err == nil {
		t.Fatal("a removed protected field must be detected")
	}
}

func TestChangedFieldsIsDeterministic(t *testing.T) {
	before := validInbound(1, 443, true)
	after := deepCopyMap(before)
	after["port"] = 2087
	after["enable"] = false
	first := ChangedFields(before, after)
	for i := 0; i < 10; i++ {
		got := ChangedFields(before, after)
		if strings.Join(got, ",") != strings.Join(first, ",") {
			t.Fatalf("ChangedFields is not deterministic: %v vs %v", got, first)
		}
	}
	if len(first) != 2 || first[0] != "enable" || first[1] != "port" {
		t.Fatalf("changed fields = %v", first)
	}
}

func TestToIntAcceptsSupportedNumericTypes(t *testing.T) {
	for _, v := range []any{int(443), int32(443), int64(443), uint16(443), uint(443), float64(443), json.Number("443")} {
		got, err := toInt(v)
		if err != nil || got != 443 {
			t.Fatalf("toInt(%T) = %d, err=%v", v, got, err)
		}
	}
	for _, v := range []any{"443", 443.5, nil, true} {
		if _, err := toInt(v); err == nil {
			t.Fatalf("toInt(%v) must fail", v)
		}
	}
}

func mustSnapshot(t *testing.T, state map[string]any) *Snapshot {
	t.Helper()
	raw, err := json.Marshal(state)
	if err != nil {
		t.Fatal(err)
	}
	snap, err := ParseSnapshot(raw, SnapshotConfig{NodeID: "master", InboundID: 1})
	if err != nil {
		t.Fatalf("ParseSnapshot: %v", err)
	}
	return snap
}

func intPtr(v int) *int       { return &v }
func boolPtr(v bool) *bool    { return &v }
func strPtr(v string) *string { return &v }
