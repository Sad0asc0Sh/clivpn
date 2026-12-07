package remediate

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
)

// Every snapshot rejection must abort with zero update_inbound calls.

func TestFetchSnapshotRejectsMCPFailures(t *testing.T) {
	cases := []struct {
		name  string
		setup func(*fakeMCP)
		code  string
	}{
		{"connection_failure", func(m *fakeMCP) { m.getErr = context.DeadlineExceeded }, CodeMCPTransportError},
		{"tool_level_error", func(m *fakeMCP) { m.getToolErr = true }, CodeMCPToolError},
		{"empty_payload", func(m *fakeMCP) { m.getPayload = "   " }, CodeEmptyPayload},
		{"invalid_json", func(m *fakeMCP) { m.getPayload = `{"id":1,` }, CodeMalformedPayload},
		{"null_payload", func(m *fakeMCP) { m.getPayload = `null` }, CodeMalformedPayload},
		{"empty_object", func(m *fakeMCP) { m.getPayload = `{}` }, CodeEmptyPayload},
		{"trailing_content", func(m *fakeMCP) { m.getPayload = `{"id":1}{"id":2}` }, CodeMalformedPayload},
		{"array_payload", func(m *fakeMCP) { m.getPayload = `[]` }, CodeMalformedPayload},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			env := newTestEnv(t)
			tc.setup(env.mcp)
			_, err := FetchSnapshot(context.Background(), env.mcp, env.engine.snapshotConfig("master", 1))
			if err == nil {
				t.Fatal("expected a snapshot rejection")
			}
			se, ok := err.(*SnapshotError)
			if !ok || se.Code != tc.code {
				t.Fatalf("error = %v, want code %s", err, tc.code)
			}
		})
	}
}

func TestFetchSnapshotRejectsNilClient(t *testing.T) {
	if _, err := FetchSnapshot(context.Background(), nil, SnapshotConfig{GetTool: "get_inbound"}); err == nil {
		t.Fatal("a nil MCP client must be rejected")
	}
}

func TestParseSnapshotRejectsMissingCriticalFields(t *testing.T) {
	base := validInbound(1, 443, true)
	for _, field := range requiredSnapshotFields {
		t.Run("missing_"+field, func(t *testing.T) {
			state := deepCopyMap(base)
			delete(state, field)
			raw, _ := json.Marshal(state)
			_, err := ParseSnapshot(raw, SnapshotConfig{NodeID: "master", InboundID: 1})
			if err == nil {
				t.Fatalf("missing %q must be rejected", field)
			}
			se, ok := err.(*SnapshotError)
			if !ok || se.Code != CodeMissingField {
				t.Fatalf("error = %v, want %s", err, CodeMissingField)
			}
		})
	}
}

func TestParseSnapshotRejectsIdentityMismatch(t *testing.T) {
	raw, _ := json.Marshal(validInbound(7, 443, true))
	if _, err := ParseSnapshot(raw, SnapshotConfig{NodeID: "master", InboundID: 1}); err == nil {
		t.Fatal("inbound id mismatch must be rejected")
	} else if se, ok := err.(*SnapshotError); !ok || se.Code != CodeIdentityMismatch {
		t.Fatalf("error = %v, want %s", err, CodeIdentityMismatch)
	}

	state := validInbound(1, 443, true)
	state["node_id"] = "other-node"
	raw, _ = json.Marshal(state)
	if _, err := ParseSnapshot(raw, SnapshotConfig{NodeID: "master", InboundID: 1}); err == nil {
		t.Fatal("node id mismatch must be rejected")
	}
}

func TestParseSnapshotRejectsInvalidNestedConfiguration(t *testing.T) {
	cases := []struct {
		name  string
		apply func(map[string]any)
		code  string
	}{
		{"settings_not_object", func(m map[string]any) { m["settings"] = 42 }, CodeNestedDecodeFailed},
		{"settings_empty_string", func(m map[string]any) { m["settings"] = "" }, CodeNestedDecodeFailed},
		{"settings_undecodable_string", func(m map[string]any) { m["settings"] = `{"clients":` }, CodeNestedDecodeFailed},
		{"stream_not_object", func(m map[string]any) { m["streamSettings"] = []any{} }, CodeNestedDecodeFailed},
		{"stream_undecodable_string", func(m map[string]any) { m["streamSettings"] = `not json` }, CodeNestedDecodeFailed},
		{"settings_null", func(m map[string]any) { m["settings"] = nil }, CodeNestedDecodeFailed},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			state := validInbound(1, 443, true)
			tc.apply(state)
			raw, _ := json.Marshal(state)
			_, err := ParseSnapshot(raw, SnapshotConfig{NodeID: "master", InboundID: 1})
			if err == nil {
				t.Fatal("invalid nested configuration must be rejected")
			}
			if se, ok := err.(*SnapshotError); !ok || se.Code != tc.code {
				t.Fatalf("error = %v, want %s", err, tc.code)
			}
		})
	}
}

func TestParseSnapshotAcceptsStringifiedNestedObjects(t *testing.T) {
	state := validInbound(1, 443, true)
	settings, _ := json.Marshal(state["settings"])
	stream, _ := json.Marshal(state["streamSettings"])
	state["settings"] = string(settings)
	state["streamSettings"] = string(stream)
	raw, _ := json.Marshal(state)

	snap, err := ParseSnapshot(raw, SnapshotConfig{NodeID: "master", InboundID: 1})
	if err != nil {
		t.Fatalf("stringified nested objects must be accepted: %v", err)
	}
	if len(snap.Clients) != 2 {
		t.Fatalf("clients = %d", len(snap.Clients))
	}
	if snap.StreamSettings["security"] != "reality" {
		t.Fatalf("streamSettings = %+v", snap.StreamSettings)
	}
}

func TestParseSnapshotRejectsMissingOrInvalidClientRecords(t *testing.T) {
	cases := []struct {
		name  string
		apply func(map[string]any)
		code  string
	}{
		{"clients_absent", func(m map[string]any) {
			delete(m["settings"].(map[string]any), "clients")
		}, CodeMissingClients},
		{"clients_empty", func(m map[string]any) {
			m["settings"].(map[string]any)["clients"] = []any{}
		}, CodeMissingClients},
		{"clients_not_array", func(m map[string]any) {
			m["settings"].(map[string]any)["clients"] = map[string]any{}
		}, CodeInvalidClient},
		{"client_not_object", func(m map[string]any) {
			m["settings"].(map[string]any)["clients"] = []any{"x"}
		}, CodeInvalidClient},
		{"client_missing_credential", func(m map[string]any) {
			m["settings"].(map[string]any)["clients"] = []any{map[string]any{"email": "a"}}
		}, CodeInvalidClient},
		{"client_empty_credential", func(m map[string]any) {
			m["settings"].(map[string]any)["clients"] = []any{map[string]any{"id": "  "}}
		}, CodeInvalidClient},
		{"client_credential_wrong_type", func(m map[string]any) {
			m["settings"].(map[string]any)["clients"] = []any{map[string]any{"id": 5}}
		}, CodeInvalidClient},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			state := validInbound(1, 443, true)
			tc.apply(state)
			raw, _ := json.Marshal(state)
			_, err := ParseSnapshot(raw, SnapshotConfig{NodeID: "master", InboundID: 1})
			if err == nil {
				t.Fatal("client-record problems must be rejected")
			}
			if se, ok := err.(*SnapshotError); !ok || se.Code != tc.code {
				t.Fatalf("error = %v, want %s", err, tc.code)
			}
		})
	}
}

func TestParseSnapshotRejectsUnsupportedProtocol(t *testing.T) {
	for _, protocol := range []string{"wireguard", "hysteria2", "http", "socks", "dokodemo-door", "unknown"} {
		t.Run(protocol, func(t *testing.T) {
			state := validInbound(1, 443, true)
			state["protocol"] = protocol
			raw, _ := json.Marshal(state)
			_, err := ParseSnapshot(raw, SnapshotConfig{NodeID: "master", InboundID: 1})
			if err == nil {
				t.Fatalf("protocol %q must be ineligible for mutation", protocol)
			}
			if se, ok := err.(*SnapshotError); !ok || se.Code != CodeUnsupportedProtocol {
				t.Fatalf("error = %v, want %s", err, CodeUnsupportedProtocol)
			}
		})
	}
}

func TestParseSnapshotValidatesPerProtocolCredentials(t *testing.T) {
	trojan := validInbound(1, 443, true)
	trojan["protocol"] = "trojan"
	trojan["settings"] = map[string]any{"clients": []any{map[string]any{"password": "s3cret", "email": "a"}}}
	raw, _ := json.Marshal(trojan)
	if _, err := ParseSnapshot(raw, SnapshotConfig{NodeID: "master", InboundID: 1}); err != nil {
		t.Fatalf("trojan with password clients must be accepted: %v", err)
	}
	trojan["settings"] = map[string]any{"clients": []any{map[string]any{"id": "uuid"}}}
	raw, _ = json.Marshal(trojan)
	if _, err := ParseSnapshot(raw, SnapshotConfig{NodeID: "master", InboundID: 1}); err == nil {
		t.Fatal("trojan clients without a password must be rejected")
	}
}

func TestParseSnapshotRejectsInvalidScalars(t *testing.T) {
	cases := []struct {
		name  string
		apply func(map[string]any)
	}{
		{"port_out_of_range", func(m map[string]any) { m["port"] = 70000 }},
		{"port_zero", func(m map[string]any) { m["port"] = 0 }},
		{"port_not_integer", func(m map[string]any) { m["port"] = 443.5 }},
		{"enable_not_bool", func(m map[string]any) { m["enable"] = "yes" }},
		{"protocol_empty", func(m map[string]any) { m["protocol"] = "  " }},
		{"id_not_integer", func(m map[string]any) { m["id"] = "abc" }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			state := validInbound(1, 443, true)
			tc.apply(state)
			raw, _ := json.Marshal(state)
			if _, err := ParseSnapshot(raw, SnapshotConfig{NodeID: "master", InboundID: 1}); err == nil {
				t.Fatal("invalid scalar must be rejected")
			}
		})
	}
}

func TestParseSnapshotRejectsAmbiguousEnvelope(t *testing.T) {
	raw := `{"obj":{"id":1},"inbound":{"id":1}}`
	if _, err := ParseSnapshot([]byte(raw), SnapshotConfig{NodeID: "master", InboundID: 1}); err == nil {
		t.Fatal("an ambiguous envelope must be rejected")
	} else if se, ok := err.(*SnapshotError); !ok || se.Code != CodeAmbiguousPayload {
		t.Fatalf("error = %v, want %s", err, CodeAmbiguousPayload)
	}
}

func TestParseSnapshotUnwrapsSingleEnvelope(t *testing.T) {
	inner := validInbound(1, 443, true)
	raw, _ := json.Marshal(map[string]any{"success": true, "obj": inner})
	snap, err := ParseSnapshot(raw, SnapshotConfig{NodeID: "master", InboundID: 1})
	if err != nil {
		t.Fatalf("single envelope must be unwrapped: %v", err)
	}
	if snap.ID != 1 || snap.Port != 443 {
		t.Fatalf("snapshot = %+v", snap)
	}
}

func TestSnapshotHashAndRevisionAreDeterministic(t *testing.T) {
	a := validInbound(1, 443, true)
	b := validInbound(1, 443, true)
	rawA, _ := json.Marshal(a)
	rawB, _ := json.Marshal(b)
	hashA, err := SnapshotHash(rawA)
	if err != nil {
		t.Fatal(err)
	}
	hashB, _ := SnapshotHash(rawB)
	if hashA != hashB {
		t.Fatal("identical configurations must hash identically")
	}

	// Whitespace and key order must not affect the hash.
	spaced := strings.ReplaceAll(string(rawA), `,`, `, `)
	hashSpaced, err := SnapshotHash([]byte(spaced))
	if err != nil {
		t.Fatal(err)
	}
	if hashSpaced != hashA {
		t.Fatal("canonical hashing must ignore whitespace")
	}

	// Volatile counters must not affect the revision.
	c := validInbound(1, 443, true)
	c["up"] = 123456
	c["down"] = 654321
	rawC, _ := json.Marshal(c)
	revA, _ := RevisionHash(rawA)
	revC, _ := RevisionHash(rawC)
	if revA != revC {
		t.Fatal("volatile counters must not change the drift-detection revision")
	}
	hashC, _ := SnapshotHash(rawC)
	if hashC == hashA {
		t.Fatal("the integrity hash must still cover volatile counters")
	}
}

func TestFailedSnapshotResultsInZeroUpdateCalls(t *testing.T) {
	env := newTestEnv(t)
	env.seedProbedInbound(1, 443)
	env.mcp.getPayload = `{"id":1,"node_id":"master","port":443}`
	if _, err := env.engine.Prepare(context.Background(), env.rotatePortPlan(1, 2087), "op"); err == nil {
		t.Fatal("an incomplete snapshot must abort preparation")
	}
	if env.mcp.updateCount() != 0 {
		t.Fatalf("update calls = %d, want 0", env.mcp.updateCount())
	}
	ops, _ := env.store.Operations(10)
	if len(ops) != 0 {
		t.Fatal("an aborted preparation must not persist an operation")
	}
}

func TestSnapshotPreservesUnknownFields(t *testing.T) {
	state := validInbound(1, 443, true)
	state["futureField"] = map[string]any{"nested": []any{1, 2, 3}}
	state["anotherUnknown"] = "keep-me"
	raw, _ := json.Marshal(state)
	snap, err := ParseSnapshot(raw, SnapshotConfig{NodeID: "master", InboundID: 1})
	if err != nil {
		t.Fatal(err)
	}
	if snap.Raw["anotherUnknown"] != "keep-me" {
		t.Fatal("unknown fields must be preserved")
	}
	if _, ok := snap.Raw["futureField"]; !ok {
		t.Fatal("unknown nested fields must be preserved")
	}
}

func TestParseSnapshotNormalizesRawJSONForStringifiedNestedObjects(t *testing.T) {
	plain := validInbound(1, 443, true)
	plainRaw, _ := json.Marshal(plain)
	plainSnap, err := ParseSnapshot(plainRaw, SnapshotConfig{NodeID: "master", InboundID: 1})
	if err != nil {
		t.Fatal(err)
	}

	state := validInbound(1, 443, true)
	settings, _ := json.Marshal(state["settings"])
	stream, _ := json.Marshal(state["streamSettings"])
	state["settings"] = string(settings)
	state["streamSettings"] = string(stream)
	raw, _ := json.Marshal(state)

	snap, err := ParseSnapshot(raw, SnapshotConfig{NodeID: "master", InboundID: 1})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := snap.Raw["settings"].(map[string]any); !ok {
		t.Fatalf("expected snap.Raw settings normalized to object, got %T", snap.Raw["settings"])
	}
	if _, ok := snap.Raw["streamSettings"].(map[string]any); !ok {
		t.Fatalf("expected snap.Raw streamSettings normalized to object, got %T", snap.Raw["streamSettings"])
	}
	if snap.Hash != plainSnap.Hash || snap.Revision != plainSnap.Revision {
		t.Fatalf("hash/revision mismatch between stringified and object forms: %s/%s vs %s/%s",
			snap.Hash, snap.Revision, plainSnap.Hash, plainSnap.Revision)
	}
}
