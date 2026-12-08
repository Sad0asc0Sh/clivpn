package orchestration

import "testing"

func TestRedactionNeverMasksBenignAuthorizedFlag(t *testing.T) {
	out := RedactAny(map[string]any{
		"authorized":        true,
		"authorization_ref": "operator-approved-ref",
		"auth_token":        "super-secret-token",
		"signing_secret":    "another-secret",
		"target_hostname":   "edge.example.com",
	})
	m, ok := out.(map[string]any)
	if !ok {
		t.Fatalf("unexpected redaction result %T", out)
	}
	if m["authorized"] != true {
		t.Fatalf("benign authorized flag was masked: %+v", m["authorized"])
	}
	if m["authorization_ref"] != "[REDACTED]" || m["auth_token"] != "[REDACTED]" || m["signing_secret"] != "[REDACTED]" {
		t.Fatalf("sensitive keys must still be redacted: %+v", m)
	}
	if m["target_hostname"] != "edge.example.com" {
		t.Fatalf("non-sensitive routing metadata must survive: %+v", m["target_hostname"])
	}
}
