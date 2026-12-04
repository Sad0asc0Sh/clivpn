package remediate

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"clivpn/internal/storage"
)

func TestProtectRoundTrip(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "snapshot.key")
	ring, err := LoadKeyRing(path, nil)
	if err != nil {
		t.Fatalf("LoadKeyRing: %v", err)
	}
	plaintext := []byte(`{"id":1,"port":443,"settings":{"clients":[{"id":"secret"}]}}`)
	envelope, err := ring.Protect(plaintext)
	if err != nil {
		t.Fatalf("Protect: %v", err)
	}
	if strings.Contains(envelope, "secret") {
		t.Fatal("envelope must not contain plaintext")
	}
	if !IsEnvelope(envelope) {
		t.Fatal("IsEnvelope must recognize the envelope")
	}
	out, err := ring.Unprotect(envelope)
	if err != nil {
		t.Fatalf("Unprotect: %v", err)
	}
	if string(out) != string(plaintext) {
		t.Fatalf("round trip mismatch: %s", out)
	}
}

func TestProtectKeyFileIsRestrictiveAndStable(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "snapshot.key")
	ring, err := LoadKeyRing(path, nil)
	if err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("key file mode = %o, want 600", perm)
	}
	again, err := LoadKeyRing(path, nil)
	if err != nil {
		t.Fatal(err)
	}
	if again.KeyID() != ring.KeyID() {
		t.Fatal("key id must be stable across loads")
	}
}

func TestUnprotectDetectsTampering(t *testing.T) {
	dir := t.TempDir()
	ring, err := LoadKeyRing(filepath.Join(dir, "snapshot.key"), nil)
	if err != nil {
		t.Fatal(err)
	}
	envelope, err := ring.Protect([]byte(`{"id":1}`))
	if err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name   string
		mutate func(*Envelope)
	}{
		{"ciphertext_flipped", func(e *Envelope) {
			raw, _ := base64.StdEncoding.DecodeString(e.Ciphertext)
			raw[0] ^= 0xff
			e.Ciphertext = base64.StdEncoding.EncodeToString(raw)
		}},
		{"nonce_replaced", func(e *Envelope) { e.Nonce = base64.StdEncoding.EncodeToString(make([]byte, 12)) }},
		{"truncated_ciphertext", func(e *Envelope) { e.Ciphertext = e.Ciphertext[:len(e.Ciphertext)/2] }},
		{"malformed_ciphertext", func(e *Envelope) { e.Ciphertext = "!!!not-base64!!!" }},
		{"malformed_nonce", func(e *Envelope) { e.Nonce = "!!!" }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var env Envelope
			if err := json.Unmarshal([]byte(envelope), &env); err != nil {
				t.Fatal(err)
			}
			tc.mutate(&env)
			raw, _ := json.Marshal(env)
			if _, err := ring.Unprotect(string(raw)); err == nil {
				t.Fatal("tampering must be detected")
			} else if !errors.Is(err, ErrSnapshotTampered) {
				t.Fatalf("error = %v, want ErrSnapshotTampered", err)
			}
		})
	}
}

func TestUnprotectRejectsVersionAndAlgorithmMismatch(t *testing.T) {
	dir := t.TempDir()
	ring, err := LoadKeyRing(filepath.Join(dir, "snapshot.key"), nil)
	if err != nil {
		t.Fatal(err)
	}
	envelope, _ := ring.Protect([]byte(`{"id":1}`))

	for _, tc := range []struct {
		name   string
		mutate func(*Envelope)
	}{
		{"unknown_version", func(e *Envelope) { e.Version = 99 }},
		{"unknown_algorithm", func(e *Envelope) { e.Algorithm = "AES-128-CBC" }},
		{"foreign_key_id", func(e *Envelope) { e.KeyID = "deadbeefdeadbeef" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var env Envelope
			_ = json.Unmarshal([]byte(envelope), &env)
			tc.mutate(&env)
			raw, _ := json.Marshal(env)
			if _, err := ring.Unprotect(string(raw)); err == nil {
				t.Fatal("mismatch must be rejected")
			}
		})
	}
}

func TestLoadKeyRingFailsClosedWhenKeyMissingButSnapshotsExist(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "snapshot.key")
	if _, err := LoadKeyRing(path, nil); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	// Existing protected snapshots reference a key id that is now unavailable.
	_, err := LoadKeyRing(path, []string{"abc123"})
	if err == nil {
		t.Fatal("a missing key with existing snapshots must fail closed")
	}
	if !errors.Is(err, ErrSnapshotKeyUnavailable) {
		t.Fatalf("error = %v, want ErrSnapshotKeyUnavailable", err)
	}
	if _, statErr := os.Stat(path); statErr == nil {
		t.Fatal("a replacement key must never be generated silently")
	}
}

func TestLoadKeyRingRejectsMismatchedExistingKeyID(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "snapshot.key")
	if _, err := LoadKeyRing(path, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadKeyRing(path, []string{"someotherkeyid"}); err == nil {
		t.Fatal("a key whose id does not match stored snapshots must be rejected")
	}
}

func TestLoadKeyRingRejectsMalformedKeyFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "snapshot.key")
	if err := os.WriteFile(path, []byte("not-hex"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadKeyRing(path, nil); err == nil {
		t.Fatal("a malformed key file must be rejected")
	}
	if err := os.WriteFile(path, []byte("aabb"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadKeyRing(path, nil); err == nil {
		t.Fatal("a short key must be rejected")
	}
}

func TestLoadKeyRingRejectsEmptyPath(t *testing.T) {
	if _, err := LoadKeyRing("", nil); err == nil {
		t.Fatal("an empty key path must fail closed")
	}
}

func TestIsEnvelopeRejectsLegacyPlaintext(t *testing.T) {
	legacy := `{"id":1,"node_id":"master","port":443,"protocol":"vless","enable":true}`
	if IsEnvelope(legacy) {
		t.Fatal("legacy plaintext must not be treated as an envelope")
	}
	if IsEnvelope("") || IsEnvelope("not json") {
		t.Fatal("invalid content must not be treated as an envelope")
	}
}

func TestEngineFailsClosedWhenSnapshotKeyUnavailable(t *testing.T) {
	env := newTestEnv(t)
	env.seedProbedInbound(1, 443)
	// A protected snapshot already exists for another key id.
	if err := env.store.SetSetting("unused", ""); err != nil {
		t.Fatal(err)
	}
	op := storage.Operation{
		OperationID: "op-legacy-key", CreatedAt: env.clock.Now(), UpdatedAt: env.clock.Now(),
		NodeID: "master", InboundID: 1, Action: ActionRotatePort, State: StateApplied,
		BeforeJSON:            `{"v":1,"alg":"AES-256-GCM","key_id":"foreignkey","nonce":"AA==","ct":"AA=="}`,
		SnapshotSchemaVersion: storage.SnapshotSchemaVersion,
		SnapshotKeyID:         "foreignkey",
		BeforeSHA256:          "x",
		BeforeRevision:        "y",
	}
	if _, err := env.store.InsertOperation(op); err != nil {
		t.Fatal(err)
	}
	// The local key file does not exist yet, so a replacement must not be
	// created while a foreign key id is referenced.
	if _, err := env.engine.Prepare(context.Background(), env.rotatePortPlan(1, 2087), "op"); err == nil {
		t.Fatal("preparation must fail closed when the snapshot key is unavailable")
	}
	if env.mcp.updateCount() != 0 {
		t.Fatal("no update may be sent when the key is unavailable")
	}
}

func TestLegacyRecordsAreNeverRollbackEligible(t *testing.T) {
	env := newTestEnv(t)
	legacy := storage.Operation{
		OperationID: "op-legacy", CreatedAt: env.clock.Now(), UpdatedAt: env.clock.Now(),
		NodeID: "master", InboundID: 1, Action: ActionRotatePort, State: StateApplied,
		BeforeJSON: `{"id":1,"port":443,"protocol":"vless","enable":true}`,
	}
	if _, err := env.store.InsertOperation(legacy); err != nil {
		t.Fatal(err)
	}
	if legacy.RollbackEligible() {
		t.Fatal("a legacy record must never be rollback eligible")
	}
	if _, err := env.engine.Rollback(context.Background(), "op-legacy", "op"); err == nil {
		t.Fatal("rolling back a legacy record must be refused")
	} else if !strings.Contains(err.Error(), CodeRollbackIneligible) {
		t.Fatalf("error = %v, want %s", err, CodeRollbackIneligible)
	}
	if env.mcp.updateCount() != 0 {
		t.Fatal("a refused rollback must not mutate")
	}
}

func TestRollbackDetectsSnapshotHashMismatch(t *testing.T) {
	env := newTestEnv(t)
	env.seedProbedInbound(1, 443)
	applied := env.prepareAndExecute(env.rotatePortPlan(1, 2087))

	// Corrupt the stored integrity hash.
	applied.BeforeSHA256 = "0000000000000000000000000000000000000000000000000000000000000000"
	if err := env.store.UpdateOperation(*applied); err != nil {
		t.Fatal(err)
	}
	if _, err := env.engine.Rollback(context.Background(), applied.OperationID, "op"); err == nil {
		t.Fatal("a snapshot hash mismatch must block restoration")
	}
}

func TestRollbackDetectsSnapshotTampering(t *testing.T) {
	env := newTestEnv(t)
	env.seedProbedInbound(1, 443)
	applied := env.prepareAndExecute(env.rotatePortPlan(1, 2087))

	var envelope Envelope
	if err := json.Unmarshal([]byte(applied.BeforeJSON), &envelope); err != nil {
		t.Fatal(err)
	}
	raw, _ := base64.StdEncoding.DecodeString(envelope.Ciphertext)
	raw[0] ^= 0xff
	envelope.Ciphertext = base64.StdEncoding.EncodeToString(raw)
	tampered, _ := json.Marshal(envelope)
	applied.BeforeJSON = string(tampered)
	if err := env.store.UpdateOperation(*applied); err != nil {
		t.Fatal(err)
	}
	if _, err := env.engine.Rollback(context.Background(), applied.OperationID, "op"); err == nil {
		t.Fatal("a tampered snapshot must block restoration")
	}
}
