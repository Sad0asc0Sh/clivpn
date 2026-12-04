package remediate

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"clivpn/internal/storage"
)

func TestVerifyAgainstAcceptsFullyValidUpdate(t *testing.T) {
	before := mustSnapshot(t, validInbound(1, 443, true))
	m := Mutation{Action: ActionRotatePort, Port: intPtr(2087)}
	expected, err := m.Apply(before)
	if err != nil {
		t.Fatal(err)
	}
	observed := mustSnapshot(t, expected)
	v := verifyAgainst(before, expected, observed, m)
	if !v.Verified {
		t.Fatalf("a fully valid update must verify: %v", v.Failures)
	}
	if v.Scope != ScopeConfigurationReadBack {
		t.Fatalf("scope = %q", v.Scope)
	}
	if v.ObservedRevision == "" {
		t.Fatal("verification must record the observed revision")
	}
}

func TestVerifyAgainstDetectsSilentPartialWrite(t *testing.T) {
	before := mustSnapshot(t, validInbound(1, 443, true))
	m := Mutation{Action: ActionRotatePort, Port: intPtr(2087)}
	expected, _ := m.Apply(before)

	// The server accepted the request but did not change the port.
	observed := mustSnapshot(t, validInbound(1, 443, true))
	v := verifyAgainst(before, expected, observed, m)
	if v.Verified {
		t.Fatal("a silent partial write must fail verification")
	}
	if !hasFailurePrefix(v.Failures, "intended_field_mismatch:port") {
		t.Fatalf("failures = %v", v.Failures)
	}
}

func TestVerifyAgainstDetectsUnexpectedClientMutation(t *testing.T) {
	before := mustSnapshot(t, validInbound(1, 443, true))
	m := Mutation{Action: ActionRotatePort, Port: intPtr(2087)}
	expected, _ := m.Apply(before)

	tampered := deepCopyMap(expected)
	tampered["settings"].(map[string]any)["clients"] = []any{
		map[string]any{"id": "11111111-2222-3333-4444-555555555555", "email": "a@example.com"},
	}
	observed := mustSnapshot(t, tampered)
	v := verifyAgainst(before, expected, observed, m)
	if v.Verified {
		t.Fatal("an unexpected client mutation must fail verification")
	}
	if !hasFailureContaining(v.Failures, "client") {
		t.Fatalf("failures = %v", v.Failures)
	}
}

func TestVerifyAgainstDetectsCredentialRotation(t *testing.T) {
	before := mustSnapshot(t, validInbound(1, 443, true))
	m := Mutation{Action: ActionRotatePort, Port: intPtr(2087)}
	expected, _ := m.Apply(before)

	rotated := deepCopyMap(expected)
	rotated["settings"].(map[string]any)["clients"] = []any{
		map[string]any{"id": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee", "email": "a@example.com"},
		map[string]any{"id": "66666666-7777-8888-9999-000000000000", "email": "b@example.com"},
	}
	observed := mustSnapshot(t, rotated)
	v := verifyAgainst(before, expected, observed, m)
	if v.Verified {
		t.Fatal("a credential rotation must fail verification")
	}
}

func TestVerifyAgainstDetectsIncorrectNestedSettings(t *testing.T) {
	before := mustSnapshot(t, validInbound(1, 443, true))
	m := Mutation{Action: ActionRotatePort, Port: intPtr(2087)}
	expected, _ := m.Apply(before)

	tampered := deepCopyMap(expected)
	tampered["streamSettings"].(map[string]any)["realitySettings"].(map[string]any)["dest"] = "evil.example:443"
	observed := mustSnapshot(t, tampered)
	v := verifyAgainst(before, expected, observed, m)
	if v.Verified {
		t.Fatal("an unexpected nested settings change must fail verification")
	}
}

func TestVerifyAgainstDetectsExternalAdministrativeDrift(t *testing.T) {
	before := mustSnapshot(t, validInbound(1, 443, true))
	m := Mutation{Action: ActionRotatePort, Port: intPtr(2087)}
	expected, _ := m.Apply(before)

	drifted := deepCopyMap(expected)
	drifted["remark"] = "changed by another administrator"
	observed := mustSnapshot(t, drifted)
	v := verifyAgainst(before, expected, observed, m)
	if v.Verified {
		t.Fatal("external administrative drift must fail verification")
	}
	if !hasFailurePrefix(v.Failures, "unexpected_field_change:remark") {
		t.Fatalf("failures = %v", v.Failures)
	}
}

func TestVerifyAgainstIgnoresOnlyDocumentedVolatileCounters(t *testing.T) {
	before := mustSnapshot(t, validInbound(1, 443, true))
	m := Mutation{Action: ActionRotatePort, Port: intPtr(2087)}
	expected, _ := m.Apply(before)

	withCounters := deepCopyMap(expected)
	withCounters["up"] = 999999
	withCounters["down"] = 888888
	observed := mustSnapshot(t, withCounters)
	v := verifyAgainst(before, expected, observed, m)
	if !v.Verified {
		t.Fatalf("documented volatile counters must not fail verification: %v", v.Failures)
	}
}

func TestVerifyAppliedReportsFetchFailureWithoutClaimingSuccess(t *testing.T) {
	env := newTestEnv(t)
	before := mustSnapshot(t, validInbound(1, 443, true))
	m := Mutation{Action: ActionRotatePort, Port: intPtr(2087)}
	expected, _ := m.Apply(before)

	env.mcp.getErr = context.DeadlineExceeded
	_, v, err := VerifyApplied(context.Background(), env.mcp, env.engine.snapshotConfig("master", 1), before, expected, m)
	if err != nil {
		t.Fatalf("a fetch failure must be reported in the verification, not as an error: %v", err)
	}
	if v == nil || v.Verified {
		t.Fatal("a verification fetch failure must never verify")
	}
	if !hasFailurePrefix(v.Failures, CodeVerificationTimeout) {
		t.Fatalf("failures = %v", v.Failures)
	}
}

func TestAppliedIsImpossibleBeforeVerificationSucceeds(t *testing.T) {
	env := newTestEnv(t)
	env.seedProbedInbound(1, 443)
	op, err := env.engine.Prepare(context.Background(), env.rotatePortPlan(1, 2087), "op")
	if err != nil {
		t.Fatal(err)
	}

	// The update is accepted but silently does nothing.
	env.mcp.updateHook = func(args map[string]any) (map[string]any, error) {
		return validInbound(1, 443, true), nil
	}
	result, execErr := env.engine.Execute(context.Background(), op.OperationID, "op")
	if execErr == nil {
		t.Fatal("a silently unchanged inbound must not be reported as applied")
	}
	if result.State == StateApplied {
		t.Fatalf("applied must be impossible without verification: state=%q", result.State)
	}
	stored, err := env.store.OperationByID(op.OperationID)
	if err != nil {
		t.Fatal(err)
	}
	if stored.State == StateApplied {
		t.Fatal("persisted state must not be applied")
	}
	if stored.VerifiedAt.IsZero() == false && stored.State == StateApplied {
		t.Fatal("verification timestamp must not accompany a non-applied state")
	}
}

func TestToolLevelFailureDespiteTransportSuccessIsDetected(t *testing.T) {
	env := newTestEnv(t)
	env.seedProbedInbound(1, 443)
	op, err := env.engine.Prepare(context.Background(), env.rotatePortPlan(1, 2087), "op")
	if err != nil {
		t.Fatal(err)
	}
	env.mcp.updateToolErr = true
	result, execErr := env.engine.Execute(context.Background(), op.OperationID, "op")
	if execErr == nil {
		t.Fatal("a tool-level failure must not be reported as success")
	}
	if result.State == StateApplied {
		t.Fatalf("state = %q", result.State)
	}
	if result.State != StateAborted {
		t.Fatalf("an unchanged live state must resolve to aborted, got %q", result.State)
	}
	if result.ErrorCode != CodeNoRemoteChange {
		t.Fatalf("error code = %q", result.ErrorCode)
	}
}

func TestAmbiguousTimeoutWithSuccessfulRemoteWriteIsReconciled(t *testing.T) {
	env := newTestEnv(t)
	env.seedProbedInbound(1, 443)
	op, err := env.engine.Prepare(context.Background(), env.rotatePortPlan(1, 2087), "op")
	if err != nil {
		t.Fatal(err)
	}
	// The remote write succeeds, but the client sees a timeout. The hook runs
	// while the fake already holds its mutex, so it must not re-acquire it.
	env.mcp.updateHook = func(args map[string]any) (map[string]any, error) {
		env.mcp.current = deepCopyMap(args)
		return nil, context.DeadlineExceeded
	}
	result, execErr := env.engine.Execute(context.Background(), op.OperationID, "op")
	if execErr != nil {
		t.Fatalf("a successful remote write must reconcile to applied: %v", execErr)
	}
	if result.State != StateApplied {
		t.Fatalf("state = %q, want applied", result.State)
	}
	if result.VerifiedAt.IsZero() {
		t.Fatal("reconciled apply must record verification")
	}
}

func TestAmbiguousTimeoutWithoutRemoteWriteIsNotRetried(t *testing.T) {
	env := newTestEnv(t)
	env.seedProbedInbound(1, 443)
	op, err := env.engine.Prepare(context.Background(), env.rotatePortPlan(1, 2087), "op")
	if err != nil {
		t.Fatal(err)
	}
	env.mcp.failUpdates = 1
	result, execErr := env.engine.Execute(context.Background(), op.OperationID, "op")
	if execErr == nil {
		t.Fatal("an unapplied mutation must not be reported as applied")
	}
	if result.State == StateApplied {
		t.Fatalf("state = %q", result.State)
	}
	// Exactly one update attempt: a timeout must never trigger a blind retry.
	if got := env.mcp.updateCount(); got != 1 {
		t.Fatalf("update attempts = %d, want exactly 1 (no blind retry)", got)
	}
	if result.State != StateAborted {
		t.Fatalf("state = %q, want aborted after reconciliation proved no change", result.State)
	}
}

func TestDriftBetweenPreparationAndExecutionAborts(t *testing.T) {
	env := newTestEnv(t)
	env.seedProbedInbound(1, 443)
	op, err := env.engine.Prepare(context.Background(), env.rotatePortPlan(1, 2087), "op")
	if err != nil {
		t.Fatal(err)
	}
	// Another administrator changes the inbound after preparation.
	drifted := validInbound(1, 443, true)
	drifted["remark"] = "changed by another administrator"
	env.mcp.setCurrent(drifted)

	result, execErr := env.engine.Execute(context.Background(), op.OperationID, "op")
	if execErr == nil {
		t.Fatal("drift must abort the operation")
	}
	if result.State != StateConflictDetected {
		t.Fatalf("state = %q, want conflict_detected", result.State)
	}
	if env.mcp.updateCount() != 0 {
		t.Fatal("a drifted operation must not overwrite the live configuration")
	}
	if !IsBlocking(result.State) {
		t.Fatal("a conflict must block further mutations on the inbound")
	}
	if _, err := env.engine.Prepare(context.Background(), env.rotatePortPlan(1, 2087), "op"); err == nil {
		t.Fatal("a blocked inbound must reject new preparations")
	}
	if _, err := env.engine.ClearBlock(context.Background(), op.OperationID, "op"); err != nil {
		t.Fatalf("ClearBlock: %v", err)
	}
	if _, err := env.engine.Prepare(context.Background(), env.rotatePortPlan(1, 2087), "op"); err != nil {
		t.Fatalf("after clearing the block a fresh preparation must be possible: %v", err)
	}
}

func TestVerificationSummaryStatesScope(t *testing.T) {
	v := &Verification{Scope: ScopeConfigurationReadBack, Verified: true, ObservedRevision: "rev"}
	if !strings.Contains(v.VerificationSummary(), ScopeConfigurationReadBack) {
		t.Fatalf("summary = %q", v.VerificationSummary())
	}
	failed := &Verification{Scope: ScopeConfigurationReadBack, Failures: []string{"intended_field_mismatch:port"}}
	if !strings.Contains(failed.VerificationSummary(), "FAILED") {
		t.Fatalf("summary = %q", failed.VerificationSummary())
	}
	var nilV *Verification
	if nilV.VerificationSummary() == "" {
		t.Fatal("nil verification must still render")
	}
}

func TestVerificationNeverClaimsRuntimeOrISPQuality(t *testing.T) {
	// The three verification scopes are distinct; this milestone only performs
	// configuration read-back.
	if ScopeConfigurationReadBack == ScopeServiceRuntimeHealth ||
		ScopeConfigurationReadBack == ScopeEndToEndISPQuality {
		t.Fatal("verification scopes must be distinct")
	}
	env := newTestEnv(t)
	env.seedProbedInbound(1, 443)
	applied := env.prepareAndExecute(env.rotatePortPlan(1, 2087))
	report, err := env.engine.Report(applied.OperationID)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(report.VerificationStatus, ScopeConfigurationReadBack) {
		t.Fatalf("verification status = %q", report.VerificationStatus)
	}
	if !strings.Contains(report.VerificationStatus, "does not prove") {
		t.Fatalf("verification status must state the limitation: %q", report.VerificationStatus)
	}
}

func TestOperationStoresProtectedSnapshotsOnly(t *testing.T) {
	env := newTestEnv(t)
	env.seedProbedInbound(1, 443)
	op, err := env.engine.Prepare(context.Background(), env.rotatePortPlan(1, 2087), "op")
	if err != nil {
		t.Fatal(err)
	}
	for name, raw := range map[string]string{"before": op.BeforeJSON, "after": op.AfterJSON} {
		if !IsEnvelope(raw) {
			t.Fatalf("%s snapshot must be an envelope", name)
		}
		var probe map[string]any
		if err := json.Unmarshal([]byte(raw), &probe); err != nil {
			t.Fatalf("%s envelope must be JSON: %v", name, err)
		}
		if _, ok := probe["settings"]; ok {
			t.Fatalf("%s envelope leaked plaintext configuration", name)
		}
	}
	if op.SnapshotKeyID == "" {
		t.Fatal("operation must record the snapshot key id")
	}
	if op.SnapshotSchemaVersion != storage.SnapshotSchemaVersion {
		t.Fatalf("schema = %d", op.SnapshotSchemaVersion)
	}
}

func hasFailurePrefix(failures []string, prefix string) bool {
	for _, f := range failures {
		if strings.HasPrefix(f, prefix) {
			return true
		}
	}
	return false
}

func hasFailureContaining(failures []string, needle string) bool {
	for _, f := range failures {
		if strings.Contains(f, needle) {
			return true
		}
	}
	return false
}
