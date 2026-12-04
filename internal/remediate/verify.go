package remediate

import (
	"context"
	"fmt"
	"sort"
	"strings"
)

// Verification scopes. Milestone 1 performs configuration read-back only.
//
// A successful configuration read-back does NOT prove service runtime health
// and does NOT prove end-to-end ISP performance. Those are separate verifications
// that this milestone does not claim to provide.
const (
	ScopeConfigurationReadBack = "configuration_read_back"
	ScopeServiceRuntimeHealth  = "service_runtime_health"
	ScopeEndToEndISPQuality    = "end_to_end_isp_performance"
)

// Verification reason codes.
const (
	CodeVerificationFailed  = "read_back_verification_failed"
	CodeVerificationTimeout = "verification_fetch_failed"
)

// Verification is the outcome of an independent post-apply read-back.
type Verification struct {
	// Scope is always ScopeConfigurationReadBack in this release.
	Scope string `json:"scope"`
	// Verified is true only when every intended change is present and every
	// protected field is preserved.
	Verified bool `json:"verified"`
	// ObservedRevision is the drift-detection revision of the live state.
	ObservedRevision string `json:"observed_revision,omitempty"`
	// ObservedHash is the integrity hash of the live state.
	ObservedHash string `json:"observed_hash,omitempty"`
	// Failures lists machine-readable verification failures.
	Failures []string `json:"failures,omitempty"`
}

// VerifyApplied independently re-fetches the inbound and verifies the result.
//
// It returns the observed snapshot so the caller can record the observed
// revision. A verification failure is never reported as a successful apply.
func VerifyApplied(ctx context.Context, client MCP, cfg SnapshotConfig, before *Snapshot, expectedAfter map[string]any, m Mutation) (*Snapshot, *Verification, error) {
	observed, err := FetchSnapshot(ctx, client, cfg)
	if err != nil {
		var se *SnapshotError
		if ok := asSnapshotError(err, &se); ok {
			return nil, &Verification{
				Scope:    ScopeConfigurationReadBack,
				Failures: []string{CodeVerificationTimeout + ":" + se.Code},
			}, nil
		}
		return nil, nil, err
	}
	v := verifyAgainst(before, expectedAfter, observed, m)
	return observed, v, nil
}

func asSnapshotError(err error, target **SnapshotError) bool {
	se, ok := err.(*SnapshotError)
	if ok {
		*target = se
	}
	return ok
}

// verifyAgainst compares the observed live state with the intended result.
func verifyAgainst(before *Snapshot, expectedAfter map[string]any, observed *Snapshot, m Mutation) *Verification {
	v := &Verification{
		Scope:            ScopeConfigurationReadBack,
		ObservedRevision: observed.Revision,
		ObservedHash:     observed.Hash,
	}
	fail := func(format string, args ...any) {
		v.Failures = append(v.Failures, fmt.Sprintf(format, args...))
	}

	// 1. Every intended change must be present with the intended value.
	for _, field := range ChangedFields(before.Raw, expectedAfter) {
		want := expectedAfter[field]
		got, ok := observed.Raw[field]
		if !ok {
			fail("intended_field_absent:%s", field)
			continue
		}
		if !equalJSON(want, got) {
			fail("intended_field_mismatch:%s", field)
		}
	}

	// 2. Every protected field must be preserved exactly.
	if err := AssertProtectedFieldsPreserved(before.Raw, observed.Raw); err != nil {
		v.Failures = append(v.Failures, err.Error())
	}

	// 3. Client identities and credentials must be untouched.
	if err := assertClientsPreserved(before, observed); err != nil {
		v.Failures = append(v.Failures, err.Error())
	}

	// 4. No field outside the intended change (and the documented volatile
	// counters) may differ from what was sent.
	unexpected := unexpectedDifferences(expectedAfter, observed.Raw)
	for _, field := range unexpected {
		fail("unexpected_field_change:%s", field)
	}

	// 5. The mutation itself must still be the supported one.
	if err := m.Validate(); err != nil {
		v.Failures = append(v.Failures, err.Error())
	}

	sort.Strings(v.Failures)
	v.Verified = len(v.Failures) == 0
	return v
}

// unexpectedDifferences lists fields that differ from the sent payload and are
// neither intended changes nor documented volatile counters.
func unexpectedDifferences(expected, observed map[string]any) []string {
	var out []string
	for _, field := range ChangedFields(expected, observed) {
		if isVolatile(field) {
			continue
		}
		out = append(out, field)
	}
	return out
}

// assertClientsPreserved verifies that the client record set is identical,
// including credentials and ordering-independent identity.
func assertClientsPreserved(before, observed *Snapshot) error {
	if len(before.Clients) != len(observed.Clients) {
		return snapshotErr(CodeProtectedMutation, "client record count changed: %d -> %d",
			len(before.Clients), len(observed.Clients))
	}
	beforeIDs := clientIdentities(before)
	observedIDs := clientIdentities(observed)
	if len(beforeIDs) != len(observedIDs) {
		return snapshotErr(CodeProtectedMutation, "client identity set changed")
	}
	for i := range beforeIDs {
		if beforeIDs[i] != observedIDs[i] {
			return snapshotErr(CodeProtectedMutation, "client identity changed at index %d", i)
		}
	}
	return nil
}

// clientIdentities returns a stable per-client fingerprint that includes the
// protocol credential, so a credential rotation is detected as a change.
func clientIdentities(s *Snapshot) []string {
	rule, ok := supportedProtocols[s.Protocol]
	if !ok {
		return nil
	}
	out := make([]string, 0, len(s.Clients))
	for _, c := range s.Clients {
		cred, _ := c[rule.credentialField].(string)
		email, _ := c["email"].(string)
		out = append(out, cred+"\x00"+email)
	}
	return out
}

// VerificationSummary renders a deterministic human-readable verification line.
func (v *Verification) VerificationSummary() string {
	if v == nil {
		return "verification not performed"
	}
	if v.Verified {
		return fmt.Sprintf("configuration read-back verified (scope=%s, revision=%s)", v.Scope, v.ObservedRevision)
	}
	return fmt.Sprintf("configuration read-back FAILED (scope=%s): %s", v.Scope, strings.Join(v.Failures, "; "))
}
