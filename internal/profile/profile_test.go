package profile

import (
	"errors"
	"testing"
	"time"

	"clivpn/internal/capability"
)

func TestImmutableProfileRevisionsParentLinkDigestAndRedaction(t *testing.T) {
	now := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	_, revs := FixtureExamples(now)
	r1 := revs[0]

	if r1.Status.ProductionDeployable() || StatusLabValidated.ProductionDeployable() || StatusSchemaValidated.ProductionDeployable() {
		t.Fatal("no Milestone 3 profile status may mark ProductionDeployable=true")
	}
	if err := VerifyDigest(r1); err != nil {
		t.Fatalf("expected valid fixture digest: %v", err)
	}

	// Tampered spec must fail digest verification even if label stays identical.
	tampered := r1
	tampered.Spec.Port = 19999
	if err := VerifyDigest(tampered); !errors.Is(err, ErrDigestMismatch) {
		t.Fatalf("expected ErrDigestMismatch after port tamper, got %v", err)
	}

	// Valid child revision passes lineage check; wrong/revoked/skipping parent fails.
	r2 := NewImmutableRevision(ProfileRevision{
		ProfileID: r1.ProfileID, Revision: 2, ParentRevision: 1,
		CoreFamily: r1.CoreFamily, CoreVersion: r1.CoreVersion, ClientVersion: r1.ClientVersion,
		Protocol: r1.Protocol, Transport: r1.Transport, LabEnvironment: "isolated-local",
		CreatedSource: "operator", Spec: r1.Spec,
	}, now)
	if err := ValidateParentLink(&r1, r2); err != nil {
		t.Fatalf("expected valid parent link: %v", err)
	}
	badParent := r2
	badParent.ParentRevision = 2 // cannot point to self
	if err := ValidateParentLink(&r1, badParent); !errors.Is(err, ErrInvalidParentRevision) {
		t.Fatalf("expected ErrInvalidParentRevision for self-parent, got %v", err)
	}
	if err := ValidateParentLink(nil, r2); !errors.Is(err, ErrInvalidParentRevision) {
		t.Fatalf("expected ErrInvalidParentRevision when parent missing, got %v", err)
	}
	revParent := r1
	revParent.Revoked = true
	if err := ValidateParentLink(&revParent, r2); !errors.Is(err, ErrInvalidParentRevision) {
		t.Fatalf("expected ErrInvalidParentRevision on revoked parent, got %v", err)
	}

	// Redaction scrubs inline secrets without touching valid lab-secret:// URIs.
	dirty := r1
	dirty.Spec.CredentialRef = "550e8400-e29b-41d4-a716-446655440000"
	dirty.SecretRefs = []SecretRef{{Name: "api", Ref: "bearer secretToken123456"}}
	redacted := RedactRevision(dirty)
	if redacted.Spec.CredentialRef == dirty.Spec.CredentialRef || redacted.SecretRefs[0].Ref == dirty.SecretRefs[0].Ref {
		t.Fatalf("RedactRevision leaked raw secret literals: %+v", redacted)
	}
}

func TestDeterministicValidatorChecksCapabilitiesRangesSecretsAndUnknownFields(t *testing.T) {
	now := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	reg := capability.DefaultRegistry(now)
	_, revs := FixtureExamples(now)

	// 1. Known-good operator lab fixtures pass schema validation (yet RuntimeVerified remains false).
	for _, r := range revs {
		rep := ValidateRevision(r, reg, now)
		if !rep.Valid || rep.TargetStatus != StatusSchemaValidated || rep.RuntimeVerified || rep.ProductionDeployable {
			t.Fatalf("expected clean SCHEMA_VALIDATED (runtime_verified=false) for %s, got %+v", r.ProfileID, rep)
		}
	}

	badMTU := 2000
	base := revs[0]
	cases := []struct {
		name     string
		mutate   func(*ProfileRevision)
		wantCode string
	}{
		{
			name:     "schema_version_mismatch",
			mutate:   func(r *ProfileRevision) { r.SchemaVersion = "lab-profile/v99" },
			wantCode: "schema_version_mismatch",
		},
		{
			name: "inline_production_uuid_rejected",
			mutate: func(r *ProfileRevision) {
				r.Spec.CredentialRef = "550e8400-e29b-41d4-a716-446655440000"
				r.ConfigDigest = ComputeConfigDigest(*r)
			},
			wantCode: "raw_or_non_lab_credential",
		},
		{
			name: "production_path_rejected",
			mutate: func(r *ProfileRevision) {
				r.LabEnvironment = "/etc/x-ui/x-ui.db"
				r.ConfigDigest = ComputeConfigDigest(*r)
			},
			wantCode: "production_path_forbidden",
		},
		{
			name: "unknown_fields_preserved_in_inventory_rejected_in_executable_spec",
			mutate: func(r *ProfileRevision) {
				r.Spec.ExtraFields = map[string]any{"undocumented_mtu": 1400}
				r.ConfigDigest = ComputeConfigDigest(*r)
			},
			wantCode: "unknown_field_not_supported",
		},
		{
			name: "incompatible_protocol_transport_xray_hy2",
			mutate: func(r *ProfileRevision) {
				r.Protocol = capability.ProtoHysteria2
				r.Transport = capability.TransQUIC
				up, down := 10, 20
				r.Spec.UpMbps = &up
				r.Spec.DownMbps = &down
				r.Spec.Flow = ""
				r.ConfigDigest = ComputeConfigDigest(*r)
			},
			wantCode: "capability_unsupported",
		},
		{
			name: "non_wireguard_universal_mtu_rejected",
			mutate: func(r *ProfileRevision) {
				r.Spec.WireGuardMTU = &badMTU
				r.ConfigDigest = ComputeConfigDigest(*r)
			},
			wantCode: "unsupported_field_universal_mtu",
		},
		{
			name: "mutually_exclusive_flow_with_ws",
			mutate: func(r *ProfileRevision) {
				r.Transport = capability.TransWebSocket
				r.Spec.WSPath = "/ws"
				r.ConfigDigest = ComputeConfigDigest(*r)
			},
			wantCode: "mutually_exclusive_fields",
		},
		{
			name: "missing_dependency_sni_without_tls",
			mutate: func(r *ProfileRevision) {
				r.Spec.Security = "none"
				r.Spec.Flow = ""
				r.Spec.ServerName = "lab.local.test"
				r.ConfigDigest = ComputeConfigDigest(*r)
			},
			wantCode: "missing_dependency_security",
		},
		{
			name:     "revoked_profile_rejected",
			mutate:   func(r *ProfileRevision) { r.Revoked = true },
			wantCode: "profile_revoked",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := base
			tc.mutate(&r)
			rep := ValidateRevision(r, reg, now)
			if rep.Valid || rep.ProductionDeployable {
				t.Fatalf("%s: expected invalid non-deployable profile, got %+v", tc.name, rep)
			}
			found := false
			for _, rc := range rep.ReasonCodes {
				if rc == tc.wantCode {
					found = true
					break
				}
			}
			if !found {
				t.Fatalf("%s: expected reason code %q, got %v (issues=%+v)", tc.name, tc.wantCode, rep.ReasonCodes, rep.Issues)
			}
		})
	}
}
