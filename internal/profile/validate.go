package profile

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"clivpn/internal/capability"
)

// ValidateRevision runs strict deterministic schema and semantic validation over
// an immutable laboratory profile revision against the capability registry.
// It never mutates rev, never invents defaults for unsafe fields, and always
// reports RuntimeVerified=false and ProductionDeployable=false.
func ValidateRevision(rev ProfileRevision, reg *capability.Registry, now time.Time) ValidationReport {
	rep := ValidationReport{
		ProfileID:            rev.ProfileID,
		Revision:             rev.Revision,
		Valid:                true,
		TargetStatus:         StatusSchemaValidated,
		RuntimeVerified:      false,
		ProductionDeployable: false,
		CapabilityState:      capability.StateUnknown,
		EvaluatedAt:          now.UTC(),
	}

	addIssue := func(code, field, sev, msg string) {
		rep.Issues = append(rep.Issues, ValidationIssue{
			Code: code, Field: field, Severity: sev, Message: msg,
		})
		if sev == "error" {
			rep.Valid = false
			rep.ReasonCodes = append(rep.ReasonCodes, code)
		}
	}

	if strings.TrimSpace(rev.ProfileID) == "" {
		addIssue("missing_profile_id", "profile_id", "error", "profile_id is required")
	}
	if rev.Revision <= 0 {
		addIssue("invalid_revision", "revision", "error", "revision must be >= 1")
	}
	if rev.ParentRevision < 0 || (rev.Revision > 0 && rev.ParentRevision >= rev.Revision) {
		addIssue("invalid_parent_revision", "parent_revision", "error", "parent_revision must be < revision")
	}
	if rev.Revoked || rev.Status == StatusRevoked {
		rep.Valid = false
		rep.TargetStatus = StatusRevoked
		addIssue("profile_revoked", "status", "error", "revoked profile revisions cannot be validated or run")
		return rep
	}
	if rev.Status == StatusStale {
		addIssue("profile_stale", "status", "error", "stale profile revision must be renewed before laboratory run")
	}
	if rev.SchemaVersion != ProfileSchemaVersion {
		addIssue("schema_version_mismatch", "schema_version", "error",
			fmt.Sprintf("unsupported schema_version %q, want %q", rev.SchemaVersion, ProfileSchemaVersion))
	}

	if err := VerifyDigest(rev); err != nil {
		addIssue("digest_mismatch", "config_digest", "error", err.Error())
	} else {
		rep.DigestVerified = true
	}

	// Secret reference & production path hygiene checks.
	if strings.TrimSpace(rev.Spec.CredentialRef) == "" {
		addIssue("missing_credential_ref", "spec.credential_ref", "error", "dedicated laboratory credential reference is required")
	} else if !strings.HasPrefix(rev.Spec.CredentialRef, "lab-secret://") {
		addIssue("raw_or_non_lab_credential", "spec.credential_ref", "error",
			"credential_ref must use symbolic lab-secret:// reference; inline or production secrets are forbidden")
	} else if HasRawCredentialLiteral(rev.Spec.CredentialRef) {
		addIssue("raw_credential_literal_detected", "spec.credential_ref", "error", "raw secret material detected inside credential_ref")
	}
	for i, sr := range rev.SecretRefs {
		if !strings.HasPrefix(sr.Ref, "lab-secret://") || HasRawCredentialLiteral(sr.Ref) {
			addIssue("raw_or_non_lab_secret_ref", fmt.Sprintf("secret_refs[%d]", i), "error",
				"secret_refs must point exclusively to lab-secret:// credentials without raw literals")
		}
	}
	for _, s := range []string{rev.LabEnvironment, rev.Spec.ServerName, rev.Spec.WSPath, rev.Spec.XHTTPPath} {
		if IsForbiddenProductionPath(s) {
			addIssue("production_path_forbidden", "spec", "error", "reference to production host path is forbidden in laboratory profiles")
		}
		if HasRawCredentialLiteral(s) {
			addIssue("raw_credential_in_field", "spec", "error", "unexpected token/UUID/key literal inside laboratory config field")
		}
	}

	// Preserve unknown fields in read-only inventory, but strictly forbid them in
	// validated executable laboratory configs.
	for k := range rev.Spec.ExtraFields {
		rep.UnknownFieldsFound = append(rep.UnknownFieldsFound, k)
		addIssue("unknown_field_not_supported", "spec.extra_fields."+k, "error",
			fmt.Sprintf("unrecognized field %q cannot enter validated executable lab config", k))
	}
	sort.Strings(rep.UnknownFieldsFound)

	// Capability compatibility evaluation against versioned registry.
	if reg == nil {
		rep.CapabilityState = capability.StateUnknown
		addIssue("capability_registry_unavailable", "capability", "error", "capability registry is required")
		rep.TargetStatus = StatusIncompatible
		return rep
	}

	eval := reg.Evaluate(capability.EvaluationQuery{
		CoreFamily:    rev.CoreFamily,
		CoreVersion:   rev.CoreVersion,
		ClientVersion: rev.ClientVersion,
		Protocol:      rev.Protocol,
		Transport:     rev.Transport,
	}, now)
	rep.CapabilityState = eval.EffectiveState

	switch eval.EffectiveState {
	case capability.StateUnknown:
		addIssue("capability_unknown_fail_closed", "capability", "error",
			fmt.Sprintf("%s is UNKNOWN and fails closed (%s)", eval.CapabilityID, strings.Join(eval.ReasonCodes, ",")))
	case capability.StateUnsupported:
		addIssue("capability_unsupported", "capability", "error",
			fmt.Sprintf("%s is UNSUPPORTED (%s)", eval.CapabilityID, strings.Join(eval.ReasonCodes, ",")))
	case capability.StateConflictingEvidence:
		addIssue("capability_conflicting_evidence", "capability", "error",
			fmt.Sprintf("%s has conflicting capability evidence", eval.CapabilityID))
	case capability.StateDeprecated:
		addIssue("capability_deprecated", "capability", "warning",
			fmt.Sprintf("%s is deprecated (%s)", eval.CapabilityID, strings.Join(eval.Limitations, "; ")))
	case capability.StateRequiresValidation:
		// Expected before a profile is executed inside the isolated lab!
		addIssue("requires_lab_runtime_verification", "capability", "warning",
			"specification/capability requires bounded laboratory runtime validation before trusting compatibility")
	}

	// Numeric range, required fields, mutual exclusion, dependency, and security checks.
	if rev.Spec.Port < 1 || rev.Spec.Port > 65535 {
		addIssue("port_out_of_range", "spec.port", "error", "port must be within [1, 65535]")
	}

	proto := capability.NormalizeProtocol(string(rev.Protocol))
	trans := capability.NormalizeTransport(string(rev.Transport))
	sec := strings.ToLower(strings.TrimSpace(rev.Spec.Security))
	switch sec {
	case "none", "tls", "reality":
	case "":
		addIssue("missing_security_mode", "spec.security", "error", "spec.security must be specified (none|tls|reality)")
	default:
		addIssue("invalid_security_mode", "spec.security", "error", fmt.Sprintf("unsupported security %q", rev.Spec.Security))
	}

	if (proto == capability.ProtoTrojan || proto == capability.ProtoHysteria2) && sec == "none" {
		addIssue("security_required_for_protocol", "spec.security", "error",
			fmt.Sprintf("%s requires tls or reality security", proto))
	}
	if strings.TrimSpace(rev.Spec.ServerName) != "" && sec == "none" {
		addIssue("missing_dependency_security", "spec.server_name", "error",
			"server_name requires tls or reality security")
	}

	if rev.Spec.Flow != "" {
		if proto != capability.ProtoVLESS || trans != capability.TransTCP {
			addIssue("unsupported_flow_combination", "spec.flow", "error",
				"flow is valid only for VLESS over TCP")
		}
		if sec != "tls" && sec != "reality" {
			addIssue("missing_dependency_security_for_flow", "spec.flow", "error",
				"xtls-rprx-vision flow requires tls or reality security")
		}
		if rev.Spec.Flow != "xtls-rprx-vision" {
			addIssue("unsupported_flow_value", "spec.flow", "error", fmt.Sprintf("unsupported flow %q", rev.Spec.Flow))
		}
		if rev.Spec.WSPath != "" || rev.Spec.GRPCServiceName != "" || rev.Spec.HTTPUpgradePath != "" || rev.Spec.XHTTPPath != "" {
			addIssue("mutually_exclusive_fields", "spec.flow", "error",
				"flow cannot be combined with ws_path, grpc_service_name, httpupgrade_path, or xhttp_path")
		}
	}

	switch trans {
	case capability.TransgRPC:
		if strings.TrimSpace(rev.Spec.GRPCServiceName) == "" {
			addIssue("missing_required_field_grpc_service_name", "spec.grpc_service_name", "error",
				"grpc_service_name is required for gRPC transport")
		}
	case capability.TransXHTTP:
		if strings.TrimSpace(rev.Spec.XHTTPPath) == "" {
			addIssue("missing_required_field_xhttp_path", "spec.xhttp_path", "error",
				"xhttp_path is required for XHTTP transport")
		}
		if rev.Spec.XHTTPMode != "" {
			switch rev.Spec.XHTTPMode {
			case "auto", "packet-up", "stream-up", "stream-one":
			default:
				addIssue("invalid_xhttp_mode", "spec.xhttp_mode", "error", fmt.Sprintf("unsupported xhttp_mode %q", rev.Spec.XHTTPMode))
			}
		}
	}

	if rev.Spec.AlterID != nil {
		if proto != capability.ProtoVMess {
			addIssue("unsupported_field_alter_id", "spec.alter_id", "error", "alter_id applies only to VMess")
		} else {
			addIssue("deprecated_field_alter_id", "spec.alter_id", "warning", "alter_id is deprecated; AEAD VMess uses alter_id=0")
			if *rev.Spec.AlterID != 0 {
				addIssue("alter_id_out_of_range", "spec.alter_id", "error", "legacy non-zero alter_id is unsafe and unsupported")
			}
		}
	}

	if proto == capability.ProtoShadowsocks {
		switch rev.Spec.Cipher {
		case "2022-blake3-aes-128-gcm", "2022-blake3-aes-256-gcm", "aes-256-gcm", "chacha20-ietf-poly1305":
		default:
			addIssue("invalid_or_missing_shadowsocks_cipher", "spec.cipher", "error", "supported AEAD Shadowsocks cipher is required")
		}
	}

	if proto == capability.ProtoWireGuard {
		if rev.Spec.WireGuardMTU == nil {
			addIssue("missing_required_field_wireguard_mtu", "spec.wireguard_mtu", "error", "wireguard_mtu is required for WireGuard")
		} else if *rev.Spec.WireGuardMTU < 1280 || *rev.Spec.WireGuardMTU > 1500 {
			addIssue("wireguard_mtu_out_of_range", "spec.wireguard_mtu", "error", "wireguard_mtu must be within [1280, 1500] bytes")
		}
	} else if rev.Spec.WireGuardMTU != nil {
		addIssue("unsupported_field_universal_mtu", "spec.wireguard_mtu", "error",
			"non-WireGuard proxy protocols do not define a universal inbound MTU field")
	}

	if proto == capability.ProtoHysteria2 {
		if rev.Spec.UpMbps == nil || *rev.Spec.UpMbps < 1 || *rev.Spec.UpMbps > 10000 {
			addIssue("invalid_hysteria2_up_mbps", "spec.up_mbps", "error", "up_mbps must be within [1, 10000] Mbps")
		}
		if rev.Spec.DownMbps == nil || *rev.Spec.DownMbps < 1 || *rev.Spec.DownMbps > 10000 {
			addIssue("invalid_hysteria2_down_mbps", "spec.down_mbps", "error", "down_mbps must be within [1, 10000] Mbps")
		}
	}

	if !rep.Valid {
		if eval.EffectiveState == capability.StateUnknown ||
			eval.EffectiveState == capability.StateUnsupported ||
			eval.EffectiveState == capability.StateConflictingEvidence {
			rep.TargetStatus = StatusIncompatible
		} else {
			rep.TargetStatus = StatusValidationFailed
		}
	}
	return rep
}
