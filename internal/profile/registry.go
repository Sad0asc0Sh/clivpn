package profile

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"clivpn/internal/capability"
)

var (
	ErrDigestMismatch        = errors.New("profile config_digest mismatch")
	ErrImmutableRevision     = errors.New("profile revision is immutable")
	ErrInvalidParentRevision = errors.New("invalid parent revision link")
)

var (
	uuidLiteralRe  = regexp.MustCompile(`\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b`)
	pemLiteralRe   = regexp.MustCompile(`-----BEGIN [A-Z ]+-----`)
	tokenLiteralRe = regexp.MustCompile(`(?i)(?:bearer\s+[A-Za-z0-9._\-]+|sk-[A-Za-z0-9\-_]{8,}|clivpn_ba_[A-Za-z0-9\-_]+|password\s*[:=]\s*\S+)`)
	ipv4LiteralRe  = regexp.MustCompile(`\b\d{1,3}(?:\.\d{1,3}){3}\b`)
)

var forbiddenProdPrefixes = []string{
	"/etc/clivpn",
	"/var/lib/clivpn",
	"/etc/x-ui",
	"/usr/local/x-ui",
	"/var/run/docker.sock",
	"/run/docker.sock",
}

// HasRawCredentialLiteral reports whether s contains UUIDs, private keys, API
// tokens, or bearer secrets that must never enter laboratory profile fields.
func HasRawCredentialLiteral(s string) bool {
	t := strings.TrimSpace(s)
	if t == "" {
		return false
	}
	return uuidLiteralRe.MatchString(t) || pemLiteralRe.MatchString(t) || tokenLiteralRe.MatchString(t)
}

// IsForbiddenProductionPath reports whether s references a production host path.
func IsForbiddenProductionPath(s string) bool {
	l := strings.ToLower(strings.TrimSpace(s))
	for _, p := range forbiddenProdPrefixes {
		if strings.Contains(l, p) {
			return true
		}
	}
	return false
}

func scrubCredentialString(s string) string {
	s = pemLiteralRe.ReplaceAllString(s, "[redacted-key]")
	s = tokenLiteralRe.ReplaceAllString(s, "[redacted-secret]")
	s = uuidLiteralRe.ReplaceAllString(s, "[redacted-uuid]")
	s = ipv4LiteralRe.ReplaceAllString(s, "[redacted-ip]")
	return s
}

// ComputeConfigDigest computes a deterministic SHA-256 hex digest over all
// immutable configuration and identity fields of rev (excluding mutable display
// label, status, and ConfigDigest itself).
func ComputeConfigDigest(rev ProfileRevision) string {
	canonical := struct {
		ProfileID              string                     `json:"profile_id"`
		Revision               int                        `json:"revision"`
		ParentRevision         int                        `json:"parent_revision"`
		CoreFamily             capability.CoreFamily      `json:"core_family"`
		CoreVersion            string                     `json:"core_version"`
		ClientVersion          string                     `json:"client_version,omitempty"`
		Protocol               capability.ProtocolFamily  `json:"protocol"`
		Transport              capability.TransportFamily `json:"transport"`
		SchemaVersion          string                     `json:"schema_version"`
		LabEnvironment         string                     `json:"lab_environment"`
		CapabilityRequirements []string                   `json:"capability_requirements,omitempty"`
		SecretRefs             []SecretRef                `json:"secret_refs,omitempty"`
		Spec                   ConfigSpec                 `json:"spec"`
	}{
		ProfileID:              rev.ProfileID,
		Revision:               rev.Revision,
		ParentRevision:         rev.ParentRevision,
		CoreFamily:             capability.NormalizeCore(string(rev.CoreFamily)),
		CoreVersion:            strings.TrimSpace(rev.CoreVersion),
		ClientVersion:          strings.TrimSpace(rev.ClientVersion),
		Protocol:               capability.NormalizeProtocol(string(rev.Protocol)),
		Transport:              capability.NormalizeTransport(string(rev.Transport)),
		SchemaVersion:          strings.TrimSpace(rev.SchemaVersion),
		LabEnvironment:         strings.TrimSpace(rev.LabEnvironment),
		CapabilityRequirements: rev.CapabilityRequirements,
		SecretRefs:             rev.SecretRefs,
		Spec:                   rev.Spec,
	}
	raw, err := json.Marshal(canonical)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

// VerifyDigest checks that rev carries a valid canonical SHA-256 digest matching
// its immutable content.
func VerifyDigest(rev ProfileRevision) error {
	if strings.TrimSpace(rev.ConfigDigest) == "" {
		return fmt.Errorf("%w: empty config_digest", ErrDigestMismatch)
	}
	expected := ComputeConfigDigest(rev)
	if !strings.EqualFold(strings.TrimSpace(rev.ConfigDigest), expected) {
		return fmt.Errorf("%w: expected %s got %s", ErrDigestMismatch, expected, rev.ConfigDigest)
	}
	return nil
}

// ValidateParentLink validates immutable revision lineage between an existing
// parent revision (if any) and a newly derived child revision.
func ValidateParentLink(parent *ProfileRevision, child ProfileRevision) error {
	if child.Revision <= 0 {
		return fmt.Errorf("%w: revision must be >= 1, got %d", ErrInvalidParentRevision, child.Revision)
	}
	if child.ParentRevision < 0 || child.ParentRevision >= child.Revision {
		return fmt.Errorf("%w: parent_revision %d must be in [0, %d)", ErrInvalidParentRevision, child.ParentRevision, child.Revision)
	}
	if child.ParentRevision == 0 {
		return nil
	}
	if parent == nil {
		return fmt.Errorf("%w: parent_revision %d referenced without existing parent record", ErrInvalidParentRevision, child.ParentRevision)
	}
	if parent.ProfileID != child.ProfileID {
		return fmt.Errorf("%w: parent profile_id %q != child %q", ErrInvalidParentRevision, parent.ProfileID, child.ProfileID)
	}
	if parent.Revision != child.ParentRevision {
		return fmt.Errorf("%w: expected parent revision %d, got %d", ErrInvalidParentRevision, child.ParentRevision, parent.Revision)
	}
	if parent.Revoked || parent.Status == StatusRevoked {
		return fmt.Errorf("%w: cannot branch from revoked parent revision %d", ErrInvalidParentRevision, parent.Revision)
	}
	return nil
}

// RedactRevision returns a sanitized copy safe for reporting, logs, and AI
// advisory payloads with no raw credentials, keys, or sensitive literals.
func RedactRevision(rev ProfileRevision) ProfileRevision {
	out := rev
	if strings.TrimSpace(out.Spec.CredentialRef) != "" && !strings.HasPrefix(out.Spec.CredentialRef, "lab-secret://") {
		out.Spec.CredentialRef = "[redacted-secret-ref]"
	} else {
		out.Spec.CredentialRef = scrubCredentialString(out.Spec.CredentialRef)
	}
	out.Spec.ServerName = scrubCredentialString(out.Spec.ServerName)
	out.LabEnvironment = scrubCredentialString(out.LabEnvironment)
	if len(rev.SecretRefs) > 0 {
		out.SecretRefs = make([]SecretRef, len(rev.SecretRefs))
		for i, sr := range rev.SecretRefs {
			ref := sr.Ref
			if !strings.HasPrefix(ref, "lab-secret://") {
				ref = "[redacted-secret-ref]"
			} else {
				ref = scrubCredentialString(ref)
			}
			out.SecretRefs[i] = SecretRef{Name: sr.Name, Ref: ref}
		}
	}
	if len(rev.Spec.ExtraFields) > 0 {
		clean := make(map[string]any, len(rev.Spec.ExtraFields))
		for k, v := range rev.Spec.ExtraFields {
			if sv, ok := v.(string); ok {
				clean[k] = scrubCredentialString(sv)
			} else {
				clean[k] = v
			}
		}
		out.Spec.ExtraFields = clean
	}
	return out
}

// NewImmutableRevision constructs a stamped ProfileRevision starting in DRAFT
// status with a deterministic canonical SHA-256 digest.
func NewImmutableRevision(rev ProfileRevision, now time.Time) ProfileRevision {
	rev.CoreFamily = capability.NormalizeCore(string(rev.CoreFamily))
	rev.Protocol = capability.NormalizeProtocol(string(rev.Protocol))
	rev.Transport = capability.NormalizeTransport(string(rev.Transport))
	if rev.SchemaVersion == "" {
		rev.SchemaVersion = ProfileSchemaVersion
	}
	if rev.Status == "" {
		rev.Status = StatusDraft
	}
	if rev.CreatedAt.IsZero() {
		rev.CreatedAt = now.UTC()
	}
	if rev.Revision <= 0 {
		rev.Revision = 1
	}
	capID := capability.CapabilityIDFor(rev.CoreFamily, rev.Protocol, rev.Transport)
	if len(rev.CapabilityRequirements) == 0 {
		rev.CapabilityRequirements = []string{capID}
	}
	rev.ConfigDigest = ComputeConfigDigest(rev)
	return rev
}

// FixtureExamples returns known-valid operator laboratory fixtures using strictly
// isolated lab secret references and zero production data or ISP tuning presets.
func FixtureExamples(now time.Time) ([]Profile, []ProfileRevision) {
	p1 := Profile{
		ProfileID: "prof-lab-vless-tcp-tls", Label: "Lab VLESS/TCP/TLS Fixture",
		CoreFamily: capability.CoreXray, Protocol: capability.ProtoVLESS, Transport: capability.TransTCP,
		CurrentRevision: 1, Status: StatusDraft, CreatedBy: "operator-fixture", CreatedAt: now, UpdatedAt: now,
	}
	r1 := NewImmutableRevision(ProfileRevision{
		ProfileID:      p1.ProfileID,
		Revision:       1,
		Label:          p1.Label,
		CoreFamily:     capability.CoreXray,
		CoreVersion:    "1.8.24",
		ClientVersion:  "1.8.24",
		Protocol:       capability.ProtoVLESS,
		Transport:      capability.TransTCP,
		LabEnvironment: "isolated-local",
		CreatedSource:  "operator_lab_fixture",
		SecretRefs:     []SecretRef{{Name: "test_client_id", Ref: "lab-secret://lab/vless-tcp/client-1"}},
		Spec: ConfigSpec{
			Port:          18443,
			Security:      "tls",
			ServerName:    "lab.local.test",
			CredentialRef: "lab-secret://lab/vless-tcp/client-1",
			Flow:          "xtls-rprx-vision",
		},
	}, now)

	p2 := Profile{
		ProfileID: "prof-lab-vless-xhttp-reality", Label: "Lab VLESS/XHTTP/Reality Fixture",
		CoreFamily: capability.CoreXray, Protocol: capability.ProtoVLESS, Transport: capability.TransXHTTP,
		CurrentRevision: 1, Status: StatusDraft, CreatedBy: "operator-fixture", CreatedAt: now, UpdatedAt: now,
	}
	r2 := NewImmutableRevision(ProfileRevision{
		ProfileID:      p2.ProfileID,
		Revision:       1,
		Label:          p2.Label,
		CoreFamily:     capability.CoreXray,
		CoreVersion:    "1.8.24",
		ClientVersion:  "1.8.24",
		Protocol:       capability.ProtoVLESS,
		Transport:      capability.TransXHTTP,
		LabEnvironment: "isolated-local",
		CreatedSource:  "operator_lab_fixture",
		SecretRefs:     []SecretRef{{Name: "test_client_id", Ref: "lab-secret://lab/vless-xhttp/client-1"}},
		Spec: ConfigSpec{
			Port:          18444,
			Security:      "reality",
			ServerName:    "lab-reality.local.test",
			CredentialRef: "lab-secret://lab/vless-xhttp/client-1",
			XHTTPPath:     "/lab-xhttp",
			XHTTPMode:     "auto",
		},
	}, now)

	up := 50
	down := 100
	p3 := Profile{
		ProfileID: "prof-lab-singbox-hy2-quic", Label: "Lab sing-box Hysteria2/QUIC Fixture",
		CoreFamily: capability.CoreSingBox, Protocol: capability.ProtoHysteria2, Transport: capability.TransQUIC,
		CurrentRevision: 1, Status: StatusDraft, CreatedBy: "operator-fixture", CreatedAt: now, UpdatedAt: now,
	}
	r3 := NewImmutableRevision(ProfileRevision{
		ProfileID:      p3.ProfileID,
		Revision:       1,
		Label:          p3.Label,
		CoreFamily:     capability.CoreSingBox,
		CoreVersion:    "1.10.1",
		ClientVersion:  "1.10.1",
		Protocol:       capability.ProtoHysteria2,
		Transport:      capability.TransQUIC,
		LabEnvironment: "isolated-local",
		CreatedSource:  "operator_lab_fixture",
		SecretRefs:     []SecretRef{{Name: "test_hy2_auth", Ref: "lab-secret://lab/hy2/auth-1"}},
		Spec: ConfigSpec{
			Port:          18445,
			Security:      "tls",
			ServerName:    "lab-hy2.local.test",
			CredentialRef: "lab-secret://lab/hy2/auth-1",
			UpMbps:        &up,
			DownMbps:      &down,
		},
	}, now)

	return []Profile{p1, p2, p3}, []ProfileRevision{r1, r2, r3}
}
