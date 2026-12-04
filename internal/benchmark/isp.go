package benchmark

import (
	"fmt"
	"strings"

	"clivpn/internal/geoip"
)

// Canonical Iranian ISP families, using the exact strings maintained by
// internal/geoip/isp_map.go so passive and active subsystems agree completely.
const (
	ISPTCI      = "TCI (مخابرات)"
	ISPIrancell = "Irancell (ایرانسل)"
	ISPMCI      = "MCI (همراه اول)"
	ISPShatel   = "Shatel (شاتل)"
)

// TargetISPFamilies returns the four primary Iranian ISP families in fixed order.
func TargetISPFamilies() []string {
	return []string{ISPTCI, ISPIrancell, ISPMCI, ISPShatel}
}

// ISPCodeForFamily maps a canonical Iranian ISP family name to its operator
// display code (MO, IR, MCL, SH) used in internal/optimizer/purpose.go.
func ISPCodeForFamily(family string) string {
	switch strings.TrimSpace(family) {
	case ISPTCI:
		return "MO"
	case ISPIrancell:
		return "IR"
	case ISPMCI:
		return "MCL"
	case ISPShatel:
		return "SH"
	default:
		return ""
	}
}

// FamilyForISPCode resolves an operator code or short name (MO/TCI, IR/Irancell,
// MCL/MCI, SH/Shatel) to its canonical geoip ISP family label.
func FamilyForISPCode(code string) string {
	switch strings.ToUpper(strings.TrimSpace(code)) {
	case "MO", "TCI":
		return ISPTCI
	case "IR", "IRANCELL":
		return ISPIrancell
	case "MCL", "MCI":
		return ISPMCI
	case "SH", "SHATEL":
		return ISPShatel
	default:
		if norm := geoip.NormalizeISP(0, code, "IR"); norm != "unknown" && ISPCodeForFamily(norm) != "" {
			return norm
		}
		return ""
	}
}

// ResolveISPFamily delegates ISP canonicalization strictly to internal/geoip.
func ResolveISPFamily(asn uint, rawOrg, country string) string {
	if codeFam := FamilyForISPCode(rawOrg); asn == 0 && codeFam != "" && (country == "" || strings.EqualFold(country, "IR")) {
		return codeFam
	}
	return geoip.NormalizeISP(asn, rawOrg, country)
}

// ParseAccessType parses an access type string without ever inferring it from
// an ISP name. When verified is false, verifiedOut is always false.
func ParseAccessType(raw string, verified bool) (AccessType, bool) {
	switch AccessType(strings.ToLower(strings.TrimSpace(raw))) {
	case AccessMobile:
		return AccessMobile, verified
	case AccessFixedBroadband:
		return AccessFixedBroadband, verified
	case AccessFiber:
		return AccessFiber, verified
	case AccessDSL:
		return AccessDSL, verified
	case AccessDatacenterVPS:
		return AccessDatacenterVPS, verified
	default:
		return AccessUnknown, false
	}
}

// IdentityCheck compares an agent's operator-declared ISP/ASN scope against its
// observed network classification from GeoIP.
type IdentityCheck struct {
	ExpectedFamily          string
	ObservedFamily          string
	ISPMismatch             bool
	ASNMismatch             bool
	ForeignVPS              bool
	LastMileEvidenceAllowed bool
	Detail                  string
}

// CheckAgentIdentity evaluates whether observed network provenance matches the
// agent's declared Iranian ISP scope and whether it represents last-mile ISP
// evidence rather than a foreign VPS.
func CheckAgentIdentity(expectedISP string, expectedASN uint, observed geoip.Info, accessType AccessType) IdentityCheck {
	obs := geoip.NormalizeInfo(observed)
	expFamily := ResolveISPFamily(expectedASN, expectedISP, "")
	if expectedASN == 0 && expFamily != "" {
		if codeFam := FamilyForISPCode(expectedISP); codeFam != "" {
			expFamily = codeFam
		}
	}
	obsFamily := obs.ISP

	chk := IdentityCheck{
		ExpectedFamily:          expFamily,
		ObservedFamily:          obsFamily,
		LastMileEvidenceAllowed: true,
	}

	var reasons []string
	if expectedISP != "" && !geoip.IsUnknownISP(expFamily) && !geoip.IsUnknownISP(obsFamily) && expFamily != obsFamily {
		chk.ISPMismatch = true
		chk.LastMileEvidenceAllowed = false
		reasons = append(reasons, fmt.Sprintf("expected_isp=%s != observed_isp=%s", expFamily, obsFamily))
	}
	if expectedASN != 0 && obs.ASN != 0 && expectedASN != obs.ASN {
		chk.ASNMismatch = true
		if expFamily != obsFamily || geoip.IsUnknownISP(expFamily) {
			chk.LastMileEvidenceAllowed = false
		}
		reasons = append(reasons, fmt.Sprintf("expected_asn=%d != observed_asn=%d", expectedASN, obs.ASN))
	}
	if accessType == AccessDatacenterVPS {
		chk.ForeignVPS = true
		chk.LastMileEvidenceAllowed = false
		reasons = append(reasons, "access_type_is_datacenter_vps")
	}
	if obs.Country != "" && obs.Country != "??" && !strings.EqualFold(obs.Country, "IR") {
		chk.ForeignVPS = true
		chk.LastMileEvidenceAllowed = false
		reasons = append(reasons, fmt.Sprintf("observed_country=%s_is_not_IR", obs.Country))
	}
	chk.Detail = strings.Join(reasons, "; ")
	return chk
}
