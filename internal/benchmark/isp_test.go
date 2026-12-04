package benchmark

import (
	"testing"

	"clivpn/internal/geoip"
)

func TestISPNormalizationUsesGeoIP(t *testing.T) {
	cases := []struct {
		asn  uint
		org  string
		want string
		code string
	}{
		{58224, "Iran Telecommunication", ISPTCI, "MO"},
		{12880, "ITC", ISPTCI, "MO"},
		{44244, "Irancell", ISPIrancell, "IR"},
		{197207, "MCI", ISPMCI, "MCL"},
		{49666, "Mobile Communication Company of Iran", ISPMCI, "MCL"},
		{31549, "Shatel", ISPShatel, "SH"},
	}
	for _, tc := range cases {
		got := ResolveISPFamily(tc.asn, tc.org, "IR")
		if got != tc.want {
			t.Fatalf("ResolveISPFamily(%d,%q) = %q, want %q", tc.asn, tc.org, got, tc.want)
		}
		if code := ISPCodeForFamily(got); code != tc.code {
			t.Fatalf("ISPCodeForFamily(%q) = %q, want %q", got, code, tc.code)
		}
		if fam := FamilyForISPCode(tc.code); fam != tc.want {
			t.Fatalf("FamilyForISPCode(%q) = %q, want %q", tc.code, fam, tc.want)
		}
	}
}

func TestParseAccessTypeNeverInfersFromISPName(t *testing.T) {
	// Knowing ISP is Irancell or MCI does NOT imply mobile unless explicitly verified.
	if at, ver := ParseAccessType("", false); at != AccessUnknown || ver {
		t.Fatalf("empty access type = %q verified=%v", at, ver)
	}
	if at, ver := ParseAccessType("mobile", false); at != AccessMobile || ver {
		t.Fatalf("unverified mobile must have verified=false, got %q/%v", at, ver)
	}
	if at, ver := ParseAccessType("fiber", true); at != AccessFiber || !ver {
		t.Fatalf("verified fiber = %q/%v", at, ver)
	}
}

func TestCheckAgentIdentityDetectsMismatchAndForeignVPS(t *testing.T) {
	// Matching Iranian agent is allowed.
	ok := CheckAgentIdentity(ISPIrancell, 44244, geoip.Info{
		ASN: 44244, ISP: "Irancell", Country: "IR", Province: "Tehran",
	}, AccessMobile)
	if ok.ISPMismatch || ok.ForeignVPS || !ok.LastMileEvidenceAllowed {
		t.Fatalf("valid Iranian agent rejected: %+v", ok)
	}

	// Foreign VPS claiming Iranian ISP is rejected for last-mile ISP evidence.
	vps := CheckAgentIdentity(ISPIrancell, 44244, geoip.Info{
		ASN: 24940, ISP: "Hetzner Online", Country: "DE", Province: "Falkenstein",
	}, AccessDatacenterVPS)
	if !vps.ISPMismatch || !vps.ForeignVPS || vps.LastMileEvidenceAllowed {
		t.Fatalf("foreign VPS must fail identity check: %+v", vps)
	}

	// Multi-ASN same family (TCI AS12880 vs AS58224 in Iran) is NOT a family mismatch.
	multiASN := CheckAgentIdentity(ISPTCI, 58224, geoip.Info{
		ASN: 12880, ISP: "ITC", Country: "IR", Province: "Tehran",
	}, AccessFixedBroadband)
	if multiASN.ISPMismatch || multiASN.ForeignVPS || !multiASN.LastMileEvidenceAllowed {
		t.Fatalf("multi-ASN TCI should match canonical family: %+v", multiASN)
	}
}
