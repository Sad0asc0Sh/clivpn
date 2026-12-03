package geoip

import "testing"

func TestCanonicalIranianISPMapping(t *testing.T) {
	cases := []struct {
		asn  uint
		org  string
		want string
	}{
		{197207, "Mobile Communication Company of Iran PLC", "MCI (همراه اول)"},
		{49666, "MCI-NET", "MCI (همراه اول)"},
		{44244, "Iran Cell Service and Communication Company", "Irancell (ایرانسل)"},
		{58224, "Iran Telecommunication Company PJS", "TCI (مخابرات)"},
		{12880, "Information Technology Company (ITC)", "TCI (مخابرات)"},
		{48159, "Telecommunication Infrastructure Company", "TCI (مخابرات)"},
		{25124, "Iran Telecommunication Company", "TCI (مخابرات)"},
		{57218, "Rightel Communication Service Company PJS", "Rightel (رایتل)"},
		{31549, "Arya Shatel Company Ltd", "Shatel (شاتل)"},
		{43754, "Asiatech Data Transmission Co.", "Asiatech (آسیاتک)"},
		{16322, "Pars Online PJS", "ParsOnline (پارس‌آنلاین)"},
		{50810, "Mobin Net Communication Company", "Mobinnet (مبین‌نت)"},
		{42337, "Respina Networks & Beyond PJSC", "Respina (رسپینا)"},
		{25184, "Afranet", "Afranet (افرانت)"},
		{49100, "HiWEB PJSC", "HiWEB (های‌وب)"},
		{205647, "Zitel", "Zitel (زیتل)"},
		{43917, "Zitel Co", "Zitel (زیتل)"},
		{39501, "Neda Gostar Saba", "Sabanet (صبانت)"},
		{50530, "Pishgaman Toseeh Ertebatat", "Pishgaman (پیشگامان)"},
		{41881, "Fanava Group", "Fanava (فن‌آوا)"},
	}
	for _, tc := range cases {
		if got := NormalizeISP(tc.asn, tc.org, "IR"); got != tc.want {
			t.Errorf("NormalizeISP(%d, %q, IR) = %q, want %q", tc.asn, tc.org, got, tc.want)
		}
		// Canonical ASN lookup also works when country is omitted (e.g. from DB rows).
		if got := NormalizeISP(tc.asn, tc.org, ""); got != tc.want {
			t.Errorf("NormalizeISP(%d, %q, '') = %q, want %q", tc.asn, tc.org, got, tc.want)
		}
	}
}

func TestKeywordFallbackOnlyForIR(t *testing.T) {
	cases := []struct {
		org     string
		country string
		want    string
	}{
		{"Some Irancell Regional Sub-ASN", "IR", "Irancell (ایرانسل)"},
		{"Mobile Communication Company of Iran PJSC", "ir", "MCI (همراه اول)"},
		{"Iran Telecommunication Company PJS (branch)", "IR", "TCI (مخابرات)"},
		{"Shatel ADSL Network", "IR", "Shatel (شاتل)"},
		{"Asiatech Cloud", "IR", "Asiatech (آسیاتک)"},
		{"Rightel Mobile", "IR", "Rightel (رایتل)"},
		{"Mobinnet LTE", "IR", "Mobinnet (مبین‌نت)"},
		{"Respina Data Center", "IR", "Respina (رسپینا)"},
		// Foreign ASN with similar words must NOT map to Iranian ISP labels.
		{"Telecommunication Company of America", "US", "Telecommunication Company of America"},
		{"Hetzner Online GmbH", "DE", "Hetzner Online GmbH"},
	}
	for _, tc := range cases {
		if got := NormalizeISP(999999, tc.org, tc.country); got != tc.want {
			t.Errorf("NormalizeISP(999999, %q, %q) = %q, want %q", tc.org, tc.country, got, tc.want)
		}
	}
}

func TestCleanProvinceAndFormatISPLabel(t *testing.T) {
	cases := []struct {
		isp, prov, want string
	}{
		{"TCI (مخابرات)", "", "TCI (مخابرات)"},
		{"TCI (مخابرات)", "unknown", "TCI (مخابرات)"},
		{"TCI (مخابرات)", "Unknown", "TCI (مخابرات)"},
		{"Irancell (ایرانسل)", "Tehran", "Irancell (ایرانسل) — Tehran"},
		{"MCI (همراه اول)", " Fars ", "MCI (همراه اول) — Fars"},
	}
	for _, tc := range cases {
		if got := FormatISPLabel(tc.isp, tc.prov); got != tc.want {
			t.Errorf("FormatISPLabel(%q, %q) = %q, want %q", tc.isp, tc.prov, got, tc.want)
		}
	}
	info := NormalizeInfo(Info{ASN: 58224, ISP: "Iran Telecommunication Company PJS", Country: "??", Province: "unknown"})
	if info.ISP != "TCI (مخابرات)" || info.Country != "IR" || info.Province != "" {
		t.Fatalf("NormalizeInfo unexpected: %+v", info)
	}
}

func TestIsTargetCountry(t *testing.T) {
	if !IsTargetCountry("IR", []string{"IR"}, false) {
		t.Fatal("IR must match [IR]")
	}
	if !IsTargetCountry("ir", []string{"IR"}, false) {
		t.Fatal("case-insensitive ir must match [IR]")
	}
	for _, foreign := range []string{"US", "DE", "NL", "CN", "??", ""} {
		if IsTargetCountry(foreign, []string{"IR"}, false) {
			t.Errorf("foreign/unknown country %q must be filtered out for [IR]", foreign)
		}
	}
	if !IsTargetCountry("DE", nil, false) || !IsTargetCountry("US", []string{}, false) {
		t.Fatal("empty target_countries must disable country filtering")
	}
	if !IsTargetCountry("NL", []string{"IR"}, true) {
		t.Fatal("include_all_countries=true must disable country filtering")
	}
}
