package geoip

import (
	"strings"
	"unicode"
)

// iranianISPByASN maps canonical Iranian ISP ASNs (including multi-ASN
// operators) to clean bilingual labels without noisy suffixes.
var iranianISPByASN = map[uint]string{
	197207: "MCI (همراه اول)",
	49666:  "MCI (همراه اول)",
	44244:  "Irancell (ایرانسل)",
	58224:  "TCI (مخابرات)",
	12880:  "TCI (مخابرات)",
	48159:  "TCI (مخابرات)",
	25124:  "TCI (مخابرات)",
	57218:  "Rightel (رایتل)",
	31549:  "Shatel (شاتل)",
	43754:  "Asiatech (آسیاتک)",
	16322:  "ParsOnline (پارس‌آنلاین)",
	50810:  "Mobinnet (مبین‌نت)",
	42337:  "Respina (رسپینا)",
	25184:  "Afranet (افرانت)",
	49100:  "HiWEB (های‌وب)",
	205647: "Zitel (زیتل)",
	43917:  "Zitel (زیتل)",
	39501:  "Sabanet (صبانت)",
	50530:  "Pishgaman (پیشگامان)",
	41881:  "Fanava (فن‌آوا)",
}

type ispKeywordRule struct {
	label    string
	keywords []string
	words    []string
}

// Ordered from most specific to more general so sub-phrases match cleanly.
var iranianISPKeywords = []ispKeywordRule{
	{label: "Irancell (ایرانسل)", keywords: []string{"irancell"}},
	{label: "MCI (همراه اول)", keywords: []string{"mobile communication company of iran", "hamrah"}, words: []string{"mci"}},
	{label: "TCI (مخابرات)", keywords: []string{"telecommunication company", "iran telecommunication"}, words: []string{"tci"}},
	{label: "Rightel (رایتل)", keywords: []string{"rightel"}},
	{label: "Shatel (شاتل)", keywords: []string{"shatel"}},
	{label: "Asiatech (آسیاتک)", keywords: []string{"asiatech"}},
	{label: "ParsOnline (پارس‌آنلاین)", keywords: []string{"parsonline", "pars online"}},
	{label: "Mobinnet (مبین‌نت)", keywords: []string{"mobinnet", "mobin net"}},
	{label: "Respina (رسپینا)", keywords: []string{"respina"}},
	{label: "Afranet (افرانت)", keywords: []string{"afranet"}},
	{label: "HiWEB (های‌وب)", keywords: []string{"hiweb", "hi web"}},
	{label: "Zitel (زیتل)", keywords: []string{"zitel"}},
	{label: "Sabanet (صبانت)", keywords: []string{"sabanet", "saba net"}},
	{label: "Pishgaman (پیشگامان)", keywords: []string{"pishgaman"}},
	{label: "Fanava (فن‌آوا)", keywords: []string{"fanava", "fan ava"}},
}

// NormalizeISP maps fragmented MaxMind ASN/organization names to canonical
// Iranian ISP labels when the ASN is known or when Country == "IR" and a
// keyword matches. Non-Iranian and unrecognized orgs are returned trimmed.
func NormalizeISP(asn uint, rawOrg, country string) string {
	if label, ok := iranianISPByASN[asn]; ok {
		return label
	}
	trimmed := strings.TrimSpace(rawOrg)
	if strings.EqualFold(strings.TrimSpace(country), "IR") && trimmed != "" {
		lower := strings.ToLower(trimmed)
		for _, rule := range iranianISPKeywords {
			for _, kw := range rule.keywords {
				if strings.Contains(lower, kw) {
					return rule.label
				}
			}
			for _, w := range rule.words {
				if containsWord(lower, w) {
					return rule.label
				}
			}
		}
	}
	if trimmed == "" {
		return "unknown"
	}
	return trimmed
}

func containsWord(s, word string) bool {
	fields := strings.FieldsFunc(s, func(r rune) bool {
		return !unicode.IsLetter(r) && !unicode.IsDigit(r)
	})
	for _, f := range fields {
		if f == word {
			return true
		}
	}
	return false
}

// CleanProvince strips empty or "unknown" province placeholders so UI labels
// never display noisy "(unknown)" suffixes.
func CleanProvince(province string) string {
	p := strings.TrimSpace(province)
	if p == "" || strings.EqualFold(p, "unknown") {
		return ""
	}
	return p
}

// IsUnknownISP reports whether an ISP label is empty or "unknown".
func IsUnknownISP(isp string) bool {
	s := strings.TrimSpace(isp)
	return s == "" || strings.EqualFold(s, "unknown")
}

// FormatISPLabel formats a clean ISP + optional province label, omitting the
// province entirely when empty or "unknown".
func FormatISPLabel(isp, province string) string {
	cleanISP := strings.TrimSpace(isp)
	if cleanISP == "" {
		cleanISP = "unknown"
	}
	cleanProv := CleanProvince(province)
	if cleanProv == "" {
		return cleanISP
	}
	return cleanISP + " — " + cleanProv
}

// NormalizeInfo applies canonical Iranian ISP normalization and cleans
// unknown provinces on a GeoIP lookup result.
func NormalizeInfo(info Info) Info {
	if _, ok := iranianISPByASN[info.ASN]; ok {
		if strings.TrimSpace(info.Country) == "" || info.Country == "??" {
			info.Country = "IR"
		}
	}
	info.ISP = NormalizeISP(info.ASN, info.ISP, info.Country)
	if info.ASN != 0 || (info.Country != "" && info.Country != "??") {
		info.Province = CleanProvince(info.Province)
	}
	return info
}

// IsTargetCountry reports whether a packet's country passes the configured
// collector target-country filter. Empty targetCountries or includeAll=true
// disables filtering.
func IsTargetCountry(country string, targetCountries []string, includeAll bool) bool {
	if includeAll || len(targetCountries) == 0 {
		return true
	}
	c := strings.ToUpper(strings.TrimSpace(country))
	if c == "" {
		return false
	}
	for _, tc := range targetCountries {
		if strings.ToUpper(strings.TrimSpace(tc)) == c {
			return true
		}
	}
	return false
}
