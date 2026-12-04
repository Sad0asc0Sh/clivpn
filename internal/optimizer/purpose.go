package optimizer

import (
	"math"
	"sort"
	"strings"
	"unicode"
)

type Purpose string

const (
	Speed  Purpose = "speed"
	Gaming Purpose = "gaming"
)

// PurposeFromTitle recognizes uppercase G as a delimited marker, including
// G1, G2, etc. It does not mistake Germany, GB or Gaming for a marker.
// Title must be the original inbound remark, not a generated client label.
func PurposeFromTitle(title string) Purpose {
	for _, token := range strings.FieldsFunc(title, func(r rune) bool {
		return !unicode.IsLetter(r) && !unicode.IsNumber(r)
	}) {
		if token == "G" {
			return Gaming
		}
		if strings.HasPrefix(token, "G") && len(token) > 1 {
			numeric := true
			for _, r := range token[1:] {
				if r < '0' || r > '9' {
					numeric = false
					break
				}
			}
			if numeric {
				return Gaming
			}
		}
	}
	return Speed
}

// ISPCodes are the operator's display labels, not ASN identifiers.
// MCL is intentional; it is the requested display code for MCI.
func validISPCode(code string) bool {
	switch code {
	case "IR", "MO", "MCL", "SH":
		return true
	default:
		return false
	}
}

// PurposeObservation is an offline, controlled, comparable test summary.
// Verified must be set by a separate provenance/freshness/scope validator.
// Gaming RTT and loss must be measured against the same game/test endpoint.
// All rates are fractions, throughput is Mbit/s, time metrics are milliseconds.
type PurposeObservation struct {
	ID, Title, ISPCode                     string
	Verified                               bool
	Attempts                               int
	SuccessRate                            float64
	DownloadMbps, UploadMbps               float64
	P50RTT, P95RTT, JitterMillis, LossRate float64
}

type PurposeEntry struct {
	ID, Title, DisplayTitle string
	Purpose                 Purpose
	Eligible                bool
	Reason                  string
	Score                   float64
}

type PurposeGroups struct {
	Speed, Gaming []PurposeEntry
}

// PurposePolicy is for shadow review only, not production promotion.
type PurposePolicy struct {
	MinAttempts                   int
	MinSuccessRate, MaxGamingLoss float64
}

func DefaultPurposePolicy() PurposePolicy {
	return PurposePolicy{30, .98, .01}
}

type purposeRank struct {
	entry PurposeEntry
	obs   PurposeObservation
}

// PreviewPurposeGroups preserves every entry, separates the two objectives,
// ranks only verified comparable measurements for the requested ISP, and
// labels only the best eligible gaming entry. No global inbound is renamed.
// Caller is responsible for ensuring identical cohort and workload scope.
func PreviewPurposeGroups(code string, observations []PurposeObservation, p PurposePolicy) PurposeGroups {
	var speed, gaming []purposeRank
	validPolicy := p.MinAttempts > 0 && fraction(p.MinSuccessRate) && fraction(p.MaxGamingLoss)
	for _, o := range observations {
		e := PurposeEntry{ID: o.ID, Title: o.Title, DisplayTitle: o.Title, Purpose: PurposeFromTitle(o.Title)}
		switch {
		case !validISPCode(code) || !validPolicy:
			e.Reason = "unknown_scope_or_policy"
		case !o.Verified || o.ISPCode != code || strings.TrimSpace(o.ID) == "":
			e.Reason = "unverified_scope"
		case o.Attempts < p.MinAttempts:
			e.Reason = "insufficient_samples"
		case !fraction(o.SuccessRate) || o.SuccessRate < p.MinSuccessRate:
			e.Reason = "reliability"
		case e.Purpose == Speed:
			if finite(o.DownloadMbps) && o.DownloadMbps > 0 && finite(o.UploadMbps) && o.UploadMbps > 0 {
				// Log geometric mean: equal relative importance for both directions.
				e.Score = math.Log(o.DownloadMbps)/2 + math.Log(o.UploadMbps)/2
				e.Eligible, e.Reason = true, "measured_goodput"
			} else {
				e.Reason = "missing_goodput"
			}
		default:
			if finite(o.P50RTT) && o.P50RTT > 0 && finite(o.P95RTT) && o.P95RTT >= o.P50RTT &&
				finite(o.JitterMillis) && o.JitterMillis >= 0 && fraction(o.LossRate) && o.LossRate <= p.MaxGamingLoss {
				e.Score = -o.P95RTT
				e.Eligible, e.Reason = true, "measured_gaming_quality"
			} else {
				e.Reason = "invalid_gaming_evidence"
			}
		}
		r := purposeRank{e, o}
		if e.Purpose == Gaming {
			gaming = append(gaming, r)
		} else {
			speed = append(speed, r)
		}
	}
	less := func(a, b purposeRank) bool {
		if a.entry.Eligible != b.entry.Eligible {
			return a.entry.Eligible
		}
		if !a.entry.Eligible {
			return false
		}
		if a.entry.Score != b.entry.Score {
			return a.entry.Score > b.entry.Score
		}
		if a.entry.Purpose == Gaming {
			if a.obs.P50RTT != b.obs.P50RTT {
				return a.obs.P50RTT < b.obs.P50RTT
			}
			if a.obs.JitterMillis != b.obs.JitterMillis {
				return a.obs.JitterMillis < b.obs.JitterMillis
			}
			if a.obs.LossRate != b.obs.LossRate {
				return a.obs.LossRate < b.obs.LossRate
			}
		}
		return false
	}
	sort.SliceStable(speed, func(i, j int) bool { return less(speed[i], speed[j]) })
	sort.SliceStable(gaming, func(i, j int) bool { return less(gaming[i], gaming[j]) })
	var out PurposeGroups
	for _, r := range speed {
		out.Speed = append(out.Speed, r.entry)
	}
	for i, r := range gaming {
		e := r.entry
		if i == 0 && e.Eligible {
			prefix := "G-" + code + " | "
			if !strings.HasPrefix(e.Title, prefix) {
				e.DisplayTitle = prefix + e.Title
			}
		}
		out.Gaming = append(out.Gaming, e)
	}
	return out
}
