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
	// Unknown means the objective could not be classified. It is explicit and never
	// treated as Speed.
	Unknown Purpose = "unknown"
)

// PurposeDecision is the authoritative objective classification with provenance.
type PurposeDecision struct {
	Purpose      Purpose `json:"purpose"`
	Known        bool    `json:"known"`
	Source       string  `json:"source"` // operator_override | title_marker | unknown
	MatchedToken string  `json:"matched_token,omitempty"`
}

// ClassifyPurpose is the single objective classifier used by inventory, storage,
// telemetry, dashboards, and AI inputs. Operator overrides (exact title, then
// case-insensitive, deterministic) take precedence over the legacy title marker.
func ClassifyPurpose(title string, overrides map[string]Purpose) PurposeDecision {
	trimmed := strings.TrimSpace(title)
	if len(overrides) > 0 {
		if p, ok := overrides[trimmed]; ok {
			return PurposeDecision{Purpose: p, Known: true, Source: "operator_override", MatchedToken: trimmed}
		}
		var matchKey string
		for k := range overrides {
			if strings.EqualFold(strings.TrimSpace(k), trimmed) && (matchKey == "" || k < matchKey) {
				matchKey = k
			}
		}
		if matchKey != "" {
			return PurposeDecision{Purpose: overrides[matchKey], Known: true, Source: "operator_override", MatchedToken: matchKey}
		}
	}
	if p, token, ok := titleMarker(title); ok {
		return PurposeDecision{Purpose: p, Known: true, Source: "title_marker", MatchedToken: token}
	}
	return PurposeDecision{Purpose: Unknown, Known: false, Source: "unknown"}
}

// titleMarker recognizes uppercase G as a delimited marker, including G1, G2, etc.
// It does not mistake Germany, GB or Gaming for a marker.
func titleMarker(title string) (Purpose, string, bool) {
	for _, token := range strings.FieldsFunc(title, func(r rune) bool {
		return !unicode.IsLetter(r) && !unicode.IsNumber(r)
	}) {
		if token == "G" {
			return Gaming, token, true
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
				return Gaming, token, true
			}
		}
	}
	return Unknown, "", false
}

// PurposeFromTitle is the legacy heuristic retained for backward compatibility:
// it defaults to Speed when no marker exists. New code that must distinguish an
// unclassified objective uses ClassifyPurpose instead.
func PurposeFromTitle(title string) Purpose {
	if p, _, ok := titleMarker(title); ok {
		return p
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
	Speed, Gaming, Unknown []PurposeEntry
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
		case e.Purpose == Unknown:
			e.Reason = "objective_unknown"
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
	return finalizePurposeGroups(code, speed, gaming, nil)
}

// PurposeEvidence extends offline Speed/Gaming previewing to typed active
// benchmark evidence with explicit Metric presence states, freshness, source
// isolation, and endpoint identity.
type PurposeEvidence struct {
	Objective          Purpose `json:"objective,omitempty"`
	ID                 string
	Title              string
	ISPCode            string
	EndpointID         string
	EvidenceSource     string
	Verified           bool
	Fresh              bool
	Attempts           int
	IndependentAgents  int
	IndependentWindows int
	SuccessRate        Metric
	DownloadMbps       Metric
	UploadMbps         Metric
	P50RTT             Metric
	P95RTT             Metric
	JitterMillis       Metric
	LossRate           Metric
}

// PurposeEvidencePolicy configures shadow-mode Speed/Gaming previewing over
// active benchmark evidence.
type PurposeEvidencePolicy struct {
	MinAttempts          int
	MinSuccessRate       float64
	MaxGamingLoss        float64
	RequireLossForGaming bool
	TargetEndpointID     string
}

// DefaultPurposeEvidencePolicy returns the conservative shadow preview policy.
func DefaultPurposeEvidencePolicy() PurposeEvidencePolicy {
	return PurposeEvidencePolicy{
		MinAttempts:          30,
		MinSuccessRate:       0.98,
		MaxGamingLoss:        0.01,
		RequireLossForGaming: false,
	}
}

// PreviewPurposeEvidence separates Speed and Gaming objectives from verified
// active benchmark evidence without modifying live subscriptions or inbound
// titles. Healthy distant Speed servers are never penalized for higher
// geographic RTT, and Gaming never compares unrelated destinations.
func PreviewPurposeEvidence(code string, items []PurposeEvidence, p PurposeEvidencePolicy) PurposeGroups {
	validPolicy := p.MinAttempts > 0 && fraction(p.MinSuccessRate) && fraction(p.MaxGamingLoss)
	targetEP := strings.TrimSpace(p.TargetEndpointID)

	// Detect unrelated gaming endpoints when TargetEndpointID is unspecified so
	// measurements against different destinations are never ranked together.
	gamingEndpoints := map[string]bool{}
	for _, it := range items {
		if PurposeFromTitle(it.Title) == Gaming && it.EvidenceSource == "active_benchmark" && it.Verified && it.Fresh && it.ISPCode == code {
			ep := strings.TrimSpace(it.EndpointID)
			if ep != "" {
				gamingEndpoints[ep] = true
			}
		}
	}
	mixedGamingEndpoints := targetEP == "" && len(gamingEndpoints) > 1

	var speed, gaming, unknown []purposeRank
	for _, it := range items {
		purpose := it.Objective
		if purpose == "" {
			purpose = PurposeFromTitle(it.Title)
		}
		e := PurposeEntry{ID: it.ID, Title: it.Title, DisplayTitle: it.Title, Purpose: purpose}
		switch {
		case !validISPCode(code) || !validPolicy:
			e.Reason = "unknown_scope_or_policy"
		case it.EvidenceSource != "active_benchmark":
			e.Reason = "non_active_evidence_source"
		case !it.Verified || !it.Fresh || it.ISPCode != code || strings.TrimSpace(it.ID) == "":
			e.Reason = "unverified_or_stale_scope"
		case it.Attempts < p.MinAttempts:
			e.Reason = "insufficient_samples"
		case !it.SuccessRate.Usable() || !fraction(it.SuccessRate.Value) || it.SuccessRate.Value < p.MinSuccessRate:
			e.Reason = "reliability"
		case purpose == Unknown:
			e.Reason = "objective_unknown"
		case purpose == Speed:
			if it.DownloadMbps.Usable() && positiveFinite(it.DownloadMbps.Value) &&
				it.UploadMbps.Usable() && positiveFinite(it.UploadMbps.Value) {
				// Log geometric mean prioritizes balanced sustained goodput and does
				// not penalize healthy distant servers for geographic RTT.
				e.Score = math.Log(it.DownloadMbps.Value)/2 + math.Log(it.UploadMbps.Value)/2
				e.Eligible, e.Reason = true, "measured_goodput"
			} else {
				e.Reason = "missing_goodput"
			}
		default:
			ep := strings.TrimSpace(it.EndpointID)
			lossOK := true
			lossReason := "measured_gaming_quality"
			if it.LossRate.State == MetricInvalid {
				lossOK = false
			} else if it.LossRate.Usable() {
				if !fraction(it.LossRate.Value) || it.LossRate.Value > p.MaxGamingLoss {
					lossOK = false
				}
			} else if p.RequireLossForGaming {
				lossOK = false
			} else {
				lossReason = "measured_gaming_quality_loss_unsupported"
			}

			switch {
			case ep == "":
				e.Reason = "missing_endpoint_id"
			case targetEP != "" && ep != targetEP:
				e.Reason = "incomparable_endpoint"
			case mixedGamingEndpoints:
				e.Reason = "incomparable_endpoint"
			case !it.P50RTT.Usable() || !positiveFinite(it.P50RTT.Value) ||
				!it.P95RTT.Usable() || it.P95RTT.Value+1e-9 < it.P50RTT.Value ||
				!it.JitterMillis.Usable() || !nonNegativeFinite(it.JitterMillis.Value) ||
				!lossOK:
				e.Reason = "invalid_gaming_evidence"
			default:
				e.Score = -it.P95RTT.Value
				e.Eligible, e.Reason = true, lossReason
			}
		}

		obs := PurposeObservation{
			ID:           it.ID,
			Title:        it.Title,
			ISPCode:      it.ISPCode,
			Verified:     it.Verified && it.Fresh && it.EvidenceSource == "active_benchmark",
			Attempts:     it.Attempts,
			SuccessRate:  it.SuccessRate.Value,
			DownloadMbps: it.DownloadMbps.Value,
			UploadMbps:   it.UploadMbps.Value,
			P50RTT:       it.P50RTT.Value,
			P95RTT:       it.P95RTT.Value,
			JitterMillis: it.JitterMillis.Value,
			LossRate:     it.LossRate.Value,
		}
		if !it.LossRate.Usable() {
			obs.LossRate = math.Inf(1) // never coerce unsupported loss into 0 for tie-breaking
		}
		r := purposeRank{e, obs}
		switch purpose {
		case Gaming:
			gaming = append(gaming, r)
		case Unknown:
			unknown = append(unknown, r)
		default:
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
		}
		return false
	}
	sort.SliceStable(speed, func(i, j int) bool { return less(speed[i], speed[j]) })
	sort.SliceStable(gaming, func(i, j int) bool { return less(gaming[i], gaming[j]) })
	return finalizePurposeGroups(code, speed, gaming, unknown)
}

func finalizePurposeGroups(code string, speed, gaming, unknown []purposeRank) PurposeGroups {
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
	// Unknown objectives are preserved verbatim: never ranked, never relabeled,
	// and never coerced into Speed.
	for _, r := range unknown {
		out.Unknown = append(out.Unknown, r.entry)
	}
	return out
}
