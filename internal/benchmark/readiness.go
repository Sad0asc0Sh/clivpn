package benchmark

import (
	"fmt"
	"sort"
	"time"
)

// FieldReadinessStatus strictly separates local laboratory validation from live
// Iranian ISP operational evidence. Even a passed containerized lab test NEVER
// implies operational ISP performance or deployment approval.
type FieldReadinessStatus string

const (
	ReadinessLabOnlyInsufficientField FieldReadinessStatus = "LAB_VALIDATED_INSUFFICIENT_FIELD_EVIDENCE"
	ReadinessUnvalidated              FieldReadinessStatus = "UNVALIDATED_INSUFFICIENT_EVIDENCE"
	ReadinessPartialFieldEvidence     FieldReadinessStatus = "PARTIAL_FIELD_EVIDENCE"
	ReadinessFieldVerified            FieldReadinessStatus = "FIELD_VERIFIED_REVIEW_ELIGIBLE"
)

const DefaultMaxLabEvidenceAge = 14 * 24 * time.Hour

// LabRuntimeEvidenceSummary summarizes local isolated laboratory readiness
// while distinguishing real containerized runtime verification from synthetic stubs.
type LabRuntimeEvidenceSummary struct {
	LabRunCount          int           `json:"lab_run_count"`
	RealRuntimePassCount int           `json:"real_runtime_pass_count"`
	StaleLabRunCount     int           `json:"stale_lab_run_count,omitempty"`
	SyntheticOnlyCount   int           `json:"synthetic_only_count"`
	FailedCount          int           `json:"failed_count"`
	LatestLabRunAt       time.Time     `json:"latest_lab_run_at,omitempty"`
	MaxLabEvidenceAge    time.Duration `json:"max_lab_evidence_age,omitempty"`
	VerifiedProfiles     []string      `json:"verified_profiles,omitempty"`
	RealRuntimeVerified  bool          `json:"real_runtime_verified"`
}

// ISPFieldSnapshot captures minimal aggregated operational field evidence for one target ISP.
type ISPFieldSnapshot struct {
	ISPFamily          string         `json:"isp_family"`
	DisplayCode        string         `json:"display_code"`
	CoverageStatus     CoverageStatus `json:"coverage_status"`
	EvidenceQuality    string         `json:"evidence_quality"`
	VerifiedAgents     int            `json:"verified_agents"`
	IndependentWindows int            `json:"independent_windows"`
	ObservedASNs       []uint         `json:"observed_asns,omitempty"`
	Caveats            []string       `json:"caveats,omitempty"`
}

// ISPRunReadiness presents the combined readiness posture of one target Iranian ISP.
type ISPRunReadiness struct {
	ISPFamily            string               `json:"isp_family"`
	DisplayCode          string               `json:"display_code"`
	ReadinessStatus      FieldReadinessStatus `json:"readiness_status"`
	CoverageStatus       CoverageStatus       `json:"coverage_status"`
	EvidenceQuality      string               `json:"evidence_quality"`
	VerifiedAgents       int                  `json:"verified_agents"`
	IndependentWindows   int                  `json:"independent_windows"`
	LiveFieldVerified    bool                 `json:"live_field_verified"`
	LabRuntimeValidated  bool                 `json:"lab_runtime_validated"`
	DeploymentAuthorized bool                 `json:"deployment_authorized"` // always false
	Caveats              []string             `json:"caveats"`
}

// FieldReadinessReport bridges local laboratory evidence and Iranian ISP operational readiness
// while strictly maintaining ProductionAutoApply=false and never conflating the two domains.
type FieldReadinessReport struct {
	GeneratedAt         time.Time                 `json:"generated_at"`
	LabSummary          LabRuntimeEvidenceSummary `json:"lab_summary"`
	ISPs                []ISPRunReadiness         `json:"isps"`
	AnyISPFieldVerified bool                      `json:"any_isp_field_verified"`
	ProductionAutoApply bool                      `json:"production_auto_apply"`
	SummaryNote         string                    `json:"summary_note"`
}

// BuildFieldReadinessReport evaluates readiness across all 4 Iranian target ISPs
// (`TCI`, `Irancell`, `MCI`, `Shatel`) and local laboratory validation.
func BuildFieldReadinessReport(labSummary LabRuntimeEvidenceSummary, fieldSnapshots []ISPFieldSnapshot, now time.Time) FieldReadinessReport {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	maxAge := labSummary.MaxLabEvidenceAge
	if maxAge <= 0 {
		maxAge = DefaultMaxLabEvidenceAge
	}
	labFresh := true
	if !labSummary.LatestLabRunAt.IsZero() {
		if now.Before(labSummary.LatestLabRunAt) || now.Sub(labSummary.LatestLabRunAt) > maxAge {
			labFresh = false
		}
	}
	labSummary.RealRuntimeVerified = labSummary.RealRuntimePassCount > 0 && labFresh
	if len(labSummary.VerifiedProfiles) > 0 {
		p := append([]string(nil), labSummary.VerifiedProfiles...)
		sort.Strings(p)
		labSummary.VerifiedProfiles = p
	}

	byISP := make(map[string]ISPFieldSnapshot, len(fieldSnapshots))
	for _, s := range fieldSnapshots {
		byISP[s.ISPFamily] = s
	}

	rep := FieldReadinessReport{
		GeneratedAt:         now.UTC(),
		LabSummary:          labSummary,
		ProductionAutoApply: false,
	}

	verifiedISPs := 0
	for _, fam := range TargetISPFamilies() {
		snap, ok := byISP[fam]
		code := ISPCodeForFamily(fam)
		if !ok {
			snap = ISPFieldSnapshot{
				ISPFamily:       fam,
				DisplayCode:     code,
				CoverageStatus:  CoverageInsufficient,
				EvidenceQuality: "INSUFFICIENT_EVIDENCE",
			}
		}
		if snap.CoverageStatus == "" {
			snap.CoverageStatus = CoverageInsufficient
		}
		if snap.EvidenceQuality == "" {
			snap.EvidenceQuality = "INSUFFICIENT_EVIDENCE"
		}

		item := ISPRunReadiness{
			ISPFamily:            fam,
			DisplayCode:          firstNonEmptyStr(snap.DisplayCode, code),
			CoverageStatus:       snap.CoverageStatus,
			EvidenceQuality:      snap.EvidenceQuality,
			VerifiedAgents:       snap.VerifiedAgents,
			IndependentWindows:   snap.IndependentWindows,
			LabRuntimeValidated:  labSummary.RealRuntimeVerified,
			DeploymentAuthorized: false,
		}
		item.Caveats = append(item.Caveats, snap.Caveats...)

		switch snap.CoverageStatus {
		case CoverageVerified:
			item.LiveFieldVerified = true
			item.ReadinessStatus = ReadinessFieldVerified
			verifiedISPs++
		case CoverageSingleAgentLimited:
			item.ReadinessStatus = ReadinessPartialFieldEvidence
			item.Caveats = append(item.Caveats, "partial active agent coverage only; does not satisfy multi-agent independent nationwide proof")
		default:
			if labSummary.RealRuntimeVerified {
				item.ReadinessStatus = ReadinessLabOnlyInsufficientField
				item.Caveats = append(item.Caveats,
					"local containerized lab runtime validation passed, but zero independent active Iranian ISP field measurements exist (INSUFFICIENT_EVIDENCE)",
				)
			} else {
				item.ReadinessStatus = ReadinessUnvalidated
				item.Caveats = append(item.Caveats,
					"no real lab validation and no active Iranian ISP field evidence (INSUFFICIENT_EVIDENCE)",
				)
			}
		}
		if len(item.Caveats) == 0 {
			item.Caveats = []string{"review eligible under operator judgment only; autonomous production mutation permanently disabled"}
		}
		rep.ISPs = append(rep.ISPs, item)
	}

	rep.AnyISPFieldVerified = verifiedISPs > 0
	if labSummary.RealRuntimeVerified && !rep.AnyISPFieldVerified {
		rep.SummaryNote = fmt.Sprintf(
			"real containerized lab validation passed (%d run(s)); all 4 Iranian target ISPs remain INSUFFICIENT_EVIDENCE pending active enrolled ISP agents",
			labSummary.RealRuntimePassCount,
		)
	} else if !labSummary.RealRuntimeVerified && !rep.AnyISPFieldVerified {
		rep.SummaryNote = "neither real containerized lab validation nor active Iranian ISP field evidence is present (INSUFFICIENT_EVIDENCE)"
	} else {
		rep.SummaryNote = fmt.Sprintf("%d/%d target ISPs have verified multi-agent operational evidence; production auto-apply remains disabled",
			verifiedISPs, len(rep.ISPs))
	}
	return rep
}

func firstNonEmptyStr(a, b string) string {
	if a != "" {
		return a
	}
	return b
}
