package optimizer

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

// ExperimentContract explicitly authorizes comparing a declared BaselineRevision
// against a distinct CandidateRevision within a controlled experiment. Ordinary
// Evaluate(...) calls continue to reject config_revision mismatches.
type ExperimentContract struct {
	ExperimentID      string `json:"experiment_id"`
	BaselineArm       string `json:"baseline_arm"`
	CandidateArm      string `json:"candidate_arm"`
	BaselineRevision  string `json:"baseline_revision"`
	CandidateRevision string `json:"candidate_revision"`
	WorkloadID        string `json:"workload_id"`
	PairID            string `json:"pair_id"`
	PolicyVersion     string `json:"policy_version"`
	AllowProtocolDiff bool   `json:"allow_protocol_diff,omitempty"`
	Authenticated     bool   `json:"authenticated"`
}

// Valid reports whether the experiment contract is complete and authenticated.
func (c ExperimentContract) Valid() error {
	if !c.Authenticated {
		return fmt.Errorf("experiment_not_authenticated")
	}
	if strings.TrimSpace(c.ExperimentID) == "" {
		return fmt.Errorf("experiment_id_absent")
	}
	if strings.TrimSpace(c.BaselineArm) == "" || strings.TrimSpace(c.CandidateArm) == "" {
		return fmt.Errorf("experiment_arms_absent")
	}
	if c.BaselineArm == c.CandidateArm {
		return fmt.Errorf("experiment_arms_identical")
	}
	if strings.TrimSpace(c.BaselineRevision) == "" || strings.TrimSpace(c.CandidateRevision) == "" {
		return fmt.Errorf("experiment_revisions_absent")
	}
	if strings.TrimSpace(c.WorkloadID) == "" {
		return fmt.Errorf("experiment_workload_id_absent")
	}
	if strings.TrimSpace(c.PairID) == "" {
		return fmt.Errorf("experiment_pair_id_absent")
	}
	if c.PolicyVersion != PolicyVersion {
		return fmt.Errorf("experiment_policy_version_mismatch:%s!=%s", c.PolicyVersion, PolicyVersion)
	}
	return nil
}

func compareExperimentContexts(contract ExperimentContract, baseline, candidate Measurement, p Policy) Comparability {
	if err := contract.Valid(); err != nil {
		return Comparability{Comparable: false, Reasons: []string{err.Error()}}
	}
	var reasons []string
	b, c := baseline.context(), candidate.context()

	if b.WorkloadID == "" || c.WorkloadID == "" {
		reasons = append(reasons, "workload_id_absent")
	} else {
		if b.WorkloadID != contract.WorkloadID || c.WorkloadID != contract.WorkloadID {
			reasons = append(reasons, fmt.Sprintf("workload_id_contract_mismatch:%s/%s!=%s", b.WorkloadID, c.WorkloadID, contract.WorkloadID))
		}
		if b.WorkloadID != c.WorkloadID {
			reasons = append(reasons, fmt.Sprintf("workload_id_mismatch:%s!=%s", b.WorkloadID, c.WorkloadID))
		}
	}
	if b.Source == "" || c.Source == "" {
		reasons = append(reasons, "source_absent")
	} else if b.Source != c.Source {
		reasons = append(reasons, fmt.Sprintf("source_mismatch:%s!=%s", b.Source, c.Source))
	}
	if b.ASN == 0 || c.ASN == 0 {
		reasons = append(reasons, "asn_absent")
	} else if b.ASN != c.ASN {
		reasons = append(reasons, fmt.Sprintf("asn_mismatch:%d!=%d", b.ASN, c.ASN))
	}
	if b.NodeID != c.NodeID || b.InboundID != c.InboundID {
		reasons = append(reasons, fmt.Sprintf("target_mismatch:%s/%d!=%s/%d", b.NodeID, b.InboundID, c.NodeID, c.InboundID))
	}
	if !contract.AllowProtocolDiff && (b.Protocol != c.Protocol || b.Transport != c.Transport || b.Security != c.Security) {
		reasons = append(reasons, fmt.Sprintf("protocol_mismatch:%s/%s/%s!=%s/%s/%s",
			b.Protocol, b.Transport, b.Security, c.Protocol, c.Transport, c.Security))
	}
	if b.ConfigRevision != contract.BaselineRevision {
		reasons = append(reasons, fmt.Sprintf("baseline_revision_mismatch:%s!=%s", b.ConfigRevision, contract.BaselineRevision))
	}
	if c.ConfigRevision != contract.CandidateRevision {
		reasons = append(reasons, fmt.Sprintf("candidate_revision_mismatch:%s!=%s", c.ConfigRevision, contract.CandidateRevision))
	}

	if baseline.MeasuredAt.IsZero() || candidate.MeasuredAt.IsZero() {
		reasons = append(reasons, "measured_at_absent")
	} else {
		skew := candidate.MeasuredAt.Sub(baseline.MeasuredAt)
		if skew < 0 {
			skew = -skew
		}
		if skew > p.MaxPairingSkew {
			reasons = append(reasons, fmt.Sprintf("pairing_skew_exceeded:%s>%s", skew, p.MaxPairingSkew))
		}
	}
	return Comparability{Comparable: len(reasons) == 0, Reasons: reasons}
}

func experimentDecisionID(contract ExperimentContract, baseline, candidate Measurement, p Policy) string {
	payload := struct {
		V         string             `json:"v"`
		Contract  ExperimentContract `json:"contract"`
		Baseline  Measurement        `json:"baseline"`
		Candidate Measurement        `json:"candidate"`
		Policy    Policy             `json:"policy"`
	}{PolicyVersion, contract, baseline, candidate, p}
	raw, err := json.Marshal(payload)
	if err != nil {
		return "sha256:unavailable"
	}
	sum := sha256.Sum256(raw)
	return "sha256:" + hex.EncodeToString(sum[:16])
}

// EvaluateExperiment evaluates two distinct configuration revisions inside an
// authenticated, validated controlled experiment contract. Ordinary Evaluate
// retains strict same-revision checks. DeploymentApproved is always false.
func EvaluateExperiment(contract ExperimentContract, baseline, candidate Measurement, p Policy, now time.Time) Result {
	comp := compareExperimentContexts(contract, baseline, candidate, p)
	gates := evaluateGatesWithComparability(baseline, candidate, p, now, comp)
	caveats := append(standingCaveats(p), "controlled experiment comparison permits declared revision delta only; results remain advisory")
	if baseline.Source == "lab_validation" || candidate.Source == "lab_validation" {
		caveats = append(caveats, "laboratory_evidence_not_iranian_isp_field_evidence")
	}
	res := buildResult(experimentDecisionID(contract, baseline, candidate, p), baseline, candidate, p, now, gates, caveats)
	res.DeploymentApproved = false
	return res
}
