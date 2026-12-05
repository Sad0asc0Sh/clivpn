package lab

import (
	"fmt"
	"time"

	"clivpn/internal/benchmark"
	"clivpn/internal/capability"
)

// KnowledgeEntry captures distilled, reproducible laboratory runtime knowledge
// strictly partitioned from Iranian ISP field evidence and never production-approved.
type KnowledgeEntry struct {
	KnowledgeID          string                     `json:"knowledge_id"`
	LabRunID             string                     `json:"lab_run_id"`
	ProfileID            string                     `json:"profile_id"`
	ProfileRevision      int                        `json:"profile_revision"`
	CoreFamily           capability.CoreFamily      `json:"core_family"`
	CoreVersion          string                     `json:"core_version,omitempty"`
	CoreBinarySHA256     string                     `json:"core_binary_sha256,omitempty"`
	ConfigSHA256         string                     `json:"config_sha256,omitempty"`
	IsolationBackend     string                     `json:"isolation_backend"`
	RealRuntimeValidated bool                       `json:"real_runtime_validated"`
	ProductionApproved   bool                       `json:"production_approved"`
	EvidenceSource       benchmark.EvidenceSource   `json:"evidence_source"`
	MeasurementClass     benchmark.MeasurementClass `json:"measurement_class,omitempty"`
	Verdict              RunStatus                  `json:"verdict"`
	MTUVerdict           capability.MTUVerdict      `json:"mtu_verdict,omitempty"`
	DownloadGoodputMbps  float64                    `json:"download_goodput_mbps,omitempty"`
	UploadGoodputMbps    float64                    `json:"upload_goodput_mbps,omitempty"`
	RTTP50Ms             float64                    `json:"rtt_p50_ms,omitempty"`
	RTTP95Ms             float64                    `json:"rtt_p95_ms,omitempty"`
	JitterMs             float64                    `json:"jitter_ms,omitempty"`
	FailureCategory      string                     `json:"failure_category,omitempty"`
	FailureReason        string                     `json:"failure_reason,omitempty"`
	Limitations          []string                   `json:"limitations"`
	ObservedAt           time.Time                  `json:"observed_at"`
}

// ProjectKnowledge converts an auditable RunResult into a structured laboratory
// knowledge entry without ever asserting live ISP performance or production readiness.
func ProjectKnowledge(res RunResult, now time.Time) KnowledgeEntry {
	if now.IsZero() {
		now = res.CompletedAt
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	k := KnowledgeEntry{
		KnowledgeID:          fmt.Sprintf("kn-%s", res.LabRunID),
		LabRunID:             res.LabRunID,
		ProfileID:            res.ProfileID,
		ProfileRevision:      res.ProfileRevision,
		CoreFamily:           res.CoreFamily,
		CoreVersion:          res.CoreVersion,
		CoreBinarySHA256:     res.CoreBinarySHA256,
		ConfigSHA256:         res.ServerConfigSHA256,
		IsolationBackend:     res.IsolationBackend,
		RealRuntimeValidated: res.RealRuntimeValidated,
		ProductionApproved:   false,
		EvidenceSource:       benchmark.SourceLabValidation,
		MeasurementClass:     res.MeasurementClass,
		Verdict:              res.Status,
		FailureCategory:      res.FailureCategory,
		FailureReason:        res.FailureReason,
		ObservedAt:           now.UTC(),
	}
	if res.MTUAssessment != nil {
		k.MTUVerdict = res.MTUAssessment.Verdict
	}
	if res.ProbeMetrics != nil {
		if k.MeasurementClass == "" {
			k.MeasurementClass = res.ProbeMetrics.MeasurementClass
		}
		k.DownloadGoodputMbps = res.ProbeMetrics.DownloadGoodputMbps
		k.UploadGoodputMbps = res.ProbeMetrics.UploadGoodputMbps
		k.RTTP50Ms = res.ProbeMetrics.RTTP50Ms
		k.RTTP95Ms = res.ProbeMetrics.RTTP95Ms
		k.JitterMs = res.ProbeMetrics.JitterMs
	}
	if k.MeasurementClass == benchmark.ClassFunctionalSmoke || (res.ProbeMetrics != nil && res.ProbeMetrics.SmokeTestOnly) {
		k.Limitations = append(k.Limitations, "short functional smoke test only (sub-second/small loopback transfer); NOT a sustained steady-state performance benchmark")
	}
	if !res.RealRuntimeValidated {
		k.Limitations = append(k.Limitations, "no verified real containerized runtime execution completed; compatibility unverified in real core runtime")
	}
	k.Limitations = append(k.Limitations,
		"isolated laboratory evidence only; does NOT establish live Iranian ISP field performance (TCI/Irancell/MCI/Shatel)",
		"production auto-apply remains disabled; requires operator review and active field corroboration",
	)
	return k
}
