package benchmark

import (
	"fmt"
	"math"
	"regexp"
	"strings"
	"time"

	"clivpn/internal/geoip"
	"clivpn/internal/optimizer"
	"clivpn/internal/storage"
)

const (
	ValidationValid    = "valid"
	ValidationFlagged  = "flagged"
	ValidationRejected = "rejected"
)

var (
	ip4Regex   = regexp.MustCompile(`\b\d{1,3}(?:\.\d{1,3}){3}\b`)
	ip6Regex   = regexp.MustCompile(`\b[0-9a-fA-F]{0,4}(?::[0-9a-fA-F]{0,4}){2,7}\b`)
	uuidRegex  = regexp.MustCompile(`\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b`)
	tokenRegex = regexp.MustCompile(`(?i)(?:bearer\s+[A-Za-z0-9._\-]+|sk-[A-Za-z0-9]{12,})`)
)

func hasSensitiveLiteral(s string) bool {
	if strings.TrimSpace(s) == "" {
		return false
	}
	return ip4Regex.MatchString(s) || ip6Regex.MatchString(s) || uuidRegex.MatchString(s) || tokenRegex.MatchString(s)
}

func scrubSensitive(s string) string {
	s = ip4Regex.ReplaceAllString(s, "[redacted-ip]")
	s = ip6Regex.ReplaceAllString(s, "[redacted-ip]")
	s = uuidRegex.ReplaceAllString(s, "[redacted-id]")
	s = tokenRegex.ReplaceAllString(s, "[redacted-secret]")
	return strings.TrimSpace(s)
}

// ValidateOptions configures server-side submission checks.
type ValidateOptions struct {
	MaxClockSkew                    time.Duration
	MaxJobBytes                     int64
	MaxGoodputMbps                  float64
	MaxRTTMs                        float64
	AuthoritativeSource             EvidenceSource
	AuthoritativeEndpointInstanceID string
	CorroborationSecret             string
	InboundTraversalSecret          string
	AuthoritativeEgressHash         string
}

func DefaultValidateOptions() ValidateOptions {
	return ValidateOptions{
		MaxClockSkew:   2 * time.Minute,
		MaxJobBytes:    256 << 20,
		MaxGoodputMbps: 100000,
		MaxRTTMs:       60000,
	}
}

// ValidationReport records the authoritative outcome of server-side validation.
type ValidationReport struct {
	Valid                    bool
	Status                   string
	RejectedReasons          []string
	Flags                    []string
	SanitizedSubmission      ResultSubmission
	AuthoritativeSuccessRate optimizer.Metric
	AuthoritativeDLGoodput   optimizer.Metric
	AuthoritativeULGoodput   optimizer.Metric
	CanonicalSHA256          string
}

func validFiniteNonNeg(m optimizer.Metric, upper float64) bool {
	if !m.Usable() {
		return m.State == optimizer.MetricMissing || m.State == optimizer.MetricUnsupported
	}
	v := m.Value
	return !math.IsNaN(v) && !math.IsInf(v, 0) && v >= 0 && (upper <= 0 || v <= upper)
}

// ResultSubmission, agent, job, and options. Authoritative job metadata is
// bound strictly: agent submissions may never override job identity, revision,
// protocol, workload, experiment attribution, or lease state.
func ValidateSubmission(
	sub ResultSubmission,
	agent storage.BenchmarkAgent,
	job storage.BenchmarkJob,
	opts ValidateOptions,
	now time.Time,
) ValidationReport {
	def := DefaultValidateOptions()
	if opts.MaxClockSkew <= 0 {
		opts.MaxClockSkew = def.MaxClockSkew
	}
	if opts.MaxJobBytes <= 0 {
		opts.MaxJobBytes = def.MaxJobBytes
	}
	if opts.MaxGoodputMbps <= 0 {
		opts.MaxGoodputMbps = def.MaxGoodputMbps
	}
	if opts.MaxRTTMs <= 0 {
		opts.MaxRTTMs = def.MaxRTTMs
	}

	rep := ValidationReport{
		Status:              ValidationValid,
		SanitizedSubmission: sub,
	}
	reject := func(reason string) {
		rep.RejectedReasons = append(rep.RejectedReasons, reason)
	}
	flag := func(reason string) {
		rep.Flags = append(rep.Flags, reason)
	}

	// 1. Schema and authoritative job identity checks.
	if sub.SchemaVersion != ResultSchemaVersion {
		reject(fmt.Sprintf("unsupported_schema_version:%d", sub.SchemaVersion))
	}
	if strings.TrimSpace(sub.ResultID) == "" {
		reject("missing_result_id")
	}
	if strings.TrimSpace(sub.JobID) == "" || sub.JobID != job.JobID {
		reject("job_id_mismatch")
	}
	if strings.TrimSpace(sub.AgentID) == "" || sub.AgentID != agent.AgentID || job.AgentID != agent.AgentID {
		reject("agent_id_mismatch")
	}
	if strings.TrimSpace(sub.EndpointID) == "" || sub.EndpointID != job.EndpointID {
		reject("endpoint_id_mismatch")
	}
	if agent.EnrollmentStatus != "enrolled" || !agent.RevokedAt.IsZero() {
		reject("agent_not_enrolled_or_revoked")
	}
	if job.State != "" && job.State != "leased" && job.State != "running" {
		reject("invalid_job_state:" + job.State)
	}
	if !job.ExpiresAt.IsZero() && now.After(job.ExpiresAt) {
		reject("job_lease_expired")
	}
	if job.LeaseToken != "" && sub.LeaseToken != job.LeaseToken {
		reject("lease_token_mismatch")
	}
	if strings.TrimSpace(sub.WorkloadID) == "" || (job.WorkloadID != "" && sub.WorkloadID != job.WorkloadID) {
		reject("workload_id_mismatch")
	}
	if strings.TrimSpace(sub.WorkloadVersion) == "" {
		reject("missing_workload_version")
	} else if job.WorkloadVersion != "" && sub.WorkloadVersion != job.WorkloadVersion {
		reject("workload_version_mismatch")
	}
	if sub.NodeID != job.NodeID {
		reject("node_id_mismatch")
	}
	if sub.InboundID != job.InboundID {
		reject("inbound_id_mismatch")
	}
	if sub.ConfigRevision != job.ConfigRevision {
		reject("config_revision_mismatch")
	}
	if sub.Protocol != job.Protocol {
		reject("protocol_mismatch")
	}
	if sub.Transport != job.Transport {
		reject("transport_mismatch")
	}
	if sub.Security != job.Security {
		reject("security_mismatch")
	}
	if sub.ExperimentID != job.ExperimentID {
		reject("experiment_id_mismatch")
	}
	if sub.ExperimentArm != job.ExperimentArm {
		reject("experiment_arm_mismatch")
	}
	if sub.PairID != job.PairID {
		reject("pair_id_mismatch")
	}
	if job.CoreVersion != "" && sub.CoreVersion != job.CoreVersion {
		reject("core_version_mismatch")
	}
	if job.ClientVersion != "" && sub.ClientVersion != job.ClientVersion {
		reject("client_version_mismatch")
	}

	// 2. Evidence source & measurement path provenance integrity.
	if !sub.EvidenceSource.Valid() {
		reject("invalid_evidence_source")
	}
	if opts.AuthoritativeSource != "" {
		if sub.EvidenceSource != opts.AuthoritativeSource {
			reject("evidence_source_mismatch")
		}
		rep.SanitizedSubmission.EvidenceSource = opts.AuthoritativeSource
	}
	if sub.PathClassification == "" {
		rep.SanitizedSubmission.PathClassification = PathUnverified
	} else if !sub.PathClassification.Valid() {
		reject("invalid_path_classification")
	}
	if rep.SanitizedSubmission.EvidenceSource == SourceLabValidation && rep.SanitizedSubmission.PathClassification != PathControlledLab {
		reject("lab_evidence_must_use_controlled_lab_path")
	}
	if job.ExpectedPathClass != "" && string(rep.SanitizedSubmission.PathClassification) != job.ExpectedPathClass {
		reject("path_classification_mismatch")
	}
	if rep.SanitizedSubmission.EvidenceSource == SourceActiveBenchmark {
		switch rep.SanitizedSubmission.PathClassification {
		case PathIndependentlyCorroborated:
			instID := strings.TrimSpace(rep.SanitizedSubmission.EndpointInstanceID)
			epMatch := strings.TrimSpace(opts.AuthoritativeEndpointInstanceID) != "" &&
				instID == strings.TrimSpace(opts.AuthoritativeEndpointInstanceID)
			sigOK := strings.TrimSpace(opts.CorroborationSecret) != "" &&
				VerifyCorroborationProof(job.JobID, job.LeaseToken, instID, opts.CorroborationSecret, rep.SanitizedSubmission.CorroborationToken)
			if !epMatch || !sigOK {
				rep.SanitizedSubmission.PathClassification = PathUnverified
				flag("corroboration_unverified_server_side")
			} else if job.InboundID > 0 {
				egressHash := strings.TrimSpace(opts.AuthoritativeEgressHash)
				if egressHash == "" {
					egressHash = strings.TrimSpace(rep.SanitizedSubmission.ObservedEgressHash)
				}
				travOK := strings.TrimSpace(opts.InboundTraversalSecret) != "" &&
					VerifyInboundTraversalProof(job.JobID, job.LeaseToken, job.NodeID, job.InboundID, instID, egressHash, opts.InboundTraversalSecret, rep.SanitizedSubmission.TraversalProofToken)
				if !travOK {
					// Endpoint Bearer auth HMAC proves destination identity only; it is NOT proof of VPN inbound traversal.
					rep.SanitizedSubmission.PathClassification = PathEndpointAuthenticated
					flag("endpoint_auth_only_not_inbound_traversal")
				}
			}
		case PathOperatorAttested:
			if strings.TrimSpace(job.ExpectedPathClass) == "" {
				rep.SanitizedSubmission.PathClassification = PathUnverified
				flag("unverified_agent_path_claim")
			}
		}
	}
	rep.SanitizedSubmission.TrustLevel = DeriveTrustLevel(rep.SanitizedSubmission.EvidenceSource, rep.SanitizedSubmission.PathClassification)

	// 3. Clock skew and window ordering.
	if sub.MeasuredAt.IsZero() || sub.WindowStart.IsZero() || sub.WindowEnd.IsZero() {
		reject("missing_measurement_timestamps")
	} else {
		skew := now.Sub(sub.MeasuredAt)
		if skew < 0 {
			skew = -skew
		}
		if skew > opts.MaxClockSkew {
			reject(fmt.Sprintf("clock_skew_exceeded:%s", skew))
		}
		if sub.WindowEnd.Before(sub.WindowStart) {
			reject("window_end_before_start")
		}
		if sub.WindowEnd.Sub(now) > opts.MaxClockSkew {
			reject("window_end_in_future")
		}
	}

	if sub.Parallelism <= 0 || sub.Parallelism > 16 {
		reject("invalid_parallelism")
	}
	if sub.WarmupMs < 0 || sub.DurationMs < 0 || sub.DLDurationMs < 0 || sub.ULDurationMs < 0 {
		reject("negative_duration")
	}

	// 4. Privacy checks on descriptive metadata fields.
	for field, val := range map[string]string{
		"region":                 sub.Region,
		"core_version":           sub.CoreVersion,
		"client_version":         sub.ClientVersion,
		"workload_id":            sub.WorkloadID,
		"cancel_reason":          sub.CancelReason,
		"agent_network_identity": sub.AgentNetworkIdentity,
		"destination_identity":   sub.DestinationIdentity,
		"connection_context":     sub.ConnectionContext,
	} {
		if hasSensitiveLiteral(val) {
			flag("sensitive_literal_scrubbed:" + field)
		}
	}
	rep.SanitizedSubmission.Region = geoip.CleanProvince(scrubSensitive(sub.Region))
	rep.SanitizedSubmission.CoreVersion = scrubSensitive(sub.CoreVersion)
	rep.SanitizedSubmission.ClientVersion = scrubSensitive(sub.ClientVersion)
	rep.SanitizedSubmission.WorkloadID = scrubSensitive(sub.WorkloadID)
	rep.SanitizedSubmission.CancelReason = scrubSensitive(sub.CancelReason)
	rep.SanitizedSubmission.AgentNetworkIdentity = scrubSensitive(sub.AgentNetworkIdentity)
	rep.SanitizedSubmission.DestinationIdentity = scrubSensitive(sub.DestinationIdentity)
	rep.SanitizedSubmission.EndpointInstanceID = scrubSensitive(sub.EndpointInstanceID)
	rep.SanitizedSubmission.ConnectionContext = scrubSensitive(sub.ConnectionContext)

	// 5. Authoritative reliability accounting.
	authRel, relErr := ComputeReliability(sub.Attempts, sub.Successes, sub.Failures, sub.Timeouts, sub.ConnectFailures, sub.Interrupted, sub.Completed)
	if relErr != nil {
		reject("inconsistent_sample_counts:" + relErr.Error())
	}
	rep.AuthoritativeSuccessRate = authRel
	if sub.SuccessRate.State == optimizer.MetricInvalid {
		reject("invalid_client_success_rate")
	}
	if sub.SuccessRate.Usable() {
		if !validFiniteNonNeg(sub.SuccessRate, 1) {
			reject("client_success_rate_out_of_range")
		} else if authRel.Usable() && math.Abs(sub.SuccessRate.Value-authRel.Value) > 1e-3 {
			reject(fmt.Sprintf("contradictory_client_success_rate:claimed=%.4f,actual=%.4f", sub.SuccessRate.Value, authRel.Value))
		}
	}
	rep.SanitizedSubmission.SuccessRate = authRel

	// 6. Byte accounting (including warmup, probes, interrupted bytes, overflow safety)
	// and application goodput verification.
	if sub.DLAttemptedBytes < 0 || sub.DLTransferredBytes < 0 || sub.ULAttemptedBytes < 0 || sub.ULTransferredBytes < 0 ||
		sub.WarmupBytes < 0 || sub.ProbeBytes < 0 || sub.InterruptedBytes < 0 || sub.EstimatedWireBytes < 0 {
		reject("negative_transferred_bytes")
	}
	totalBytes, okTotal := TotalAccountedAppBytes(sub)
	if !okTotal {
		reject("byte_accounting_overflow")
	}
	if okTotal && totalBytes > opts.MaxJobBytes {
		reject("transferred_bytes_exceed_max_job_bytes")
	}
	if okTotal && job.ByteBudget > 0 && totalBytes > job.ByteBudget {
		reject("transferred_bytes_exceed_job_budget")
	}
	if rep.SanitizedSubmission.EstimatedWireBytes == 0 && totalBytes > 0 {
		if wb, ok := EstimateWireBytes(totalBytes, sub.Attempts); ok {
			rep.SanitizedSubmission.EstimatedWireBytes = wb
		}
	}
	if sub.DLAttemptedBytes > 0 && sub.DLTransferredBytes > sub.DLAttemptedBytes {
		reject("dl_transferred_exceeds_attempted")
	}
	if sub.ULAttemptedBytes > 0 && sub.ULTransferredBytes > sub.ULAttemptedBytes {
		reject("ul_transferred_exceeds_attempted")
	}

	authDL := ComputeGoodputMetric(sub.DLAttemptedBytes, sub.DLTransferredBytes, SafeDurationMs(sub.DLDurationMs, 24*time.Hour), "download_not_measured")
	authUL := ComputeGoodputMetric(sub.ULAttemptedBytes, sub.ULTransferredBytes, SafeDurationMs(sub.ULDurationMs, 24*time.Hour), "upload_not_measured")
	rep.AuthoritativeDLGoodput = authDL
	rep.AuthoritativeULGoodput = authUL

	checkGoodputClaim := func(label string, claimed, auth optimizer.Metric) {
		if claimed.State == optimizer.MetricInvalid {
			reject("invalid_client_" + label + "_goodput")
			return
		}
		if !claimed.Usable() {
			return
		}
		if !validFiniteNonNeg(claimed, opts.MaxGoodputMbps) {
			reject(label + "_goodput_out_of_range")
			return
		}
		if auth.Usable() {
			diff := math.Abs(claimed.Value - auth.Value)
			tol := math.Max(0.05, 0.05*auth.Value)
			if diff > tol {
				reject(fmt.Sprintf("contradictory_%s_goodput:claimed=%.3f,computed=%.3f", label, claimed.Value, auth.Value))
			}
		} else if auth.State == optimizer.MetricInvalid {
			reject(label + "_goodput_invalid_duration_or_bytes")
		}
	}
	checkGoodputClaim("dl", sub.DLGoodputMbps, authDL)
	checkGoodputClaim("ul", sub.ULGoodputMbps, authUL)
	rep.SanitizedSubmission.DLGoodputMbps = authDL
	rep.SanitizedSubmission.ULGoodputMbps = authUL

	if sub.GoodputKind == "" {
		rep.SanitizedSubmission.GoodputKind = GoodputApplication
	}

	// 7. Timing, percentile, jitter, and loss sanity.
	for name, m := range map[string]optimizer.Metric{
		"connect_ms":    sub.ConnectMs,
		"rtt_p50_ms":    sub.RTTP50Ms,
		"rtt_p95_ms":    sub.RTTP95Ms,
		"rtt_p99_ms":    sub.RTTP99Ms,
		"loaded_rtt_ms": sub.LoadedRTTMs,
		"jitter_ms":     sub.JitterMs,
	} {
		if m.State == optimizer.MetricInvalid || !validFiniteNonNeg(m, opts.MaxRTTMs) {
			reject("invalid_timing_metric:" + name)
		}
	}
	if sub.RTTP50Ms.Usable() && sub.RTTP95Ms.Usable() && sub.RTTP95Ms.Value+1e-9 < sub.RTTP50Ms.Value {
		reject("rtt_p95_below_p50")
	}
	if sub.RTTP95Ms.Usable() && sub.RTTP99Ms.Usable() && sub.RTTP99Ms.Value+1e-9 < sub.RTTP95Ms.Value {
		reject("rtt_p99_below_p95")
	}
	if strings.EqualFold(strings.TrimSpace(sub.JitterDefinition), "p95_minus_p50") {
		reject("invalid_jitter_definition_p95_minus_p50")
	}
	if !validFiniteNonNeg(sub.PacketLossRate, 1) || sub.PacketLossRate.State == optimizer.MetricInvalid {
		reject("invalid_packet_loss_rate")
	}
	if !validFiniteNonNeg(sub.RetransmissionRate, 1) || sub.RetransmissionRate.State == optimizer.MetricInvalid {
		reject("invalid_retransmission_rate")
	}

	// 8. Identity & anomaly flags (do not silently masquerade as Iranian ISP evidence).
	accType, _ := ParseAccessType(string(sub.AccessType), agent.AccessTypeVerified)
	if accType == AccessUnknown {
		accType, _ = ParseAccessType(agent.AccessType, agent.AccessTypeVerified)
	}
	idCheck := CheckAgentIdentity(agent.ExpectedISP, agent.ExpectedASN, geoip.Info{
		ASN:      agent.ObservedASN,
		ISP:      agent.ObservedISP,
		Country:  agent.ObservedCountry,
		Province: agent.ObservedRegion,
	}, accType)
	if idCheck.ISPMismatch {
		flag("isp_identity_mismatch:" + idCheck.Detail)
	}
	if idCheck.ForeignVPS {
		flag("foreign_vps_not_last_mile:" + idCheck.Detail)
	}
	if rep.SanitizedSubmission.EvidenceSource == SourceActiveBenchmark &&
		job.InboundID > 0 &&
		!rep.SanitizedSubmission.PathClassification.EligibleForInboundOperational() {
		flag("path_unverified_for_inbound")
	}
	if sub.Attempts >= 10 && sub.JitterMs.Usable() && sub.JitterMs.Value == 0 && sub.RTTP95Ms.Usable() && sub.RTTP95Ms.Value > 0 {
		flag("suspicious_zero_jitter")
	}
	if (sub.DLTransferredBytes > 0 && sub.DLDurationMs > 0 && sub.DLDurationMs < 100) ||
		(sub.ULTransferredBytes > 0 && sub.ULDurationMs > 0 && sub.ULDurationMs < 100) {
		flag("suspiciously_short_transfer_window")
	}
	actualClass := ClassifyMeasurement(rep.SanitizedSubmission)
	if sub.MeasurementClass == ClassSustainedBenchmark && actualClass != ClassSustainedBenchmark {
		flag("downgraded_to_functional_smoke")
	}
	rep.SanitizedSubmission.MeasurementClass = actualClass

	if len(rep.RejectedReasons) > 0 {
		rep.Valid = false
		rep.Status = ValidationRejected
	} else if len(rep.Flags) > 0 {
		rep.Valid = true
		rep.Status = ValidationFlagged
	} else {
		rep.Valid = true
		rep.Status = ValidationValid
	}
	rep.CanonicalSHA256 = sub.CanonicalPayloadHash()
	return rep
}
