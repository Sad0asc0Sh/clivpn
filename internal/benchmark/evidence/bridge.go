// Package evidence bridges validated benchmark results and statistical
// aggregates into internal/optimizer, internal/experiment, authenticated panel
// HTTP handlers, and truthful operator reporting.
package evidence

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"clivpn/internal/benchmark"
	"clivpn/internal/benchmark/aggregate"
	"clivpn/internal/experiment"
	"clivpn/internal/optimizer"
	"clivpn/internal/storage"
)

func metricFromSummary(s aggregate.MetricSummary) optimizer.Metric {
	switch s.State {
	case optimizer.MetricMeasured:
		return optimizer.Measured(s.Median)
	case optimizer.MetricUnsupported:
		return optimizer.Unsupported(s.Reason)
	case optimizer.MetricInvalid:
		return optimizer.Invalid(s.Reason)
	default:
		return optimizer.Missing(s.Reason)
	}
}

// AggregateToMeasurement projects a strict cohort Aggregate into an
// optimizer.Measurement while preserving all explicit Metric states.
func AggregateToMeasurement(a aggregate.Aggregate) optimizer.Measurement {
	var prov string
	if len(a.DistinctRegions) > 0 {
		prov = a.DistinctRegions[0]
	}
	return optimizer.Measurement{
		NodeID:             a.Key.NodeID,
		InboundID:          a.Key.InboundID,
		ConfigRevision:     a.Key.ConfigRevision,
		Protocol:           a.Key.Protocol,
		Transport:          a.Key.Transport,
		Security:           a.Key.Security,
		Source:             string(a.Key.EvidenceSource),
		TrustLevel:         string(a.Key.TrustLevel),
		WorkloadID:         a.Key.WorkloadID,
		ASN:                a.Key.ASN,
		ISP:                a.Key.ISPFamily,
		Province:           prov,
		MeasuredAt:         a.LastMeasuredAt,
		Attempts:           a.TotalAttempts,
		Successes:          optimizer.Measured(float64(a.TotalSuccesses)),
		Failures:           optimizer.Measured(float64(a.TotalFailures)),
		SuccessRate:        a.AuthoritativeSuccessRate,
		DownloadMbps:       metricFromSummary(a.DownloadMbps),
		UploadMbps:         metricFromSummary(a.UploadMbps),
		P50Millis:          metricFromSummary(a.RTTP50Ms),
		P95Millis:          metricFromSummary(a.RTTP95Ms),
		JitterMillis:       metricFromSummary(a.JitterMs),
		RetransmissionRate: metricFromSummary(a.RetransmissionRate),
	}
}

// BuildPurposeEvidence converts persisted aggregates plus inbound remark titles
// into offline shadow Speed/Gaming preview inputs.
func BuildPurposeEvidence(aggs []aggregate.Aggregate, inbounds []storage.Inbound, now time.Time) []optimizer.PurposeEvidence {
	titles := make(map[string]string, len(inbounds))
	for _, inb := range inbounds {
		key := fmt.Sprintf("%s#%d", inb.NodeID, inb.ID)
		if strings.TrimSpace(inb.Tag) != "" {
			titles[key] = inb.Tag
		} else {
			titles[key] = key
		}
	}

	out := make([]optimizer.PurposeEvidence, 0, len(aggs))
	for _, a := range aggs {
		id := fmt.Sprintf("%s#%d", a.Key.NodeID, a.Key.InboundID)
		title := titles[id]
		if title == "" {
			title = id
		}
		code := benchmark.ISPCodeForFamily(a.Key.ISPFamily)
		fresh := a.Fresh && (a.ExpiresAt.IsZero() || !now.After(a.ExpiresAt))
		out = append(out, optimizer.PurposeEvidence{
			ID:             id,
			Title:          title,
			ISPCode:        code,
			EndpointID:     a.Key.EndpointID,
			EvidenceSource: string(a.Key.EvidenceSource),
			Verified: a.OperationalEligible &&
				!a.Key.EvidenceSource.IsLab() &&
				a.Key.EvidenceSource.IsOperationalEligible() &&
				a.Key.PathClassification.EligibleForInboundOperational(),
			Fresh:              fresh,
			Attempts:           a.TotalAttempts,
			IndependentAgents:  a.IndependentAgents,
			IndependentWindows: a.IndependentWindows,
			SuccessRate:        a.AuthoritativeSuccessRate,
			DownloadMbps:       metricFromSummary(a.DownloadMbps),
			UploadMbps:         metricFromSummary(a.UploadMbps),
			P50RTT:             metricFromSummary(a.RTTP50Ms),
			P95RTT:             metricFromSummary(a.RTTP95Ms),
			JitterMillis:       metricFromSummary(a.JitterMs),
			LossRate:           metricFromSummary(a.PacketLossRate),
		})
	}
	return out
}

// RefreshAggregates recomputes cohort aggregates from valid stored results and
// upserts them into SQLite.
func RefreshAggregates(store *storage.Store, opts aggregate.Options, now time.Time) ([]aggregate.Aggregate, error) {
	rows, err := store.QueryBenchmarkResults(storage.BenchmarkResultFilter{Limit: 10000})
	if err != nil {
		return nil, err
	}
	if opts.RegisteredAgentCount <= 0 {
		if agents, err := store.ListBenchmarkAgents(); err == nil {
			opts.RegisteredAgentCount = len(agents)
		}
	}
	aggs := aggregate.Compute(rows, opts, now)
	for _, a := range aggs {
		raw, err := json.Marshal(a)
		if err != nil {
			return nil, err
		}
		rec := storage.BenchmarkAggregateRecord{
			AggregateKey:       a.AggregateKey,
			EvidenceSource:     string(a.Key.EvidenceSource),
			ISPFamily:          a.Key.ISPFamily,
			ASN:                a.Key.ASN,
			NodeID:             a.Key.NodeID,
			InboundID:          a.Key.InboundID,
			ConfigRevision:     a.Key.ConfigRevision,
			Protocol:           a.Key.Protocol,
			Transport:          a.Key.Transport,
			Security:           a.Key.Security,
			WorkloadID:         a.Key.WorkloadID,
			WorkloadVersion:    a.Key.WorkloadVersion,
			EndpointID:         a.Key.EndpointID,
			ExperimentID:       a.Key.ExperimentID,
			CoverageStatus:     string(a.CoverageStatus),
			EvidenceQuality:    a.EvidenceQuality,
			OperationalElig:    a.OperationalEligible,
			SampleCount:        a.TotalAttempts,
			IndependentAgents:  a.IndependentAgents,
			IndependentWindows: a.IndependentWindows,
			PayloadJSON:        string(raw),
			LastMeasuredAt:     a.LastMeasuredAt,
			ComputedAt:         a.ComputedAt,
			ExpiresAt:          a.ExpiresAt,
		}
		if err := store.UpsertBenchmarkAggregate(rec); err != nil {
			return nil, err
		}
	}
	return aggs, nil
}

// LoadAggregates decodes stored aggregates from SQLite.
func LoadAggregates(store *storage.Store, f storage.BenchmarkAggregateFilter, now time.Time) ([]aggregate.Aggregate, error) {
	recs, err := store.QueryBenchmarkAggregates(f, now)
	if err != nil {
		return nil, err
	}
	out := make([]aggregate.Aggregate, 0, len(recs))
	for _, r := range recs {
		var a aggregate.Aggregate
		if err := json.Unmarshal([]byte(r.PayloadJSON), &a); err != nil {
			continue
		}
		out = append(out, a)
	}
	return out, nil
}

func recordToSubmission(r storage.BenchmarkResultRecord) benchmark.ResultSubmission {
	metricOr := func(val float64, st string) optimizer.Metric {
		switch optimizer.MetricState(st) {
		case optimizer.MetricMeasured:
			return optimizer.Measured(val)
		case optimizer.MetricUnsupported:
			return optimizer.Unsupported("recorded_unsupported")
		case optimizer.MetricInvalid:
			return optimizer.Invalid("recorded_invalid")
		default:
			return optimizer.Missing("recorded_missing")
		}
	}
	sr, _ := benchmark.ComputeReliability(r.Attempts, r.Successes, r.Failures, r.Timeouts, r.ConnectFailures, r.Interrupted, r.Completed)
	return benchmark.ResultSubmission{
		SchemaVersion:        r.SchemaVersion,
		ResultID:             r.ResultID,
		JobID:                r.JobID,
		LeaseToken:           r.LeaseToken,
		AgentID:              r.AgentID,
		EndpointID:           r.EndpointID,
		EvidenceSource:       benchmark.EvidenceSource(r.EvidenceSource),
		PathClassification:   benchmark.PathClassification(r.PathClassification),
		AgentNetworkIdentity: r.AgentNetworkIdentity,
		DestinationIdentity:  r.DestinationIdentity,
		EndpointInstanceID:   r.EndpointInstanceID,
		ConnectionContext:    r.ConnectionContext,
		CorroborationToken:   r.CorroborationToken,
		LabRunID:             r.LabRunID,
		ProfileID:            r.ProfileID,
		ProfileRevision:      r.ProfileRevision,
		CoreBinarySHA256:     r.CoreBinarySHA256,
		RegistryRevision:     r.RegistryRevision,
		ValidationStages:     r.ValidationStages,
		NodeID:               r.NodeID,
		InboundID:            r.InboundID,
		ConfigRevision:       r.ConfigRevision,
		Protocol:             r.Protocol,
		Transport:            r.Transport,
		Security:             r.Security,
		CoreVersion:          r.CoreVersion,
		ClientVersion:        r.ClientVersion,
		WorkloadID:           r.WorkloadID,
		WorkloadVersion:      r.WorkloadVersion,
		Region:               r.Region,
		AccessType:           benchmark.AccessType(r.AccessType),
		ExperimentID:         r.ExperimentID,
		ExperimentArm:        r.ExperimentArm,
		PairID:               r.PairID,
		MeasuredAt:           r.MeasuredAt,
		WindowStart:          r.WindowStart,
		WindowEnd:            r.WindowEnd,
		WarmupMs:             r.WarmupMs,
		DurationMs:           r.DurationMs,
		Parallelism:          r.Parallelism,
		Attempts:             r.Attempts,
		Successes:            r.Successes,
		Failures:             r.Failures,
		Timeouts:             r.Timeouts,
		ConnectFailures:      r.ConnectFailures,
		Interrupted:          r.Interrupted,
		Completed:            r.Completed,
		SuccessRate:          sr,
		DLAttemptedBytes:     r.DLAttemptedBytes,
		DLTransferredBytes:   r.DLTransferredBytes,
		DLDurationMs:         r.DLDurationMs,
		DLGoodputMbps:        metricOr(r.DLGoodputMbps, r.DLGoodputState),
		ULAttemptedBytes:     r.ULAttemptedBytes,
		ULTransferredBytes:   r.ULTransferredBytes,
		ULDurationMs:         r.ULDurationMs,
		ULGoodputMbps:        metricOr(r.ULGoodputMbps, r.ULGoodputState),
		WarmupBytes:          r.WarmupBytes,
		ProbeBytes:           r.ProbeBytes,
		InterruptedBytes:     r.InterruptedBytes,
		EstimatedWireBytes:   r.EstimatedWireBytes,
		ConnectMs:            metricOr(r.ConnectMs, r.ConnectState),
		RTTP50Ms:             metricOr(r.RTTP50Ms, r.RTTP50State),
		RTTP95Ms:             metricOr(r.RTTP95Ms, r.RTTP95State),
		RTTP99Ms:             metricOr(r.RTTP99Ms, r.RTTP99State),
		LoadedRTTMs:          metricOr(r.LoadedRTTMs, r.LoadedRTTState),
		JitterMs:             metricOr(r.JitterMs, r.JitterState),
		PacketLossRate:       metricOr(r.PacketLossRate, r.PacketLossState),
		RetransmissionRate:   metricOr(r.RetransRate, r.RetransState),
		CancelReason:         r.CancelReason,
		PayloadSHA256:        r.PayloadSHA256,
	}
}

// EvaluateExperiment executes a controlled A/B experiment evaluation from stored
// definition + results and persists an advisory ExperimentEvaluationRecord with
// DeploymentApproved always set to false.
func EvaluateExperiment(store *storage.Store, expID string, p optimizer.Policy, now time.Time) (experiment.EvaluationSummary, error) {
	defRec, err := store.ExperimentDefinitionByID(expID)
	if err != nil {
		return experiment.EvaluationSummary{}, err
	}
	var ctxMeta experiment.MeasurementContext
	if strings.TrimSpace(defRec.ContextJSON) != "" {
		_ = json.Unmarshal([]byte(defRec.ContextJSON), &ctxMeta)
	}
	def := experiment.Definition{
		ExperimentID:      defRec.ExperimentID,
		Name:              defRec.Name,
		BaselineArm:       defRec.BaselineArm,
		CandidateArm:      defRec.CandidateArm,
		BaselineRevision:  defRec.BaselineRevision,
		CandidateRevision: defRec.CandidateRevision,
		WorkloadID:        defRec.WorkloadID,
		WorkloadVersion:   defRec.WorkloadVersion,
		EndpointID:        defRec.EndpointID,
		PolicyVersion:     defRec.PolicyVersion,
		AllowProtocolDiff: defRec.AllowProtocolDiff,
		AllowLabEvidence:  defRec.AllowLabEvidence,
		Context:           ctxMeta,
		Authenticated:     defRec.Status != "rejected" && defRec.Status != "cancelled",
		CreatedBy:         defRec.CreatedBy,
		CreatedAt:         defRec.CreatedAt,
	}

	rows, err := store.QueryBenchmarkResults(storage.BenchmarkResultFilter{ExperimentID: expID, Limit: 5000})
	if err != nil {
		return experiment.EvaluationSummary{}, err
	}
	byPair := map[string]struct {
		base, cand *storage.BenchmarkResultRecord
	}{}
	var baseRows, candRows []storage.BenchmarkResultRecord
	for i := range rows {
		r := rows[i]
		if r.Invalidated || r.ValidationStatus == benchmark.ValidationRejected || r.ValidationStatus == benchmark.ValidationFlagged || len(r.ValidationFlags) > 0 {
			continue
		}
		isBase := r.ExperimentArm == def.BaselineArm || (r.ExperimentArm == "" && r.ConfigRevision == def.BaselineRevision)
		isCand := r.ExperimentArm == def.CandidateArm || (r.ExperimentArm == "" && r.ConfigRevision == def.CandidateRevision)
		if isBase {
			baseRows = append(baseRows, r)
		} else if isCand {
			candRows = append(candRows, r)
		}
		if r.PairID != "" {
			entry := byPair[r.PairID]
			rc := r
			if isBase {
				entry.base = &rc
			} else if isCand {
				entry.cand = &rc
			}
			byPair[r.PairID] = entry
		}
	}

	var pairs []experiment.PairedObservation
	for pid, pr := range byPair {
		if pr.base != nil && pr.cand != nil {
			obsAt := pr.base.MeasuredAt
			if pr.cand.MeasuredAt.After(obsAt) {
				obsAt = pr.cand.MeasuredAt
			}
			pairs = append(pairs, experiment.PairedObservation{
				PairID:     pid,
				ObservedAt: obsAt,
				Baseline:   recordToSubmission(*pr.base),
				Candidate:  recordToSubmission(*pr.cand),
			})
		}
	}

	baseAggs := aggregate.Compute(baseRows, aggregate.DefaultOptions(), now)
	candAggs := aggregate.Compute(candRows, aggregate.DefaultOptions(), now)
	var bMeas, cMeas optimizer.Measurement
	matchedAgg := false
	bestRank := -1
	for _, ba := range baseAggs {
		for _, ca := range candAggs {
			if ba.Key.PathClassification == ca.Key.PathClassification && ba.Key.TrustLevel == ca.Key.TrustLevel {
				r := benchmark.TrustLevelRank(ba.Key.TrustLevel)
				if !matchedAgg || r > bestRank {
					bMeas = AggregateToMeasurement(ba)
					cMeas = AggregateToMeasurement(ca)
					bestRank = r
					matchedAgg = true
				}
			}
		}
	}
	if !matchedAgg {
		if len(baseAggs) > 0 {
			bMeas = AggregateToMeasurement(baseAggs[0])
		}
		if len(candAggs) > 0 {
			cMeas = AggregateToMeasurement(candAggs[0])
		}
	}

	sum := experiment.Evaluate(def, pairs, bMeas, cMeas, p, now)
	sum.DeploymentApproved = false
	sum.OptimizerResult.DeploymentApproved = false

	rawSum, _ := json.Marshal(sum)
	evalID := randomEvalID()
	_ = store.InsertExperimentEvaluation(storage.ExperimentEvaluationRecord{
		EvaluationID:       evalID,
		ExperimentID:       expID,
		PairID:             sum.PairID,
		PolicyVersion:      optimizer.PolicyVersion,
		DecisionID:         sum.OptimizerResult.DecisionID,
		ReviewEligible:     sum.OptimizerResult.ReviewEligible,
		DeploymentApproved: false,
		Comparable:         sum.Comparable,
		SummaryJSON:        string(rawSum),
		EvaluatedAt:        now.UTC(),
	})
	return sum, nil
}

func randomEvalID() string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return "eval_" + hex.EncodeToString(b[:])
}

func formatMetricSummaryValue(m aggregate.MetricSummary, suffix string) string {
	switch m.State {
	case optimizer.MetricMeasured:
		return fmt.Sprintf("%.2f %s (n=%d)", m.Median, suffix, m.Count)
	case optimizer.MetricUnsupported:
		return "unsupported"
	default:
		return "INSUFFICIENT_EVIDENCE"
	}
}

// FormatISPReport renders a truthful per-ISP operational summary matching the
// required Section 16 schema, never inventing missing values or authorizing deployment.
func FormatISPReport(cov aggregate.ISPCoverageReport) string {
	dlVal := "INSUFFICIENT_EVIDENCE"
	ulVal := "INSUFFICIENT_EVIDENCE"
	p95Val := "INSUFFICIENT_EVIDENCE"
	jitVal := "INSUFFICIENT_EVIDENCE"
	lastMeas := "N/A"
	if cov.LatestAggregate != nil {
		a := cov.LatestAggregate
		dlVal = formatMetricSummaryValue(a.DownloadMbps, "Mbps")
		ulVal = formatMetricSummaryValue(a.UploadMbps, "Mbps")
		p95Val = formatMetricSummaryValue(a.RTTP95Ms, "ms")
		jitVal = formatMetricSummaryValue(a.JitterMs, "ms")
	}
	if !cov.LastMeasuredAt.IsZero() {
		lastMeas = cov.LastMeasuredAt.UTC().Format(time.RFC3339)
	}
	return fmt.Sprintf(
		"ISP: %s\nEvidence source: %s\nVerified agents: %d\nIndependent windows: %d\nDownload median: %s\nUpload median: %s\nP95 RTT: %s\nJitter: %s\nEvidence quality: %s\nLast measured: %s\nDeployment authorization: %v",
		cov.ISPFamily,
		cov.EvidenceSource,
		cov.VerifiedAgents,
		cov.IndependentWindows,
		dlVal,
		ulVal,
		p95Val,
		jitVal,
		cov.EvidenceQuality,
		lastMeas,
		false,
	)
}

// FormatISPReportFA renders the Persian operational summary for one ISP.
func FormatISPReportFA(cov aggregate.ISPCoverageReport) string {
	dlVal := "INSUFFICIENT_EVIDENCE"
	ulVal := "INSUFFICIENT_EVIDENCE"
	p95Val := "INSUFFICIENT_EVIDENCE"
	jitVal := "INSUFFICIENT_EVIDENCE"
	lastMeas := "ندارد"
	if cov.LatestAggregate != nil {
		a := cov.LatestAggregate
		dlVal = formatMetricSummaryValue(a.DownloadMbps, "Mbps")
		ulVal = formatMetricSummaryValue(a.UploadMbps, "Mbps")
		p95Val = formatMetricSummaryValue(a.RTTP95Ms, "ms")
		jitVal = formatMetricSummaryValue(a.JitterMs, "ms")
	}
	if !cov.LastMeasuredAt.IsZero() {
		lastMeas = cov.LastMeasuredAt.UTC().Format(time.RFC3339)
	}
	return fmt.Sprintf(
		"اپراتور: %s (%s)\nمنبع شواهد: %s\nآزمایشگرهای تاییدشده: %d | پنجره‌های مستقل: %d\nمیانه دانلود: %s | میانه آپلود: %s\nRTT P95: %s | جیتر: %s\nکیفیت شواهد: %s | وضعیت پوشش: %s\nآخرین اندازه‌گیری: %s\nمجوز اعمال خودکار: false",
		cov.ISPFamily, cov.DisplayCode,
		cov.EvidenceSource,
		cov.VerifiedAgents, cov.IndependentWindows,
		dlVal, ulVal,
		p95Val, jitVal,
		cov.EvidenceQuality, cov.CoverageStatus,
		lastMeas,
	)
}
