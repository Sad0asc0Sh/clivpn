package automation

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"clivpn/internal/ai"
	"clivpn/internal/config"
	"clivpn/internal/learning"
	"clivpn/internal/storage"
)

// Bounds for the sanitized Phase 7 supervision context. Catalogs stay small enough for a
// model prompt while still covering every resource class the diagnosis may cite.
const (
	supervisionCatalogLimit       = 96
	supervisionEvidenceLimit      = 64
	dnsDiscoveryFreshWindow       = 6 * time.Hour
	syncEvidenceFreshWindow       = time.Hour
	benchmarkEvidenceFreshWindow  = 24 * time.Hour
	operationEvidenceFreshWindow  = 6 * time.Hour
	supervisionIncidentHistoryMax = 20
)

// enrichAIWithSupervisionContext adds the Phase 7 structured-supervision context: opaque
// resource/evidence catalogs, DNS inventory counts, mapping confidence, configuration
// revisions, incident history, change/rollback outcomes, operator policy, and protection
// status. All free text is excluded or already sanitized.
func enrichAIWithSupervisionContext(store *storage.Store, cfg *config.Config, in *ai.Input, now time.Time) {
	if store == nil {
		return
	}
	sc := &ai.SupervisionContext{SchemaVersion: ai.SupervisionInputSchemaVersion}
	sc.DNSInventory = buildDNSInventorySummary(store, now)
	sc.MappingConfidence = buildMappingConfidenceSummary(store)
	sc.ConfigurationRevisions = buildConfigurationRevisions(store, now)
	sc.IncidentHistory = buildIncidentHistory(store, now)
	sc.ChangeOutcomes, sc.RollbackHistory = buildChangeHistory(store)
	sc.OperatorPolicy = buildOperatorPolicySummary(store, cfg)
	sc.ProtectionStatus = buildProtectionStatus(store)

	var inbounds []ai.SanitizedInboundSummary
	var edges []ai.SanitizedDependencyEdgeSummary
	var syncs []ai.SanitizedSyncStatusSummary
	if in.Inventory != nil {
		inbounds = in.Inventory.Inbounds
		edges = in.Inventory.Edges
		syncs = in.Inventory.SyncStatuses
	}
	var endpointIDs []string
	if eps, err := store.ListServiceEndpoints(); err == nil {
		for _, ep := range eps {
			endpointIDs = append(endpointIDs, ep.ServiceID)
		}
	}
	var nodeIDs []string
	if nodes, err := store.Nodes(); err == nil {
		for _, n := range nodes {
			nodeIDs = append(nodeIDs, n.ID)
		}
	}
	sc.Resources = ai.BuildResourceCatalog(inbounds, edges, endpointIDs, nodeIDs, syncs, in.OpenIncidents)
	if ops, err := store.ListAutomationOperations("", 10); err == nil {
		for _, op := range ops {
			sc.Resources = append(sc.Resources, ai.ResourceRef{
				ID:    operationResourceID(op.OperationID),
				Kind:  ai.ResourceKindOperation,
				State: operationResourceState(op),
			})
		}
	}
	if rems, err := store.Operations(10); err == nil {
		for _, op := range rems {
			if op.OperationID == "" {
				continue
			}
			sc.Resources = append(sc.Resources, ai.ResourceRef{
				ID:    operationResourceID(op.OperationID),
				Kind:  ai.ResourceKindOperation,
				State: ai.ResourceStateUnknown,
			})
		}
	}
	decisions, derr := store.ListDecisionMemory(storage.DecisionMemoryFilter{Limit: 400})
	sc.Evidence = buildSupervisionEvidence(store, in, now, decisions)
	switch {
	case derr != nil:
		// Unreadable history is not the same as empty history and must be reported as such.
		sc.DecisionMemory = &ai.DecisionMemorySummary{
			SchemaVersion:   "clivpn.decision_memory.v1",
			MissingEvidence: []string{"decision_memory_unreadable"},
		}
	default:
		windows, aggregateWindows, windowCov, werr := passiveLearningWindows(store, now.Add(-6*time.Hour), now)
		faults, ferr := faultEventsFromIncidents(store)
		capacityState := learning.CapacityLimitUnknown
		var capacitySeries []learning.CapacitySeries
		if samples, serr := store.ListNodeCapacitySamples(now.Add(-24*time.Hour), "", 1000); serr != nil {
			capacityState = learning.CapacityUnreadable
		} else {
			capacitySeries = learning.CapacitySeriesFromSamples(samples)
			switch {
			case len(capacitySeries) > 0:
				capacityState = learning.CapacityAvailable
			case len(samples) > 0:
				capacityState = learning.CapacityHistoryMissing
			}
		}
		summ := learning.BuildSummary(decisions, learning.SummaryOptions{
			Windows:          windows,
			AggregateWindows: aggregateWindows,
			WindowCoverage:   windowCov,
			Faults:           faults,
			CapacitySeries:   capacitySeries,
			CapacityState:    capacityState,
			Now:              now,
		})
		if werr != nil {
			summ.MissingEvidence = append(summ.MissingEvidence, "measurement_windows_unreadable")
		}
		if ferr != nil {
			summ.MissingEvidence = append(summ.MissingEvidence, "incident_history_unreadable")
		}
		sc.DecisionMemory = toAIDecisionMemory(summ)
	}
	in.Supervision = sc
}

// passiveLearningWindows aggregates persisted 5-minute passive rows into comparable
// learning windows per ISP. It never synthesizes missing counters as zeros.
func passiveLearningWindows(store *storage.Store, since, until time.Time) ([]learning.Window, []learning.Window, learning.WindowSamplingCoverage, error) {
	rows, err := store.ListPassiveRouteWindows(since, until, "", 0)
	if err != nil {
		return nil, nil, learning.WindowSamplingCoverage{}, err
	}
	twins, terr := store.ListInboundDigitalTwins(storage.InboundTwinFilter{IncludeStale: true})
	if terr != nil {
		return nil, nil, learning.WindowSamplingCoverage{}, terr
	}
	// Resolve the revision valid at measurement time; never apply the current revision
	// backwards to historical telemetry.
	resolver := learning.NewRevisionResolver(store, twins, 200)
	resourceWindows, coverage := learning.WindowsFromPassiveWithTwins(rows, twins, resolver)
	return resourceWindows, learning.AggregateWindows(resourceWindows), coverage, nil
}

func faultEventsFromIncidents(store *storage.Store) ([]learning.FaultEvent, error) {
	incs, err := store.ListServiceIncidents("", 200)
	if err != nil {
		return nil, err
	}
	var out []learning.FaultEvent
	for _, inc := range incs {
		cat, ok := ai.CanonicalDiagnosisCategory(inc.Category)
		if !ok {
			cat = ai.CategoryUnknownRootCause
		}
		out = append(out, learning.FaultEvent{Category: cat, ResourceKey: inc.ServiceID, At: inc.LastObservedAt})
	}
	return out, nil
}

func toAIDecisionMemory(s learning.Summary) *ai.DecisionMemorySummary {
	dm := &ai.DecisionMemorySummary{
		SchemaVersion:               "clivpn.decision_memory.v1",
		TotalDecisions:              s.Stats.Total,
		Decided:                     s.Stats.Decided,
		Pending:                     s.Stats.Pending,
		ImprovedVerified:            s.Stats.ImprovedVerified,
		ImprovedUnverified:          s.Stats.ImprovedUnverified,
		Regressed:                   s.Stats.Regressed,
		Ineffective:                 s.Stats.Ineffective,
		Rejected:                    s.Stats.Rejected,
		RepeatedlyRejected:          s.Stats.RepeatedlyRejected,
		RolledBack:                  s.Stats.RolledBack,
		VerifiedRollbacks:           s.Stats.VerifiedRollbacks,
		RollbackFrequencyPct:        s.Stats.RollbackFrequencyPct,
		CohortsTotal:                s.CohortCoverage.Total,
		CohortsIncluded:             s.CohortCoverage.Included,
		CohortsOmitted:              s.CohortCoverage.Omitted,
		CohortSelection:             s.CohortCoverage.Selection,
		WindowsTotal:                s.WindowCoverage.Total,
		WindowsKept:                 s.WindowCoverage.Kept,
		WindowsOmittedBySampleLimit: s.WindowCoverage.OmittedBySampleLimit,
		IneffectiveActions:          append([]string(nil), s.Stats.IneffectiveActions...),
		Uncertainty:                 append([]string(nil), s.Uncertainty...),
		MissingEvidence:             append([]string(nil), s.MissingEvidence...),
		EvidenceFreshness:           s.EvidenceFreshness,
	}
	for _, c := range s.Stats.Cohorts {
		dm.Cohorts = append(dm.Cohorts, ai.DecisionCohortSummary{
			ISPFamily: c.ISPFamily, Objective: c.Objective, Total: c.Total,
			Improved: c.Improved, Regressed: c.Regressed, RolledBack: c.RolledBack,
			Rejected: c.Rejected, Ineffective: c.Ineffective,
		})
	}
	for _, a := range s.Stats.Actions {
		dm.Actions = append(dm.Actions, ai.DecisionActionSummary{
			Action: a.Action, Attempted: a.Attempted, Improved: a.Improved,
			Regressed: a.Regressed, Ineffective: a.Ineffective, Rejected: a.Rejected, RolledBack: a.RolledBack,
		})
	}
	for _, p := range s.Stats.RepeatedRejections {
		dm.RepeatedRejections = append(dm.RepeatedRejections, ai.RejectionPatternSummary{
			ResourceID: ai.SupervisionResourceID("resource", p.ResourceKey), Action: p.Action, Count: p.Count,
		})
	}
	for _, tr := range s.Trends {
		for _, m := range tr.Metrics {
			if len(dm.Trends) >= 16 {
				break
			}
			dm.Trends = append(dm.Trends, ai.PerformanceTrendSummary{
				ResourceID:        ai.SupervisionResourceID("cohort", tr.ResourceKey),
				Metric:            m.Metric,
				Unit:              metricUnit(m.Metric),
				Windows:           m.Windows,
				FirstValue:        m.FirstValue,
				LastValue:         m.LastValue,
				AbsoluteChange:    m.AbsoluteChange,
				AbsoluteThreshold: m.AbsoluteThreshold,
				ChangePct:         m.ChangePct,
				ChangePctDefined:  m.ChangePctDefined,
				SlopePerDay:       m.SlopePerDay,
				Direction:         m.Direction,
				Monotonicity:      m.Monotonicity,
				DispersionPct:     m.DispersionPct,
				Uncertainty:       m.Uncertainty,
				Causality:         m.Causality,
			})
		}
	}
	for _, ri := range s.Recurring {
		if len(dm.RecurringIssues) >= 12 {
			break
		}
		item := ai.RecurringIssueSummary{
			Category: ri.Category, Occurrences: ri.Occurrences,
			DistinctDays: ri.DistinctDays, DistinctWindows: ri.DistinctWindows, Recurring: ri.Recurring,
		}
		if ri.ResourceKey != "" {
			item.ResourceID = ai.EndpointResourceID(ri.ResourceKey)
		}
		dm.RecurringIssues = append(dm.RecurringIssues, item)
	}
	for _, f := range s.Forecasts {
		item := ai.CapacityForecastSummary{
			Metric: f.Metric, Verdict: f.Verdict, Points: f.Points, Current: f.Current,
			Threshold: f.Threshold, SlopePerDay: f.SlopePerDay, DaysToThreshold: f.DaysToThreshold,
			RangeDays: f.RangeDays, Assumptions: f.Assumptions, Uncertainty: f.Uncertainty, Causality: f.Causality,
		}
		if f.ResourceID != "" {
			item.ResourceID = ai.NodeResourceID(f.ResourceID)
		}
		dm.CapacityForecasts = append(dm.CapacityForecasts, item)
	}
	for _, sh := range s.Shifts {
		if len(dm.InfrastructureShifts) >= 12 {
			break
		}
		dm.InfrastructureShifts = append(dm.InfrastructureShifts, ai.InfrastructureShiftSummary{
			ResourceID: ai.SupervisionResourceID("cohort", sh.ResourceKey),
			Kind:       sh.Kind, Before: sh.Before, After: sh.After, Description: sh.Description,
		})
	}
	return dm
}

func operationResourceID(operationID string) string {
	return ai.SupervisionResourceID(ai.ResourceKindOperation, operationID)
}

func operationResourceState(op storage.AutomationOperationRecord) string {
	switch op.Status {
	case storage.AutoStateRecovered:
		return ai.ResourceStateHealthy
	case storage.AutoStateRolledBack:
		return ai.ResourceStateDegraded
	case storage.AutoStateConflictDetected, storage.AutoStateManualInterventionReq, storage.AutoStateOutcomeUnknown:
		return ai.ResourceStateAmbiguous
	default:
		return ai.ResourceStateUnknown
	}
}

func buildDNSInventorySummary(store *storage.Store, now time.Time) *ai.DNSInventorySummary {
	statuses, serr := store.ListZoneDiscoveryStatuses("")
	records, rerr := store.ListDiscoveredDNSRecords(storage.DiscoveredDNSFilter{IncludeMissingUpstream: true})
	if serr != nil && rerr != nil {
		return nil
	}
	sum := &ai.DNSInventorySummary{ZoneCount: len(statuses), RecordCount: len(records)}
	byZone := map[string]*ai.DNSZoneSummary{}
	fromStatus := map[string]bool{}
	for _, st := range statuses {
		z := &ai.DNSZoneSummary{
			Zone:                   st.Zone,
			Provider:               st.Provider,
			Status:                 st.Status,
			Complete:               st.Complete,
			ProviderAvailable:      st.ProviderAvailable,
			TotalRecords:           st.TotalRecords,
			ACount:                 st.ACount,
			AAAACount:              st.AAAACount,
			CNAMECount:             st.CNAMECount,
			OtherCount:             st.OtherCount,
			MatchedCount:           st.MatchedCount,
			UnmatchedCount:         st.UnmatchedCount,
			AmbiguousCount:         st.AmbiguousCount,
			OwnershipUnverified:    st.OwnershipUnverifiedCount,
			AuthorizedCount:        st.AuthorizedCount,
			MissingUpstreamCount:   st.MissingUpstreamCount,
			PagesFetched:           st.PagesFetched,
			LastSuccessAt:          st.LastSuccessAt,
			HasError:               strings.TrimSpace(st.LastError) != "",
			DiscoveryAgeSeconds:    -1,
			DiscoveryEvidenceFresh: false,
		}
		if z.HasError {
			z.ErrorClass = "provider_error"
			if !st.ProviderAvailable {
				z.ErrorClass = "provider_unavailable"
			}
		}
		if !st.LastSuccessAt.IsZero() {
			z.DiscoveryAgeSeconds = int64(now.Sub(st.LastSuccessAt).Seconds())
			if z.DiscoveryAgeSeconds < 0 {
				z.DiscoveryAgeSeconds = 0
			}
			z.DiscoveryEvidenceFresh = now.Sub(st.LastSuccessAt) <= dnsDiscoveryFreshWindow
		}
		byZone[st.Zone] = z
		fromStatus[st.Zone] = true
	}
	for _, r := range records {
		z := byZone[r.Zone]
		if z == nil {
			z = &ai.DNSZoneSummary{Zone: r.Zone, Provider: r.Provider, Status: "records_only", DiscoveryAgeSeconds: -1}
			byZone[r.Zone] = z
			sum.ZoneCount++
		}
		// Status rows already carry authoritative counts; record rows only fill gaps so
		// the same record is never counted twice.
		if !fromStatus[r.Zone] {
			switch strings.ToUpper(r.RecordClass) {
			case "A":
				z.ACount++
			case "AAAA":
				z.AAAACount++
			case "CNAME":
				z.CNAMECount++
			default:
				z.OtherCount++
			}
			z.TotalRecords++
		}
		if r.Stale {
			sum.StaleCount++
		}
		if r.MissingUpstream {
			sum.MissingUpstreamCount++
		}
		if !r.OwnershipVerified {
			sum.OwnershipUnverifiedCount++
		}
		if r.InventoryState == storage.DNSInventoryMatched {
			sum.MatchedCount++
		}
	}
	zones := make([]ai.DNSZoneSummary, 0, len(byZone))
	for _, z := range byZone {
		sum.UnmatchedCount += z.UnmatchedCount
		sum.AmbiguousCount += z.AmbiguousCount
		zones = append(zones, *z)
	}
	sort.Slice(zones, func(i, j int) bool { return zones[i].Zone < zones[j].Zone })
	if len(zones) > 16 {
		zones = zones[:16]
	}
	sum.Zones = zones
	return sum
}

func buildMappingConfidenceSummary(store *storage.Store) *ai.MappingConfidenceSummary {
	edges, err := store.ListInfraDependencyEdges(storage.InfraEdgeFilter{})
	if err != nil {
		return nil
	}
	m := &ai.MappingConfidenceSummary{TotalRelations: len(edges)}
	for _, e := range edges {
		if e.VerificationStatus == "verified" {
			m.VerifiedRelations++
		}
		switch strings.ToLower(strings.TrimSpace(e.Confidence)) {
		case "high":
			m.HighConfidence++
		case "medium":
			m.MediumConfidence++
		case "low":
			m.LowConfidence++
		case "ambiguous":
			m.Ambiguous++
		default:
			m.Unverified++
		}
		if e.Stale {
			m.Stale++
		}
	}
	return m
}

func buildConfigurationRevisions(store *storage.Store, now time.Time) []ai.ConfigurationRevisionSummary {
	var out []ai.ConfigurationRevisionSummary
	if twins, err := store.ListInboundDigitalTwins(storage.InboundTwinFilter{IncludeStale: true}); err == nil {
		for _, tw := range twins {
			out = append(out, ai.ConfigurationRevisionSummary{
				ResourceID:     ai.InboundResourceID(tw.NodeID, tw.InboundID),
				Revision:       tw.ConfigRevision,
				RevisionNumber: int64(tw.RevisionNumber),
				Source:         "inbound_twin",
				ObservedAt:     tw.LastChangedAt,
			})
			if len(out) >= 12 {
				break
			}
		}
	}
	if eps, err := store.ListServiceEndpoints(); err == nil {
		for _, ep := range eps {
			if len(out) >= 16 {
				break
			}
			out = append(out, ai.ConfigurationRevisionSummary{
				ResourceID: ai.EndpointResourceID(ep.ServiceID),
				Revision:   ep.ConfigRevision,
				Source:     "service_endpoint",
				ObservedAt: ep.UpdatedAt,
			})
			if ep.UpdatedAt.After(now) {
				out[len(out)-1].ObservedAt = now
			}
		}
	}
	return out
}

func buildIncidentHistory(store *storage.Store, now time.Time) []ai.IncidentHistorySummary {
	incs, err := store.ListServiceIncidents("", supervisionIncidentHistoryMax)
	if err != nil {
		return nil
	}
	out := make([]ai.IncidentHistorySummary, 0, len(incs))
	for _, inc := range incs {
		cat, ok := ai.CanonicalDiagnosisCategory(inc.Category)
		if !ok {
			cat = ai.CategoryUnknownRootCause
		}
		out = append(out, ai.IncidentHistorySummary{
			IncidentRef:   ai.IncidentResourceID(inc.IncidentID),
			Category:      cat,
			Severity:      inc.Severity,
			Status:        inc.Status,
			Occurrences:   inc.ConfirmationCount,
			EvidenceStale: !inc.EvidenceExpiresAt.IsZero() && now.After(inc.EvidenceExpiresAt),
			FirstSeenAt:   inc.FirstDetectedAt,
			LastSeenAt:    inc.LastObservedAt,
		})
	}
	return out
}

func buildChangeHistory(store *storage.Store) ([]ai.ChangeOutcomeSummary, []ai.RollbackHistorySummary) {
	ops, err := store.ListAutomationOperations("", 10)
	if err != nil {
		ops = nil
	}
	var changes []ai.ChangeOutcomeSummary
	var rollbacks []ai.RollbackHistorySummary
	for _, op := range ops {
		at := op.CompletedAt
		if at.IsZero() {
			at = op.UpdatedAt
		}
		if at.IsZero() {
			at = op.CreatedAt
		}
		changes = append(changes, ai.ChangeOutcomeSummary{
			OperationRef:     operationResourceID(op.OperationID),
			ActionType:       ai.Redact(op.Action),
			Status:           op.Status,
			Verified:         op.DNSReadbackOK && op.ServiceHealthOK,
			RollbackRequired: rollbackRequiredStatus(op.Status),
			At:               at,
		})
		if op.RollbackVerified || rollbackRequiredStatus(op.Status) || op.Status == storage.AutoStateRolledBack {
			rollbacks = append(rollbacks, ai.RollbackHistorySummary{
				OperationRef: operationResourceID(op.OperationID),
				ActionType:   ai.Redact(op.Action),
				Status:       op.Status,
				Verified:     op.RollbackVerified,
				At:           at,
			})
		}
	}
	// Panel-side remediation history is equally relevant to "what happened last time".
	if rems, rerr := store.Operations(10); rerr == nil {
		for _, op := range rems {
			if op.OperationID == "" {
				continue
			}
			changes = append(changes, ai.ChangeOutcomeSummary{
				OperationRef:     operationResourceID(op.OperationID),
				ActionType:       ai.Redact(op.Action),
				Status:           op.State,
				Verified:         op.State == storage.StateApplied && !op.VerifiedAt.IsZero(),
				RollbackRequired: remediationRollbackRequired(op.State),
				At:               op.UpdatedAt,
			})
			if !op.RollbackVerifiedAt.IsZero() || op.State == storage.StateRolledBack ||
				op.State == storage.StateRollbackFailed || op.State == storage.StateManualInterventionNeeded {
				rollbacks = append(rollbacks, ai.RollbackHistorySummary{
					OperationRef: operationResourceID(op.OperationID),
					ActionType:   ai.Redact(op.Action),
					Status:       op.State,
					Verified:     !op.RollbackVerifiedAt.IsZero(),
					At:           op.UpdatedAt,
				})
			}
		}
	}
	return changes, rollbacks
}

func remediationRollbackRequired(state string) bool {
	switch state {
	case storage.StateVerificationFailed, storage.StateConflictDetected,
		storage.StateRollbackFailed, storage.StateManualInterventionNeeded, storage.StateOutcomeUnknown:
		return true
	default:
		return false
	}
}

func rollbackRequiredStatus(status string) bool {
	switch status {
	case storage.AutoStateRollbackRequired, storage.AutoStateConflictDetected,
		storage.AutoStateManualInterventionReq, storage.AutoStateOutcomeUnknown:
		return true
	default:
		return false
	}
}

func buildOperatorPolicySummary(store *storage.Store, cfg *config.Config) *ai.OperatorPolicySummary {
	p := &ai.OperatorPolicySummary{Mode: ModeShadow}
	if cfg != nil {
		p.AutomationEnabled = cfg.Automation.Enabled
		p.Mode = normalizeMode(cfg.Automation.Mode)
		p.AllowedZones = append([]string(nil), cfg.DNSManager.AllowedZones...)
		p.AllowlistedActions = append([]string(nil), cfg.Automation.AllowlistedActions...)
		p.AuthorizedServerCount = len(cfg.Automation.AuthorizedServers)
		p.AuthorizedServiceCount = len(cfg.Automation.AuthorizedServices)
		p.AIAutoRecoveryOptIn = cfg.Automation.AIAutoRecoveryOptIn
		p.ApprovalMode = normalizeMode(cfg.Automation.Mode) == ModeApproval
		if _, err := config.ValidateControlledAutoAuthorizer(cfg.Automation.ControlledAutoAuthorizedBy); err == nil {
			p.ControlledAutoAuthorized = true
		}
	}
	if raw, err := store.Setting(SettingAutomationMode); err == nil && strings.TrimSpace(raw) != "" {
		p.Mode = normalizeMode(raw)
	}
	if raw, err := store.Setting(SettingAutomationPaused); err == nil {
		p.AutomationPaused = strings.EqualFold(strings.TrimSpace(raw), "true")
	}
	if raw, err := store.Setting(SettingDNSPaused); err == nil {
		p.DNSPaused = strings.EqualFold(strings.TrimSpace(raw), "true")
	}
	if raw, err := store.Setting(SettingN8NPaused); err == nil {
		p.N8NPaused = strings.EqualFold(strings.TrimSpace(raw), "true")
	}
	if es, err := readEmergencyStop(store); err == nil && es.Engaged {
		p.EmergencyStop = true
	}
	if prots, err := store.ListInboundProtections(); err == nil {
		p.ProtectedInboundCount = len(prots)
	}
	if eps, err := store.ListServiceEndpoints(); err == nil {
		for _, ep := range eps {
			if ep.Frozen {
				p.FrozenServiceCount++
			}
		}
	}
	return p
}

func buildProtectionStatus(store *storage.Store) []ai.ProtectionStatusSummary {
	var out []ai.ProtectionStatusSummary
	if prots, err := store.ListInboundProtections(); err == nil {
		for _, pr := range prots {
			out = append(out, ai.ProtectionStatusSummary{
				ResourceID: ai.InboundResourceID(pr.NodeID, pr.InboundID),
				Kind:       "protection",
				Active:     true,
			})
			if len(out) >= supervisionCatalogLimit {
				return out
			}
		}
	}
	if eps, err := store.ListServiceEndpoints(); err == nil {
		for _, ep := range eps {
			if !ep.Frozen {
				continue
			}
			out = append(out, ai.ProtectionStatusSummary{
				ResourceID: ai.EndpointResourceID(ep.ServiceID),
				Kind:       "freeze",
				Active:     true,
			})
			if len(out) >= supervisionCatalogLimit {
				return out
			}
		}
	}
	return out
}

func buildSupervisionEvidence(store *storage.Store, in *ai.Input, now time.Time, decisions []storage.DecisionMemoryRecord) []ai.EvidenceItem {
	seen := map[string]bool{}
	var out []ai.EvidenceItem
	add := func(id, kind string, observedAt time.Time, fresh bool) {
		if id == "" || seen[id] || len(out) >= supervisionEvidenceLimit {
			return
		}
		seen[id] = true
		age := int64(-1)
		if !observedAt.IsZero() {
			age = int64(now.Sub(observedAt).Seconds())
			if age < 0 {
				age = 0
			}
		}
		out = append(out, ai.EvidenceItem{ID: id, Kind: kind, Fresh: fresh, AgeSeconds: age, ObservedAt: observedAt})
	}

	if incs, err := store.ListServiceIncidents("", supervisionIncidentHistoryMax); err == nil {
		for _, inc := range incs {
			fresh := !inc.EvidenceExpiresAt.IsZero() && !now.After(inc.EvidenceExpiresAt)
			if inc.EvidenceExpiresAt.IsZero() {
				fresh = !inc.LastObservedAt.IsZero() && now.Sub(inc.LastObservedAt) <= 5*time.Minute
			}
			for _, ref := range inc.EvidenceRefs {
				add(ai.OpaqueEvidenceID(ai.EvidenceKindIncident, inc.IncidentID+"|"+ref), ai.EvidenceKindIncident, inc.LastObservedAt, fresh)
			}
		}
	}
	for _, b := range in.BenchmarkEvidence {
		fresh := !b.LastMeasuredAt.IsZero() && now.Sub(b.LastMeasuredAt) <= benchmarkEvidenceFreshWindow
		add(ai.OpaqueEvidenceID(ai.EvidenceKindBenchmark, fmt.Sprintf("%s|%s|%d", b.ISPFamily, b.EvidenceSource, b.ASN)), ai.EvidenceKindBenchmark, b.LastMeasuredAt, fresh)
	}
	if in.Inventory != nil {
		for _, ss := range in.Inventory.SyncStatuses {
			fresh := !ss.LastSuccessAt.IsZero() && now.Sub(ss.LastSuccessAt) <= syncEvidenceFreshWindow
			add(ai.OpaqueEvidenceID(ai.EvidenceKindSync, ss.TargetType+"|"+ss.ProviderName), ai.EvidenceKindSync, ss.LastSuccessAt, fresh)
		}
	}
	if statuses, err := store.ListZoneDiscoveryStatuses(""); err == nil {
		for _, st := range statuses {
			fresh := !st.LastSuccessAt.IsZero() && now.Sub(st.LastSuccessAt) <= dnsDiscoveryFreshWindow
			add(ai.OpaqueEvidenceID(ai.EvidenceKindDNS, st.Zone), ai.EvidenceKindDNS, st.LastSuccessAt, fresh)
		}
	}
	windowStart, _ := store.LatestWindowStart()
	routeFresh := !windowStart.IsZero() && now.Sub(windowStart) <= 15*time.Minute
	for _, r := range in.Routes {
		add(ai.OpaqueEvidenceID(ai.EvidenceKindProbe, fmt.Sprintf("%s|%d", r.NodeID, r.InboundID)), ai.EvidenceKindProbe, windowStart, routeFresh)
	}
	if ops, err := store.ListAutomationOperations("", 10); err == nil {
		for _, op := range ops {
			at := op.CompletedAt
			if at.IsZero() {
				at = op.UpdatedAt
			}
			fresh := !at.IsZero() && now.Sub(at) <= operationEvidenceFreshWindow
			add(ai.OpaqueEvidenceID(ai.EvidenceKindOperation, op.OperationID), ai.EvidenceKindOperation, at, fresh)
		}
	}
	// Decision-memory evidence carries the verified/unverified outcome so the diagnosis
	// validator can demand that remediation recommendations cite prior verified results.
	for _, rec := range decisions {
		eff := learning.EvaluateDecision(rec)
		fresh := !rec.DecidedAt.IsZero() && now.Sub(rec.DecidedAt) <= 90*24*time.Hour
		id := ai.OpaqueEvidenceID(ai.EvidenceKindDecision, rec.DecisionID)
		before := len(out)
		add(id, ai.EvidenceKindDecision, rec.DecidedAt, fresh)
		if len(out) > before {
			out[len(out)-1].Verified = eff.Verified
			out[len(out)-1].Outcome = eff.Outcome
		}
	}
	return out
}

func metricUnit(metric string) string {
	switch metric {
	case "success_rate", "early_disconnect_rate", "retransmission_rate":
		return "fraction"
	case "download_mbps", "upload_mbps":
		return "Mbps"
	case "p95_rtt_ms":
		return "ms"
	default:
		return ""
	}
}
