package automation

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"clivpn/internal/ai"
	"clivpn/internal/benchmark"
	"clivpn/internal/benchmark/aggregate"
	"clivpn/internal/benchmark/evidence"
	"clivpn/internal/benchmark/perf"
	"clivpn/internal/config"
	"clivpn/internal/geoip"
	"clivpn/internal/storage"
)

// BuildAIInput assembles one unified, sanitized operational and performance snapshot from the
// shared SQLite store for the AI supervisor (live route cells, active benchmark coverage,
// capability & isolated lab status, service health, open/recurring incidents, recovery outcomes,
// and missing evidence gaps). Secrets, raw IPs, tokens, and credentials are never added.
func BuildAIInput(store *storage.Store, since time.Duration, objective string) ai.Input {
	return BuildAIInputWithPolicy(store, nil, since, objective)
}

// BuildAIInputWithPolicy extends BuildAIInput with the effective operator policy and
// protection status. The policy is descriptive context for the AI only: it never grants
// the AI authority, and the deterministic engine re-reads live policy at authorization.
func BuildAIInputWithPolicy(store *storage.Store, cfg *config.Config, since time.Duration, objective string) ai.Input {
	return BuildAIInputWithPolicyAt(store, cfg, since, objective, time.Now().UTC())
}

// BuildAIInputWithPolicyAt is the deterministic-clock variant of BuildAIInputWithPolicy,
// used by tests and replay tooling so evidence windows are evaluated against the same
// clock as the persisted telemetry.
func BuildAIInputWithPolicyAt(store *storage.Store, cfg *config.Config, since time.Duration, objective string, now time.Time) ai.Input {
	now = now.UTC()
	in := ai.Input{GeneratedAt: now, Objective: strings.TrimSpace(objective)}
	if store == nil {
		in.MissingEvidence = []string{"telemetry_store_unavailable"}
		return in
	}
	if since <= 0 {
		since = time.Hour
	}

	cells, _ := store.Cells(now.Add(-since))
	secByKey := map[string]string{}
	secByInbound := map[int]string{}
	secMulti := map[int]bool{}
	if inbs, err := store.Inbounds(); err == nil {
		for _, ib := range inbs {
			secByKey[fmt.Sprintf("%s|%d", ib.NodeID, ib.ID)] = ib.Security
			if ib.Security != "" {
				if prev, ok := secByInbound[ib.ID]; ok && prev != ib.Security {
					secMulti[ib.ID] = true
				} else {
					secByInbound[ib.ID] = ib.Security
				}
			}
		}
	}
	probes := map[string]int{}
	if sums, err := store.ProbeSummaries(now.Add(-6 * time.Hour)); err == nil {
		for _, s := range sums {
			probes[fmt.Sprintf("%s|%d", s.NodeID, s.InboundID)] = s.Score
		}
	}
	for _, c := range cells {
		if c.Attempts == 0 && c.DataPkts == 0 && c.UpDataPkts == 0 && c.ActiveFlows == 0 && c.UDPAttempts == 0 {
			continue
		}
		key := fmt.Sprintf("%s|%d", c.NodeID, c.InboundID)
		sec := c.Security
		if sec == "" {
			sec = secByKey[key]
			if sec == "" && (c.Attribution == "unresolved_attribution" || c.Attribution == "mixed") && !secMulti[c.InboundID] {
				sec = secByInbound[c.InboundID]
			}
		}
		success, earlyDrop := 0.0, 0.0
		successState, earlyDropState := "missing", "missing"
		if c.Attempts > 0 {
			success = float64(c.OK) / float64(c.Attempts) * 100
			earlyDrop = float64(c.EarlyDrops) / float64(c.Attempts) * 100
			successState = "measured"
			earlyDropState = "measured"
		}
		udpOnly := c.DataPkts == 0 && c.UpDataPkts == 0 && (c.UDPAttempts > 0 || c.QUICInitialPkts > 0 ||
			strings.EqualFold(c.Protocol, "wireguard") || strings.EqualFold(c.Transport, "quic") || strings.EqualFold(c.Transport, "udp"))
		retransPct, upRetransPct := 0.0, 0.0
		retransState := "missing"
		if c.DataPkts > 0 || c.UpDataPkts > 0 {
			retransState = "measured"
			if c.DataPkts > 0 {
				retransPct = float64(c.RetransPkts) / float64(c.DataPkts) * 100
			}
			if c.UpDataPkts > 0 {
				upRetransPct = float64(c.UpRetransPkts) / float64(c.UpDataPkts) * 100
			}
		} else if udpOnly {
			retransState = "unsupported"
		}
		latencyState := "missing"
		if c.RTTSampleCount > 0 || c.P50 > 0 || c.P95 > 0 {
			latencyState = "measured"
		}
		goodputState, upGoodputState := "missing", "missing"
		if c.GoodputSamples > 0 || c.GoodputKBps > 0 {
			goodputState = "measured"
		}
		if c.UpGoodputSamples > 0 || c.UpGoodputKBps > 0 {
			upGoodputState = "measured"
		}
		throttlePct, upThrottlePct := 0.0, 0.0
		if c.ActiveFlows > 0 {
			throttlePct = float64(c.ThrottledFlows) / float64(c.ActiveFlows) * 100
			upThrottlePct = float64(c.UpThrottledFlows) / float64(c.ActiveFlows) * 100
		}
		in.Routes = append(in.Routes, ai.RouteSummary{
			ISP:            geoip.NormalizeISP(c.ASN, c.ISP, ""),
			Province:       geoip.CleanProvince(c.Province),
			NodeID:         c.NodeID,
			InboundID:      c.InboundID,
			Protocol:       c.Protocol,
			Transport:      c.Transport,
			Security:       sec,
			Attribution:    c.Attribution,
			ThroughputKind: "observed_passive_demand",
			UDPOnly:        udpOnly,
			UDPAttempts:    c.UDPAttempts,
			UDPOK:          c.UDPOK,
			UDPEarlyDrops:  c.UDPEarlyDrops,
			SuccessState:   successState,
			LatencyState:   latencyState,
			EarlyDropState: earlyDropState,
			RetransState:   retransState,
			GoodputState:   goodputState,
			UpGoodputState: upGoodputState,
			Success:        success,
			P50:            c.P50,
			P95:            c.P95,
			EarlyDrop:      earlyDrop,
			RetransPct:     retransPct,
			ThrottlePct:    throttlePct,
			GoodputKBps:    c.GoodputKBps,
			UpRetransPct:   upRetransPct,
			UpThrottlePct:  upThrottlePct,
			UpGoodputKBps:  c.UpGoodputKBps,
			ProbeScore:     probes[key],
		})
	}
	if len(in.Routes) == 0 {
		in.MissingEvidence = append(in.MissingEvidence, "recent_route_telemetry_missing")
	}

	enrichAIWithBenchmarks(store, &in, now)
	enrichAIWithMilestone3(store, &in, now)
	localNodeID := ""
	if cfg != nil {
		localNodeID = cfg.Panel.NodeID
	}
	enrichAIWithControlPlane(store, &in, now, localNodeID)
	enrichAIWithPerformanceIntelligence(store, &in, now)
	enrichAIWithSupervisionContext(store, cfg, &in, now)
	if len(in.BenchmarkEvidence) == 0 {
		in.MissingEvidence = append(in.MissingEvidence, "missing_active_benchmark_evidence")
	}
	if in.Capability == nil || len(in.Capability.KnownCores) == 0 {
		in.MissingEvidence = append(in.MissingEvidence, "missing_core_inventory")
	}
	in.MissingEvidence = dedupeStrings(in.MissingEvidence)
	return ai.Sanitize(in)
}

func dedupeStrings(xs []string) []string {
	if len(xs) <= 1 {
		return xs
	}
	seen := make(map[string]struct{}, len(xs))
	out := make([]string, 0, len(xs))
	for _, s := range xs {
		if _, ok := seen[s]; ok {
			continue
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	return out
}

func enrichAIWithBenchmarks(store *storage.Store, in *ai.Input, now time.Time) {
	aggs, err := evidence.LoadAggregates(store, storage.BenchmarkAggregateFilter{
		EvidenceSource: string(benchmark.SourceActiveBenchmark),
	}, now)
	if err != nil {
		in.MissingEvidence = append(in.MissingEvidence, "benchmark_evidence_unreadable")
		return
	}
	covs := aggregate.BuildISPCoverage(aggs, now)
	for _, c := range covs {
		in.ISPCoverage = append(in.ISPCoverage, ai.ISPCoverageSummary{
			ISPFamily:          c.ISPFamily,
			DisplayCode:        c.DisplayCode,
			CoverageStatus:     string(c.CoverageStatus),
			VerifiedAgents:     c.VerifiedAgents,
			IndependentWindows: c.IndependentWindows,
			LastMeasuredAt:     c.LastMeasuredAt,
			Caveats:            c.Caveats,
		})
	}
	for _, a := range aggs {
		if !a.Key.EvidenceSource.IsOperationalEligible() {
			continue
		}
		sr := 0.0
		if a.AuthoritativeSuccessRate.Usable() {
			sr = a.AuthoritativeSuccessRate.Value
		}
		in.BenchmarkEvidence = append(in.BenchmarkEvidence, ai.BenchmarkEvidenceSummary{
			ISPFamily:            a.Key.ISPFamily,
			ASN:                  a.Key.ASN,
			EvidenceSource:       string(a.Key.EvidenceSource),
			CoverageStatus:       string(a.CoverageStatus),
			EvidenceQuality:      a.EvidenceQuality,
			OperationalEligible:  a.OperationalEligible,
			VerifiedAgents:       a.IndependentAgents,
			IndependentWindows:   a.IndependentWindows,
			CompletedWorkloads:   a.CompletedWorkloads,
			Attempts:             a.TotalAttempts,
			SuccessRate:          sr,
			SuccessRateState:     string(a.AuthoritativeSuccessRate.State),
			DownloadMedianMbps:   a.DownloadMbps.Median,
			DownloadState:        string(a.DownloadMbps.State),
			UploadMedianMbps:     a.UploadMbps.Median,
			UploadState:          string(a.UploadMbps.State),
			RTTP50Ms:             a.RTTP50Ms.Median,
			RTTP95Ms:             a.RTTP95Ms.Median,
			RTTState:             string(a.RTTP95Ms.State),
			JitterMs:             a.JitterMs.Median,
			JitterState:          string(a.JitterMs.State),
			PacketLossState:      string(a.PacketLossRate.State),
			LastMeasuredAt:       a.LastMeasuredAt,
			DeploymentAuthorized: false,
		})
	}
}

func enrichAIWithMilestone3(store *storage.Store, in *ai.Input, now time.Time) {
	revs, _ := store.ListCapabilityRegistryRevisions(1)
	invs, _ := store.ListCoreInventory()
	defs, _ := store.ListCapabilityDefinitions()
	if len(revs) > 0 || len(invs) > 0 || len(defs) > 0 {
		cs := &ai.CapabilitySummary{DeploymentAuthorized: false}
		if len(revs) > 0 {
			cs.RegistryRevision = revs[0].RevisionID
		}
		for _, inv := range invs {
			if inv.ExpiresAt.IsZero() || !now.Before(inv.ExpiresAt) {
				continue
			}
			if inv.ComponentKind == "panel" && inv.Available {
				cs.PanelAvailable = true
			}
			if inv.ComponentKind == "core_binary" && inv.Available {
				cs.KnownCores = append(cs.KnownCores, fmt.Sprintf("%s:%s", inv.CoreFamily, inv.Version))
			}
		}
		for _, d := range defs {
			switch d.SpecState {
			case "UNKNOWN":
				cs.UnknownCount++
			case "CONFLICTING_EVIDENCE":
				cs.ConflictingCount++
			}
		}
		in.Capability = cs
	}
	knByRun := map[string]storage.LabKnowledgeRecord{}
	if knList, err := store.ListLabKnowledge("", false, 20); err == nil {
		for _, k := range knList {
			knByRun[k.LabRunID] = k
		}
	}
	runs, _ := store.ListLabRuns("", 5)
	for _, r := range runs {
		k := knByRun[r.LabRunID]
		in.LabValidations = append(in.LabValidations, ai.LabValidationSummary{
			LabRunID:               r.LabRunID,
			ProfileID:              r.ProfileID,
			ProfileRevision:        r.ProfileRevision,
			Status:                 r.Status,
			ExecutionKind:          r.ExecutionKind,
			IsolationBackend:       k.IsolationBackend,
			MTUVerdict:             k.MTUVerdict,
			DLGoodputMbps:          k.DLGoodputMbps,
			ULGoodputMbps:          k.ULGoodputMbps,
			RTTP50Ms:               k.RTTP50Ms,
			RealRuntimeValidated:   r.RealRuntimeValidated,
			SyntheticFixturePassed: r.SyntheticFixturePassed,
			OperationalEligible:    false,
			DeploymentAuthorized:   false,
		})
	}
}

func enrichAIWithControlPlane(store *storage.Store, in *ai.Input, now time.Time, localNodeID string) {
	sh := &ai.ServiceHealthSummary{}
	if nodes, err := store.Nodes(); err == nil {
		sh.TotalServers = len(nodes)
		offline := 0
		for _, n := range nodes {
			sh.ObservedPorts += n.PortsObserved
			sh.TotalNodePPS += n.PPS
			hb := storage.ResolveNodeHeartbeat(n, localNodeID, now, storage.NodeStaleThreshold)
			if !hb.Stale && (hb.Role == storage.NodeRoleLocalPanel || hb.Role == storage.NodeRoleRemoteAgent) {
				sh.OnlineServers++
			} else {
				offline++
			}
		}
		if sh.TotalServers == 0 {
			in.MissingEvidence = append(in.MissingEvidence, "no_registered_servers")
		} else if offline > 0 {
			sh.DegradedReasons = append(sh.DegradedReasons, fmt.Sprintf("%d server(s) offline or stale heartbeat", offline))
		}
	}
	if eps, err := store.ListServiceEndpoints(); err == nil {
		sh.Endpoints = len(eps)
		unhealthy := 0
		for _, ep := range eps {
			if ep.Frozen {
				sh.FrozenServices++
			}
			hs := strings.ToLower(strings.TrimSpace(ep.HealthStatus))
			if hs == "healthy" || hs == "ok" {
				sh.Healthy++
			} else if hs != "" && hs != "unknown" {
				unhealthy++
			}
		}
		if unhealthy > 0 {
			sh.DegradedReasons = append(sh.DegradedReasons, fmt.Sprintf("%d service endpoint(s) unhealthy", unhealthy))
		}
	}
	if prots, err := store.ListInboundProtections(); err == nil {
		sh.ProtectedInbounds = len(prots)
	}
	in.ServiceHealth = sh

	if incs, err := store.ListServiceIncidents("", 50); err == nil {
		type faultKey struct{ svc, cat string }
		counts := map[faultKey]*ai.RecurringFaultSummary{}
		for _, inc := range incs {
			k := faultKey{svc: inc.ServiceID, cat: inc.Category}
			entry, ok := counts[k]
			if !ok {
				entry = &ai.RecurringFaultSummary{ServiceID: inc.ServiceID, Category: inc.Category}
				counts[k] = entry
			}
			entry.Count++
			if inc.LastObservedAt.After(entry.LatestAt) {
				entry.LatestAt = inc.LastObservedAt
			}
			if inc.Status == "resolved" || inc.Status == "suppressed" || inc.Status == "closed" {
				continue
			}
			stale := !inc.EvidenceExpiresAt.IsZero() && now.After(inc.EvidenceExpiresAt)
			in.OpenIncidents = append(in.OpenIncidents, ai.IncidentDigest{
				IncidentID:    inc.IncidentID,
				ServiceID:     inc.ServiceID,
				Category:      inc.Category,
				Severity:      inc.Severity,
				Occurrences:   inc.ConfirmationCount,
				EvidenceStale: stale,
			})
		}
		for _, rf := range counts {
			if rf.Count >= 2 {
				in.RecurringFaults = append(in.RecurringFaults, *rf)
			}
		}
		sort.SliceStable(in.RecurringFaults, func(i, j int) bool {
			if in.RecurringFaults[i].Count != in.RecurringFaults[j].Count {
				return in.RecurringFaults[i].Count > in.RecurringFaults[j].Count
			}
			return in.RecurringFaults[i].LatestAt.After(in.RecurringFaults[j].LatestAt)
		})
	}

	if ops, err := store.ListAutomationOperations("", 10); err == nil {
		for _, op := range ops {
			in.Recoveries = append(in.Recoveries, ai.RecoveryOutcomeSummary{
				OperationID:      op.OperationID,
				ServiceID:        op.ServiceID,
				Action:           op.Action,
				Status:           op.Status,
				RollbackVerified: op.RollbackVerified,
			})
		}
	}

	// Fleet health breakdown (online/registered/stale/incompatible/upgrading/rollback/action_required).
	if nodes, err := store.Nodes(); err == nil {
		fh := &ai.FleetHealthSummary{Total: len(nodes), VersionDistribution: map[string]int{}}
		for _, n := range nodes {
			if ver := strings.TrimSpace(n.AgentVersion); ver == "" {
				fh.VersionUnknown++
			} else {
				fh.VersionDistribution[ver]++
			}
			st := n.Status
			if st == "" {
				hb := storage.ResolveNodeHeartbeat(n, localNodeID, now, storage.NodeStaleThreshold)
				switch {
				case hb.Stale:
					st = storage.NodeStatusStale
				case hb.Role == storage.NodeRoleLocalPanel || hb.Role == storage.NodeRoleRemoteAgent:
					st = storage.NodeStatusOnline
				default:
					st = storage.NodeStatusRegistered
				}
			}
			switch st {
			case storage.NodeStatusOnline:
				fh.Online++
			case storage.NodeStatusStale:
				fh.Stale++
			case storage.NodeStatusIncompatible:
				fh.Incompatible++
				fh.Alerts = append(fh.Alerts, fmt.Sprintf("%s incompatible (%s)", n.ID, n.AgentVersion))
			case storage.NodeStatusActionRequired:
				fh.ActionRequired++
				fh.Alerts = append(fh.Alerts, fmt.Sprintf("%s action_required (%s)", n.ID, n.StatusReason))
			case storage.NodeStatusUpgrading:
				fh.Upgrading++
			case storage.NodeStatusRollback:
				fh.Rollback++
				fh.Alerts = append(fh.Alerts, fmt.Sprintf("%s upgrade rollback (%s)", n.ID, n.StatusReason))
			default:
				fh.Registered++
			}
		}
		fh.MixedVersions = len(fh.VersionDistribution) > 1
		in.FleetHealth = fh
	}

	// Workflow health & outbox backlog.
	if wfs, err := store.ListN8NInstalledWorkflows(); err == nil {
		wh := &ai.WorkflowHealthSummary{
			Enabled:   len(wfs) > 0,
			Installed: len(wfs),
		}
		for _, wf := range wfs {
			if wf.Published {
				wh.Published++
			}
			if !wf.LastVerifiedAt.IsZero() {
				wh.CallbackVerified = true
			}
		}
		if outbox, oerr := store.ListOutbox(50); oerr == nil {
			for _, item := range outbox {
				if item.Status == "pending" || item.Status == "retry" || item.Status == "in_progress" {
					wh.PendingOutbox++
				}
			}
		}
		if execs, xerr := store.ListWorkflowExecutions(50); xerr == nil {
			wh.ExecutionsTotal = len(execs)
			for _, ex := range execs {
				switch strings.ToLower(strings.TrimSpace(ex.Status)) {
				case "succeeded", "success", "completed":
					wh.ExecutionsSucceeded++
				case "failed", "error", "dead_letter":
					wh.ExecutionsFailed++
				default:
					wh.ExecutionsRunning++
				}
			}
		}
		if stats, serr := store.OutboxStats(); serr == nil {
			wh.OutboxDeadLetter = stats.DeadLetter
		}
		in.WorkflowHealth = wh
	}

	// Evidence freshness & confidence.
	ef := &ai.EvidenceFreshnessSummary{
		PassiveAgeSeconds:    -1,
		BenchmarkAgeSeconds:  -1,
		CapabilityAgeSeconds: -1,
		Confidence:           "insufficient_evidence",
	}
	if ws, err := store.LatestWindowStart(); err == nil && !ws.IsZero() {
		ef.PassiveAgeSeconds = int64(now.Sub(ws).Seconds())
	}
	for _, b := range in.BenchmarkEvidence {
		if !b.LastMeasuredAt.IsZero() {
			age := int64(now.Sub(b.LastMeasuredAt).Seconds())
			if ef.BenchmarkAgeSeconds < 0 || age < ef.BenchmarkAgeSeconds {
				ef.BenchmarkAgeSeconds = age
			}
		}
	}
	if invs, err := store.ListCoreInventory(); err == nil {
		for _, iv := range invs {
			if !iv.DiscoveredAt.IsZero() {
				age := int64(now.Sub(iv.DiscoveredAt).Seconds())
				if ef.CapabilityAgeSeconds < 0 || age < ef.CapabilityAgeSeconds {
					ef.CapabilityAgeSeconds = age
				}
			}
		}
	}
	switch {
	case ef.BenchmarkAgeSeconds >= 0 && ef.PassiveAgeSeconds >= 0 && ef.PassiveAgeSeconds < 900:
		ef.Confidence = "high"
	case ef.PassiveAgeSeconds >= 0 && ef.PassiveAgeSeconds < 3600:
		ef.Confidence = "medium"
	case len(in.Routes) > 0 || len(in.OpenIncidents) > 0:
		ef.Confidence = "low"
	}
	in.EvidenceFreshness = ef

	// Recent maintenance history.
	if evs, err := store.ListMaintenanceEvents(10); err == nil {
		for _, ev := range evs {
			in.RecentMaintenance = append(in.RecentMaintenance, ai.MaintenanceSummary{
				Timestamp: ev.Timestamp,
				Kind:      ev.Kind,
				Target:    ev.Target,
				Status:    ev.Status,
				Summary:   ev.Summary,
			})
		}
	}

	// Sanitized digital twin inventory & infrastructure dependency graph (no UUIDs, raw IPs, private keys, or sub URLs).
	invRep, ierr := BuildInfraInventoryReport(store, now)
	syncStatuses, _ := store.ListInfraSyncStatuses("")
	drifts, _ := store.ListInfraDriftEvents(storage.InfraDriftFilter{Limit: 12})
	recentDriftCnt, _ := store.CountInfraDriftEvents(now.Add(-24 * time.Hour))
	if (ierr == nil && (invRep.InboundCount > 0 || invRep.EdgeCount > 0)) || len(syncStatuses) > 0 || len(drifts) > 0 {
		summary := &ai.InfrastructureInventorySummary{
			InboundCount:       invRep.InboundCount,
			EnabledCount:       invRep.EnabledCount,
			SpeedInbounds:      invRep.SpeedInbounds,
			GamingInbounds:     invRep.GamingInbounds,
			UnknownInbounds:    invRep.UnknownObjectiveCnt,
			ProtectedInbounds:  invRep.ProtectedInbounds,
			FrozenInbounds:     invRep.FrozenInbounds,
			UnmatchedRecords:   invRep.UnmatchedDNSCount,
			UnmatchedInbounds:  invRep.UnmatchedInboundCnt,
			AmbiguousRelations: invRep.AmbiguousCount,
			RecentDriftCount:   recentDriftCnt,
		}
		for _, tw := range invRep.Inbounds {
			summary.Inbounds = append(summary.Inbounds, ai.SanitizedInboundSummary{
				NodeID:                tw.NodeID,
				NodeAttribution:       tw.NodeAttribution,
				NodeAttributionSource: tw.NodeAttributionSource,
				InboundID:             tw.InboundID,
				DisplayName:           tw.DisplayName,
				Protocol:              tw.Protocol,
				Transport:             tw.Transport,
				Security:              tw.Security,
				ListenerPort:          int(tw.ListenerPort),
				AdvertisedPort:        int(tw.AdvertisedPort),
				Enable:                tw.Enable,
				PresentUpstream:       tw.PresentUpstream,
				Stale:                 tw.Stale,
				ObjectiveClass:        tw.ObjectiveClass,
				RevisionNumber:        int64(tw.RevisionNumber),
				ConfigRevision:        tw.ConfigRevision,
				Protected:             tw.Protected,
				Frozen:                tw.Frozen,
				ClientCount:           tw.ClientCount,
				ClientCountKnown:      tw.ClientCountKnown,
				PublicHostnames:       append([]string(nil), tw.PublicHostnames...),
				CertSNI:               tw.CertSNI,
				RelatedRecordCount:    len(tw.RelatedRecordKeys),
			})
		}
		for _, e := range invRep.Edges {
			if e.EdgeKind == "inbound_to_listener" || e.EdgeKind == "listener_to_node" {
				// Keep structural edges concise in AI context unless ambiguous/stale.
				if !e.Ambiguous && !e.Stale {
					continue
				}
			}
			summary.Edges = append(summary.Edges, ai.SanitizedDependencyEdgeSummary{
				EdgeKind:           e.EdgeKind,
				Zone:               e.Zone,
				FQDN:               e.FQDN,
				NodeID:             e.NodeID,
				InboundID:          e.InboundID,
				IPFamily:           e.IPFamily,
				EvidenceSource:     e.EvidenceSource,
				MatchReason:        e.MatchReason,
				Confidence:         e.Confidence,
				VerificationStatus: e.VerificationStatus,
				Ambiguous:          e.Ambiguous,
				Stale:              e.Stale,
			})
		}
		for _, ss := range syncStatuses {
			summary.SyncStatuses = append(summary.SyncStatuses, ai.SanitizedSyncStatusSummary{
				TargetType:          ss.TargetType,
				ProviderName:        ss.ProviderName,
				SyncMode:            ss.SyncMode,
				Status:              ss.Status,
				ConsecutiveFailures: ss.ConsecutiveFailures,
				RecordsObserved:     ss.RecordsObserved,
				LastSuccessAt:       ss.LastSuccessAt,
			})
		}
		for _, d := range drifts {
			summary.RecentDrifts = append(summary.RecentDrifts, ai.SanitizedDriftSummary{
				EntityType:            d.EntityType,
				EntityLabel:           d.EntityLabel,
				Zone:                  d.Zone,
				NodeID:                d.NodeID,
				InboundID:             d.InboundID,
				ChangeKind:            d.ChangeKind,
				ChangeOrigin:          d.ChangeOrigin,
				ChangedFields:         append([]string(nil), d.ChangedFields...),
				ManualChangeSuspected: d.ManualChangeSuspected,
				ObservedAt:            d.ObservedAt,
			})
		}
		in.Inventory = summary
	}
}

func envMeasuredPtr(e perf.MetricEnvelope) *float64 {
	if e.State != perf.StateMeasured || e.Value == nil {
		return nil
	}
	v := *e.Value
	return &v
}

func pctHeadroomPtr(e perf.MetricEnvelope) *float64 {
	if e.State != perf.StateMeasured || e.Value == nil {
		return nil
	}
	v := *e.Value * 100.0
	return &v
}

func enrichAIWithPerformanceIntelligence(store *storage.Store, in *ai.Input, now time.Time) {
	rep, err := perf.BuildClusterPerformanceReport(store, perf.DefaultOptions(), now)
	if err != nil {
		return
	}

	if len(rep.NodeCapacities) > 0 {
		rp := &ai.ResourcePressureSummary{
			ObservedDemandNote: "passive_throughput_is_user_demand_not_maximum_server_capacity",
		}
		var overloadedNames []string
		hasHostTelemetry := false
		for _, nc := range rep.NodeCapacities {
			if nc.CPUUtilization.State == perf.StateMeasured || nc.MemoryPressure.State == perf.StateMeasured {
				hasHostTelemetry = true
			}
			var sockPtr *int
			if nc.SocketsInUse.State == perf.StateMeasured && nc.SocketsInUse.Value != nil {
				v := int(*nc.SocketsInUse.Value)
				sockPtr = &v
			}
			var fdPtr *float64
			if nc.SocketFDPressure.State == perf.StateMeasured && nc.SocketFDPressure.Value != nil {
				v := *nc.SocketFDPressure.Value
				fdPtr = &v
			}
			if nc.Overloaded {
				rp.OverloadedNodes++
				overloadedNames = append(overloadedNames, nc.NodeID)
			}
			rp.Nodes = append(rp.Nodes, ai.NodeResourcePressureDigest{
				NodeID:                 nc.NodeID,
				Online:                 nc.Online,
				Severity:               nc.Severity,
				Overloaded:             nc.Overloaded,
				CPUUtilPct:             envMeasuredPtr(nc.CPUUtilization),
				CPUStealPct:            envMeasuredPtr(nc.CPUSteal),
				MemoryPressurePct:      envMeasuredPtr(nc.MemoryPressure),
				FDUsageRatio:           fdPtr,
				SocketsInUse:           sockPtr,
				NetUtilPct:             envMeasuredPtr(nc.NetworkUtilization),
				NetThroughputMbps:      envMeasuredPtr(nc.NetworkThroughputMbps),
				AvailableCapacityPct:   pctHeadroomPtr(nc.AvailableCapacity),
				AvailableCapacityState: string(nc.AvailableCapacity.State),
				Reasons:                append([]string(nil), nc.OverloadReasons...),
			})
		}
		if rp.OverloadedNodes > 0 {
			rp.Summary = fmt.Sprintf("%d/%d node(s) experiencing production resource pressure (%s)", rp.OverloadedNodes, len(rp.Nodes), strings.Join(overloadedNames, ", "))
		} else if hasHostTelemetry {
			rp.Summary = fmt.Sprintf("%d node(s) within safe resource headroom limits", len(rp.Nodes))
		} else {
			rp.Summary = fmt.Sprintf("%d node(s) registered; procfs host pressure metrics missing or unsupported", len(rp.Nodes))
			in.MissingEvidence = append(in.MissingEvidence, "host_resource_telemetry_missing")
		}
		in.ResourcePressure = rp
	}

	var sawDNSLat bool
	for _, r := range rep.InboundReports {
		if r.ServiceProbe.DNSResolutionMs.State == perf.StateMeasured {
			sawDNSLat = true
		}
		dig := ai.InboundQualityDigest{
			NodeID:                  r.NodeID,
			NodeAttribution:         r.NodeAttribution,
			NodeAttributionSource:   r.NodeAttributionSource,
			ObservedCollectorNodeID: r.ObservedCollectorNodeID,
			ObservationProvenance:   r.ObservationProvenance,
			OwnershipVerified:       r.OwnershipVerified,
			InboundID:               r.InboundID,
			DisplayName:             r.DisplayName,
			ObjectiveClass:          r.ObjectiveClass,
			ConfigRevision:          r.ConfigRevision,
			Enable:                  r.Enable,
			ServerOverloaded:        r.ServerOverloadDetected,
			OverloadReasons:         append([]string(nil), r.OverloadReasons...),
			AvailableCapacityPct:    pctHeadroomPtr(r.NodeCapacity.AvailableCapacity),
			AvailableCapacityState:  string(r.NodeCapacity.AvailableCapacity.State),
			DNSLatencyMs:            envMeasuredPtr(r.ServiceProbe.DNSResolutionMs),
			DNSLatencyState:         string(r.ServiceProbe.DNSResolutionMs.State),
			TLSHealthState:          string(r.ServiceProbe.TLSHealth.State),
			TLSCertValid:            r.ServiceProbe.TLSCertValid,
			TLSDaysRemaining:        r.ServiceProbe.TLSDaysRemaining,
			ActivePrimarySource:     r.Objective.PrimarySource,
			ObjectiveEligible:       r.Objective.Eligible,
			ObjectiveScore:          r.Objective.Score,
			Caveats:                 append([]string(nil), r.Caveats...),
			DeploymentAuthorized:    false,
		}
		if r.ActiveOverall != nil {
			dig.AsymmetricDLUL = r.ActiveOverall.AsymmetricDLUL
			dig.MisleadingAverageWarning = r.ActiveOverall.MisleadingAverage
		}
		if r.PassiveOverall != nil {
			if r.PassiveOverall.AsymmetricDLUL {
				dig.AsymmetricDLUL = true
			}
			if r.PassiveOverall.MisleadingAverageDetected {
				dig.MisleadingAverageWarning = true
			}
			dig.PassiveConcurrentConns = envMeasuredPtr(r.PassiveOverall.ConcurrentConnections)
			dig.PassiveHandshakeMs = envMeasuredPtr(r.PassiveOverall.HandshakeLatency)
			dig.PassiveSessionDurationS = envMeasuredPtr(r.PassiveOverall.SessionDuration)
		}

		// Merge per-ISP breakdown cleanly (keeping active vs passive in distinct fields).
		activeByISP := map[string]perf.ActiveISPBenchmarkView{}
		for _, a := range r.ActiveISPs {
			if cur, exists := activeByISP[a.ISPFamily]; !exists || (!cur.OperationalEligible && a.OperationalEligible) {
				activeByISP[a.ISPFamily] = a
			}
		}
		passiveByISP := map[string]perf.PassiveISPTelemetryView{}
		for _, p := range r.PassiveISPs {
			passiveByISP[p.ISPFamily] = p
		}
		for _, fam := range benchmark.TargetISPFamilies() {
			row := ai.InboundISPQualityDigest{
				ISPFamily:   fam,
				ISPCode:     benchmark.ISPCodeForFamily(fam),
				ActiveState: string(perf.StateMissing),
			}
			if av, ok := activeByISP[fam]; ok {
				row.ActiveState = av.EvidenceQuality
				row.ActiveDLMbps = envMeasuredPtr(av.DLGoodput)
				row.ActiveULMbps = envMeasuredPtr(av.ULGoodput)
				row.ActiveRTTP95Ms = envMeasuredPtr(av.RTTP95)
				row.ActiveRTTP99Ms = envMeasuredPtr(av.RTTP99)
				row.ActiveJitterMs = envMeasuredPtr(av.JitterIPDV)
				row.ActiveSuccess = envMeasuredPtr(av.SuccessRate)
			}
			if pv, ok := passiveByISP[fam]; ok {
				row.PassiveFresh = pv.Fresh
				row.PassiveAttempts = pv.Attempts
				row.PassiveDLMbps = envMeasuredPtr(pv.DLGoodput)
				row.PassiveULMbps = envMeasuredPtr(pv.ULGoodput)
				row.PassiveSuccess = envMeasuredPtr(pv.SuccessRate)
				row.PassiveEarlyDrop = envMeasuredPtr(pv.EarlyDropRate)
				row.PassiveRTTP50Ms = envMeasuredPtr(pv.RTTP50)
				row.PassiveRTTP95Ms = envMeasuredPtr(pv.RTTP95)
				row.PassiveRetransDL = envMeasuredPtr(pv.DLRetransmissionRate)
				row.PassiveRetransUL = envMeasuredPtr(pv.ULRetransmissionRate)
			}
			dig.ISPBreakdown = append(dig.ISPBreakdown, row)
		}
		in.InboundQualities = append(in.InboundQualities, dig)
	}
	if len(rep.InboundReports) > 0 && !sawDNSLat {
		in.MissingEvidence = append(in.MissingEvidence, "dns_resolution_latency_missing")
	}
}
