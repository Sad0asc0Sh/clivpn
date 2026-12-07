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
	"clivpn/internal/geoip"
	"clivpn/internal/storage"
)

// BuildAIInput assembles one unified, sanitized operational and performance snapshot from the
// shared SQLite store for the AI supervisor (live route cells, active benchmark coverage,
// capability & isolated lab status, service health, open/recurring incidents, recovery outcomes,
// and missing evidence gaps). Secrets, raw IPs, tokens, and credentials are never added.
func BuildAIInput(store *storage.Store, since time.Duration, objective string) ai.Input {
	now := time.Now().UTC()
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
	if inbs, err := store.Inbounds(); err == nil {
		for _, ib := range inbs {
			secByKey[fmt.Sprintf("%s|%d", ib.NodeID, ib.ID)] = ib.Security
		}
	}
	probes := map[string]int{}
	if sums, err := store.ProbeSummaries(now.Add(-6 * time.Hour)); err == nil {
		for _, s := range sums {
			probes[fmt.Sprintf("%s|%d", s.NodeID, s.InboundID)] = s.Score
		}
	}
	for _, c := range cells {
		if c.Attempts == 0 && c.DataPkts == 0 && c.UpDataPkts == 0 && c.ActiveFlows == 0 {
			continue
		}
		key := fmt.Sprintf("%s|%d", c.NodeID, c.InboundID)
		sec := c.Security
		if sec == "" {
			sec = secByKey[key]
		}
		success, earlyDrop := 0.0, 0.0
		if c.Attempts > 0 {
			success = float64(c.OK) / float64(c.Attempts) * 100
			earlyDrop = float64(c.EarlyDrops) / float64(c.Attempts) * 100
		}
		retransPct, upRetransPct := 0.0, 0.0
		if c.DataPkts > 0 {
			retransPct = float64(c.RetransPkts) / float64(c.DataPkts) * 100
		}
		if c.UpDataPkts > 0 {
			upRetransPct = float64(c.UpRetransPkts) / float64(c.UpDataPkts) * 100
		}
		throttlePct, upThrottlePct := 0.0, 0.0
		if c.ActiveFlows > 0 {
			throttlePct = float64(c.ThrottledFlows) / float64(c.ActiveFlows) * 100
			upThrottlePct = float64(c.UpThrottledFlows) / float64(c.ActiveFlows) * 100
		}
		in.Routes = append(in.Routes, ai.RouteSummary{
			ISP:           geoip.NormalizeISP(c.ASN, c.ISP, ""),
			Province:      geoip.CleanProvince(c.Province),
			NodeID:        c.NodeID,
			InboundID:     c.InboundID,
			Protocol:      c.Protocol,
			Transport:     c.Transport,
			Security:      sec,
			Success:       success,
			P50:           c.P50,
			P95:           c.P95,
			EarlyDrop:     earlyDrop,
			RetransPct:    retransPct,
			ThrottlePct:   throttlePct,
			GoodputKBps:   c.GoodputKBps,
			UpRetransPct:  upRetransPct,
			UpThrottlePct: upThrottlePct,
			UpGoodputKBps: c.UpGoodputKBps,
			ProbeScore:    probes[key],
		})
	}
	if len(in.Routes) == 0 {
		in.MissingEvidence = append(in.MissingEvidence, "recent_route_telemetry_missing")
	}

	enrichAIWithBenchmarks(store, &in, now)
	enrichAIWithMilestone3(store, &in, now)
	enrichAIWithControlPlane(store, &in, now)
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
			DownloadMedianMbps:   a.DownloadMbps.Median,
			UploadMedianMbps:     a.UploadMbps.Median,
			RTTP50Ms:             a.RTTP50Ms.Median,
			RTTP95Ms:             a.RTTP95Ms.Median,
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

func enrichAIWithControlPlane(store *storage.Store, in *ai.Input, now time.Time) {
	sh := &ai.ServiceHealthSummary{}
	if nodes, err := store.Nodes(); err == nil {
		sh.TotalServers = len(nodes)
		offline := 0
		for _, n := range nodes {
			sh.ObservedPorts += n.PortsObserved
			sh.TotalNodePPS += n.PPS
			if n.Online && now.Sub(n.LastHeartbeat) < 3*time.Minute {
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
		fh := &ai.FleetHealthSummary{Total: len(nodes)}
		for _, n := range nodes {
			st := n.Status
			if st == "" {
				if n.Online && now.Sub(n.LastHeartbeat) < storage.NodeStaleThreshold {
					st = storage.NodeStatusOnline
				} else {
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
}
