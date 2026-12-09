package learning

import (
	"fmt"
	"sort"
	"time"

	"clivpn/internal/storage"
)

// RevisionLookup resolves the configuration revision that was valid for a target at a
// measurement time. trustworthy=false means no measurement-time evidence exists; callers
// must record "unknown" instead of applying a current revision backwards.
type RevisionLookup func(nodeID string, inboundID int, at time.Time) (revision string, trustworthy bool)

// NewRevisionResolver builds a measurement-time revision lookup from the persisted
// inbound revision history. The current configuration revision is never used as a
// substitute for history.
func NewRevisionResolver(store *storage.Store, twins []storage.InboundDigitalTwinRecord, historyLimit int) RevisionLookup {
	if store == nil {
		return nil
	}
	if historyLimit <= 0 || historyLimit > 1000 {
		historyLimit = 200
	}
	keysByTarget := map[string][]string{}
	for _, tw := range twins {
		k := fmt.Sprintf("%s|%d", tw.NodeID, tw.InboundID)
		keysByTarget[k] = append(keysByTarget[k], tw.TwinKey)
	}
	cache := map[string][]storage.InboundRevisionRecord{}
	history := func(twinKey string) []storage.InboundRevisionRecord {
		if h, ok := cache[twinKey]; ok {
			return h
		}
		h, err := store.ListInboundRevisionHistory(twinKey, historyLimit)
		if err != nil {
			h = nil
		}
		cache[twinKey] = h
		return h
	}
	return func(nodeID string, inboundID int, at time.Time) (string, bool) {
		keys := keysByTarget[fmt.Sprintf("%s|%d", nodeID, inboundID)]
		var best storage.InboundRevisionRecord
		for _, key := range keys {
			for _, r := range history(key) {
				if r.ObservedAt.IsZero() || r.ObservedAt.After(at) || r.ConfigRevision == "" {
					continue
				}
				if best.ObservedAt.IsZero() || r.ObservedAt.After(best.ObservedAt) {
					best = r
				}
			}
		}
		if best.ConfigRevision == "" {
			return "", false
		}
		return best.ConfigRevision, true
	}
}

// mergeAttribution keeps the most conservative attribution state across contributors.
func mergeAttribution(existing, observed string) string {
	rank := func(v string) int {
		switch v {
		case "unresolved_attribution":
			return 3
		case "mixed":
			return 2
		case "measured_local":
			return 1
		default:
			return 0
		}
	}
	if rank(observed) > rank(existing) {
		return observed
	}
	if existing == "" {
		return observed
	}
	return existing
}

// WindowSamplingCoverage accounts for global sampling limits separately from cohort
// pagination and from genuinely missing measurements.
type WindowSamplingCoverage struct {
	Total                int    `json:"total"`
	Kept                 int    `json:"kept"`
	OmittedBySampleLimit int    `json:"omitted_by_sample_limit"`
	Selection            string `json:"selection"`
}

// WindowsFromPassive builds resource-level windows: one per (window start, ISP, node,
// inbound). It never combines distinct inbound identities and never attaches a current
// configuration revision to historical telemetry. Missing counters stay missing.
//
// Selection is deterministic: windows are sorted and the newest maxPassiveWindows are
// kept, then returned in ascending time order. Omitted windows are reported as sampling
// coverage, never as missing evidence.
func WindowsFromPassive(rows []storage.PassiveRouteWindow, revisions RevisionLookup) ([]Window, WindowSamplingCoverage) {
	const maxPassiveWindows = 500
	type agg struct {
		w       Window
		dataPkt int
		retrans int
		upData  int
		upRetr  int
	}
	groups := map[string]*agg{}
	for _, r := range rows {
		k := fmt.Sprintf("%d|%s|%s|%d", r.WindowStart.Unix(), r.ISP, r.NodeID, r.InboundID)
		a := groups[k]
		if a == nil {
			a = &agg{w: Window{
				Start:           r.WindowStart,
				End:             r.WindowStart.Add(5 * time.Minute),
				ASN:             r.ASN,
				ISPFamily:       r.ISP,
				ResourceKey:     fmt.Sprintf("%s|%d", r.NodeID, r.InboundID),
				NodeID:          r.NodeID,
				InboundID:       r.InboundID,
				InboundCount:    1,
				WorkloadID:      "passive-telemetry",
				ObjectiveSource: "unknown",
				RevisionSource:  RevisionSourceUnknown,
				Sources:         1,
			}}
			if revisions != nil {
				if rev, ok := revisions(r.NodeID, r.InboundID, r.WindowStart); ok {
					a.w.ConfigRevision = rev
					a.w.RevisionSource = RevisionSourceHistory
				}
			}
			groups[k] = a
		}
		a.w.Attribution = mergeAttribution(a.w.Attribution, r.Attribution)
		a.w.Attempts += r.Attempts
		a.w.Successes += r.OK
		a.w.DownloadMbps += r.GoodputKBps * 8 / 1000
		a.w.UploadMbps += r.UpGoodputKBps * 8 / 1000
		if r.P95 > a.w.P95RTTMs {
			a.w.P95RTTMs = r.P95
		}
		a.dataPkt += r.DataPkts
		a.retrans += r.RetransPkts
		a.upData += r.UpDataPkts
		a.upRetr += r.UpRetransPkts
	}
	out := make([]Window, 0, len(groups))
	for _, a := range groups {
		a.w.IndependentWindows = 1
		if a.dataPkt > 0 {
			a.w.RetransmissionRate = float64(a.retrans) / float64(a.dataPkt)
		}
		if a.upData > 0 {
			up := float64(a.upRetr) / float64(a.upData)
			if up > a.w.RetransmissionRate {
				a.w.RetransmissionRate = up
			}
		}
		out = append(out, a.w)
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].Start.Equal(out[j].Start) {
			return out[i].Start.After(out[j].Start)
		}
		if out[i].ISPFamily != out[j].ISPFamily {
			return out[i].ISPFamily < out[j].ISPFamily
		}
		if out[i].NodeID != out[j].NodeID {
			return out[i].NodeID < out[j].NodeID
		}
		return out[i].InboundID < out[j].InboundID
	})
	coverage := WindowSamplingCoverage{
		Total: len(out), Selection: "newest resource windows first, then returned ascending; cap applies to the whole query",
	}
	if len(out) > maxPassiveWindows {
		out = out[:maxPassiveWindows]
	}
	coverage.Kept = len(out)
	coverage.OmittedBySampleLimit = coverage.Total - coverage.Kept
	SortWindows(out)
	return out, coverage
}

// AggregateWindows explicitly aggregates resource-level windows per (start, ISP) for
// composition analysis. Aggregates keep InboundCount so a composition change is never
// mistaken for configuration drift, and they carry a revision only when every contributor
// shares the same measurement-time revision.
func AggregateWindows(resourceWindows []Window) []Window {
	type agg struct {
		w          Window
		retransN   int
		revisions  map[string]bool
		objectives map[string]bool
	}
	groups := map[string]*agg{}
	for _, rw := range resourceWindows {
		k := fmt.Sprintf("%d|%s", rw.Start.Unix(), rw.ISPFamily)
		a := groups[k]
		if a == nil {
			a = &agg{
				w: Window{
					Start: rw.Start, End: rw.End, ASN: rw.ASN, ISPFamily: rw.ISPFamily,
					ResourceKey: "aggregate|" + rw.ISPFamily, WorkloadID: "passive-telemetry",
					// Aggregate independence is not established; a comparison requiring
					// independent windows must reject aggregates rather than overcount.
					InboundCount: 0, Sources: rw.Sources, IndependentWindows: 0,
					ObjectiveSource: "unknown", RevisionSource: RevisionSourceUnknown,
				},
				revisions:  map[string]bool{},
				objectives: map[string]bool{},
			}
			groups[k] = a
		}
		a.w.InboundCount++
		a.w.Attribution = mergeAttribution(a.w.Attribution, rw.Attribution)
		a.w.Attempts += rw.Attempts
		a.w.Successes += rw.Successes
		a.w.DownloadMbps += rw.DownloadMbps
		a.w.UploadMbps += rw.UploadMbps
		if rw.P95RTTMs > a.w.P95RTTMs {
			a.w.P95RTTMs = rw.P95RTTMs
		}
		a.retransN++
		a.w.RetransmissionRate += rw.RetransmissionRate
		if rw.ConfigRevision != "" && rw.RevisionSource == RevisionSourceHistory {
			a.revisions[rw.ConfigRevision] = true
		} else {
			a.revisions[""] = true
		}
		if rw.Objective != "" {
			a.objectives[rw.Objective] = true
		} else {
			a.objectives[""] = true
		}
		if rw.Sources > a.w.Sources {
			a.w.Sources = rw.Sources
		}
	}
	out := make([]Window, 0, len(groups))
	for _, a := range groups {
		if a.retransN > 0 {
			a.w.RetransmissionRate /= float64(a.retransN)
		}
		switch {
		case len(a.revisions) == 1 && !a.revisions[""]:
			for rev := range a.revisions {
				a.w.ConfigRevision = rev
			}
			a.w.RevisionSource = RevisionSourceHistory
		case len(a.revisions) > 1:
			a.w.RevisionSource = RevisionSourceMixedComposition
		default:
			a.w.RevisionSource = RevisionSourceUnknown
		}
		if len(a.objectives) == 1 && !a.objectives[""] {
			for obj := range a.objectives {
				a.w.Objective = obj
			}
			a.w.ObjectiveSource = "history"
		}
		out = append(out, a.w)
	}
	SortWindows(out)
	return out
}
