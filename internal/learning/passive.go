package learning

import (
	"fmt"
	"time"

	"clivpn/internal/storage"
)

// WindowsFromPassive aggregates persisted 5-minute passive telemetry rows into comparable
// learning windows per (window start, ISP). It never coerces a missing counter into a
// measured zero: retransmission is only set when packet counters exist.
//
// revisionByTarget optionally maps "nodeID|inboundID" to the current configuration
// revision so trend analysis can detect revision changes. Rows spanning several
// revisions are marked "mixed" instead of pretending one revision applied.
func WindowsFromPassive(rows []storage.PassiveRouteWindow, revisionByTarget map[string]string) []Window {
	type agg struct {
		w         Window
		dataPkt   int
		retrans   int
		upData    int
		upRetr    int
		revisions map[string]bool
	}
	groups := map[string]*agg{}
	for _, r := range rows {
		k := fmt.Sprintf("%d|%s", r.WindowStart.Unix(), r.ISP)
		a := groups[k]
		if a == nil {
			a = &agg{
				w: Window{
					Start:      r.WindowStart,
					End:        r.WindowStart.Add(5 * time.Minute),
					ASN:        r.ASN,
					ISPFamily:  r.ISP,
					Objective:  "speed",
					WorkloadID: "passive-telemetry",
					Sources:    1,
				},
				revisions: map[string]bool{},
			}
			groups[k] = a
		}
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
		if rev := revisionByTarget[fmt.Sprintf("%s|%d", r.NodeID, r.InboundID)]; rev != "" {
			a.revisions[rev] = true
		}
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
		switch len(a.revisions) {
		case 1:
			for rev := range a.revisions {
				a.w.ConfigRevision = rev
			}
		case 0:
		default:
			a.w.ConfigRevision = "mixed"
		}
		out = append(out, a.w)
		if len(out) >= 500 {
			break
		}
	}
	SortWindows(out)
	return out
}
